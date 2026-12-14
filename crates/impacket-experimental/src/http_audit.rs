//! Zero-dependency (`std`-only) IIS, .NET, and Exchange HTTP/TLS posture auditor.
//!
//! Performs non-destructive `HEAD /` + `OPTIONS /` banner inspection on plaintext HTTP ports
//! and raw TLS `ClientHello` ALPN (`h2`) probing on TLS ports, flagging advisory patch
//! verification checks for:
//! - `CVE-2026-105519`: Microsoft IIS Path Equivalence Access Restriction Bypass
//! - `CVE-2026-142748`: *NemesIIS* ASP.NET Dynamic Compilation RCE (requires .NET patch + machineKey rotation)
//! - `CVE-2026-145705`: *IIS2Bleed* `http.sys` HTTP/2 / HTTP/3 Out-of-Bounds Read
//! - `CVE-2026-145693`: Microsoft Exchange Server OWA Cross-Site Scripting

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Advisory web/HTTP CVE posture finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebCveFinding {
    pub cve: &'static str,
    pub component: &'static str,
    pub severity: &'static str,
    pub evidence: String,
    pub remediation: &'static str,
}

/// Result of probing a single host:port web target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebProbeResult {
    pub target: String,
    pub port: u16,
    pub tls: bool,
    pub alpn: Option<String>,
    pub status_line: Option<String>,
    pub headers: Vec<(String, String)>,
    pub findings: Vec<WebCveFinding>,
}

/// Evaluates HTTP response headers and optional TLS ALPN protocol for 2026 IIS/Exchange CVE exposure.
pub fn evaluate_http_headers(headers: &[(String, String)], alpn: Option<&str>) -> Vec<WebCveFinding> {
    let find_hdr = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    let server = find_hdr("server").unwrap_or("");
    let powered_by = find_hdr("x-powered-by").unwrap_or("");
    let aspnet_ver = find_hdr("x-aspnet-version");
    let aspnet_mvc = find_hdr("x-aspnetmvc-version");
    let owa_ver = find_hdr("x-owa-version");
    let location = find_hdr("location").unwrap_or("");
    let alt_svc = find_hdr("alt-svc").unwrap_or("");

    let is_iis = server.to_ascii_lowercase().contains("microsoft-iis");
    let is_httpapi = server.to_ascii_lowercase().contains("microsoft-httpapi");
    let is_aspnet = aspnet_ver.is_some()
        || aspnet_mvc.is_some()
        || powered_by.to_ascii_lowercase().contains("asp.net");
    let is_owa = owa_ver.is_some() || location.to_ascii_lowercase().contains("/owa");
    let has_h2_or_h3 = alpn.is_some_and(|a| a == "h2" || a == "h3")
        || alt_svc.to_ascii_lowercase().contains("h3=")
        || alt_svc.to_ascii_lowercase().contains("h2=");

    let mut findings = Vec::new();

    if is_iis {
        findings.push(WebCveFinding {
            cve: "CVE-2026-105519",
            component: "Microsoft IIS",
            severity: "HIGH",
            evidence: format!("Server: {}", server),
            remediation: "Apply Dec 2026 out-of-band Windows IIS cumulative update for path equivalence bypass.",
        });
    }

    if is_iis || is_aspnet {
        let ev = if let Some(v) = aspnet_ver {
            format!("ASP.NET exposed (X-AspNet-Version: {}, Server: {})", v, server)
        } else if !powered_by.is_empty() {
            format!("ASP.NET exposed (X-Powered-By: {}, Server: {})", powered_by, server)
        } else {
            format!("IIS host may serve ASP.NET workloads (Server: {})", server)
        };
        findings.push(WebCveFinding {
            cve: "CVE-2026-142748",
            component: "ASP.NET / .NET Framework (NemesIIS)",
            severity: "CRITICAL",
            evidence: ev,
            remediation: "Apply Dec 2026 .NET Framework updates AND rotate ASP.NET machineKey values if exposed.",
        });
    }

    if (is_iis || is_httpapi || (headers.is_empty() && alpn.is_some())) && has_h2_or_h3 {
        findings.push(WebCveFinding {
            cve: "CVE-2026-145705",
            component: "Windows http.sys (IIS2Bleed)",
            severity: "HIGH",
            evidence: format!(
                "HTTP/2 or HTTP/3 negotiated/advertised (ALPN={:?}, Alt-Svc={})",
                alpn, alt_svc
            ),
            remediation: "Apply Dec 2026 Windows http.sys security updates or restrict HTTP/2–3 on untrusted edge listeners.",
        });
    }

    if is_owa {
        let ev = if let Some(v) = owa_ver {
            format!("Exchange OWA detected (X-OWA-Version: {})", v)
        } else {
            format!("Exchange OWA redirect detected (Location: {})", location)
        };
        findings.push(WebCveFinding {
            cve: "CVE-2026-145693",
            component: "Microsoft Exchange Server OWA",
            severity: "CRITICAL",
            evidence: ev,
            remediation: "Apply Dec 2026 Exchange Server updates / EOMT emergency mitigations for OWA XSS.",
        });
    }

    findings
}

/// Probes a target host:port using pure `std::net::TcpStream` (HTTP `HEAD /` or raw TLS `ClientHello` ALPN).
pub fn probe_web_target(
    host: &str,
    port: u16,
    use_tls: bool,
    timeout_ms: u64,
) -> Result<WebProbeResult, String> {
    let addr = resolve_first(host, port)?;
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP connect {}:{} failed: {}", host, port, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if use_tls {
        let alpn = probe_tls_alpn(&mut stream, host);
        let headers = Vec::new();
        let findings = evaluate_http_headers(&headers, alpn.as_deref());
        return Ok(WebProbeResult {
            target: host.to_string(),
            port,
            tls: true,
            alpn,
            status_line: None,
            headers,
            findings,
        });
    }

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: impacket-rs-audit/0.12\r\nConnection: close\r\n\r\n",
        host
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP write failed: {}", e))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 16_384 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let raw = String::from_utf8_lossy(&buf);
    let mut lines = raw.split("\r\n");
    let status_line = lines.next().filter(|l| !l.is_empty()).map(str::to_string);
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let findings = evaluate_http_headers(&headers, None);
    Ok(WebProbeResult {
        target: host.to_string(),
        port,
        tls: false,
        alpn: None,
        status_line,
        headers,
        findings,
    })
}

fn resolve_first(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}:{}: {}", host, port, e))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {}:{}", host, port))
}

/// Sends a minimal TLS 1.2 ClientHello advertising ALPN `h2` and `http/1.1`, returning negotiated ALPN if present.
fn probe_tls_alpn(stream: &mut TcpStream, sni: &str) -> Option<String> {
    let ch = build_tls_client_hello_alpn(sni);
    stream.write_all(&ch).ok()?;
    let mut resp = [0u8; 2048];
    let n = stream.read(&mut resp).ok()?;
    parse_server_hello_alpn(&resp[..n])
}

fn build_tls_client_hello_alpn(sni: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // SNI extension (0x0000)
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        let name = sni.as_bytes();
        let list_len = (name.len() + 3) as u16;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }

    // ALPN extension (0x0010): "h2", "http/1.1"
    let alpn_protos: &[&[u8]] = &[b"h2", b"http/1.1"];
    let mut alpn_list = Vec::new();
    for p in alpn_protos {
        alpn_list.push(p.len() as u8);
        alpn_list.extend_from_slice(p);
    }
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((alpn_list.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_list);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x41u8; 32]); // Random
    body.push(0x00); // Session ID len
    body.extend_from_slice(&[0x00, 0x04, 0xC0, 0x2F, 0xC0, 0x30]); // Cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // Compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len() as u32;
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn parse_server_hello_alpn(data: &[u8]) -> Option<String> {
    // TLS record header (5) + Handshake header (4) + Version (2) + Random (32)
    if data.len() < 44 || data[0] != 0x16 || data[5] != 0x02 {
        return None;
    }
    let mut idx = 43;
    let sess_len = *data.get(idx)? as usize;
    idx += 1 + sess_len + 2 + 1; // cipher_suite (2) + compression (1)
    if idx + 2 > data.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([data[idx], data[idx + 1]]) as usize;
    idx += 2;
    let end = (idx + exts_len).min(data.len());
    while idx + 4 <= end {
        let ext_type = u16::from_be_bytes([data[idx], data[idx + 1]]);
        let ext_len = u16::from_be_bytes([data[idx + 2], data[idx + 3]]) as usize;
        idx += 4;
        if idx + ext_len > end {
            break;
        }
        if ext_type == 0x0010 && ext_len >= 3 {
            let proto_len = data[idx + 2] as usize;
            if idx + 3 + proto_len <= idx + ext_len {
                return std::str::from_utf8(&data[idx + 3..idx + 3 + proto_len])
                    .ok()
                    .map(str::to_string);
            }
        }
        idx += ext_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_iis_nemesiis_and_iis2bleed() {
        let headers = vec![
            ("Server".into(), "Microsoft-IIS/10.0".into()),
            ("X-AspNet-Version".into(), "4.0.30319".into()),
        ];
        let findings = evaluate_http_headers(&headers, Some("h2"));
        assert!(findings.iter().any(|f| f.cve == "CVE-2026-105519"));
        assert!(findings.iter().any(|f| f.cve == "CVE-2026-142748"));
        assert!(findings.iter().any(|f| f.cve == "CVE-2026-145705"));
    }

    #[test]
    fn test_evaluate_exchange_owa_case_insensitive() {
        let headers = vec![
            ("server".into(), "Microsoft-IIS/10.0".into()),
            ("x-owa-version".into(), "15.2.1544.4".into()),
        ];
        let findings = evaluate_http_headers(&headers, None);
        assert!(findings.iter().any(|f| f.cve == "CVE-2026-145693"));
    }

    #[test]
    fn test_evaluate_non_microsoft_clean() {
        let headers = vec![("Server".into(), "nginx/1.24.0".into())];
        assert!(evaluate_http_headers(&headers, Some("h2")).is_empty());
    }
}
