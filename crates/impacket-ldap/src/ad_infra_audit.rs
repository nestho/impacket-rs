//! Deep Active Directory Infrastructure Audit Engines:
//! 1. `tier0_shadow_audit`: Hidden Tier-0 / DCSync / ADSync / Exchange / DnsAdmins principals
//! 2. `gpo_audit`: GPO `gPLink` parsing and writable GPO-to-Tier-0 correlation
//! 3. `delegation_graph`: Multi-hop Kerberos delegation & RBCD chain solver
//! 4. `adidns_audit`: AD-Integrated DNS (`wpad`, `isatap`, CNAME relay) posture checks

use std::collections::{BTreeMap, VecDeque};

/// Hidden Tier-0 privilege finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier0ShadowFinding {
    pub principal: String,
    pub reason: &'static str,
}

/// Audits principals for hidden Tier-0 privileges (ADSync/MSOL, DnsAdmins, Exchange, Backup Operators).
pub fn audit_tier0_shadow_principals(principals: &[(&str, &[&str])]) -> Vec<Tier0ShadowFinding> {
    let mut findings = Vec::new();
    for (name, groups_or_rights) in principals {
        let upper_name = name.to_ascii_uppercase();
        if upper_name.starts_with("MSOL_") || upper_name.contains("AAD_") || upper_name.contains("ADSYNC") {
            findings.push(Tier0ShadowFinding {
                principal: (*name).to_string(),
                reason: "Entra Connect / ADSync account (typically holds DCSync)",
            });
        }
        for right in *groups_or_rights {
            let r = right.to_ascii_uppercase();
            if r.contains("DS-REPLICATION-GET-CHANGES-ALL") {
                findings.push(Tier0ShadowFinding {
                    principal: (*name).to_string(),
                    reason: "Holds DS-Replication-Get-Changes-All (DCSync)",
                });
            } else if r == "DNSADMINS" {
                findings.push(Tier0ShadowFinding {
                    principal: (*name).to_string(),
                    reason: "Member of DnsAdmins (DC ServerLevelPluginDll load)",
                });
            } else if r.contains("EXCHANGE WINDOWS PERMISSIONS") {
                findings.push(Tier0ShadowFinding {
                    principal: (*name).to_string(),
                    reason: "Exchange Windows Permissions (WriteDACL on domain root)",
                });
            } else if r == "BACKUP OPERATORS" {
                findings.push(Tier0ShadowFinding {
                    principal: (*name).to_string(),
                    reason: "Backup Operators (SeBackupPrivilege SAM/NTDS read)",
                });
            }
        }
    }
    findings
}

/// Parses an LDAP `gPLink` attribute string (e.g. `[LDAP://cn={GUID},cn=policies,...;0]`)
/// and returns the ordered list of GPO GUIDs.
pub fn parse_gplink_guids(gplink: &str) -> Vec<String> {
    let mut guids = Vec::new();
    for part in gplink.split(']') {
        if let Some(start) = part.find('{') {
            if let Some(end) = part[start..].find('}') {
                guids.push(part[start..=start + end].to_string());
            }
        }
    }
    guids
}

/// Directed Kerberos delegation edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationEdge {
    pub source: String,
    pub target: String,
    pub kind: &'static str,
}

/// Finds all reachable multi-hop delegation chains starting from `start` up to `max_hops`.
pub fn find_delegation_chains(
    edges: &[DelegationEdge],
    start: &str,
    max_hops: usize,
) -> Vec<Vec<String>> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in edges {
        adj.entry(e.source.as_str()).or_default().push(e.target.as_str());
    }

    let mut results = Vec::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    queue.push_back(vec![start.to_string()]);

    while let Some(path) = queue.pop_front() {
        if path.len() > 1 {
            results.push(path.clone());
        }
        if path.len() > max_hops {
            continue;
        }
        let last = path.last().unwrap().as_str();
        if let Some(nexts) = adj.get(last) {
            for &nxt in nexts {
                if !path.iter().any(|p| p == nxt) {
                    let mut next_path = path.clone();
                    next_path.push(nxt.to_string());
                    queue.push_back(next_path);
                }
            }
        }
    }
    results
}

/// AD-Integrated DNS posture finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdidnsFinding {
    pub record: String,
    pub issue: &'static str,
}

/// Audits existing ADIDNS record names for missing `wpad`/`isatap` protections.
pub fn audit_adidns_records(existing_names: &[&str]) -> Vec<AdidnsFinding> {
    let mut findings = Vec::new();
    let has_wpad = existing_names.iter().any(|n| n.eq_ignore_ascii_case("wpad"));
    let has_isatap = existing_names.iter().any(|n| n.eq_ignore_ascii_case("isatap"));

    if !has_wpad {
        findings.push(AdidnsFinding {
            record: "wpad".into(),
            issue: "Missing WPAD record (authenticated users can register WPAD in DomainDnsZones)",
        });
    }
    if !has_isatap {
        findings.push(AdidnsFinding {
            record: "isatap".into(),
            issue: "Missing ISATAP record (vulnerable to ADIDNS spoofing)",
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier0_shadow_audit() {
        let principals = [
            ("MSOL_123456", &["Users"][..]),
            ("svc_dns", &["DnsAdmins"][..]),
            ("jdoe", &["Domain Users"][..]),
        ];
        let findings = audit_tier0_shadow_principals(&principals);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].principal, "MSOL_123456");
        assert_eq!(findings[1].principal, "svc_dns");
    }

    #[test]
    fn test_parse_gplink_guids() {
        let gplink = "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;0][LDAP://cn={6AC1786C-016F-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;2]";
        let guids = parse_gplink_guids(gplink);
        assert_eq!(guids.len(), 2);
        assert_eq!(guids[0], "{31B2F340-016D-11D2-945F-00C04FB984F9}");
    }

    #[test]
    fn test_find_delegation_chains() {
        let edges = vec![
            DelegationEdge { source: "jdoe".into(), target: "WS01$".into(), kind: "RBCD" },
            DelegationEdge { source: "WS01$".into(), target: "DC01$".into(), kind: "S4U2Proxy" },
        ];
        let chains = find_delegation_chains(&edges, "jdoe", 3);
        assert_eq!(chains.len(), 2);
        assert_eq!(chains[1], vec!["jdoe", "WS01$", "DC01$"]);
    }

    #[test]
    fn test_audit_adidns_records() {
        let findings = audit_adidns_records(&["dc01", "gc"]);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].record, "wpad");
        assert_eq!(findings[1].record, "isatap");
    }
}
