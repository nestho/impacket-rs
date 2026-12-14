//! Demonstrates offline ADSecurity.org, SMB/Kerberos, and IIS/Exchange 2025–2026 CVE posture evaluators.

use impacket_experimental::http_audit::evaluate_http_headers;
use impacket_krb5::audit_kdc_relay_posture;
use impacket_ldap::{
    audit_ds_heuristics, audit_fake_password_change, audit_msa_spn_hijack, audit_pre_win2k_group,
    MsaLinkRecord,
};
use impacket_smb::audit_ntlm_reflection_posture;

fn main() {
    println!("=== Impacket-RS v0.12.0 Posture Audit Example ===\n");

    for f in audit_ds_heuristics("0000002100000001") {
        println!("[{}] {} -> {}", f.severity.as_str(), f.category, f.issue);
    }

    for f in audit_pre_win2k_group(&["Authenticated Users", "S-1-1-0"]) {
        println!("[{}] {} -> {}", f.severity.as_str(), f.category, f.issue);
    }

    if let Some(f) = audit_fake_password_change("krbtgt", 1_700_000_000, 1_600_000_000) {
        println!("[{}] {} -> {}", f.severity.as_str(), f.category, f.issue);
    }

    let msa_records = vec![MsaLinkRecord {
        account_name: "svc_app$".into(),
        target_spn: "MSSQLSvc/dc01.corp.local:1433".into(),
        delegated_principals: vec!["CORP\\helpdesk_ops".into()],
        is_tier0_target: true,
    }];
    for f in audit_msa_spn_hijack(&msa_records) {
        println!("[{}] {} -> {}", f.severity.as_str(), f.category, f.issue);
    }

    if let Some(f) = audit_ntlm_reflection_posture("10.0.0.10", false, "3.1.1") {
        println!("[HIGH] {} -> {}", f.cve, f.issue);
    }

    for f in audit_kdc_relay_posture(false, false) {
        println!("[HIGH] {} -> {}", f.cve, f.issue);
    }

    let headers = vec![
        ("Server".to_string(), "Microsoft-IIS/10.0".to_string()),
        ("X-AspNet-Version".to_string(), "4.0.30319".to_string()),
        ("X-OWA-Version".to_string(), "15.2.1544.4".to_string()),
    ];
    for f in evaluate_http_headers(&headers, Some("h2")) {
        println!("[{}] {} ({}) -> {}", f.severity, f.cve, f.component, f.evidence);
    }
}
