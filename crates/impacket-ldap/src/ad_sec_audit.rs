//! ADSecurity.org & 2025–2026 Active Directory Posture Evaluators:
//! 1. `audit_ds_heuristics`: Checks `dsHeuristics` positions 7 (anon LDAP), 8 (anon NSPI), 16 (`dwAdminSDExMask`)
//! 2. `audit_privileged_acl`: Checks Domain Root, `AdminSDHolder`, and GPO ACLs (including `Owner Rights` S-1-3-4)
//! 3. `audit_pre_win2k_group`: Checks `Pre-Windows 2000 Compatible Access` for broad principals
//! 4. `audit_fake_password_change`: Compares `pwdLastSet` vs `msDS-ReplAttributeMetaData` originating write time
//! 5. `audit_msa_spn_hijack`: Checks `CVE-2026-118148` delegated MSA / `msDS-HostServiceAccount` SPN risks

use crate::security_descriptor::{access_mask, ace_type};

/// Severity level for AD security posture findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdSecSeverity {
    Critical,
    High,
    Medium,
    Info,
}

impl AdSecSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Info => "INFO",
        }
    }
}

/// Structured AD security posture finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdSecFinding {
    pub category: &'static str,
    pub target: String,
    pub severity: AdSecSeverity,
    pub issue: String,
    pub remediation: &'static str,
}

/// Summarized ACE for pure-Rust ACL posture evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntrySummary {
    pub principal: String,
    pub principal_sid: String,
    pub mask: u32,
    pub ace_type: u8,
}

/// Record describing an MSA/dMSA link and its delegated managers for `CVE-2026-118148` auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsaLinkRecord {
    pub account_name: String,
    pub target_spn: String,
    pub delegated_principals: Vec<String>,
    pub is_tier0_target: bool,
}

const FAKE_PWD_SKEW_SECS: i64 = 300;

/// Audits the forest `dsHeuristics` configuration string for risky non-default flags:
/// - Position 7 (index 6): Anonymous LDAP operations (`2`)
/// - Position 8 (index 7): Anonymous NSPI operations (`!= '0'`)
/// - Position 16 (index 15): `dwAdminSDExMask` excluding groups from AdminSDHolder (`!= '0'`)
pub fn audit_ds_heuristics(value: &str) -> Vec<AdSecFinding> {
    let bytes = value.trim().as_bytes();
    let char_at = |pos1: usize| -> char {
        bytes.get(pos1 - 1).map(|&b| b as char).unwrap_or('0')
    };

    let mut findings = Vec::new();
    let pos7 = char_at(7);
    if pos7 == '2' {
        findings.push(AdSecFinding {
            category: "DSHeuristics",
            target: "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration".into(),
            severity: AdSecSeverity::High,
            issue: "dsHeuristics position 7 = '2': Anonymous LDAP operations enabled".into(),
            remediation: "Set dsHeuristics position 7 to '0' to disable anonymous LDAP queries.",
        });
    }

    let pos8 = char_at(8);
    if pos8 != '0' {
        findings.push(AdSecFinding {
            category: "DSHeuristics",
            target: "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration".into(),
            severity: AdSecSeverity::Medium,
            issue: format!("dsHeuristics position 8 = '{}': Anonymous NSPI access enabled", pos8),
            remediation: "Set dsHeuristics position 8 to '0' unless legacy Exchange MAPI requires it.",
        });
    }

    let pos16 = char_at(16);
    if pos16 != '0' {
        findings.push(AdSecFinding {
            category: "DSHeuristics",
            target: "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration".into(),
            severity: AdSecSeverity::High,
            issue: format!(
                "dsHeuristics position 16 = '{}': dwAdminSDExMask excludes privileged groups from AdminSDHolder",
                pos16
            ),
            remediation: "Reset dsHeuristics position 16 to '0' so SDProp protects all Tier-0 groups.",
        });
    }

    findings
}

fn is_expected_tier0_sid(sid: &str, principal: &str) -> bool {
    if sid == "S-1-5-18"
        || sid == "S-1-5-32-544"
        || sid == "S-1-5-32-548"
        || sid.ends_with("-512")
        || sid.ends_with("-519")
        || sid.ends_with("-518")
    {
        return true;
    }
    let upper = principal.to_ascii_uppercase();
    upper.ends_with("\\SYSTEM")
        || upper == "SYSTEM"
        || upper.ends_with("\\DOMAIN ADMINS")
        || upper.ends_with("\\ENTERPRISE ADMINS")
        || upper.ends_with("\\ADMINISTRATORS")
}

/// Audits Domain Root, `AdminSDHolder`, and GPO ACLs for non-Tier-0 write/control rights
/// and `Owner Rights` (`S-1-3-4`) abuse.
pub fn audit_privileged_acl(object_name: &str, aces: &[AclEntrySummary]) -> Vec<AdSecFinding> {
    let risky_mask = access_mask::GENERIC_ALL
        | access_mask::GENERIC_WRITE
        | access_mask::WRITE_DAC
        | access_mask::WRITE_OWNER
        | access_mask::ADS_RIGHT_DS_WRITE_PROP;

    let mut findings = Vec::new();
    for ace in aces {
        if ace.ace_type != ace_type::ACCESS_ALLOWED_ACE_TYPE
            && ace.ace_type != ace_type::ACCESS_ALLOWED_OBJECT_ACE_TYPE
        {
            continue;
        }
        if (ace.mask & risky_mask) == 0 {
            continue;
        }

        if ace.principal_sid == "S-1-3-4"
            || ace.principal.to_ascii_uppercase().contains("OWNER RIGHTS")
        {
            findings.push(AdSecFinding {
                category: "ACL / Owner Rights",
                target: object_name.to_string(),
                severity: AdSecSeverity::High,
                issue: format!(
                    "Owner Rights (S-1-3-4) holds write/control mask 0x{:08X} on {}",
                    ace.mask, object_name
                ),
                remediation: "Remove explicit Owner Rights (S-1-3-4) write/DACL permissions from GPOs and Tier-0 containers.",
            });
            continue;
        }

        if !is_expected_tier0_sid(&ace.principal_sid, &ace.principal) {
            findings.push(AdSecFinding {
                category: "Privileged ACL",
                target: object_name.to_string(),
                severity: AdSecSeverity::Critical,
                issue: format!(
                    "Non-Tier-0 principal '{}' ({}) holds risky mask 0x{:08X} on {}",
                    ace.principal, ace.principal_sid, ace.mask, object_name
                ),
                remediation: "Revoke non-administrative WriteDacl/WriteOwner/GenericAll/WriteProperty ACEs.",
            });
        }
    }
    findings
}

/// Audits `Pre-Windows 2000 Compatible Access` (`S-1-5-32-554`) members for overly broad principals.
pub fn audit_pre_win2k_group(members: &[&str]) -> Vec<AdSecFinding> {
    let mut findings = Vec::new();
    for member in members {
        let m = member.trim();
        let upper = m.to_ascii_uppercase();
        if upper.contains("AUTHENTICATED USERS")
            || upper.contains("EVERYONE")
            || upper.contains("ANONYMOUS LOGON")
            || upper == "S-1-5-11"
            || upper == "S-1-1-0"
            || upper == "S-1-5-7"
        {
            findings.push(AdSecFinding {
                category: "Pre-Win2K Access",
                target: "CN=Pre-Windows 2000 Compatible Access,CN=Builtin".into(),
                severity: AdSecSeverity::High,
                issue: format!(
                    "Broad principal '{}' is a member of Pre-Windows 2000 Compatible Access",
                    m
                ),
                remediation: "Remove Authenticated Users, Everyone, and Anonymous Logon from Pre-Windows 2000 Compatible Access.",
            });
        }
    }
    findings
}

/// Detects fake AD password changes where `pwdLastSet` diverges from `msDS-ReplAttributeMetaData`
/// (`unicodePwd` / `ntPwdHistory`) originating write timestamp beyond `FAKE_PWD_SKEW_SECS`.
pub fn audit_fake_password_change(
    account: &str,
    pwd_last_set_unix: i64,
    repl_unicode_pwd_unix: i64,
) -> Option<AdSecFinding> {
    if pwd_last_set_unix <= 0 || repl_unicode_pwd_unix <= 0 {
        return None;
    }
    let delta = (pwd_last_set_unix - repl_unicode_pwd_unix).abs();
    if delta > FAKE_PWD_SKEW_SECS {
        Some(AdSecFinding {
            category: "Fake Password Change",
            target: account.to_string(),
            severity: AdSecSeverity::High,
            issue: format!(
                "Account '{}' pwdLastSet ({}) diverges from replication metadata ({}) by {}s",
                account, pwd_last_set_unix, repl_unicode_pwd_unix, delta
            ),
            remediation: "Investigate potential pwdLastSet manipulation and force an immediate password rotation.",
        })
    } else {
        None
    }
}

/// Audits MSA/dMSA `msDS-HostServiceAccount` / SPN delegation links for `CVE-2026-118148`.
pub fn audit_msa_spn_hijack(accounts: &[MsaLinkRecord]) -> Vec<AdSecFinding> {
    let mut findings = Vec::new();
    for rec in accounts {
        let non_tier0: Vec<&str> = rec
            .delegated_principals
            .iter()
            .filter(|p| !is_expected_tier0_sid("", p))
            .map(String::as_str)
            .collect();
        if rec.is_tier0_target && !non_tier0.is_empty() {
            findings.push(AdSecFinding {
                category: "CVE-2026-118148",
                target: rec.account_name.clone(),
                severity: AdSecSeverity::Critical,
                issue: format!(
                    "CVE-2026-118148 risk: non-Tier-0 principal(s) [{}] delegated over MSA '{}' targeting Tier-0 SPN '{}'",
                    non_tier0.join(", "),
                    rec.account_name,
                    rec.target_spn
                ),
                remediation: "Apply Nov 2026 DC updates and restrict computer/MSA delegation rights over Tier-0 SPNs.",
            });
        }
    }
    findings
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) for `attr_name` from `msDS-ReplAttributeMetaData` XML.
pub fn parse_repl_metadata_unix_time(xml_or_text: &str, attr_name: &str) -> Option<i64> {
    let needle = format!("<pszAttributeName>{}</pszAttributeName>", attr_name);
    let pos = xml_or_text.find(&needle)?;
    let rest = &xml_or_text[pos..];
    let start_tag = "<ftimeLastOriginatingChange>";
    let end_tag = "</ftimeLastOriginatingChange>";
    let ts_start = rest.find(start_tag)? + start_tag.len();
    let ts_end = rest[ts_start..].find(end_tag)? + ts_start;
    parse_iso8601_utc(&rest[ts_start..ts_end])
}

fn parse_iso8601_utc(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z');
    let (date_part, time_part) = s.split_once('T')?;
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: i64 = d_parts.next()?.parse().ok()?;
    let day: i64 = d_parts.next()?.parse().ok()?;

    let mut t_parts = time_part.split(':');
    let hour: i64 = t_parts.next()?.parse().ok()?;
    let min: i64 = t_parts.next()?.parse().ok()?;
    let sec: i64 = t_parts.next()?.split('.').next()?.parse().ok()?;

    // Howard Hinnant's days_from_civil algorithm (UTC)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ds_heuristics_short_and_risky() {
        assert!(audit_ds_heuristics("").is_empty());
        assert!(audit_ds_heuristics("0000000000000000").is_empty());

        // pos 7 (idx 6) = '2' (anon LDAP), pos 8 (idx 7) = '1' (anon NSPI), pos 16 (idx 15) = '1' (AdminSDHolder mask)
        let findings = audit_ds_heuristics("0000002100000001");
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.issue.contains("Anonymous LDAP")));
        assert!(findings.iter().any(|f| f.issue.contains("Anonymous NSPI")));
        assert!(findings.iter().any(|f| f.issue.contains("dwAdminSDExMask")));
    }

    #[test]
    fn test_privileged_acl_adminsdholder_and_gpo_owner_rights() {
        let aces = vec![
            AclEntrySummary {
                principal: "CORP\\Domain Admins".into(),
                principal_sid: "S-1-5-21-100-512".into(),
                mask: access_mask::GENERIC_ALL,
                ace_type: ace_type::ACCESS_ALLOWED_ACE_TYPE,
            },
            AclEntrySummary {
                principal: "CORP\\jdoe".into(),
                principal_sid: "S-1-5-21-100-1105".into(),
                mask: access_mask::WRITE_DAC,
                ace_type: ace_type::ACCESS_ALLOWED_ACE_TYPE,
            },
            AclEntrySummary {
                principal: "NT AUTHORITY\\OWNER RIGHTS".into(),
                principal_sid: "S-1-3-4".into(),
                mask: access_mask::ADS_RIGHT_DS_WRITE_PROP,
                ace_type: ace_type::ACCESS_ALLOWED_ACE_TYPE,
            },
        ];

        let findings = audit_privileged_acl("GPO: Default Domain Policy", &aces);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.issue.contains("CORP\\jdoe")));
        assert!(findings.iter().any(|f| f.issue.contains("Owner Rights")));
    }

    #[test]
    fn test_pre_win2k_group() {
        assert!(audit_pre_win2k_group(&["DC01$", "SVC_LEGACY"]).is_empty());
        let findings = audit_pre_win2k_group(&["Authenticated Users", "S-1-1-0"]);
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn test_fake_password_change_detection() {
        // Normal within skew
        assert!(audit_fake_password_change("svc_sql", 1_700_000_000, 1_700_000_060).is_none());
        // Unset timestamps should not false-positive
        assert!(audit_fake_password_change("svc_new", 0, 1_700_000_000).is_none());
        // Tampered pwdLastSet (> 300s divergence)
        let finding = audit_fake_password_change("krbtgt", 1_700_000_000, 1_600_000_000);
        assert!(finding.is_some());
        assert_eq!(finding.unwrap().severity, AdSecSeverity::High);
    }

    #[test]
    fn test_msa_spn_hijack_cve_2026_118148() {
        let records = vec![MsaLinkRecord {
            account_name: "svc_app$".into(),
            target_spn: "MSSQLSvc/dc01.corp.local:1433".into(),
            delegated_principals: vec!["CORP\\helpdesk_ops".into()],
            is_tier0_target: true,
        }];
        let findings = audit_msa_spn_hijack(&records);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].issue.contains("CVE-2026-118148"));
    }

    #[test]
    fn test_parse_repl_metadata_unix_time() {
        let xml = r#"<DS_REPL_ATTR_META_DATA><pszAttributeName>unicodePwd</pszAttributeName><ftimeLastOriginatingChange>2026-01-15T12:00:00Z</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>"#;
        let ts = parse_repl_metadata_unix_time(xml, "unicodePwd");
        assert!(ts.is_some());
        assert!(ts.unwrap() > 1_700_000_000);
    }
}
