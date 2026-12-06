//! Automated Coercion-to-Relay Target Selector & Kerberos AP-REQ Relay Helpers.
//!
//! Ranks relay targets by impact and security posture (signing / EPA / CBT)
//! and provides SPNEGO Kerberos AP-REQ extraction for Kerberos relay.

/// Protocol kind for an automated relay target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayProtocol {
    AdcsHttp,
    Ldap,
    Smb,
    Mssql,
}

/// Candidate relay target with observed posture flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayTargetCandidate {
    pub host: String,
    pub protocol: RelayProtocol,
    pub signing_required: bool,
    pub epa_enforced: bool,
}

impl RelayTargetCandidate {
    /// Returns true if the target is relayable (no signing/EPA blocking).
    pub const fn is_relayable(&self) -> bool {
        !self.signing_required && !self.epa_enforced
    }

    /// Priority score (higher = better): ADCS ESC8 > LDAP RBCD > SMB > MSSQL.
    pub const fn priority_score(&self) -> u8 {
        if !self.is_relayable() {
            return 0;
        }
        match self.protocol {
            RelayProtocol::AdcsHttp => 100,
            RelayProtocol::Ldap => 80,
            RelayProtocol::Smb => 60,
            RelayProtocol::Mssql => 40,
        }
    }
}

/// Selects the highest-impact relayable target from a list of candidates.
pub fn select_best_relay_target(candidates: &[RelayTargetCandidate]) -> Option<&RelayTargetCandidate> {
    candidates
        .iter()
        .filter(|c| c.is_relayable())
        .max_by_key(|c| c.priority_score())
}

/// Extracts a raw Kerberos `AP-REQ` (Application 14, tag `0x6E`) from a SPNEGO token.
pub fn extract_ap_req_from_spnego(spnego_token: &[u8]) -> Option<&[u8]> {
    spnego_token
        .windows(2)
        .position(|w| w[0] == 0x6E && (w[1] & 0x80) != 0)
        .map(|idx| &spnego_token[idx..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_best_relay_target_prefers_adcs_over_ldap_and_smb() {
        let candidates = vec![
            RelayTargetCandidate {
                host: "10.0.0.10".into(),
                protocol: RelayProtocol::Smb,
                signing_required: false,
                epa_enforced: false,
            },
            RelayTargetCandidate {
                host: "10.0.0.1".into(),
                protocol: RelayProtocol::Ldap,
                signing_required: true, // blocked
                epa_enforced: false,
            },
            RelayTargetCandidate {
                host: "10.0.0.5".into(),
                protocol: RelayProtocol::AdcsHttp,
                signing_required: false,
                epa_enforced: false,
            },
        ];
        let best = select_best_relay_target(&candidates).expect("should pick ADCS");
        assert_eq!(best.protocol, RelayProtocol::AdcsHttp);
        assert_eq!(best.host, "10.0.0.5");
    }

    #[test]
    fn test_extract_ap_req_from_spnego() {
        let token = [0x60, 0x10, 0x06, 0x06, 0x2B, 0x06, 0x6E, 0x82, 0x01, 0x00];
        let ap_req = extract_ap_req_from_spnego(&token).expect("should find AP-REQ");
        assert_eq!(ap_req[0], 0x6E);
    }
}
