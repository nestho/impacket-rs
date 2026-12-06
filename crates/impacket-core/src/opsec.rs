//! OPSEC Telemetry Profiler for Remote Execution & Extraction Techniques.
//!
//! Scores each execution/extraction method on stealth (1–10) and lists
//! Windows Event IDs and disk/service/registry artifacts generated.

/// Execution or extraction technique for OPSEC profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecTechnique {
    Psexec,
    Smbexec,
    Wmiexec,
    Atexec,
    Dcomexec,
    Winrm,
    Regsecrets,
}

impl ExecTechnique {
    /// Stealth score from 1 (noisiest) to 10 (quietest / zero-disk).
    pub const fn stealth_score(self) -> u8 {
        match self {
            Self::Psexec => 2,
            Self::Smbexec => 4,
            Self::Atexec => 5,
            Self::Wmiexec => 7,
            Self::Dcomexec => 7,
            Self::Winrm => 8,
            Self::Regsecrets => 10,
        }
    }

    /// Primary Windows Event IDs triggered by this technique.
    pub const fn event_ids(self) -> &'static [u32] {
        match self {
            Self::Psexec => &[4624, 4688, 5145, 7045],
            Self::Smbexec => &[4624, 4688, 7045],
            Self::Atexec => &[4624, 4688, 4698, 4699],
            Self::Wmiexec => &[4624, 4688, 5857],
            Self::Dcomexec => &[4624, 4688],
            Self::Winrm => &[4624, 4688, 91],
            Self::Regsecrets => &[4624, 4656],
        }
    }

    /// Summary of host artifacts left behind.
    pub const fn artifacts(self) -> &'static str {
        match self {
            Self::Psexec => "Drops service binary to ADMIN$ + creates Windows service",
            Self::Smbexec => "Creates temporary Windows service + cmd.exe output file",
            Self::Atexec => "Creates and deletes scheduled task XML",
            Self::Wmiexec => "Spawns cmd.exe via WmiPrvSE.exe + temp output on ADMIN$",
            Self::Dcomexec => "Spawns process via MMC20/ShellWindows DCOM",
            Self::Winrm => "WS-Management session in wsmprovhost.exe (no service/task)",
            Self::Regsecrets => "Zero-disk: reads SAM/SECURITY directly via \\PIPE\\winreg",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opsec_stealth_ordering() {
        assert!(ExecTechnique::Regsecrets.stealth_score() > ExecTechnique::Wmiexec.stealth_score());
        assert!(ExecTechnique::Wmiexec.stealth_score() > ExecTechnique::Psexec.stealth_score());
        assert!(ExecTechnique::Psexec.event_ids().contains(&7045));
    }
}
