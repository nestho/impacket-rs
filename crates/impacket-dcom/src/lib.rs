//! `impacket-dcom`: Distributed Component Object Model `[MS-DCOM]` Object RPC (ORPC) framing,
//! `DUALSTRINGARRAY`, and `IObjectExporter` network interface resolver.

pub mod bindings;
pub mod exporter;
pub mod orpc;

pub use bindings::{
    authn_svc, tower_id, DualStringArray, SecurityBinding, StringBinding,
};
pub use exporter::{
    oxid_query_live, server_alive, server_alive2, ServerAlive2Result, IOBJECTEXPORTER_UUID,
    OPNUM_RESOLVE_OXID2, OPNUM_SERVER_ALIVE, OPNUM_SERVER_ALIVE2,
};
pub use orpc::{ComVersion, OrpcThat, OrpcThis};

/// Well-known DCOM CLSIDs used for lateral movement (`dcomexec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcomLateralClsid {
    Mmc20,
    ShellWindows,
    ShellBrowserWindow,
    ExcelApplication,
    OutlookApplication,
}

impl DcomLateralClsid {
    pub const fn clsid(self) -> &'static str {
        match self {
            Self::Mmc20 => "49B2791A-B1AE-4C90-9B8E-E860BA07F889",
            Self::ShellWindows => "9BA05972-F6A8-11CF-A442-00A0C90A8F39",
            Self::ShellBrowserWindow => "C08AFD90-F2A1-11D1-8455-00A0C91F3880",
            Self::ExcelApplication => "00024500-0000-0000-C000-000000000046",
            Self::OutlookApplication => "0006F03A-0000-0000-C000-000000000046",
        }
    }

    pub const fn prog_id(self) -> &'static str {
        match self {
            Self::Mmc20 => "MMC20.Application",
            Self::ShellWindows => "ShellWindows",
            Self::ShellBrowserWindow => "ShellBrowserWindow",
            Self::ExcelApplication => "Excel.Application",
            Self::OutlookApplication => "Outlook.Application",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dcom_lateral_clsids() {
        assert_eq!(DcomLateralClsid::Mmc20.prog_id(), "MMC20.Application");
        assert_eq!(DcomLateralClsid::ShellWindows.clsid(), "9BA05972-F6A8-11CF-A442-00A0C90A8F39");
    }
}
