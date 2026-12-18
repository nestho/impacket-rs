//! `impacket-mssql`: Pure-Rust Microsoft SQL Server TDS Protocol Engine (`[MS-TDS]`).
//!
//! Features:
//! - Full TDS 7.x packet fragmentation, reassembly, and framing (`packet`)
//! - PRELOGIN negotiation with encryption capability advertisement (`prelogin`)
//! - LOGIN7 authentication with SQL authentication (symmetric nibble-swap XOR 0xA5 obfuscation) (`login`)
//! - Windows Integrated Authentication (SSPI/NTLMv2) over TDS (`login`, `client`)
//! - Tabular Result token parsing: COLMETADATA, ROW, ENVCHANGE, LOGINACK, INFO, ERROR, DONE (`tokens`)
//! - High-level `MssqlClient` supporting SQL queries, batches, and `xp_cmdshell` execution (`client`)

pub mod browser;
pub mod client;
pub mod login;
pub mod packet;
pub mod prelogin;
pub mod tokens;

pub use browser::{
    parse_sql_browser_response, parse_sql_browser_text, query_sql_instances_udp,
    SqlBrowserInstance, CLNT_UCAST_EX, CLNT_UCAST_INST, SQLR_DEFAULT_PORT, SVR_RESP,
};
pub use client::{MssqlClient, QueryResult};
pub use login::{
    build_login7_payload, deobfuscate_sql_password, obfuscate_sql_password, Login7Params,
    TDS_VERSION_7_1, TDS_VERSION_7_4,
};
pub use packet::{
    packet_status, packet_type, read_full_tds_message, read_tds_packet, write_tds_message,
    TdsHeader, DEFAULT_PACKET_SIZE, TDS_HEADER_LEN,
};
pub use prelogin::{
    build_prelogin_request, encrypt_mode, parse_prelogin_response, prelogin_token, PreloginResponse,
};
pub use tokens::{
    data_type, parse_tds_tokens, token_id, ColumnMetadata, LoginAck, MssqlError, MssqlRow, TdsToken,
};

/// Builds a T-SQL `SUSER_SID` query for resolving a Windows domain/principal SID over MSSQL.
pub fn build_suser_sid_query(principal: &str) -> String {
    let escaped = principal.replace('\'', "''");
    format!("SELECT SUSER_SID('{}') AS sid;", escaped)
}

/// Decodes raw Windows binary `SID` bytes returned by MSSQL `SUSER_SID()` into `S-R-I-S...` form.
pub fn format_mssql_sid_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let sub_auth_count = bytes[1] as usize;
    if bytes.len() < 8 + sub_auth_count * 4 {
        return None;
    }
    let mut auth = 0u64;
    for &b in &bytes[2..8] {
        auth = (auth << 8) | u64::from(b);
    }
    let mut sid = format!("S-{}-{}", revision, auth);
    for i in 0..sub_auth_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        sid.push_str(&format!("-{}", sub));
    }
    Some(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_suser_sid_query_escapes_quotes() {
        assert_eq!(
            build_suser_sid_query("CORP\\Domain Admins"),
            "SELECT SUSER_SID('CORP\\Domain Admins') AS sid;"
        );
        assert_eq!(
            build_suser_sid_query("CORP\\o'brien"),
            "SELECT SUSER_SID('CORP\\o''brien') AS sid;"
        );
    }

    #[test]
    fn test_format_mssql_sid_bytes() {
        // S-1-5-18 (LocalSystem)
        let sys_sid = [0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00];
        assert_eq!(format_mssql_sid_bytes(&sys_sid).as_deref(), Some("S-1-5-18"));
        assert_eq!(format_mssql_sid_bytes(&[0x01, 0x02]), None);
    }
}
