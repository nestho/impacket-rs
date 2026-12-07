//! `rrp`: `[MS-RRP]` Windows Remote Registry Protocol client (`impacket/dcerpc/v5/rrp.py`).
//!
//! Implements remote registry operations over `\PIPE\winreg`:
//! - Root key access: `OpenClassesRoot` (0), `OpenCurrentUser` (1), `OpenLocalMachine` (2), `OpenUsers` (4)
//! - Key operations: `BaseRegOpenKey` (15), `BaseRegCreateKey` (6), `BaseRegDeleteKey` (7), `BaseRegCloseKey` (5)
//! - Value operations: `BaseRegQueryValue` (17), `BaseRegSetValue` (22), `BaseRegDeleteValue` (8)
//! - Enumeration: `BaseRegEnumKey` (9), `BaseRegEnumValue` (10)
//! - Hive export: `BaseRegSaveKey` (20)

pub use crate::dtypes::REFERENT_BASE;
use crate::dtypes::write_string_wchar_pointee;
use impacket_core::{decode_utf16le, encode_utf16le, CoreError};
use impacket_dcerpc::{extract_response_stub, RpcRequestPdu, RpcTransport};
use impacket_ndr::{NdrReader, NdrWriter};

/// A 20-byte registry RPC context handle (`RPC_HKEY`).
pub type RegHandle = [u8; 20];

pub mod opnum {
    pub const OPEN_CLASSES_ROOT: u16 = 0;
    pub const OPEN_CURRENT_USER: u16 = 1;
    pub const OPEN_LOCAL_MACHINE: u16 = 2;
    pub const OPEN_USERS: u16 = 4;
    pub const BASE_REG_CLOSE_KEY: u16 = 5;
    pub const BASE_REG_CREATE_KEY: u16 = 6;
    pub const BASE_REG_DELETE_KEY: u16 = 7;
    pub const BASE_REG_DELETE_VALUE: u16 = 8;
    pub const BASE_REG_ENUM_KEY: u16 = 9;
    pub const BASE_REG_ENUM_VALUE: u16 = 10;
    pub const BASE_REG_OPEN_KEY: u16 = 15;
    pub const BASE_REG_QUERY_INFO_KEY: u16 = 16;
    pub const BASE_REG_QUERY_VALUE: u16 = 17;
    pub const BASE_REG_SAVE_KEY: u16 = 20;
    pub const BASE_REG_SET_VALUE: u16 = 22;
}

pub mod reg_type {
    pub const REG_NONE: u32 = 0;
    pub const REG_SZ: u32 = 1;
    pub const REG_EXPAND_SZ: u32 = 2;
    pub const REG_BINARY: u32 = 3;
    pub const REG_DWORD: u32 = 4;
    pub const REG_DWORD_BIG_ENDIAN: u32 = 5;
    pub const REG_LINK: u32 = 6;
    pub const REG_MULTI_SZ: u32 = 7;
    pub const REG_QWORD: u32 = 11;

    pub fn name(val: u32) -> &'static str {
        match val {
            REG_NONE => "REG_NONE",
            REG_SZ => "REG_SZ",
            REG_EXPAND_SZ => "REG_EXPAND_SZ",
            REG_BINARY => "REG_BINARY",
            REG_DWORD => "REG_DWORD",
            REG_DWORD_BIG_ENDIAN => "REG_DWORD_BIG_ENDIAN",
            REG_LINK => "REG_LINK",
            REG_MULTI_SZ => "REG_MULTI_SZ",
            REG_QWORD => "REG_QWORD",
            _ => "REG_UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Option<u32> {
        match s.to_ascii_uppercase().as_str() {
            "REG_NONE" => Some(REG_NONE),
            "REG_SZ" => Some(REG_SZ),
            "REG_EXPAND_SZ" => Some(REG_EXPAND_SZ),
            "REG_BINARY" => Some(REG_BINARY),
            "REG_DWORD" => Some(REG_DWORD),
            "REG_DWORD_BIG_ENDIAN" => Some(REG_DWORD_BIG_ENDIAN),
            "REG_LINK" => Some(REG_LINK),
            "REG_MULTI_SZ" => Some(REG_MULTI_SZ),
            "REG_QWORD" => Some(REG_QWORD),
            _ => None,
        }
    }
}

/// Windows Registry predefined root hives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegHive {
    ClassesRoot,
    CurrentUser,
    LocalMachine,
    Users,
}

impl RegHive {
    pub fn name(&self) -> &'static str {
        match self {
            RegHive::ClassesRoot => "HKEY_CLASSES_ROOT",
            RegHive::CurrentUser => "HKEY_CURRENT_USER",
            RegHive::LocalMachine => "HKEY_LOCAL_MACHINE",
            RegHive::Users => "HKEY_USERS",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let upper = s.to_ascii_uppercase();
        match upper.as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(RegHive::LocalMachine),
            "HKU" | "HKEY_USERS" => Some(RegHive::Users),
            "HKCR" | "HKEY_CLASSES_ROOT" => Some(RegHive::ClassesRoot),
            "HKCU" | "HKEY_CURRENT_USER" => Some(RegHive::CurrentUser),
            _ => None,
        }
    }
}

/// Parses a registry key path like `"HKLM\\Software\\Microsoft"` into `(RegHive, subkey)`.
pub fn parse_reg_key_path(full_path: &str) -> Result<(RegHive, String), CoreError> {
    let normalized = full_path.replace('/', "\\");
    let trimmed = normalized.trim_start_matches('\\');
    let (hive_str, subkey) = match trimmed.find('\\') {
        Some(pos) => (&trimmed[..pos], trimmed[pos + 1..].trim_start_matches('\\')),
        None => (trimmed, ""),
    };
    let hive = RegHive::parse(hive_str).ok_or_else(|| {
        CoreError::ProtocolError(format!(
            "Unknown registry hive '{}' (expected HKLM, HKU, HKCR, or HKCU)",
            hive_str
        ))
    })?;
    Ok((hive, subkey.to_string()))
}

/// Encodes text representation of a value into binary bytes according to its registry type.
pub fn encode_reg_data(dw_type: u32, val_str: &str) -> Result<Vec<u8>, CoreError> {
    match dw_type {
        reg_type::REG_SZ | reg_type::REG_EXPAND_SZ => {
            let mut bytes = encode_utf16le(val_str);
            bytes.extend_from_slice(&[0, 0]);
            Ok(bytes)
        }
        reg_type::REG_DWORD => {
            let n = if val_str.starts_with("0x") || val_str.starts_with("0X") {
                u32::from_str_radix(&val_str[2..], 16)
            } else {
                val_str.parse::<u32>()
            }
            .map_err(|e| CoreError::ProtocolError(format!("Invalid DWORD integer '{}': {}", val_str, e)))?;
            Ok(n.to_le_bytes().to_vec())
        }
        reg_type::REG_QWORD => {
            let n = if val_str.starts_with("0x") || val_str.starts_with("0X") {
                u64::from_str_radix(&val_str[2..], 16)
            } else {
                val_str.parse::<u64>()
            }
            .map_err(|e| CoreError::ProtocolError(format!("Invalid QWORD integer '{}': {}", val_str, e)))?;
            Ok(n.to_le_bytes().to_vec())
        }
        reg_type::REG_BINARY => {
            let clean = val_str.replace([' ', ',', ':', '-'], "");
            let bytes = impacket_core::decode_hex(&clean)
                .map_err(|e| CoreError::ProtocolError(format!("Invalid hex binary data: {}", e)))?;
            Ok(bytes)
        }
        reg_type::REG_MULTI_SZ => {
            let mut out = Vec::new();
            for part in val_str.split(r"\0") {
                if !part.is_empty() {
                    out.extend_from_slice(&encode_utf16le(part));
                    out.extend_from_slice(&[0, 0]);
                }
            }
            out.extend_from_slice(&[0, 0]);
            Ok(out)
        }
        _ => Ok(val_str.as_bytes().to_vec()),
    }
}

/// Formats raw registry value bytes into a human-readable display string according to `dw_type`.
pub fn format_reg_data(dw_type: u32, data: &[u8]) -> String {
    match dw_type {
        reg_type::REG_SZ | reg_type::REG_EXPAND_SZ => {
            let stripped = if data.len() >= 2 && data[data.len() - 2..] == [0, 0] {
                &data[..data.len() - 2]
            } else {
                data
            };
            decode_utf16le(stripped).unwrap_or_else(|_| String::from_utf8_lossy(data).to_string())
        }
        reg_type::REG_DWORD if data.len() >= 4 => {
            let val = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            format!("{:#x} ({})", val, val)
        }
        reg_type::REG_QWORD if data.len() >= 8 => {
            let val = u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            format!("{:#x} ({})", val, val)
        }
        reg_type::REG_BINARY => impacket_core::encode_hex(data),
        reg_type::REG_MULTI_SZ => {
            let mut items = Vec::new();
            let mut cur = Vec::new();
            for &chunk in data.as_chunks::<2>().0 {
                if chunk == [0, 0] {
                    if !cur.is_empty() {
                        if let Ok(s) = decode_utf16le(&cur) {
                            items.push(s);
                        }
                        cur.clear();
                    }
                } else {
                    cur.extend_from_slice(&chunk);
                }
            }
            items.join(", ")
        }
        _ => impacket_core::encode_hex(data),
    }
}

/// Broad access mask (`MAXIMUM_ALLOWED`).
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;

/// Writes an `RRP_UNICODE_STRING` inline header (`Length` excl NUL, `MaximumLength` incl NUL, `Buffer`
/// referent). Caller defers the NUL-terminated buffer with [`write_string_wchar_pointee`].
fn write_rrp_unicode_string_header(w: &mut NdrWriter, s: &str, referent: u32) {
    let chars = (encode_utf16le(s).len() / 2) as u16;
    w.write_u16(chars * 2); // Length (bytes, no NUL)
    w.write_u16((chars + 1) * 2); // MaximumLength (incl NUL)
    w.write_u32(referent);
}

/// Reads a deferred conformant+varying UTF-16LE string from an NDR reader.
fn read_deferred_unicode_string(r: &mut NdrReader<'_>) -> Result<String, CoreError> {
    let max_count = r.read_u32()?;
    let _offset = r.read_u32()?;
    let actual_count = r.read_u32()?;
    if actual_count > max_count || actual_count > 65_536 {
        return Err(CoreError::ProtocolError(format!(
            "Invalid unicode string counts: max={}, actual={}",
            max_count, actual_count
        )));
    }
    let raw = r.read_bytes((actual_count as usize) * 2)?;
    let stripped = if raw.len() >= 2 && raw[raw.len() - 2..] == [0, 0] {
        &raw[..raw.len() - 2]
    } else {
        raw
    };
    let s = decode_utf16le(stripped)?;
    r.align(4)?;
    Ok(s)
}

/// Generic root key open stub (`ServerName = NULL`, `samDesired`).
pub fn build_open_root_stub(sam_desired: u32) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(16);
    w.write_u32(0); // ServerName = NULL
    w.write_u32(sam_desired);
    w.into_bytes()
}

/// `OpenLocalMachine` (2): `ServerName` is `[unique] USHORT*` → NULL.
pub fn build_open_local_machine_stub(sam_desired: u32) -> Vec<u8> {
    build_open_root_stub(sam_desired)
}

/// `BaseRegOpenKey` (15): `hKey`, `lpSubKey` (RRP_UNICODE_STRING), `dwOptions`, `samDesired`.
pub fn build_base_reg_open_key_stub(
    hkey: &RegHandle,
    subkey: &str,
    options: u32,
    sam_desired: u32,
) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, subkey, REFERENT_BASE);
    w.write_u32(options);
    w.write_u32(sam_desired);
    // Deferred string buffer (NUL-terminated).
    write_string_wchar_pointee(&mut w, subkey);
    w.into_bytes()
}

/// `BaseRegCreateKey` (6): `hKey`, `lpSubKey`, `lpClass` (NULL), `dwOptions`, `samDesired`, `lpSecurityAttributes` (NULL), `lpdwDisposition`.
pub fn build_base_reg_create_key_stub(
    hkey: &RegHandle,
    subkey: &str,
    options: u32,
    sam_desired: u32,
) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, subkey, REFERENT_BASE);
    // lpClass = empty/NULL RRP_UNICODE_STRING
    w.write_u16(0);
    w.write_u16(0);
    w.write_u32(0);
    w.write_u32(options);
    w.write_u32(sam_desired);
    w.write_u32(0); // lpSecurityAttributes = NULL
    w.write_u32(REFERENT_BASE + 4); // lpdwDisposition referent
    w.write_u32(0); // disposition value
    write_string_wchar_pointee(&mut w, subkey);
    w.into_bytes()
}

/// `BaseRegDeleteKey` (7): `hKey`, `lpSubKey`.
pub fn build_base_reg_delete_key_stub(hkey: &RegHandle, subkey: &str) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, subkey, REFERENT_BASE);
    write_string_wchar_pointee(&mut w, subkey);
    w.into_bytes()
}

/// `BaseRegDeleteValue` (8): `hKey`, `lpValueName`.
pub fn build_base_reg_delete_value_stub(hkey: &RegHandle, value_name: &str) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, value_name, REFERENT_BASE);
    write_string_wchar_pointee(&mut w, value_name);
    w.into_bytes()
}

/// `BaseRegSetValue` (22): `hKey`, `lpValueName`, `dwType`, `lpData` (conformant byte array), `cbData`.
pub fn build_base_reg_set_value_stub(
    hkey: &RegHandle,
    value_name: &str,
    dw_type: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64 + data.len());
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, value_name, REFERENT_BASE);
    w.write_u32(dw_type);
    w.write_u32(data.len() as u32); // conformant array max_count
    w.write_bytes(data);
    w.align(4);
    w.write_u32(data.len() as u32); // cbData
    write_string_wchar_pointee(&mut w, value_name);
    w.into_bytes()
}

/// `BaseRegQueryValue` (17): `hKey`, `lpValueName`, `lpType`, `lpData`, `lpcbData`, `lpcbLen`.
pub fn build_base_reg_query_value_stub(
    hkey: &RegHandle,
    value_name: &str,
    max_buf_len: u32,
) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(80);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, value_name, REFERENT_BASE);
    w.write_u32(REFERENT_BASE + 4); // lpType referent
    w.write_u32(0); // lpType in
    w.write_u32(REFERENT_BASE + 8); // lpData referent
    w.write_u32(max_buf_len); // max_count
    w.write_u32(0); // offset
    w.write_u32(0); // actual_count
    w.write_u32(REFERENT_BASE + 12); // lpcbData referent
    w.write_u32(max_buf_len); // lpcbData in
    w.write_u32(REFERENT_BASE + 16); // lpcbLen referent
    w.write_u32(0); // lpcbLen in
    write_string_wchar_pointee(&mut w, value_name);
    w.into_bytes()
}

/// `BaseRegEnumKey` (9): `hKey`, `dwIndex`, `lpNameIn`, `lpClassIn` (NULL), `lpftLastWriteTime` (NULL).
pub fn build_base_reg_enum_key_stub(hkey: &RegHandle, index: u32) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    w.write_u32(index);
    // lpNameIn: allocated buffer for subkey name (512 bytes / 256 WCHARs)
    w.write_u16(0); // Length = 0
    w.write_u16(512); // MaximumLength = 512
    w.write_u32(REFERENT_BASE); // Buffer referent
    w.write_u32(0); // lpClassIn = NULL
    w.write_u32(0); // lpftLastWriteTime = NULL
    // Deferred conformant array for lpNameIn buffer
    w.write_u32(256); // max_count
    w.write_u32(0); // offset
    w.write_u32(0); // actual_count
    w.into_bytes()
}

/// `BaseRegEnumValue` (10): `hKey`, `dwIndex`, `lpValueNameIn`, `lpType`, `lpData`, `lpcbData`, `lpcbLen`.
pub fn build_base_reg_enum_value_stub(hkey: &RegHandle, index: u32) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(80);
    w.write_fixed_array(hkey);
    w.write_u32(index);
    w.write_u16(0); // Length = 0
    w.write_u16(512); // MaximumLength = 512
    w.write_u32(REFERENT_BASE); // Buffer referent
    w.write_u32(REFERENT_BASE + 4); // lpType referent
    w.write_u32(0); // lpType in
    w.write_u32(REFERENT_BASE + 8); // lpData referent
    w.write_u32(4096); // max_count
    w.write_u32(0); // offset
    w.write_u32(0); // actual_count
    w.write_u32(REFERENT_BASE + 12); // lpcbData referent
    w.write_u32(4096); // lpcbData in
    w.write_u32(REFERENT_BASE + 16); // lpcbLen referent
    w.write_u32(0); // lpcbLen in
    // Deferred conformant array for lpValueNameIn
    w.write_u32(256); // max_count
    w.write_u32(0);
    w.write_u32(0);
    w.into_bytes()
}

/// `BaseRegSaveKey` (20): `hKey`, `lpFile` (RRP_UNICODE_STRING), `pSecurityAttributes` (NULL).
pub fn build_base_reg_save_key_stub(hkey: &RegHandle, filename: &str) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(64);
    w.write_fixed_array(hkey);
    write_rrp_unicode_string_header(&mut w, filename, REFERENT_BASE);
    w.write_u32(0); // pSecurityAttributes [unique] = NULL
    write_string_wchar_pointee(&mut w, filename); // deferred buffer
    w.into_bytes()
}

/// Metadata returned by `BaseRegQueryInfoKey` (opnum 16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegKeyInfo {
    pub class_name: String,
    pub sub_keys: u32,
    pub max_subkey_len: u32,
    pub max_class_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_len: u32,
    pub last_write_time: u64,
}

/// `BaseRegQueryInfoKey` (16): `hKey`, `lpClassIn` (empty RRP_UNICODE_STRING with allocated buffer).
pub fn build_base_reg_query_info_key_stub(hkey: &RegHandle, class_buf_len: u32) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(40);
    w.write_fixed_array(hkey);
    // lpClassIn: RRP_UNICODE_STRING with Length=0, MaximumLength=class_buf_len, Buffer referent
    w.write_u16(0); // Length
    w.write_u16(class_buf_len as u16); // MaximumLength
    w.write_u32(REFERENT_BASE); // Buffer referent
    // Deferred conformant+varying array for lpClassIn buffer (empty)
    w.write_u32(class_buf_len / 2); // max_count (WCHARs)
    w.write_u32(0); // offset
    w.write_u32(0); // actual_count
    w.into_bytes()
}

/// Parses `BaseRegQueryInfoKey` response: `lpClassOut`, metadata DWORDs, `FILETIME`, Win32 error.
pub fn parse_query_info_key_response(stub: &[u8]) -> Result<RegKeyInfo, CoreError> {
    let mut r = NdrReader::new(stub);
    // lpClassOut: RRP_UNICODE_STRING { Length, MaxLength, Buffer referent }
    let length = r.read_u16()?;
    let _max_length = r.read_u16()?;
    let buf_ref = r.read_u32()?;

    let class_name = if buf_ref != 0 && length > 0 {
        read_deferred_unicode_string(&mut r)?
    } else if buf_ref != 0 {
        // Referent present but zero-length: consume the deferred array
        let _max = r.read_u32()?;
        let _off = r.read_u32()?;
        let _act = r.read_u32()?;
        String::new()
    } else {
        String::new()
    };

    let sub_keys = r.read_u32()?;
    let max_subkey_len = r.read_u32()?;
    let max_class_len = r.read_u32()?;
    let values = r.read_u32()?;
    let max_value_name_len = r.read_u32()?;
    let max_value_len = r.read_u32()?;
    let _security_descriptor_len = r.read_u32()?;
    let last_write_time = r.read_u64()?;
    let err = r.read_u32()?;
    accept_win32(err)?;

    Ok(RegKeyInfo {
        class_name,
        sub_keys,
        max_subkey_len,
        max_class_len,
        values,
        max_value_name_len,
        max_value_len,
        last_write_time,
    })
}

/// `BaseRegCloseKey` (5): `[in,out] hKey`.
pub fn build_base_reg_close_key_stub(hkey: &RegHandle) -> Vec<u8> {
    let mut w = NdrWriter::with_capacity(20);
    w.write_fixed_array(hkey);
    w.into_bytes()
}

/// Parses `[out] handle(20) + Win32 error` (OpenLocalMachine / BaseRegOpenKey / BaseRegCreateKey).
pub fn parse_handle_response(stub: &[u8]) -> Result<RegHandle, CoreError> {
    let mut r = NdrReader::new(stub);
    let h = r.read_fixed_array::<20>()?;
    // For BaseRegCreateKey, disposition precedes error code
    if stub.len() >= 28 {
        let _ = r.read_u32()?; // lpdwDisposition
    }
    accept_win32(r.read_u32()?)?;
    Ok(h)
}

/// Parses a response that returns only a Win32 error (BaseRegSaveKey, BaseRegSetValue, BaseRegDeleteKey, BaseRegDeleteValue).
pub fn parse_error_response(stub: &[u8]) -> Result<(), CoreError> {
    let mut r = NdrReader::new(stub);
    // BaseRegCloseKey echoes the [out] handle first; the error is the final 4 bytes either way.
    if stub.len() >= 24 {
        let _ = r.read_fixed_array::<20>()?;
    }
    accept_win32(r.read_u32()?)
}

/// Parses `BaseRegQueryValue` response returning `(data_type, data_bytes)`.
pub fn parse_query_value_response(stub: &[u8]) -> Result<(u32, Vec<u8>), CoreError> {
    let mut r = NdrReader::new(stub);
    let type_ref = r.read_u32()?;
    let val_type = if type_ref != 0 { r.read_u32()? } else { 0 };

    let data_ref = r.read_u32()?;
    let data = if data_ref != 0 {
        let max_count = r.read_u32()?;
        let _offset = r.read_u32()?;
        let actual_count = r.read_u32()?;
        if actual_count > max_count || actual_count > 10 * 1024 * 1024 {
            return Err(CoreError::ProtocolError("Invalid registry data count".into()));
        }
        let raw = r.read_bytes(actual_count as usize)?.to_vec();
        r.align(4)?;
        raw
    } else {
        Vec::new()
    };

    let _cb_data_ref = r.read_u32()?;
    let _cb_data = r.read_u32()?;
    let _cb_len_ref = r.read_u32()?;
    let _cb_len = r.read_u32()?;
    let err = r.read_u32()?;
    accept_win32(err)?;

    Ok((val_type, data))
}

/// Parses `BaseRegEnumKey` response returning `Option<String>` (None when `ERROR_NO_MORE_ITEMS`).
pub fn parse_enum_key_response(stub: &[u8]) -> Result<Option<String>, CoreError> {
    let mut r = NdrReader::new(stub);
    let _length = r.read_u16()?;
    let _max_length = r.read_u16()?;
    let buf_ref = r.read_u32()?;

    let _class_ref = r.read_u32()?;
    let _time_ref = r.read_u32()?;

    let key_name = if buf_ref != 0 {
        read_deferred_unicode_string(&mut r)?
    } else {
        String::new()
    };

    let err = r.read_u32()?;
    if err == ERROR_NO_MORE_ITEMS {
        return Ok(None);
    }
    accept_win32(err)?;
    Ok(Some(key_name))
}

/// Parses `BaseRegEnumValue` response returning `Option<(name, type, data)>`.
pub fn parse_enum_value_response(stub: &[u8]) -> Result<Option<(String, u32, Vec<u8>)>, CoreError> {
    let mut r = NdrReader::new(stub);
    let _length = r.read_u16()?;
    let _max_length = r.read_u16()?;
    let name_buf_ref = r.read_u32()?;

    let type_ref = r.read_u32()?;
    let val_type = if type_ref != 0 { r.read_u32()? } else { 0 };

    let data_ref = r.read_u32()?;

    let name = if name_buf_ref != 0 {
        read_deferred_unicode_string(&mut r)?
    } else {
        String::new()
    };

    let data = if data_ref != 0 {
        let max_count = r.read_u32()?;
        let _offset = r.read_u32()?;
        let actual_count = r.read_u32()?;
        if actual_count > max_count || actual_count > 10 * 1024 * 1024 {
            return Err(CoreError::ProtocolError("Invalid registry data count".into()));
        }
        let raw = r.read_bytes(actual_count as usize)?.to_vec();
        r.align(4)?;
        raw
    } else {
        Vec::new()
    };

    let _cb_data_ref = r.read_u32()?;
    let _cb_data = r.read_u32()?;
    let _cb_len_ref = r.read_u32()?;
    let _cb_len = r.read_u32()?;

    let err = r.read_u32()?;
    if err == ERROR_NO_MORE_ITEMS {
        return Ok(None);
    }
    accept_win32(err)?;
    Ok(Some((name, val_type, data)))
}

fn accept_win32(err: u32) -> Result<(), CoreError> {
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(CoreError::ProtocolError(format!("RRP Win32 error {}", err)))
    }
}

/// `[MS-RRP]` high-level client over a bound [`RpcTransport`] (`\PIPE\winreg`).
pub struct RrpClient<T: RpcTransport> {
    transport: T,
    call_id: u32,
}

impl<T: RpcTransport> RrpClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            call_id: 1,
        }
    }

    fn call(&mut self, opnum: u16, stub: Vec<u8>) -> Result<Vec<u8>, CoreError> {
        let call_id = self.call_id;
        self.call_id += 1;
        let pdu = RpcRequestPdu {
            call_id,
            context_id: 0,
            opnum,
            stub_data: stub,
        }
        .to_bytes();
        let resp = self.transport.transceive(&pdu)?;
        extract_response_stub(&resp)
    }

    pub fn open_hive(&mut self, hive: RegHive, sam_desired: u32) -> Result<RegHandle, CoreError> {
        match hive {
            RegHive::ClassesRoot => self.open_classes_root(sam_desired),
            RegHive::CurrentUser => self.open_current_user(sam_desired),
            RegHive::LocalMachine => self.open_local_machine(sam_desired),
            RegHive::Users => self.open_users(sam_desired),
        }
    }

    pub fn open_classes_root(&mut self, sam_desired: u32) -> Result<RegHandle, CoreError> {
        let r = self.call(opnum::OPEN_CLASSES_ROOT, build_open_root_stub(sam_desired))?;
        parse_handle_response(&r)
    }

    pub fn open_current_user(&mut self, sam_desired: u32) -> Result<RegHandle, CoreError> {
        let r = self.call(opnum::OPEN_CURRENT_USER, build_open_root_stub(sam_desired))?;
        parse_handle_response(&r)
    }

    pub fn open_local_machine(&mut self, sam_desired: u32) -> Result<RegHandle, CoreError> {
        let r = self.call(opnum::OPEN_LOCAL_MACHINE, build_open_local_machine_stub(sam_desired))?;
        parse_handle_response(&r)
    }

    pub fn open_users(&mut self, sam_desired: u32) -> Result<RegHandle, CoreError> {
        let r = self.call(opnum::OPEN_USERS, build_open_root_stub(sam_desired))?;
        parse_handle_response(&r)
    }

    pub fn open_key(
        &mut self,
        hkey: &RegHandle,
        subkey: &str,
        sam_desired: u32,
    ) -> Result<RegHandle, CoreError> {
        let r = self.call(
            opnum::BASE_REG_OPEN_KEY,
            build_base_reg_open_key_stub(hkey, subkey, 0, sam_desired),
        )?;
        parse_handle_response(&r)
    }

    pub fn create_key(
        &mut self,
        hkey: &RegHandle,
        subkey: &str,
        sam_desired: u32,
    ) -> Result<RegHandle, CoreError> {
        let r = self.call(
            opnum::BASE_REG_CREATE_KEY,
            build_base_reg_create_key_stub(hkey, subkey, 0, sam_desired),
        )?;
        parse_handle_response(&r)
    }

    pub fn delete_key(&mut self, hkey: &RegHandle, subkey: &str) -> Result<(), CoreError> {
        let r = self.call(
            opnum::BASE_REG_DELETE_KEY,
            build_base_reg_delete_key_stub(hkey, subkey),
        )?;
        parse_error_response(&r)
    }

    pub fn delete_value(&mut self, hkey: &RegHandle, value_name: &str) -> Result<(), CoreError> {
        let r = self.call(
            opnum::BASE_REG_DELETE_VALUE,
            build_base_reg_delete_value_stub(hkey, value_name),
        )?;
        parse_error_response(&r)
    }

    pub fn set_value(
        &mut self,
        hkey: &RegHandle,
        value_name: &str,
        dw_type: u32,
        data: &[u8],
    ) -> Result<(), CoreError> {
        let r = self.call(
            opnum::BASE_REG_SET_VALUE,
            build_base_reg_set_value_stub(hkey, value_name, dw_type, data),
        )?;
        parse_error_response(&r)
    }

    pub fn query_value(
        &mut self,
        hkey: &RegHandle,
        value_name: &str,
    ) -> Result<(u32, Vec<u8>), CoreError> {
        let r = self.call(
            opnum::BASE_REG_QUERY_VALUE,
            build_base_reg_query_value_stub(hkey, value_name, 4096),
        )?;
        parse_query_value_response(&r)
    }

    pub fn enum_key(
        &mut self,
        hkey: &RegHandle,
        index: u32,
    ) -> Result<Option<String>, CoreError> {
        let r = self.call(opnum::BASE_REG_ENUM_KEY, build_base_reg_enum_key_stub(hkey, index))?;
        parse_enum_key_response(&r)
    }

    pub fn enum_value(
        &mut self,
        hkey: &RegHandle,
        index: u32,
    ) -> Result<Option<(String, u32, Vec<u8>)>, CoreError> {
        let r = self.call(
            opnum::BASE_REG_ENUM_VALUE,
            build_base_reg_enum_value_stub(hkey, index),
        )?;
        parse_enum_value_response(&r)
    }

    pub fn save_key(&mut self, hkey: &RegHandle, filename: &str) -> Result<(), CoreError> {
        let r = self.call(
            opnum::BASE_REG_SAVE_KEY,
            build_base_reg_save_key_stub(hkey, filename),
        )?;
        parse_error_response(&r)
    }

    pub fn close_key(&mut self, hkey: &RegHandle) -> Result<(), CoreError> {
        let r = self.call(
            opnum::BASE_REG_CLOSE_KEY,
            build_base_reg_close_key_stub(hkey),
        )?;
        parse_error_response(&r)
    }

    /// Queries key metadata including class name via `BaseRegQueryInfoKey` (opnum 16).
    pub fn query_info_key(&mut self, hkey: &RegHandle) -> Result<RegKeyInfo, CoreError> {
        let r = self.call(
            opnum::BASE_REG_QUERY_INFO_KEY,
            build_base_reg_query_info_key_stub(hkey, 1024),
        )?;
        parse_query_info_key_response(&r)
    }

    /// Queries a value using a dynamically sized buffer based on `query_info_key` metadata.
    /// Falls back to `max_len` if info query fails.
    pub fn query_value_large(
        &mut self,
        hkey: &RegHandle,
        value_name: &str,
        max_len: u32,
    ) -> Result<(u32, Vec<u8>), CoreError> {
        let buf_size = match self.query_info_key(hkey) {
            Ok(info) if info.max_value_len > 0 => info.max_value_len + 16,
            _ => max_len,
        };
        let r = self.call(
            opnum::BASE_REG_QUERY_VALUE,
            build_base_reg_query_value_stub(hkey, value_name, buf_size),
        )?;
        parse_query_value_response(&r)
    }

    /// Enumerates all values in an opened key.
    pub fn enum_all_values(
        &mut self,
        hkey: &RegHandle,
    ) -> Result<Vec<(String, u32, Vec<u8>)>, CoreError> {
        let mut vals = Vec::new();
        let mut idx = 0u32;
        while let Some(v) = self.enum_value(hkey, idx)? {
            vals.push(v);
            idx += 1;
        }
        Ok(vals)
    }

    /// Enumerates all subkey names in an opened key.
    pub fn enum_all_subkeys(
        &mut self,
        hkey: &RegHandle,
    ) -> Result<Vec<String>, CoreError> {
        let mut keys = Vec::new();
        let mut idx = 0u32;
        while let Some(k) = self.enum_key(hkey, idx)? {
            keys.push(k);
            idx += 1;
        }
        Ok(keys)
    }

    /// Audits remote host security posture via Remote Registry (`\pipe\winreg`).
    pub fn audit_security_settings(&mut self) -> Result<RemoteHostSecurityReport, CoreError> {
        let hklm = self.open_local_machine(KEY_READ)?;

        let read_dword = |client: &mut Self, subkey: &str, val_name: &str| -> Option<u32> {
            if let Ok(key) = client.open_key(&hklm, subkey, KEY_READ) {
                let res = match client.query_value(&key, val_name) {
                    Ok((reg_type::REG_DWORD, data)) if data.len() >= 4 => {
                        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
                    }
                    _ => None,
                };
                let _ = client.close_key(&key);
                res
            } else {
                None
            }
        };

        // 1. RunAsPPL (LSA Protection)
        let ppl_val = read_dword(self, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
        let lsa_protection = RegistryCheckResult {
            key: r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa".into(),
            value_name: "RunAsPPL".into(),
            raw_value: ppl_val,
            status: match ppl_val {
                Some(1) => "Enabled (Protected Process Light without UEFI lock)".into(),
                Some(2) => "Enabled (Protected Process Light with UEFI lock)".into(),
                Some(0) => "Disabled".into(),
                _ => "Not Configured / Disabled".into(),
            },
            vulnerable: ppl_val.unwrap_or(0) == 0,
            remediation: "Set RunAsPPL=1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa to prevent LSASS memory injection/dumping.".into(),
        };

        // 2. LsaCfgFlags (Credential Guard)
        let cg_val = read_dword(self, r"SYSTEM\CurrentControlSet\Control\Lsa", "LsaCfgFlags");
        let credential_guard = RegistryCheckResult {
            key: r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa".into(),
            value_name: "LsaCfgFlags".into(),
            raw_value: cg_val,
            status: match cg_val {
                Some(1) => "Credential Guard Enabled (Without UEFI Lock)".into(),
                Some(2) => "Credential Guard Enabled (With UEFI Lock)".into(),
                Some(0) => "Credential Guard Disabled".into(),
                _ => "Not Configured / Disabled".into(),
            },
            vulnerable: cg_val.unwrap_or(0) == 0,
            remediation: "Enable Credential Guard via GPO (Computer Config -> System -> Device Guard) or set LsaCfgFlags=1.".into(),
        };

        // 3. WDigest (UseLogonCredential)
        let wd_val = read_dword(
            self,
            r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
            "UseLogonCredential",
        );
        let wdigest_use_logon_credential = RegistryCheckResult {
            key: r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest".into(),
            value_name: "UseLogonCredential".into(),
            raw_value: wd_val,
            status: match wd_val {
                Some(1) => "Vulnerable (Cleartext credentials retained in LSASS)".into(),
                Some(0) => "Disabled (Cleartext credentials disabled)".into(),
                _ => "Default (Cleartext credentials disabled)".into(),
            },
            vulnerable: wd_val == Some(1),
            remediation: "Set UseLogonCredential=0 under WDigest to prevent plaintext password caching in memory.".into(),
        };

        // 4. EnableLUA (UAC)
        let lua_val = read_dword(
            self,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
        );
        let uac_enable_lua = RegistryCheckResult {
            key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System".into(),
            value_name: "EnableLUA".into(),
            raw_value: lua_val,
            status: match lua_val {
                Some(0) => "Disabled (User Account Control completely inactive)".into(),
                Some(1) => "Enabled".into(),
                _ => "Default (Enabled)".into(),
            },
            vulnerable: lua_val == Some(0),
            remediation: "Set EnableLUA=1 under Policies\\System to enforce UAC prompts.".into(),
        };

        // 5. LocalAccountTokenFilterPolicy (Remote UAC)
        let latf_val = read_dword(
            self,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "LocalAccountTokenFilterPolicy",
        );
        let local_account_token_filter = RegistryCheckResult {
            key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System".into(),
            value_name: "LocalAccountTokenFilterPolicy".into(),
            raw_value: latf_val,
            status: match latf_val {
                Some(1) => "Bypassed (Remote admin tokens not filtered - allows remote administrative access with local accounts)".into(),
                Some(0) => "Active (Remote admin tokens stripped)".into(),
                _ => "Default / Active (Remote admin tokens stripped)".into(),
            },
            vulnerable: latf_val == Some(1),
            remediation: "Set LocalAccountTokenFilterPolicy=0 to block remote administrative PTH access with non-RID-500 local accounts.".into(),
        };

        // 6. AlwaysInstallElevated
        let aie_val = read_dword(
            self,
            r"SOFTWARE\Policies\Microsoft\Windows\Installer",
            "AlwaysInstallElevated",
        );
        let always_install_elevated = RegistryCheckResult {
            key: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer".into(),
            value_name: "AlwaysInstallElevated".into(),
            raw_value: aie_val,
            status: match aie_val {
                Some(1) => "Vulnerable (Unprivileged users can install MSIs with SYSTEM privileges)".into(),
                _ => "Disabled / Safe".into(),
            },
            vulnerable: aie_val == Some(1),
            remediation: "Set AlwaysInstallElevated=0 (or remove policy) to prevent privilege escalation via malicious MSI installations.".into(),
        };

        // 7. LanmanServer requiresecuritysignature (SMB Signing)
        let smb_val = read_dword(
            self,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "requiresecuritysignature",
        );
        let smb_signing_required = RegistryCheckResult {
            key: r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters".into(),
            value_name: "requiresecuritysignature".into(),
            raw_value: smb_val,
            status: match smb_val {
                Some(1) => "Enforced (SMB signing required)".into(),
                _ => "Not Enforced (Vulnerable to NTLM Relay attacks)".into(),
            },
            vulnerable: smb_val != Some(1),
            remediation: "Set requiresecuritysignature=1 under LanmanServer\\Parameters to prevent NTLM Relay to SMB.".into(),
        };

        // 8. RDP Restricted Admin Mode (DisableRestrictedAdmin)
        let dra_val = read_dword(
            self,
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            "DisableRestrictedAdmin",
        );
        let rdp_restricted_admin = RegistryCheckResult {
            key: r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa".into(),
            value_name: "DisableRestrictedAdmin".into(),
            raw_value: dra_val,
            status: match dra_val {
                Some(0) => "Restricted Admin Mode Enabled (Pass-the-Hash / NTLM over RDP allowed)".into(),
                Some(1) => "Restricted Admin Mode Explicitly Disabled".into(),
                _ => "Default / Disabled (Restricted Admin not configured)".into(),
            },
            vulnerable: dra_val == Some(0),
            remediation: "Set DisableRestrictedAdmin=1 under Control\\Lsa to prevent Pass-the-Hash RDP access, or set to 0 to enable RDP PtH without plaintext credential leakage.".into(),
        };

        let _ = self.close_key(&hklm);

        Ok(RemoteHostSecurityReport {
            lsa_protection,
            credential_guard,
            wdigest_use_logon_credential,
            uac_enable_lua,
            local_account_token_filter,
            always_install_elevated,
            smb_signing_required,
            rdp_restricted_admin,
        })
    }

    /// Queries whether RDP Restricted Admin mode is enabled on the remote host via `[MS-RRP]`.
    /// Returns `Ok(true)` if `DisableRestrictedAdmin == 0` under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`.
    pub fn query_rdp_restricted_admin(&mut self) -> Result<bool, CoreError> {
        let hklm = self.open_local_machine(KEY_READ)?;
        let key = match self.open_key(&hklm, r"SYSTEM\CurrentControlSet\Control\Lsa", KEY_READ) {
            Ok(k) => k,
            Err(e) => {
                let _ = self.close_key(&hklm);
                return Err(e);
            }
        };
        let res = match self.query_value(&key, "DisableRestrictedAdmin") {
            Ok((reg_type::REG_DWORD, data)) if data.len() >= 4 => {
                let val = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                Ok(val == 0)
            }
            Ok(_) => Ok(false),
            Err(_) => Ok(false),
        };
        let _ = self.close_key(&key);
        let _ = self.close_key(&hklm);
        res
    }

    /// Queries `StrongCertificateBindingEnforcement` under
    /// `HKLM\SYSTEM\CurrentControlSet\Services\Kdc` via `[MS-RRP]`.
    /// Returns `Ok(Some(0))` (Disabled), `Ok(Some(1))` (Compatibility),
    /// `Ok(Some(2))` (Full Enforcement), or `Ok(None)` if unset.
    pub fn query_strong_cert_binding_enforcement(&mut self) -> Result<Option<u32>, CoreError> {
        let hklm = self.open_local_machine(KEY_READ)?;
        let key = match self.open_key(&hklm, r"SYSTEM\CurrentControlSet\Services\Kdc", KEY_READ) {
            Ok(k) => k,
            Err(e) => {
                let _ = self.close_key(&hklm);
                return Err(e);
            }
        };
        let res = match self.query_value(&key, "StrongCertificateBindingEnforcement") {
            Ok((reg_type::REG_DWORD, data)) if data.len() >= 4 => {
                Ok(Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]])))
            }
            Ok(_) | Err(_) => Ok(None),
        };
        let _ = self.close_key(&key);
        let _ = self.close_key(&hklm);
        res
    }

    /// Queries `SmbServerNameHardeningLevel` under
    /// `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` via `[MS-RRP]`.
    /// Returns `Ok(Some(0))` (Off), `Ok(Some(1))` (Accept if provided),
    /// `Ok(Some(2))` (Required), or `Ok(None)` if unset.
    pub fn query_smb_spn_hardening(&mut self) -> Result<Option<u32>, CoreError> {
        let hklm = self.open_local_machine(KEY_READ)?;
        let key = match self.open_key(
            &hklm,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            KEY_READ,
        ) {
            Ok(k) => k,
            Err(e) => {
                let _ = self.close_key(&hklm);
                return Err(e);
            }
        };
        let res = match self.query_value(&key, "SmbServerNameHardeningLevel") {
            Ok((reg_type::REG_DWORD, data)) if data.len() >= 4 => {
                Ok(Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]])))
            }
            Ok(_) | Err(_) => Ok(None),
        };
        let _ = self.close_key(&key);
        let _ = self.close_key(&hklm);
        res
    }

    /// Queries `WUServer` under `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate`
    /// via `[MS-RRP]` and returns `Ok(Some(url))` if configured (e.g., `http://...` vulnerable to WSUS relay).
    pub fn query_wsus_http_url(&mut self) -> Result<Option<String>, CoreError> {
        let hklm = self.open_local_machine(KEY_READ)?;
        let key = match self.open_key(
            &hklm,
            r"Software\Policies\Microsoft\Windows\WindowsUpdate",
            KEY_READ,
        ) {
            Ok(k) => k,
            Err(e) => {
                let _ = self.close_key(&hklm);
                return Err(e);
            }
        };
        let res = match self.query_value(&key, "WUServer") {
            Ok((reg_type::REG_SZ | reg_type::REG_EXPAND_SZ, data)) => {
                let u16s: Vec<u16> = data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                let s = String::from_utf16_lossy(&u16s);
                if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
            }
            Ok(_) | Err(_) => Ok(None),
        };
        let _ = self.close_key(&key);
        let _ = self.close_key(&hklm);
        res
    }

    /// Enables or disables RDP Restricted Admin mode on the remote host via `[MS-RRP]`.
    /// When `enable` is true, sets `DisableRestrictedAdmin = 0` (REG_DWORD) under
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`.
    /// When `enable` is false, sets `DisableRestrictedAdmin = 1` (REG_DWORD).
    pub fn set_rdp_restricted_admin(&mut self, enable: bool) -> Result<(), CoreError> {
        let hklm = self.open_local_machine(KEY_READ | KEY_WRITE)?;
        let key = match self.open_key(
            &hklm,
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(k) => k,
            Err(e) => {
                let _ = self.close_key(&hklm);
                return Err(e);
            }
        };
        let val: u32 = if enable { 0 } else { 1 };
        let data = val.to_le_bytes().to_vec();
        let res = self.set_value(&key, "DisableRestrictedAdmin", reg_type::REG_DWORD, &data);
        let _ = self.close_key(&key);
        let _ = self.close_key(&hklm);
        res
    }
}

/// Result of an individual registry security configuration audit check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryCheckResult {
    pub key: String,
    pub value_name: String,
    pub raw_value: Option<u32>,
    pub status: String,
    pub vulnerable: bool,
    pub remediation: String,
}

/// Consolidated remote host security audit report queried via `[MS-RRP]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHostSecurityReport {
    pub lsa_protection: RegistryCheckResult,
    pub credential_guard: RegistryCheckResult,
    pub wdigest_use_logon_credential: RegistryCheckResult,
    pub uac_enable_lua: RegistryCheckResult,
    pub local_account_token_filter: RegistryCheckResult,
    pub always_install_elevated: RegistryCheckResult,
    pub smb_signing_required: RegistryCheckResult,
    pub rdp_restricted_admin: RegistryCheckResult,
}

impl RemoteHostSecurityReport {
    pub fn all_checks(&self) -> Vec<&RegistryCheckResult> {
        vec![
            &self.lsa_protection,
            &self.credential_guard,
            &self.wdigest_use_logon_credential,
            &self.uac_enable_lua,
            &self.local_account_token_filter,
            &self.always_install_elevated,
            &self.smb_signing_required,
            &self.rdp_restricted_admin,
        ]
    }

    pub fn vulnerable_checks(&self) -> Vec<&RegistryCheckResult> {
        self.all_checks().into_iter().filter(|c| c.vulnerable).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use impacket_dcerpc::{pdu_type, RpcCommonHeader};
    use impacket_ndr::NdrSerialize;
    use std::collections::VecDeque;

    struct MockRrp {
        responses: VecDeque<Vec<u8>>,
    }
    impl MockRrp {
        fn new(stubs: Vec<Vec<u8>>) -> Self {
            let responses = stubs
                .into_iter()
                .map(|stub| {
                    let frag_len = (24 + stub.len()) as u16;
                    let hdr = RpcCommonHeader::new(pdu_type::RPC_RESPONSE, frag_len, 0, 1);
                    let mut w = NdrWriter::with_capacity(frag_len as usize);
                    hdr.ndr_serialize(&mut w);
                    w.write_u32(stub.len() as u32);
                    w.write_u16(0);
                    w.write_u16(0);
                    w.write_bytes(&stub);
                    w.into_bytes()
                })
                .collect();
            Self { responses }
        }
    }
    impl RpcTransport for MockRrp {
        fn transceive(&mut self, _r: &[u8]) -> Result<Vec<u8>, CoreError> {
            self.responses
                .pop_front()
                .ok_or_else(|| CoreError::ProtocolError("no more".into()))
        }
    }

    fn handle_resp(h: [u8; 20]) -> Vec<u8> {
        let mut w = NdrWriter::with_capacity(24);
        w.write_fixed_array(&h);
        w.write_u32(0); // ERROR_SUCCESS
        w.into_bytes()
    }
    fn error_resp() -> Vec<u8> {
        let mut w = NdrWriter::with_capacity(4);
        w.write_u32(0);
        w.into_bytes()
    }

    #[test]
    fn test_rrp_open_save_close_flow() {
        let hklm = [0x11u8; 20];
        let subkey = [0x22u8; 20];
        let mock = MockRrp::new(vec![
            handle_resp(hklm),   // OpenLocalMachine
            handle_resp(subkey), // BaseRegOpenKey
            error_resp(),        // BaseRegSaveKey
            error_resp(),        // BaseRegCloseKey (subkey)
            error_resp(),        // BaseRegCloseKey (hklm)
        ]);
        let mut c = RrpClient::new(mock);
        let hklm_h = c.open_local_machine(MAXIMUM_ALLOWED).unwrap();
        assert_eq!(hklm_h, hklm);
        let sub_h = c.open_key(&hklm_h, "SYSTEM", MAXIMUM_ALLOWED).unwrap();
        assert_eq!(sub_h, subkey);
        c.save_key(&sub_h, r"Temp\x.save").unwrap();
        c.close_key(&sub_h).unwrap();
        c.close_key(&hklm_h).unwrap();
    }

    #[test]
    fn test_open_key_stub_defers_buffer() {
        let stub = build_base_reg_open_key_stub(&[0u8; 20], "SAM", 0, MAXIMUM_ALLOWED);
        // handle(20) + Length(2)=6 + MaxLength(2)=8 + referent(4) + options(4) + sam(4) + buffer.
        assert_eq!(u16::from_le_bytes([stub[20], stub[21]]), 6); // "SAM" = 3 chars * 2
        assert_eq!(u16::from_le_bytes([stub[22], stub[23]]), 8); // incl NUL
    }

    #[test]
    fn test_rrp_crud_operations() {
        let hkey = [0x33u8; 20];
        let new_key = [0x44u8; 20];

        // 1. Create key response
        let mut create_resp = Vec::new();
        create_resp.extend_from_slice(&new_key);
        create_resp.extend_from_slice(&1u32.to_le_bytes()); // REG_CREATED_NEW_KEY
        create_resp.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS

        // 2. Query value response: REG_SZ "TestData"
        let mut query_resp = Vec::new();
        query_resp.extend_from_slice(&REFERENT_BASE.to_le_bytes());
        query_resp.extend_from_slice(&reg_type::REG_SZ.to_le_bytes());
        query_resp.extend_from_slice(&(REFERENT_BASE + 4).to_le_bytes());
        let val_bytes = encode_utf16le("TestData\0");
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes()); // max_count
        query_resp.extend_from_slice(&0u32.to_le_bytes()); // offset
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes()); // actual_count
        query_resp.extend_from_slice(&val_bytes);
        while query_resp.len() % 4 != 0 {
            query_resp.push(0);
        }
        query_resp.extend_from_slice(&(REFERENT_BASE + 8).to_le_bytes());
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&(REFERENT_BASE + 12).to_le_bytes());
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS

        let mock = MockRrp::new(vec![
            create_resp,  // create_key
            error_resp(), // set_value
            query_resp,   // query_value
            error_resp(), // delete_value
            error_resp(), // delete_key
        ]);

        let mut c = RrpClient::new(mock);
        let created = c.create_key(&hkey, "Software\\ImpacketTest", MAXIMUM_ALLOWED).unwrap();
        assert_eq!(created, new_key);

        c.set_value(&created, "TestVal", reg_type::REG_SZ, &val_bytes).unwrap();
        let (val_type, data) = c.query_value(&created, "TestVal").unwrap();
        assert_eq!(val_type, reg_type::REG_SZ);
        assert_eq!(data, val_bytes);

        c.delete_value(&created, "TestVal").unwrap();
        c.delete_key(&hkey, "Software\\ImpacketTest").unwrap();
    }

    #[test]
    fn test_reg_path_parsing_and_data_codecs() {
        // Path parsing
        let (hive, sub) = parse_reg_key_path(r"HKLM\SYSTEM\CurrentControlSet\Services").unwrap();
        assert_eq!(hive, RegHive::LocalMachine);
        assert_eq!(sub, r"SYSTEM\CurrentControlSet\Services");

        let (hive2, sub2) = parse_reg_key_path("HKEY_CURRENT_USER/Software/Test").unwrap();
        assert_eq!(hive2, RegHive::CurrentUser);
        assert_eq!(sub2, r"Software\Test");

        // Codecs: REG_SZ
        let enc_sz = encode_reg_data(reg_type::REG_SZ, "Hello").unwrap();
        assert_eq!(format_reg_data(reg_type::REG_SZ, &enc_sz), "Hello");

        // Codecs: REG_DWORD
        let enc_dw = encode_reg_data(reg_type::REG_DWORD, "1337").unwrap();
        assert_eq!(enc_dw, 1337u32.to_le_bytes());
        assert_eq!(format_reg_data(reg_type::REG_DWORD, &enc_dw), "0x539 (1337)");

        // Codecs: REG_BINARY
        let enc_bin = encode_reg_data(reg_type::REG_BINARY, "dead beef cafe").unwrap();
        assert_eq!(enc_bin, vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]);
        assert_eq!(format_reg_data(reg_type::REG_BINARY, &enc_bin), "deadbeefcafe");
    }

    fn dword_resp(val: u32) -> Vec<u8> {
        let mut query_resp = Vec::new();
        query_resp.extend_from_slice(&REFERENT_BASE.to_le_bytes());
        query_resp.extend_from_slice(&reg_type::REG_DWORD.to_le_bytes());
        query_resp.extend_from_slice(&(REFERENT_BASE + 4).to_le_bytes());
        let val_bytes = val.to_le_bytes();
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&0u32.to_le_bytes());
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&val_bytes);
        while query_resp.len() % 4 != 0 {
            query_resp.push(0);
        }
        query_resp.extend_from_slice(&(REFERENT_BASE + 8).to_le_bytes());
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&(REFERENT_BASE + 12).to_le_bytes());
        query_resp.extend_from_slice(&(val_bytes.len() as u32).to_le_bytes());
        query_resp.extend_from_slice(&0u32.to_le_bytes());
        query_resp
    }

    #[test]
    fn test_audit_security_settings() {
        let hklm = [0x11u8; 20];
        let sub = [0x22u8; 20];

        // Mock response sequence for 8 checks:
        // 1. OpenLocalMachine
        // 2. RunAsPPL: open_key -> query_value(1) -> close_key
        // 3. LsaCfgFlags: open_key -> query_value(0) -> close_key
        // 4. WDigest: open_key -> query_value(1) -> close_key
        // 5. EnableLUA: open_key -> query_value(1) -> close_key
        // 6. LocalAccountTokenFilter: open_key -> query_value(1) -> close_key
        // 7. AlwaysInstallElevated: open_key -> query_value(0) -> close_key
        // 8. LanmanServer requiresecuritysignature: open_key -> query_value(1) -> close_key
        // 9. DisableRestrictedAdmin: open_key -> query_value(0) -> close_key
        // 10. CloseKey(hklm)
        let mock = MockRrp::new(vec![
            handle_resp(hklm),
            // RunAsPPL (1 = safe)
            handle_resp(sub),
            dword_resp(1),
            error_resp(),
            // LsaCfgFlags (0 = vulnerable)
            handle_resp(sub),
            dword_resp(0),
            error_resp(),
            // WDigest (1 = vulnerable)
            handle_resp(sub),
            dword_resp(1),
            error_resp(),
            // EnableLUA (1 = safe)
            handle_resp(sub),
            dword_resp(1),
            error_resp(),
            // LocalAccountTokenFilterPolicy (1 = vulnerable)
            handle_resp(sub),
            dword_resp(1),
            error_resp(),
            // AlwaysInstallElevated (0 = safe)
            handle_resp(sub),
            dword_resp(0),
            error_resp(),
            // LanmanServer requiresecuritysignature (1 = safe)
            handle_resp(sub),
            dword_resp(1),
            error_resp(),
            // DisableRestrictedAdmin (0 = enabled/vulnerable)
            handle_resp(sub),
            dword_resp(0),
            error_resp(),
            // Close HKLM
            error_resp(),
        ]);

        let mut c = RrpClient::new(mock);
        let rep = c.audit_security_settings().unwrap();

        assert!(!rep.lsa_protection.vulnerable);
        assert!(rep.credential_guard.vulnerable);
        assert!(rep.wdigest_use_logon_credential.vulnerable);
        assert!(!rep.uac_enable_lua.vulnerable);
        assert!(rep.local_account_token_filter.vulnerable);
        assert!(!rep.always_install_elevated.vulnerable);
        assert!(!rep.smb_signing_required.vulnerable);
        assert!(rep.rdp_restricted_admin.vulnerable);

        let vulns = rep.vulnerable_checks();
        assert_eq!(vulns.len(), 4);
    }

    #[test]
    fn test_rdp_restricted_admin_query_and_set() {
        let hklm = [1u8; 20];
        let sub = [2u8; 20];

        // Mock for query: open_local_machine -> open_key -> query_value(0) -> close_key -> close_hklm
        let mock_query = MockRrp::new(vec![
            handle_resp(hklm),
            handle_resp(sub),
            dword_resp(0),
            error_resp(),
            error_resp(),
        ]);
        let mut client = RrpClient::new(mock_query);
        assert!(client.query_rdp_restricted_admin().unwrap());

        // Mock for set: open_local_machine -> open_key -> set_value -> close_key -> close_hklm
        let mock_set = MockRrp::new(vec![
            handle_resp(hklm),
            handle_resp(sub),
            error_resp(), // set_value returns error_resp with 0 (ERROR_SUCCESS)
            error_resp(),
            error_resp(),
        ]);
        let mut client2 = RrpClient::new(mock_set);
        assert!(client2.set_rdp_restricted_admin(true).is_ok());
    }
}
