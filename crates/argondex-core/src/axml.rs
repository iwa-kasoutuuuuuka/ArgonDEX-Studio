//! Android Binary XML (AXML) & Resource Table (resources.arsc) Parser.
//! High-performance Rust port of `js/axml_arsc_parser.js`.

use crate::error::{ArgonError, Result};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// Chunk Types
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

// Res_value dataType constants
const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
const TYPE_INT_COLOR_RGB8: u8 = 0x1d;
const TYPE_INT_COLOR_ARGB4: u8 = 0x1e;
const TYPE_INT_COLOR_RGB4: u8 = 0x1f;

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

pub fn lookup_android_system_attr(res_id: u32) -> Option<&'static str> {
    match res_id {
        0x01010000 => Some("theme"),
        0x01010001 => Some("label"),
        0x01010002 => Some("icon"),
        0x01010003 => Some("name"),
        0x01010006 => Some("permission"),
        0x01010007 => Some("readPermission"),
        0x01010008 => Some("writePermission"),
        0x0101000e => Some("enabled"),
        0x0101000f => Some("debuggable"),
        0x01010010 => Some("exported"),
        0x01010011 => Some("process"),
        0x01010012 => Some("taskAffinity"),
        0x01010013 => Some("multiprocess"),
        0x01010018 => Some("authorities"),
        0x0101001b => Some("grantUriPermissions"),
        0x0101001c => Some("priority"),
        0x0101001d => Some("launchMode"),
        0x0101001e => Some("screenOrientation"),
        0x0101001f => Some("configChanges"),
        0x01010020 => Some("description"),
        0x01010025 => Some("mimeType"),
        0x01010026 => Some("scheme"),
        0x01010027 => Some("host"),
        0x01010028 => Some("port"),
        0x01010029 => Some("path"),
        0x0101002a => Some("pathPrefix"),
        0x0101002b => Some("pathPattern"),
        0x01010063 | 0x010100d0 => Some("id"),
        0x010100d4 => Some("background"),
        0x010100d5 => Some("padding"),
        0x010100f4 => Some("layout_width"),
        0x010100f5 => Some("layout_height"),
        0x010100c4 => Some("orientation"),
        0x0101014f => Some("text"),
        0x0101020c => Some("minSdkVersion"),
        0x0101021b => Some("versionCode"),
        0x0101021c => Some("versionName"),
        0x01010270 => Some("targetSdkVersion"),
        0x01010271 => Some("maxSdkVersion"),
        0x01010280 => Some("allowBackup"),
        0x01010281 => Some("killAfterRestore"),
        0x0101028f => Some("largeHeap"),
        0x010102b7 => Some("installLocation"),
        0x010102c5 => Some("hardwareAccelerated"),
        0x010103a6 => Some("supportsRtl"),
        0x010103f2 => Some("fullBackupContent"),
        0x010104ce => Some("extractNativeLibs"),
        0x010104ec => Some("networkSecurityConfig"),
        0x010104f0 => Some("roundIcon"),
        0x0101050c => Some("usesCleartextTraffic"),
        0x01010540 => Some("appComponentFactory"),
        0x01010572 => Some("compileSdkVersion"),
        0x01010573 => Some("compileSdkVersionCodename"),
        0x01010607 => Some("dataExtractionRules"),
        _ => None,
    }
}

pub fn lookup_permission_meta(name: &str) -> (&'static str, &'static str) {
    match name {
        "android.permission.INTERNET" => ("normal", "Full network socket access (HTTP/HTTPS/TCP/UDP)."),
        "android.permission.ACCESS_NETWORK_STATE" => ("normal", "View network connectivity status."),
        "android.permission.READ_EXTERNAL_STORAGE" => ("dangerous", "Read shared external storage files."),
        "android.permission.WRITE_EXTERNAL_STORAGE" => ("dangerous", "Modify or delete files on shared external storage."),
        "android.permission.MANAGE_EXTERNAL_STORAGE" => ("dangerous", "Broad access to all files on external storage."),
        "android.permission.CAMERA" => ("dangerous", "Capture photos and video from hardware camera."),
        "android.permission.RECORD_AUDIO" => ("dangerous", "Record microphone audio stream."),
        "android.permission.ACCESS_FINE_LOCATION" => ("dangerous", "Access precise GPS and network location."),
        "android.permission.ACCESS_COARSE_LOCATION" => ("dangerous", "Access approximate cell/Wi-Fi location."),
        "android.permission.ACCESS_BACKGROUND_LOCATION" => ("dangerous", "Track device location while app is in background."),
        "android.permission.READ_CONTACTS" => ("dangerous", "Read user address book and contact records."),
        "android.permission.WRITE_CONTACTS" => ("dangerous", "Modify user address book contacts."),
        "android.permission.READ_SMS" => ("dangerous", "Read SMS/MMS messages (often used for OTP interception)."),
        "android.permission.SEND_SMS" => ("dangerous", "Send SMS messages directly (potential toll fraud risk)."),
        "android.permission.RECEIVE_SMS" => ("dangerous", "Monitor incoming SMS messages."),
        "android.permission.READ_PHONE_STATE" => ("dangerous", "Read cellular network info, phone state, and call status."),
        "android.permission.CALL_PHONE" => ("dangerous", "Initiate phone calls without dialer UI confirmation."),
        "android.permission.READ_CALL_LOG" => ("dangerous", "Read user incoming/outgoing call history."),
        "android.permission.SYSTEM_ALERT_WINDOW" => ("dangerous", "Draw overlays on top of other apps (tapjacking / overlay risk)."),
        "android.permission.REQUEST_INSTALL_PACKAGES" => ("dangerous", "Prompt installation of arbitrary secondary APK packages."),
        "android.permission.BIND_ACCESSIBILITY_SERVICE" => ("signature|privileged", "Observe screen contents and perform automated UI actions."),
        "android.permission.USE_BIOMETRIC" => ("normal", "Use hardware biometric authentication prompt."),
        "android.permission.USE_FINGERPRINT" => ("normal", "Use fingerprint hardware for authentication."),
        "android.permission.RECEIVE_BOOT_COMPLETED" => ("normal", "Start background components automatically after device boot."),
        _ => {
            if name.contains("WRITE") || name.contains("READ") || name.contains("LOCATION") {
                ("dangerous", "Application or platform permission.")
            } else {
                ("normal", "Application or platform permission.")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct StringPool {
    pub strings: Vec<String>,
    pub chunk_size: usize,
    pub is_utf8: bool,
    pub style_count: u32,
}

fn decode_utf16le(slice: &[u8]) -> String {
    let units = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

pub fn parse_string_pool(bytes: &[u8], chunk_offset: usize) -> Result<StringPool> {
    if chunk_offset + 28 > bytes.len() {
        return Err(ArgonError::UnexpectedEof {
            offset: chunk_offset,
            needed: 28,
            len: bytes.len(),
        });
    }
    let chunk_type = read_u16_le(bytes, chunk_offset);
    let header_size = read_u16_le(bytes, chunk_offset + 2) as usize;
    let chunk_size = read_u32_le(bytes, chunk_offset + 4) as usize;
    if chunk_type != RES_STRING_POOL_TYPE {
        return Err(ArgonError::InvalidFormat(format!(
            "Expected RES_STRING_POOL_TYPE (0x0001), got 0x{:04x}",
            chunk_type
        )));
    }
    let string_count = read_u32_le(bytes, chunk_offset + 8) as usize;
    let style_count = read_u32_le(bytes, chunk_offset + 12);
    let flags = read_u32_le(bytes, chunk_offset + 16);
    let strings_start = read_u32_le(bytes, chunk_offset + 20) as usize;
    let is_utf8 = (flags & (1 << 8)) != 0;

    let offsets_base = chunk_offset.saturating_add(header_size);
    let pool_base = chunk_offset.saturating_add(strings_start);
    let chunk_end = chunk_offset.saturating_add(chunk_size).min(bytes.len());

    // Cap pre-allocation against corrupted string_count
    let max_possible = chunk_end.saturating_sub(offsets_base) / 4;
    let actual_count = string_count.min(max_possible);
    let mut strings = Vec::with_capacity(actual_count);

    for i in 0..actual_count {
        let off_pos = offsets_base + i * 4;
        if off_pos + 4 > bytes.len() {
            strings.push(String::new());
            continue;
        }
        let rel_offset = read_u32_le(bytes, off_pos) as usize;
        let mut pos = pool_base.saturating_add(rel_offset);
        if pos >= chunk_end {
            strings.push(String::new());
            continue;
        }

        if is_utf8 {
            let mut char_len = bytes[pos] as usize;
            pos += 1;
            if (char_len & 0x80) != 0 && pos < chunk_end {
                char_len = ((char_len & 0x7f) << 8) | (bytes[pos] as usize);
                pos += 1;
            }
            let _ = char_len;
            if pos >= chunk_end {
                strings.push(String::new());
                continue;
            }
            let mut byte_len = bytes[pos] as usize;
            pos += 1;
            if (byte_len & 0x80) != 0 && pos < chunk_end {
                byte_len = ((byte_len & 0x7f) << 8) | (bytes[pos] as usize);
                pos += 1;
            }
            let end = pos.saturating_add(byte_len).min(chunk_end);
            strings.push(String::from_utf8_lossy(&bytes[pos..end]).into_owned());
        } else {
            if pos + 2 > chunk_end {
                strings.push(String::new());
                continue;
            }
            let mut u16_len = read_u16_le(bytes, pos) as usize;
            pos += 2;
            if (u16_len & 0x8000) != 0 && pos + 2 <= chunk_end {
                u16_len = ((u16_len & 0x7fff) << 16) | (read_u16_le(bytes, pos) as usize);
                pos += 2;
            }
            let byte_len = u16_len.saturating_mul(2);
            let end = pos.saturating_add(byte_len).min(chunk_end);
            strings.push(decode_utf16le(&bytes[pos..end]));
        }
    }

    Ok(StringPool {
        strings,
        chunk_size,
        is_utf8,
        style_count,
    })
}

const DIMENSION_UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
const FRACTION_UNITS: [&str; 2] = ["%", "%p"];
const RADIX_MULTS: [f64; 4] = [
    1.0 / ((1u32 << 23) as f64),
    1.0 / ((1u32 << 15) as f64),
    1.0 / ((1u32 << 7) as f64),
    1.0,
];

fn decode_complex_unit(data: u32, is_fraction: bool) -> String {
    let unit = (data & 0x0f) as usize;
    let radix = ((data >> 4) & 0x03) as usize;
    let mantissa = (data >> 8) & 0x00ff_ffff;
    let signed_mantissa = if (mantissa & 0x0080_0000) != 0 {
        (mantissa as i32) - 0x0100_0000
    } else {
        mantissa as i32
    };
    let val = (signed_mantissa as f64) * RADIX_MULTS[radix];
    let rounded = (val * 100.0).round() / 100.0;
    let unit_str = if is_fraction {
        FRACTION_UNITS.get(unit).copied().unwrap_or("%")
    } else {
        DIMENSION_UNITS.get(unit).copied().unwrap_or("px")
    };
    format!("{}{}", rounded, unit_str)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcePackageMeta {
    pub id: u32,
    pub name: String,
    pub type_count: usize,
    pub key_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceEntry {
    pub id: u32,
    pub id_hex: String,
    pub package_name: String,
    #[serde(rename = "type")]
    pub res_type: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceTable {
    pub packages: Vec<ResourcePackageMeta>,
    pub global_string_count: usize,
    pub entries: Vec<ResourceEntry>,
    #[serde(skip)]
    pub by_id: FxHashMap<u32, usize>,
}

impl ResourceTable {
    pub fn get_by_id(&self, id: u32) -> Option<&ResourceEntry> {
        self.by_id.get(&id).and_then(|&idx| self.entries.get(idx))
    }
}

pub fn format_typed_value(
    data_type: u8,
    data: u32,
    string_pool: &[String],
    resource_table: Option<&ResourceTable>,
    attr_name: &str,
) -> Option<String> {
    match data_type {
        TYPE_NULL => {
            if data == 0 {
                None
            } else {
                Some("@empty".to_string())
            }
        }
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => {
            if data == 0 {
                return Some("@null".to_string());
            }
            if let Some(rt) = resource_table {
                if let Some(entry) = rt.get_by_id(data) {
                    return Some(format!("@{}/{}", entry.res_type, entry.name));
                }
            }
            Some(format!("@0x{:08x}", data))
        }
        TYPE_ATTRIBUTE => {
            if let Some(rt) = resource_table {
                if let Some(entry) = rt.get_by_id(data) {
                    return Some(format!("?{}/{}", entry.res_type, entry.name));
                }
            }
            Some(format!("?0x{:08x}", data))
        }
        TYPE_STRING => {
            let idx = data as usize;
            if idx < string_pool.len() {
                Some(string_pool[idx].clone())
            } else {
                Some(format!("string#{}", data))
            }
        }
        TYPE_FLOAT => {
            let f = f32::from_bits(data) as f64;
            let rounded = (f * 10000.0).round() / 10000.0;
            Some(format!("{}", rounded))
        }
        TYPE_DIMENSION => Some(decode_complex_unit(data, false)),
        TYPE_FRACTION => Some(decode_complex_unit(data, true)),
        TYPE_INT_DEC => {
            let signed = data as i32;
            if attr_name == "screenOrientation" {
                let mapped = match signed {
                    -1 => Some("unspecified"),
                    0 => Some("landscape"),
                    1 => Some("portrait"),
                    2 => Some("user"),
                    3 => Some("behind"),
                    4 => Some("sensor"),
                    _ => None,
                };
                if let Some(m) = mapped {
                    return Some(m.to_string());
                }
            }
            if attr_name == "launchMode" {
                let mapped = match signed {
                    0 => Some("standard"),
                    1 => Some("singleTop"),
                    2 => Some("singleTask"),
                    3 => Some("singleInstance"),
                    4 => Some("singleInstancePerTask"),
                    _ => None,
                };
                if let Some(m) = mapped {
                    return Some(m.to_string());
                }
            }
            Some(signed.to_string())
        }
        TYPE_INT_HEX => Some(format!("0x{:x}", data)),
        TYPE_INT_BOOLEAN => Some(if data != 0 { "true" } else { "false" }.to_string()),
        TYPE_INT_COLOR_ARGB8 => Some(format!("#{:08x}", data)),
        TYPE_INT_COLOR_RGB8 => Some(format!("#{:06x}", data & 0x00ff_ffff)),
        TYPE_INT_COLOR_ARGB4 => Some(format!("#{:04x}", data & 0xffff)),
        TYPE_INT_COLOR_RGB4 => Some(format!("#{:03x}", data & 0xfff)),
        _ => Some(format!("0x{:x}", data)),
    }
}

pub fn parse_resources_arsc(bytes: &[u8]) -> Result<ResourceTable> {
    if bytes.len() < 12 {
        return Err(ArgonError::InvalidFormat("resources.arsc too small".into()));
    }
    let root_type = read_u16_le(bytes, 0);
    let root_header_size = read_u16_le(bytes, 2) as usize;
    let root_chunk_size = read_u32_le(bytes, 4) as usize;
    if root_type != RES_TABLE_TYPE {
        return Err(ArgonError::InvalidFormat(format!(
            "Invalid resources.arsc header: expected 0x0002, got 0x{:04x}",
            root_type
        )));
    }

    let mut offset = root_header_size;
    let mut global_strings: Vec<String> = Vec::new();
    let mut entries: Vec<ResourceEntry> = Vec::new();
    let mut by_id: FxHashMap<u32, usize> = FxHashMap::default();
    let mut packages: Vec<ResourcePackageMeta> = Vec::new();

    while offset + 8 <= bytes.len() && offset < root_chunk_size {
        let c_type = read_u16_le(bytes, offset);
        let c_header_size = read_u16_le(bytes, offset + 2) as usize;
        let c_size = read_u32_le(bytes, offset + 4) as usize;
        // Zero-size / malformed chunk infinite loop guard
        if c_size < 8 || offset.saturating_add(c_size) > bytes.len() {
            break;
        }

        if c_type == RES_STRING_POOL_TYPE {
            if let Ok(pool) = parse_string_pool(bytes, offset) {
                global_strings = pool.strings;
            }
        } else if c_type == RES_TABLE_PACKAGE_TYPE && offset + 280 <= bytes.len() {
            let pkg_id = read_u32_le(bytes, offset + 8);
            let mut pkg_name = decode_utf16le(&bytes[offset + 12..offset + 268]);
            if let Some(null_idx) = pkg_name.find('\0') {
                pkg_name.truncate(null_idx);
            }
            let type_strings_offset = read_u32_le(bytes, offset + 268) as usize;
            let key_strings_offset = read_u32_le(bytes, offset + 276) as usize;

            let type_strings = if type_strings_offset > 0 && offset + type_strings_offset < bytes.len() {
                parse_string_pool(bytes, offset + type_strings_offset)
                    .map(|p| p.strings)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let key_strings = if key_strings_offset > 0 && offset + key_strings_offset < bytes.len() {
                parse_string_pool(bytes, offset + key_strings_offset)
                    .map(|p| p.strings)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            packages.push(ResourcePackageMeta {
                id: pkg_id,
                name: pkg_name.clone(),
                type_count: type_strings.len(),
                key_count: key_strings.len(),
            });

            let mut sub_pos = offset.saturating_add(c_header_size);
            let pkg_end = bytes.len().min(offset.saturating_add(c_size));

            while sub_pos + 8 <= pkg_end {
                let s_type = read_u16_le(bytes, sub_pos);
                let s_header_size = read_u16_le(bytes, sub_pos + 2) as usize;
                let s_size = read_u32_le(bytes, sub_pos + 4) as usize;
                if s_size < 8 || sub_pos.saturating_add(s_size) > pkg_end {
                    break;
                }

                if s_type == RES_TABLE_TYPE_TYPE && sub_pos + 20 <= pkg_end {
                    let type_id = bytes[sub_pos + 8] as u32;
                    let res_flags = bytes[sub_pos + 9];
                    let entry_count = read_u32_le(bytes, sub_pos + 12) as usize;
                    let entries_start = read_u32_le(bytes, sub_pos + 16) as usize;
                    let type_name = type_id
                        .checked_sub(1)
                        .and_then(|i| type_strings.get(i as usize))
                        .cloned()
                        .unwrap_or_else(|| format!("type_{}", type_id));
                    let is_sparse = (res_flags & 0x01) != 0;

                    let offsets_start = sub_pos.saturating_add(s_header_size);
                    let data_start = sub_pos.saturating_add(entries_start);

                    let mut parse_entry_at = |e_idx: u32, entry_offset: usize| {
                        let e_pos = data_start.saturating_add(entry_offset);
                        if e_pos + 8 > pkg_end {
                            return;
                        }
                        let e_size = read_u16_le(bytes, e_pos) as usize;
                        let e_flags = read_u16_le(bytes, e_pos + 2);
                        let key_idx = read_u32_le(bytes, e_pos + 4) as usize;
                        let key_name = key_strings
                            .get(key_idx)
                            .cloned()
                            .unwrap_or_else(|| format!("res_{}", e_idx));
                        let res_id = ((pkg_id & 0xff) << 24)
                            | ((type_id & 0xff) << 16)
                            | (e_idx & 0xffff);
                        let id_hex = format!("0x{:08x}", res_id);

                        let val_str = if (e_flags & 0x0001) == 0 && e_pos + e_size + 8 <= pkg_end {
                            let v_type = bytes[e_pos + e_size + 3];
                            let v_data = read_u32_le(bytes, e_pos + e_size + 4);
                            format_typed_value(v_type, v_data, &global_strings, None, "")
                                .unwrap_or_default()
                        } else {
                            "(complex/bag)".to_string()
                        };

                        if let std::collections::hash_map::Entry::Vacant(e) = by_id.entry(res_id) {
                            let idx = entries.len();
                            e.insert(idx);
                            entries.push(ResourceEntry {
                                id: res_id,
                                id_hex,
                                package_name: pkg_name.clone(),
                                res_type: type_name.clone(),
                                name: key_name,
                                value: val_str,
                            });
                        }
                    };

                    if !is_sparse {
                        for e_idx in 0..entry_count {
                            let off_pos = offsets_start.saturating_add(e_idx * 4);
                            if off_pos + 4 > pkg_end {
                                break;
                            }
                            let entry_offset = read_u32_le(bytes, off_pos);
                            if entry_offset == 0xffff_ffff {
                                continue;
                            }
                            parse_entry_at(e_idx as u32, entry_offset as usize);
                        }
                    } else {
                        // Android 12+ Sparse ResTable_type: array of (u16 idx, u16 offset_div4)
                        for s_idx in 0..entry_count {
                            let off_pos = offsets_start.saturating_add(s_idx * 4);
                            if off_pos + 4 > pkg_end {
                                break;
                            }
                            let e_idx = read_u16_le(bytes, off_pos) as u32;
                            let offset_div4 = read_u16_le(bytes, off_pos + 2) as usize;
                            parse_entry_at(e_idx, offset_div4 * 4);
                        }
                    }
                }
                sub_pos += s_size;
            }
        }
        offset += c_size;
    }

    Ok(ResourceTable {
        packages,
        global_string_count: global_strings.len(),
        entries,
        by_id,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxmlAttribute {
    pub name: String,
    pub raw_name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_data: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxmlNode {
    pub tag: String,
    pub raw_tag: String,
    pub line_number: u32,
    pub attributes: Vec<AxmlAttribute>,
    pub attr_map: BTreeMap<String, String>,
    pub children: Vec<AxmlNode>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedAxml {
    pub is_binary: bool,
    pub xml: String,
    pub root: Option<AxmlNode>,
    pub string_pool: Vec<String>,
    pub resource_ids: Vec<u32>,
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_node(node: &AxmlNode, depth: usize, lines: &mut Vec<String>) {
    let indent = "    ".repeat(depth);
    let attrs: Vec<String> = node
        .attributes
        .iter()
        .map(|a| format!("{}=\"{}\"", a.name, escape_xml(&a.value)))
        .collect();
    let mut open_tag = format!("{}<{}", indent, node.tag);
    if attrs.len() == 1 {
        open_tag.push(' ');
        open_tag.push_str(&attrs[0]);
    } else if attrs.len() > 1 {
        for a in &attrs {
            open_tag.push('\n');
            open_tag.push_str(&indent);
            open_tag.push_str("    ");
            open_tag.push_str(a);
        }
    }

    if node.children.is_empty() && node.text.is_empty() {
        lines.push(format!("{} />", open_tag));
    } else if node.children.is_empty() {
        lines.push(format!("{}>{}</{}>", open_tag, escape_xml(&node.text), node.tag));
    } else {
        lines.push(format!("{}>", open_tag));
        for child in &node.children {
            render_node(child, depth + 1, lines);
        }
        lines.push(format!("{}</{}>", indent, node.tag));
    }
}

pub fn parse_axml(bytes: &[u8], resource_table: Option<&ResourceTable>) -> Result<ParsedAxml> {
    if bytes.len() >= 5 && bytes[0] == b'<' {
        return Ok(ParsedAxml {
            is_binary: false,
            xml: String::from_utf8_lossy(bytes).into_owned(),
            root: None,
            string_pool: Vec::new(),
            resource_ids: Vec::new(),
        });
    }
    if bytes.len() < 8 {
        return Err(ArgonError::InvalidFormat("AXML file too small".into()));
    }
    let file_type = read_u16_le(bytes, 0);
    let file_header_size = read_u16_le(bytes, 2) as usize;
    let file_size = read_u32_le(bytes, 4) as usize;
    if file_type != RES_XML_TYPE {
        return Err(ArgonError::InvalidFormat(format!(
            "Invalid AXML header: expected 0x0003, got 0x{:04x}",
            file_type
        )));
    }

    let mut offset = file_header_size;
    let mut string_pool: Vec<String> = Vec::new();
    let mut resource_ids: Vec<u32> = Vec::new();
    let mut ns_prefix_by_uri: FxHashMap<String, String> = FxHashMap::default();
    let mut pending_namespaces: Vec<(String, String)> = Vec::new();

    let mut stack: Vec<AxmlNode> = vec![AxmlNode {
        tag: String::new(),
        raw_tag: String::new(),
        line_number: 0,
        attributes: Vec::new(),
        attr_map: BTreeMap::new(),
        children: Vec::new(),
        text: String::new(),
    }];

    fn get_str(pool: &[String], idx: u32) -> Option<&str> {
        if idx == 0xffff_ffff {
            None
        } else {
            pool.get(idx as usize).map(|s| s.as_str())
        }
    }

    while offset + 8 <= bytes.len() && offset < file_size {
        let c_type = read_u16_le(bytes, offset);
        let c_header_size = read_u16_le(bytes, offset + 2) as usize;
        let c_size = read_u32_le(bytes, offset + 4) as usize;
        // Zero-size / malformed chunk infinite loop guard
        if c_size < 8 || offset.saturating_add(c_size) > bytes.len() {
            break;
        }

        if c_type == RES_STRING_POOL_TYPE {
            if let Ok(pool) = parse_string_pool(bytes, offset) {
                string_pool = pool.strings;
            }
        } else if c_type == RES_XML_RESOURCE_MAP_TYPE {
            if c_size >= c_header_size {
                let count = (c_size - c_header_size) / 4;
                for i in 0..count {
                    let p = offset + c_header_size + i * 4;
                    if p + 4 <= bytes.len() {
                        resource_ids.push(read_u32_le(bytes, p));
                    }
                }
            }
        } else if c_type == RES_XML_START_NAMESPACE_TYPE && offset + 24 <= bytes.len() {
            let prefix_idx = read_u32_le(bytes, offset + 16);
            let uri_idx = read_u32_le(bytes, offset + 20);
            let prefix = get_str(&string_pool, prefix_idx)
                .filter(|s| !s.is_empty())
                .unwrap_or("android")
                .to_string();
            let uri = get_str(&string_pool, uri_idx)
                .filter(|s| !s.is_empty())
                .unwrap_or("http://schemas.android.com/apk/res/android")
                .to_string();
            ns_prefix_by_uri.insert(uri.clone(), prefix.clone());
            pending_namespaces.push((prefix, uri));
        } else if c_type == RES_XML_START_ELEMENT_TYPE && offset + 30 <= bytes.len() {
            let line_number = read_u32_le(bytes, offset + 8);
            let ns_idx = read_u32_le(bytes, offset + 16);
            let name_idx = read_u32_le(bytes, offset + 20);
            let attr_start = read_u16_le(bytes, offset + 24) as usize;
            let attr_size = read_u16_le(bytes, offset + 26) as usize;
            let attr_count = read_u16_le(bytes, offset + 28) as usize;

            let tag_name = get_str(&string_pool, name_idx)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            let tag_prefix = get_str(&string_pool, ns_idx)
                .and_then(|u| ns_prefix_by_uri.get(u))
                .cloned();
            let q_tag_name = match tag_prefix {
                Some(p) => format!("{}:{}", p, tag_name),
                None => tag_name.clone(),
            };

            let mut attributes = Vec::with_capacity(pending_namespaces.len() + attr_count);
            let mut attr_map = BTreeMap::new();

            for (prefix, uri) in pending_namespaces.drain(..) {
                attributes.push(AxmlAttribute {
                    name: format!("xmlns:{}", prefix),
                    raw_name: prefix,
                    value: uri,
                    data_type: None,
                    raw_data: None,
                });
            }

            let step = if attr_size == 0 { 20 } else { attr_size };
            let mut attr_pos = offset.saturating_add(c_header_size).saturating_add(attr_start);
            let chunk_end = offset + c_size;

            for _ in 0..attr_count {
                if attr_pos + 20 > chunk_end {
                    break;
                }
                let a_ns_idx = read_u32_le(bytes, attr_pos);
                let a_name_idx = read_u32_le(bytes, attr_pos + 4);
                let a_raw_val_idx = read_u32_le(bytes, attr_pos + 8);
                let a_data_type = bytes[attr_pos + 15];
                let a_data = read_u32_le(bytes, attr_pos + 16);

                let mut raw_name = get_str(&string_pool, a_name_idx).unwrap_or("").to_string();
                if raw_name.is_empty() && (a_name_idx as usize) < resource_ids.len() {
                    let res_id = resource_ids[a_name_idx as usize];
                    if let Some(sys) = lookup_android_system_attr(res_id) {
                        raw_name = sys.to_string();
                    } else if let Some(entry) = resource_table.and_then(|rt| rt.get_by_id(res_id)) {
                        raw_name = entry.name.clone();
                    } else {
                        raw_name = format!("attr_0x{:x}", res_id);
                    }
                }
                if raw_name.is_empty() {
                    raw_name = format!("attr_{}", a_name_idx);
                }

                let mut prefix = get_str(&string_pool, a_ns_idx)
                    .and_then(|u| ns_prefix_by_uri.get(u))
                    .cloned();
                if prefix.is_none()
                    && (a_name_idx as usize) < resource_ids.len()
                    && (resource_ids[a_name_idx as usize] >> 24) == 0x01
                {
                    prefix = Some("android".to_string());
                }
                let q_name = match prefix {
                    Some(p) => format!("{}:{}", p, raw_name),
                    None => raw_name.clone(),
                };

                let mut val = format_typed_value(
                    a_data_type,
                    a_data,
                    &string_pool,
                    resource_table,
                    &raw_name,
                );
                if (a_data_type == TYPE_STRING || val.is_none()) && a_raw_val_idx != 0xffff_ffff {
                    if let Some(s) = get_str(&string_pool, a_raw_val_idx) {
                        val = Some(s.to_string());
                    }
                }
                let val_str = val.unwrap_or_default();

                attr_map.insert(q_name.clone(), val_str.clone());
                attr_map.insert(raw_name.clone(), val_str.clone());
                attributes.push(AxmlAttribute {
                    name: q_name,
                    raw_name,
                    value: val_str,
                    data_type: Some(a_data_type),
                    raw_data: Some(a_data),
                });

                attr_pos = attr_pos.saturating_add(step);
            }

            stack.push(AxmlNode {
                tag: q_tag_name,
                raw_tag: tag_name,
                line_number,
                attributes,
                attr_map,
                children: Vec::new(),
                text: String::new(),
            });
        } else if c_type == RES_XML_END_ELEMENT_TYPE {
            if stack.len() > 1 {
                let finished = stack.pop().unwrap();
                stack.last_mut().unwrap().children.push(finished);
            }
        } else if c_type == RES_XML_CDATA_TYPE && offset + 20 <= bytes.len() {
            let data_idx = read_u32_le(bytes, offset + 16);
            if let Some(text) = get_str(&string_pool, data_idx) {
                if stack.len() > 1 {
                    stack.last_mut().unwrap().text.push_str(text);
                }
            }
        }

        offset += c_size;
    }

    // Flush any unclosed elements cleanly
    while stack.len() > 1 {
        let finished = stack.pop().unwrap();
        stack.last_mut().unwrap().children.push(finished);
    }

    let root_node = stack.pop().and_then(|mut holder| {
        if holder.children.is_empty() {
            None
        } else {
            Some(holder.children.remove(0))
        }
    });

    let mut lines = vec!["<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_string()];
    if let Some(ref root) = root_node {
        render_node(root, 0, &mut lines);
    }

    Ok(ParsedAxml {
        is_binary: true,
        xml: lines.join("\n"),
        root: root_node,
        string_pool,
        resource_ids,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionInfo {
    pub name: String,
    pub level: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentDataSpec {
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentFilterInfo {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data: Vec<IntentDataSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentInfo {
    pub name: String,
    pub short_name: String,
    pub exported: bool,
    pub explicit_exported: bool,
    pub permission: Option<String>,
    pub enabled: bool,
    pub intent_filters: Vec<IntentFilterInfo>,
    pub is_main_launcher: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorities: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_uri_permissions: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepLinkInfo {
    pub component: String,
    pub component_type: String,
    pub uri: String,
    pub browsable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestInfo {
    pub package_name: String,
    pub version_code: String,
    pub version_name: String,
    pub min_sdk_version: String,
    pub target_sdk_version: String,
    pub compile_sdk_version: String,
    pub app_label: String,
    pub app_icon: String,
    pub application_class: Option<String>,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub uses_cleartext_traffic: bool,
    pub network_security_config: Option<String>,
    pub extract_native_libs: bool,
    pub permissions: Vec<PermissionInfo>,
    pub activities: Vec<ComponentInfo>,
    pub services: Vec<ComponentInfo>,
    pub receivers: Vec<ComponentInfo>,
    pub providers: Vec<ComponentInfo>,
    pub deep_links: Vec<DeepLinkInfo>,
}

pub fn analyze_manifest(parsed: &ParsedAxml) -> ManifestInfo {
    let Some(root) = parsed.root.as_ref() else {
        return ManifestInfo {
            package_name: "unknown.package".into(),
            version_code: "1".into(),
            version_name: "1.0".into(),
            min_sdk_version: "21".into(),
            target_sdk_version: "34".into(),
            compile_sdk_version: "34".into(),
            app_label: "unknown.package".into(),
            app_icon: String::new(),
            application_class: None,
            debuggable: false,
            allow_backup: true,
            uses_cleartext_traffic: false,
            network_security_config: None,
            extract_native_libs: true,
            permissions: Vec::new(),
            activities: Vec::new(),
            services: Vec::new(),
            receivers: Vec::new(),
            providers: Vec::new(),
            deep_links: Vec::new(),
        };
    };

    let pkg = root
        .attr_map
        .get("package")
        .cloned()
        .unwrap_or_else(|| "unknown.package".into());
    let version_code = root
        .attr_map
        .get("versionCode")
        .cloned()
        .unwrap_or_else(|| "1".into());
    let version_name = root
        .attr_map
        .get("versionName")
        .cloned()
        .unwrap_or_else(|| "1.0".into());
    let compile_sdk_version = root
        .attr_map
        .get("compileSdkVersion")
        .cloned()
        .unwrap_or_else(|| "34".into());

    let mut min_sdk_version = "21".to_string();
    let mut target_sdk_version = "34".to_string();
    let mut permissions = Vec::new();
    let mut activities = Vec::new();
    let mut services = Vec::new();
    let mut receivers = Vec::new();
    let mut providers = Vec::new();
    let mut deep_links = Vec::new();
    let mut app_attrs: BTreeMap<String, String> = BTreeMap::new();

    let normalize = |name: &str| -> String {
        if name.is_empty() {
            String::new()
        } else if name.starts_with('.') {
            format!("{}{}", pkg, name)
        } else if !name.contains('.') {
            format!("{}.{}", pkg, name)
        } else {
            name.to_string()
        }
    };

    for node in &root.children {
        if node.raw_tag == "uses-sdk" {
            if let Some(v) = node.attr_map.get("minSdkVersion") {
                min_sdk_version = v.clone();
            }
            if let Some(v) = node.attr_map.get("targetSdkVersion") {
                target_sdk_version = v.clone();
            }
        } else if node.raw_tag == "uses-permission" || node.raw_tag == "uses-permission-sdk-23" {
            let perm_name = node.attr_map.get("name").cloned().unwrap_or_default();
            let (level, desc) = lookup_permission_meta(&perm_name);
            permissions.push(PermissionInfo {
                name: perm_name,
                level: level.to_string(),
                description: desc.to_string(),
            });
        } else if node.raw_tag == "application" {
            app_attrs = node.attr_map.clone();
            for comp in &node.children {
                let raw_name = comp.attr_map.get("name").cloned().unwrap_or_default();
                let full_name = normalize(&raw_name);
                let mut intent_filters = Vec::new();

                for child in &comp.children {
                    if child.raw_tag == "intent-filter" {
                        let mut actions = Vec::new();
                        let mut categories = Vec::new();
                        let mut data_specs = Vec::new();
                        for item in &child.children {
                            if item.raw_tag == "action" {
                                if let Some(n) = item.attr_map.get("name") {
                                    actions.push(n.clone());
                                }
                            } else if item.raw_tag == "category" {
                                if let Some(n) = item.attr_map.get("name") {
                                    categories.push(n.clone());
                                }
                            } else if item.raw_tag == "data" {
                                let scheme = item.attr_map.get("scheme").cloned().unwrap_or_default();
                                let host = item.attr_map.get("host").cloned().unwrap_or_default();
                                let path = item
                                    .attr_map
                                    .get("path")
                                    .or_else(|| item.attr_map.get("pathPrefix"))
                                    .cloned()
                                    .unwrap_or_default();
                                let mime_type =
                                    item.attr_map.get("mimeType").cloned().unwrap_or_default();
                                if !scheme.is_empty() {
                                    deep_links.push(DeepLinkInfo {
                                        component: full_name.clone(),
                                        component_type: comp.raw_tag.clone(),
                                        uri: format!("{}://{}{}", scheme, host, path),
                                        browsable: categories
                                            .iter()
                                            .any(|c| c == "android.intent.category.BROWSABLE"),
                                    });
                                }
                                data_specs.push(IntentDataSpec {
                                    scheme,
                                    host,
                                    path,
                                    mime_type,
                                });
                            }
                        }
                        intent_filters.push(IntentFilterInfo {
                            actions,
                            categories,
                            data: data_specs,
                        });
                    }
                }

                let has_intent_filter = !intent_filters.is_empty();
                let explicit_exported = comp.attr_map.get("exported");
                let is_exported = match explicit_exported {
                    Some(v) => v == "true",
                    None => has_intent_filter,
                };
                let is_main_launcher = intent_filters.iter().any(|f| {
                    f.actions.iter().any(|a| a == "android.intent.action.MAIN")
                        && f.categories
                            .iter()
                            .any(|c| c == "android.intent.category.LAUNCHER")
                });

                let mut record = ComponentInfo {
                    name: full_name,
                    short_name: raw_name,
                    exported: is_exported,
                    explicit_exported: explicit_exported.is_some(),
                    permission: comp.attr_map.get("permission").cloned(),
                    enabled: comp.attr_map.get("enabled").map(|v| v != "false").unwrap_or(true),
                    intent_filters,
                    is_main_launcher,
                    launch_mode: None,
                    authorities: None,
                    grant_uri_permissions: None,
                };

                match comp.raw_tag.as_str() {
                    "activity" | "activity-alias" => {
                        record.launch_mode = Some(
                            comp.attr_map
                                .get("launchMode")
                                .cloned()
                                .unwrap_or_else(|| "standard".into()),
                        );
                        activities.push(record);
                    }
                    "service" => services.push(record),
                    "receiver" => receivers.push(record),
                    "provider" => {
                        record.authorities =
                            Some(comp.attr_map.get("authorities").cloned().unwrap_or_default());
                        record.grant_uri_permissions = Some(
                            comp.attr_map
                                .get("grantUriPermissions")
                                .map(|v| v == "true")
                                .unwrap_or(false),
                        );
                        providers.push(record);
                    }
                    _ => {}
                }
            }
        }
    }

    let application_class = app_attrs.get("name").map(|n| normalize(n));
    ManifestInfo {
        package_name: pkg.clone(),
        version_code,
        version_name,
        min_sdk_version,
        target_sdk_version,
        compile_sdk_version,
        app_label: app_attrs.get("label").cloned().unwrap_or(pkg),
        app_icon: app_attrs.get("icon").cloned().unwrap_or_default(),
        application_class,
        debuggable: app_attrs.get("debuggable").map(|v| v == "true").unwrap_or(false),
        allow_backup: app_attrs.get("allowBackup").map(|v| v != "false").unwrap_or(true),
        uses_cleartext_traffic: app_attrs
            .get("usesCleartextTraffic")
            .map(|v| v == "true")
            .unwrap_or(false),
        network_security_config: app_attrs.get("networkSecurityConfig").cloned(),
        extract_native_libs: app_attrs
            .get("extractNativeLibs")
            .map(|v| v != "false")
            .unwrap_or(true),
        permissions,
        activities,
        services,
        receivers,
        providers,
        deep_links,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::ApkArchive;
    use std::path::PathBuf;

    #[test]
    fn test_sample_arsc_and_axml_parity() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let apk_bytes = std::fs::read(root.join("ArgonVault_v2.4.1_sample.apk")).unwrap();
        let apk = ApkArchive::parse(apk_bytes, "ArgonVault_v2.4.1_sample.apk").unwrap();

        let arsc_bytes = apk.extract_entry("resources.arsc").unwrap();
        let arsc = parse_resources_arsc(&arsc_bytes).unwrap();
        assert!(arsc.entries.len() >= 8);
        let app_name = arsc.get_by_id(0x7f010000).expect("0x7f010000");
        assert_eq!(app_name.name, "app_name");

        let mf_bytes = apk.extract_entry("AndroidManifest.xml").unwrap();
        let axml = parse_axml(&mf_bytes, Some(&arsc)).unwrap();
        let golden_xml = std::fs::read_to_string(root.join("decompiled_out/AndroidManifest.xml")).unwrap();
        assert_eq!(axml.xml.replace("\r\n", "\n").trim(), golden_xml.replace("\r\n", "\n").trim());

        let mf = analyze_manifest(&axml);
        assert_eq!(mf.package_name, "com.argon.vault");
        assert!(mf.debuggable);
        assert!(mf.uses_cleartext_traffic);
    }

    #[test]
    fn test_zero_size_chunk_guard() {
        // Malformed AXML with zero-size chunk should terminate cleanly without hanging
        let malformed = [
            0x03, 0x00, 0x08, 0x00, 0x18, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let res = parse_axml(&malformed, None).unwrap();
        assert!(res.is_binary);
    }
}
