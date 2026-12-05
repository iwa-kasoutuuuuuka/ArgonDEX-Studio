//! Dalvik Executable (DEX) Binary Parser, Smali Disassembler, CFG Builder & Java AST Decompiler.
//! High-performance Rust port of `js/dex_decompiler.js`.

pub mod cfg;
pub mod decompiler;
pub mod opcodes;

use crate::axml::ResourceTable;
use crate::error::{ArgonError, Result};
use crate::zip::bytes_to_hex;
use opcodes::{InsnFormat, RefKind, OPCODE_TABLE};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;

// ==================== ACCESS FLAGS ====================
pub const ACC_PUBLIC: u32 = 0x0001;
pub const ACC_PRIVATE: u32 = 0x0002;
pub const ACC_PROTECTED: u32 = 0x0004;
pub const ACC_STATIC: u32 = 0x0008;
pub const ACC_FINAL: u32 = 0x0010;
pub const ACC_SYNCHRONIZED: u32 = 0x0020;
pub const ACC_VOLATILE: u32 = 0x0040;
pub const ACC_TRANSIENT: u32 = 0x0080;
pub const ACC_NATIVE: u32 = 0x0100;
pub const ACC_INTERFACE: u32 = 0x0200;
pub const ACC_ABSTRACT: u32 = 0x0400;
pub const ACC_ENUM: u32 = 0x4000;
pub const ACC_DECLARED_SYNCHRONIZED: u32 = 0x20000;

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    if off + 2 <= bytes.len() {
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    } else {
        0
    }
}

#[inline]
fn read_i16_le(bytes: &[u8], off: usize) -> i16 {
    read_u16_le(bytes, off) as i16
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    if off + 4 <= bytes.len() {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    } else {
        0
    }
}

#[inline]
fn read_i32_le(bytes: &[u8], off: usize) -> i32 {
    read_u32_le(bytes, off) as i32
}

pub fn read_uleb128(bytes: &[u8], pos: &mut usize) -> u32 {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    let mut count = 0;
    while *pos < bytes.len() && count < 5 {
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u32) << shift;
        count += 1;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    result
}

pub fn read_sleb128(bytes: &[u8], pos: &mut usize) -> i32 {
    let mut result: i32 = 0;
    let mut shift: u32 = 0;
    let mut b: u8 = 0;
    let mut count = 0;
    while *pos < bytes.len() && count < 5 {
        b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as i32) << shift;
        shift += 7;
        count += 1;
        if (b & 0x80) == 0 {
            break;
        }
    }
    if shift < 32 && (b & 0x40) != 0 {
        result |= !0i32 << shift;
    }
    result
}

/// Prevents Zip-Slip / Path Traversal when mapping DEX class names to file paths.
pub fn sanitize_class_path(full_name: &str) -> String {
    let raw = if full_name.is_empty() {
        "UnknownClass"
    } else {
        full_name
    };
    let normalized = raw.replace('\\', "/").replace('.', "/");
    let parts: Vec<String> = normalized
        .split('/')
        .map(|seg| {
            seg.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|seg| !seg.is_empty() && seg != "." && seg != "..")
        .collect();
    if parts.is_empty() {
        "UnknownClass".to_string()
    } else {
        parts.join("/")
    }
}

pub fn decode_mutf8(bytes: &[u8], start_offset: usize) -> String {
    let mut pos = start_offset;
    let utf16_len = read_uleb128(bytes, &mut pos) as usize;
    let mut units: Vec<u16> = Vec::with_capacity(utf16_len.min(4096));
    while pos < bytes.len() && units.len() < utf16_len {
        let a = bytes[pos];
        pos += 1;
        if a == 0 {
            break;
        }
        if (a & 0x80) == 0 {
            units.push(a as u16);
        } else if (a & 0xe0) == 0xc0 {
            if pos >= bytes.len() {
                break;
            }
            let b = bytes[pos] & 0x3f;
            pos += 1;
            units.push((((a & 0x1f) as u16) << 6) | (b as u16));
        } else if (a & 0xf0) == 0xe0 {
            if pos + 1 >= bytes.len() {
                break;
            }
            let b = bytes[pos] & 0x3f;
            let c = bytes[pos + 1] & 0x3f;
            pos += 2;
            units.push((((a & 0x0f) as u16) << 12) | ((b as u16) << 6) | (c as u16));
        } else {
            units.push(b'?' as u16);
        }
    }
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

pub fn format_access_flags(flags: u32, target: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & ACC_PUBLIC) != 0 {
        out.push("public");
    }
    if (flags & ACC_PROTECTED) != 0 {
        out.push("protected");
    }
    if (flags & ACC_PRIVATE) != 0 {
        out.push("private");
    }
    if (flags & ACC_STATIC) != 0 {
        out.push("static");
    }
    if target != "interface" && (flags & ACC_ABSTRACT) != 0 && (flags & ACC_INTERFACE) == 0 {
        out.push("abstract");
    }
    if (flags & ACC_FINAL) != 0 {
        out.push("final");
    }
    if target == "method" {
        if (flags & (ACC_SYNCHRONIZED | ACC_DECLARED_SYNCHRONIZED)) != 0 {
            out.push("synchronized");
        }
        if (flags & ACC_NATIVE) != 0 {
            out.push("native");
        }
    }
    if target == "field" {
        if (flags & ACC_VOLATILE) != 0 {
            out.push("volatile");
        }
        if (flags & ACC_TRANSIENT) != 0 {
            out.push("transient");
        }
    }
    out
}

pub fn descriptor_to_java_type(desc: &str, mut imports: Option<&mut BTreeSet<String>>) -> String {
    if desc.is_empty() {
        return "void".to_string();
    }
    let bytes = desc.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
    }
    let array_dim = i;
    let core = &desc[i..];
    let base: String = match core.as_bytes().first().copied() {
        Some(b'V') => "void".to_string(),
        Some(b'Z') => "boolean".to_string(),
        Some(b'B') => "byte".to_string(),
        Some(b'S') => "short".to_string(),
        Some(b'C') => "char".to_string(),
        Some(b'I') => "int".to_string(),
        Some(b'J') => "long".to_string(),
        Some(b'F') => "float".to_string(),
        Some(b'D') => "double".to_string(),
        Some(b'L') => {
            let trimmed = core.strip_prefix('L').unwrap_or(core);
            let trimmed = trimmed.strip_suffix(';').unwrap_or(trimmed);
            let full = trimmed.replace('/', ".");
            if let Some(ref mut set) = imports {
                if !full.starts_with("java.lang.") {
                    set.insert(full.clone());
                }
            }
            match full.rfind('.') {
                Some(dot) => full[dot + 1..].to_string(),
                None => full,
            }
        }
        _ => core.to_string(),
    };
    if array_dim == 0 {
        base
    } else {
        let mut out = String::with_capacity(base.len() + array_dim * 2);
        out.push_str(&base);
        for _ in 0..array_dim {
            out.push_str("[]");
        }
        out
    }
}

pub fn descriptor_to_full_class_name(desc: &str) -> String {
    if desc.is_empty() {
        return String::new();
    }
    if desc.starts_with('L') && desc.ends_with(';') {
        desc[1..desc.len() - 1].replace('/', ".")
    } else {
        desc.replace('/', ".")
    }
}

pub fn escape_java_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

// ==================== DEX DATA STRUCTURES ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexProto {
    pub shorty: String,
    pub return_type: String,
    pub parameters: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexFieldRef {
    pub id: usize,
    pub class_descriptor: String,
    pub class_name: String,
    pub type_descriptor: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexMethodRef {
    pub id: usize,
    pub class_descriptor: String,
    pub class_name: String,
    pub name: String,
    pub proto: DexProto,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchTarget {
    pub key: i32,
    pub rel_target: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Payload {
    PackedSwitch {
        first_key: i32,
        targets: Vec<SwitchTarget>,
    },
    SparseSwitch {
        targets: Vec<SwitchTarget>,
    },
    ArrayData {
        elem_width: u16,
        size: u32,
        elements: Vec<i32>,
        raw_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InsnLiteral {
    Int(i64),
    WideStr(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InsnRef {
    None,
    String(String),
    Type(String),
    Field(DexFieldRef),
    Method(DexMethodRef),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Instruction {
    pub pc: usize,
    pub file_byte_offset: usize,
    pub unit_len: usize,
    pub opcode: u8,
    pub name: Cow<'static, str>,
    pub fmt: Cow<'static, str>,
    pub ref_type: Cow<'static, str>,
    pub v_a: usize,
    pub v_b: usize,
    pub v_c: usize,
    pub args: Vec<usize>,
    pub literal: InsnLiteral,
    pub target: Option<i32>,
    pub ref_index: Option<u32>,
    pub ref_obj: InsnRef,
    pub raw_hex: String,
    pub smali: String,
    pub line: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugInfo {
    pub line_start: u32,
    pub param_names: Vec<Option<String>>,
    #[serde(skip)]
    pub address_lines: FxHashMap<usize, i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatchHandler {
    pub exception_type: String,
    pub handler_addr: usize,
    pub is_catch_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TryItem {
    pub start_addr: usize,
    pub end_addr: usize,
    pub handlers: Vec<CatchHandler>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub insns_size: u32,
    pub debug_info: DebugInfo,
    pub instructions: Vec<Instruction>,
    #[serde(skip)]
    pub payload_map: FxHashMap<usize, Payload>,
    pub tries: Vec<TryItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexClassField {
    pub field_id: usize,
    pub name: String,
    pub type_descriptor: String,
    pub access_flags: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexMethod {
    pub method_id: usize,
    pub name: String,
    pub proto: DexProto,
    pub signature: String,
    pub access_flags: u32,
    pub is_direct: bool,
    pub is_static: bool,
    pub is_native: bool,
    pub is_constructor: bool,
    pub code_off: u32,
    pub code: Option<CodeItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexClass {
    pub id: usize,
    pub dex_name: String,
    pub descriptor: String,
    pub full_name: String,
    pub package_name: String,
    pub simple_name: String,
    pub super_descriptor: Option<String>,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub access_flags: u32,
    pub is_interface: bool,
    pub is_enum: bool,
    pub is_abstract: bool,
    pub static_fields: Vec<DexClassField>,
    pub instance_fields: Vec<DexClassField>,
    pub direct_methods: Vec<DexMethod>,
    pub virtual_methods: Vec<DexMethod>,
}

impl DexClass {
    pub fn all_methods(&self) -> impl Iterator<Item = &DexMethod> {
        self.direct_methods.iter().chain(self.virtual_methods.iter())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexFile {
    pub dex_name: String,
    pub version: String,
    pub file_size: u32,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
    pub checksum: String,
    pub signature_hex: String,
    pub endian_tag: String,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<DexProto>,
    pub fields: Vec<DexFieldRef>,
    pub methods: Vec<DexMethodRef>,
    pub classes: Vec<DexClass>,
}

// ==================== DEX BINARY PARSER ====================

fn read_encoded_value(
    bytes: &[u8],
    pos: &mut usize,
    strings: &[String],
    types: &[String],
    fields: &[DexFieldRef],
) -> Option<String> {
    if *pos >= bytes.len() {
        return None;
    }
    let arg_and_type = bytes[*pos];
    *pos += 1;
    let value_type = arg_and_type & 0x1f;
    let value_arg = (arg_and_type >> 5) & 0x07;
    let size = (value_arg as usize) + 1;

    let read_signed = |bytes: &[u8], pos: &mut usize, n: usize| -> i32 {
        let mut val: u32 = 0;
        for i in 0..n {
            if *pos < bytes.len() {
                val |= (bytes[*pos] as u32) << (i * 8);
                *pos += 1;
            }
        }
        let shift = (4usize.saturating_sub(n)) * 8;
        ((val << shift) as i32) >> shift
    };

    let read_unsigned = |bytes: &[u8], pos: &mut usize, n: usize| -> u32 {
        let mut val: u32 = 0;
        for i in 0..n {
            if *pos < bytes.len() {
                val |= (bytes[*pos] as u32) << (i * 8);
                *pos += 1;
            }
        }
        val
    };

    match value_type {
        0x00 => Some(read_signed(bytes, pos, 1).to_string()),
        0x02 => Some(read_signed(bytes, pos, size).to_string()),
        0x03 => {
            let cp = read_unsigned(bytes, pos, size);
            let ch = char::from_u32(cp).unwrap_or('?');
            Some(format!("'{}'", ch))
        }
        0x04 => Some(read_signed(bytes, pos, size).to_string()),
        0x06 => {
            let mut lo: u32 = 0;
            for i in 0..size {
                let b = if *pos < bytes.len() {
                    let v = bytes[*pos];
                    *pos += 1;
                    v
                } else {
                    0
                };
                if i < 4 {
                    lo |= (b as u32) << (i * 8);
                }
            }
            Some(format!("{}L", lo))
        }
        0x10 => {
            let mut buf = [0u8; 4];
            for i in 0..size.min(4) {
                if *pos < bytes.len() {
                    buf[4 - size.min(4) + i] = bytes[*pos];
                    *pos += 1;
                }
            }
            let f = f32::from_le_bytes(buf) as f64;
            Some(format!("{}f", (f * 1000.0).round() / 1000.0))
        }
        0x11 => {
            let mut buf = [0u8; 8];
            for i in 0..size.min(8) {
                if *pos < bytes.len() {
                    buf[8 - size.min(8) + i] = bytes[*pos];
                    *pos += 1;
                }
            }
            Some(format!("{}", f64::from_le_bytes(buf)))
        }
        0x17 => {
            let idx = read_unsigned(bytes, pos, size) as usize;
            let s = strings.get(idx).map(|s| s.as_str()).unwrap_or("");
            Some(format!("\"{}\"", escape_java_string(s)))
        }
        0x18 => {
            let idx = read_unsigned(bytes, pos, size) as usize;
            let t = types.get(idx).map(|s| s.as_str()).unwrap_or("");
            Some(format!("{}.class", descriptor_to_java_type(t, None)))
        }
        0x1b => {
            let idx = read_unsigned(bytes, pos, size) as usize;
            if let Some(f) = fields.get(idx) {
                Some(format!(
                    "{}.{}",
                    descriptor_to_java_type(&f.class_descriptor, None),
                    f.name
                ))
            } else {
                Some("null".to_string())
            }
        }
        0x1e => Some("null".to_string()),
        0x1f => Some(if value_arg != 0 { "true" } else { "false" }.to_string()),
        _ => {
            *pos = (*pos).saturating_add(size).min(bytes.len());
            None
        }
    }
}

fn parse_debug_info(bytes: &[u8], debug_off: usize, strings: &[String]) -> DebugInfo {
    if debug_off == 0 || debug_off >= bytes.len() {
        return DebugInfo::default();
    }
    let mut pos = debug_off;
    let line_start = read_uleb128(bytes, &mut pos);
    let parameters_size = read_uleb128(bytes, &mut pos) as usize;
    let mut param_names = Vec::with_capacity(parameters_size.min(64));
    for _ in 0..parameters_size.min(64) {
        let name_idx_plus1 = read_uleb128(bytes, &mut pos) as usize;
        let name = if name_idx_plus1 > 0 {
            strings.get(name_idx_plus1 - 1).cloned()
        } else {
            None
        };
        param_names.push(name);
    }

    let mut address_lines = FxHashMap::default();
    let mut addr: usize = 0;
    let mut line: i32 = line_start as i32;
    let mut steps = 0usize;
    while pos < bytes.len() && steps < 10_000 {
        steps += 1;
        let op = bytes[pos];
        pos += 1;
        match op {
            0x00 => break,
            0x01 => addr = addr.saturating_add(read_uleb128(bytes, &mut pos) as usize),
            0x02 => line = line.wrapping_add(read_sleb128(bytes, &mut pos)),
            0x03 => {
                read_uleb128(bytes, &mut pos);
                read_uleb128(bytes, &mut pos);
                read_uleb128(bytes, &mut pos);
            }
            0x04 => {
                read_uleb128(bytes, &mut pos);
                read_uleb128(bytes, &mut pos);
                read_uleb128(bytes, &mut pos);
                read_uleb128(bytes, &mut pos);
            }
            0x05 | 0x06 | 0x09 => {
                read_uleb128(bytes, &mut pos);
            }
            x if x >= 0x0a => {
                let adj = (x - 0x0a) as i32;
                addr = addr.saturating_add((adj / 15) as usize);
                line = line.wrapping_add(-4 + (adj % 15));
                address_lines.insert(addr, line);
            }
            _ => {}
        }
    }

    DebugInfo {
        line_start,
        param_names,
        address_lines,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_code_item(
    bytes: &[u8],
    code_off: usize,
    strings: &[String],
    types: &[String],
    fields: &[DexFieldRef],
    methods: &[DexMethodRef],
    resource_table: Option<&ResourceTable>,
) -> Option<CodeItem> {
    if code_off == 0 || code_off + 16 > bytes.len() {
        return None;
    }
    let registers_size = read_u16_le(bytes, code_off);
    let ins_size = read_u16_le(bytes, code_off + 2);
    let outs_size = read_u16_le(bytes, code_off + 4);
    let tries_size = read_u16_le(bytes, code_off + 6);
    let debug_info_off = read_u32_le(bytes, code_off + 8) as usize;
    let insns_size = read_u32_le(bytes, code_off + 12);
    let insns_base = code_off + 16;

    let debug_info = parse_debug_info(bytes, debug_info_off, strings);

    let u16_at = |unit_idx: usize| -> u16 { read_u16_le(bytes, insns_base + unit_idx * 2) };
    let s16_at = |unit_idx: usize| -> i16 { read_i16_le(bytes, insns_base + unit_idx * 2) };
    let u32_at = |unit_idx: usize| -> u32 { read_u32_le(bytes, insns_base + unit_idx * 2) };
    let s32_at = |unit_idx: usize| -> i32 { read_i32_le(bytes, insns_base + unit_idx * 2) };

    let param_start_reg = registers_size.saturating_sub(ins_size) as usize;
    let reg_name = |r: usize| -> String {
        if r >= param_start_reg {
            format!("p{}", r - param_start_reg)
        } else {
            format!("v{}", r)
        }
    };

    let mut instructions: Vec<Instruction> = Vec::with_capacity((insns_size as usize) / 2);
    let mut payload_map: FxHashMap<usize, Payload> = FxHashMap::default();
    let mut pc: usize = 0;
    let insns_limit = insns_size as usize;

    while pc < insns_limit && insns_base + pc * 2 + 2 <= bytes.len() {
        let word0 = u16_at(pc);
        if word0 == 0x0100 {
            let size = u16_at(pc + 1) as usize;
            let first_key = s32_at(pc + 2);
            let mut targets = Vec::with_capacity(size);
            for i in 0..size {
                targets.push(SwitchTarget {
                    key: first_key.wrapping_add(i as i32),
                    rel_target: s32_at(pc + 4 + i * 2),
                });
            }
            let unit_len = 4 + size * 2;
            payload_map.insert(pc, Payload::PackedSwitch { first_key, targets });
            instructions.push(Instruction {
                pc,
                file_byte_offset: insns_base + pc * 2,
                unit_len,
                opcode: 0x00,
                name: Cow::Borrowed(".packed-switch-payload"),
                fmt: Cow::Borrowed("payload"),
                ref_type: Cow::Borrowed("none"),
                v_a: 0,
                v_b: 0,
                v_c: 0,
                args: Vec::new(),
                literal: InsnLiteral::Int(0),
                target: None,
                ref_index: None,
                ref_obj: InsnRef::None,
                raw_hex: "0001".to_string(),
                smali: format!(".packed-switch 0x{:x}", first_key),
                line: None,
            });
            pc = pc.saturating_add(unit_len.max(1));
            continue;
        } else if word0 == 0x0200 {
            let size = u16_at(pc + 1) as usize;
            let mut targets = Vec::with_capacity(size);
            for i in 0..size {
                let key = s32_at(pc + 2 + i * 2);
                let rel_target = s32_at(pc + 2 + size * 2 + i * 2);
                targets.push(SwitchTarget { key, rel_target });
            }
            let unit_len = 2 + size * 4;
            payload_map.insert(pc, Payload::SparseSwitch { targets });
            instructions.push(Instruction {
                pc,
                file_byte_offset: insns_base + pc * 2,
                unit_len,
                opcode: 0x00,
                name: Cow::Borrowed(".sparse-switch-payload"),
                fmt: Cow::Borrowed("payload"),
                ref_type: Cow::Borrowed("none"),
                v_a: 0,
                v_b: 0,
                v_c: 0,
                args: Vec::new(),
                literal: InsnLiteral::Int(0),
                target: None,
                ref_index: None,
                ref_obj: InsnRef::None,
                raw_hex: "0002".to_string(),
                smali: ".sparse-switch".to_string(),
                line: None,
            });
            pc = pc.saturating_add(unit_len.max(1));
            continue;
        } else if word0 == 0x0300 {
            let elem_width = u16_at(pc + 1);
            let size = u32_at(pc + 2);
            let total_bytes = (size as usize).saturating_mul(elem_width as usize);
            let unit_len = 4 + total_bytes.div_ceil(2);
            let data_byte_start = insns_base + (pc + 4) * 2;
            let raw_bytes = if data_byte_start.saturating_add(total_bytes) <= bytes.len() {
                bytes[data_byte_start..data_byte_start + total_bytes].to_vec()
            } else {
                Vec::new()
            };
            let max_preview = (size as usize).min(64);
            let mut elements = Vec::with_capacity(max_preview);
            for e in 0..max_preview {
                let e_off = data_byte_start + e * (elem_width as usize);
                if e_off + (elem_width as usize) > bytes.len() {
                    break;
                }
                match elem_width {
                    1 => elements.push(bytes[e_off] as i8 as i32),
                    2 => elements.push(read_i16_le(bytes, e_off) as i32),
                    4 | 8 => elements.push(read_i32_le(bytes, e_off)),
                    _ => {}
                }
            }
            payload_map.insert(
                pc,
                Payload::ArrayData {
                    elem_width,
                    size,
                    elements,
                    raw_bytes,
                },
            );
            instructions.push(Instruction {
                pc,
                file_byte_offset: insns_base + pc * 2,
                unit_len,
                opcode: 0x00,
                name: Cow::Borrowed(".array-data-payload"),
                fmt: Cow::Borrowed("payload"),
                ref_type: Cow::Borrowed("none"),
                v_a: 0,
                v_b: 0,
                v_c: 0,
                args: Vec::new(),
                literal: InsnLiteral::Int(0),
                target: None,
                ref_index: None,
                ref_obj: InsnRef::None,
                raw_hex: "0003".to_string(),
                smali: format!(".array-data {}", elem_width),
                line: None,
            });
            pc = pc.saturating_add(unit_len.max(1));
            continue;
        }

        let op = (word0 & 0xff) as u8;
        let hi = ((word0 >> 8) & 0xff) as usize;
        let meta = OPCODE_TABLE[op as usize];
        let fmt = meta.fmt;

        let unit_len: usize;
        let mut v_a = 0usize;
        let mut v_b = 0usize;
        let mut v_c = 0usize;
        let mut args: Vec<usize> = Vec::new();
        let mut literal = InsnLiteral::Int(0);
        let mut target: Option<i32> = None;
        let mut ref_index: Option<u32> = None;

        match fmt {
            InsnFormat::F10x | InsnFormat::Payload => unit_len = 1,
            InsnFormat::F12x => {
                unit_len = 1;
                v_a = hi & 0x0f;
                v_b = (hi >> 4) & 0x0f;
            }
            InsnFormat::F11n => {
                unit_len = 1;
                v_a = hi & 0x0f;
                let mut lit = ((hi >> 4) & 0x0f) as i32;
                if (lit & 0x08) != 0 {
                    lit |= !0x0f;
                }
                literal = InsnLiteral::Int(lit as i64);
            }
            InsnFormat::F11x => {
                unit_len = 1;
                v_a = hi;
            }
            InsnFormat::F10t => {
                unit_len = 1;
                let off8 = (hi as u8) as i8 as i32;
                target = Some((pc as i32) + off8);
            }
            InsnFormat::F20t => {
                unit_len = 2;
                target = Some((pc as i32) + (s16_at(pc + 1) as i32));
            }
            InsnFormat::F22x => {
                unit_len = 2;
                v_a = hi;
                v_b = u16_at(pc + 1) as usize;
            }
            InsnFormat::F21t => {
                unit_len = 2;
                v_a = hi;
                target = Some((pc as i32) + (s16_at(pc + 1) as i32));
            }
            InsnFormat::F21s => {
                unit_len = 2;
                v_a = hi;
                literal = InsnLiteral::Int(s16_at(pc + 1) as i64);
            }
            InsnFormat::F21h => {
                unit_len = 2;
                v_a = hi;
                let v = s16_at(pc + 1) as i32;
                literal = InsnLiteral::Int(if op == 0x15 { (v << 16) as i64 } else { v as i64 });
            }
            InsnFormat::F21c => {
                unit_len = 2;
                v_a = hi;
                ref_index = Some(u16_at(pc + 1) as u32);
            }
            InsnFormat::F23x => {
                unit_len = 2;
                v_a = hi;
                let w1 = u16_at(pc + 1) as usize;
                v_b = w1 & 0xff;
                v_c = (w1 >> 8) & 0xff;
            }
            InsnFormat::F22b => {
                unit_len = 2;
                v_a = hi;
                let w1 = u16_at(pc + 1);
                v_b = (w1 & 0xff) as usize;
                let lit8 = ((w1 >> 8) & 0xff) as u8 as i8 as i64;
                literal = InsnLiteral::Int(lit8);
            }
            InsnFormat::F22t => {
                unit_len = 2;
                v_a = hi & 0x0f;
                v_b = (hi >> 4) & 0x0f;
                target = Some((pc as i32) + (s16_at(pc + 1) as i32));
            }
            InsnFormat::F22s => {
                unit_len = 2;
                v_a = hi & 0x0f;
                v_b = (hi >> 4) & 0x0f;
                literal = InsnLiteral::Int(s16_at(pc + 1) as i64);
            }
            InsnFormat::F22c => {
                unit_len = 2;
                v_a = hi & 0x0f;
                v_b = (hi >> 4) & 0x0f;
                ref_index = Some(u16_at(pc + 1) as u32);
            }
            InsnFormat::F30t => {
                unit_len = 3;
                target = Some((pc as i32) + s32_at(pc + 1));
            }
            InsnFormat::F32x => {
                unit_len = 3;
                v_a = u16_at(pc + 1) as usize;
                v_b = u16_at(pc + 2) as usize;
            }
            InsnFormat::F31i => {
                unit_len = 3;
                v_a = hi;
                literal = InsnLiteral::Int(s32_at(pc + 1) as i64);
            }
            InsnFormat::F31t => {
                unit_len = 3;
                v_a = hi;
                target = Some((pc as i32) + s32_at(pc + 1));
            }
            InsnFormat::F31c => {
                unit_len = 3;
                v_a = hi;
                ref_index = Some(u32_at(pc + 1));
            }
            InsnFormat::F35c => {
                unit_len = 3;
                let count = (hi >> 4) & 0x0f;
                let reg_g = hi & 0x0f;
                ref_index = Some(u16_at(pc + 1) as u32);
                let rw = u16_at(pc + 2) as usize;
                let r_list = [
                    rw & 0x0f,
                    (rw >> 4) & 0x0f,
                    (rw >> 8) & 0x0f,
                    (rw >> 12) & 0x0f,
                    reg_g,
                ];
                args.extend_from_slice(&r_list[..count.min(5)]);
            }
            InsnFormat::F3rc => {
                unit_len = 3;
                let count = hi;
                ref_index = Some(u16_at(pc + 1) as u32);
                let start_reg = u16_at(pc + 2) as usize;
                for r in 0..count {
                    args.push(start_reg + r);
                }
            }
            InsnFormat::F51l => {
                unit_len = 5;
                v_a = hi;
                let lo = u32_at(pc + 1);
                let high = s32_at(pc + 3);
                let s = if high != 0 {
                    format!("0x{:x}{:08x}L", high as u32, lo)
                } else {
                    format!("{}L", lo)
                };
                literal = InsnLiteral::WideStr(s);
            }
        }

        let mut ref_obj = InsnRef::None;
        let mut ref_text = String::new();
        let ridx = ref_index.unwrap_or(0) as usize;
        match meta.ref_kind {
            RefKind::String => {
                let s = strings.get(ridx).cloned().unwrap_or_default();
                ref_text = format!("\"{}\"", escape_java_string(&s));
                ref_obj = InsnRef::String(s);
            }
            RefKind::Type => {
                let t = types
                    .get(ridx)
                    .cloned()
                    .unwrap_or_else(|| "Ljava/lang/Object;".to_string());
                ref_text = t.clone();
                ref_obj = InsnRef::Type(t);
            }
            RefKind::Field => {
                let f = fields.get(ridx).cloned().unwrap_or_else(|| DexFieldRef {
                    id: ridx,
                    class_descriptor: "Ljava/lang/Object;".to_string(),
                    class_name: "java.lang.Object".to_string(),
                    type_descriptor: "I".to_string(),
                    name: format!("f_{}", ridx),
                });
                ref_text = format!("{}->{}:{}", f.class_descriptor, f.name, f.type_descriptor);
                ref_obj = InsnRef::Field(f);
            }
            RefKind::Method => {
                let m = methods.get(ridx).cloned().unwrap_or_else(|| DexMethodRef {
                    id: ridx,
                    class_descriptor: "Ljava/lang/Object;".to_string(),
                    class_name: "java.lang.Object".to_string(),
                    name: format!("m_{}", ridx),
                    proto: DexProto {
                        shorty: String::new(),
                        return_type: "V".to_string(),
                        parameters: Vec::new(),
                    },
                    signature: String::new(),
                });
                ref_text = m.signature.clone();
                ref_obj = InsnRef::Method(m);
            }
            RefKind::None => {}
        }

        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut raw_hex = String::with_capacity(unit_len * 5);
        for u in 0..unit_len {
            if u > 0 {
                raw_hex.push(' ');
            }
            let w = u16_at(pc + u);
            let lo = (w & 0xff) as usize;
            let hi_b = ((w >> 8) & 0xff) as usize;
            raw_hex.push(HEX_DIGITS[lo >> 4] as char);
            raw_hex.push(HEX_DIGITS[lo & 0x0f] as char);
            raw_hex.push(HEX_DIGITS[hi_b >> 4] as char);
            raw_hex.push(HEX_DIGITS[hi_b & 0x0f] as char);
        }

        let smali_operands = match fmt {
            InsnFormat::F10x | InsnFormat::Payload => String::new(),
            InsnFormat::F12x | InsnFormat::F22x | InsnFormat::F32x => {
                format!("{}, {}", reg_name(v_a), reg_name(v_b))
            }
            InsnFormat::F11n | InsnFormat::F21s | InsnFormat::F21h | InsnFormat::F31i => {
                let lit_i = match literal {
                    InsnLiteral::Int(v) => v,
                    _ => 0,
                };
                let hex_lit = if lit_i < 0 {
                    format!("-0x{:x}", -lit_i)
                } else {
                    format!("0x{:x}", lit_i as u32)
                };
                let res_comment = resource_table
                    .and_then(|rt| rt.get_by_id(lit_i as u32))
                    .map(|r| format!(" # @{}/{}", r.res_type, r.name))
                    .unwrap_or_default();
                format!("{}, {}{}", reg_name(v_a), hex_lit, res_comment)
            }
            InsnFormat::F51l => {
                let s = match &literal {
                    InsnLiteral::WideStr(w) => w.as_str(),
                    _ => "0L",
                };
                format!("{}, {}", reg_name(v_a), s)
            }
            InsnFormat::F11x => reg_name(v_a),
            InsnFormat::F10t | InsnFormat::F20t | InsnFormat::F30t => {
                format!(":goto_{:x}", target.unwrap_or(0))
            }
            InsnFormat::F21t => format!("{}, :cond_{:x}", reg_name(v_a), target.unwrap_or(0)),
            InsnFormat::F22t => format!(
                "{}, {}, :cond_{:x}",
                reg_name(v_a),
                reg_name(v_b),
                target.unwrap_or(0)
            ),
            InsnFormat::F31t => format!("{}, :payload_{:x}", reg_name(v_a), target.unwrap_or(0)),
            InsnFormat::F21c | InsnFormat::F31c => format!("{}, {}", reg_name(v_a), ref_text),
            InsnFormat::F22c => format!("{}, {}, {}", reg_name(v_a), reg_name(v_b), ref_text),
            InsnFormat::F23x => format!("{}, {}, {}", reg_name(v_a), reg_name(v_b), reg_name(v_c)),
            InsnFormat::F22b | InsnFormat::F22s => {
                let lit_i = match literal {
                    InsnLiteral::Int(v) => v,
                    _ => 0,
                };
                let h = if lit_i < 0 {
                    format!("-0x{:x}", -lit_i)
                } else {
                    format!("0x{:x}", lit_i)
                };
                format!("{}, {}, {}", reg_name(v_a), reg_name(v_b), h)
            }
            InsnFormat::F35c | InsnFormat::F3rc => {
                let rlist: Vec<String> = args.iter().map(|&r| reg_name(r)).collect();
                format!("{{{}}}, {}", rlist.join(", "), ref_text)
            }
        };

        let op_name: Cow<'static, str> = if meta.name == "unused" {
            Cow::Owned(format!("unused_{:02x}", op))
        } else {
            Cow::Borrowed(meta.name)
        };
        let smali = if smali_operands.is_empty() {
            op_name.as_ref().to_string()
        } else {
            format!("{} {}", op_name, smali_operands)
        };

        instructions.push(Instruction {
            pc,
            file_byte_offset: insns_base + pc * 2,
            unit_len,
            opcode: op,
            name: op_name,
            fmt: Cow::Borrowed(fmt.as_str()),
            ref_type: Cow::Borrowed(meta.ref_kind.as_str()),
            v_a,
            v_b,
            v_c,
            args,
            literal,
            target,
            ref_index,
            ref_obj,
            raw_hex,
            smali,
            line: debug_info.address_lines.get(&pc).copied(),
        });

        pc = pc.saturating_add(unit_len);
    }

    let mut tries = Vec::new();
    if tries_size > 0 {
        let mut tries_pos = insns_base + (insns_size as usize) * 2;
        if insns_size % 2 != 0 {
            tries_pos += 2;
        }
        let handlers_base = tries_pos + (tries_size as usize) * 8;
        for t in 0..(tries_size as usize) {
            let t_base = tries_pos + t * 8;
            if t_base + 8 > bytes.len() {
                break;
            }
            let start_addr = read_u32_le(bytes, t_base) as usize;
            let insn_count = read_u16_le(bytes, t_base + 4) as usize;
            let handler_off = read_u16_le(bytes, t_base + 6) as usize;

            let mut h_pos = handlers_base + handler_off;
            let list_size = read_sleb128(bytes, &mut h_pos);
            let catch_count = list_size.unsigned_abs() as usize;
            let mut handlers = Vec::with_capacity(catch_count + 1);
            for _ in 0..catch_count {
                let type_idx = read_uleb128(bytes, &mut h_pos) as usize;
                let addr = read_uleb128(bytes, &mut h_pos) as usize;
                handlers.push(CatchHandler {
                    exception_type: types
                        .get(type_idx)
                        .cloned()
                        .unwrap_or_else(|| "Ljava/lang/Throwable;".to_string()),
                    handler_addr: addr,
                    is_catch_all: false,
                });
            }
            if list_size <= 0 {
                let catch_all_addr = read_uleb128(bytes, &mut h_pos) as usize;
                handlers.push(CatchHandler {
                    exception_type: "Ljava/lang/Throwable;".to_string(),
                    handler_addr: catch_all_addr,
                    is_catch_all: true,
                });
            }
            tries.push(TryItem {
                start_addr,
                end_addr: start_addr + insn_count,
                handlers,
            });
        }
    }

    Some(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        tries_size,
        insns_size,
        debug_info,
        instructions,
        payload_map,
        tries,
    })
}

pub fn parse_dex_file(
    bytes: &[u8],
    dex_name: impl Into<String>,
    resource_table: Option<&ResourceTable>,
) -> Result<DexFile> {
    let dex_name = dex_name.into();
    if bytes.len() < 0x70 {
        return Err(ArgonError::InvalidFormat(format!(
            "{}: File too small to be a valid DEX (< 112 bytes)",
            dex_name
        )));
    }
    if &bytes[0..4] != b"dex\n" {
        return Err(ArgonError::InvalidFormat(format!(
            "{}: Invalid DEX magic header",
            dex_name
        )));
    }

    let version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
    let checksum = read_u32_le(bytes, 8);
    let signature_hex = bytes_to_hex(&bytes[12..32]);
    let file_size = read_u32_le(bytes, 32);
    let endian_tag = read_u32_le(bytes, 40);

    let string_ids_size = read_u32_le(bytes, 56) as usize;
    let string_ids_off = read_u32_le(bytes, 60) as usize;
    let type_ids_size = read_u32_le(bytes, 64) as usize;
    let type_ids_off = read_u32_le(bytes, 68) as usize;
    let proto_ids_size = read_u32_le(bytes, 72) as usize;
    let proto_ids_off = read_u32_le(bytes, 76) as usize;
    let field_ids_size = read_u32_le(bytes, 80) as usize;
    let field_ids_off = read_u32_le(bytes, 84) as usize;
    let method_ids_size = read_u32_le(bytes, 88) as usize;
    let method_ids_off = read_u32_le(bytes, 92) as usize;
    let class_defs_size = read_u32_le(bytes, 96) as usize;
    let class_defs_off = read_u32_le(bytes, 100) as usize;

    // 1. Strings
    let mut strings = Vec::with_capacity(string_ids_size.min(bytes.len() / 4));
    for i in 0..string_ids_size {
        let off = string_ids_off + i * 4;
        if off + 4 > bytes.len() {
            break;
        }
        let str_data_off = read_u32_le(bytes, off) as usize;
        if str_data_off > 0 && str_data_off < bytes.len() {
            strings.push(decode_mutf8(bytes, str_data_off));
        } else {
            strings.push(String::new());
        }
    }

    // 2. Types
    let mut types = Vec::with_capacity(type_ids_size.min(bytes.len() / 4));
    for i in 0..type_ids_size {
        let off = type_ids_off + i * 4;
        if off + 4 > bytes.len() {
            break;
        }
        let desc_idx = read_u32_le(bytes, off) as usize;
        types.push(strings.get(desc_idx).cloned().unwrap_or_default());
    }

    let read_type_list = |offset: usize| -> Vec<String> {
        if offset == 0 || offset + 4 > bytes.len() {
            return Vec::new();
        }
        let size = read_u32_le(bytes, offset) as usize;
        let mut list = Vec::with_capacity(size.min(256));
        for i in 0..size {
            let p = offset + 4 + i * 2;
            if p + 2 > bytes.len() {
                break;
            }
            let type_idx = read_u16_le(bytes, p) as usize;
            list.push(
                types
                    .get(type_idx)
                    .cloned()
                    .unwrap_or_else(|| "Ljava/lang/Object;".to_string()),
            );
        }
        list
    };

    // 3. Protos
    let mut protos = Vec::with_capacity(proto_ids_size.min(bytes.len() / 12));
    for i in 0..proto_ids_size {
        let base = proto_ids_off + i * 12;
        if base + 12 > bytes.len() {
            break;
        }
        let shorty_idx = read_u32_le(bytes, base) as usize;
        let return_type_idx = read_u32_le(bytes, base + 4) as usize;
        let params_off = read_u32_le(bytes, base + 8) as usize;
        protos.push(DexProto {
            shorty: strings.get(shorty_idx).cloned().unwrap_or_default(),
            return_type: types
                .get(return_type_idx)
                .cloned()
                .unwrap_or_else(|| "V".to_string()),
            parameters: read_type_list(params_off),
        });
    }

    // 4. Fields
    let mut fields = Vec::with_capacity(field_ids_size.min(bytes.len() / 8));
    for i in 0..field_ids_size {
        let base = field_ids_off + i * 8;
        if base + 8 > bytes.len() {
            break;
        }
        let class_idx = read_u16_le(bytes, base) as usize;
        let type_idx = read_u16_le(bytes, base + 2) as usize;
        let name_idx = read_u32_le(bytes, base + 4) as usize;
        let class_desc = types.get(class_idx).cloned().unwrap_or_default();
        let class_name = descriptor_to_full_class_name(&class_desc);
        fields.push(DexFieldRef {
            id: i,
            class_descriptor: class_desc,
            class_name,
            type_descriptor: types.get(type_idx).cloned().unwrap_or_default(),
            name: strings
                .get(name_idx)
                .cloned()
                .unwrap_or_else(|| format!("field_{}", i)),
        });
    }

    // 5. Methods
    let mut methods = Vec::with_capacity(method_ids_size.min(bytes.len() / 8));
    for i in 0..method_ids_size {
        let base = method_ids_off + i * 8;
        if base + 8 > bytes.len() {
            break;
        }
        let class_idx = read_u16_le(bytes, base) as usize;
        let proto_idx = read_u16_le(bytes, base + 2) as usize;
        let name_idx = read_u32_le(bytes, base + 4) as usize;
        let class_desc = types.get(class_idx).cloned().unwrap_or_default();
        let class_name = descriptor_to_full_class_name(&class_desc);
        let name = strings
            .get(name_idx)
            .cloned()
            .unwrap_or_else(|| format!("method_{}", i));
        let proto = protos.get(proto_idx).cloned().unwrap_or_else(|| DexProto {
            shorty: String::new(),
            return_type: "V".to_string(),
            parameters: Vec::new(),
        });
        let signature = format!(
            "{}->{}({}){}",
            class_desc,
            name,
            proto.parameters.join(""),
            proto.return_type
        );
        methods.push(DexMethodRef {
            id: i,
            class_descriptor: class_desc,
            class_name,
            name,
            proto,
            signature,
        });
    }

    // 6. Classes
    let mut classes = Vec::with_capacity(class_defs_size.min(bytes.len() / 32));
    for i in 0..class_defs_size {
        let base = class_defs_off + i * 32;
        if base + 32 > bytes.len() {
            break;
        }
        let class_idx = read_u32_le(bytes, base) as usize;
        let access_flags = read_u32_le(bytes, base + 4);
        let superclass_idx = read_u32_le(bytes, base + 8);
        let interfaces_off = read_u32_le(bytes, base + 12) as usize;
        let source_file_idx = read_u32_le(bytes, base + 16);
        let class_data_off = read_u32_le(bytes, base + 24) as usize;
        let static_values_off = read_u32_le(bytes, base + 28) as usize;

        let class_desc = types
            .get(class_idx)
            .cloned()
            .unwrap_or_else(|| format!("LUnknownClass_{};", i));
        let full_name = descriptor_to_full_class_name(&class_desc);
        let (package_name, simple_name) = match full_name.rfind('.') {
            Some(dot) => (full_name[..dot].to_string(), full_name[dot + 1..].to_string()),
            None => (String::new(), full_name.clone()),
        };

        let super_descriptor = if superclass_idx != 0xffff_ffff {
            Some(
                types
                    .get(superclass_idx as usize)
                    .cloned()
                    .unwrap_or_else(|| "Ljava/lang/Object;".to_string()),
            )
        } else {
            None
        };
        let super_name = super_descriptor
            .as_deref()
            .map(descriptor_to_full_class_name);
        let interfaces = read_type_list(interfaces_off);
        let source_file = if source_file_idx != 0xffff_ffff {
            strings.get(source_file_idx as usize).cloned()
        } else {
            Some(format!("{}.java", simple_name))
        };

        let mut static_init_values = Vec::new();
        if static_values_off > 0 && static_values_off < bytes.len() {
            let mut pos = static_values_off;
            let count = read_uleb128(bytes, &mut pos) as usize;
            for _ in 0..count {
                static_init_values.push(read_encoded_value(
                    bytes, &mut pos, &strings, &types, &fields,
                ));
            }
        }

        let mut static_fields = Vec::new();
        let mut instance_fields = Vec::new();
        let mut direct_methods = Vec::new();
        let mut virtual_methods = Vec::new();

        if class_data_off > 0 && class_data_off < bytes.len() {
            let mut pos = class_data_off;
            let static_fields_size = read_uleb128(bytes, &mut pos) as usize;
            let instance_fields_size = read_uleb128(bytes, &mut pos) as usize;
            let direct_methods_size = read_uleb128(bytes, &mut pos) as usize;
            let virtual_methods_size = read_uleb128(bytes, &mut pos) as usize;

            let mut f_idx = 0usize;
            for k in 0..static_fields_size {
                f_idx += read_uleb128(bytes, &mut pos) as usize;
                let flags = read_uleb128(bytes, &mut pos);
                let (name, type_descriptor) = fields
                    .get(f_idx)
                    .map(|f| (f.name.clone(), f.type_descriptor.clone()))
                    .unwrap_or_else(|| (format!("sfield_{}", k), "I".to_string()));
                let initial_value = static_init_values.get(k).cloned().flatten();
                static_fields.push(DexClassField {
                    field_id: f_idx,
                    name,
                    type_descriptor,
                    access_flags: flags,
                    initial_value,
                });
            }

            f_idx = 0;
            for k in 0..instance_fields_size {
                f_idx += read_uleb128(bytes, &mut pos) as usize;
                let flags = read_uleb128(bytes, &mut pos);
                let (name, type_descriptor) = fields
                    .get(f_idx)
                    .map(|f| (f.name.clone(), f.type_descriptor.clone()))
                    .unwrap_or_else(|| (format!("ifield_{}", k), "I".to_string()));
                instance_fields.push(DexClassField {
                    field_id: f_idx,
                    name,
                    type_descriptor,
                    access_flags: flags,
                    initial_value: None,
                });
            }

            let mut m_idx = 0usize;
            for k in 0..direct_methods_size {
                m_idx += read_uleb128(bytes, &mut pos) as usize;
                let flags = read_uleb128(bytes, &mut pos);
                let code_off = read_uleb128(bytes, &mut pos);
                let m_meta = methods.get(m_idx);
                let name = m_meta
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| format!("dmethod_{}", k));
                let proto = m_meta.map(|m| m.proto.clone()).unwrap_or_else(|| DexProto {
                    shorty: String::new(),
                    return_type: "V".to_string(),
                    parameters: Vec::new(),
                });
                let signature = m_meta.map(|m| m.signature.clone()).unwrap_or_default();
                let is_static = (flags & ACC_STATIC) != 0;
                let is_constructor = name == "<init>" || name == "<clinit>";
                let code = parse_code_item(
                    bytes,
                    code_off as usize,
                    &strings,
                    &types,
                    &fields,
                    &methods,
                    resource_table,
                );
                direct_methods.push(DexMethod {
                    method_id: m_idx,
                    name,
                    proto,
                    signature,
                    access_flags: flags,
                    is_direct: true,
                    is_static,
                    is_native: (flags & ACC_NATIVE) != 0,
                    is_constructor,
                    code_off,
                    code,
                });
            }

            m_idx = 0;
            for k in 0..virtual_methods_size {
                m_idx += read_uleb128(bytes, &mut pos) as usize;
                let flags = read_uleb128(bytes, &mut pos);
                let code_off = read_uleb128(bytes, &mut pos);
                let m_meta = methods.get(m_idx);
                let name = m_meta
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| format!("vmethod_{}", k));
                let proto = m_meta.map(|m| m.proto.clone()).unwrap_or_else(|| DexProto {
                    shorty: String::new(),
                    return_type: "V".to_string(),
                    parameters: Vec::new(),
                });
                let signature = m_meta.map(|m| m.signature.clone()).unwrap_or_default();
                let is_static = (flags & ACC_STATIC) != 0;
                let code = parse_code_item(
                    bytes,
                    code_off as usize,
                    &strings,
                    &types,
                    &fields,
                    &methods,
                    resource_table,
                );
                virtual_methods.push(DexMethod {
                    method_id: m_idx,
                    name,
                    proto,
                    signature,
                    access_flags: flags,
                    is_direct: false,
                    is_static,
                    is_native: (flags & ACC_NATIVE) != 0,
                    is_constructor: false,
                    code_off,
                    code,
                });
            }
        }

        classes.push(DexClass {
            id: i,
            dex_name: dex_name.clone(),
            descriptor: class_desc,
            full_name,
            package_name,
            simple_name,
            super_descriptor,
            super_name,
            interfaces,
            source_file,
            access_flags,
            is_interface: (access_flags & ACC_INTERFACE) != 0,
            is_enum: (access_flags & ACC_ENUM) != 0,
            is_abstract: (access_flags & ACC_ABSTRACT) != 0,
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
        });
    }

    Ok(DexFile {
        dex_name,
        version,
        file_size,
        raw_bytes: bytes.to_vec(),
        checksum: format!("0x{:08x}", checksum),
        signature_hex,
        endian_tag: format!("0x{:x}", endian_tag),
        strings,
        types,
        protos,
        fields,
        methods,
        classes,
    })
}
