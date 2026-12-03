//! Native ELF (.so) Binary Inspector & OWASP MASVS Static Security Auditor.
//! High-performance Rust port of `js/elf_security_engine.js` (zero regex crate overhead for lean WASM).

use crate::axml::ManifestInfo;
use crate::dex::{DexFile, InsnRef};
use crate::error::{ArgonError, Result};
use crate::zip::ApkSigningBlock;
use serde::{Deserialize, Serialize};

fn em_architecture(machine: u16) -> String {
    match machine {
        3 => "x86 (IA-32)".to_string(),
        8 => "MIPS".to_string(),
        40 => "ARM (32-bit)".to_string(),
        62 => "x86_64 (AMD64)".to_string(),
        183 => "ARM64 (AArch64)".to_string(),
        243 => "RISC-V".to_string(),
        other => format!("Machine_{}", other),
    }
}

fn sht_name(sh_type: u32) -> String {
    match sh_type {
        0 => "NULL".to_string(),
        1 => "PROGBITS".to_string(),
        2 => "SYMTAB".to_string(),
        3 => "STRTAB".to_string(),
        4 => "RELA".to_string(),
        5 => "HASH".to_string(),
        6 => "DYNAMIC".to_string(),
        7 => "NOTE".to_string(),
        8 => "NOBITS".to_string(),
        9 => "REL".to_string(),
        11 => "DYNSYM".to_string(),
        14 => "INIT_ARRAY".to_string(),
        15 => "FINI_ARRAY".to_string(),
        other => format!("0x{:x}", other),
    }
}

fn pt_name(p_type: u32) -> String {
    match p_type {
        0 => "PT_NULL".to_string(),
        1 => "PT_LOAD".to_string(),
        2 => "PT_DYNAMIC".to_string(),
        3 => "PT_INTERP".to_string(),
        4 => "PT_NOTE".to_string(),
        6 => "PT_PHDR".to_string(),
        7 => "PT_TLS".to_string(),
        0x6474e550 => "PT_GNU_EH_FRAME".to_string(),
        0x6474e551 => "PT_GNU_STACK".to_string(),
        0x6474e552 => "PT_GNU_RELRO".to_string(),
        0x6474e553 => "PT_GNU_PROPERTY".to_string(),
        other => format!("0x{:x}", other),
    }
}

fn read_u16(bytes: &[u8], off: usize, is_le: bool) -> u16 {
    if off + 2 > bytes.len() {
        return 0;
    }
    let arr = [bytes[off], bytes[off + 1]];
    if is_le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

fn read_u32(bytes: &[u8], off: usize, is_le: bool) -> u32 {
    if off + 4 > bytes.len() {
        return 0;
    }
    let arr = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
    if is_le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

fn read_u64(bytes: &[u8], off: usize, is_le: bool) -> u64 {
    if off + 8 > bytes.len() {
        return 0;
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[off..off + 8]);
    if is_le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

fn read_cstr(bytes: &[u8], offset: usize, max_len: usize) -> String {
    if offset >= bytes.len() {
        return String::new();
    }
    let limit = bytes.len().min(offset.saturating_add(max_len));
    let mut end = offset;
    while end < limit && bytes[end] != 0 {
        end += 1;
    }
    String::from_utf8_lossy(&bytes[offset..end]).into_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JniDemangled {
    pub is_jni: bool,
    #[serde(rename = "type")]
    pub jni_type: String,
    pub class_name: String,
    pub method_name: String,
}

pub fn demangle_jni_symbol(sym_name: &str) -> Option<JniDemangled> {
    if sym_name == "JNI_OnLoad" || sym_name == "JNI_OnUnload" {
        return Some(JniDemangled {
            is_jni: true,
            jni_type: "lifecycle".to_string(),
            class_name: "(Global VM)".to_string(),
            method_name: sym_name.to_string(),
        });
    }
    let body = sym_name.strip_prefix("Java_")?;
    let clean_body = match body.find("__") {
        Some(idx) => &body[..idx],
        None => body,
    };
    let escaped = clean_body.replace("_1", "\0");
    let parts: Vec<String> = escaped.split('_').map(|s| s.replace('\0', "_")).collect();
    if parts.len() < 2 {
        return None;
    }
    let method_name = parts.last().unwrap().clone();
    let class_name = parts[..parts.len() - 1].join(".");
    Some(JniDemangled {
        is_jni: true,
        jni_type: "method".to_string(),
        class_name,
        method_name,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElfProgramHeader {
    #[serde(rename = "type")]
    pub ph_type: String,
    pub offset: u64,
    pub vaddr: String,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElfSectionHeader {
    pub index: usize,
    pub name: String,
    #[serde(rename = "type")]
    pub sh_type: String,
    pub offset: u64,
    pub size: u64,
    pub entsize: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElfSymbol {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub bind: String,
    #[serde(rename = "type")]
    pub sym_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JniMethodBinding {
    pub is_jni: bool,
    #[serde(rename = "type")]
    pub jni_type: String,
    pub class_name: String,
    pub method_name: String,
    pub symbol: String,
    pub address: String,
    pub library: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElfHardening {
    pub pie: bool,
    pub nx: bool,
    pub relro: String,
    pub stack_canary: bool,
    pub fortify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElfBinary {
    pub file_name: String,
    pub file_size: usize,
    pub bitness: String,
    pub endianness: String,
    pub architecture: String,
    pub elf_type: String,
    pub entry_point: String,
    pub so_name: String,
    pub hardening: ElfHardening,
    pub needed_libraries: Vec<String>,
    pub jni_methods: Vec<JniMethodBinding>,
    pub exported_symbols: Vec<ElfSymbol>,
    pub imported_symbols: Vec<ElfSymbol>,
    pub sections: Vec<ElfSectionHeader>,
    pub program_headers: Vec<ElfProgramHeader>,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

pub fn parse_elf_binary(bytes: &[u8], file_name: impl Into<String>) -> Result<ElfBinary> {
    let file_name = file_name.into();
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(ArgonError::InvalidFormat(format!(
            "{}: Invalid ELF magic header",
            file_name
        )));
    }
    let is_64 = bytes[4] == 2;
    let is_le = bytes[5] == 1;
    let e_type = read_u16(bytes, 16, is_le);
    let e_machine = read_u16(bytes, 18, is_le);

    let e_entry = if is_64 {
        read_u64(bytes, 24, is_le)
    } else {
        read_u32(bytes, 24, is_le) as u64
    };
    let e_phoff = if is_64 {
        read_u64(bytes, 32, is_le) as usize
    } else {
        read_u32(bytes, 28, is_le) as usize
    };
    let e_shoff = if is_64 {
        read_u64(bytes, 40, is_le) as usize
    } else {
        read_u32(bytes, 32, is_le) as usize
    };
    let e_phentsize = read_u16(bytes, if is_64 { 54 } else { 42 }, is_le) as usize;
    let e_phnum = read_u16(bytes, if is_64 { 56 } else { 44 }, is_le) as usize;
    let e_shentsize = read_u16(bytes, if is_64 { 58 } else { 46 }, is_le) as usize;
    let e_shnum = read_u16(bytes, if is_64 { 60 } else { 48 }, is_le) as usize;
    let e_shstrndx = read_u16(bytes, if is_64 { 62 } else { 50 }, is_le) as usize;

    // 1. Program headers
    let mut program_headers = Vec::new();
    let mut has_gnu_relro = false;
    let mut nx_enabled = true;
    if e_phentsize > 0 {
        for i in 0..e_phnum {
            let base = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
            if base.saturating_add(e_phentsize) > bytes.len() {
                break;
            }
            let p_type = read_u32(bytes, base, is_le);
            let p_flags = if is_64 {
                read_u32(bytes, base + 4, is_le)
            } else {
                read_u32(bytes, base + 24, is_le)
            };
            let p_offset = if is_64 {
                read_u64(bytes, base + 8, is_le)
            } else {
                read_u32(bytes, base + 4, is_le) as u64
            };
            let p_vaddr = if is_64 {
                read_u64(bytes, base + 16, is_le)
            } else {
                read_u32(bytes, base + 8, is_le) as u64
            };
            let p_filesz = if is_64 {
                read_u64(bytes, base + 32, is_le)
            } else {
                read_u32(bytes, base + 16, is_le) as u64
            };
            let p_memsz = if is_64 {
                read_u64(bytes, base + 40, is_le)
            } else {
                read_u32(bytes, base + 20, is_le) as u64
            };

            if p_type == 0x6474e552 {
                has_gnu_relro = true;
            }
            if p_type == 0x6474e551 && (p_flags & 1) != 0 {
                nx_enabled = false;
            }
            let flags = format!(
                "{}{}{}",
                if (p_flags & 4) != 0 { 'R' } else { '-' },
                if (p_flags & 2) != 0 { 'W' } else { '-' },
                if (p_flags & 1) != 0 { 'X' } else { '-' }
            );
            program_headers.push(ElfProgramHeader {
                ph_type: pt_name(p_type),
                offset: p_offset,
                vaddr: format!("0x{:x}", p_vaddr),
                filesz: p_filesz,
                memsz: p_memsz,
                flags,
            });
        }
    }

    // 2. Section headers
    let mut sections = Vec::new();
    let mut shstrtab_off = 0usize;
    if e_shstrndx < e_shnum && e_shoff > 0 && e_shentsize > 0 {
        let str_sec_base = e_shoff.saturating_add(e_shstrndx.saturating_mul(e_shentsize));
        if str_sec_base.saturating_add(e_shentsize) <= bytes.len() {
            shstrtab_off = if is_64 {
                read_u64(bytes, str_sec_base + 24, is_le) as usize
            } else {
                read_u32(bytes, str_sec_base + 16, is_le) as usize
            };
        }
    }

    let mut dynsym_idx: Option<usize> = None;
    let mut dynstr_idx: Option<usize> = None;
    let mut dynamic_idx: Option<usize> = None;

    if e_shentsize > 0 {
        for i in 0..e_shnum {
            let base = e_shoff.saturating_add(i.saturating_mul(e_shentsize));
            if base.saturating_add(e_shentsize) > bytes.len() {
                break;
            }
            let sh_name_idx = read_u32(bytes, base, is_le) as usize;
            let sh_type = read_u32(bytes, base + 4, is_le);
            let sh_offset = if is_64 {
                read_u64(bytes, base + 24, is_le)
            } else {
                read_u32(bytes, base + 16, is_le) as u64
            };
            let sh_size = if is_64 {
                read_u64(bytes, base + 32, is_le)
            } else {
                read_u32(bytes, base + 20, is_le) as u64
            };
            let sh_entsize = if is_64 {
                read_u64(bytes, base + 56, is_le)
            } else {
                read_u32(bytes, base + 36, is_le) as u64
            };
            let sec_name = if shstrtab_off > 0 {
                read_cstr(bytes, shstrtab_off.saturating_add(sh_name_idx), 512)
            } else {
                format!("sec_{}", i)
            };

            let idx = sections.len();
            if sh_type == 11 || sec_name == ".dynsym" {
                dynsym_idx = Some(idx);
            }
            if sec_name == ".dynstr" {
                dynstr_idx = Some(idx);
            }
            if sh_type == 6 || sec_name == ".dynamic" {
                dynamic_idx = Some(idx);
            }

            sections.push(ElfSectionHeader {
                index: i,
                name: sec_name,
                sh_type: sht_name(sh_type),
                offset: sh_offset,
                size: sh_size,
                entsize: sh_entsize,
            });
        }
    }

    // 3. Dynamic symbols
    let mut exported_symbols = Vec::new();
    let mut imported_symbols = Vec::new();
    let mut jni_methods = Vec::new();
    let mut has_stack_canary = false;
    let mut has_fortify = false;

    if let (Some(ds_i), Some(str_i)) = (dynsym_idx, dynstr_idx) {
        let dynsym = &sections[ds_i];
        let dynstr = &sections[str_i];
        let dynsym_off = dynsym.offset as usize;
        let dynsym_size = dynsym.size as usize;
        let dynstr_off = dynstr.offset as usize;
        if dynsym_off.saturating_add(dynsym_size) <= bytes.len() {
            let sym_ent = if dynsym.entsize > 0 {
                dynsym.entsize as usize
            } else if is_64 {
                24
            } else {
                16
            };
            let count = (dynsym_size / sym_ent).min(8000);
            for i in 0..count {
                let s_base = dynsym_off + i * sym_ent;
                if s_base + sym_ent > bytes.len() {
                    break;
                }
                let st_name = read_u32(bytes, s_base, is_le) as usize;
                let st_info = if is_64 {
                    bytes[s_base + 4]
                } else {
                    bytes[s_base + 12]
                };
                let st_shndx = if is_64 {
                    read_u16(bytes, s_base + 6, is_le)
                } else {
                    read_u16(bytes, s_base + 14, is_le)
                };
                let st_value = if is_64 {
                    read_u64(bytes, s_base + 8, is_le)
                } else {
                    read_u32(bytes, s_base + 4, is_le) as u64
                };
                let st_size = if is_64 {
                    read_u64(bytes, s_base + 16, is_le)
                } else {
                    read_u32(bytes, s_base + 8, is_le) as u64
                };

                let sym_name = read_cstr(bytes, dynstr_off.saturating_add(st_name), 512);
                if sym_name.is_empty() {
                    continue;
                }
                if sym_name.contains("__stack_chk_fail") || sym_name.contains("__stack_chk_guard") {
                    has_stack_canary = true;
                }
                if sym_name.ends_with("_chk") {
                    has_fortify = true;
                }

                let bind = match st_info >> 4 {
                    1 => "GLOBAL",
                    2 => "WEAK",
                    _ => "LOCAL",
                };
                let sym_type = match st_info & 0x0f {
                    2 => "FUNC",
                    1 => "OBJECT",
                    _ => "OTHER",
                };
                let address = format!("0x{:08x}", st_value);
                let rec = ElfSymbol {
                    name: sym_name.clone(),
                    address: address.clone(),
                    size: st_size,
                    bind: bind.to_string(),
                    sym_type: sym_type.to_string(),
                };
                if st_shndx == 0 {
                    imported_symbols.push(rec);
                } else {
                    exported_symbols.push(rec);
                    if let Some(jni) = demangle_jni_symbol(&sym_name) {
                        jni_methods.push(JniMethodBinding {
                            is_jni: jni.is_jni,
                            jni_type: jni.jni_type,
                            class_name: jni.class_name,
                            method_name: jni.method_name,
                            symbol: sym_name,
                            address,
                            library: file_name.clone(),
                        });
                    }
                }
            }
        }
    }

    // 4. .dynamic section
    let mut needed_libraries = Vec::new();
    let mut so_name: Option<String> = None;
    let mut bind_now = false;

    if let (Some(dyn_i), Some(str_i)) = (dynamic_idx, dynstr_idx) {
        let dyn_sec = &sections[dyn_i];
        let dynstr_off = sections[str_i].offset as usize;
        let dyn_off = dyn_sec.offset as usize;
        let dyn_size = dyn_sec.size as usize;
        if dyn_off.saturating_add(dyn_size) <= bytes.len() {
            let dyn_ent = if is_64 { 16 } else { 8 };
            let count = dyn_size / dyn_ent;
            for i in 0..count {
                let d_base = dyn_off + i * dyn_ent;
                let d_tag = if is_64 {
                    read_u64(bytes, d_base, is_le)
                } else {
                    read_u32(bytes, d_base, is_le) as u64
                };
                let d_val = if is_64 {
                    read_u64(bytes, d_base + 8, is_le)
                } else {
                    read_u32(bytes, d_base + 4, is_le) as u64
                };
                if d_tag == 0 {
                    break;
                }
                if d_tag == 1 {
                    let lib = read_cstr(bytes, dynstr_off.saturating_add(d_val as usize), 512);
                    if !lib.is_empty() {
                        needed_libraries.push(lib);
                    }
                } else if d_tag == 14 {
                    so_name = Some(read_cstr(bytes, dynstr_off.saturating_add(d_val as usize), 512));
                } else if d_tag == 24
                    || (d_tag == 30 && (d_val & 0x8) != 0)
                    || (d_tag == 0x6fff_fffb && (d_val & 0x1) != 0)
                {
                    bind_now = true;
                }
            }
        }
    }

    let default_so = file_name.rsplit('/').next().unwrap_or(&file_name).to_string();
    Ok(ElfBinary {
        file_name,
        file_size: bytes.len(),
        bitness: if is_64 { "64-bit" } else { "32-bit" }.to_string(),
        endianness: if is_le { "Little Endian" } else { "Big Endian" }.to_string(),
        architecture: em_architecture(e_machine),
        elf_type: match e_type {
            3 => "DYN (Shared Object / PIE)".to_string(),
            2 => "EXEC".to_string(),
            other => format!("TYPE_{}", other),
        },
        entry_point: format!("0x{:x}", e_entry),
        so_name: so_name.unwrap_or(default_so),
        hardening: ElfHardening {
            pie: e_type == 3,
            nx: nx_enabled,
            relro: if has_gnu_relro {
                if bind_now {
                    "Full RELRO"
                } else {
                    "Partial RELRO"
                }
            } else {
                "None"
            }
            .to_string(),
            stack_canary: has_stack_canary,
            fortify: has_fortify,
        },
        needed_libraries,
        jni_methods,
        exported_symbols,
        imported_symbols,
        sections,
        program_headers,
        raw_bytes: bytes.to_vec(),
    })
}

// ==================== STATIC SECURITY AUDITOR ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingLocation {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_name: Option<String>,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityFinding {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub description: String,
    pub location: FindingLocation,
    pub cwe: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedUrl {
    pub url: String,
    pub dex: String,
    pub cleartext: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedSecret {
    #[serde(rename = "type")]
    pub secret_type: String,
    pub value: String,
    pub dex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditReport {
    pub score: u32,
    pub grade: String,
    pub findings: Vec<SecurityFinding>,
    pub extracted_urls: Vec<ExtractedUrl>,
    pub extracted_secrets: Vec<ExtractedSecret>,
}

fn match_secret_rules(s: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    let lower = s.to_ascii_lowercase();

    // 1. Hardcoded API Key / Bearer Token
    for kw in ["api_key", "api-key", "apikey", "secret", "token", "auth_token", "access_key"] {
        if let Some(pos) = lower.find(kw) {
            let rest = &s[pos + kw.len()..];
            if let Some(sep) = rest.find(|c| c == ':' || c == '=') {
                let after = rest[sep + 1..].trim_start().trim_start_matches(['\'', '"']);
                let tok_len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                    .count();
                if tok_len >= 12 {
                    hits.push("Hardcoded API Key / Bearer Token");
                    break;
                }
            }
        }
    }

    // 2. AWS Access Key ID (AKIA + 16 uppercase alnum)
    if let Some(pos) = s.find("AKIA") {
        let tail = &s[pos + 4..];
        if tail.len() >= 16 && tail.bytes().take(16).all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
            hits.push("AWS Access Key ID");
        }
    }

    // 3. Google Cloud / Firebase API Key (AIza + 35 chars)
    if let Some(pos) = s.find("AIza") {
        let tail = &s[pos + 4..];
        if tail.len() >= 35
            && tail
                .bytes()
                .take(35)
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            hits.push("Google Cloud / Firebase API Key");
        }
    }

    // 4. Private Key PEM Block
    if s.contains("-----BEGIN PRIVATE KEY-----")
        || s.contains("-----BEGIN RSA PRIVATE KEY-----")
        || s.contains("-----BEGIN EC PRIVATE KEY-----")
    {
        hits.push("Private Key PEM Block");
    }

    // 5. Hardcoded AES/HMAC Master Secret
    for kw in ["aes_key", "master_key", "hmac_secret", "vault_secret"] {
        if let Some(pos) = lower.find(kw) {
            let rest = &s[pos + kw.len()..];
            let cnt = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b':' | b'=' | b'-'))
                .count();
            if cnt >= 4 {
                hits.push("Hardcoded AES/HMAC Master Secret");
                break;
            }
        }
    }

    hits
}

pub fn run_static_security_audit(
    manifest: Option<&ManifestInfo>,
    dex_files: &[DexFile],
    elf_files: &[ElfBinary],
    signing_block: Option<&ApkSigningBlock>,
) -> SecurityAuditReport {
    let mut findings: Vec<SecurityFinding> = Vec::new();
    let mut score: u32 = 100;

    let mut add_finding = |severity: &str,
                           category: &str,
                           title: String,
                           description: String,
                           location: FindingLocation,
                           cwe: &str,
                           remediation: &str| {
        let weight = match severity {
            "CRITICAL" => 18,
            "HIGH" => 12,
            "MEDIUM" => 6,
            "LOW" => 2,
            _ => 0,
        };
        score = score.saturating_sub(weight);
        findings.push(SecurityFinding {
            id: format!("F-{:03}", findings.len() + 1),
            severity: severity.to_string(),
            category: category.to_string(),
            title,
            description,
            location,
            cwe: cwe.to_string(),
            remediation: remediation.to_string(),
        });
    };

    // 1. Manifest checks
    if let Some(mf) = manifest {
        if mf.debuggable {
            add_finding(
                "CRITICAL",
                "Manifest / Build Config",
                "Application is Debuggable (android:debuggable=\"true\")".into(),
                "Enabling android:debuggable in production allows local attackers or untrusted apps with shell access to attach JDWP debuggers, dump memory, and execute arbitrary code in the app context.".into(),
                FindingLocation {
                    file: "AndroidManifest.xml".into(),
                    class_name: None,
                    method_name: None,
                    target: "<application android:debuggable=\"true\">".into(),
                },
                "CWE-489 / MASVS-RESILIENCE-2",
                "Set android:debuggable=\"false\" in release build variants.",
            );
        }
        if mf.uses_cleartext_traffic {
            add_finding(
                "HIGH",
                "Network Security",
                "Cleartext HTTP Traffic Permitted (android:usesCleartextTraffic=\"true\")".into(),
                "The application explicitly permits unencrypted HTTP network connections, exposing sensitive API traffic to Man-in-the-Middle (MitM) interception.".into(),
                FindingLocation {
                    file: "AndroidManifest.xml".into(),
                    class_name: None,
                    method_name: None,
                    target: "<application android:usesCleartextTraffic=\"true\">".into(),
                },
                "CWE-319 / MASVS-NETWORK-1",
                "Disable usesCleartextTraffic and enforce TLS 1.2/1.3 via network_security_config.xml.",
            );
        }
        if mf.allow_backup {
            add_finding(
                "MEDIUM",
                "Data Storage",
                "ADB Backup Enabled (android:allowBackup=\"true\")".into(),
                "Allowing full application data backup via adb allows anyone with USB debugging access to extract SharedPreferences, SQLite databases, and tokens.".into(),
                FindingLocation {
                    file: "AndroidManifest.xml".into(),
                    class_name: None,
                    method_name: None,
                    target: "<application android:allowBackup=\"true\">".into(),
                },
                "CWE-530 / MASVS-STORAGE-2",
                "Set android:allowBackup=\"false\" or configure restrictive <data-extraction-rules>.",
            );
        }

        let groups = [
            ("Activity", &mf.activities),
            ("Service", &mf.services),
            ("BroadcastReceiver", &mf.receivers),
            ("ContentProvider", &mf.providers),
        ];
        for (ctype, list) in groups {
            for comp in list {
                if comp.exported && !comp.is_main_launcher && comp.permission.is_none() {
                    let sev = if ctype == "ContentProvider" || ctype == "Service" {
                        "HIGH"
                    } else {
                        "MEDIUM"
                    };
                    add_finding(
                        sev,
                        "IPC / Component Exposure",
                        format!("Exported {} Without Permission Restriction: {}", ctype, comp.short_name),
                        format!("Component \"{}\" is exported and accessible to any third-party app on the device without requiring a custom or signature permission.", comp.name),
                        FindingLocation {
                            file: "AndroidManifest.xml".into(),
                            class_name: Some(comp.name.clone()),
                            method_name: None,
                            target: comp.name.clone(),
                        },
                        "CWE-926 / MASVS-PLATFORM-1",
                        "Set android:exported=\"false\" if internal, or enforce a signature-level android:permission.",
                    );
                }
            }
        }
    }

    // 2. DEX strings & bytecode checks
    let mut extracted_urls = Vec::new();
    let mut extracted_secrets = Vec::new();

    for dex in dex_files {
        for s in &dex.strings {
            let lower = s.to_ascii_lowercase();
            if (lower.starts_with("http://") || lower.starts_with("https://"))
                && !s.contains([' ', '\t', '\n', '\r', '"', '\'', '<', '>'])
            {
                let is_http = lower.starts_with("http://") && !lower.contains("schemas.android.com");
                extracted_urls.push(ExtractedUrl {
                    url: s.clone(),
                    dex: dex.dex_name.clone(),
                    cleartext: is_http,
                });
                if is_http {
                    let preview: String = s.chars().take(60).collect();
                    add_finding(
                        "MEDIUM",
                        "Network Security",
                        format!("Hardcoded Cleartext HTTP Endpoint: {}", preview),
                        format!("Found unencrypted HTTP URL \"{}\" in {} string pool.", s, dex.dex_name),
                        FindingLocation {
                            file: dex.dex_name.clone(),
                            class_name: None,
                            method_name: None,
                            target: s.clone(),
                        },
                        "CWE-319 / MASVS-NETWORK-1",
                        "Migrate endpoint to HTTPS (TLS).",
                    );
                }
            }
            for rule_name in match_secret_rules(s) {
                extracted_secrets.push(ExtractedSecret {
                    secret_type: rule_name.to_string(),
                    value: s.clone(),
                    dex: dex.dex_name.clone(),
                });
                let preview: String = s.chars().take(64).collect();
                add_finding(
                    "HIGH",
                    "Hardcoded Credentials",
                    format!("{} Detected in DEX String Pool", rule_name),
                    format!("Constant string matching sensitive credential pattern found: \"{}\"", preview),
                    FindingLocation {
                        file: dex.dex_name.clone(),
                        class_name: None,
                        method_name: None,
                        target: s.clone(),
                    },
                    "CWE-798 / MASVS-STORAGE-1",
                    "Never embed static API keys or cryptographic keys in DEX bytecode; fetch ephemeral tokens or use Android Keystore.",
                );
            }
        }

        for cls in &dex.classes {
            for m in cls.all_methods() {
                let Some(ref code) = m.code else { continue };
                for ins in &code.instructions {
                    match &ins.ref_obj {
                        InsnRef::String(str_val) => {
                            let up = str_val.to_ascii_uppercase();
                            if up.contains("AES/ECB") || up == "DES" || up.starts_with("DES/") {
                                add_finding(
                                    "HIGH",
                                    "Cryptography",
                                    format!("Insecure Cipher Mode ({}) in {}.{}()", str_val, cls.simple_name, m.name),
                                    format!("ECB mode or DES cipher (\"{}\") lacks semantic security and leaks plaintext block patterns.", str_val),
                                    FindingLocation {
                                        file: dex.dex_name.clone(),
                                        class_name: Some(cls.full_name.clone()),
                                        method_name: Some(m.name.clone()),
                                        target: format!("{}.{}", cls.full_name, m.name),
                                    },
                                    "CWE-327 / MASVS-CRYPTO-1",
                                    "Use AES/GCM/NoPadding with a 96-bit random IV and 128-bit authentication tag.",
                                );
                            }
                            if matches!(up.as_str(), "MD5" | "SHA1" | "SHA-1") {
                                add_finding(
                                    "MEDIUM",
                                    "Cryptography",
                                    format!("Weak Hash Algorithm ({}) in {}.{}()", str_val, cls.simple_name, m.name),
                                    format!("Cryptographically broken digest \"{}\" used in {}.{}().", str_val, cls.full_name, m.name),
                                    FindingLocation {
                                        file: dex.dex_name.clone(),
                                        class_name: Some(cls.full_name.clone()),
                                        method_name: Some(m.name.clone()),
                                        target: format!("{}.{}", cls.full_name, m.name),
                                    },
                                    "CWE-328 / MASVS-CRYPTO-1",
                                    "Use SHA-256, SHA-384, or SHA-512.",
                                );
                            }
                        }
                        InsnRef::Method(m_ref) => {
                            let sig = &m_ref.signature;
                            let loc = || FindingLocation {
                                file: dex.dex_name.clone(),
                                class_name: Some(cls.full_name.clone()),
                                method_name: Some(m.name.clone()),
                                target: format!("{}.{}", cls.full_name, m.name),
                            };
                            if sig.contains("Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V") {
                                add_finding(
                                    "MEDIUM",
                                    "WebView Security",
                                    format!("WebView JavaScript Enabled in {}.{}()", cls.simple_name, m.name),
                                    "Enabling JavaScript in WebView can lead to XSS or bridge exploitation if untrusted URLs or intent extras are loaded.".into(),
                                    loc(),
                                    "CWE-79 / MASVS-PLATFORM-2",
                                    "Restrict WebView navigation to trusted HTTPS origins and disable file/universal access.",
                                );
                            }
                            if sig.contains("Landroid/webkit/WebView;->addJavascriptInterface(") {
                                add_finding(
                                    "HIGH",
                                    "WebView Security",
                                    format!("WebView Native JavaScript Bridge Exposed in {}.{}()", cls.simple_name, m.name),
                                    "addJavascriptInterface exposes Java object methods to JavaScript executing inside the WebView.".into(),
                                    loc(),
                                    "CWE-749 / MASVS-PLATFORM-2",
                                    "Ensure @JavascriptInterface methods validate caller origin and only load pinned HTTPS content.",
                                );
                            }
                            if sig.contains("Landroid/database/sqlite/SQLiteDatabase;->rawQuery(")
                                || sig.contains("Landroid/database/sqlite/SQLiteDatabase;->execSQL(")
                            {
                                add_finding(
                                    "HIGH",
                                    "SQL Injection",
                                    format!("Raw SQL Query Execution in {}.{}()", cls.simple_name, m.name),
                                    format!("Direct invocation of {}() detected in {}.{}(). If user input is concatenated into the SQL string, local SQL injection is possible.", m_ref.name, cls.full_name, m.name),
                                    loc(),
                                    "CWE-89 / MASVS-CODE-4",
                                    "Use parameterized queries with \"?\" placeholders or SQLiteStatement bindings.",
                                );
                            }
                            if sig.contains("Ljava/lang/Runtime;->exec(")
                                || sig.contains("Ljava/lang/ProcessBuilder;-><init>")
                            {
                                add_finding(
                                    "HIGH",
                                    "Command Execution",
                                    format!("OS Shell Command Execution in {}.{}()", cls.simple_name, m.name),
                                    format!("Invocation of {}.{}() executes native OS processes.", m_ref.class_name, m_ref.name),
                                    loc(),
                                    "CWE-78 / MASVS-CODE-4",
                                    "Avoid shell command execution or strictly whitelist arguments.",
                                );
                            }
                            if sig.contains("Ldalvik/system/DexClassLoader;-><init>")
                                || sig.contains("Ldalvik/system/InMemoryDexClassLoader;-><init>")
                            {
                                add_finding(
                                    "MEDIUM",
                                    "Dynamic Code Loading",
                                    format!("Dynamic DEX ClassLoader in {}.{}()", cls.simple_name, m.name),
                                    "Application dynamically loads executable DEX bytecode at runtime.".into(),
                                    loc(),
                                    "CWE-470 / MASVS-CODE-2",
                                    "Verify cryptographic signatures of dynamically loaded code and store exclusively in app-private read-only storage.",
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // 3. ELF checks
    for elf in elf_files {
        if !elf.hardening.stack_canary {
            add_finding(
                "LOW",
                "Native Binary Hardening",
                format!("Missing Stack Canary in {}", elf.file_name),
                format!("Native library {} ({}) does not reference __stack_chk_fail stack protector symbols.", elf.file_name, elf.architecture),
                FindingLocation {
                    file: elf.file_name.clone(),
                    class_name: None,
                    method_name: None,
                    target: elf.file_name.clone(),
                },
                "CWE-121 / MASVS-CODE-3",
                "Compile NDK C/C++ code with -fstack-protector-strong.",
            );
        }
    }

    // 4. APK Signing checks
    let signed_v2_or_v3 = signing_block
        .map(|sb| sb.v2_signed || sb.v3_signed)
        .unwrap_or(false);
    if !signed_v2_or_v3 {
        add_finding(
            "MEDIUM",
            "APK Integrity & Signing",
            "Missing APK Signature Scheme v2 / v3 Block".into(),
            "APK relies only on legacy JAR signing (v1) or is unsigned, making it susceptible to Janus-style ZIP/DEX injection on older Android versions.".into(),
            FindingLocation {
                file: "APK Signing Block".into(),
                class_name: None,
                method_name: None,
                target: "META-INF/".into(),
            },
            "CWE-347 / MASVS-RESILIENCE-1",
            "Sign APK with apksigner enabling v2 and v3 signature schemes.",
        );
    }

    let grade = match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        45..=59 => "D",
        _ => "F",
    }
    .to_string();

    SecurityAuditReport {
        score,
        grade,
        findings,
        extracted_urls,
        extracted_secrets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::{analyze_manifest, parse_axml, parse_resources_arsc};
    use crate::dex::parse_dex_file;
    use crate::zip::ApkArchive;
    use std::path::PathBuf;

    #[test]
    fn test_sample_elf_and_audit() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let apk_bytes = std::fs::read(root.join("ArgonVault_v2.4.1_sample.apk")).unwrap();
        let apk = ApkArchive::parse(apk_bytes, "ArgonVault_v2.4.1_sample.apk").unwrap();
        let arsc = parse_resources_arsc(&apk.extract_entry("resources.arsc").unwrap()).unwrap();
        let axml = parse_axml(&apk.extract_entry("AndroidManifest.xml").unwrap(), Some(&arsc)).unwrap();
        let mf = analyze_manifest(&axml);
        let dex = parse_dex_file(&apk.extract_entry("classes.dex").unwrap(), "classes.dex", Some(&arsc)).unwrap();
        let elf_bytes = apk.extract_entry("lib/arm64-v8a/libnative-vault.so").unwrap();
        let elf = parse_elf_binary(&elf_bytes, "lib/arm64-v8a/libnative-vault.so").unwrap();

        assert_eq!(elf.bitness, "64-bit");
        assert_eq!(elf.architecture, "ARM64 (AArch64)");
        assert!(!elf.jni_methods.is_empty());

        let report = run_static_security_audit(Some(&mf), &[dex], &[elf], Some(&apk.meta.signing_block));
        assert!(report.findings.len() >= 5);
    }
}
