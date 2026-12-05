//! Advanced Static & Native Analysis Engine:
//! - Multi-Hop Worklist Inter-Procedural SSA Source-to-Sink Taint Analysis
//! - Dalvik XOR Byte-Array String Decryptor
//! - CFG Dominator Tree & McCabe Cyclomatic Complexity
//! - ARM64 (AArch64) Machine Code Disassembler & Pseudo-C Decompiler
//! - Cryptographic Constant / S-Box Scanner
//! - CycloneDX v1.5 SBOM, SARIF v2.1.0 & Frida Hook Script Exporters

use crate::axml::ManifestInfo;
use crate::dex::cfg::MethodCfg;
use crate::dex::{DexFile, InsnLiteral, InsnRef, Payload};
use crate::elf::{ElfBinary, SecurityAuditReport};
use crate::zip::{bytes_to_hex, ApkArchiveMeta};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

// ==================== 1. INTER-PROCEDURAL SSA TAINT ENGINE ====================

#[allow(dead_code)]
struct TaintSourceDef {
    prefix: &'static str,
    label: &'static str,
    category: &'static str,
    risk: &'static str,
}

struct TaintSinkDef {
    prefix: &'static str,
    label: &'static str,
    vuln: &'static str,
    severity: &'static str,
}

const TAINT_SOURCES: &[TaintSourceDef] = &[
    TaintSourceDef {
        prefix: "Landroid/content/Intent;->getStringExtra",
        label: "Intent Extra (IPC Input)",
        category: "IPC_INPUT",
        risk: "HIGH",
    },
    TaintSourceDef {
        prefix: "Landroid/content/Intent;->getData",
        label: "Intent Deep-Link URI",
        category: "URI_INPUT",
        risk: "HIGH",
    },
    TaintSourceDef {
        prefix: "Landroid/net/Uri;->getQueryParameter",
        label: "URI Query Parameter",
        category: "URI_INPUT",
        risk: "HIGH",
    },
    TaintSourceDef {
        prefix: "Landroid/content/SharedPreferences;->getString",
        label: "SharedPreferences Storage",
        category: "STORAGE_SOURCE",
        risk: "MEDIUM",
    },
    TaintSourceDef {
        prefix: "Landroid/database/Cursor;->getString",
        label: "SQLite Cursor Column",
        category: "DB_SOURCE",
        risk: "MEDIUM",
    },
    TaintSourceDef {
        prefix: "Landroid/widget/EditText;->getText",
        label: "User UI Text Input",
        category: "UI_INPUT",
        risk: "MEDIUM",
    },
    TaintSourceDef {
        prefix: "Lcom/argon/vault/NativeBridge;->deriveHardwareKey",
        label: "Hardware TEE Derived Key",
        category: "SENSITIVE_SECRET",
        risk: "CRITICAL",
    },
];

const TAINT_SINKS: &[TaintSinkDef] = &[
    TaintSinkDef {
        prefix: "Landroid/database/sqlite/SQLiteDatabase;->rawQuery",
        label: "SQLite rawQuery() Sink",
        vuln: "SQL Injection (CWE-89)",
        severity: "CRITICAL",
    },
    TaintSinkDef {
        prefix: "Landroid/database/sqlite/SQLiteDatabase;->execSQL",
        label: "SQLite execSQL() Sink",
        vuln: "SQL Injection (CWE-89)",
        severity: "CRITICAL",
    },
    TaintSinkDef {
        prefix: "Landroid/webkit/WebView;->loadUrl",
        label: "WebView.loadUrl() Sink",
        vuln: "Cross-Site Scripting / Arbitrary Navigation (CWE-79)",
        severity: "HIGH",
    },
    TaintSinkDef {
        prefix: "Landroid/webkit/WebView;->evaluateJavascript",
        label: "WebView.evaluateJavascript() Sink",
        vuln: "DOM XSS / Code Injection (CWE-94)",
        severity: "CRITICAL",
    },
    TaintSinkDef {
        prefix: "Ljava/lang/Runtime;->exec",
        label: "Runtime.exec() OS Command Sink",
        vuln: "OS Command Injection (CWE-78)",
        severity: "CRITICAL",
    },
    TaintSinkDef {
        prefix: "Landroid/util/Log;->",
        label: "Android System Logcat Sink",
        vuln: "Sensitive Data Exposure in Logs (CWE-532)",
        severity: "MEDIUM",
    },
    TaintSinkDef {
        prefix: "Ljava/net/URL;-><init>",
        label: "Network URL Connection Sink",
        vuln: "Data Exfiltration / SSRF (CWE-918)",
        severity: "HIGH",
    },
    TaintSinkDef {
        prefix: "Ljavax/crypto/spec/SecretKeySpec;-><init>",
        label: "Cryptographic Key Material Sink",
        vuln: "Predictable / Static Key Material (CWE-321)",
        severity: "HIGH",
    },
    TaintSinkDef {
        prefix: "Lcom/argon/vault/NativeBridge;->deriveHardwareKey",
        label: "JNI Hardware Key Derivation Sink",
        vuln: "Unvalidated Input to Native TEE Key Derivation (CWE-20 / MASVS-CRYPTO-1)",
        severity: "HIGH",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaintFlow {
    pub id: String,
    pub severity: String,
    pub vulnerability: String,
    pub class_name: String,
    pub method_name: String,
    pub source: String,
    pub sink: String,
    pub sink_pc: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone)]
struct SinkSummary {
    sink_idx: usize,
    callee_sig: String,
    via_hop: String,
}

#[derive(Debug, Clone, Default)]
struct MethodSummary {
    returns_param_taint: FxHashSet<usize>,
    param_to_sink: FxHashMap<usize, SinkSummary>,
}

#[derive(Debug, Clone)]
struct TaintRecord {
    source_label: String,
    steps: Vec<String>,
}

pub fn run_taint_analysis(dex_files: &[DexFile]) -> Vec<TaintFlow> {
    let mut taint_flows: Vec<TaintFlow> = Vec::new();
    let mut global_tainted_fields: FxHashMap<String, TaintRecord> = FxHashMap::default();
    let mut method_summaries: FxHashMap<String, MethodSummary> = FxHashMap::default();

    struct MethodEntry<'a> {
        cls_simple: &'a str,
        method: &'a crate::dex::DexMethod,
        sig: String,
    }

    let mut all_entries: Vec<MethodEntry<'_>> = Vec::new();
    for dex in dex_files {
        for cls in &dex.classes {
            for method in cls.all_methods() {
                if method.code.is_none() {
                    continue;
                }
                let sig = format!(
                    "{}->{}({}){}",
                    cls.descriptor,
                    method.name,
                    method.proto.parameters.join(""),
                    method.proto.return_type
                );
                method_summaries.insert(sig.clone(), MethodSummary::default());
                all_entries.push(MethodEntry {
                    cls_simple: &cls.simple_name,
                    method,
                    sig,
                });
            }
        }
    }

    // Pass 1: Fixed-point worklist iteration (up to 6 hops)
    for _iter in 0..6 {
        let mut changed = false;
        for entry in &all_entries {
            let Some(code) = entry.method.code.as_ref() else {
                continue;
            };
            let param_start = code.registers_size.saturating_sub(code.ins_size) as usize;
            let mut reg_param_origin: FxHashMap<usize, usize> = FxHashMap::default();
            for slot in 0..(code.ins_size as usize) {
                reg_param_origin.insert(param_start + slot, slot);
            }
            let mut pending_return_origin: Option<usize> = None;

            let mut new_returns: Vec<usize> = Vec::new();
            let mut new_sinks: Vec<(usize, SinkSummary)> = Vec::new();

            for ins in &code.instructions {
                let op = ins.opcode;
                if (0x01..=0x09).contains(&op) {
                    if let Some(&orig) = reg_param_origin.get(&ins.v_b) {
                        reg_param_origin.insert(ins.v_a, orig);
                    } else {
                        reg_param_origin.remove(&ins.v_a);
                    }
                } else if (0x0a..=0x0c).contains(&op) {
                    if let Some(orig) = pending_return_origin.take() {
                        reg_param_origin.insert(ins.v_a, orig);
                    } else {
                        reg_param_origin.remove(&ins.v_a);
                    }
                } else if (0x6e..=0x78).contains(&op) {
                    pending_return_origin = None;
                    if let InsnRef::Method(m_ref) = &ins.ref_obj {
                        let callee_sig = &m_ref.signature;
                        let arg_origins: Vec<usize> = ins
                            .args
                            .iter()
                            .filter_map(|r| reg_param_origin.get(r).copied())
                            .collect();

                        if !arg_origins.is_empty()
                            && (m_ref.class_name == "java.lang.StringBuilder"
                                || m_ref.class_name == "java.lang.String"
                                || m_ref.name.starts_with("build")
                                || m_ref.name.starts_with("format"))
                        {
                            pending_return_origin = Some(arg_origins[0]);
                            if let Some(&r0) = ins.args.first() {
                                reg_param_origin.insert(r0, arg_origins[0]);
                            }
                        } else if let Some(callee_sum) = method_summaries.get(callee_sig) {
                            for (a_idx, r) in ins.args.iter().enumerate() {
                                if let Some(&caller_origin) = reg_param_origin.get(r) {
                                    if callee_sum.returns_param_taint.contains(&a_idx) {
                                        pending_return_origin = Some(caller_origin);
                                    }
                                    if let Some(sub_sink) = callee_sum.param_to_sink.get(&a_idx) {
                                        let short_cls = m_ref
                                            .class_name
                                            .rsplit('.')
                                            .next()
                                            .unwrap_or(&m_ref.class_name);
                                        new_sinks.push((
                                            caller_origin,
                                            SinkSummary {
                                                sink_idx: sub_sink.sink_idx,
                                                callee_sig: sub_sink.callee_sig.clone(),
                                                via_hop: format!("{}.{}()", short_cls, m_ref.name),
                                            },
                                        ));
                                    }
                                }
                            }
                        }

                        if let Some((sink_idx, _)) = TAINT_SINKS
                            .iter()
                            .enumerate()
                            .find(|(_, snk)| callee_sig.starts_with(snk.prefix))
                        {
                            if let Some(&origin_slot) = arg_origins.first() {
                                new_sinks.push((
                                    origin_slot,
                                    SinkSummary {
                                        sink_idx,
                                        callee_sig: callee_sig.clone(),
                                        via_hop: format!("{}.{}()", entry.cls_simple, entry.method.name),
                                    },
                                ));
                            }
                        }
                    }
                } else if (0x0f..=0x11).contains(&op) {
                    if let Some(&slot) = reg_param_origin.get(&ins.v_a) {
                        new_returns.push(slot);
                    }
                }
            }

            if let Some(sum) = method_summaries.get_mut(&entry.sig) {
                for slot in new_returns {
                    if sum.returns_param_taint.insert(slot) {
                        changed = true;
                    }
                }
                for (slot, sink) in new_sinks {
                    if let std::collections::hash_map::Entry::Vacant(e) = sum.param_to_sink.entry(slot) {
                        e.insert(sink);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 2: Full intra- and inter-procedural SSA taint flow extraction
    let mut emitted_keys: FxHashSet<String> = FxHashSet::default();

    for dex in dex_files {
        for cls in &dex.classes {
            let mut tainted_fields: FxHashMap<String, TaintRecord> = FxHashMap::default();
            for method in cls.all_methods() {
                let Some(code) = method.code.as_ref() else {
                    continue;
                };
                let param_start = code.registers_size.saturating_sub(code.ins_size) as usize;
                let mut reg_taint: FxHashMap<usize, TaintRecord> = FxHashMap::default();

                let mut p_cursor = if method.is_static {
                    param_start
                } else {
                    param_start + 1
                };
                for (p_idx, p_desc) in method.proto.parameters.iter().enumerate() {
                    if matches!(
                        p_desc.as_str(),
                        "Ljava/lang/String;" | "Landroid/content/Intent;" | "Landroid/net/Uri;"
                    ) {
                        let short_t = p_desc
                            .rsplit('/')
                            .next()
                            .unwrap_or(p_desc)
                            .trim_end_matches(';');
                        reg_taint.insert(
                            p_cursor,
                            TaintRecord {
                                source_label: format!(
                                    "Method Parameter arg{} ({}.{})",
                                    p_idx, cls.simple_name, method.name
                                ),
                                steps: vec![format!(
                                    "[Entry] Parameter p{} (arg{}: {}) enters {}.{}()",
                                    p_cursor.saturating_sub(param_start),
                                    p_idx,
                                    short_t,
                                    cls.simple_name,
                                    method.name
                                )],
                            },
                        );
                    }
                    p_cursor += if p_desc == "J" || p_desc == "D" { 2 } else { 1 };
                }

                let mut pending_invoke_taint: Option<TaintRecord> = None;

                for ins in &code.instructions {
                    let op = ins.opcode;
                    let pc_hex = format!("0x{:04x}", ins.pc);

                    if (0x01..=0x09).contains(&op) {
                        if let Some(prev) = reg_taint.get(&ins.v_b).cloned() {
                            let mut steps = prev.steps;
                            steps.push(format!(
                                "[{}] {}: propagates taint v{} → v{}",
                                pc_hex, ins.name, ins.v_b, ins.v_a
                            ));
                            reg_taint.insert(
                                ins.v_a,
                                TaintRecord {
                                    source_label: prev.source_label,
                                    steps,
                                },
                            );
                        } else {
                            reg_taint.remove(&ins.v_a);
                        }
                    } else if (0x0a..=0x0c).contains(&op) {
                        if let Some(mut pt) = pending_invoke_taint.take() {
                            pt.steps.push(format!(
                                "[{}] {}: captures tainted result into v{}",
                                pc_hex, ins.name, ins.v_a
                            ));
                            reg_taint.insert(ins.v_a, pt);
                        } else {
                            reg_taint.remove(&ins.v_a);
                        }
                    } else if op == 0x1a || op == 0x1b {
                        let s_val = match &ins.ref_obj {
                            InsnRef::String(s) => s.as_str(),
                            _ => "",
                        };
                        let trimmed_up = s_val.trim_start().to_ascii_uppercase();
                        let is_sql = ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "CREATE ", "DROP "]
                            .iter()
                            .any(|kw| trimmed_up.starts_with(kw));
                        let is_secret = !is_sql
                            && (s_val.contains("AIza")
                                || s_val.contains("AKIA")
                                || trimmed_up.contains("SECRET_KEY")
                                || trimmed_up.contains("MASTER_KEY")
                                || trimmed_up.contains("PRIVATE_KEY"));
                        if is_secret {
                            let preview: String = s_val.chars().take(28).collect();
                            reg_taint.insert(
                                ins.v_a,
                                TaintRecord {
                                    source_label: format!("Hardcoded Credential (\"{}...\")", preview),
                                    steps: vec![format!(
                                        "[{}] const-string loads secret into v{}",
                                        pc_hex, ins.v_a
                                    )],
                                },
                            );
                        } else if s_val.starts_with("http://") && !s_val.contains("schemas.android.com") {
                            let preview: String = s_val.chars().take(36).collect();
                            reg_taint.insert(
                                ins.v_a,
                                TaintRecord {
                                    source_label: format!("Cleartext HTTP Endpoint (\"{}...\")", preview),
                                    steps: vec![format!(
                                        "[{}] const-string loads cleartext HTTP URL into v{}",
                                        pc_hex, ins.v_a
                                    )],
                                },
                            );
                        } else {
                            reg_taint.remove(&ins.v_a);
                        }
                    } else if (0x52..=0x58).contains(&op) || (0x60..=0x66).contains(&op) {
                        if let InsnRef::Field(f) = &ins.ref_obj {
                            let g_key = format!("{}->{}", f.class_descriptor, f.name);
                            if let Some(ft) = tainted_fields
                                .get(&f.name)
                                .or_else(|| global_tainted_fields.get(&g_key))
                                .cloned()
                            {
                                let mut steps = ft.steps;
                                steps.push(format!(
                                    "[{}] {}: loads tainted field {} into v{}",
                                    pc_hex, ins.name, f.name, ins.v_a
                                ));
                                reg_taint.insert(
                                    ins.v_a,
                                    TaintRecord {
                                        source_label: ft.source_label,
                                        steps,
                                    },
                                );
                            }
                        }
                    } else if (0x59..=0x5f).contains(&op) || (0x67..=0x6d).contains(&op) {
                        if let InsnRef::Field(f) = &ins.ref_obj {
                            if let Some(rt) = reg_taint.get(&ins.v_a).cloned() {
                                let mut steps = rt.steps;
                                steps.push(format!(
                                    "[{}] {}: stores taint from v{} into field {}",
                                    pc_hex, ins.name, ins.v_a, f.name
                                ));
                                let updated = TaintRecord {
                                    source_label: rt.source_label,
                                    steps,
                                };
                                tainted_fields.insert(f.name.clone(), updated.clone());
                                global_tainted_fields
                                    .insert(format!("{}->{}", f.class_descriptor, f.name), updated);
                            }
                        }
                    } else if (0x6e..=0x78).contains(&op) {
                        pending_invoke_taint = None;
                        if let InsnRef::Method(m_ref) = &ins.ref_obj {
                            let sig = &m_ref.signature;
                            let callee_sum = method_summaries.get(sig);

                            if let Some(src) = TAINT_SOURCES.iter().find(|s| sig.starts_with(s.prefix)) {
                                pending_invoke_taint = Some(TaintRecord {
                                    source_label: src.label.to_string(),
                                    steps: vec![format!(
                                        "[{}] Source API invoked: {}.{}()",
                                        pc_hex, m_ref.class_name, m_ref.name
                                    )],
                                });
                            }

                            let tainted_args: Vec<usize> = ins
                                .args
                                .iter()
                                .copied()
                                .filter(|r| reg_taint.contains_key(r))
                                .collect();
                            if !tainted_args.is_empty() {
                                let preferred_reg = if ins.args.len() > 1 && reg_taint.contains_key(&ins.args[1]) {
                                    ins.args[1]
                                } else {
                                    tainted_args[0]
                                };
                                let primary = reg_taint.get(&preferred_reg).unwrap().clone();
                                let touches_prop = m_ref.class_name == "java.lang.StringBuilder"
                                    || m_ref.class_name == "java.lang.String"
                                    || m_ref.name.starts_with("build")
                                    || m_ref.name.starts_with("format")
                                    || callee_sum
                                        .map(|s| !s.returns_param_taint.is_empty())
                                        .unwrap_or(false);

                                if touches_prop {
                                    let short_cls = m_ref
                                        .class_name
                                        .rsplit('.')
                                        .next()
                                        .unwrap_or(&m_ref.class_name);
                                    let mut steps = primary.steps.clone();
                                    steps.push(format!(
                                        "[{}] Taint propagated via {}.{}()",
                                        pc_hex, short_cls, m_ref.name
                                    ));
                                    let propagated = TaintRecord {
                                        source_label: primary.source_label.clone(),
                                        steps,
                                    };
                                    if let Some(&r0) = ins.args.first() {
                                        reg_taint.insert(r0, propagated.clone());
                                    }
                                    pending_invoke_taint = Some(propagated);
                                }

                                if let Some(snk) = TAINT_SINKS.iter().find(|s| sig.starts_with(s.prefix)) {
                                    let dedup = format!("{}#{}#{}#{}", cls.full_name, method.name, pc_hex, snk.label);
                                    if emitted_keys.insert(dedup) {
                                        let short_cls = m_ref
                                            .class_name
                                            .rsplit('.')
                                            .next()
                                            .unwrap_or(&m_ref.class_name);
                                        let mut steps = primary.steps.clone();
                                        steps.push(format!(
                                            "[{}] SINK REACHED: Tainted register passed to {}",
                                            pc_hex, m_ref.signature
                                        ));
                                        taint_flows.push(TaintFlow {
                                            id: format!("TF-{:03}", taint_flows.len() + 1),
                                            severity: snk.severity.to_string(),
                                            vulnerability: snk.vuln.to_string(),
                                            class_name: cls.full_name.clone(),
                                            method_name: method.name.clone(),
                                            source: primary.source_label.clone(),
                                            sink: format!("{} ({}.{})", snk.label, short_cls, m_ref.name),
                                            sink_pc: pc_hex.clone(),
                                            steps,
                                        });
                                    }
                                } else if let Some(csum) = callee_sum {
                                    for (a_idx, r) in ins.args.iter().enumerate() {
                                        if let (Some(t_info), Some(trans)) =
                                            (reg_taint.get(r), csum.param_to_sink.get(&a_idx))
                                        {
                                            let snk = &TAINT_SINKS[trans.sink_idx];
                                            let dedup = format!(
                                                "{}#{}#{}#{}",
                                                cls.full_name, method.name, pc_hex, snk.label
                                            );
                                            if emitted_keys.insert(dedup) {
                                                let mut steps = t_info.steps.clone();
                                                steps.push(format!(
                                                    "[{}] Inter-procedural call → {}",
                                                    pc_hex, m_ref.signature
                                                ));
                                                steps.push(format!(
                                                    "[Transitive] SINK REACHED inside {}: {}",
                                                    trans.via_hop, trans.callee_sig
                                                ));
                                                taint_flows.push(TaintFlow {
                                                    id: format!("TF-{:03}", taint_flows.len() + 1),
                                                    severity: snk.severity.to_string(),
                                                    vulnerability: snk.vuln.to_string(),
                                                    class_name: cls.full_name.clone(),
                                                    method_name: method.name.clone(),
                                                    source: t_info.source_label.clone(),
                                                    sink: format!("{} (via {})", snk.label, trans.via_hop),
                                                    sink_pc: pc_hex.clone(),
                                                    steps,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    taint_flows
}

// ==================== 2. DALVIK XOR STRING DECRYPTOR ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedStringHit {
    pub class_name: String,
    pub method_name: String,
    pub payload_pc: String,
    pub cipher_type: String,
    pub key_hex: String,
    pub encrypted_hex: String,
    pub decrypted: String,
}

pub fn decrypt_obfuscated_strings(dex_files: &[DexFile]) -> Vec<DecryptedStringHit> {
    let mut results = Vec::new();
    for dex in dex_files {
        for cls in &dex.classes {
            for method in cls.all_methods() {
                let Some(code) = method.code.as_ref() else {
                    continue;
                };
                if code.payload_map.is_empty() {
                    continue;
                }
                let mut xor_keys: Vec<u8> = Vec::new();
                for ins in &code.instructions {
                    if ins.opcode == 0xdf || ins.opcode == 0xd7 {
                        if let InsnLiteral::Int(v) = ins.literal {
                            let k = (v & 0xff) as u8;
                            if !xor_keys.contains(&k) {
                                xor_keys.push(k);
                            }
                        }
                    } else if (0x12..=0x14).contains(&ins.opcode) {
                        if let InsnLiteral::Int(v) = ins.literal {
                            if v > 0 && v <= 0xff {
                                let k = v as u8;
                                if !xor_keys.contains(&k) {
                                    xor_keys.push(k);
                                }
                            }
                        }
                    }
                }
                if xor_keys.is_empty() {
                    xor_keys.extend(1u8..=254u8);
                }

                for (&payload_pc, payload) in &code.payload_map {
                    if let Payload::ArrayData { raw_bytes, .. } = payload {
                        if raw_bytes.len() < 4 {
                            continue;
                        }
                        for &key in &xor_keys {
                            let mut printable = true;
                            let mut alnum = 0usize;
                            let mut out = String::with_capacity(raw_bytes.len());
                            for &b in raw_bytes {
                                let dec = b ^ key;
                                if !(0x20..=0x7e).contains(&dec) {
                                    printable = false;
                                    break;
                                }
                                if dec.is_ascii_alphanumeric() || dec == b'_' {
                                    alnum += 1;
                                }
                                out.push(dec as char);
                            }
                            if printable && alnum >= (raw_bytes.len() * 6).div_ceil(10) {
                                let enc_hex: Vec<String> =
                                    raw_bytes.iter().map(|x| format!("{:02x}", x)).collect();
                                results.push(DecryptedStringHit {
                                    class_name: cls.full_name.clone(),
                                    method_name: method.name.clone(),
                                    payload_pc: format!("0x{:04x}", payload_pc),
                                    cipher_type: format!("XOR Byte-Array (key=0x{:02x})", key),
                                    key_hex: format!("0x{:02x}", key),
                                    encrypted_hex: enc_hex.join(" "),
                                    decrypted: out,
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    results
}

// ==================== 3. CFG DOMINATOR TREE & MCCABE COMPLEXITY ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DominatorEntry {
    pub block_id: String,
    pub idom: String,
    pub dom_set: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CfgMetrics {
    pub cyclomatic_complexity: usize,
    pub block_count: usize,
    pub edge_count: usize,
    pub loop_count: usize,
    pub dominators: Vec<DominatorEntry>,
}

pub fn compute_cfg_metrics(cfg: &MethodCfg) -> CfgMetrics {
    let n = cfg.blocks.len();
    let e = cfg.edges.len();
    if n == 0 {
        return CfgMetrics {
            cyclomatic_complexity: 1,
            block_count: 0,
            edge_count: 0,
            loop_count: 0,
            dominators: Vec::new(),
        };
    }
    let cyclomatic_complexity = (e as isize - n as isize + 2).max(1) as usize;
    let loop_count = cfg.edges.iter().filter(|ed| ed.to_index <= ed.from_index).count();

    let mut dom: Vec<Vec<bool>> = vec![vec![true; n]; n];
    dom[0] = vec![false; n];
    dom[0][0] = true;

    for _ in 0..50 {
        let mut changed = false;
        for i in 1..n {
            let preds: Vec<usize> = cfg.blocks[i].in_edges.iter().map(|ed| ed.from_index).collect();
            let mut new_dom = vec![false; n];
            if preds.is_empty() {
                new_dom[i] = true;
            } else {
                new_dom.copy_from_slice(&dom[preds[0]]);
                for &p in &preds[1..] {
                    for k in 0..n {
                        new_dom[k] &= dom[p][k];
                    }
                }
                new_dom[i] = true;
            }
            if new_dom != dom[i] {
                dom[i] = new_dom;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let dominators = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(idx, b)| {
            if idx == 0 {
                DominatorEntry {
                    block_id: b.id.clone(),
                    idom: "(Entry Root)".to_string(),
                    dom_set: vec!["B0".to_string()],
                }
            } else {
                let dom_set: Vec<String> = (0..n)
                    .filter(|&d| dom[idx][d])
                    .map(|d| format!("B{}", d))
                    .collect();
                let idom_idx = (0..n).rfind(|&d| d != idx && dom[idx][d]).unwrap_or(0);
                DominatorEntry {
                    block_id: b.id.clone(),
                    idom: format!("B{}", idom_idx),
                    dom_set,
                }
            }
        })
        .collect();

    CfgMetrics {
        cyclomatic_complexity,
        block_count: n,
        edge_count: e,
        loop_count,
        dominators,
    }
}

// ==================== 4. ARM64 DISASSEMBLER & PSEUDO-C DECOMPILER ====================

#[derive(Debug, Clone, Default)]
pub struct DecodedArm64 {
    pub mnemonic: String,
    pub operands: String,
    pub comment: String,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
    pub imm: Option<u32>,
    pub imm16: u16,
    pub hw: u8,
    pub target: Option<u64>,
    pub target_symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisasmLine {
    pub label: Option<String>,
    pub vaddr: String,
    pub file_offset: String,
    pub hex_bytes: String,
    pub mnemonic: String,
    pub operands: String,
    pub comment: String,
    #[serde(skip)]
    pub decoded: DecodedArm64,
}

fn reg_x(n: u8, is64: bool) -> String {
    if n == 31 {
        if is64 { "xzr/sp" } else { "wzr" }.to_string()
    } else {
        format!("{}{}", if is64 { 'x' } else { 'w' }, n)
    }
}

pub fn decode_arm64_instruction(
    word: u32,
    vaddr: u64,
    sym_at_vaddr: &FxHashMap<u64, String>,
) -> DecodedArm64 {
    if word == 0xd503233f {
        return DecodedArm64 {
            mnemonic: "paciasp".into(),
            comment: "Pointer Authentication prologue".into(),
            ..Default::default()
        };
    }
    if word == 0xd50323bf {
        return DecodedArm64 {
            mnemonic: "autiasp".into(),
            comment: "Pointer Authentication epilogue".into(),
            ..Default::default()
        };
    }
    if word == 0xd65f03c0 {
        return DecodedArm64 {
            mnemonic: "ret".into(),
            operands: "x30".into(),
            comment: "Subroutine return".into(),
            ..Default::default()
        };
    }
    if (word & 0xffff_fc1f) == 0xd65f_0000 {
        let rn = ((word >> 5) & 0x1f) as u8;
        return DecodedArm64 {
            mnemonic: "ret".into(),
            operands: reg_x(rn, true),
            comment: "Return to register".into(),
            rn,
            ..Default::default()
        };
    }
    if word == 0xd503201f {
        return DecodedArm64 {
            mnemonic: "nop".into(),
            comment: "No operation".into(),
            ..Default::default()
        };
    }

    let is64 = ((word >> 31) & 1) == 1;
    let rd = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rm = ((word >> 16) & 0x1f) as u8;

    // MOVZ / MOVN / MOVK
    if ((word >> 23) & 0x3f) == 0x25 {
        let opc = (word >> 29) & 0x3;
        let hw = (((word >> 21) & 0x3) * 16) as u8;
        let imm16 = ((word >> 5) & 0xffff) as u16;
        let mnem = match opc {
            2 => "movz",
            3 => "movk",
            _ => "movn",
        };
        let shift_str = if hw > 0 { format!(", lsl #{}", hw) } else { String::new() };
        return DecodedArm64 {
            mnemonic: mnem.into(),
            operands: format!("{}, #0x{:x}{}", reg_x(rd, is64), imm16, shift_str),
            comment: if hw == 0 && opc == 2 { format!("={}", imm16) } else { String::new() },
            rd,
            imm16,
            hw,
            ..Default::default()
        };
    }

    // ADD / SUB (immediate)
    if ((word >> 23) & 0x3f) == 0x22 {
        let is_sub = ((word >> 30) & 1) == 1;
        let imm12 = (word >> 10) & 0xfff;
        let sh = if ((word >> 22) & 1) != 0 { 12 } else { 0 };
        let val = imm12 << sh;
        return DecodedArm64 {
            mnemonic: if is_sub { "sub" } else { "add" }.into(),
            operands: format!("{}, {}, #0x{:x}", reg_x(rd, is64), reg_x(rn, is64), val),
            comment: val.to_string(),
            rd,
            rn,
            imm: Some(val),
            ..Default::default()
        };
    }

    // ADD / SUB (shifted register)
    if ((word >> 24) & 0x1f) == 0x0b {
        let is_sub = ((word >> 30) & 1) == 1;
        if !is_sub && rn == 31 {
            return DecodedArm64 {
                mnemonic: "mov".into(),
                operands: format!("{}, {}", reg_x(rd, is64), reg_x(rm, is64)),
                comment: "Register copy".into(),
                rd,
                rm,
                ..Default::default()
            };
        }
        return DecodedArm64 {
            mnemonic: if is_sub { "sub" } else { "add" }.into(),
            operands: format!("{}, {}, {}", reg_x(rd, is64), reg_x(rn, is64), reg_x(rm, is64)),
            rd,
            rn,
            rm,
            ..Default::default()
        };
    }

    // Logical (shifted register)
    if ((word >> 24) & 0x1f) == 0x0a {
        let opc = (word >> 29) & 0x3;
        if opc == 1 && rn == 31 {
            return DecodedArm64 {
                mnemonic: "mov".into(),
                operands: format!("{}, {}", reg_x(rd, is64), reg_x(rm, is64)),
                comment: "ORR alias".into(),
                rd,
                rm,
                ..Default::default()
            };
        }
        let mnem = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "ands",
        };
        return DecodedArm64 {
            mnemonic: mnem.into(),
            operands: format!("{}, {}, {}", reg_x(rd, is64), reg_x(rn, is64), reg_x(rm, is64)),
            rd,
            rn,
            rm,
            ..Default::default()
        };
    }

    // B / BL
    if ((word >> 26) & 0x1f) == 0x05 {
        let is_link = ((word >> 31) & 1) == 1;
        let mut imm26 = (word & 0x03ff_ffff) as i64;
        if (imm26 & 0x0200_0000) != 0 {
            imm26 -= 0x0400_0000;
        }
        let target = (vaddr as i64 + imm26 * 4) as u64;
        let resolved = sym_at_vaddr
            .get(&target)
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", target));
        return DecodedArm64 {
            mnemonic: if is_link { "bl" } else { "b" }.into(),
            operands: format!("0x{:x} <{}>", target, resolved),
            comment: if is_link {
                format!("Call {}()", resolved)
            } else {
                format!("Jump to {}", resolved)
            },
            target: Some(target),
            target_symbol: Some(resolved),
            ..Default::default()
        };
    }

    // CBZ / CBNZ
    if ((word >> 25) & 0x3f) == 0x1a {
        let is_nz = ((word >> 24) & 1) == 1;
        let mut imm19 = ((word >> 5) & 0x7_ffff) as i64;
        if (imm19 & 0x4_0000) != 0 {
            imm19 -= 0x8_0000;
        }
        let target = (vaddr as i64 + imm19 * 4) as u64;
        return DecodedArm64 {
            mnemonic: if is_nz { "cbnz" } else { "cbz" }.into(),
            operands: format!("{}, 0x{:x}", reg_x(rd, is64), target),
            comment: if is_nz { "Branch if != 0" } else { "Branch if == 0" }.into(),
            rd,
            target: Some(target),
            ..Default::default()
        };
    }

    // STP / LDP
    let op25 = (word >> 25) & 0x1f;
    if op25 == 0x14 || op25 == 0x15 {
        let is_load = ((word >> 22) & 1) == 1;
        let rt2 = ((word >> 10) & 0x1f) as u8;
        return DecodedArm64 {
            mnemonic: if is_load { "ldp" } else { "stp" }.into(),
            operands: format!("{}, {}, [{}]", reg_x(rd, true), reg_x(rt2, true), reg_x(rn, true)),
            comment: if is_load { "Load pair (epilogue)" } else { "Store pair (prologue)" }.into(),
            ..Default::default()
        };
    }

    // LDR / STR
    if ((word >> 24) & 0x3f) == 0x39 {
        let is_load = ((word >> 22) & 1) == 1;
        let imm12 = ((word >> 10) & 0xfff) * if is64 { 8 } else { 4 };
        let off_str = if imm12 > 0 { format!(", #0x{:x}", imm12) } else { String::new() };
        return DecodedArm64 {
            mnemonic: if is_load { "ldr" } else { "str" }.into(),
            operands: format!("{}, [{}{}]", reg_x(rd, is64), reg_x(rn, true), off_str),
            rd,
            rn,
            imm: Some(imm12),
            ..Default::default()
        };
    }

    DecodedArm64 {
        mnemonic: ".word".into(),
        operands: format!("0x{:08x}", word),
        comment: "AArch64 instruction word".into(),
        ..Default::default()
    }
}

pub fn disassemble_elf_text_section(bytes: &[u8], elf: &ElfBinary) -> Vec<DisasmLine> {
    let Some(text_sec) = elf.sections.iter().find(|s| s.name == ".text") else {
        return Vec::new();
    };
    let off = text_sec.offset as usize;
    let size = text_sec.size as usize;
    if size == 0 || off.saturating_add(size) > bytes.len() {
        return Vec::new();
    }

    let base_vaddr: u64 = 0x1000;
    let mut sym_at_vaddr: FxHashMap<u64, String> = FxHashMap::default();
    for exp in &elf.exported_symbols {
        if let Ok(addr) = u64::from_str_radix(exp.address.trim_start_matches("0x"), 16) {
            sym_at_vaddr.insert(addr, exp.name.clone());
        }
    }

    let word_count = (size / 4).min(512);
    for i in 0..word_count {
        let file_off = off + i * 4;
        let vaddr = base_vaddr + (i as u64) * 4;
        let word = u32::from_le_bytes([
            bytes[file_off],
            bytes[file_off + 1],
            bytes[file_off + 2],
            bytes[file_off + 3],
        ]);
        if ((word >> 26) & 0x1f) == 0x05 && ((word >> 31) & 1) == 1 {
            let mut imm26 = (word & 0x03ff_ffff) as i64;
            if (imm26 & 0x0200_0000) != 0 {
                imm26 -= 0x0400_0000;
            }
            let target = (vaddr as i64 + imm26 * 4) as u64;
            sym_at_vaddr
                .entry(target)
                .or_insert_with(|| format!("sub_{:x}_internal", target));
        }
    }

    let mut lines = Vec::with_capacity(word_count);
    for i in 0..word_count {
        let file_off = off + i * 4;
        let vaddr = base_vaddr + (i as u64) * 4;
        let word = u32::from_le_bytes([
            bytes[file_off],
            bytes[file_off + 1],
            bytes[file_off + 2],
            bytes[file_off + 3],
        ]);
        let decoded = decode_arm64_instruction(word, vaddr, &sym_at_vaddr);
        lines.push(DisasmLine {
            label: sym_at_vaddr.get(&vaddr).cloned(),
            vaddr: format!("0x{:08x}", vaddr),
            file_offset: format!("0x{:04x}", file_off),
            hex_bytes: format!(
                "{:02x} {:02x} {:02x} {:02x}",
                bytes[file_off],
                bytes[file_off + 1],
                bytes[file_off + 2],
                bytes[file_off + 3]
            ),
            mnemonic: decoded.mnemonic.clone(),
            operands: decoded.operands.clone(),
            comment: decoded.comment.clone(),
            decoded,
        });
    }
    lines
}

pub fn decompile_arm64_to_pseudo_c(bytes: &[u8], elf: &ElfBinary) -> String {
    let disasm = disassemble_elf_text_section(bytes, elf);
    if disasm.is_empty() {
        return "// No .text instructions available for Pseudo-C decompilation.".to_string();
    }

    struct FnGroup<'a> {
        name: String,
        vaddr: String,
        insns: Vec<&'a DisasmLine>,
    }

    let mut functions: Vec<FnGroup<'_>> = Vec::new();
    for ins in &disasm {
        if let Some(ref lbl) = ins.label {
            functions.push(FnGroup {
                name: lbl.clone(),
                vaddr: ins.vaddr.clone(),
                insns: vec![ins],
            });
        } else if let Some(last) = functions.last_mut() {
            last.insns.push(ins);
        } else {
            let trimmed = ins.vaddr.trim_start_matches("0x").trim_start_matches('0');
            functions.push(FnGroup {
                name: format!("sub_{}", if trimmed.is_empty() { "0" } else { trimmed }),
                vaddr: ins.vaddr.clone(),
                insns: vec![ins],
            });
        }
    }

    let mut out = vec![
        "/*".to_string(),
        " * ArgonDEX Studio — ARM64 (AArch64) to Pseudo-C Native Decompiler".to_string(),
        format!(" * Binary: {} ({})", elf.file_name, elf.architecture),
        " */".to_string(),
        "#include <jni.h>".to_string(),
        "#include <stdint.h>".to_string(),
        String::new(),
    ];

    for func in functions {
        let mut reg_expr: FxHashMap<u8, String> = FxHashMap::default();
        let signature = if func.name == "JNI_OnLoad" {
            reg_expr.insert(0, "vm".into());
            reg_expr.insert(1, "reserved".into());
            "JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm /* x0 */, void* reserved /* x1 */)".to_string()
        } else if func.name.starts_with("Java_") {
            reg_expr.insert(0, "env".into());
            reg_expr.insert(1, "thiz".into());
            reg_expr.insert(2, "arg0".into());
            reg_expr.insert(3, "arg1".into());
            format!(
                "JNIEXPORT uint64_t JNICALL {}(JNIEnv* env /* x0 */, jobject thiz /* x1 */, uint64_t arg0 /* x2 */, uint64_t arg1 /* x3 */)",
                func.name
            )
        } else {
            reg_expr.insert(0, "a0".into());
            reg_expr.insert(1, "a1".into());
            format!(
                "static uint64_t {}(uint64_t a0 /* x0 */, uint64_t a1 /* x1 */)",
                func.name
            )
        };

        let get_r = |map: &FxHashMap<u8, String>, r: u8| -> String {
            map.get(&r).cloned().unwrap_or_else(|| {
                if r == 31 {
                    "sp".to_string()
                } else {
                    format!("x{}", r)
                }
            })
        };

        let mut body: Vec<String> = Vec::new();
        let mut movz_const: FxHashMap<u8, u32> = FxHashMap::default();

        for ins in func.insns {
            let d = &ins.decoded;
            let v_tail = &ins.vaddr[ins.vaddr.len().saturating_sub(4)..];
            match ins.mnemonic.as_str() {
                "stp" | "ldp" | "paciasp" | "autiasp" | "nop" => {}
                "movz" => {
                    let val = (d.imm16 as u32).wrapping_shl(d.hw as u32);
                    movz_const.insert(d.rd, val);
                    reg_expr.insert(d.rd, format!("0x{:x}", val));
                }
                "movk" => {
                    let prev = movz_const.get(&d.rd).copied().unwrap_or(0);
                    let combined = prev | (d.imm16 as u32).wrapping_shl(d.hw as u32);
                    movz_const.insert(d.rd, combined);
                    let comment = if combined == 0x10006 {
                        " /* JNI_VERSION_1_6 */"
                    } else {
                        ""
                    };
                    reg_expr.insert(d.rd, format!("0x{:x}{}", combined, comment));
                }
                "mov" => {
                    let src = get_r(&reg_expr, d.rm);
                    if (19..=28).contains(&d.rd) {
                        body.push(format!("    uint64_t x{} = {};", d.rd, src));
                        reg_expr.insert(d.rd, format!("x{}", d.rd));
                    } else {
                        reg_expr.insert(d.rd, src);
                    }
                }
                m @ ("add" | "sub" | "eor" | "orr" | "and") => {
                    if d.rd == 31 || d.rn == 31 {
                        continue;
                    }
                    let sym = match m {
                        "add" => "+",
                        "sub" => "-",
                        "eor" => "^",
                        "orr" => "|",
                        _ => "&",
                    };
                    let lhs = get_r(&reg_expr, d.rn);
                    let rhs = match d.imm {
                        Some(v) => format!("0x{:x}", v),
                        None => get_r(&reg_expr, d.rm),
                    };
                    let vname = format!("v_{}", v_tail);
                    body.push(format!("    uint64_t {} = ({} {} {});", vname, lhs, sym, rhs));
                    reg_expr.insert(d.rd, vname);
                }
                "ldr" => {
                    let base = get_r(&reg_expr, d.rn);
                    let off = match d.imm {
                        Some(v) if v > 0 => format!(" + 0x{:x}", v),
                        _ => String::new(),
                    };
                    let vname = format!("mem_{}", v_tail);
                    body.push(format!(
                        "    uint64_t {} = *(uint64_t*)((uintptr_t){}{});",
                        vname, base, off
                    ));
                    reg_expr.insert(d.rd, vname);
                }
                "str" => {
                    let base = get_r(&reg_expr, d.rn);
                    let off = match d.imm {
                        Some(v) if v > 0 => format!(" + 0x{:x}", v),
                        _ => String::new(),
                    };
                    body.push(format!(
                        "    *(uint64_t*)((uintptr_t){}{}) = {};",
                        base,
                        off,
                        get_r(&reg_expr, d.rd)
                    ));
                }
                "bl" => {
                    let callee = d
                        .target_symbol
                        .clone()
                        .unwrap_or_else(|| format!("sub_{:x}", d.target.unwrap_or(0)));
                    let vname = format!("call_{}", v_tail);
                    body.push(format!(
                        "    uint64_t {} = {}({}, {});",
                        vname,
                        callee,
                        get_r(&reg_expr, 0),
                        get_r(&reg_expr, 1)
                    ));
                    reg_expr.insert(0, vname);
                }
                m @ ("cbz" | "cbnz") => {
                    let cond = if m == "cbz" { "==" } else { "!=" };
                    body.push(format!(
                        "    if ({} {} 0) goto loc_{:x};",
                        get_r(&reg_expr, d.rd),
                        cond,
                        d.target.unwrap_or(0)
                    ));
                }
                "ret" => {
                    body.push(format!("    return {};", get_r(&reg_expr, 0)));
                    break;
                }
                _ => {}
            }
        }

        if body.is_empty() {
            body.push(format!("    return {};", get_r(&reg_expr, 0)));
        }

        out.push(format!("// @vaddr {}", func.vaddr));
        out.push(format!("{} {{", signature));
        out.extend(body);
        out.push("}".to_string());
        out.push(String::new());
    }

    out.join("\n")
}

// ==================== 5. CRYPTOGRAPHIC CONSTANT & S-BOX SCANNER ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoHit {
    pub algorithm: String,
    pub signature: String,
    pub offset: String,
    pub file: String,
    pub confidence: String,
}

const CRYPTO_SIGS: &[(&str, &str, &[u8])] = &[
    ("AES Rijndael S-Box", "AES Forward S-Box (0x63 7c 77 7b f2 6b 6f c5)", &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5]),
    ("AES Inverse S-Box", "AES Inv S-Box (0x52 09 6a d5 30 36 a5 38)", &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38]),
    ("ChaCha20 / Salsa20", "expand 32-byte k", b"expand 32-byte k"),
    ("SHA-256 Initial Vector", "SHA-256 H0/H1 (LE)", &[0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb]),
    ("SHA-256 Round Constants", "SHA-256 K0/K1 (LE)", &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71]),
    ("MD5 Constants", "MD5 T[0] (LE)", &[0x78, 0xa4, 0x6a, 0xd7]),
];

pub fn scan_cryptographic_constants(bytes: &[u8], file_name: &str) -> Vec<CryptoHit> {
    let mut hits = Vec::new();
    for &(alg, desc, needle) in CRYPTO_SIGS {
        if bytes.len() < needle.len() {
            continue;
        }
        if let Some(pos) = memchr::memmem::find(bytes, needle) {
            hits.push(CryptoHit {
                algorithm: alg.to_string(),
                signature: desc.to_string(),
                offset: format!("0x{:x}", pos),
                file: file_name.to_string(),
                confidence: "HIGH".to_string(),
            });
        }
    }
    hits
}

// ==================== 6. SARIF v2.1.0 & CYCLONEDX v1.5 SBOM EXPORTERS ====================

pub fn generate_sarif_report(
    audit: &SecurityAuditReport,
    taint_flows: &[TaintFlow],
    apk_name: &str,
) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &audit.findings {
        let level = match f.severity.as_str() {
            "CRITICAL" | "HIGH" => "error",
            "MEDIUM" => "warning",
            _ => "note",
        };
        let rule_id = format!("ARGON-{}", f.id);
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": f.category,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "properties": { "cwe": f.cwe, "severity": f.severity }
            })
        });
        results.push(json!({
            "ruleId": format!("ARGON-{}", f.id),
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.description) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.location.file }
                }
            }]
        }));
    }

    for tf in taint_flows {
        let rule_id = format!("ARGON-TAINT-{}", tf.id);
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": "Inter-Procedural SSA Taint Flow",
                "shortDescription": { "text": tf.vulnerability },
                "properties": { "severity": tf.severity }
            })
        });
        results.push(json!({
            "ruleId": format!("ARGON-TAINT-{}", tf.id),
            "level": if tf.severity == "CRITICAL" || tf.severity == "HIGH" { "error" } else { "warning" },
            "message": { "text": format!("{} → {} ({})", tf.source, tf.sink, tf.vulnerability) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": format!("{}.java", tf.class_name.replace('.', "/")) }
                }
            }]
        }));
    }

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ArgonDEX Studio (Rust Engine)",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/iwa-kasoutuuuuuka/ArgonDEX-Studio",
                    "rules": rules_map.into_values().collect::<Vec<_>>()
                }
            },
            "automationDetails": { "id": apk_name },
            "results": results
        }]
    })
}

pub fn generate_cyclonedx_sbom(
    apk: &ApkArchiveMeta,
    manifest: Option<&ManifestInfo>,
    elf_files: &[ElfBinary],
) -> Value {
    let app_name = manifest
        .map(|m| m.package_name.as_str())
        .unwrap_or(&apk.file_name);
    let app_ver = manifest.map(|m| m.version_name.as_str()).unwrap_or("1.0.0");

    let mut components: Vec<Value> = Vec::new();
    for elf in elf_files {
        components.push(json!({
            "type": "library",
            "name": elf.so_name,
            "description": format!("Native ELF library ({}, {})", elf.architecture, elf.bitness),
            "properties": [
                { "name": "argon:path", "value": elf.file_name },
                { "name": "argon:relro", "value": elf.hardening.relro },
                { "name": "argon:pie", "value": elf.hardening.pie.to_string() }
            ]
        }));
        for dep in &elf.needed_libraries {
            components.push(json!({
                "type": "library",
                "name": dep,
                "description": format!("Shared library dependency of {}", elf.so_name)
            }));
        }
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{
                "vendor": "ArgonDEX",
                "name": "ArgonDEX Studio Rust Engine",
                "version": env!("CARGO_PKG_VERSION")
            }],
            "component": {
                "type": "application",
                "name": app_name,
                "version": app_ver,
                "hashes": [{ "alg": "SHA-256", "content": apk.sha256 }]
            }
        },
        "components": components
    })
}

pub fn generate_frida_hook_script(
    manifest: Option<&ManifestInfo>,
    elf_files: &[ElfBinary],
    taint_flows: &[TaintFlow],
) -> String {
    let pkg = manifest
        .map(|m| m.package_name.as_str())
        .unwrap_or("com.example.app");
    let mut lines = vec![
        "// ArgonDEX Studio (Rust Engine) — Automated Frida Dynamic Instrumentation Script"
            .to_string(),
        format!("// Target Package: {}", pkg),
        "Java.perform(function () {".to_string(),
        "    console.log('[ArgonDEX] Frida hooks attached to "
            .to_string()
            + pkg
            + "');",
    ];
    for tf in taint_flows.iter().take(10) {
        lines.push(format!(
            "    // [{}] {} in {}.{}()",
            tf.id, tf.vulnerability, tf.class_name, tf.method_name
        ));
        lines.push(format!(
            "    try {{ var C = Java.use('{}'); console.log('[Hook Ready] {}'); }} catch (e) {{}}",
            tf.class_name, tf.class_name
        ));
    }
    lines.push("});".to_string());

    for elf in elf_files {
        for jni in &elf.jni_methods {
            lines.push(format!(
                "// Native JNI Hook: {} -> {}",
                elf.so_name, jni.symbol
            ));
            lines.push(format!(
                "var sym_{} = Module.findExportByName('{}', '{}');",
                jni.method_name, elf.so_name, jni.symbol
            ));
        }
    }
    let _ = bytes_to_hex(&[]);
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::{analyze_manifest, parse_axml, parse_resources_arsc};
    use crate::dex::cfg::build_method_cfg;
    use crate::dex::parse_dex_file;
    use crate::elf::{parse_elf_binary, run_static_security_audit};
    use crate::zip::ApkArchive;
    use std::path::PathBuf;

    #[test]
    fn test_advanced_analysis_parity() {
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

        // 1. Taint analysis
        let flows = run_taint_analysis(std::slice::from_ref(&dex));
        assert!(!flows.is_empty(), "Expected taint flows in sample APK");

        // 2. XOR string decryptor
        let decrypted = decrypt_obfuscated_strings(std::slice::from_ref(&dex));
        assert!(!decrypted.is_empty(), "Expected XOR decrypted string in sample APK");

        // 3. CFG metrics
        for cls in &dex.classes {
            for m in cls.all_methods() {
                if m.code.is_some() {
                    let cfg = build_method_cfg(m);
                    let metrics = compute_cfg_metrics(&cfg);
                    assert!(metrics.cyclomatic_complexity >= 1);
                }
            }
        }

        // 4. ARM64 Pseudo-C parity with golden output
        let pseudo_c = decompile_arm64_to_pseudo_c(&elf_bytes, &elf);
        let golden_c = std::fs::read_to_string(
            root.join("decompiled_out/native_pseudo_c/libnative-vault.so.c"),
        )
        .unwrap();
        assert_eq!(
            pseudo_c.replace("\r\n", "\n").trim(),
            golden_c.replace("\r\n", "\n").trim()
        );

        // 5. Crypto constants scanner
        let crypto_hits = scan_cryptographic_constants(&elf_bytes, &elf.file_name);
        assert!(!crypto_hits.is_empty(), "Expected AES S-Box hit in libnative-vault.so");

        // 6. SARIF & CycloneDX SBOM
        let audit = run_static_security_audit(
            Some(&mf),
            &[dex],
            std::slice::from_ref(&elf),
            Some(&apk.meta.signing_block),
        );
        let sarif = generate_sarif_report(&audit, &flows, &apk.meta.file_name);
        assert_eq!(sarif["version"], "2.1.0");
        let sbom = generate_cyclonedx_sbom(&apk.meta, Some(&mf), &[elf]);
        assert_eq!(sbom["bomFormat"], "CycloneDX");
    }
}
