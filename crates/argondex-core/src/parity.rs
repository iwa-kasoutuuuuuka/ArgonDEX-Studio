//! Full-Parity Advanced Modules:
//! - Smart ProGuard/R8 Deobfuscator & Semantic Symbol Renamer
//! - APK Version BinDiff & Line-Level Unified Java Diff Engine
//! - Multi-ABI Disassembler (ARM32 / x86_64 / ARM64) & Dynamic JNI RegisterNatives Scanner
//! - MITRE ATT&CK Mobile Matrix Mapper

use crate::advanced::{
    decrypt_obfuscated_strings, disassemble_elf_text_section, DecodedArm64, DecryptedStringHit,
    DisasmLine, TaintFlow,
};
use crate::axml::ManifestInfo;
use crate::dex::decompiler::decompile_class_to_java;
use crate::dex::{descriptor_to_java_type, DexClass, DexFile, InsnRef, ACC_NATIVE};
use crate::elf::ElfBinary;
use crate::session::ArgonSession;
use crate::zip::ApkArchiveMeta;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ==================== 1. SMART PROGUARD/R8 DEOBFUSCATOR ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassRenameInfo {
    pub original_simple: String,
    pub original_full: String,
    pub new_simple: String,
    pub new_full: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenameReason {
    pub kind: String,
    pub original: String,
    pub renamed: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainFingerprint {
    pub name: String,
    #[serde(rename = "type")]
    pub fp_type: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeobfuscationReport {
    pub obfuscation_ratio: u32,
    pub short_named_classes: usize,
    pub short_named_methods: usize,
    pub short_named_fields: usize,
    pub class_renames: BTreeMap<String, ClassRenameInfo>,
    pub method_renames: BTreeMap<String, String>,
    pub field_renames: BTreeMap<String, String>,
    pub rename_reasons: Vec<RenameReason>,
    pub fingerprints: Vec<ToolchainFingerprint>,
    pub decrypted_strings: Vec<DecryptedStringHit>,
}

fn is_short_obf_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=2).contains(&bytes.len()) && bytes.iter().all(|b| b.is_ascii_alphabetic())
}

fn is_short_obf_class_name(s: &str) -> bool {
    if let Some((a, b)) = s.split_once('$') {
        is_short_obf_ident(a)
            && (1..=2).contains(&b.len())
            && b.bytes().all(|c| c.is_ascii_alphanumeric())
    } else {
        is_short_obf_ident(s)
    }
}

pub fn analyze_obfuscation_and_generate_mappings(
    apk: Option<&ApkArchiveMeta>,
    dex_files: &[DexFile],
    elf_files: &[ElfBinary],
) -> DeobfuscationReport {
    let mut total_classes = 0usize;
    let mut short_named_classes = 0usize;
    let mut total_methods = 0usize;
    let mut short_named_methods = 0usize;
    let mut total_fields = 0usize;
    let mut short_named_fields = 0usize;

    let mut class_renames: BTreeMap<String, ClassRenameInfo> = BTreeMap::new();
    let mut method_renames: BTreeMap<String, String> = BTreeMap::new();
    let mut field_renames: BTreeMap<String, String> = BTreeMap::new();
    let mut rename_reasons: Vec<RenameReason> = Vec::new();
    let decrypted_strings = decrypt_obfuscated_strings(dex_files);

    for dex in dex_files {
        for cls in &dex.classes {
            total_classes += 1;
            let is_obf = is_short_obf_class_name(&cls.simple_name);
            if is_obf {
                short_named_classes += 1;
                let (inferred_base, reason) = if cls
                    .super_name
                    .as_deref()
                    .map(|s| s == "android.app.Activity" || s.ends_with("Activity"))
                    .unwrap_or(false)
                {
                    (
                        "InferredActivity".to_string(),
                        format!("Extends {}", cls.super_name.as_deref().unwrap_or("")),
                    )
                } else if cls.super_name.as_deref() == Some("android.app.Service") {
                    (
                        "InferredService".to_string(),
                        "Extends android.app.Service".to_string(),
                    )
                } else if cls.super_name.as_deref() == Some("android.content.BroadcastReceiver") {
                    (
                        "InferredReceiver".to_string(),
                        "Extends BroadcastReceiver".to_string(),
                    )
                } else {
                    let mut has_crypto = false;
                    let mut has_sqlite = false;
                    let mut has_net = false;
                    for m in cls.all_methods() {
                        if let Some(ref code) = m.code {
                            for ins in &code.instructions {
                                match &ins.ref_obj {
                                    InsnRef::String(s) => {
                                        if s.starts_with("http") {
                                            has_net = true;
                                        }
                                    }
                                    InsnRef::Method(mr) => {
                                        let sig = &mr.signature;
                                        if sig.contains("Cipher")
                                            || sig.contains("MessageDigest")
                                            || sig.contains("SecretKey")
                                        {
                                            has_crypto = true;
                                        }
                                        if sig.contains("SQLiteDatabase") || sig.contains("Cursor") {
                                            has_sqlite = true;
                                        }
                                        if sig.contains("Http") || sig.contains("WebView") {
                                            has_net = true;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if has_crypto {
                        (
                            "CryptoTokenHelper".to_string(),
                            "Invokes javax.crypto.Cipher / MessageDigest APIs".to_string(),
                        )
                    } else if has_sqlite {
                        (
                            "SqliteDaoHelper".to_string(),
                            "Invokes android.database.sqlite APIs".to_string(),
                        )
                    } else if has_net {
                        (
                            "NetworkTransportHelper".to_string(),
                            "Contains HTTP endpoints / network transport calls".to_string(),
                        )
                    } else {
                        (
                            format!("DeobfComponent_{}", cls.simple_name.to_ascii_uppercase()),
                            "Short single-letter ProGuard/R8 identifier".to_string(),
                        )
                    }
                };

                let new_full = if cls.package_name.is_empty() {
                    inferred_base.clone()
                } else {
                    format!("{}.{}", cls.package_name, inferred_base)
                };
                class_renames.insert(
                    cls.full_name.clone(),
                    ClassRenameInfo {
                        original_simple: cls.simple_name.clone(),
                        original_full: cls.full_name.clone(),
                        new_simple: inferred_base,
                        new_full: new_full.clone(),
                        reason: reason.clone(),
                    },
                );
                rename_reasons.push(RenameReason {
                    kind: "CLASS".to_string(),
                    original: cls.full_name.clone(),
                    renamed: new_full,
                    reason,
                });
            }

            // Fields
            for f in cls.static_fields.iter().chain(cls.instance_fields.iter()) {
                total_fields += 1;
                if is_short_obf_ident(&f.name) {
                    short_named_fields += 1;
                    let type_java =
                        descriptor_to_java_type(&f.type_descriptor, None).replace("[]", "Array");
                    let new_name = format!("m{}_{}", type_java, f.name);
                    field_renames.insert(format!("{}#{}", cls.full_name, f.name), new_name.clone());
                    rename_reasons.push(RenameReason {
                        kind: "FIELD".to_string(),
                        original: format!("{}.{}", cls.simple_name, f.name),
                        renamed: new_name,
                        reason: format!("Typed field inference ({})", f.type_descriptor),
                    });
                }
            }

            // Methods
            for m in cls.all_methods() {
                if m.is_constructor {
                    continue;
                }
                total_methods += 1;
                if is_short_obf_ident(&m.name) {
                    short_named_methods += 1;
                    let mut semantic_name = format!("method_{}", m.name);
                    let mut m_reason = "Signature & opcode pattern inference";
                    if let Some(ref code) = m.code {
                        let mut has_crypto = false;
                        let mut has_sql = false;
                        let mut has_append = false;
                        let mut has_to_string = false;
                        for ins in &code.instructions {
                            if let InsnRef::Method(mr) = &ins.ref_obj {
                                match mr.name.as_str() {
                                    "getInstance" | "doFinal" => has_crypto = true,
                                    "rawQuery" | "execSQL" => has_sql = true,
                                    "append" => has_append = true,
                                    "toString" => has_to_string = true,
                                    _ => {}
                                }
                            }
                        }
                        if has_crypto {
                            semantic_name = format!("transformCrypto_{}", m.name);
                            m_reason = "Calls cryptographic transformation APIs";
                        } else if has_sql {
                            semantic_name = format!("executeQuery_{}", m.name);
                            m_reason = "Calls SQLite query execution API";
                        } else if has_append && has_to_string {
                            semantic_name = format!("formatString_{}", m.name);
                            m_reason = "Builds string via StringBuilder chain";
                        } else if m.proto.return_type == "Z" {
                            semantic_name = format!("checkCondition_{}", m.name);
                            m_reason = "Boolean predicate method";
                        } else if m.proto.return_type == "I" {
                            semantic_name = format!("computeInt_{}", m.name);
                            m_reason = "Integer computation & XOR array method";
                        }
                    }
                    method_renames.insert(
                        format!("{}#{}", cls.full_name, m.name),
                        semantic_name.clone(),
                    );
                    rename_reasons.push(RenameReason {
                        kind: "METHOD".to_string(),
                        original: format!("{}.{}()", cls.simple_name, m.name),
                        renamed: format!("{}()", semantic_name),
                        reason: m_reason.to_string(),
                    });
                }
            }
        }
    }

    let total = total_classes + total_methods + total_fields;
    let obfuscation_ratio = if total > 0 {
        (((short_named_classes + short_named_methods + short_named_fields) as f64 / total as f64)
            * 100.0)
            .round() as u32
    } else {
        0
    };

    let mut fingerprints = Vec::new();
    if let Some(apk_meta) = apk {
        let has_entry = |sub: &str| apk_meta.entries.iter().any(|e| e.name.contains(sub));
        if has_entry("libflutter.so") || has_entry("libapp.so") {
            fingerprints.push(ToolchainFingerprint {
                name: "Flutter / Dart AOT Engine".into(),
                fp_type: "Framework".into(),
                confidence: "High".into(),
            });
        }
        if has_entry("libhermes.so") || has_entry("index.android.bundle") {
            fingerprints.push(ToolchainFingerprint {
                name: "React Native (Hermes Bytecode)".into(),
                fp_type: "Framework".into(),
                confidence: "High".into(),
            });
        }
        if has_entry("libil2cpp.so") {
            fingerprints.push(ToolchainFingerprint {
                name: "Unity 3D (IL2CPP Native)".into(),
                fp_type: "Game Engine".into(),
                confidence: "High".into(),
            });
        }
        if apk_meta.signing_block.v2_signed || apk_meta.signing_block.v3_signed {
            fingerprints.push(ToolchainFingerprint {
                name: format!(
                    "Android apksigner (Scheme {})",
                    if apk_meta.signing_block.v3_signed {
                        "v2 + v3"
                    } else {
                        "v2"
                    }
                ),
                fp_type: "Build / Signing".into(),
                confidence: "Confirmed".into(),
            });
        }
    }
    if short_named_classes > 0 || short_named_methods > 0 {
        fingerprints.push(ToolchainFingerprint {
            name: "R8 / ProGuard Identifier Minification".into(),
            fp_type: "Obfuscator".into(),
            confidence: format!("{}% Symbol Density", obfuscation_ratio),
        });
    }
    if !decrypted_strings.is_empty() {
        fingerprints.push(ToolchainFingerprint {
            name: format!(
                "XOR Byte-Array String Encryption ({} decrypted)",
                decrypted_strings.len()
            ),
            fp_type: "String Obfuscation".into(),
            confidence: "Statically Decrypted".into(),
        });
    }
    if !elf_files.is_empty() {
        let archs: Vec<&str> = elf_files.iter().map(|e| e.architecture.as_str()).collect();
        fingerprints.push(ToolchainFingerprint {
            name: format!("Android NDK Native JNI ({})", archs.join(", ")),
            fp_type: "Native Toolchain".into(),
            confidence: "Confirmed".into(),
        });
    }

    DeobfuscationReport {
        obfuscation_ratio,
        short_named_classes,
        short_named_methods,
        short_named_fields,
        class_renames,
        method_renames,
        field_renames,
        rename_reasons,
        fingerprints,
        decrypted_strings,
    }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Replaces `prefix + ident` only when `ident` is followed by a non-identifier boundary.
fn replace_bounded_ident(src: &str, prefix: &str, ident: &str, replacement: &str) -> String {
    let needle = format!("{}{}", prefix, ident);
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(pos) = rest.find(&needle) {
        let after_idx = pos + needle.len();
        let next_is_ident = rest
            .as_bytes()
            .get(after_idx)
            .map(|&b| is_ident_char(b))
            .unwrap_or(false);
        if !next_is_ident {
            out.push_str(&rest[..pos]);
            out.push_str(prefix);
            out.push_str(replacement);
            rest = &rest[after_idx..];
        } else {
            out.push_str(&rest[..after_idx]);
            rest = &rest[after_idx..];
        }
    }
    out.push_str(rest);
    out
}

pub fn apply_smart_deobfuscation_to_java(
    java_source: &str,
    cls: &DexClass,
    deobf: &DeobfuscationReport,
) -> String {
    let mut out = java_source.to_string();

    // 1. Field accesses & declarations (word-boundary safe)
    for f in cls.static_fields.iter().chain(cls.instance_fields.iter()) {
        let key = format!("{}#{}", cls.full_name, f.name);
        if let Some(new_name) = deobf.field_renames.get(&key) {
            out = replace_bounded_ident(&out, "this.", &f.name, new_name);
            out = out.replace(&format!(" {};", f.name), &format!(" {};", new_name));
            out = out.replace(&format!(" {} =", f.name), &format!(" {} =", new_name));
        }
    }

    // 2. Class & constructor declarations
    if let Some(info) = deobf.class_renames.get(&cls.full_name) {
        for kw in ["class ", "interface ", "enum "] {
            let pat = format!("{}{} ", kw, info.original_simple);
            let rep = format!(
                "{}{} /* obf: {} */ ",
                kw, info.new_simple, info.original_simple
            );
            out = out.replace(&pat, &rep);
        }
        for vis in ["public ", "protected ", "private "] {
            let pat = format!("{}{}(", vis, info.original_simple);
            let rep = format!("{}{}(", vis, info.new_simple);
            out = out.replace(&pat, &rep);
        }
        out = format!(
            "// [ArgonDEX Smart Deobfuscator] Renamed class '{}' -> '{}' ({})\n{}",
            info.original_full, info.new_full, info.reason, out
        );
    }

    // 3. Method declarations & calls (excluding constructors)
    for m in cls.all_methods() {
        if m.is_constructor {
            continue;
        }
        let key = format!("{}#{}", cls.full_name, m.name);
        if let Some(new_name) = deobf.method_renames.get(&key) {
            out = out.replace(&format!(" {}(", m.name), &format!(" {}(", new_name));
            out = out.replace(&format!(".{}(", m.name), &format!(".{}(", new_name));
        }
    }

    // 4. Annotate statically decrypted XOR byte arrays
    for dec in &deobf.decrypted_strings {
        if dec.class_name == cls.full_name {
            if let Some(start) = out.find("new byte[]{") {
                if let Some(rel_end) = out[start..].find('}') {
                    let insert_at = start + rel_end + 1;
                    let note = format!(
                        " /* 🔓 Decrypted {}: \"{}\" */",
                        dec.cipher_type, dec.decrypted
                    );
                    out.insert_str(insert_at, &note);
                }
            }
        }
    }

    out
}

// ==================== 2. APK VERSION BINDIFF & UNIFIED JAVA DIFF ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineDiffResult {
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_text: String,
}

pub fn build_line_unified_diff(old_text: &str, new_text: &str) -> LineDiffResult {
    let a: Vec<&str> = old_text.lines().collect();
    let b: Vec<&str> = new_text.lines().collect();
    let n = a.len().min(600);
    let m = b.len().min(600);

    // Classic LCS DP over line slices (bounded to 600 lines for predictable latency)
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut lines = Vec::new();
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            lines.push(format!("  {}", a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            lines.push(format!("- {}", a[i]));
            removed_lines += 1;
            i += 1;
        } else {
            lines.push(format!("+ {}", b[j]));
            added_lines += 1;
            j += 1;
        }
    }
    while i < n {
        lines.push(format!("- {}", a[i]));
        removed_lines += 1;
        i += 1;
    }
    while j < m {
        lines.push(format!("+ {}", b[j]));
        added_lines += 1;
        j += 1;
    }

    LineDiffResult {
        added_lines,
        removed_lines,
        unified_text: lines.join("\n"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassDiffEntry {
    pub full_name: String,
    pub method_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModifiedClassDiff {
    pub full_name: String,
    pub base_method_count: usize,
    pub target_method_count: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkDiffReport {
    pub baseline_name: String,
    pub target_name: String,
    pub version_from: String,
    pub version_to: String,
    pub permissions_added: Vec<String>,
    pub permissions_removed: Vec<String>,
    pub classes_added: Vec<ClassDiffEntry>,
    pub classes_removed: Vec<ClassDiffEntry>,
    pub classes_modified: Vec<ModifiedClassDiff>,
    pub classes_unchanged_count: usize,
    pub native_symbols_added: Vec<String>,
    pub native_symbols_removed: Vec<String>,
}

pub fn compute_apk_diff(base: &ArgonSession, target: &ArgonSession) -> ApkDiffReport {
    let base_perms: FxHashSet<String> = base
        .manifest_info
        .as_ref()
        .map(|m| m.permissions.iter().map(|p| p.name.clone()).collect())
        .unwrap_or_default();
    let tgt_perms: FxHashSet<String> = target
        .manifest_info
        .as_ref()
        .map(|m| m.permissions.iter().map(|p| p.name.clone()).collect())
        .unwrap_or_default();

    let mut permissions_added: Vec<String> = tgt_perms.difference(&base_perms).cloned().collect();
    let mut permissions_removed: Vec<String> = base_perms.difference(&tgt_perms).cloned().collect();
    permissions_added.sort();
    permissions_removed.sort();

    let mut base_classes: FxHashMap<&str, (&DexClass, String)> = FxHashMap::default();
    for dex in &base.dex_files {
        for cls in &dex.classes {
            let java = decompile_class_to_java(cls, base.resources.as_ref()).java;
            base_classes.insert(cls.full_name.as_str(), (cls, java));
        }
    }
    let mut tgt_classes: FxHashMap<&str, (&DexClass, String)> = FxHashMap::default();
    for dex in &target.dex_files {
        for cls in &dex.classes {
            let java = decompile_class_to_java(cls, target.resources.as_ref()).java;
            tgt_classes.insert(cls.full_name.as_str(), (cls, java));
        }
    }

    let mut classes_added = Vec::new();
    let mut classes_removed = Vec::new();
    let mut classes_modified = Vec::new();
    let mut classes_unchanged_count = 0usize;

    for (&name, (t_cls, t_java)) in &tgt_classes {
        let t_mcount = t_cls.direct_methods.len() + t_cls.virtual_methods.len();
        if let Some((b_cls, b_java)) = base_classes.get(name) {
            if b_java == t_java {
                classes_unchanged_count += 1;
            } else {
                let diff = build_line_unified_diff(b_java, t_java);
                classes_modified.push(ModifiedClassDiff {
                    full_name: name.to_string(),
                    base_method_count: b_cls.direct_methods.len() + b_cls.virtual_methods.len(),
                    target_method_count: t_mcount,
                    added_lines: diff.added_lines,
                    removed_lines: diff.removed_lines,
                    unified_diff: diff.unified_text,
                });
            }
        } else {
            classes_added.push(ClassDiffEntry {
                full_name: name.to_string(),
                method_count: t_mcount,
            });
        }
    }
    for (&name, (b_cls, _)) in &base_classes {
        if !tgt_classes.contains_key(name) {
            classes_removed.push(ClassDiffEntry {
                full_name: name.to_string(),
                method_count: b_cls.direct_methods.len() + b_cls.virtual_methods.len(),
            });
        }
    }

    let base_syms: FxHashSet<String> = base
        .elf_files
        .iter()
        .flat_map(|e| {
            e.exported_symbols
                .iter()
                .map(move |s| format!("{}:{}", e.file_name, s.name))
        })
        .collect();
    let tgt_syms: FxHashSet<String> = target
        .elf_files
        .iter()
        .flat_map(|e| {
            e.exported_symbols
                .iter()
                .map(move |s| format!("{}:{}", e.file_name, s.name))
        })
        .collect();

    let mut native_symbols_added: Vec<String> = tgt_syms.difference(&base_syms).cloned().collect();
    let mut native_symbols_removed: Vec<String> = base_syms.difference(&tgt_syms).cloned().collect();
    native_symbols_added.sort();
    native_symbols_removed.sort();

    let fmt_ver = |m: Option<&ManifestInfo>| -> String {
        match m {
            Some(mf) => format!("{} ({})", mf.version_name, mf.version_code),
            None => "? (?)".to_string(),
        }
    };

    ApkDiffReport {
        baseline_name: base.apk.meta.file_name.clone(),
        target_name: target.apk.meta.file_name.clone(),
        version_from: fmt_ver(base.manifest_info.as_ref()),
        version_to: fmt_ver(target.manifest_info.as_ref()),
        permissions_added,
        permissions_removed,
        classes_added,
        classes_removed,
        classes_modified,
        classes_unchanged_count,
        native_symbols_added,
        native_symbols_removed,
    }
}

// ==================== 3. MULTI-ABI DISASSEMBLER & DYNAMIC REGISTERNATIVES ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DynamicJniBinding {
    pub library: String,
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub string_offset: String,
    pub mechanism: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterNativesReport {
    pub has_jni_on_load: bool,
    pub uses_register_natives: bool,
    pub bindings: Vec<DynamicJniBinding>,
}

fn is_jni_method_signature(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('(') else {
        return false;
    };
    let Some((params, ret)) = rest.split_once(')') else {
        return false;
    };
    if !params.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'[' | b'/' | b';' | b'_' | b'$')
    }) {
        return false;
    }
    matches!(ret, "V" | "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D")
        || (ret.starts_with('L') && ret.ends_with(';') && ret.len() > 2)
        || (ret.starts_with('[') && ret.len() >= 2)
}

fn is_ident_candidate(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=65).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

pub fn scan_dynamic_register_natives(
    so_bytes: &[u8],
    elf: &ElfBinary,
    dex_files: &[DexFile],
) -> RegisterNativesReport {
    let mut ascii: Vec<(usize, String)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in so_bytes.iter().enumerate() {
        let ok = (0x20..=0x7e).contains(&b);
        if ok && start.is_none() {
            start = Some(i);
        } else if !ok {
            if let Some(st) = start.take() {
                if i - st >= 3 {
                    ascii.push((st, String::from_utf8_lossy(&so_bytes[st..i]).into_owned()));
                }
            }
        }
    }
    if let Some(st) = start {
        if so_bytes.len() - st >= 3 {
            ascii.push((st, String::from_utf8_lossy(&so_bytes[st..]).into_owned()));
        }
    }

    let has_jni_on_load = elf.exported_symbols.iter().any(|s| s.name == "JNI_OnLoad")
        || ascii.iter().any(|(_, t)| t.contains("JNI_OnLoad"));
    let uses_rn = elf
        .imported_symbols
        .iter()
        .any(|s| s.name.contains("RegisterNatives"))
        || ascii.iter().any(|(_, t)| t.contains("RegisterNatives"));

    let mut native_methods: FxHashMap<&str, Vec<(&str, &str)>> = FxHashMap::default();
    for dex in dex_files {
        for cls in &dex.classes {
            for m in cls.all_methods() {
                if (m.access_flags & ACC_NATIVE) != 0 {
                    native_methods
                        .entry(m.name.as_str())
                        .or_default()
                        .push((cls.full_name.as_str(), m.name.as_str()));
                }
            }
        }
    }

    let mut bindings = Vec::new();
    let mut seen: FxHashSet<String> = FxHashSet::default();

    for (i, (off, text)) in ascii.iter().enumerate() {
        if !is_jni_method_signature(text) {
            continue;
        }
        let mut candidate_name: Option<&str> = None;
        let mut jni_target_class: Option<String> = None;
        let lo = i.saturating_sub(3);
        let hi = (i + 3).min(ascii.len() - 1);
        for (look, (_, txt)) in ascii.iter().enumerate().take(hi + 1).skip(lo) {
            if look == i {
                continue;
            }
            if txt.contains('/') && !txt.starts_with('(') {
                jni_target_class = Some(txt.replace('/', "."));
            } else if is_ident_candidate(txt) && txt != "JNI_OnLoad" && txt != "RegisterNatives" {
                candidate_name = Some(txt.as_str());
            }
        }

        if let Some(cand) = candidate_name {
            if let Some(matches) = native_methods.get(cand) {
                for &(cls_name, m_name) in matches {
                    let key = format!("{}#{}:{}", cls_name, m_name, text);
                    if seen.insert(key) {
                        bindings.push(DynamicJniBinding {
                            library: elf.file_name.clone(),
                            class_name: jni_target_class
                                .clone()
                                .unwrap_or_else(|| cls_name.to_string()),
                            method_name: m_name.to_string(),
                            signature: text.clone(),
                            string_offset: format!("0x{:x}", off),
                            mechanism: "Dynamic RegisterNatives".to_string(),
                        });
                    }
                }
            } else {
                let owner = jni_target_class
                    .clone()
                    .unwrap_or_else(|| "(Dynamic Native Binding)".to_string());
                let key = format!("{}#{}:{}", owner, cand, text);
                if seen.insert(key) {
                    bindings.push(DynamicJniBinding {
                        library: elf.file_name.clone(),
                        class_name: owner,
                        method_name: cand.to_string(),
                        signature: text.clone(),
                        string_offset: format!("0x{:x}", off),
                        mechanism: "JNINativeMethod Table String".to_string(),
                    });
                }
            }
        }
    }

    RegisterNativesReport {
        has_jni_on_load,
        uses_register_natives: uses_rn || !bindings.is_empty(),
        bindings,
    }
}

pub fn disassemble_multi_arch_elf(
    bytes: &[u8],
    elf: &ElfBinary,
    arch_override: Option<&str>,
) -> Vec<DisasmLine> {
    let Some(text_sec) = elf.sections.iter().find(|s| s.name == ".text") else {
        return Vec::new();
    };
    let base_off = text_sec.offset as usize;
    let size = text_sec.size as usize;
    if size == 0 || base_off >= bytes.len() {
        return Vec::new();
    }

    let mut sym_by_addr: FxHashMap<u64, String> = FxHashMap::default();
    for sym in &elf.exported_symbols {
        if let Ok(addr) = u64::from_str_radix(sym.address.trim_start_matches("0x"), 16) {
            if addr > 0 {
                sym_by_addr.insert(addr, sym.name.clone());
            }
        }
    }

    let raw_arch = arch_override
        .unwrap_or(elf.architecture.as_str())
        .to_ascii_uppercase();

    if raw_arch.contains("X86") || raw_arch.contains("AMD64") {
        let base_addr: u64 = 0x1000;
        let end_off = bytes.len().min(base_off.saturating_add(size));
        let mut off = base_off;
        let mut out = Vec::new();
        while off < end_off && out.len() < 140 {
            let vaddr = base_addr + (off - base_off) as u64;
            let b0 = bytes[off];
            let mut len = 1usize;
            let mut mnemonic = "db".to_string();
            let mut operands = format!("0x{:02x}", b0);
            let mut comment = "x86_64".to_string();

            if b0 == 0x55 {
                mnemonic = "push".into();
                operands = "rbp".into();
                comment = "; Frame prologue".into();
            } else if b0 == 0x5d {
                mnemonic = "pop".into();
                operands = "rbp".into();
            } else if b0 == 0xc3 {
                mnemonic = "ret".into();
                operands = String::new();
                comment = "; Function return".into();
            } else if b0 == 0x90 {
                mnemonic = "nop".into();
                operands = String::new();
            } else if b0 == 0xf3
                && off + 3 < end_off
                && bytes[off + 1] == 0x0f
                && bytes[off + 2] == 0x1e
                && bytes[off + 3] == 0xfa
            {
                len = 4;
                mnemonic = "endbr64".into();
                operands = String::new();
                comment = "; CET IBT landing pad".into();
            } else if b0 == 0x48
                && off + 2 < end_off
                && bytes[off + 1] == 0x89
                && bytes[off + 2] == 0xe5
            {
                len = 3;
                mnemonic = "mov".into();
                operands = "rbp, rsp".into();
            } else if b0 == 0x48
                && off + 3 < end_off
                && bytes[off + 1] == 0x83
                && bytes[off + 2] == 0xec
            {
                len = 4;
                mnemonic = "sub".into();
                operands = format!("rsp, 0x{:x}", bytes[off + 3]);
            } else if (b0 == 0xe8 || b0 == 0xe9) && off + 5 <= end_off {
                len = 5;
                let rel = i32::from_le_bytes([
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                ]);
                let target = (vaddr as i64 + 5 + rel as i64) as u32 as u64;
                mnemonic = if b0 == 0xe8 { "call" } else { "jmp" }.into();
                operands = format!("0x{:x}", target);
                if let Some(sym) = sym_by_addr.get(&target) {
                    comment = format!("; -> {}", sym);
                }
            } else if (0xb8..=0xbf).contains(&b0) && off + 5 <= end_off {
                len = 5;
                const REGS: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
                let imm = u32::from_le_bytes([
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                ]);
                mnemonic = "mov".into();
                operands = format!("{}, 0x{:x}", REGS[(b0 - 0xb8) as usize], imm);
            }

            let hex_bytes = bytes[off..off + len]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");
            out.push(DisasmLine {
                label: sym_by_addr.get(&vaddr).cloned(),
                vaddr: format!("0x{:08x}", vaddr),
                file_offset: format!("0x{:04x}", off),
                hex_bytes,
                mnemonic,
                operands,
                comment,
                decoded: DecodedArm64::default(),
            });
            off += len;
        }
        return out;
    }

    if raw_arch.contains("ARM32")
        || (raw_arch.contains("ARM") && !raw_arch.contains("64") && !raw_arch.contains("AARCH64"))
    {
        let base_addr: u64 = 0x1000;
        let max_ins = (size / 4).min(120);
        let mut out = Vec::with_capacity(max_ins);
        for i in 0..max_ins {
            let file_off = base_off + i * 4;
            if file_off + 4 > bytes.len() {
                break;
            }
            let vaddr = base_addr + (i as u64) * 4;
            let insn = u32::from_le_bytes([
                bytes[file_off],
                bytes[file_off + 1],
                bytes[file_off + 2],
                bytes[file_off + 3],
            ]);
            let mut mnemonic = ".word".to_string();
            let mut operands = format!("0x{:08x}", insn);
            let mut comment = "ARMv7 (A32)".to_string();

            if insn == 0xe12fff1e {
                mnemonic = "bx".into();
                operands = "lr".into();
                comment = "Return from function".into();
            } else if insn == 0xe1a00000 {
                mnemonic = "nop".into();
                operands = String::new();
                comment = "mov r0, r0".into();
            } else if (insn & 0x0e00_0000) == 0x0a00_0000 {
                let is_link = (insn & 0x0100_0000) != 0;
                let mut imm24 = (insn & 0x00ff_ffff) as i32;
                if (imm24 & 0x0080_0000) != 0 {
                    imm24 |= !0x00ff_ffff;
                }
                let target = (vaddr as i64 + 8 + ((imm24 as i64) << 2)) as u32 as u64;
                mnemonic = if is_link { "bl" } else { "b" }.into();
                operands = format!("0x{:x}", target);
                if let Some(sym) = sym_by_addr.get(&target) {
                    comment = format!("; Call -> {}", sym);
                }
            } else if (insn & 0x0fff_0000) == 0x092d_0000 {
                mnemonic = "push".into();
                operands = format!("{{regs:0x{:x}}}", insn & 0xffff);
                comment = "; Prologue save".into();
            } else if (insn & 0x0fff_0000) == 0x08bd_0000 {
                mnemonic = "pop".into();
                operands = format!("{{regs:0x{:x}}}", insn & 0xffff);
                comment = "; Epilogue restore".into();
            } else if (insn & 0x0fe0_0000) == 0x0280_0000 {
                mnemonic = "add".into();
                operands = format!(
                    "r{}, r{}, #0x{:x}",
                    (insn >> 12) & 0xf,
                    (insn >> 16) & 0xf,
                    insn & 0xff
                );
            } else if (insn & 0x0fe0_0000) == 0x03a0_0000 {
                mnemonic = "mov".into();
                operands = format!("r{}, #0x{:x}", (insn >> 12) & 0xf, insn & 0xff);
            }

            out.push(DisasmLine {
                label: sym_by_addr.get(&vaddr).cloned(),
                vaddr: format!("0x{:08x}", vaddr),
                file_offset: format!("0x{:04x}", file_off),
                hex_bytes: format!(
                    "{:02x} {:02x} {:02x} {:02x}",
                    bytes[file_off],
                    bytes[file_off + 1],
                    bytes[file_off + 2],
                    bytes[file_off + 3]
                ),
                mnemonic,
                operands,
                comment,
                decoded: DecodedArm64::default(),
            });
        }
        return out;
    }

    disassemble_elf_text_section(bytes, elf)
}

// ==================== 4. MITRE ATT&CK MOBILE MAPPER ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitreTechnique {
    pub id: String,
    pub tactic: String,
    pub name: String,
    pub severity: String,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_class: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitreAttackReport {
    pub techniques: Vec<MitreTechnique>,
    pub tactic_coverage: BTreeMap<String, usize>,
}

pub fn map_mitre_attack_mobile(
    manifest: Option<&ManifestInfo>,
    dex_files: &[DexFile],
    elf_files: &[ElfBinary],
    taint_flows: &[TaintFlow],
    deobf: Option<&DeobfuscationReport>,
) -> MitreAttackReport {
    let mut techniques: Vec<MitreTechnique> = Vec::new();
    let mut seen: FxHashSet<&'static str> = FxHashSet::default();

    let mut add = |id: &'static str,
                   tactic: &str,
                   name: &str,
                   severity: &str,
                   evidence: String,
                   target_class: Option<String>| {
        if seen.insert(id) {
            techniques.push(MitreTechnique {
                id: id.to_string(),
                tactic: tactic.to_string(),
                name: name.to_string(),
                severity: severity.to_string(),
                evidence,
                target_class,
            });
        }
    };

    let mut has_http_or_sock = false;
    let mut has_storage = false;
    let mut has_recon = false;
    let mut has_load_lib = false;
    for dex in dex_files {
        for s in &dex.strings {
            if s.contains("http://") || s.contains("HttpURLConnection") || s.contains("Socket") {
                has_http_or_sock = true;
            }
            if s.contains("MODE_WORLD_READABLE")
                || s.contains("SharedPreferences")
                || s.contains("SQLiteDatabase")
            {
                has_storage = true;
            }
            if s.contains("getDeviceId")
                || s.contains("TelephonyManager")
                || s.contains("Settings$Secure")
            {
                has_recon = true;
            }
            if s.contains("System.loadLibrary") {
                has_load_lib = true;
            }
        }
    }

    if has_http_or_sock {
        add(
            "T1437.001",
            "Command and Control",
            "Application Layer Protocol: Web Protocols",
            "HIGH",
            "Cleartext HTTP / raw network endpoints present in DEX string pool.".into(),
            None,
        );
    }
    if let Some(f) = taint_flows
        .iter()
        .find(|x| x.vulnerability.contains("SQL") || x.vulnerability.contains("Command"))
    {
        add(
            "T1407",
            "Execution",
            "Download / Execute Untrusted Input at Runtime",
            "CRITICAL",
            format!("{} ({} -> {})", f.vulnerability, f.source, f.sink),
            Some(f.class_name.clone()),
        );
    }
    if has_storage {
        add(
            "T1409",
            "Collection",
            "Stored Application Data",
            "MEDIUM",
            "Local SharedPreferences / SQLite persistent storage operations detected.".into(),
            None,
        );
    }
    if has_recon {
        add(
            "T1422",
            "Discovery",
            "System Network / Device Configuration Discovery",
            "MEDIUM",
            "Device identifier or telephony reconnaissance APIs referenced.".into(),
            None,
        );
    }
    let has_ptrace = elf_files
        .iter()
        .any(|e| e.imported_symbols.iter().any(|s| s.name.contains("ptrace")));
    let dec_count = deobf.map(|d| d.decrypted_strings.len()).unwrap_or(0);
    let obf_ratio = deobf.map(|d| d.obfuscation_ratio).unwrap_or(0);
    if dec_count > 0 || obf_ratio > 25 || has_ptrace {
        add(
            "T1406",
            "Defense Evasion",
            "Obfuscated Files or Information",
            "HIGH",
            format!(
                "Recovered {} encrypted strings and/or native anti-debug hooks.",
                dec_count
            ),
            None,
        );
    }
    if !elf_files.is_empty() || has_load_lib {
        add(
            "T1575",
            "Execution",
            "Native Code Execution via JNI",
            "INFO",
            format!(
                "{} native ELF shared libraries loaded via JNI.",
                elf_files.len()
            ),
            None,
        );
    }
    if let Some(mf) = manifest {
        let dangerous: Vec<&str> = mf
            .permissions
            .iter()
            .map(|p| p.name.as_str())
            .filter(|p| {
                [
                    "READ_SMS",
                    "RECEIVE_SMS",
                    "ACCESS_FINE_LOCATION",
                    "READ_CONTACTS",
                    "RECORD_AUDIO",
                    "CAMERA",
                    "READ_CALL_LOG",
                    "INTERNET",
                    "WRITE_EXTERNAL_STORAGE",
                ]
                .iter()
                .any(|k| p.contains(k))
            })
            .collect();
        if !dangerous.is_empty() {
            add(
                "T1636",
                "Collection",
                "Protected User Data Access",
                "HIGH",
                format!("Manifest declares sensitive permissions: {}", dangerous.join(", ")),
                None,
            );
        }
        if mf.debuggable {
            add(
                "T1623",
                "Discovery",
                "Command and Scripting / Debuggable Flag Enabled",
                "HIGH",
                "android:debuggable=\"true\" exposes JDWP & runtime inspection.".into(),
                None,
            );
        }
    }

    let mut tactic_coverage: BTreeMap<String, usize> = BTreeMap::new();
    for t in &techniques {
        *tactic_coverage.entry(t.tactic.clone()).or_insert(0) += 1;
    }

    MitreAttackReport {
        techniques,
        tactic_coverage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_parity_deobf_mitre_multiabi_bindiff() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let apk_bytes = std::fs::read(root.join("ArgonVault_v2.4.1_sample.apk")).unwrap();
        let session = ArgonSession::from_apk_bytes(apk_bytes, "ArgonVault_v2.4.1_sample.apk").unwrap();

        // 1. Smart Deobfuscator + exact golden parity against CryptoTokenHelper.java
        let deobf = analyze_obfuscation_and_generate_mappings(
            Some(&session.apk.meta),
            &session.dex_files,
            &session.elf_files,
        );
        assert!(deobf.class_renames.contains_key("com.argon.vault.obf.a"));
        assert_eq!(
            deobf.class_renames["com.argon.vault.obf.a"].new_simple,
            "CryptoTokenHelper"
        );
        let obf_idx = session.dex_files[0]
            .classes
            .iter()
            .position(|c| c.full_name == "com.argon.vault.obf.a")
            .unwrap();
        let smart_dec = session.decompile_class_smart(0, obf_idx, true).unwrap();
        let golden_helper = std::fs::read_to_string(
            root.join("decompiled_out/src/main/java/com/argon/vault/obf/CryptoTokenHelper.java"),
        )
        .unwrap();
        assert_eq!(
            smart_dec.java.replace("\r\n", "\n").trim(),
            golden_helper.replace("\r\n", "\n").trim()
        );

        // 2. MITRE ATT&CK Mobile
        let mitre = map_mitre_attack_mobile(
            session.manifest_info.as_ref(),
            &session.dex_files,
            &session.elf_files,
            &session.taint_flows,
            Some(&deobf),
        );
        assert!(mitre.techniques.len() >= 4);

        // 3. Multi-ABI Disassembler & RegisterNatives
        let elf = &session.elf_files[0];
        let arm32 = disassemble_multi_arch_elf(&elf.raw_bytes, elf, Some("ARM32"));
        let x64 = disassemble_multi_arch_elf(&elf.raw_bytes, elf, Some("x86_64"));
        assert!(!arm32.is_empty());
        assert!(!x64.is_empty());
        let rn = scan_dynamic_register_natives(&elf.raw_bytes, elf, &session.dex_files);
        assert!(rn.has_jni_on_load);

        // 4. APK BinDiff (self-diff should report 0 modified, all unchanged)
        let diff = compute_apk_diff(&session, &session);
        assert_eq!(diff.classes_modified.len(), 0);
        assert_eq!(diff.classes_unchanged_count, 6);
    }
}
