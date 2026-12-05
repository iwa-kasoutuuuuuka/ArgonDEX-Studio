//! Stateful ArgonSession: loads an APK once into memory and serves metadata,
//! on-demand lazy decompilation (Java/Smali/CFG), ELF Pseudo-C, security audit,
//! and parallel batch export (`rayon` when `parallel` feature is enabled).

use crate::advanced::{
    compute_cfg_metrics, decompile_arm64_to_pseudo_c, disassemble_elf_text_section,
    generate_cyclonedx_sbom, generate_frida_hook_script, generate_sarif_report, run_taint_analysis,
    scan_cryptographic_constants, CfgMetrics, CryptoHit, DecryptedStringHit, DisasmLine, TaintFlow,
};
use crate::axml::{
    analyze_manifest, parse_axml, parse_resources_arsc, ManifestInfo, ParsedAxml, ResourceTable,
};
use crate::dex::cfg::{build_method_cfg, MethodCfg};
use crate::dex::decompiler::{
    decompile_class_to_java, patch_dex_instruction, DecompiledClass, PatchResult, PatchSpec,
};
use crate::dex::{parse_dex_file, DexFile};
use crate::elf::{parse_elf_binary, run_static_security_audit, ElfBinary, SecurityAuditReport};
use crate::error::{ArgonError, Result};
use crate::parity::{
    analyze_obfuscation_and_generate_mappings, apply_smart_deobfuscation_to_java,
    disassemble_multi_arch_elf, map_mitre_attack_mobile, scan_dynamic_register_natives,
    DeobfuscationReport, MitreAttackReport, RegisterNativesReport,
};
use crate::zip::{ApkArchive, ApkArchiveMeta};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassSummary {
    pub dex_index: usize,
    pub class_index: usize,
    pub dex_name: String,
    pub full_name: String,
    pub package_name: String,
    pub simple_name: String,
    pub is_interface: bool,
    pub is_enum: bool,
    pub method_count: usize,
    pub field_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionOverview {
    pub apk: ApkArchiveMeta,
    pub manifest: Option<ManifestInfo>,
    pub manifest_xml: Option<String>,
    pub resource_count: usize,
    pub dex_count: usize,
    pub class_count: usize,
    pub classes: Vec<ClassSummary>,
    pub elf_files: Vec<ElfBinary>,
    pub audit: SecurityAuditReport,
    pub taint_flows: Vec<TaintFlow>,
    pub decrypted_strings: Vec<DecryptedStringHit>,
    pub crypto_hits: Vec<CryptoHit>,
    pub deobfuscation: DeobfuscationReport,
    pub mitre_attack: MitreAttackReport,
}

pub struct ArgonSession {
    pub apk: ApkArchive,
    pub resources: Option<ResourceTable>,
    pub manifest_axml: Option<ParsedAxml>,
    pub manifest_info: Option<ManifestInfo>,
    pub dex_files: Vec<DexFile>,
    pub elf_files: Vec<ElfBinary>,
    pub audit: SecurityAuditReport,
    pub taint_flows: Vec<TaintFlow>,
    pub decrypted_strings: Vec<DecryptedStringHit>,
    pub crypto_hits: Vec<CryptoHit>,
    pub deobfuscation: DeobfuscationReport,
    pub mitre_attack: MitreAttackReport,
}

impl ArgonSession {
    pub fn from_apk_bytes(bytes: Vec<u8>, file_name: impl Into<String>) -> Result<Self> {
        let apk = ApkArchive::parse(bytes, file_name)?;

        let resources = if apk.has_entry("resources.arsc") {
            let raw = apk.extract_entry("resources.arsc")?;
            parse_resources_arsc(&raw).ok()
        } else {
            None
        };

        let (manifest_axml, manifest_info) = if apk.has_entry("AndroidManifest.xml") {
            let raw = apk.extract_entry("AndroidManifest.xml")?;
            match parse_axml(&raw, resources.as_ref()) {
                Ok(axml) => {
                    let info = analyze_manifest(&axml);
                    (Some(axml), Some(info))
                }
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };

        let dex_names: Vec<String> = apk
            .meta
            .entries
            .iter()
            .filter(|e| e.name.ends_with(".dex"))
            .map(|e| e.name.clone())
            .collect();

        #[cfg(feature = "parallel")]
        let dex_files: Vec<DexFile> = if dex_names.len() > 1 {
            use rayon::prelude::*;
            dex_names
                .par_iter()
                .filter_map(|name| {
                    let raw = apk.extract_entry(name).ok()?;
                    parse_dex_file(&raw, name, resources.as_ref()).ok()
                })
                .collect()
        } else {
            dex_names
                .iter()
                .filter_map(|name| {
                    let raw = apk.extract_entry(name).ok()?;
                    parse_dex_file(&raw, name, resources.as_ref()).ok()
                })
                .collect()
        };

        #[cfg(not(feature = "parallel"))]
        let dex_files: Vec<DexFile> = dex_names
            .iter()
            .filter_map(|name| {
                let raw = apk.extract_entry(name).ok()?;
                parse_dex_file(&raw, name, resources.as_ref()).ok()
            })
            .collect();

        let elf_names: Vec<String> = apk
            .meta
            .entries
            .iter()
            .filter(|e| e.name.ends_with(".so"))
            .map(|e| e.name.clone())
            .collect();

        let mut elf_files = Vec::new();
        let mut crypto_hits = Vec::new();
        for name in &elf_names {
            if let Ok(raw) = apk.extract_entry(name) {
                crypto_hits.extend(scan_cryptographic_constants(&raw, name));
                if let Ok(elf) = parse_elf_binary(&raw, name) {
                    elf_files.push(elf);
                }
            }
        }
        for dex in &dex_files {
            crypto_hits.extend(scan_cryptographic_constants(&dex.raw_bytes, &dex.dex_name));
        }

        let audit = run_static_security_audit(
            manifest_info.as_ref(),
            &dex_files,
            &elf_files,
            Some(&apk.meta.signing_block),
        );
        let taint_flows = run_taint_analysis(&dex_files);
        let deobfuscation =
            analyze_obfuscation_and_generate_mappings(Some(&apk.meta), &dex_files, &elf_files);
        let decrypted_strings = deobfuscation.decrypted_strings.clone();
        let mitre_attack = map_mitre_attack_mobile(
            manifest_info.as_ref(),
            &dex_files,
            &elf_files,
            &taint_flows,
            Some(&deobfuscation),
        );

        Ok(Self {
            apk,
            resources,
            manifest_axml,
            manifest_info,
            dex_files,
            elf_files,
            audit,
            taint_flows,
            decrypted_strings,
            crypto_hits,
            deobfuscation,
            mitre_attack,
        })
    }

    pub fn overview(&self) -> SessionOverview {
        let mut classes = Vec::new();
        for (dex_index, dex) in self.dex_files.iter().enumerate() {
            for (class_index, cls) in dex.classes.iter().enumerate() {
                classes.push(ClassSummary {
                    dex_index,
                    class_index,
                    dex_name: dex.dex_name.clone(),
                    full_name: cls.full_name.clone(),
                    package_name: cls.package_name.clone(),
                    simple_name: cls.simple_name.clone(),
                    is_interface: cls.is_interface,
                    is_enum: cls.is_enum,
                    method_count: cls.direct_methods.len() + cls.virtual_methods.len(),
                    field_count: cls.static_fields.len() + cls.instance_fields.len(),
                });
            }
        }

        SessionOverview {
            apk: self.apk.meta.clone(),
            manifest: self.manifest_info.clone(),
            manifest_xml: self.manifest_axml.as_ref().map(|a| a.xml.clone()),
            resource_count: self.resources.as_ref().map(|r| r.entries.len()).unwrap_or(0),
            dex_count: self.dex_files.len(),
            class_count: classes.len(),
            classes,
            elf_files: self.elf_files.clone(),
            audit: self.audit.clone(),
            taint_flows: self.taint_flows.clone(),
            decrypted_strings: self.decrypted_strings.clone(),
            crypto_hits: self.crypto_hits.clone(),
            deobfuscation: self.deobfuscation.clone(),
            mitre_attack: self.mitre_attack.clone(),
        }
    }

    pub fn decompile_class_smart(
        &self,
        dex_index: usize,
        class_index: usize,
        smart_deobf: bool,
    ) -> Result<DecompiledClass> {
        let dex = self
            .dex_files
            .get(dex_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid dex_index {}", dex_index)))?;
        let cls = dex.classes.get(class_index).ok_or_else(|| {
            ArgonError::OutOfBounds(format!("Invalid class_index {}", class_index))
        })?;
        let mut dec = decompile_class_to_java(cls, self.resources.as_ref());
        if smart_deobf {
            dec.java = apply_smart_deobfuscation_to_java(&dec.java, cls, &self.deobfuscation);
        }
        Ok(dec)
    }

    pub fn disassemble_elf_arch(
        &self,
        elf_index: usize,
        arch_override: Option<&str>,
    ) -> Result<Vec<DisasmLine>> {
        let elf = self
            .elf_files
            .get(elf_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid elf_index {}", elf_index)))?;
        Ok(disassemble_multi_arch_elf(&elf.raw_bytes, elf, arch_override))
    }

    pub fn scan_elf_register_natives(&self, elf_index: usize) -> Result<RegisterNativesReport> {
        let elf = self
            .elf_files
            .get(elf_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid elf_index {}", elf_index)))?;
        Ok(scan_dynamic_register_natives(
            &elf.raw_bytes,
            elf,
            &self.dex_files,
        ))
    }

    /// On-demand lazy decompilation of a single class (Java AST + Smali + CrossRefs).
    pub fn decompile_class(&self, dex_index: usize, class_index: usize) -> Result<DecompiledClass> {
        let dex = self
            .dex_files
            .get(dex_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid dex_index {}", dex_index)))?;
        let cls = dex.classes.get(class_index).ok_or_else(|| {
            ArgonError::OutOfBounds(format!("Invalid class_index {}", class_index))
        })?;
        Ok(decompile_class_to_java(cls, self.resources.as_ref()))
    }

    pub fn method_cfg(
        &self,
        dex_index: usize,
        class_index: usize,
        method_name: &str,
    ) -> Result<(MethodCfg, CfgMetrics)> {
        let dex = self
            .dex_files
            .get(dex_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid dex_index {}", dex_index)))?;
        let cls = dex.classes.get(class_index).ok_or_else(|| {
            ArgonError::OutOfBounds(format!("Invalid class_index {}", class_index))
        })?;
        let m = cls
            .all_methods()
            .find(|m| m.name == method_name)
            .ok_or_else(|| ArgonError::InvalidFormat(format!("Method not found: {}", method_name)))?;
        let cfg = build_method_cfg(m);
        let metrics = compute_cfg_metrics(&cfg);
        Ok((cfg, metrics))
    }

    pub fn disassemble_elf(&self, elf_index: usize) -> Result<Vec<DisasmLine>> {
        let elf = self
            .elf_files
            .get(elf_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid elf_index {}", elf_index)))?;
        Ok(disassemble_elf_text_section(&elf.raw_bytes, elf))
    }

    pub fn decompile_elf_pseudo_c(&self, elf_index: usize) -> Result<String> {
        let elf = self
            .elf_files
            .get(elf_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid elf_index {}", elf_index)))?;
        Ok(decompile_arm64_to_pseudo_c(&elf.raw_bytes, elf))
    }

    pub fn patch_dex(
        &self,
        dex_index: usize,
        file_byte_offset: usize,
        spec: &PatchSpec,
    ) -> Result<PatchResult> {
        let dex = self
            .dex_files
            .get(dex_index)
            .ok_or_else(|| ArgonError::OutOfBounds(format!("Invalid dex_index {}", dex_index)))?;
        patch_dex_instruction(&dex.raw_bytes, file_byte_offset, spec)
    }

    pub fn sarif_report(&self) -> Value {
        generate_sarif_report(&self.audit, &self.taint_flows, &self.apk.meta.file_name)
    }

    pub fn cyclonedx_sbom(&self) -> Value {
        generate_cyclonedx_sbom(&self.apk.meta, self.manifest_info.as_ref(), &self.elf_files)
    }

    pub fn frida_script(&self) -> String {
        generate_frida_hook_script(self.manifest_info.as_ref(), &self.elf_files, &self.taint_flows)
    }
}
