//! ArgonDEX WebAssembly Bindings — Stateful Session API for 60fps Web IDE.

use argondex_core::dex::decompiler::PatchSpec;
use argondex_core::ArgonSession;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn argondex_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Stateful handle kept in WASM linear memory to avoid serializing full DEX ASTs across JS<->WASM.
#[wasm_bindgen]
pub struct WasmArgonSession {
    inner: ArgonSession,
}

#[wasm_bindgen]
impl WasmArgonSession {
    /// Load an APK byte buffer once into WASM memory and parse all metadata, manifest, DEX, ELF & security audit.
    #[wasm_bindgen(constructor)]
    pub fn new(apk_bytes: &[u8], file_name: &str) -> Result<WasmArgonSession, JsValue> {
        let inner = ArgonSession::from_apk_bytes(apk_bytes.to_vec(), file_name)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// Lightweight overview payload (APK metadata, manifest, class list, ELF summary, audit & taint flows).
    #[wasm_bindgen(js_name = getOverview)]
    pub fn get_overview(&self) -> Result<JsValue, JsValue> {
        let overview = self.inner.overview();
        serde_wasm_bindgen::to_value(&overview).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand lazy decompilation of a single class (Java AST + Smali + CrossRefs).
    #[wasm_bindgen(js_name = decompileClass)]
    pub fn decompile_class(&self, dex_index: usize, class_index: usize) -> Result<JsValue, JsValue> {
        let dec = self
            .inner
            .decompile_class(dex_index, class_index)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&dec).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand lazy decompilation with optional Smart ProGuard/R8 Deobfuscation applied.
    #[wasm_bindgen(js_name = decompileClassSmart)]
    pub fn decompile_class_smart(
        &self,
        dex_index: usize,
        class_index: usize,
        smart_deobf: bool,
    ) -> Result<JsValue, JsValue> {
        let dec = self
            .inner
            .decompile_class_smart(dex_index, class_index, smart_deobf)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&dec).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand Multi-ABI (ARM64 / ARM32 / x86_64) disassembly.
    #[wasm_bindgen(js_name = disassembleElfMultiArch)]
    pub fn disassemble_elf_multi_arch(
        &self,
        elf_index: usize,
        arch_override: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let lines = self
            .inner
            .disassemble_elf_arch(elf_index, arch_override.as_deref())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&lines).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Dynamic JNI RegisterNatives scanner for a native ELF binary.
    #[wasm_bindgen(js_name = scanRegisterNatives)]
    pub fn scan_register_natives(&self, elf_index: usize) -> Result<JsValue, JsValue> {
        let rep = self
            .inner
            .scan_elf_register_natives(elf_index)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&rep).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand CFG + Dominator Tree + McCabe complexity for a specific method.
    #[wasm_bindgen(js_name = getMethodCfg)]
    pub fn get_method_cfg(
        &self,
        dex_index: usize,
        class_index: usize,
        method_name: &str,
    ) -> Result<JsValue, JsValue> {
        let (cfg, metrics) = self
            .inner
            .method_cfg(dex_index, class_index, method_name)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let payload = serde_json::json!({
            "cfg": cfg,
            "metrics": metrics
        });
        serde_wasm_bindgen::to_value(&payload).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand ARM64 disassembly for a native ELF binary.
    #[wasm_bindgen(js_name = disassembleElf)]
    pub fn disassemble_elf(&self, elf_index: usize) -> Result<JsValue, JsValue> {
        let lines = self
            .inner
            .disassemble_elf(elf_index)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&lines).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// On-demand ARM64-to-Pseudo-C native decompilation.
    #[wasm_bindgen(js_name = decompileElfPseudoC)]
    pub fn decompile_elf_pseudo_c(&self, elf_index: usize) -> Result<String, JsValue> {
        self.inner
            .decompile_elf_pseudo_c(elf_index)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Round-Trip DEX instruction patcher returning patched DEX bytes.
    #[wasm_bindgen(js_name = patchDex)]
    pub fn patch_dex(
        &self,
        dex_index: usize,
        file_byte_offset: usize,
        patch_spec_json: &str,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        let spec: PatchSpec = serde_json::from_str(patch_spec_json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let res = self
            .inner
            .patch_dex(dex_index, file_byte_offset, &spec)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(js_sys::Uint8Array::from(res.bytes.as_slice()))
    }

    #[wasm_bindgen(js_name = getSarifJson)]
    pub fn get_sarif_json(&self) -> Result<String, JsValue> {
        serde_json::to_string_pretty(&self.inner.sarif_report())
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = getCycloneDxSbomJson)]
    pub fn get_cyclonedx_sbom_json(&self) -> Result<String, JsValue> {
        serde_json::to_string_pretty(&self.inner.cyclonedx_sbom())
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = getFridaScript)]
    pub fn get_frida_script(&self) -> String {
        self.inner.frida_script()
    }
}
