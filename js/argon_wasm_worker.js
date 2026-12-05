/**
 * ArgonDEX Studio — Dedicated Web Worker for Rust/WASM Stateful Engine.
 * Runs APK parsing, DEX/ELF/Taint analysis, and on-demand lazy decompilation off the UI thread.
 */

let wasmModule = null;
let activeSession = null;

async function ensureWasmLoaded(wasmPkgBaseUrl) {
  if (wasmModule) return wasmModule;
  const modUrl = new URL('argondex_wasm.js', wasmPkgBaseUrl).href;
  const mod = await import(modUrl);
  if (typeof mod.default === 'function') {
    await mod.default();
  }
  wasmModule = mod;
  return mod;
}

self.onmessage = async (event) => {
  const { id, action, payload } = event.data || {};
  try {
    if (action === 'init') {
      const mod = await ensureWasmLoaded(payload.wasmPkgBaseUrl);
      self.postMessage({ id, ok: true, result: { version: mod.argondex_version() } });
      return;
    }

    if (action === 'loadApk') {
      const mod = await ensureWasmLoaded(payload.wasmPkgBaseUrl);
      if (activeSession && typeof activeSession.free === 'function') {
        activeSession.free();
      }
      const bytes = payload.bytes instanceof Uint8Array
        ? payload.bytes
        : new Uint8Array(payload.bytes);
      activeSession = new mod.WasmArgonSession(bytes, payload.fileName || 'application.apk');
      const overview = activeSession.getOverview();
      self.postMessage({ id, ok: true, result: overview });
      return;
    }

    if (!activeSession) {
      throw new Error('No active WASM ArgonSession loaded');
    }

    let result;
    switch (action) {
      case 'decompileClass':
        result = activeSession.decompileClass(payload.dexIndex, payload.classIndex);
        break;
      case 'decompileClassSmart':
        result = activeSession.decompileClassSmart(payload.dexIndex, payload.classIndex, !!payload.smartDeobf);
        break;
      case 'getMethodCfg':
        result = activeSession.getMethodCfg(payload.dexIndex, payload.classIndex, payload.methodName);
        break;
      case 'disassembleElf':
        result = activeSession.disassembleElf(payload.elfIndex);
        break;
      case 'disassembleElfMultiArch':
        result = activeSession.disassembleElfMultiArch(payload.elfIndex, payload.archOverride || undefined);
        break;
      case 'scanRegisterNatives':
        result = activeSession.scanRegisterNatives(payload.elfIndex);
        break;
      case 'decompileElfPseudoC':
        result = activeSession.decompileElfPseudoC(payload.elfIndex);
        break;
      case 'patchDex':
        result = activeSession.patchDex(payload.dexIndex, payload.fileByteOffset, JSON.stringify(payload.spec));
        break;
      case 'getSarifJson':
        result = activeSession.getSarifJson();
        break;
      case 'getCycloneDxSbomJson':
        result = activeSession.getCycloneDxSbomJson();
        break;
      case 'getFridaScript':
        result = activeSession.getFridaScript();
        break;
      default:
        throw new Error(`Unknown worker action: ${action}`);
    }

    self.postMessage({ id, ok: true, result });
  } catch (err) {
    self.postMessage({ id, ok: false, error: err && err.message ? err.message : String(err) });
  }
};
