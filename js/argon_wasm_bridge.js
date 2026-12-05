/**
 * ArgonDEX Studio — Main-thread async RPC bridge to the Rust/WASM Web Worker.
 * Automatically degrades gracefully if `wasm-pkg/` has not been built yet.
 */

(function (global) {
  'use strict';

  class ArgonWasmClient {
    constructor(workerUrl = 'js/argon_wasm_worker.js', wasmPkgBaseUrl = null) {
      this.workerUrl = workerUrl;
      this.wasmPkgBaseUrl = wasmPkgBaseUrl || (
        typeof location !== 'undefined'
          ? new URL('wasm-pkg/', location.href).href
          : ''
      );
      this.worker = null;
      this._reqId = 0;
      this._pending = new Map();
      this.ready = false;
      this.version = null;
    }

    async init() {
      if (typeof Worker === 'undefined' || !this.wasmPkgBaseUrl) {
        return false;
      }
      try {
        this.worker = new Worker(this.workerUrl, { type: 'module' });
        this.worker.onmessage = (ev) => {
          const { id, ok, result, error } = ev.data || {};
          const entry = this._pending.get(id);
          if (!entry) return;
          this._pending.delete(id);
          if (ok) entry.resolve(result);
          else entry.reject(new Error(error || 'WASM Worker error'));
        };
        this.worker.onerror = () => {
          this.ready = false;
        };
        const info = await this._call('init', { wasmPkgBaseUrl: this.wasmPkgBaseUrl });
        this.version = info && info.version ? info.version : '0.1.0';
        this.ready = true;
        return true;
      } catch (_e) {
        this.ready = false;
        if (this.worker) {
          this.worker.terminate();
          this.worker = null;
        }
        return false;
      }
    }

    _call(action, payload = {}, transfer = []) {
      return new Promise((resolve, reject) => {
        if (!this.worker) {
          reject(new Error('WASM Worker not initialized'));
          return;
        }
        const id = ++this._reqId;
        this._pending.set(id, { resolve, reject });
        this.worker.postMessage({ id, action, payload }, transfer);
      });
    }

    async loadApk(arrayBuffer, fileName) {
      const copy = new Uint8Array(arrayBuffer);
      return this._call(
        'loadApk',
        { wasmPkgBaseUrl: this.wasmPkgBaseUrl, bytes: copy, fileName },
        [copy.buffer]
      );
    }

    decompileClass(dexIndex, classIndex) {
      return this._call('decompileClass', { dexIndex, classIndex });
    }

    decompileClassSmart(dexIndex, classIndex, smartDeobf = false) {
      return this._call('decompileClassSmart', { dexIndex, classIndex, smartDeobf });
    }

    getMethodCfg(dexIndex, classIndex, methodName) {
      return this._call('getMethodCfg', { dexIndex, classIndex, methodName });
    }

    disassembleElf(elfIndex) {
      return this._call('disassembleElf', { elfIndex });
    }

    disassembleElfMultiArch(elfIndex, archOverride = null) {
      return this._call('disassembleElfMultiArch', { elfIndex, archOverride });
    }

    scanRegisterNatives(elfIndex) {
      return this._call('scanRegisterNatives', { elfIndex });
    }

    decompileElfPseudoC(elfIndex) {
      return this._call('decompileElfPseudoC', { elfIndex });
    }

    patchDex(dexIndex, fileByteOffset, spec) {
      return this._call('patchDex', { dexIndex, fileByteOffset, spec });
    }

    getSarifJson() {
      return this._call('getSarifJson');
    }

    getCycloneDxSbomJson() {
      return this._call('getCycloneDxSbomJson');
    }

    getFridaScript() {
      return this._call('getFridaScript');
    }
  }

  global.ArgonWasmBridge = {
    ArgonWasmClient,
    async tryCreateClient() {
      const client = new ArgonWasmClient();
      const ok = await client.init();
      return ok ? client : null;
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
