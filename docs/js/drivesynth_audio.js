// JANUS DriveSynth WebAudio Controller
// Loads the zero-import standalone WebAssembly build of MIT DriveSynth (hurtz/platter)
// and synthesizes real-time mechanical floppy and hard-drive acoustics in WebAudio.

const PROFILES = [
  { id: 0, key: "floppy35",  label: '3.5" Floppy' },
  { id: 1, key: "floppy525", label: '5.25" Floppy' },
  { id: 2, key: "stepper",   label: "Stepper HDD" },
  { id: 3, key: "ide",       label: "IDE HDD" },
  { id: 4, key: "desktop",   label: "Desktop HDD" },
  { id: 5, key: "server",    label: "15k Server" },
];

const MODES = [
  { id: 0, key: "live",    label: "Live I/O" },
  { id: 1, key: "ambient", label: "Ambient" },
  { id: 2, key: "busy",    label: "Busy" },
];

class JanusDriveSynthAudio {
  constructor() {
    this.wasm = null;
    this.ctx = null;
    this.node = null;
    this.enabled = false;
    this.profile = 3; // IDE HDD default when turned on
    this.mode = 0;    // Live I/O
    this.volume = 0.65;
    this.hum = 0.7;
    this.blocksRendered = 0;
    this.lastPeak = 0;
    this.importCount = -1;
    this.lastError = null;
    this.loading = null;
  }

  async ensureWasm() {
    if (this.wasm) return this.wasm;
    if (this.loading) return this.loading;
    this.loading = (async () => {
      const wasmUrl = new URL("./drivesynth.wasm?v=117", import.meta.url);
      const resp = await fetch(wasmUrl);
      if (!resp.ok) throw new Error(`HTTP ${resp.status} loading drivesynth.wasm`);
      const bytes = await resp.arrayBuffer();
      const mod = await WebAssembly.compile(bytes);
      const imports = WebAssembly.Module.imports(mod);
      this.importCount = imports.length;
      if (imports.length !== 0) {
        throw new Error(`Expected zero-import drivesynth.wasm, got ${imports.length} imports`);
      }
      const inst = await WebAssembly.instantiate(mod, {});
      this.wasm = inst.exports;
      return this.wasm;
    })();
    try {
      return await this.loading;
    } catch (err) {
      this.lastError = String(err && err.message || err);
      this.loading = null;
      throw err;
    }
  }

  async enable(profileId = this.profile) {
    this.profile = Math.max(0, Math.min(5, Number(profileId) | 0));
    const ex = await this.ensureWasm();
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) {
      this.lastError = "WebAudio unavailable";
      return false;
    }
    if (!this.ctx) {
      this.ctx = new AudioCtx();
      const sr = this.ctx.sampleRate || 48000;
      ex.ds_wasm_init(sr, 0x4A414E55);
      ex.ds_wasm_set_profile(this.profile);
      ex.ds_wasm_set_mode(this.mode);
      ex.ds_wasm_set_volume(this.volume);
      ex.ds_wasm_set_hum(this.hum);
      ex.ds_wasm_set_power(1);

      const bufSize = 1024;
      const node = this.ctx.createScriptProcessor(bufSize, 0, 1);
      node.onaudioprocess = (ev) => {
        const out = ev.outputBuffer.getChannelData(0);
        if (!this.wasm || !this.enabled) {
          out.fill(0);
          return;
        }
        const ptr = this.wasm.ds_wasm_render(out.length);
        const src = new Float32Array(this.wasm.memory.buffer, ptr, out.length);
        let pk = 0;
        for (let i = 0; i < out.length; i++) {
          const v = src[i];
          out[i] = Number.isFinite(v) ? v : 0;
          const a = Math.abs(out[i]);
          if (a > pk) pk = a;
        }
        this.lastPeak = pk;
        this.blocksRendered++;
      };
      node.connect(this.ctx.destination);
      this.node = node;
    } else {
      ex.ds_wasm_set_profile(this.profile);
      ex.ds_wasm_set_mode(this.mode);
      ex.ds_wasm_set_volume(this.volume);
      ex.ds_wasm_set_hum(this.hum);
      ex.ds_wasm_set_power(1);
    }
    if (this.ctx.state === "suspended") {
      try { await this.ctx.resume(); } catch (_) {}
    }
    this.enabled = true;
    // Kick an initial boot seek burst so the drive feels alive immediately
    this.triggerBurst(48, 12, 196608, 49152);
    return true;
  }

  disable() {
    this.enabled = false;
    if (this.wasm) {
      this.wasm.ds_wasm_set_power(0);
    }
    if (this.ctx && this.ctx.state === "running") {
      this.ctx.suspend().catch(() => {});
    }
  }

  setProfile(profileId) {
    this.profile = Math.max(0, Math.min(5, Number(profileId) | 0));
    if (this.wasm) {
      this.wasm.ds_wasm_set_profile(this.profile);
      if (this.enabled) this.triggerBurst(32, 8, 131072, 32768);
    }
  }

  setMode(modeId) {
    this.mode = Math.max(0, Math.min(2, Number(modeId) | 0));
    if (this.wasm) this.wasm.ds_wasm_set_mode(this.mode);
  }

  setVolume(v) {
    this.volume = Math.max(0, Math.min(1, Number(v)));
    if (this.wasm) this.wasm.ds_wasm_set_volume(this.volume);
  }

  triggerBurst(readOps = 80, writeOps = 30, readBytes = 327680, writeBytes = 122880) {
    if (!this.wasm || !this.enabled) return false;
    this.wasm.ds_wasm_post_activity(readOps >>> 0, writeOps >>> 0, readBytes >>> 0, writeBytes >>> 0);
    return true;
  }

  getStatus() {
    if (!this.wasm) {
      return {
        loaded: false, enabled: this.enabled, importCount: this.importCount,
        profile: this.profile, mode: this.mode, spin: 0, headPos: -1,
        readLED: 0, writeLED: 0, ready: 0, silent: 1, blocksRendered: this.blocksRendered,
        lastPeak: this.lastPeak, lastError: this.lastError,
      };
    }
    const ptr = this.wasm.ds_wasm_get_status();
    const f = new Float32Array(this.wasm.memory.buffer, ptr, 4);
    const i = new Int32Array(this.wasm.memory.buffer, ptr + 16, 4);
    return {
      loaded: true,
      enabled: this.enabled,
      importCount: this.importCount,
      profile: i[3],
      mode: this.mode,
      spin: f[0],
      headPos: f[1],
      readLED: f[2],
      writeLED: f[3],
      power: i[0],
      ready: i[1],
      silent: i[2],
      blocksRendered: this.blocksRendered,
      lastPeak: this.lastPeak,
      lastError: this.lastError,
    };
  }
}

let singleton = null;
export function getDriveSynth() {
  if (!singleton) {
    singleton = new JanusDriveSynthAudio();
    window.JANUS_DRIVESYNTH = singleton;
  }
  return singleton;
}

export { PROFILES, MODES };
