// JANUS Retro CRT WebGL2 Post-Process Overlay
// Clean-room WebGL2 (GLSL ES 3.00) port of three permissive upstream CRT shaders:
//   1. CRT-Lottes (Public Domain, Timothy Lottes; libretro/slang-shaders)
//   2. CRT-Hyllian-Fast (MIT License, Hyllian; libretro/slang-shaders)
//   3. Blur Busters CRT Beam Simulator BFI (MIT License, Mark Rejhon & Timothy Lottes; mausimus/ShaderBeam)
// Zero GPL code. Leaves underlying #wasm-sdl-canvas / #wasm-webgl-canvas untouched.

const VERT_SRC = `#version 300 es
precision highp float;
out vec2 vUv;
void main() {
  const vec2 pos[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
  const vec2 uv[3]  = vec2[3](vec2(0.0, 1.0),   vec2(2.0, 1.0),  vec2(0.0, -1.0));
  gl_Position = vec4(pos[gl_VertexID], 0.0, 1.0);
  vUv = uv[gl_VertexID];
}
`;

const FRAG_LOTTES = `#version 300 es
precision highp float;
in vec2 vUv;
out vec4 fragColor;
uniform sampler2D uSource;
uniform vec2 uSourceSize;
uniform vec2 uOutputSize;
uniform float uCurvature;
uniform float uScanline;

float toLinear1(float c) {
  return (c <= 0.04045) ? (c / 12.92) : pow(max(0.0, (c + 0.055) / 1.055), 2.4);
}
vec3 toLinear(vec3 c) { return vec3(toLinear1(c.r), toLinear1(c.g), toLinear1(c.b)); }
float toSrgb1(float c) {
  c = max(0.0, c);
  return (c < 0.0031308) ? (c * 12.92) : (1.055 * pow(c, 0.41666) - 0.055);
}
vec3 toSrgb(vec3 c) { return vec3(toSrgb1(c.r), toSrgb1(c.g), toSrgb1(c.b)); }

vec3 fetch(vec2 pos, vec2 off) {
  vec2 q = (floor(pos * uSourceSize + off) + vec2(0.5)) / uSourceSize;
  if (q.x < 0.0 || q.x > 1.0 || q.y < 0.0 || q.y > 1.0) return vec3(0.0);
  return toLinear(texture(uSource, q).rgb);
}
vec2 dist(vec2 pos) {
  vec2 q = pos * uSourceSize;
  return -((q - floor(q)) - vec2(0.5));
}
float gaus(float pos, float scale) { return exp2(scale * pos * pos); }

vec3 horz3(vec2 pos, float off) {
  vec3 b = fetch(pos, vec2(-1.0, off));
  vec3 c = fetch(pos, vec2( 0.0, off));
  vec3 d = fetch(pos, vec2( 1.0, off));
  float dst = dist(pos).x;
  float wb = gaus(dst - 1.0, -3.0);
  float wc = gaus(dst + 0.0, -3.0);
  float wd = gaus(dst + 1.0, -3.0);
  return (b * wb + c * wc + d * wd) / (wb + wc + wd);
}
vec3 horz5(vec2 pos, float off) {
  vec3 a = fetch(pos, vec2(-2.0, off));
  vec3 b = fetch(pos, vec2(-1.0, off));
  vec3 c = fetch(pos, vec2( 0.0, off));
  vec3 d = fetch(pos, vec2( 1.0, off));
  vec3 e = fetch(pos, vec2( 2.0, off));
  float dst = dist(pos).x;
  float wa = gaus(dst - 2.0, -3.0);
  float wb = gaus(dst - 1.0, -3.0);
  float wc = gaus(dst + 0.0, -3.0);
  float wd = gaus(dst + 1.0, -3.0);
  float we = gaus(dst + 2.0, -3.0);
  return (a * wa + b * wb + c * wc + d * wd + e * we) / (wa + wb + wc + wd + we);
}
vec3 tri(vec2 pos, float hardScan) {
  vec3 a = horz3(pos, -1.0);
  vec3 b = horz5(pos,  0.0);
  vec3 c = horz3(pos,  1.0);
  float dy = dist(pos).y;
  return a * gaus(dy - 1.0, hardScan) + b * gaus(dy, hardScan) + c * gaus(dy + 1.0, hardScan);
}
vec3 bloom(vec2 pos) {
  vec3 a = horz3(pos, -1.0);
  vec3 b = horz5(pos,  0.0);
  vec3 c = horz3(pos,  1.0);
  float dy = dist(pos).y;
  return a * gaus(dy - 1.0, -2.0) + b * gaus(dy, -2.0) + c * gaus(dy + 1.0, -2.0);
}
vec2 warp(vec2 pos) {
  pos = pos * 2.0 - 1.0;
  pos *= vec2(1.0 + (pos.y * pos.y) * (0.031 * uCurvature), 1.0 + (pos.x * pos.x) * (0.041 * uCurvature));
  return pos * 0.5 + 0.5;
}
vec3 mask(vec2 pos) {
  vec3 m = vec3(0.55);
  float fx = fract((pos.x + pos.y * 3.0) * 0.166666666);
  if (fx < 0.333) m.r = 1.45;
  else if (fx < 0.666) m.g = 1.45;
  else m.b = 1.45;
  return m;
}
void main() {
  vec2 pos = warp(vUv);
  if (pos.x <= 0.0001 || pos.x >= 0.9999 || pos.y <= 0.0001 || pos.y >= 0.9999) {
    fragColor = vec4(0.0, 0.0, 0.0, 1.0);
    return;
  }
  float hardScan = mix(-4.0, -10.0, uScanline);
  vec3 col = tri(pos, hardScan);
  col += bloom(pos) * 0.15;
  col *= mask(vUv * uOutputSize * 1.000001);
  fragColor = vec4(clamp(toSrgb(col), 0.0, 1.0), 1.0);
}
`;

const FRAG_HYLLIAN = `#version 300 es
precision highp float;
in vec2 vUv;
out vec4 fragColor;
uniform sampler2D uSource;
uniform vec2 uSourceSize;
uniform vec2 uOutputSize;
uniform float uScanline;

void main() {
  vec2 ps = 1.0 / max(uSourceSize, vec2(1.0));
  vec2 vTex = vUv + ps * vec2(-0.49999, 0.0);
  vec2 dx = vec2(ps.x, 0.0);
  vec2 tc = (floor(vTex * uSourceSize) + vec2(0.49999)) / uSourceSize;
  vec2 fp = fract(vTex * uSourceSize);

  vec3 c10 = texture(uSource, tc - dx).rgb;
  vec3 c11 = texture(uSource, tc).rgb;
  vec3 c12 = texture(uSource, tc + dx).rgb;
  vec3 c13 = texture(uSource, tc + 2.0 * dx).rgb;

  vec4 lobes = vec4(fp.x * fp.x * fp.x, fp.x * fp.x, fp.x, 1.0);
  vec4 invX = vec4(
    dot(vec4(-0.5,  1.0, -0.5, 0.0), lobes),
    dot(vec4( 1.5, -2.5,  0.0, 1.0), lobes),
    dot(vec4(-1.5,  2.0,  0.5, 0.0), lobes),
    dot(vec4( 0.5, -0.5,  0.0, 0.0), lobes)
  );
  vec3 color = max(vec3(0.0), invX.x * c10 + invX.y * c11 + invX.z * c12 + invX.w * c13);
  color = pow(color, vec3(2.4));

  float scanStrength = mix(0.45, 0.85, uScanline);
  float pos1 = 1.5 - scanStrength - abs(fp.y - 0.5);
  float d1 = clamp(pos1, 0.0, 1.0);
  float d = d1 * d1 * (3.0 + 1.5 - 2.0 * d1);
  color *= d;

  float modFactor = vTex.x * uOutputSize.x;
  float oddCol = floor(mod(max(0.0, modFactor), 2.0));
  vec3 dotMask = mix(vec3(1.0, 0.55, 1.0), vec3(0.55, 1.0, 0.55), oddCol);
  color *= dotMask;

  color = pow(max(vec3(0.0), color), vec3(1.0 / 2.2));
  fragColor = vec4(clamp(color, 0.0, 1.0), 1.0);
}
`;

const FRAG_BEAM = `#version 300 es
precision highp float;
in vec2 vUv;
out vec4 fragColor;
uniform sampler2D uCurr;
uniform sampler2D uPrev1;
uniform sampler2D uPrev2;
uniform float uGamma;
uniform float uGainVsBlur;
uniform float uFramesPerHz;
uniform float uRasterPos;

float linear2srgb1(float c, float g) {
  c = max(0.0, c);
  return (c <= 0.0031308) ? (c * 12.92) : (pow(c, 1.0 / g) * 1.055 - 0.055);
}
vec3 linear2srgb(vec3 c, float g) {
  return vec3(linear2srgb1(c.r, g), linear2srgb1(c.g, g), linear2srgb1(c.b, g));
}
float srgb2linear1(float c, float g) {
  c = max(0.0, c);
  return (c > 0.04045) ? pow((c + 0.055) / 1.055, g) : (c / 12.92);
}
vec3 srgb2linear(vec3 c, float g) {
  return vec3(srgb2linear1(c.r, g), srgb2linear1(c.g, g), srgb2linear1(c.b, g));
}
float overlap(float a0, float a1, float b0, float b1) {
  return max(0.0, min(a1, b1) - max(a0, b0));
}

void main() {
  vec3 pCurr  = srgb2linear(texture(uCurr,  vUv).rgb, uGamma);
  vec3 pPrev1 = srgb2linear(texture(uPrev1, vUv).rgb, uGamma);
  vec3 pPrev2 = srgb2linear(texture(uPrev2, vUv).rgb, uGamma);

  float scale = uFramesPerHz * uGainVsBlur;
  vec3 cPrev2 = pPrev2 * scale;
  vec3 cPrev1 = pPrev1 * scale;
  vec3 cCurr  = pCurr  * scale;

  float tubeFrame = vUv.y * uFramesPerHz;
  float fStart = uRasterPos * uFramesPerHz;
  float fEnd = fStart + 1.0;

  vec3 res = vec3(0.0);
  for (int ch = 0; ch < 3; ch++) {
    float l2 = cPrev2[ch], l1 = cPrev1[ch], l0 = cCurr[ch];
    if (l2 <= 0.0 && l1 <= 0.0 && l0 <= 0.0) continue;
    float s2 = tubeFrame - uFramesPerHz;
    float s1 = tubeFrame;
    float s0 = tubeFrame + uFramesPerHz;
    res[ch] = overlap(s2, s2 + l2, fStart, fEnd)
            + overlap(s1, s1 + l1, fStart, fEnd)
            + overlap(s0, s0 + l0, fStart, fEnd);
  }
  fragColor = vec4(clamp(linear2srgb(res, uGamma), 0.0, 1.0), 1.0);
}
`;

function compileProgram(gl, vsSrc, fsSrc) {
  const mk = (type, src) => {
    const sh = gl.createShader(type);
    gl.shaderSource(sh, src);
    gl.compileShader(sh);
    if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
      const log = gl.getShaderInfoLog(sh) || "shader compile error";
      gl.deleteShader(sh);
      throw new Error(log);
    }
    return sh;
  };
  const vs = mk(gl.VERTEX_SHADER, vsSrc);
  const fs = mk(gl.FRAGMENT_SHADER, fsSrc);
  const prog = gl.createProgram();
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    const log = gl.getProgramInfoLog(prog) || "program link error";
    gl.deleteProgram(prog);
    throw new Error(log);
  }
  return prog;
}

function createRingTex(gl) {
  const tex = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, tex);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array([0, 0, 0, 255]));
  return tex;
}

class JanusRetroCRT {
  constructor() {
    this.mode = "off";
    this.curvature = 1.0;
    this.scanline = 0.65;
    this.beamSubframes = 4;
    this.subframeIdx = 0;
    this.framesRendered = 0;
    this.canvas = null;
    this.gl = null;
    this.vao = null;
    this.programs = {};
    this.ringTex = [];
    this.ringHead = 0;
    this.rafId = 0;
    this.lastError = null;
    this.listeners = new Set();
  }

  findSourceCanvas() {
    const stage = document.getElementById("wasm-sdl-stage");
    if (!stage) return null;
    const glWrap = document.getElementById("wasm-webgl-wrap");
    const glCanvas = document.getElementById("wasm-webgl-canvas");
    if (glWrap && !glWrap.hidden && glCanvas && !glCanvas.hidden && glCanvas.offsetWidth > 0 && glCanvas.offsetHeight > 0) {
      return glCanvas;
    }
    const sdlCanvas = document.getElementById("wasm-sdl-canvas");
    if (sdlCanvas && !sdlCanvas.hidden && sdlCanvas.offsetWidth > 0 && sdlCanvas.offsetHeight > 0) {
      return sdlCanvas;
    }
    return null;
  }

  ensureOverlay() {
    if (this.gl && this.canvas && this.canvas.isConnected) return true;
    const stage = document.getElementById("wasm-sdl-stage");
    if (!stage) return false;
    if (getComputedStyle(stage).position === "static") {
      stage.style.position = "relative";
    }
    let canvas = document.getElementById("janus-crt-canvas");
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.id = "janus-crt-canvas";
      canvas.setAttribute("aria-hidden", "true");
      canvas.style.cssText = "position:absolute;pointer-events:none;z-index:6;display:none;border-radius:4px;";
      stage.appendChild(canvas);
    }
    const gl = canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      preserveDrawingBuffer: true,
      powerPreference: "high-performance",
    });
    if (!gl) {
      this.lastError = "WebGL2 unavailable";
      return false;
    }
    try {
      this.programs = {
        lottes: compileProgram(gl, VERT_SRC, FRAG_LOTTES),
        hyllian: compileProgram(gl, VERT_SRC, FRAG_HYLLIAN),
        beam: compileProgram(gl, VERT_SRC, FRAG_BEAM),
      };
      this.vao = gl.createVertexArray();
      this.ringTex = [createRingTex(gl), createRingTex(gl), createRingTex(gl)];
      this.canvas = canvas;
      this.gl = gl;
      this.lastError = null;
      return true;
    } catch (err) {
      this.lastError = String(err && err.message || err);
      return false;
    }
  }

  syncBounds(src) {
    const stage = document.getElementById("wasm-sdl-stage");
    if (!stage || !src || !this.canvas) return false;
    const sRect = stage.getBoundingClientRect();
    const r = src.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    const left = Math.round(r.left - sRect.left + stage.scrollLeft);
    const top = Math.round(r.top - sRect.top + stage.scrollTop);
    const cssW = Math.round(r.width);
    const cssH = Math.round(r.height);
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const pixW = Math.max(64, Math.min(1920, Math.round(cssW * dpr)));
    const pixH = Math.max(48, Math.min(1440, Math.round(cssH * dpr)));
    this.canvas.style.left = `${left}px`;
    this.canvas.style.top = `${top}px`;
    this.canvas.style.width = `${cssW}px`;
    this.canvas.style.height = `${cssH}px`;
    if (this.canvas.width !== pixW || this.canvas.height !== pixH) {
      this.canvas.width = pixW;
      this.canvas.height = pixH;
    }
    return true;
  }

  findIframeMount() {
    const stage = document.getElementById("wasm-sdl-stage");
    if (!stage) return null;
    const iframe = stage.querySelector("iframe");
    if (iframe && iframe.parentElement && iframe.parentElement.offsetWidth > 0 && iframe.parentElement.offsetHeight > 0) {
      return iframe.parentElement;
    }
    return null;
  }

  syncIframeOverlay() {
    const mount = this.findIframeMount();
    let ov = document.getElementById("janus-crt-iframe-overlay");
    if (!mount || this.mode === "off") {
      if (ov) ov.remove();
      return Boolean(mount);
    }
    if (!ov || ov.parentElement !== mount) {
      if (ov) ov.remove();
      ov = document.createElement("div");
      ov.id = "janus-crt-iframe-overlay";
      ov.setAttribute("aria-hidden", "true");
      mount.appendChild(ov);
    }
    if (this.mode === "lottes") {
      ov.style.cssText = "position:absolute;inset:0;pointer-events:none;z-index:8;background:repeating-linear-gradient(to bottom,rgba(0,0,0,0) 0px,rgba(0,0,0,0) 2px,rgba(0,0,0,0.28) 2px,rgba(0,0,0,0.28) 4px),radial-gradient(ellipse at center,rgba(255,255,255,0.03) 58%,rgba(0,0,0,0.45) 100%);box-shadow:inset 0 0 28px rgba(0,0,0,0.65);border-radius:10px;";
    } else if (this.mode === "hyllian") {
      ov.style.cssText = "position:absolute;inset:0;pointer-events:none;z-index:8;background:repeating-linear-gradient(to bottom,rgba(0,0,0,0) 0px,rgba(0,0,0,0) 2px,rgba(0,0,0,0.24) 2px,rgba(0,0,0,0.24) 3px),repeating-linear-gradient(to right,rgba(255,0,255,0.04) 0px,rgba(0,255,0,0.04) 2px,rgba(255,0,255,0.04) 4px);box-shadow:inset 0 0 14px rgba(0,0,0,0.35);";
    } else {
      const pct = Math.round((this.subframeIdx / this.beamSubframes) * 100);
      ov.style.cssText = `position:absolute;inset:0;pointer-events:none;z-index:8;background:linear-gradient(to bottom,rgba(0,0,0,0.28) 0%,rgba(0,0,0,0) ${Math.max(0, pct - 12)}%,rgba(255,255,255,0.06) ${pct}%,rgba(0,0,0,0) ${Math.min(100, pct + 18)}%,rgba(0,0,0,0.28) 100%);`;
      this.subframeIdx = (this.subframeIdx + 1) % this.beamSubframes;
    }
    this.framesRendered++;
    return true;
  }

  renderFrame() {
    if (this.mode === "off") return;
    if (this.findIframeMount()) {
      if (this.canvas) this.canvas.style.display = "none";
      this.syncIframeOverlay();
      return;
    }
    const oldOv = document.getElementById("janus-crt-iframe-overlay");
    if (oldOv) oldOv.remove();
    const src = this.findSourceCanvas();
    if (!src || !this.gl || !this.canvas) {
      if (this.canvas) this.canvas.style.display = "none";
      return;
    }
    if (!this.syncBounds(src)) {
      this.canvas.style.display = "none";
      return;
    }
    this.canvas.style.display = "block";
    const gl = this.gl;
    const prog = this.programs[this.mode];
    if (!prog) return;

    // Upload current source canvas into ring slot
    let currIdx = this.ringHead;
    if (this.mode === "beam") {
      if (this.subframeIdx === 0) {
        this.ringHead = (this.ringHead + 1) % 3;
        currIdx = this.ringHead;
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, this.ringTex[currIdx]);
        try {
          gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, src);
        } catch (_) {
          return;
        }
        if (this.framesRendered === 0) {
          for (let i = 0; i < 3; i++) {
            if (i !== currIdx) {
              gl.bindTexture(gl.TEXTURE_2D, this.ringTex[i]);
              gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, src);
            }
          }
        }
      }
    } else {
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[currIdx]);
      try {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, src);
      } catch (_) {
        return;
      }
    }

    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.useProgram(prog);
    gl.bindVertexArray(this.vao);

    const srcW = Math.max(1, Math.min(640, src.width || 320));
    const srcH = Math.max(1, Math.min(480, src.height || 240));

    if (this.mode === "lottes") {
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[currIdx]);
      gl.uniform1i(gl.getUniformLocation(prog, "uSource"), 0);
      gl.uniform2f(gl.getUniformLocation(prog, "uSourceSize"), srcW, srcH);
      gl.uniform2f(gl.getUniformLocation(prog, "uOutputSize"), this.canvas.width, this.canvas.height);
      gl.uniform1f(gl.getUniformLocation(prog, "uCurvature"), this.curvature);
      gl.uniform1f(gl.getUniformLocation(prog, "uScanline"), this.scanline);
    } else if (this.mode === "hyllian") {
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[currIdx]);
      gl.uniform1i(gl.getUniformLocation(prog, "uSource"), 0);
      gl.uniform2f(gl.getUniformLocation(prog, "uSourceSize"), srcW, srcH);
      gl.uniform2f(gl.getUniformLocation(prog, "uOutputSize"), this.canvas.width, this.canvas.height);
      gl.uniform1f(gl.getUniformLocation(prog, "uScanline"), this.scanline);
    } else if (this.mode === "beam") {
      const prev1Idx = (currIdx + 2) % 3;
      const prev2Idx = (currIdx + 1) % 3;
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[currIdx]);
      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[prev1Idx]);
      gl.activeTexture(gl.TEXTURE2);
      gl.bindTexture(gl.TEXTURE_2D, this.ringTex[prev2Idx]);
      gl.uniform1i(gl.getUniformLocation(prog, "uCurr"), 0);
      gl.uniform1i(gl.getUniformLocation(prog, "uPrev1"), 1);
      gl.uniform1i(gl.getUniformLocation(prog, "uPrev2"), 2);
      gl.uniform1f(gl.getUniformLocation(prog, "uGamma"), 2.2);
      gl.uniform1f(gl.getUniformLocation(prog, "uGainVsBlur"), 0.95);
      gl.uniform1f(gl.getUniformLocation(prog, "uFramesPerHz"), this.beamSubframes);
      gl.uniform1f(gl.getUniformLocation(prog, "uRasterPos"), this.subframeIdx / this.beamSubframes);
      this.subframeIdx = (this.subframeIdx + 1) % this.beamSubframes;
    }

    gl.drawArrays(gl.TRIANGLES, 0, 3);
    this.framesRendered++;
  }

  startLoop() {
    if (this.rafId) return;
    const tick = () => {
      if (this.mode === "off") {
        this.rafId = 0;
        return;
      }
      this.renderFrame();
      this.rafId = requestAnimationFrame(tick);
    };
    this.rafId = requestAnimationFrame(tick);
  }

  setMode(mode) {
    const valid = ["off", "lottes", "hyllian", "beam"];
    const next = valid.includes(mode) ? mode : "off";
    this.mode = next;
    this.subframeIdx = 0;
    if (next === "off") {
      if (this.rafId) {
        cancelAnimationFrame(this.rafId);
        this.rafId = 0;
      }
      if (this.canvas) this.canvas.style.display = "none";
      const oldOv = document.getElementById("janus-crt-iframe-overlay");
      if (oldOv) oldOv.remove();
    } else if (this.ensureOverlay()) {
      this.renderFrame();
      this.startLoop();
    }
    this.listeners.forEach((fn) => fn(this.mode));
    return this.mode;
  }

  getMode() { return this.mode; }
  getStats() {
    return {
      mode: this.mode,
      framesRendered: this.framesRendered,
      webgl2: Boolean(this.gl),
      width: this.canvas ? this.canvas.width : 0,
      height: this.canvas ? this.canvas.height : 0,
      lastError: this.lastError,
    };
  }
}

let singleton = null;
export function getRetroCRT() {
  if (!singleton) {
    singleton = new JanusRetroCRT();
    window.JANUS_RETRO_CRT = singleton;
  }
  return singleton;
}
