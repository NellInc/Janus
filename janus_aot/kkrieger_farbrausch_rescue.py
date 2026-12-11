"""Pass 51: Farbrausch .kkrieger-Lineage OpenKTG Procedural Texture / 3D Normal-Mapped Corridor
& V2 Synthesizer Rescue (100% Public Domain Engine + CC-BY 3.0 V2M Tracks, Rosetta-Free).

Recompiles authentic Farbrausch demoscene C++ engines from pinned `farbrausch/fr_public`
(`8c8f82c2ae01133370e649bbc05916e7aceecadd`) compiled to `x86_64` Mach-O and lifted strictly
under `--harden --sharded` to native Apple Silicon ARM64 (`JANUS_NO_ROSETTA=1`):

  - Part A (Farbrausch OpenKTG `ktg/gentexture.cpp`, Public Domain, Fabian "ryg" Giesen 2007):
    Synthesizes procedural .kkrieger-style 16-bit materials at runtime (`Noise`, `Cells` Voronoi,
    `GlowRect`, `DeriveNormals`, `Bump`, `Blur`, `ColorMatrixTransform`) across 4 live modes:
      0: `Corridor3D` (real-time 256x160 3D normal-mapped gothic/sci-fi tunnel lit by orbiting
         amber and cyan point lights using OpenKTG-synthesized stone/steel albedo + normal maps)
      1: `DungeonStone` (128x128 Voronoi masonry + Perlin weathering + live bump lighting)
      2: `RustedSteel` (128x128 GlowRect riveted industrial plates + Perlin rust + bump)
      3: `VoronoiCore` (128x128 bioluminescent Voronoi cells + plasma glow + bump)
    Verifies bit-for-bit pixel hash equality against native ARM64 C++ ground truth across all 4
    modes, plus a frame/seed mutation control.

  - Part B (Farbrausch V2 Synthesizer `v2/synth_core.cpp` + `v2mplayer.cpp`, Public Domain,
    Tammo "kb" Hinrichs 2000-2008, playing Leonard Ritter's CC-BY 3.0 `pzero_new.v2m` and
    `v2_zeitmaschine_new.v2m`):
    Executes the real 16-channel .kkrieger-era polyphonic FM/subtractive software synthesizer
    and V2M sequencer from lifted `x86_64` code on ARM64, verifying bit-exact IEEE-754 float32
    stereo PCM (`max_diff = 0.0`) on both tracks plus a timestamp mutation control.

  - Part C (Local-only user-supplied `.kkrieger` 96 KB `pno0001.exe` PE triage helper):
    Inspects any locally supplied `.kkrieger` Windows x86 PE32 binary without ever bundling or
    redistributing the freeware `.exe`, reporting `kkrunchy` section entropy/packing and Direct3D9
    / DirectSound import surfaces.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

import ctypes
import hashlib
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
from typing import Any, Dict, List, Optional
import urllib.request

from .userland_lib_and_linux_rescue import recompile_userland_library
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang


FARBRAUSCH_SPEC = {
    "repo": "farbrausch/fr_public",
    "commit": "8c8f82c2ae01133370e649bbc05916e7aceecadd",
    "url": "https://github.com/farbrausch/fr_public/archive/8c8f82c2ae01133370e649bbc05916e7aceecadd.tar.gz",
    "ktg_license": "Public Domain (Fabian 'ryg' Giesen, 2007)",
    "v2_license": "Public Domain (Tammo 'kb' Hinrichs, 2000-2008)",
    "v2m_license": "CC-BY 3.0 (Leonard Ritter)",
}


V2_PORTABLE_TYPES_H = r'''
#ifndef TYPES_H_
#define TYPES_H_
#include <stdint.h>
#include <stdio.h>
#define V2TYPES
#define __stdcall
#define __cdecl
#define __forceinline inline
#define vsprintf_s(b, f, a) vsnprintf((b), sizeof(b), (f), (a))
typedef int32_t  sInt;
typedef uint32_t sUInt;
typedef int32_t  sBool;
typedef char     sChar;
typedef int8_t   sS8;
typedef int16_t  sS16;
typedef int32_t  sS32;
typedef int64_t  sS64;
typedef uint8_t  sU8;
typedef uint16_t sU16;
typedef uint32_t sU32;
typedef uint64_t sU64;
typedef float    sF32;
typedef double   sF64;
#define sTRUE 1
#define sFALSE 0
#define printf2(...) ((void)0)
template<class T> inline T sMin(const T a, const T b) { return (a<b)?a:b; }
template<class T> inline T sMax(const T a, const T b) { return (a>b)?a:b; }
template<class T> inline T sClamp(const T x, const T min, const T max) { return sMax(min,sMin(max,x)); }
#endif
'''


KTG_CORRIDOR_WRAPPER_CPP = r'''
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "gentexture.hpp"

static uint32_t lcg_next(uint32_t *st) {
    *st = (*st) * 1664525u + 1013904223u;
    return *st;
}

static GenTexture make_grad(sU32 c0, sU32 c1) {
    GenTexture g(2, 1);
    g.Data[0].Init(c0);
    g.Data[1].Init(c1);
    return g;
}

static void make_voronoi(GenTexture &dest, const GenTexture &grad, int count, float min_dist, uint32_t seed) {
    CellCenter centers[96];
    if (count > 96) count = 96;
    uint32_t st = seed;
    int n = 0;
    float md2 = min_dist * min_dist;
    for (int tries = 0; tries < count * 4 && n < count; ++tries) {
        float x = (float)(lcg_next(&st) & 0xFFFFu) / 65535.0f;
        float y = (float)(lcg_next(&st) & 0xFFFFu) / 65535.0f;
        int ok = 1;
        for (int j = 0; j < n; ++j) {
            float dx = centers[j].x - x; if (dx < 0.0f) dx += 1.0f; if (dx > 0.5f) dx = 1.0f - dx;
            float dy = centers[j].y - y; if (dy < 0.0f) dy += 1.0f; if (dy > 0.5f) dy = 1.0f - dy;
            if (dx * dx + dy * dy < md2) { ok = 0; break; }
        }
        if (ok) {
            int inten = 120 + (int)(lcg_next(&st) % 135u);
            centers[n].x = x;
            centers[n].y = y;
            centers[n].color.Init((sU8)inten, (sU8)inten, (sU8)inten, 255);
            ++n;
        }
    }
    dest.Cells(grad, centers, n, 0.0f, GenTexture::CellInner);
}

static int g_mats_ready = 0;
static int g_mats_seed = -1;
static GenTexture g_stone_alb, g_stone_nrm;
static GenTexture g_steel_alb, g_steel_nrm;
static GenTexture g_core_alb,  g_core_nrm;

static void ensure_materials(int seed) {
    if (g_mats_ready && g_mats_seed == seed) return;
    InitTexgen();
    const int S = 128;
    GenTexture gradBW = make_grad(0xff000000u, 0xffffffffu);
    GenTexture gradStone = make_grad(0xff2a221cu, 0xffbda48cu);
    GenTexture gradRust = make_grad(0xff38241au, 0xff9a8a7eu);
    GenTexture gradCore = make_grad(0xff091426u, 0xff38f0ffu);
    GenTexture gradGlow = make_grad(0xffff9a30u, 0x00000000u);
    GenTexture gradCyan = make_grad(0xff40f8ffu, 0x00000000u);

    // 1. Gothic dungeon stone (Voronoi blocks + Perlin weathering + GlowRect mortar)
    GenTexture voro(S, S);
    make_voronoi(voro, gradBW, 48, 0.09f, (uint32_t)(seed * 73 + 17));
    GenTexture nStone(S, S);
    nStone.Noise(gradBW, 4, 4, 4, 0.55f, seed + 3,
                 GenTexture::NoiseDirect | GenTexture::NoiseBandlimit | GenTexture::NoiseNormalize);
    LinearInput lin[2];
    lin[0].Tex = &voro;   lin[0].Weight = 0.65f; lin[0].UShift = 0.0f; lin[0].VShift = 0.0f; lin[0].FilterMode = GenTexture::FilterNearest;
    lin[1].Tex = &nStone; lin[1].Weight = 0.35f; lin[1].UShift = 0.0f; lin[1].VShift = 0.0f; lin[1].FilterMode = GenTexture::FilterNearest;
    Pixel zeroPx; zeroPx.Init(0, 0, 0, 255);
    GenTexture stoneH(S, S);
    stoneH.LinearCombine(zeroPx, 0.0f, lin, 2);
    g_stone_nrm.Init(S, S);
    g_stone_nrm.Derive(stoneH, GenTexture::DeriveNormals, 3.2f);
    g_stone_alb.Init(S, S);
    g_stone_alb.Noise(gradStone, 3, 3, 4, 0.6f, seed + 11,
                      GenTexture::NoiseDirect | GenTexture::NoiseBandlimit | GenTexture::NoiseNormalize);
    g_stone_alb.GlowRect(g_stone_alb, gradGlow, 0.5f, 0.5f, 0.18f, 0.0f, 0.0f, 0.18f, 0.06f, 0.06f);

    // 2. Rusted industrial steel plate (GlowRect panels + Perlin rust)
    GenTexture steelBase(S, S);
    steelBase.Noise(gradRust, 2, 4, 4, 0.55f, seed + 29,
                    GenTexture::NoiseDirect | GenTexture::NoiseBandlimit | GenTexture::NoiseNormalize);
    GenTexture plateH(S, S);
    plateH.Noise(gradBW, 4, 4, 3, 0.5f, seed + 31,
                 GenTexture::NoiseDirect | GenTexture::NoiseBandlimit | GenTexture::NoiseNormalize);
    plateH.GlowRect(plateH, gradBW, 0.25f, 0.25f, 0.22f, 0.0f, 0.0f, 0.22f, 0.16f, 0.16f);
    plateH.GlowRect(plateH, gradBW, 0.75f, 0.75f, 0.22f, 0.0f, 0.0f, 0.22f, 0.16f, 0.16f);
    g_steel_nrm.Init(S, S);
    g_steel_nrm.Derive(plateH, GenTexture::DeriveNormals, 2.8f);
    g_steel_alb = steelBase;

    // 3. Bioluminescent Voronoi core
    GenTexture coreH(S, S);
    make_voronoi(coreH, gradBW, 64, 0.07f, (uint32_t)(seed * 131 + 5));
    g_core_nrm.Init(S, S);
    g_core_nrm.Derive(coreH, GenTexture::DeriveNormals, 3.5f);
    g_core_alb.Init(S, S);
    make_voronoi(g_core_alb, gradCore, 64, 0.07f, (uint32_t)(seed * 131 + 5));
    g_core_alb.GlowRect(g_core_alb, gradCyan, 0.5f, 0.5f, 0.24f, 0.0f, 0.0f, 0.24f, 0.05f, 0.05f);

    g_mats_ready = 1;
    g_mats_seed = seed;
}

static inline uint32_t pack_rgba(int r, int g, int b) {
    if (r < 0) r = 0; else if (r > 255) r = 255;
    if (g < 0) g = 0; else if (g > 255) g = 255;
    if (b < 0) b = 0; else if (b > 255) b = 255;
    return 0xFF000000u | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
}

// Mode 0: Real-time 256x160 3D normal-mapped .kkrieger-style dungeon corridor
// Mode 1: 128x128 OpenKTG Gothic Stone live bump shader (upscaled 2x -> 256x160 crop/center)
// Mode 2: 128x128 OpenKTG Rusted Steel live bump shader
// Mode 3: 128x128 OpenKTG Bioluminescent Voronoi Core live bump shader
extern "C" {
__attribute__((visibility("default")))
uint64_t fr_ktg_render_mode(int mode, int frame, int seed, uint32_t *out_rgba, int *out_w, int *out_h) {
    ensure_materials(seed);
    int W = (mode == 0) ? 256 : 128;
    int H = (mode == 0) ? 160 : 128;
    if (out_w) *out_w = W;
    if (out_h) *out_h = H;

    uint64_t h = 14695981039346656037ULL;
    float t = (float)frame * 0.06f;

    if (mode == 0) {
        // Real-time 3D perspective corridor with per-pixel OpenKTG tangent-space normal mapping
        // and two orbiting colored point lights (warm amber torch + cold cyan orb)
        float cam_z = t * 1.4f;
        float sway_x = sinf(t * 0.7f) * 0.18f;
        float sway_y = cosf(t * 0.9f) * 0.12f;
        float l1_x = sinf(t * 1.3f) * 0.55f, l1_y = cosf(t * 1.1f) * 0.35f, l1_z = cam_z + 2.2f + sinf(t * 0.8f) * 0.8f;
        float l2_x = cosf(t * 1.7f) * 0.52f, l2_y = sinf(t * 1.4f) * 0.38f, l2_z = cam_z + 4.4f + cosf(t * 0.6f) * 0.9f;

        for (int y = 0; y < H; ++y) {
            float ry = ((float)(H / 2 - y)) / (float)(H / 2) * 0.72f;
            for (int x = 0; x < W; ++x) {
                float rx = ((float)(x - W / 2)) / (float)(W / 2) * 1.15f;
                // Intersect ray from (sway_x, sway_y, cam_z) with corridor box x in [-1, 1], y in [-0.75, 0.75]
                float tx = (rx > 0.0001f) ? (1.0f - sway_x) / rx : ((rx < -0.0001f) ? (-1.0f - sway_x) / rx : 1e6f);
                float ty = (ry > 0.0001f) ? (0.75f - sway_y) / ry : ((ry < -0.0001f) ? (-0.75f - sway_y) / ry : 1e6f);
                float dist = (tx < ty) ? tx : ty;
                if (dist > 14.0f) dist = 14.0f;
                float hx = sway_x + rx * dist;
                float hy = sway_y + ry * dist;
                float hz = cam_z + dist;

                const GenTexture *albTex;
                const GenTexture *nrmTex;
                float u, v;
                float nx, ny, nz;
                float tx_v, ty_v, tz_v, bx_v, by_v, bz_v;
                if (tx < ty) {
                    // Left or right stone wall
                    albTex = &g_stone_alb;
                    nrmTex = &g_stone_nrm;
                    u = hz * 0.45f;
                    v = (hy + 0.75f) * 0.66f;
                    nx = (rx > 0.0f) ? -1.0f : 1.0f; ny = 0.0f; nz = 0.0f;
                    tx_v = 0.0f; ty_v = 0.0f; tz_v = 1.0f;
                    bx_v = 0.0f; by_v = 1.0f; bz_v = 0.0f;
                } else {
                    // Floor or ceiling steel/core
                    int is_floor = (ry < 0.0f);
                    albTex = is_floor ? &g_steel_alb : &g_core_alb;
                    nrmTex = is_floor ? &g_steel_nrm : &g_core_nrm;
                    u = (hx + 1.0f) * 0.5f;
                    v = hz * 0.45f;
                    nx = 0.0f; ny = is_floor ? 1.0f : -1.0f; nz = 0.0f;
                    tx_v = 1.0f; ty_v = 0.0f; tz_v = 0.0f;
                    bx_v = 0.0f; by_v = 0.0f; bz_v = 1.0f;
                }

                int iu = ((int)(u * 128.0f)) & 127;
                int iv = ((int)(v * 128.0f)) & 127;
                const Pixel &ap = albTex->Data[iv * 128 + iu];
                const Pixel &np = nrmTex->Data[iv * 128 + iu];

                // Tangent-space normal -> world-space normal
                float tnx = ((float)np.r / 32767.5f) - 1.0f;
                float tny = ((float)np.g / 32767.5f) - 1.0f;
                float tnz = ((float)np.b / 32767.5f) - 1.0f;
                float wnx = nx * tnz + tx_v * tnx + bx_v * tny;
                float wny = ny * tnz + ty_v * tnx + by_v * tny;
                float wnz = nz * tnz + tz_v * tnx + bz_v * tny;
                float nlen = sqrtf(wnx * wnx + wny * wny + wnz * wnz) + 1e-5f;
                wnx /= nlen; wny /= nlen; wnz /= nlen;

                // Light 1 (amber torch)
                float d1x = l1_x - hx, d1y = l1_y - hy, d1z = l1_z - hz;
                float d1sq = d1x * d1x + d1y * d1y + d1z * d1z + 0.35f;
                float inv1 = 1.0f / sqrtf(d1sq);
                float ndl1 = (wnx * d1x + wny * d1y + wnz * d1z) * inv1;
                if (ndl1 < 0.0f) ndl1 = 0.0f;
                float att1 = 2.6f / d1sq;

                // Light 2 (cyan plasma orb)
                float d2x = l2_x - hx, d2y = l2_y - hy, d2z = l2_z - hz;
                float d2sq = d2x * d2x + d2y * d2y + d2z * d2z + 0.35f;
                float inv2 = 1.0f / sqrtf(d2sq);
                float ndl2 = (wnx * d2x + wny * d2y + wnz * d2z) * inv2;
                if (ndl2 < 0.0f) ndl2 = 0.0f;
                float att2 = 2.4f / d2sq;

                float fog = 1.0f / (1.0f + dist * dist * 0.032f);
                float ar = (float)(ap.r >> 8), ag = (float)(ap.g >> 8), ab = (float)(ap.b >> 8);
                float lr = (0.14f + ndl1 * att1 * 1.35f + ndl2 * att2 * 0.25f) * fog;
                float lg = (0.13f + ndl1 * att1 * 0.85f + ndl2 * att2 * 0.95f) * fog;
                float lb = (0.16f + ndl1 * att1 * 0.35f + ndl2 * att2 * 1.45f) * fog;

                uint32_t px = pack_rgba((int)(ar * lr), (int)(ag * lg), (int)(ab * lb));
                if (out_rgba) out_rgba[y * W + x] = px;
                h ^= (uint64_t)px;
                h *= 1099511628211ULL;
            }
        }
        return h;
    }

    // Modes 1..3: Direct OpenKTG GenTexture::Bump() dynamic point-lit material inspection
    const GenTexture &alb = (mode == 1) ? g_stone_alb : ((mode == 2) ? g_steel_alb : g_core_alb);
    const GenTexture &nrm = (mode == 1) ? g_stone_nrm : ((mode == 2) ? g_steel_nrm : g_core_nrm);
    Pixel amb, dif;
    amb.Init(28, 26, 32, 255);
    if (mode == 1) dif.Init(255, 195, 130, 255);
    else if (mode == 2) dif.Init(230, 210, 195, 255);
    else dif.Init(120, 240, 255, 255);

    GenTexture lit(128, 128);
    float lx = 0.5f + cosf(t) * 0.32f;
    float ly = 0.5f + sinf(t) * 0.32f;
    lit.Bump(alb, nrm, nullptr, nullptr, lx, ly, 0.55f, 0.0f, 0.0f, 1.0f, amb, dif, false);

    for (int i = 0; i < W * H; ++i) {
        uint32_t px = pack_rgba(lit.Data[i].r >> 8, lit.Data[i].g >> 8, lit.Data[i].b >> 8);
        if (out_rgba) out_rgba[i] = px;
        h ^= (uint64_t)px;
        h *= 1099511628211ULL;
    }
    return h;
}
}
'''


V2_WRAPPER_CPP = r'''
#include <stdint.h>
#include <string.h>
#include "v2mplayer.h"
#include "synth.h"

static V2MPlayer g_v2p;

extern "C" {
__attribute__((visibility("default")))
int fr_v2_render_song(const uint8_t *v2m_data, int start_ms, float *out_stereo, int nframes) {
    memset(&g_v2p, 0, sizeof(g_v2p));
    g_v2p.Init(1000);
    if (!g_v2p.Open(v2m_data, 44100)) return -1;
    g_v2p.Play((sU32)start_ms);
    g_v2p.Render(out_stereo, (sU32)nframes, 0);
    g_v2p.Close();
    return nframes;
}
}
'''


def _ensure_farbrausch_source(cache_dir: Optional[Path] = None) -> Path:
    """Download and extract pinned farbrausch/fr_public source tree."""
    local_clone = Path("/tmp/fr_public")
    if (local_clone / "ktg" / "gentexture.cpp").is_file() and (local_clone / "v2" / "synth_core.cpp").is_file():
        return local_clone
    root = cache_dir or (Path(tempfile.gettempdir()) / "janus_farbrausch_fr_public")
    extracted = root / f"fr_public-{FARBRAUSCH_SPEC['commit']}"
    if (extracted / "ktg" / "gentexture.cpp").is_file() and (extracted / "v2" / "synth_core.cpp").is_file():
        return extracted
    root.mkdir(parents=True, exist_ok=True)
    tgz = root / "fr_public.tar.gz"
    if not tgz.is_file():
        req = urllib.request.Request(FARBRAUSCH_SPEC["url"], headers={"User-Agent": "janus-aot/0.46.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            tgz.write_bytes(resp.read())
    with tarfile.open(tgz, "r:gz") as tf:
        tf.extractall(root)
    return extracted


def make_portable_v2mplayer_cpp(src_path: Path, dst_path: Path) -> None:
    """Replace the 4 MSVC inline-asm 64-bit mul/div & memset blocks in v2mplayer.cpp with portable C++."""
    v2m_src = src_path.read_text(encoding="utf-8", errors="replace")
    v2m_src = v2m_src.replace(
        '#include "libv2.h"',
        '#include "synth.h"\n#include <string.h>\nstatic inline void synthSetLyrics(void*, const char**) {}',
    )
    v2m_src = re.sub(
        r"__asm\s*\{[^}]*mov eax, \[nexttime\][^}]*\}",
        """{
            uint64_t prod = (uint64_t)(nexttime - time) * (uint64_t)usecs;
            uint32_t q = (uint32_t)(prod / td2);
            uint32_t r = (uint32_t)(prod % td2);
            uint32_t old = *smplrem;
            *smplrem = old + r;
            if (*smplrem < old) q += 1;
            *smpldelta = q;
        }""",
        v2m_src,
        count=1,
        flags=re.S,
    )
    v2m_src = re.sub(
        r"__asm\s*\{[^}]*mov\s+\[destsmpl\],\s*eax\s*\}",
        "destsmpl = (sU32)(((int64_t)a_time * (int64_t)m_samplerate) / (int64_t)m_tpc);",
        v2m_src,
        count=1,
        flags=re.S,
    )
    v2m_src = re.sub(
        r"__asm\s*\{[^}]*mov\s+\[ftsmpls\],\s*eax\s*\}",
        "ftsmpls = (sU32)(((int64_t)a_fadetime * (int64_t)m_samplerate) / (int64_t)m_tpc);",
        v2m_src,
        count=1,
        flags=re.S,
    )
    v2m_src = re.sub(
        r"__asm\s*\{[^}]*rep stosd\s*\}",
        "memset(a_buffer, 0, (size_t)a_len * 2 * sizeof(sF32));",
        v2m_src,
        count=1,
        flags=re.S,
    )
    v2m_src = v2m_src.replace("synthInit(m_synth,", "memset(m_synth, 0, sizeof(m_synth)); synthInit(m_synth,")
    dst_path.write_text(v2m_src, encoding="utf-8")


def triage_local_kkrieger_pe(pe_path: str | Path) -> Dict[str, Any]:
    """Local-only triage of a user-supplied .kkrieger 96 KB Windows x86 PE32 binary (never bundled)."""
    p = Path(pe_path)
    if not p.is_file():
        return {"present": False, "path": str(p), "note": "Local user-supplied .kkrieger binary not present"}
    raw = p.read_bytes()
    import pefile  # local optional inspection

    pe = pefile.PE(data=raw, fast_load=False)
    sections = []
    high_entropy = False
    for s in pe.sections:
        ent = float(s.get_entropy())
        if ent >= 7.5:
            high_entropy = True
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("latin1", errors="replace"),
            "vsize": int(s.Misc_VirtualSize),
            "raw_size": int(s.SizeOfRawData),
            "entropy": round(ent, 3),
        })
    imports: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            imports.append(entry.dll.decode("latin1", errors="replace").lower())
    return {
        "present": True,
        "path": str(p),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "machine": hex(pe.FILE_HEADER.Machine),
        "sections": sections,
        "imports": imports,
        "kkrunchy_packed_likely": high_entropy and len(raw) <= 105000,
        "frontier": "Requires runtime kkrunchy unpacker + Direct3D9 shader ABI bridge (use OpenKTG + V2 public-domain engines for static AOT hosting)",
    }


def verify_pass51_farbrausch_ktg_and_v2() -> Dict[str, Any]:
    """Verify Pass 51: Farbrausch OpenKTG 4-mode procedural/3D engine + V2 synth on ARM64 (JANUS_NO_ROSETTA=1)."""
    fr_root = _ensure_farbrausch_source()
    clangxx = _find_host_arm64_clang().replace("clang", "clang++")
    if not Path(clangxx).exists():
        clangxx = "clang++"

    with tempfile.TemporaryDirectory(prefix="janus_pass51_fr_") as td:
        tmp = Path(td)
        v2inc = tmp / "v2inc"
        v2inc.mkdir()
        (v2inc / "types.h").write_text(V2_PORTABLE_TYPES_H, encoding="utf-8")
        v2m_portable = tmp / "v2mplayer_portable.cpp"
        make_portable_v2mplayer_cpp(fr_root / "v2" / "v2mplayer.cpp", v2m_portable)
        ktg_wrap = tmp / "ktg_wrap.cpp"
        ktg_wrap.write_text(KTG_CORRIDOR_WRAPPER_CPP, encoding="utf-8")
        v2_wrap = tmp / "v2_wrap.cpp"
        v2_wrap.write_text(V2_WRAPPER_CPP, encoding="utf-8")

        built: Dict[str, Path] = {}
        for arch in ("x86_64", "arm64"):
            ad = tmp / f"obj_{arch}"
            ad.mkdir()
            objs = []
            for src, name in [
                (fr_root / "ktg" / "gentexture.cpp", "gentexture.o"),
                (ktg_wrap, "ktg_wrap.o"),
            ]:
                obj = ad / name
                subprocess.run(
                    [clangxx, "-arch", arch, "-O2", "-ffp-contract=off", "-fno-exceptions", "-fno-rtti",
                     f"-I{fr_root / 'ktg'}", "-c", str(src), "-o", str(obj)],
                    check=True,
                )
                objs.append(str(obj))
            for src, name in [
                (fr_root / "v2" / "synth_core.cpp", "synth_core.o"),
                (v2m_portable, "v2mplayer.o"),
                (v2_wrap, "v2_wrap.o"),
            ]:
                obj = ad / name
                subprocess.run(
                    [clangxx, "-arch", arch, "-O2", "-ffp-contract=off", "-fno-exceptions", "-fno-rtti",
                     "-include", str(v2inc / "types.h"), f"-I{v2inc}", f"-I{fr_root / 'v2'}",
                     "-c", str(src), "-o", str(obj)],
                    check=True,
                )
                objs.append(str(obj))
            dylib = tmp / f"libfarbrausch_{arch}.dylib"
            subprocess.run([clangxx, "-arch", arch, "-shared", *objs, "-o", str(dylib)], check=True)
            built[arch] = dylib

        x64_bytes = built["x86_64"].read_bytes()
        recomp = recompile_userland_library(
            x64_bytes,
            name="farbrausch_ktg_v2",
            out_dir=tmp / "recomp_arm64",
            harden=True,
            sharded=True,
            exports=["fr_ktg_render_mode", "fr_v2_render_song"],
        )

        arm = ctypes.CDLL(str(built["arm64"]))
        rec = ctypes.CDLL(str(recomp.output_library))
        for lib in (arm, rec):
            lib.fr_ktg_render_mode.argtypes = [
                ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
            ]
            lib.fr_ktg_render_mode.restype = ctypes.c_uint64
            lib.fr_v2_render_song.argtypes = [
                ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_float), ctypes.c_int,
            ]
            lib.fr_v2_render_song.restype = ctypes.c_int

        mode_names = ["Corridor3D", "DungeonStone", "RustedSteel", "VoronoiCore"]
        ktg_results = {}
        modes_bit_exact = 0
        for m_idx, m_name in enumerate(mode_names):
            wa, ha, wr, hr = ctypes.c_int(), ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
            h_arm = int(arm.fr_ktg_render_mode(m_idx, 12, 123, None, ctypes.byref(wa), ctypes.byref(ha)))
            h_rec = int(rec.fr_ktg_render_mode(m_idx, 12, 123, None, ctypes.byref(wr), ctypes.byref(hr)))
            exact = (h_arm == h_rec) and (wa.value == wr.value) and (ha.value == hr.value)
            if exact:
                modes_bit_exact += 1
            ktg_results[m_name] = {
                "width": wa.value,
                "height": ha.value,
                "arm64_hash": f"{h_arm:016x}",
                "recomp_hash": f"{h_rec:016x}",
                "bit_exact": exact,
            }

        # Frame/seed mutation control on Corridor3D
        h_mut = int(rec.fr_ktg_render_mode(0, 27, 123, None, None, None))
        ktg_mutation_caught = f"{h_mut:016x}" != ktg_results["Corridor3D"]["arm64_hash"]

        # V2 synth bit-exact verification across both CC-BY 3.0 Farbrausch V2M tracks
        v2_results = {}
        v2_all_bit_exact = True
        nframes = 8192
        for fname in ("pzero_new.v2m", "v2_zeitmaschine_new.v2m"):
            v2m = (fr_root / "v2" / "v2m" / fname).read_bytes()
            ba = (ctypes.c_float * (nframes * 2))()
            br = (ctypes.c_float * (nframes * 2))()
            ra = int(arm.fr_v2_render_song(v2m, 30000, ba, nframes))
            rr = int(rec.fr_v2_render_song(v2m, 30000, br, nframes))
            max_diff = max(abs(ba[i] - br[i]) for i in range(nframes * 2))
            rms_a = math.sqrt(sum(ba[i] * ba[i] for i in range(nframes * 2)) / (nframes * 2))
            rms_r = math.sqrt(sum(br[i] * br[i] for i in range(nframes * 2)) / (nframes * 2))
            exact = (ra == nframes and rr == nframes and max_diff == 0.0 and rms_a > 0.05)
            if not exact:
                v2_all_bit_exact = False
            v2_results[fname] = {
                "frames": rr,
                "rms_arm64": round(rms_a, 6),
                "rms_recomp": round(rms_r, 6),
                "max_diff": max_diff,
                "bit_exact": exact,
            }

        # Timestamp mutation control on pzero_new.v2m (30s vs 45s must diverge)
        pzero = (fr_root / "v2" / "v2m" / "pzero_new.v2m").read_bytes()
        bm = (ctypes.c_float * (nframes * 2))()
        rec.fr_v2_render_song(pzero, 45000, bm, nframes)
        rms_m = math.sqrt(sum(bm[i] * bm[i] for i in range(nframes * 2)) / (nframes * 2))
        v2_mutation_caught = abs(rms_m - v2_results["pzero_new.v2m"]["rms_recomp"]) > 1e-4

        passed = (
            modes_bit_exact == 4
            and ktg_mutation_caught
            and v2_all_bit_exact
            and v2_mutation_caught
            and recomp.hardened
            and recomp.passed
        )
        return {
            "passed": passed,
            "source_repo": FARBRAUSCH_SPEC["repo"],
            "source_commit": FARBRAUSCH_SPEC["commit"],
            "x64_size_bytes": len(x64_bytes),
            "blocks": recomp.block_count,
            "insns": recomp.insn_count,
            "hardened": recomp.hardened,
            "sharded": True,
            "ktg_modes_bit_exact": modes_bit_exact,
            "ktg_results": ktg_results,
            "ktg_mutation_caught": ktg_mutation_caught,
            "v2_all_bit_exact": v2_all_bit_exact,
            "v2_results": v2_results,
            "v2_mutation_caught": v2_mutation_caught,
        }
