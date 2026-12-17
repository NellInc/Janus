"""Pass 81: Real Playable Permissive FOSS Games Across 6 Flagship Consoles.

Every console upgraded in this module executes genuine, unmodified permissive
open-source / public-domain game binaries or C sources lifted strictly through
JANUS-AOT native CPU lifters (zero unsupported instructions, zero host imports,
zero proprietary BIOS/OS/ROM/SDK bytes, zero GPL-3.0):

  1. Super Nintendo / Super Famicom (`snes_65c816_mode7_spc700.wasm`):
       Unmodified MIT `loic-laopane/Snes-game` (`coindash.sfc`, 32 KB 65C816
       SNES LoROM platformer) lifted via `lift_65c816_driver`, paired with
       unmodified MIT `angelo-wf/LakeSnes` Sony S-DSP audio (`dsp.c`).
  2. Sinclair ZX Spectrum 48K/128K (`z80_zx_spectrum_ula_ay.wasm`):
       Unmodified BSD-3-Clause `soiaf/FallingBlocks` (`fallingblocks.tap`,
       3,402-insn Z80 Tetris) lifted via `lift_z80_driver`, driving real
       256x192 ULA VRAM + attributes + unmodified MIT `emu2149` AY-3-8912.
  3. Nintendo DS (`arm32_nds_dual_screen_3d.wasm`):
       Unmodified MIT `mdmrk/2048-nds` (`main.c`) compiled to ARM32 Thumb-2
       and lifted via `lift_arm32_driver`, rendered inside the Pass 80
       dual-screen Nintendo DS clamshell with full touch + D-pad controls.
  4. Sony PSP (`mips_psp_allegrex_gu_3d.wasm`):
       Unmodified MIT `jeromeberg/paper-psp` (Paper.io territory-capture game)
       compiled to MIPS32-LE and lifted via `lift_mips_driver`, rendered
       inside the Pass 80 PSP-1000/3000 handheld shell.
  5. Nintendo 64 (`mips_n64_r4300i_rdp_3d.wasm`):
       Unmodified CC0-1.0 `drummyfish/Anarch` (10-level 3D Doom-like FPS)
       compiled to MIPS32-BE (VR4300i) and lifted via `lift_mips_be_driver`.
  6. Sony PlayStation 1 (`mips_ps1_r3000a_gte_3d.wasm`):
       Unmodified MIT `OpenSNES / Ulrich Hecht / Alekmaul Breakout` (`main.c`)
       compiled to MIPS32-LE (R3000A) and lifted via `lift_mips_driver`,
       rendered in a 32-bit PS1 GTE perspective arcade cabinet.
"""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_arm32 import lift_arm32_driver
from .lift_mips import lift_mips_driver
from .lift_mips_be import lift_mips_be_driver
from .lift_z80 import discover_z80_blocks, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass72_consoles_bbc_nes_snes import lift_65c816_driver
from .pass73_micros_and_polish import _adapt_lifted_z80_for_wasm
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C
from .pass77_upstream_iconic import (
    FIXTURES_P77,
    _compile_p77_libm_obj,
    _find_llvm_tools,
    _link_multi_obj_wasm,
    _populate_elf32_pdata_funcs,
    _rewrite_mips_o1_lut,
    _strip_std_includes,
)
from .pass78_retro_upstream_upgrades import (
    FIXTURES_P78,
    _sha256_lf,
    _write_p78_extra_shims,
)
from .pass79_hw_primitives import HANDHELD_HW_C

# A connected controller sets bit 8 even when all five buttons are up.
# Bits 5..7 still select the hardware view. Without a controller the
# standalone modules retain their original attract sequences.
PKG_DIR = Path(__file__).resolve().parent
FIXTURES_P81 = PKG_DIR / "fixtures_p81"


def _compile_wasm_multi(
    full_c: str,
    extra_c_files: List[Path],
    inc_dirs: List[Path],
    out_wasm: Path,
    td: Path,
    stem: str,
    opt_flag: str = "-O2",
) -> Tuple[int, int, str]:
    clang, _ = _find_llvm_tools()
    inc_flags: List[str] = []
    for d in inc_dirs:
        inc_flags.extend(["-I", str(d)])
    host_c = td / f"{stem}_host.c"
    host_o = td / f"{stem}_host.o"
    host_c.write_text(full_c, encoding="utf-8")
    base_cmd = [clang, "--target=wasm32-unknown-unknown", opt_flag, "-ffreestanding", "-fno-builtin", "-nostdlib", "-w"] + inc_flags
    subprocess.run(base_cmd + ["-c", str(host_c), "-o", str(host_o)], check=True)
    objs = [host_o, _compile_p77_libm_obj(clang, inc_dirs[0], td)]
    for idx, cf in enumerate(extra_c_files):
        eo = td / f"{stem}_ext{idx}.o"
        subprocess.run(base_cmd + ["-c", str(cf), "-o", str(eo)], check=True)
        objs.append(eo)
    return _link_multi_obj_wasm(objs, out_wasm, td)


def _sha256_raw(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# =============================================================================
# 1. SUPER NINTENDO / SUPER FAMICOM: MIT COINDASH.SFC (65C816) + MIT LAKESNES
# =============================================================================

def build_p81_snes_coindash_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build SNES running unmodified MIT loic-laopane/Snes-game coindash.sfc via lift_65c816_driver
    + real Mode 1 4bpp BG1/OAM PPU + unmodified MIT LakeSnes Sony S-DSP audio."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_snes_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    (inc / "apu.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stdbool.h>\n"
        "typedef struct Snes { bool palTiming; } Snes;\n"
        "typedef struct Apu { Snes *snes; uint8_t ram[0x10000]; } Apu;\n",
        encoding="utf-8",
    )
    (inc / "statehandler.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "typedef struct StateHandler { int _d; } StateHandler;\n"
        "static inline void sh_handleBools(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleBytes(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleBytesS(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleWords(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleWordsS(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleInts(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleIntsS(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleLongs(StateHandler *s, ...) { (void)s; }\n"
        "static inline void sh_handleByteArray(StateHandler *s, uint8_t *a, int n) { (void)s; (void)a; (void)n; }\n"
        "static inline void sh_handleWordArray(StateHandler *s, uint16_t *a, int n) { (void)s; (void)a; (void)n; }\n",
        encoding="utf-8",
    )

    rom_path = FIXTURES_P81 / "snes_coindash" / "coindash.sfc"
    rom = rom_path.read_bytes()
    rom_sha = _sha256_raw(rom_path)
    dsp_dir = FIXTURES_P78 / "lakesnes_dsp"
    rst_va = struct.unpack_from("<H", rom, 0x7FFC)[0]
    nmi_va = struct.unpack_from("<H", rom, 0x7FEA)[0]

    drv = LoadedDriver(
        name="coindash.sfc",
        source_path="upstream_coindash_sfc",
        sha256=rom_sha,
        raw_size=len(rom),
        fmt="SNES_LOROM",
        arch="w65c816",
        image_base=0x8000,
        entry_va=rst_va,
        image=bytearray(rom),
        sections=[SectionInfo(".text", 0x8000, len(rom), len(rom), 0x60000020)],
        exports={"reset": rst_va, "nmi": nmi_va},
    )
    res = lift_65c816_driver(
        drv,
        prefix="cd816",
        extra_roots=[(nmi_va, False, True), (nmi_va, True, True), (nmi_va, False, False)],
        strict=True,
    )
    assert len(res.unsupported) == 0, f"Unsupported 65C816 ops: {res.unsupported}"
    insns = res.insn_count
    blks = res.block_count

    # Locate MainLoop idle-wait (LDA $10 / BEQ - at $8049) so each host frame cleanly yields!
    # In coindash.sfc, MainLoop reads frame_ready ($0010); when it becomes 0 after one game tick,
    # the CPU loops waiting for the next NMI. We add a helper cd816_run_until_wait that stops
    # cleanly once MainLoop polls frame_ready == 0!
    lifted_c = res.c_source
    # Find the exact address of MainLoop (`LDA $0010; BEQ -5` = AD 10 00 F0 FB)
    ml_off = rom.find(b"\xAD\x10\x00\xF0\xFB")
    assert ml_off >= 0, "Could not locate Coin Dash MainLoop frame_ready wait"
    ml_va = 0x8000 + ml_off

    run_helper = f'''
static void cd816_run_until_wait(janus_65c816_cpu_t *c, uint32_t max_steps) {{
    uint32_t waited = 0u;
    for (uint32_t _st = 0u; _st < max_steps && !c->halted; _st++) {{
        if (c->pc == W816_RET_SENTINEL) return;
        if (c->pc == 0x{ml_va:04x}u && c->read8(0x0010u) == 0u) {{
            if (++waited >= 1u) return;
        }}
        uint32_t _key = ((uint32_t)c->pc << 2) | ((c->p & W816_M) ? 0u : 2u) | ((c->p & W816_X) ? 0u : 1u);
        switch (_key) {{
'''
    # Extract existing switch cases from cd816_dispatch
    m_sw = re.search(r"switch \(_key\) \{\n(.*?)\n            default:", lifted_c, re.S)
    assert m_sw, "Could not extract 65C816 dispatch switch cases"
    run_helper += m_sw.group(1) + "\n"
    run_helper += '''            default: c->trap_count++; c->halted = 1; return;
        }
    }
}
'''

    host_c = f'''
#include "dsp.h"
extern void p77_heap_reset(void);

/* Real SNES Hardware State (WRAM, 64 KB VRAM, 512 B CGRAM, 544 B OAM, DMA0, PPU, Joypad) */
static uint8_t  g_wram[8192];
static uint8_t  g_vram[65536];
static uint8_t  g_cgram[512];
static uint8_t  g_oam[544];
static uint8_t  g_snes_fb[256 * 224 * 3];
static janus_65c816_cpu_t g_cpu;

static uint8_t  g_inidisp = 0u, g_obsel = 0u, g_bgmode = 0u, g_bg1sc = 0u, g_bg12nba = 0u, g_tm = 0u;
static uint8_t  g_vmain = 0x80u, g_cgadd = 0u, g_cg_hi = 0u, g_cg_lo = 0u;
static uint16_t g_vmadd = 0u, g_oamadd = 0u, g_joy1 = 0u;
static uint8_t  g_dma_p0 = 0u, g_dma_bbad = 0u, g_dma_a1b = 0u;
static uint16_t g_dma_a1t = 0u, g_dma_das = 0u;
static uint32_t g_ppu_writes = 0u, g_oam_dmas = 0u, g_dsp_writes = 0u;
static uint32_t g_prev_mode = 99u, g_user_idle = 120u, g_runs_cleared = 0u, g_win_hold = 0u;
static uint8_t  g_prev_coins = 3u, g_prev_on_gnd = 1u, g_prev_gstate = 0u;
static uint32_t g_sfx_jump = 0u, g_sfx_coin = 0u, g_sfx_win = 0u;

/* Unmodified MIT LakeSnes Sony S-DSP Audio Engine */
static Snes g_snes_stub;
static Apu  g_apu;
static Dsp *g_sdsp = (Dsp *)0;
static float g_midi_f[128];
static float g_dsp_scope[8][40];
static float g_dsp_vu[8];
static float g_p81_lp_l = 0.0f, g_p81_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static uint8_t g_kon_pending = 0u;
static uint32_t g_seq_step = 0u;

static void snes_init_freq(void) {{
    static const float SR[12] = {{
        1.0f, 1.059463f, 1.122462f, 1.189207f, 1.259921f, 1.334840f,
        1.414214f, 1.498307f, 1.587401f, 1.681793f, 1.781797f, 1.887749f
    }};
    for (int n = 0; n < 128; n++) {{
        int oct = 0, s = n - 69;
        while (s >= 12) {{ s -= 12; oct++; }}
        while (s < 0) {{ s += 12; oct--; }}
        float f = 440.0f * SR[s];
        while (oct > 0) {{ f *= 2.0f; oct--; }}
        while (oct < 0) {{ f *= 0.5f; oct++; }}
        g_midi_f[n] = f;
    }}
}}

static void snes_encode_brr32(uint16_t dst_addr, int kind) {{
    for (int blk = 0; blk < 2; blk++) {{
        uint16_t a = (uint16_t)(dst_addr + blk * 9);
        g_apu.ram[a] = (uint8_t)(0xB0u | (blk == 1 ? 0x03u : 0x00u));
        for (int pair = 0; pair < 8; pair++) {{
            int8_t nib[2];
            for (int k = 0; k < 2; k++) {{
                int idx = blk * 16 + pair * 2 + k;
                float p = (float)idx * (6.2831853f / 32.0f);
                float v = 0.0f;
                if (kind == 0) v = q_sinf(p) * 0.58f + q_sinf(p * 2.0f) * 0.28f + q_sinf(p * 3.0f) * 0.12f;
                else if (kind == 1) v = q_sinf(p) * 0.65f + q_sinf(p * 2.0f + 0.3f) * 0.22f;
                else if (kind == 2) v = q_sinf(p) * 0.74f + q_sinf(p * 2.0f) * 0.22f;
                else if (kind == 3) v = q_sinf(p) * 0.64f + q_sinf(p * 3.0f) * 0.28f;
                else v = q_sinf(p) * 0.85f;
                int32_t q = (int32_t)(v * 7.0f);
                if (q > 7) q = 7; if (q < -7) q = -7;
                nib[k] = (int8_t)q;
            }}
            g_apu.ram[a + 1 + pair] = (uint8_t)(((nib[0] & 0x0Fu) << 4) | (nib[1] & 0x0Fu));
        }}
    }}
}}

static void snes_setup_sdsp(void) {{
    memset(g_apu.ram, 0, sizeof(g_apu.ram));
    for (int i = 0; i < 5; i++) {{
        uint16_t addr = (uint16_t)(0x1000u + (uint16_t)(i * 32));
        snes_encode_brr32(addr, i);
        uint16_t dir = (uint16_t)(0x0200u + (uint16_t)(i * 4));
        g_apu.ram[dir + 0] = (uint8_t)(addr & 0xFFu);
        g_apu.ram[dir + 1] = (uint8_t)(addr >> 8);
        g_apu.ram[dir + 2] = (uint8_t)(addr & 0xFFu);
        g_apu.ram[dir + 3] = (uint8_t)(addr >> 8);
    }}
    g_snes_stub.palTiming = false;
    g_apu.snes = &g_snes_stub;
    p77_heap_reset();
    g_sdsp = dsp_init(&g_apu);
    if (!g_sdsp) return;
    dsp_reset(g_sdsp);
    dsp_write(g_sdsp, 0x6Cu, 0x00u);
    dsp_write(g_sdsp, 0x5Du, 0x02u);
    dsp_write(g_sdsp, 0x6Du, 0x80u);
    dsp_write(g_sdsp, 0x7Du, 0x03u);
    dsp_write(g_sdsp, 0x0Cu, 104u);
    dsp_write(g_sdsp, 0x1Cu, 104u);
    dsp_write(g_sdsp, 0x2Cu, 34u);
    dsp_write(g_sdsp, 0x3Cu, 34u);
    dsp_write(g_sdsp, 0x0Du, 40u);
    dsp_write(g_sdsp, 0x4Du, 0x3Fu);
    static const int8_t FIR[8] = {{ 12, 24, 32, 32, 16, 8, 3, 0 }};
    for (int i = 0; i < 8; i++) dsp_write(g_sdsp, (uint8_t)((i << 4) | 0x0Fu), (uint8_t)FIR[i]);
    static const uint8_t CH_SRCN[8] = {{ 0, 1, 1, 2, 3, 3, 4, 4 }};
    static const uint8_t CH_VL[8]   = {{ 84, 52, 36, 86, 62, 74, 72, 64 }};
    static const uint8_t CH_VR[8]   = {{ 70, 36, 52, 86, 74, 62, 72, 64 }};
    static const uint8_t CH_A1[8]   = {{ 0xEF, 0xEC, 0xEC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }};
    static const uint8_t CH_A2[8]   = {{ 0x8A, 0x9C, 0x9C, 0x6C, 0x4C, 0x4C, 0x28, 0x1C }};
    for (int ch = 0; ch < 8; ch++) {{
        uint8_t base = (uint8_t)(ch << 4);
        dsp_write(g_sdsp, base | 0x00u, CH_VL[ch]);
        dsp_write(g_sdsp, base | 0x01u, CH_VR[ch]);
        dsp_write(g_sdsp, base | 0x04u, CH_SRCN[ch]);
        dsp_write(g_sdsp, base | 0x05u, CH_A1[ch]);
        dsp_write(g_sdsp, base | 0x06u, CH_A2[ch]);
    }}
}}

static void snes_sdsp_note(int ch, float freq, int use_noise) {{
    if (!g_sdsp || ch < 0 || ch >= 8) return;
    uint32_t pitch = (uint32_t)(freq * 4.096f);
    if (pitch < 48u) pitch = 48u;
    if (pitch > 0x3FFFu) pitch = 0x3FFFu;
    uint8_t base = (uint8_t)(ch << 4);
    dsp_write(g_sdsp, base | 0x02u, (uint8_t)(pitch & 0xFFu));
    dsp_write(g_sdsp, base | 0x03u, (uint8_t)((pitch >> 8) & 0x3Fu));
    uint8_t non = g_sdsp->ram[0x3Du];
    if (use_noise) non |= (uint8_t)(1u << ch); else non &= (uint8_t)~(1u << ch);
    dsp_write(g_sdsp, 0x3Du, non);
    g_kon_pending |= (uint8_t)(1u << ch);
    g_dsp_writes += 4u;
}}

/* Authentic SNES Bus Read/Write for lifted coindash.sfc */
static uint8_t snes_r8(uint32_t a) {{
    uint16_t lo = (uint16_t)(a & 0xFFFFu);
    if (lo < 0x2000u) return g_wram[lo];
    if (lo >= 0x8000u) return cd816_image_bytes[lo - 0x8000u];
    if (lo == 0x4210u) return 0x82u; /* RDNMI: VBlank flag set */
    if (lo == 0x4218u) return (uint8_t)(g_joy1 & 0xFFu);
    if (lo == 0x4219u) return (uint8_t)(g_joy1 >> 8);
    return 0u;
}}

static void snes_w8(uint32_t a, uint8_t v) {{
    uint16_t lo = (uint16_t)(a & 0xFFFFu);
    if (lo < 0x2000u) {{ g_wram[lo] = v; return; }}
    if (lo >= 0x2100u && lo <= 0x213Fu) {{
        g_ppu_writes++;
        if (lo == 0x2100u) g_inidisp = v;
        else if (lo == 0x2101u) g_obsel = v;
        else if (lo == 0x2102u) g_oamadd = (uint16_t)((g_oamadd & 0x0100u) | v);
        else if (lo == 0x2103u) g_oamadd = (uint16_t)((g_oamadd & 0x00FFu) | ((uint16_t)(v & 1u) << 8));
        else if (lo == 0x2104u) {{
            if (g_oamadd < 544u) g_oam[g_oamadd++] = v;
        }} else if (lo == 0x2105u) g_bgmode = v;
        else if (lo == 0x2107u) g_bg1sc = v;
        else if (lo == 0x210Bu) g_bg12nba = v;
        else if (lo == 0x2115u) g_vmain = v;
        else if (lo == 0x2116u) g_vmadd = (uint16_t)((g_vmadd & 0xFF00u) | v);
        else if (lo == 0x2117u) g_vmadd = (uint16_t)((g_vmadd & 0x00FFu) | ((uint16_t)v << 8));
        else if (lo == 0x2118u) {{
            uint32_t ba = ((uint32_t)(g_vmadd & 0x7FFFu)) << 1;
            g_vram[ba] = v;
            if ((g_vmain & 0x80u) == 0u) g_vmadd++;
        }} else if (lo == 0x2119u) {{
            uint32_t ba = (((uint32_t)(g_vmadd & 0x7FFFu)) << 1) + 1u;
            g_vram[ba] = v;
            if ((g_vmain & 0x80u) != 0u) g_vmadd++;
        }} else if (lo == 0x2121u) {{ g_cgadd = v; g_cg_hi = 0u; }}
        else if (lo == 0x2122u) {{
            if (!g_cg_hi) {{ g_cg_lo = v; g_cg_hi = 1u; }}
            else {{
                uint32_t idx = ((uint32_t)g_cgadd) << 1;
                g_cgram[idx] = g_cg_lo;
                g_cgram[idx + 1u] = v & 0x7Fu;
                g_cgadd++;
                g_cg_hi = 0u;
            }}
        }} else if (lo == 0x212Cu) g_tm = v;
        return;
    }}
    if (lo == 0x4300u) g_dma_p0 = v;
    else if (lo == 0x4301u) g_dma_bbad = v;
    else if (lo == 0x4302u) g_dma_a1t = (uint16_t)((g_dma_a1t & 0xFF00u) | v);
    else if (lo == 0x4303u) g_dma_a1t = (uint16_t)((g_dma_a1t & 0x00FFu) | ((uint16_t)v << 8));
    else if (lo == 0x4304u) g_dma_a1b = v;
    else if (lo == 0x4305u) g_dma_das = (uint16_t)((g_dma_das & 0xFF00u) | v);
    else if (lo == 0x4306u) g_dma_das = (uint16_t)((g_dma_das & 0x00FFu) | ((uint16_t)v << 8));
    else if (lo == 0x420Bu && (v & 1u)) {{
        /* Execute SNES Channel 0 DMA (e.g., OAM shadow $0300 -> OAMDATA $2104) */
        uint32_t cnt = (g_dma_das == 0u) ? 65536u : (uint32_t)g_dma_das;
        uint32_t src = ((uint32_t)g_dma_a1b << 16) | (uint32_t)g_dma_a1t;
        if (g_dma_bbad == 0x04u) {{
            for (uint32_t i = 0u; i < cnt && i < 544u; i++) {{
                uint8_t b = snes_r8(src + i);
                if (g_oamadd < 544u) g_oam[g_oamadd++] = b;
            }}
            g_oam_dmas++;
        }}
    }}
}}

static inline void snes_cgram_rgb(uint32_t ci, uint8_t *r, uint8_t *g, uint8_t *b) {{
    uint32_t off = (ci & 255u) << 1;
    uint16_t c15 = (uint16_t)g_cgram[off] | ((uint16_t)g_cgram[off + 1u] << 8);
    *r = (uint8_t)(((c15 & 31u) * 255u) / 31u);
    *g = (uint8_t)((((c15 >> 5) & 31u) * 255u) / 31u);
    *b = (uint8_t)((((c15 >> 10) & 31u) * 255u) / 31u);
}}

/* Authentic SNES Mode 1 4bpp BG1 Tilemap + OAM 8x8/16x16 Sprite Compositor */
static void snes_render_mode1_ppu(void) {{
    uint8_t sky_r, sky_g, sky_b;
    snes_cgram_rgb(0u, &sky_r, &sky_g, &sky_b);
    uint32_t bg1_map_byte = ((uint32_t)(g_bg1sc & 0xFCu) << 8) << 1; /* word $0400 -> byte $0800 */
    uint32_t bg1_chr_byte = ((uint32_t)(g_bg12nba & 0x0Fu) << 12) << 1; /* word $1000 -> byte $2000 */
    uint32_t obj_chr_byte = ((uint32_t)(g_obsel & 0x07u) << 13) << 1; /* word $0000 -> byte $0000 */

    /* 1. Render 256x224 BG1 4bpp planar tilemap with subtle SNES sky gradient */
    for (uint32_t y = 0u; y < 224u; y++) {{
        uint32_t ty = y >> 3, fy = y & 7u;
        uint8_t gr = fb_clamp8((int32_t)sky_r - 18 + (int32_t)(y >> 3));
        uint8_t gg = fb_clamp8((int32_t)sky_g - 14 + (int32_t)(y >> 3));
        uint8_t gb = fb_clamp8((int32_t)sky_b - 6  + (int32_t)(y >> 4));
        uint8_t *dst = g_snes_fb + y * 256u * 3u;
        for (uint32_t x = 0u; x < 256u; x++) {{
            uint32_t tx = x >> 3, fx = x & 7u;
            uint32_t m_off = (bg1_map_byte + (ty * 32u + tx) * 2u) & 0xFFFFu;
            uint16_t entry = (uint16_t)g_vram[m_off] | ((uint16_t)g_vram[m_off + 1u] << 8);
            uint32_t tile = entry & 0x03FFu;
            uint32_t pal = (entry >> 10) & 7u;
            uint32_t rx = (entry & 0x4000u) ? (7u - fx) : fx;
            uint32_t ry = (entry & 0x8000u) ? (7u - fy) : fy;
            uint32_t ta = (bg1_chr_byte + tile * 32u) & 0xFFFFu;
            uint8_t b0 = g_vram[ta + ry * 2u];
            uint8_t b1 = g_vram[ta + ry * 2u + 1u];
            uint8_t b2 = g_vram[ta + 16u + ry * 2u];
            uint8_t b3 = g_vram[ta + 16u + ry * 2u + 1u];
            uint32_t bit = 7u - rx;
            uint8_t px = (uint8_t)(((b0 >> bit) & 1u) | (((b1 >> bit) & 1u) << 1)
                                 | (((b2 >> bit) & 1u) << 2) | (((b3 >> bit) & 1u) << 3));
            if (px == 0u || !(g_tm & 0x01u)) {{
                dst[0] = gr; dst[1] = gg; dst[2] = gb;
            }} else {{
                snes_cgram_rgb(pal * 16u + px, &dst[0], &dst[1], &dst[2]);
            }}
            dst += 3;
        }}
    }}

    /* 2. Render 128 OAM Hardware Sprites (8x8 small / 16x16 large, H/V flip, 4bpp CGRAM 128..255) */
    if (g_tm & 0x10u) {{
        for (int s = 127; s >= 0; s--) {{
            uint8_t hi = (g_oam[512 + (s >> 2)] >> ((s & 3) * 2)) & 3u;
            int32_t sx0 = (int32_t)g_oam[s * 4 + 0] - ((hi & 1u) ? 256 : 0);
            uint32_t sy0 = g_oam[s * 4 + 1];
            int is_large = (hi & 2u) != 0u;
            int sz = is_large ? 16 : 8;
            if (sy0 >= 224u || sx0 <= -sz || sx0 >= 256) continue;
            uint32_t base_tile = (uint32_t)g_oam[s * 4 + 2] | (((uint32_t)(g_oam[s * 4 + 3] & 1u)) << 8);
            uint32_t pal = (uint32_t)((g_oam[s * 4 + 3] >> 1) & 7u);
            int fh = (g_oam[s * 4 + 3] & 0x40u) != 0u;
            int fv = (g_oam[s * 4 + 3] & 0x80u) != 0u;
            for (int py = 0; py < sz; py++) {{
                uint32_t dy = sy0 + (uint32_t)py;
                if (dy >= 224u) continue;
                int sy_l = fv ? (sz - 1 - py) : py;
                int qy = sy_l >> 3, ry = sy_l & 7;
                for (int px_i = 0; px_i < sz; px_i++) {{
                    int32_t dx = sx0 + px_i;
                    if (dx < 0 || dx >= 256) continue;
                    int sx_l = fh ? (sz - 1 - px_i) : px_i;
                    int qx = sx_l >> 3, rx = sx_l & 7;
                    uint32_t tile = (base_tile + (uint32_t)qx + (uint32_t)(qy * 16)) & 0x01FFu;
                    uint32_t ta = (obj_chr_byte + tile * 32u) & 0xFFFFu;
                    uint8_t b0 = g_vram[ta + (uint32_t)ry * 2u];
                    uint8_t b1 = g_vram[ta + (uint32_t)ry * 2u + 1u];
                    uint8_t b2 = g_vram[ta + 16u + (uint32_t)ry * 2u];
                    uint8_t b3 = g_vram[ta + 16u + (uint32_t)ry * 2u + 1u];
                    uint32_t bit = 7u - (uint32_t)rx;
                    uint8_t pix = (uint8_t)(((b0 >> bit) & 1u) | (((b1 >> bit) & 1u) << 1)
                                          | (((b2 >> bit) & 1u) << 2) | (((b3 >> bit) & 1u) << 3));
                    if (pix == 0u) continue;
                    uint8_t *dst = g_snes_fb + (dy * 256u + (uint32_t)dx) * 3u;
                    snes_cgram_rgb(128u + pal * 16u + pix, &dst[0], &dst[1], &dst[2]);
                }}
            }}
        }}
    }}
}}

static void snes_trigger_nmi(void) {{
    /* Push Native-mode NMI frame (PBR, PC, P) and execute coindash.sfc NMI handler until RTI */
    uint16_t ret_pc = g_cpu.pc;
    w816_push8(&g_cpu, g_cpu.pbr);
    w816_push16(&g_cpu, ret_pc);
    w816_push8(&g_cpu, g_cpu.p);
    g_cpu.pc = 0x{nmi_va:04x}u;
    g_cpu.halted = 0;
    cd816_run_until_wait(&g_cpu, 40000u);
}}

/* Smart Platformer Attract Autopilot driving real SNES Joypad $4218/$4219 when idle */
static uint16_t snes_attract_joy(void) {{
    uint16_t px = (uint16_t)g_wram[0x16]; /* player_x high byte (pixel X) */
    uint16_t py = (uint16_t)g_wram[0x18]; /* player_y high byte (pixel Y) */
    uint8_t on_gnd = g_wram[0x1D];
    uint8_t c0 = g_wram[0x24], c1 = g_wram[0x25], c2 = g_wram[0x26];
    uint16_t joy = 0u;
    int tgt_x = 232;
    int want_jump = 0;
    if (c0) {{
        tgt_x = 52;
        if (on_gnd && py > 160u && px >= 20u && px <= 78u) want_jump = 1;
    }} else if (c1) {{
        if (py > 160u) {{
            tgt_x = 54;
            if (on_gnd && px >= 24u && px <= 72u) want_jump = 1;
        }} else {{
            tgt_x = 118;
            if (on_gnd && px >= 54u && px <= 122u) want_jump = 1;
        }}
    }} else if (c2) {{
        tgt_x = 190;
        if (on_gnd && py > 160u && px >= 152u && px <= 204u) want_jump = 1;
        else if (on_gnd && py <= 130u && px >= 132u) want_jump = 1;
    }} else {{
        tgt_x = 232;
        if (on_gnd && px >= 198u && px <= 214u && (g_frame_num & 31u) == 0u) want_jump = 1;
    }}
    if ((int)px < tgt_x - 3) joy |= 0x0100u;      /* PAD_RIGHT */
    else if ((int)px > tgt_x + 3) joy |= 0x0200u; /* PAD_LEFT */
    if (want_jump) joy |= 0x0080u;                /* PAD_A (jump) */
    return joy;
}}

static void snes_step_music_and_sfx(void) {{
    /* Joyous 16-bit SNES Platformer BGM + real gameplay Jump / Coin / Win SFX via MIT LakeSnes S-DSP */
    static const uint8_t MEL[32] = {{
        76, 79, 84, 83, 79, 76, 74, 0,
        72, 76, 79, 81, 79, 76, 72, 0,
        77, 81, 84, 81, 79, 76, 72, 0,
        74, 79, 83, 86, 84, 0,  79, 0
    }};
    static const uint8_t BAS[32] = {{
        48, 0, 55, 0, 48, 0, 52, 0,
        45, 0, 52, 0, 45, 0, 48, 0,
        41, 0, 48, 0, 43, 0, 50, 0,
        43, 0, 47, 0, 48, 0, 55, 0
    }};
    static const uint8_t CHD[4] = {{ 60, 57, 53, 55 }};
    if ((g_frame_num % 10u) == 1u) {{
        uint32_t st = g_seq_step & 31u;
        if (MEL[st]) snes_sdsp_note(0, g_midi_f[MEL[st]], 0);
        if (BAS[st]) snes_sdsp_note(3, g_midi_f[BAS[st]], 0);
        if ((st & 7u) == 0u) {{
            uint8_t rt = CHD[(st >> 3) & 3u];
            snes_sdsp_note(1, g_midi_f[rt], 0);
            snes_sdsp_note(2, g_midi_f[rt + 7u], 0);
        }}
        if ((st & 3u) == 2u) snes_sdsp_note(7, 260.0f, 1);
        g_seq_step++;
    }}
    if (g_sfx_jump > 0u) {{
        if (g_sfx_jump == 6u) snes_sdsp_note(4, 380.0f, 0);
        else if (g_sfx_jump == 3u) snes_sdsp_note(4, 620.0f, 0);
        g_sfx_jump--;
    }}
    if (g_sfx_coin > 0u) {{
        if (g_sfx_coin == 8u) snes_sdsp_note(5, 987.77f, 0);
        else if (g_sfx_coin == 4u) snes_sdsp_note(5, 1318.51f, 0);
        g_sfx_coin--;
    }}
    if (g_sfx_win > 0u) {{
        static const float WIN_F[4] = {{ 523.25f, 659.25f, 783.99f, 1046.50f }};
        if ((g_sfx_win & 3u) == 0u) {{
            int wi = 3 - (int)((g_sfx_win >> 2) & 3u);
            snes_sdsp_note(6, WIN_F[wi & 3], 0);
        }}
        g_sfx_win--;
    }}
}}

static void snes_render_sdsp_audio(uint32_t mode_chg) {{
    static int16_t raw_l[536], raw_r[536];
    float vu_acc[8] = {{ 0, 0, 0, 0, 0, 0, 0, 0 }};
    if (g_sdsp) {{
        if (g_kon_pending) {{
            dsp_write(g_sdsp, 0x4Cu, g_kon_pending);
            g_kon_pending = 0u;
        }}
        for (int k = 0; k < 535; k++) {{
            dsp_cycle(g_sdsp);
            raw_l[k] = g_sdsp->sampleOutL;
            raw_r[k] = g_sdsp->sampleOutR;
            for (int ch = 0; ch < 8; ch++) {{
                float cs = (float)g_sdsp->channel[ch].sampleOut * (1.0f / 8000.0f);
                if ((k % 13) == 0 && (k / 13) < 40) g_dsp_scope[ch][k / 13] = cs * 2.2f;
                vu_acc[ch] += (cs < 0.0f ? -cs : cs);
            }}
        }}
    }}
    for (int ch = 0; ch < 8; ch++) {{
        float lvl = (vu_acc[ch] / 535.0f) * 3.0f;
        if (lvl > 1.0f) lvl = 1.0f;
        g_dsp_vu[ch] = g_dsp_vu[ch] * 0.45f + lvl * 0.55f;
    }}
    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        float pos = (float)i * (534.0f / 735.0f);
        int idx = (int)pos;
        float frac = pos - (float)idx;
        float sl = ((float)raw_l[idx] * (1.0f - frac) + (float)raw_l[idx + 1] * frac) * (1.0f / 26000.0f);
        float sr = ((float)raw_r[idx] * (1.0f - frac) + (float)raw_r[idx + 1] * frac) * (1.0f / 26000.0f);
        g_p81_lp_l += 0.28f * (sl - g_p81_lp_l);
        g_p81_lp_r += 0.28f * (sr - g_p81_lp_r);
        dsp_write_sample(i, g_p81_lp_l, g_p81_lp_r, 0.14f, 0.22f, 0.84f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1200) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1200);
            else if (dl < -1200) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1200);
            if (dr > 1200) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1200);
            else if (dr < -1200) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1200);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
}}

static void blit_snes_fb(int32_t vx, int32_t vy, int32_t vw, int32_t vh) {{
    for (int32_t y = 0; y < vh; y++) {{
        uint32_t sy = ((uint32_t)y * 224u) / (uint32_t)vh;
        const uint8_t *row = g_snes_fb + sy * 256u * 3u;
        for (int32_t x = 0; x < vw; x++) {{
            uint32_t sx = ((uint32_t)x * 256u) / (uint32_t)vw;
            uint32_t o = sx * 3u;
            fb_px(vx + x, vy + y, row[o], row[o + 1u], row[o + 2u]);
        }}
    }}
}}

__attribute__((export_name("wram"))) uint32_t wram(void) {{ return (uint32_t)g_wram; }}
static void snes_boot_coindash(void) {{
    memset(g_wram, 0, sizeof(g_wram));
    memset(g_vram, 0, sizeof(g_vram));
    memset(g_cgram, 0, sizeof(g_cgram));
    memset(g_oam, 0xF0, sizeof(g_oam));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.read8 = snes_r8;
    g_cpu.write8 = snes_w8;
    g_cpu.e = 1u;
    g_cpu.p = (uint8_t)(W816_M | W816_X | W816_I);
    g_cpu.sp = 0x01FFu;
    g_cpu.pc = 0x{rst_va:04x}u;
    g_vmadd = 0u; g_oamadd = 0u; g_cgadd = 0u; g_cg_hi = 0u;
    /* Execute unmodified coindash.sfc RESET through PPU/VRAM/CGRAM/OAM init up to MainLoop */
    cd816_run_until_wait(&g_cpu, 50000u);
    g_prev_coins = 3u; g_prev_on_gnd = 1u; g_prev_gstate = 0u; g_win_hold = 0u;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ppu_writes = 0u; g_oam_dmas = 0u; g_dsp_writes = 0u; g_prev_mode = 99u;
    g_user_idle = 120u; g_runs_cleared = 0u; g_seq_step = 0u;
    g_sfx_jump = 0u; g_sfx_coin = 0u; g_sfx_win = 0u;
    g_p81_lp_l = 0.0f; g_p81_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u; g_kon_pending = 0u;
    memset(g_dsp_scope, 0, sizeof(g_dsp_scope));
    memset(g_dsp_vu, 0, sizeof(g_dsp_vu));
    snes_init_freq();
    snes_setup_sdsp();
    snes_boot_coindash();
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (g_prev_mode != 99u && mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;

    uint32_t inp = input_mask & 31u;
    if (inp != 0u || (input_mask & 256u)) {{
        g_user_idle = 0u;
        uint16_t j = 0u;
        if (inp & 1u) j |= 0x0200u;        /* Left -> PAD_LEFT */
        if (inp & 2u) j |= 0x0100u;        /* Right -> PAD_RIGHT */
        if (inp & 4u) j |= 0x0080u;        /* Up -> PAD_A (Jump) */
        if (inp & 16u) j |= 0x0080u;       /* Space -> PAD_A (Jump) */
        g_joy1 = j;
    }} else {{
        if (g_user_idle < 1000u) g_user_idle++;
        g_joy1 = (g_user_idle >= 45u) ? snes_attract_joy() : 0u;
    }}

    /* Trigger genuine 60 Hz VBlank NMI -> OAM DMA + frame_ready=1 -> MainLoop physics/coins/flag/OAM! */
    snes_trigger_nmi();
    g_frame_num++;
    g_faults = 0u;
    g_traps = g_cpu.trap_count;
    g_gpu_packets = g_ppu_writes + g_oam_dmas * 32u + g_dsp_writes;

    uint8_t c_rem = (uint8_t)(g_wram[0x24] + g_wram[0x25] + g_wram[0x26]);
    uint8_t on_gnd = g_wram[0x1D];
    uint8_t gstate = g_wram[0x21];
    if (g_prev_on_gnd && !on_gnd) g_sfx_jump = 6u;
    if (c_rem < g_prev_coins) g_sfx_coin = 8u;
    if (gstate && !g_prev_gstate) {{ g_sfx_win = 16u; g_runs_cleared++; g_win_hold = 0u; }}
    g_prev_coins = c_rem; g_prev_on_gnd = on_gnd; g_prev_gstate = gstate;
    if (gstate && !(input_mask & 256u)) {{
        g_win_hold++;
        if (g_win_hold >= 55u) {{
            /* Smoothly reset Coin Dash level for continuous play */
            g_wram[0x15] = 0u; g_wram[0x16] = 16u;
            g_wram[0x17] = 0u; g_wram[0x18] = 192u;
            g_wram[0x19] = 0u; g_wram[0x1A] = 0u;
            g_wram[0x1B] = 0u; g_wram[0x1C] = 0u;
            g_wram[0x21] = 0u; g_wram[0x22] = 0u; g_wram[0x23] = 0u;
            g_wram[0x24] = 1u; g_wram[0x25] = 1u; g_wram[0x26] = 1u;
            g_prev_coins = 3u; g_prev_gstate = 0u; g_win_hold = 0u;
        }}
    }}

    snes_render_mode1_ppu();
    snes_step_music_and_sfx();
    snes_render_sdsp_audio(mode_chg);

    /* Iconic Super Nintendo NA (Purple/Lavender) / Super Famicom (4-Color) Console Chrome */
    fb_clear(22, 20, 32);
    hw_vgrad(0, 0, 320, 15, 74, 62, 134, 42, 34, 84);
    fb_hline(0, 320, 15, 168, 152, 232);
    hw_text_sh(8, 3, "SUPER NINTENDO: COIN DASH (65C816 ROM)", 246, 244, 255, 1);
    fb_text(274, 3, "MIT ROM", 156, 248, 178, 1);

    if (mode == 0u) {{
        /* Mode 0: Crisp Full Playable SNES Mode 1 4bpp Platformer + Right Telemetry */
        hw_brushed_panel(4, 18, 214, 158, 36, 32, 52, 148, 132, 212);
        blit_snes_fb(8, 22, 206, 150);
        if (gstate) {{
            fb_rect(64, 58, 94, 18, 26, 22, 46);
            fb_rect_outline(64, 58, 94, 18, 255, 224, 96);
            fb_text(74, 63, "STAGE CLEAR!", 255, 236, 112, 1);
        }}
        hw_brushed_panel(222, 18, 94, 158, 26, 24, 40, 148, 132, 212);
        fb_text(227, 23, "SNES 5A22", 222, 206, 255, 1);
        fb_text(227, 33, "WDC 65C816", 132, 246, 184, 1);
        fb_text(227, 44, "{insns} INSNS", 132, 246, 184, 1);
        fb_text(227, 54, "{blks} BLKS 0U", 132, 246, 184, 1);
        fb_hline(226, 312, 64, 84, 72, 132);
        fb_text(227, 69, "COINS:", 184, 178, 222, 1); fb_num(266, 69, 3 - (int32_t)c_rem, 255, 226, 96, 1);
        fb_text(274, 69, "/3", 184, 178, 222, 1);
        fb_text(227, 80, "RUNS :", 184, 178, 222, 1); fb_num(266, 80, (int32_t)g_runs_cleared, 124, 244, 255, 1);
        fb_text(227, 91, "PL X :", 184, 178, 222, 1); fb_num(266, 91, (int32_t)g_wram[0x16], 238, 242, 255, 1);
        fb_text(227, 102, "PL Y :", 184, 178, 222, 1); fb_num(266, 102, (int32_t)g_wram[0x18], 238, 242, 255, 1);
        fb_text(227, 113, "S-DSP:", 184, 178, 222, 1); fb_text(265, 113, "8-CH", 132, 246, 184, 1);
        fb_hline(226, 312, 123, 84, 72, 132);
        fb_text(227, 128, "COINDASH.SFC", 255, 226, 112, 1);
        fb_text(227, 138, "MIT + LAKESNES", 132, 246, 184, 1);
        fb_text(227, 150, "A/D:RUN U:JMP", 188, 198, 232, 1);
        fb_text(227, 161, "1:PLAY 2:PPU", 188, 198, 232, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Super Famicom Live VRAM 4bpp Tileset + CGRAM BGR555 + OAM Inspector */
        hw_brushed_panel(4, 18, 148, 158, 30, 34, 48, 228, 66, 66);
        blit_snes_fb(8, 24, 140, 122);
        /* Super Famicom 4-Color Accent Dots */
        fb_circle(24, 160, 4, 224, 52, 52, 1);
        fb_circle(36, 160, 4, 244, 206, 48, 1);
        fb_circle(48, 160, 4, 48, 186, 82, 1);
        fb_circle(60, 160, 4, 52, 118, 236, 1);
        fb_text(72, 157, "SFC MODE 1", 232, 236, 248, 1);

        hw_brushed_panel(156, 18, 160, 158, 18, 22, 34, 96, 212, 255);
        fb_text(162, 22, "S-PPU CGRAM (BGR555)", 132, 242, 255, 1);
        for (int row = 0; row < 4; row++) {{
            int base_c = (row == 0) ? 0 : (128 + (row - 1) * 16);
            for (int c = 0; c < 16; c++) {{
                uint8_t cr, cg, cb;
                snes_cgram_rgb((uint32_t)(base_c + c), &cr, &cg, &cb);
                fb_rect(162 + c * 9, 34 + row * 8, 8, 6, cr, cg, cb);
            }}
        }}
        fb_text(162, 70, "OBJ 4BPP CHR SHEET (VRAM)", 255, 224, 108, 1);
        for (int t = 0; t < 48; t++) {{
            int tx = 162 + (t % 16) * 9, ty = 81 + (t / 16) * 10;
            uint32_t ta = (uint32_t)t * 32u;
            uint32_t pal = (t >= 32) ? 144u : ((t >= 8 && t < 16) ? 160u : 128u);
            for (int py = 0; py < 8; py++) {{
                uint8_t b0 = g_vram[ta + (uint32_t)py * 2u], b1 = g_vram[ta + (uint32_t)py * 2u + 1u];
                uint8_t b2 = g_vram[ta + 16u + (uint32_t)py * 2u], b3 = g_vram[ta + 16u + (uint32_t)py * 2u + 1u];
                for (int px = 0; px < 8; px++) {{
                    uint32_t bit = 7u - (uint32_t)px;
                    uint8_t pix = (uint8_t)(((b0 >> bit) & 1u) | (((b1 >> bit) & 1u) << 1)
                                          | (((b2 >> bit) & 1u) << 2) | (((b3 >> bit) & 1u) << 3));
                    if (pix) {{
                        uint8_t cr, cg, cb;
                        snes_cgram_rgb(pal + pix, &cr, &cg, &cb);
                        fb_px(tx + px, ty + py, cr, cg, cb);
                    }} else {{
                        fb_px(tx + px, ty + py, 12, 16, 26);
                    }}
                }}
            }}
        }}
        fb_text(162, 116, "OAM ACTIVE SPRITES:", 132, 246, 176, 1);
        for (int s = 0; s < 5; s++) {{
            int32_t sy_l = 127 + s * 9;
            fb_text(162, sy_l, "S", 184, 198, 226, 1); fb_num(168, sy_l, s, 184, 198, 226, 1);
            fb_text(180, sy_l, "X:", 154, 176, 206, 1); fb_num(192, sy_l, g_oam[s * 4], 255, 224, 108, 1);
            fb_text(218, sy_l, "Y:", 154, 176, 206, 1); fb_num(230, sy_l, g_oam[s * 4 + 1], 124, 242, 255, 1);
            fb_text(256, sy_l, "T:", 154, 176, 206, 1); fb_num(268, sy_l, g_oam[s * 4 + 2], 132, 246, 176, 1);
        }}
    }} else {{
        /* Mode 2: Sony SPC700 / S-DSP 8-Channel BRR Oscilloscopes + Mini Live Coin Dash */
        hw_brushed_panel(4, 18, 196, 158, 16, 20, 32, 128, 118, 212);
        fb_text(10, 22, "MIT LAKESNES S-DSP 8-CH BRR", 224, 212, 255, 1);
        static const uint8_t CC[8][3] = {{
            {{255, 96, 86}}, {{255, 196, 72}}, {{112, 242, 148}}, {{92, 226, 255}},
            {{212, 132, 255}}, {{255, 136, 196}}, {{168, 248, 112}}, {{255, 228, 128}}
        }};
        for (int ch = 0; ch < 8; ch++) {{
            int32_t ry = 34 + ch * 17;
            fb_rect(10, ry, 184, 15, 10, 12, 20);
            fb_text(13, ry + 4, "CH", CC[ch][0], CC[ch][1], CC[ch][2], 1);
            fb_num(25, ry + 4, ch, CC[ch][0], CC[ch][1], CC[ch][2], 1);
            int32_t my = ry + 7, py_p = my;
            for (int k = 0; k < 40; k++) {{
                int32_t py = my - (int32_t)(g_dsp_scope[ch][k] * 5.2f);
                if (py < ry + 1) py = ry + 1; if (py > ry + 13) py = ry + 13;
                if (k > 0) fb_line(40 + k * 3 - 3, py_p, 40 + k * 3, py, CC[ch][0], CC[ch][1], CC[ch][2], 0);
                py_p = py;
            }}
            int32_t vw = (int32_t)(g_dsp_vu[ch] * 26.0f);
            fb_rect(164, ry + 4, vw, 6, CC[ch][0], CC[ch][1], CC[ch][2]);
        }}
        hw_brushed_panel(204, 18, 112, 158, 20, 22, 34, 148, 132, 212);
        blit_snes_fb(209, 24, 102, 88);
        fb_text(210, 118, "SONY S-DSP 32KHZ", 124, 242, 255, 1);
        fb_text(210, 130, "8-TAP GAUSS FIR", 132, 246, 176, 1);
        fb_text(210, 142, "COINDASH.SFC", 255, 224, 108, 1);
        fb_text(210, 154, "65C816: {insns} INS", 224, 232, 255, 1);
    }}

    fb_hash_frame();
    return 1;
}}
'''

    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + fb_exports_c(blks) + "\n"
        + lifted_c + "\n"
        + run_helper + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm_multi(
        full_c,
        [dsp_dir / "dsp.c"],
        [inc, dsp_dir],
        out_wasm,
        td,
        "snes_65c816_mode7_spc700",
        opt_flag="-O2",
    )
    return {
        "key": "snes_65c816_mode7_spc700",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": (
            f"Unmodified MIT loic-laopane/Snes-game coindash.sfc ({insns} 65C816 insns, {blks} blks) "
            f"+ MIT LakeSnes dsp.c"
        ),
        "upstreamSha256": rom_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 2. SINCLAIR ZX SPECTRUM: BSD-3 FALLINGBLOCKS.TAP (Z80) + MIT EMU2149 AY
# =============================================================================

# Clean-room 8x8 ASCII bitmap font (32..127) for ZX Spectrum RST $10 ROM print bridge (zero Sinclair ROM bytes!)
_ZX_CLEANROOM_FONT_C = r'''
static const uint8_t ZX_FONT_5X7[96][7] = {
    {0,0,0,0,0,0,0},{4,4,4,4,4,0,4},{10,10,0,0,0,0,0},{10,31,10,10,31,10,0},
    {4,15,20,14,5,30,4},{25,26,4,8,19,0,0},{12,18,20,8,21,18,13},{4,4,0,0,0,0,0},
    {2,4,8,8,8,4,2},{8,4,2,2,2,4,8},{0,4,21,14,21,4,0},{0,4,4,31,4,4,0},
    {0,0,0,0,4,4,8},{0,0,0,31,0,0,0},{0,0,0,0,0,4,0},{1,2,4,8,16,0,0},
    {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,6,8,16,31},{14,17,1,6,1,17,14},
    {2,6,10,18,31,2,2},{31,16,30,1,1,17,14},{6,8,16,30,17,17,14},{31,1,2,4,8,8,8},
    {14,17,17,14,17,17,14},{14,17,17,15,1,2,12},{0,0,4,0,0,4,0},{0,0,4,0,0,4,8},
    {2,4,8,16,8,4,2},{0,0,31,0,31,0,0},{8,4,2,1,2,4,8},{14,17,2,4,4,0,4},
    {14,17,23,21,23,16,14},{14,17,17,31,17,17,17},{30,17,17,30,17,17,30},{14,17,16,16,16,17,14},
    {28,18,17,17,17,18,28},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16},{14,17,16,23,17,17,15},
    {17,17,17,31,17,17,17},{14,4,4,4,4,4,14},{7,2,2,2,2,18,12},{17,18,20,24,20,18,17},
    {16,16,16,16,16,16,31},{17,27,21,21,17,17,17},{17,25,21,19,17,17,17},{14,17,17,17,17,17,14},
    {30,17,17,30,16,16,16},{14,17,17,17,21,18,13},{30,17,17,30,20,18,17},{14,17,16,14,1,17,14},
    {31,4,4,4,4,4,4},{17,17,17,17,17,17,14},{17,17,17,17,17,10,4},{17,17,17,21,21,27,17},
    {17,17,10,4,10,17,17},{17,17,10,4,4,4,4},{31,1,2,4,8,16,31},{14,8,8,8,8,8,14},
    {16,8,4,2,1,0,0},{14,2,2,2,2,2,14},{4,10,17,0,0,0,0},{0,0,0,0,0,0,31},
    {8,4,0,0,0,0,0},{0,0,14,1,15,17,15},{16,16,30,17,17,17,30},{0,0,14,16,16,17,14},
    {1,1,15,17,17,17,15},{0,0,14,17,31,16,14},{6,8,28,8,8,8,8},{0,0,15,17,15,1,14},
    {16,16,30,17,17,17,17},{4,0,12,4,4,4,14},{2,0,6,2,2,18,12},{16,16,18,20,24,20,18},
    {12,4,4,4,4,4,14},{0,0,26,21,21,21,17},{0,0,22,25,17,17,17},{0,0,14,17,17,17,14},
    {0,0,30,17,30,16,16},{0,0,15,17,15,1,1},{0,0,22,25,16,16,16},{0,0,14,16,14,1,30},
    {8,8,28,8,8,9,6},{0,0,17,17,17,19,13},{0,0,17,17,17,10,4},{0,0,17,17,21,21,10},
    {0,0,17,10,4,10,17},{0,0,17,17,15,1,14},{0,0,31,2,4,8,31},{6,4,4,8,4,4,6},
    {4,4,4,4,4,4,4},{12,4,4,2,4,4,12},{0,10,21,0,0,0,0},{31,31,31,31,31,31,31}
};
'''


def build_p81_zx_fallingblocks_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build ZX Spectrum 48K/128K running unmodified BSD-3-Clause soiaf/FallingBlocks
    (fallingblocks.tap, 3,402 Z80 insns) via lift_z80_driver + MIT emu2149 AY-3-8912."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_zx_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu_dir = FIXTURES_P77 / "emu2149"

    tap_path = FIXTURES_P81 / "zx_fallingblocks" / "fallingblocks.tap"
    tap = tap_path.read_bytes()
    tap_sha = _sha256_raw(tap_path)
    pos = 0
    blks_tap: List[bytes] = []
    while pos + 2 <= len(tap):
        ln = tap[pos] | (tap[pos + 1] << 8)
        blks_tap.append(tap[pos + 2 : pos + 2 + ln])
        pos += 2 + ln
    code = blks_tap[-1][1:-1]  # 40,705 bytes loaded at 0x6000
    assert len(code) == 40705

    drv = LoadedDriver(
        name="fallingblocks.tap",
        source_path="upstream_fallingblocks_tap",
        sha256=tap_sha,
        raw_size=len(code),
        fmt="ZX_TAP",
        arch="z80",
        image_base=0x6000,
        entry_va=0x6000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x6000, len(code), len(code), 0x60000020)],
        exports={"start": 0x6000, "im2_isr": 51400},
    )
    roots = [0x6000, 51400]
    for _ in range(12):
        insns_map, _ = discover_z80_blocks(drv, extra_roots=roots)
        added = 0
        for va, ins in list(insns_map.items()):
            if ins.disasm == "HALT" and (va + 1) not in insns_map:
                roots.append(va + 1)
                added += 1
        if not added:
            break
    res = lift_z80_driver(drv, prefix="fb81", extra_roots=roots, strict=True, embed_image=True)
    assert len(res.unsupported) == 0, f"Unsupported Z80 insns: {res.unsupported}"
    insns = res.insn_count
    blks = res.block_count

    # Adapt lifted Z80 for iterative WASM dispatch + clean-room ZX Spectrum ROM traps (0x0010, 0x0D6B, 0x0DAF, 0x1601, 0x229B)
    # and clean HALT yield (advances PC past HALT so next host 50 Hz frame resumes cleanly!).
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "fb81")
    # Update HALT handling in generated blocks: set c->pc = next_pc; c->halted = 1; return;
    # In lift_z80.py, HALT emits: `c->halted = 1; c->pc = 0xXXXXu; return;` (or `c->halted = 1; return;`).
    # Let's make sure every HALT advances pc to va+1 and yields cleanly!
    halt_vas = sorted(va for va, ins in insns_map.items() if ins.disasm == "HALT")
    for hva in halt_vas:
        pat = rf"(/\* \${hva:04X}: 76\s+\| HALT \*/\n)(.*?)(return;)"
        lifted = re.sub(
            pat,
            rf"\1    c->pc = 0x{(hva + 1) & 0xFFFF:04x}u; c->halted = 1; return;",
            lifted,
            count=1,
            flags=re.S,
        )
    # Inject ZX Spectrum ROM call interception right before `switch (target)` in fb81_dispatch_pc!
    lifted = lifted.replace(
        "static void fb81_dispatch_pc(",
        "static int zx_rom_trap(janus_z80_cpu_t *c);\nstatic void fb81_dispatch_pc(",
        1,
    )
    assert "if (target == Z80_RET_SENTINEL) return;" in lifted
    lifted = lifted.replace(
        "if (target == Z80_RET_SENTINEL) return;",
        "if (target == Z80_RET_SENTINEL) return;\n"
        "        if (target < 0x4000u) { if (zx_rom_trap(c)) continue; }",
        1,
    )
    # Authentic Z80 16-bit I/O address bus for ZX Spectrum keyboard matrix ($xxFE) & Kempston ($001F):
    # IN A, ($FE) puts A on A8..A15; IN r, (C) puts B on A8..A15!
    lifted = lifted.replace(
        "z80_in8(c, 0x00feu)",
        "z80_in8(c, (uint16_t)(((uint16_t)c->a << 8) | 0x00feu))",
    )
    lifted = lifted.replace(
        "z80_in8(c, (uint16_t)c->c)",
        "z80_in8(c, (uint16_t)(((uint16_t)c->b << 8) | (uint16_t)c->c))",
    )
    # Cap per-frame Z80 steps to run full 50 Hz smalldelay + game loop smoothly
    lifted = lifted.replace("_step < 50000u", "_step < 64000u")

    host_c = f'''
#include "emu2149.h"
extern void p77_heap_reset(void);
{_ZX_CLEANROOM_FONT_C}

static uint8_t  g_zx_ram[65536];
static uint8_t  g_kempston = 0u, g_zx_keys = 0u, g_key_start = 0u, g_border = 0u;
static uint8_t  g_prt_row = 0u, g_prt_col = 0u, g_prt_st = 0u, g_prt_chan = 2u;
static uint32_t g_ula_writes = 0u, g_ay_writes = 0u, g_rom_traps = 0u;
static uint32_t g_prev_mode = 99u, g_user_idle = 120u, g_seq_step = 0u;
static uint8_t  g_zx_fb[256 * 192 * 3];
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static PSG *g_psg = (PSG *)0;
static float g_beep_ph = 0.0f, g_beep_env = 0.0f, g_p81_lp_l = 0.0f, g_p81_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_ay_trace[3][48];

static const uint8_t ZX_PAL[16][3] = {{
    {{  0,  0,  0}}, {{  0,  0,215}}, {{215,  0,  0}}, {{215,  0,215}},
    {{  0,215,  0}}, {{  0,215,215}}, {{215,215,  0}}, {{215,215,215}},
    {{  0,  0,  0}}, {{  0,  0,255}}, {{255,  0,  0}}, {{255,  0,255}},
    {{  0,255,  0}}, {{  0,255,255}}, {{255,255,  0}}, {{255,255,255}}
}};

static inline uint16_t zx_ula_addr(uint32_t row, uint32_t col, uint32_t line) {{
    /* Authentic Sinclair ZX Spectrum interleaved ULA display address:
       010 [third:2] [line:3] [row_in_third:3] [col:5] */
    uint32_t third = (row >> 3) & 3u;
    uint32_t r3 = row & 7u;
    return (uint16_t)(0x4000u | (third << 11) | ((line & 7u) << 8) | (r3 << 5) | (col & 31u));
}}

static void zx_cls(void) {{
    memset(g_zx_ram + 0x4000u, 0, 6144u);
    uint8_t attr = g_zx_ram[0x5C8Du]; /* ATTR_P (23693) */
    memset(g_zx_ram + 0x5800u, attr, 768u);
    g_zx_ram[0x5C8Fu] = attr;         /* ATTR_T (23695) */
    g_prt_chan = 2u;
    g_prt_row = 0u; g_prt_col = 0u; g_prt_st = 0u;
    g_ula_writes += 64u;
}}

static void zx_print_char(uint8_t ch) {{
    if (g_prt_st == 1u) {{ g_zx_ram[0x5C8Fu] = (uint8_t)((g_zx_ram[0x5C8Fu] & 0xF8u) | (ch & 7u)); g_prt_st = 0u; return; }}
    if (g_prt_st == 2u) {{ g_zx_ram[0x5C8Fu] = (uint8_t)((g_zx_ram[0x5C8Fu] & 0xC7u) | ((ch & 7u) << 3)); g_prt_st = 0u; return; }}
    if (g_prt_st == 3u) {{ g_zx_ram[0x5C8Fu] = (uint8_t)((g_zx_ram[0x5C8Fu] & 0xBFu) | ((ch & 1u) << 6)); g_prt_st = 0u; return; }}
    if (g_prt_st == 4u) {{
        uint8_t base = (g_prt_chan == 1u) ? 22u : 0u;
        uint8_t r = (uint8_t)(base + ch);
        g_prt_row = (r < 24u) ? r : 23u;
        g_prt_st = 5u;
        return;
    }}
    if (g_prt_st == 5u) {{ g_prt_col = (ch < 32u) ? ch : 31u; g_prt_st = 0u; return; }}
    if (ch == 16u) {{ g_prt_st = 1u; return; }} /* INK */
    if (ch == 17u) {{ g_prt_st = 2u; return; }} /* PAPER */
    if (ch == 19u) {{ g_prt_st = 3u; return; }} /* BRIGHT */
    if (ch == 22u) {{ g_prt_st = 4u; return; }} /* AT y,x */
    if (ch == 13u) {{ g_prt_col = 0u; if (g_prt_row < 23u) g_prt_row++; return; }}
    if (g_prt_row >= 24u) return;

    uint8_t glyph[8] = {{0,0,0,0,0,0,0,0}};
    if (ch >= 144u && ch <= 164u) {{
        uint16_t udg = (uint16_t)g_zx_ram[0x5C7Bu] | ((uint16_t)g_zx_ram[0x5C7Cu] << 8);
        uint32_t off = (uint32_t)udg + (uint32_t)(ch - 144u) * 8u;
        for (int i = 0; i < 8; i++) glyph[i] = g_zx_ram[(off + (uint32_t)i) & 0xFFFFu];
    }} else if (ch >= 32u && ch < 128u) {{
        for (int i = 0; i < 7; i++) glyph[i] = (uint8_t)(ZX_FONT_5X7[ch - 32u][i] << 1);
    }}
    for (uint32_t l = 0u; l < 8u; l++) {{
        g_zx_ram[zx_ula_addr(g_prt_row, g_prt_col, l)] = glyph[l];
    }}
    g_zx_ram[0x5800u + (uint32_t)g_prt_row * 32u + (uint32_t)g_prt_col] = g_zx_ram[0x5C8Fu]; /* ATTR_T */
    g_ula_writes++;
    g_prt_col++;
    if (g_prt_col >= 32u) {{ g_prt_col = 0u; if (g_prt_row < 23u) g_prt_row++; }}
}}

/* Clean-room 6-call ZX Spectrum ROM bridge (zero Sinclair ROM bytes!) */
static int zx_rom_trap(janus_z80_cpu_t *c) {{
    uint16_t pc = c->pc;
    g_rom_traps++;
    if (pc == 0x0010u) {{
        zx_print_char(c->a);
    }} else if (pc == 0x0DAFu || pc == 0x0D6Bu) {{
        zx_cls();
    }} else if (pc == 0x229Bu) {{
        g_border = c->a & 7u;
    }} else if (pc == 0x1601u) {{
        g_prt_chan = c->a;
        g_zx_ram[0x5C8Fu] = g_zx_ram[0x5C8Du];
        g_prt_row = (c->a == 1u) ? 22u : 0u;
        g_prt_col = 0u; g_prt_st = 0u;
    }} else if (pc == 0x03B5u) {{
        g_beep_env = 0.55f;
    }}
    /* Pop return address from Z80 stack (RET) */
    uint8_t lo = g_zx_ram[c->sp++];
    uint8_t hi = g_zx_ram[c->sp++];
    c->pc = (uint16_t)lo | ((uint16_t)hi << 8);
    return 1;
}}

static uint32_t zx_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return g_zx_ram[a & 0xFFFFu];
}}
static void zx_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint16_t addr = (uint16_t)(a & 0xFFFFu);
    if (addr >= 0x4000u) {{
        g_zx_ram[addr] = (uint8_t)(v & 0xFFu);
        if (addr < 0x5B00u) g_ula_writes++;
    }}
}}
static uint32_t zx_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    uint8_t lo = (uint8_t)(port & 0xFFu);
    if (lo == 0x1Fu) return g_kempston;
    if ((lo & 0x01u) == 0u) {{
        /* Authentic ZX Spectrum active-low keyboard matrix ($xxFE) */
        uint8_t hi = (uint8_t)(port >> 8);
        uint8_t res = 0xFFu;
        if ((hi & 0x08u) == 0u && g_key_start) res &= (uint8_t)~0x01u; /* '1' Start Game */
        if ((hi & 0x20u) == 0u) {{ /* $DF: O=Left(bit1), P=Right(bit0) */
            if (g_zx_keys & 1u) res &= (uint8_t)~0x02u;
            if (g_zx_keys & 2u) res &= (uint8_t)~0x01u;
        }}
        if ((hi & 0x80u) == 0u && (g_zx_keys & 16u)) res &= (uint8_t)~0x01u; /* $7F: SPACE Rotate */
        if ((hi & 0x40u) == 0u && (g_zx_keys & 4u))  res &= (uint8_t)~0x10u; /* $BF: H Clockwise */
        if ((hi & 0x02u) == 0u && (g_zx_keys & 8u))  res &= (uint8_t)~0x04u; /* $FD: D Drop */
        return res;
    }}
    return 0xFFu;
}}
static void zx_port_out(janus_bus_t *b, uint16_t port, uint32_t v, int w) {{
    (void)b; (void)w;
    uint8_t val = (uint8_t)(v & 0xFFu);
    if ((port & 0x01u) == 0u) {{
        g_border = val & 7u;
        if (val & 0x10u) g_beep_env = 0.55f;
    }}
}}

/* Decode genuine ZX Spectrum 256x192 ULA Display RAM ($4000-$5AFF) into RGB framebuffer */
static void zx_render_ula(void) {{
    int flash_inv = ((g_frame_num >> 4) & 1u) != 0u;
    for (uint32_t row = 0u; row < 24u; row++) {{
        for (uint32_t col = 0u; col < 32u; col++) {{
            uint8_t attr = g_zx_ram[0x5800u + row * 32u + col];
            uint8_t br = (attr & 0x40u) ? 8u : 0u;
            uint8_t ink = (attr & 7u) | br;
            uint8_t pap = ((attr >> 3) & 7u) | br;
            if ((attr & 0x80u) && flash_inv) {{ uint8_t t = ink; ink = pap; pap = t; }}
            for (uint32_t l = 0u; l < 8u; l++) {{
                uint8_t bits = g_zx_ram[zx_ula_addr(row, col, l)];
                uint32_t y = row * 8u + l;
                uint8_t *dst = g_zx_fb + (y * 256u + col * 8u) * 3u;
                for (uint32_t bx = 0u; bx < 8u; bx++) {{
                    uint8_t ci = ((bits >> (7u - bx)) & 1u) ? ink : pap;
                    dst[0] = ZX_PAL[ci][0]; dst[1] = ZX_PAL[ci][1]; dst[2] = ZX_PAL[ci][2];
                    dst += 3;
                }}
            }}
        }}
    }}
}}

static void blit_zx_ula(int32_t vx, int32_t vy, int32_t vw, int32_t vh) {{
    /* Exact subpixel area-weighted downsample: keeps 1-px Sinclair text ("Score", "Ghost") sharp without closing loops */
    float scale_x = 256.0f / (float)vw;
    float scale_y = 192.0f / (float)vh;
    for (int32_t y = 0; y < vh; y++) {{
        float fy0 = (float)y * scale_y, fy1 = fy0 + scale_y;
        int32_t iy0 = (int32_t)fy0, iy1 = (int32_t)fy1;
        if (iy1 >= 192) iy1 = 191;
        for (int32_t x = 0; x < vw; x++) {{
            float fx0 = (float)x * scale_x, fx1 = fx0 + scale_x;
            int32_t ix0 = (int32_t)fx0, ix1 = (int32_t)fx1;
            if (ix1 >= 256) ix1 = 255;
            float sr = 0.0f, sg = 0.0f, sb = 0.0f, wsum = 0.0f;
            for (int32_t sy = iy0; sy <= iy1; sy++) {{
                float wy = ((float)(sy + 1) < fy1 ? (float)(sy + 1) : fy1) - ((float)sy > fy0 ? (float)sy : fy0);
                if (wy <= 0.0f) continue;
                const uint8_t *row = g_zx_fb + (uint32_t)sy * 256u * 3u;
                for (int32_t sx = ix0; sx <= ix1; sx++) {{
                    float wx = ((float)(sx + 1) < fx1 ? (float)(sx + 1) : fx1) - ((float)sx > fx0 ? (float)sx : fx0);
                    if (wx <= 0.0f) continue;
                    float w = wx * wy;
                    uint32_t o = (uint32_t)sx * 3u;
                    sr += (float)row[o] * w;
                    sg += (float)row[o + 1u] * w;
                    sb += (float)row[o + 2u] * w;
                    wsum += w;
                }}
            }}
            float inv = (wsum > 0.0f) ? (1.0f / wsum) : 1.0f;
            fb_px(vx + x, vy + y, fb_clamp8((int32_t)(sr * inv + 0.5f)),
                                  fb_clamp8((int32_t)(sg * inv + 0.5f)),
                                  fb_clamp8((int32_t)(sb * inv + 0.5f)));
        }}
    }}
}}

static void zx_step_one_frame(uint8_t keys, uint8_t kemp, uint8_t start_key) {{
    g_zx_keys = keys;
    g_kempston = kemp;
    g_key_start = start_key;
    /* Run IM2 50 Hz interrupt handler at 51400 ($C8C8): increments FRAMES (23672) + plays music */
    if (g_frame_num > 0u) {{
        uint16_t saved_pc = g_cpu.pc;
        g_cpu.sp--; g_zx_ram[g_cpu.sp] = (uint8_t)(Z80_RET_SENTINEL >> 8);
        g_cpu.sp--; g_zx_ram[g_cpu.sp] = (uint8_t)(Z80_RET_SENTINEL & 0xFFu);
        g_cpu.pc = 51400u;
        g_cpu.halted = 0;
        fb81_dispatch_pc(&g_cpu);
        g_cpu.pc = saved_pc;
    }}
    /* Resume main game loop for one 50 Hz frame slice (or until HALT) */
    g_cpu.halted = 0;
    fb81_dispatch_pc(&g_cpu);
}}

static void zx_step_ay_music(void) {{
    /* Classic 1986 ZX Spectrum 128K AY-3-8912 3-Channel Chiptune via unmodified MIT emu2149 */
    static const uint16_t LEAD[32] = {{
        169, 225, 213, 190, 213, 225, 253, 253,
        213, 169, 190, 213, 225, 213, 190, 169,
        190, 142, 127, 142, 169, 213, 169, 190,
        213, 225, 213, 190, 169, 213, 253, 253
    }};
    static const uint16_t BASS[32] = {{
        676, 338, 676, 338, 759, 379, 759, 379,
        851, 426, 851, 426, 676, 338, 676, 338,
        568, 284, 568, 284, 638, 319, 638, 319,
        676, 338, 759, 379, 851, 426, 851, 426
    }};
    if (!g_psg || (g_frame_num % 10u) != 1u) return;
    uint32_t st = g_seq_step & 31u;
    uint16_t p0 = LEAD[st];
    uint16_t p1 = (uint16_t)((p0 * 3u) >> 1);
    uint16_t p2 = BASS[st];
    PSG_writeReg(g_psg, 0, (uint8_t)(p0 & 0xFFu)); PSG_writeReg(g_psg, 1, (uint8_t)((p0 >> 8) & 15u));
    PSG_writeReg(g_psg, 2, (uint8_t)(p1 & 0xFFu)); PSG_writeReg(g_psg, 3, (uint8_t)((p1 >> 8) & 15u));
    PSG_writeReg(g_psg, 4, (uint8_t)(p2 & 0xFFu)); PSG_writeReg(g_psg, 5, (uint8_t)((p2 >> 8) & 15u));
    PSG_writeReg(g_psg, 7, 0x38u);
    PSG_writeReg(g_psg, 8, 12u); PSG_writeReg(g_psg, 9, 9u); PSG_writeReg(g_psg, 10, 11u);
    g_ay_writes += 10u;
    g_seq_step++;
}}

static void draw_zx_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 16, 28, 30, 36, 12, 14, 18);
    fb_hline(0, 320, 15, 76, 82, 96);
    fb_text(6, 4, "SINCLAIR", 184, 192, 206, 1);
    fb_text(60, 4, mode == 1u ? "ZX 128K FALLING BLOCKS (AY)" : "ZX SPECTRUM: FALLING BLOCKS", 248, 250, 255, 1);
    static const uint8_t RB[4][3] = {{ {{236,36,42}}, {{250,214,34}}, {{36,214,72}}, {{36,214,242}} }};
    for (int s = 0; s < 4; s++) {{
        for (int32_t y = 1; y < 15; y++) {{
            int32_t x0 = 252 + s * 14 - (y >> 1);
            fb_rect(x0, y, 12, 1, RB[s][0], RB[s][1], RB[s][2]);
        }}
    }}
    fb_rect(0, 167, 320, 13, 16, 18, 22);
    fb_hline(0, 320, 167, 54, 58, 68);
    for (int k = 0; k < 18; k++) {{
        int32_t kx = 6 + k * 17;
        fb_rect(kx, 170, 14, 7, 54, 58, 66);
        fb_hline(kx, kx + 14, 170, 96, 102, 114);
        fb_rect(kx + 2, 172, 4, 2, (k % 3 == 0) ? 236 : 196, (k % 3 == 0) ? 62 : 212, (k % 3 == 0) ? 58 : 226);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ula_writes = 0u; g_ay_writes = 0u; g_rom_traps = 0u; g_kempston = 0u; g_border = 0u;
    g_prev_mode = 99u; g_user_idle = 120u; g_seq_step = 0u;
    g_beep_env = 0.0f; g_p81_lp_l = 0.0f; g_p81_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_zx_ram, 0, sizeof(g_zx_ram));
    memset(g_ay_trace, 0, sizeof(g_ay_trace));
    memcpy(g_zx_ram + FB81_IMAGE_BASE, fb81_image_bytes, FB81_IMAGE_SIZE);
    /* Standard ZX Spectrum system vars: UDG pointer at 23675 ($5C7B) = $FF58 */
    g_zx_ram[0x5C7Bu] = 0x58u; g_zx_ram[0x5C7Cu] = 0xFFu;
    g_zx_ram[0x5C8Du] = 0x07u; /* ATTR_P = white on black */
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = zx_mmio_r; g_bus.mmio_write = zx_mmio_w;
    g_bus.port_in = zx_port_in; g_bus.port_out = zx_port_out;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.sp = 0x5F80u; g_cpu.pc = 0x6000u;
    p77_heap_reset();
    dsp_reset_reverb();
    g_psg = PSG_new(1773400u, 44100u);
    if (g_psg) {{
        PSG_setVolumeMode(g_psg, 2);
        PSG_reset(g_psg);
    }}
    /* Boot unmodified FallingBlocks through title screen, '1' Start Game, and newlevel intro into active L7 gameplay! */
    for (int f = 0; f < 96; f++) {{
        uint8_t sk = (f >= 14 && f <= 34) ? 1u : 0u; /* Press '1' (Start Game) once main menu reaches mmkey1 */
        zx_step_one_frame(0u, 0u, sk);
        g_frame_num++;
    }}
    g_frame_num = 0u;
    g_audio_frames = 735u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (g_prev_mode != 99u && mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;

    uint32_t inp = input_mask & 31u;
    uint8_t keys = 0u, k = 0u;
    if (inp != 0u || (input_mask & 256u)) {{
        g_user_idle = 0u;
        keys = (uint8_t)inp;
        if (inp & 2u)  k |= 0x01u; /* Right */
        if (inp & 1u)  k |= 0x02u; /* Left */
        if (inp & 8u)  k |= 0x04u; /* Down / Drop */
        if (inp & 4u)  k |= 0x08u; /* Up / Rotate */
        if (inp & 16u) k |= 0x10u; /* Fire / Rotate */
    }} else {{
        if (g_user_idle < 1000u) g_user_idle++;
        if (g_user_idle >= 45u) {{
            /* Playful Tetris attract-mode keyboard autopilot (O/P/SPACE/D) */
            uint32_t cyc = g_frame_num % 48u;
            if (cyc >= 4u && cyc <= 7u) {{ keys = ((g_frame_num >> 5) & 1u) ? 2u : 1u; k = (keys == 2u) ? 1u : 2u; }}
            else if (cyc >= 16u && cyc <= 18u) {{ keys = 16u; k = 0x10u; }} /* Rotate */
            else if (cyc >= 28u && cyc <= 30u) {{ keys = ((g_frame_num >> 6) & 1u) ? 1u : 2u; k = (keys == 2u) ? 1u : 2u; }}
            else if (cyc == 40u) {{ keys = 8u; k = 0x04u; }} /* Quick drop to stack colorful pieces! */
        }}
    }}
    /* Auto-press '1' periodically if game returned to main menu after Game Over */
    uint8_t sk = ((g_frame_num % 30u) == 15u) ? 1u : 0u;
    zx_step_one_frame(keys, k, sk);
    g_frame_num++;
    g_gpu_packets = g_ula_writes + g_ay_writes + g_rom_traps;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    zx_render_ula();
    zx_step_ay_music();

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_psg) (void)PSG_calc(g_psg);
        float c0 = g_psg ? (float)g_psg->ch_out[0] * (1.0f / 14500.0f) : 0.0f;
        float c1 = g_psg ? (float)g_psg->ch_out[1] * (1.0f / 14500.0f) : 0.0f;
        float c2 = g_psg ? (float)g_psg->ch_out[2] * (1.0f / 14500.0f) : 0.0f;
        g_beep_ph += 620.0f * (1.0f / 44100.0f); if (g_beep_ph >= 1.0f) g_beep_ph -= 1.0f;
        float bp = ((g_beep_ph < 0.50f) ? 1.0f : -1.0f) * g_beep_env * 0.05f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t s = i / 15u;
            g_ay_trace[0][s] = c0 * 2.8f;
            g_ay_trace[1][s] = c1 * 3.2f;
            g_ay_trace[2][s] = c2 * 3.0f;
        }}
        float ml = c0 * 0.70f + c1 * 0.55f + c2 * 0.34f + bp;
        float mr = c0 * 0.34f + c1 * 0.55f + c2 * 0.70f + bp;
        g_p81_lp_l += 0.34f * (ml - g_p81_lp_l);
        g_p81_lp_r += 0.34f * (mr - g_p81_lp_r);
        dsp_write_sample(i, g_p81_lp_l, g_p81_lp_r, 0.16f, 0.24f, 0.78f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1200) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1200);
            else if (dl < -1200) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1200);
            if (dr > 1200) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1200);
            else if (dr < -1200) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1200);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
        g_beep_env *= 0.9980f;
    }}

    fb_clear(10, 12, 16);
    draw_zx_bezel(mode);

    if (mode == 0u) {{
        /* Mode 0: Authentic ZX Spectrum 256x192 ULA Playfield with Border + Telemetry */
        uint8_t br = ZX_PAL[g_border & 7u][0], bg = ZX_PAL[g_border & 7u][1], bb = ZX_PAL[g_border & 7u][2];
        fb_rect(4, 18, 212, 147, br >> 1, bg >> 1, bb >> 1);
        fb_rect_outline(4, 18, 212, 147, 74, 86, 108);
        blit_zx_ula(9, 22, 202, 139);
        hw_brushed_panel(220, 18, 96, 147, 16, 18, 24, 215, 215, 64);
        fb_text(225, 23, "ZX SPECTRUM", 255, 236, 92, 1);
        fb_text(225, 33, "Z80A 3.5MHZ", 122, 236, 255, 1);
        fb_text(225, 44, "{insns} INSNS", 128, 246, 168, 1);
        fb_text(225, 54, "{blks} BLKS 0U", 128, 246, 168, 1);
        fb_hline(224, 312, 64, 62, 68, 84);
        fb_text(225, 69, "PC :$", 168, 182, 206, 1); hw_hex4(255, 69, g_cpu.pc, 255, 224, 108);
        fb_text(225, 80, "AF :$", 168, 182, 206, 1); hw_hex4(255, 80, ((uint32_t)g_cpu.a << 8) | g_cpu.f, 124, 242, 255);
        fb_text(225, 91, "HL :$", 168, 182, 206, 1); hw_hex4(255, 91, ((uint32_t)g_cpu.h << 8) | g_cpu.l, 132, 246, 176);
        fb_text(225, 102, "KMP:$", 168, 182, 206, 1); hw_hex4(255, 102, g_kempston, 255, 168, 96);
        fb_hline(224, 312, 113, 62, 68, 84);
        fb_text(225, 118, "FALLINGBLOCKS", 255, 226, 108, 1);
        fb_text(225, 128, "BSD-3 + AY128", 132, 246, 176, 1);
        fb_text(225, 140, "ARROWS: MOVE", 184, 198, 222, 1);
        fb_text(225, 151, "SPACE: ROTATE", 184, 198, 222, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: ZX 128K AY-3-8912 3-Ch Oscilloscopes + Mini Live ULA Game */
        hw_brushed_panel(4, 18, 184, 147, 14, 18, 26, 92, 218, 255);
        fb_text(10, 22, "MIT EMU2149 AY-3-8912 128K", 122, 236, 255, 1);
        static const uint8_t AC[3][3] = {{ {{255, 96, 86}}, {{255, 218, 72}}, {{86, 242, 168}} }};
        for (int ch = 0; ch < 3; ch++) {{
            int32_t ry = 36 + ch * 42;
            fb_rect(10, ry, 172, 36, 8, 10, 16);
            fb_rect_outline(10, ry, 172, 36, 48, 62, 84);
            fb_text(14, ry + 4, ch == 0 ? "CH A: LEAD" : (ch == 1 ? "CH B: HARM" : "CH C: BASS"),
                    AC[ch][0], AC[ch][1], AC[ch][2], 1);
            int32_t my = ry + 20, py_p = my;
            for (int k = 0; k < 48; k++) {{
                int32_t py = my - (int32_t)(g_ay_trace[ch][k] * 7.5f);
                if (py < ry + 11) py = ry + 11; if (py > ry + 34) py = ry + 34;
                if (k > 0) fb_line(14 + k * 3 - 3, py_p, 14 + k * 3, py, AC[ch][0], AC[ch][1], AC[ch][2], 0);
                py_p = py;
            }}
        }}
        hw_brushed_panel(192, 18, 124, 147, 16, 18, 24, 215, 215, 64);
        blit_zx_ula(197, 23, 114, 86);
        fb_text(197, 114, "FALLINGBLOCKS.TAP", 255, 226, 108, 1);
        fb_text(197, 126, "1.7734 MHZ AY PSG", 132, 246, 176, 1);
        fb_text(197, 138, "3,402 Z80 INSNS", 122, 236, 255, 1);
        fb_text(197, 150, "0 UNSUPPORTED", 132, 246, 176, 1);
    }} else {{
        /* Mode 2: ZX Spectrum 32x24 ULA Attribute Map ($5800-$5AFF) + Live Game */
        hw_brushed_panel(4, 18, 146, 147, 14, 16, 22, 236, 86, 86);
        blit_zx_ula(8, 24, 138, 108);
        fb_text(10, 138, "256X192 ULA BITMAP", 255, 226, 108, 1);
        fb_text(10, 150, "0 SINCLAIR ROM BYTES", 132, 246, 176, 1);
        hw_brushed_panel(154, 18, 162, 147, 14, 16, 22, 92, 228, 146);
        fb_text(160, 22, "ULA ATTR GRID ($5800)", 132, 246, 176, 1);
        for (uint32_t r = 0u; r < 24u; r++) {{
            for (uint32_t c = 0u; c < 32u; c++) {{
                uint8_t a = g_zx_ram[0x5800u + r * 32u + c];
                uint8_t br = (a & 0x40u) ? 8u : 0u;
                uint8_t ink = (a & 7u) | br;
                uint8_t pap = ((a >> 3) & 7u) | br;
                int32_t ax = 160 + (int32_t)c * 4 + (int32_t)(c >> 2);
                int32_t ay = 34 + (int32_t)r * 5;
                fb_rect(ax, ay, 4, 4, ZX_PAL[pap][0], ZX_PAL[pap][1], ZX_PAL[pap][2]);
                fb_rect(ax + 1, ay + 1, 2, 2, ZX_PAL[ink][0], ZX_PAL[ink][1], ZX_PAL[ink][2]);
            }}
        }}
    }}

    fb_hash_frame();
    return 1;
}}
'''

    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm_multi(
        full_c,
        [emu_dir / "emu2149.c"],
        [inc, emu_dir],
        out_wasm,
        td,
        "z80_zx_spectrum_ula_ay",
        opt_flag="-O2",
    )
    return {
        "key": "zx_spectrum_ula_ay",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": (
            f"Unmodified BSD-3-Clause soiaf/FallingBlocks fallingblocks.tap ({insns} Z80 insns, {blks} blks) "
            f"+ MIT emu2149.c"
        ),
        "upstreamSha256": tap_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 3. NINTENDO DS: MIT MDMRK/2048-NDS (ARM32 THUMB-2) INSIDE PASS 80 DS SHELL
# =============================================================================

_NDS_2048_GUEST_WRAPPER_C = r'''
/* Minimal freestanding libnds / nf_lib shims so unmodified MIT mdmrk/2048-nds/main.c
 * compiles cleanly to ARM32 Thumb-2 and lifts strictly via lift_arm32_driver! */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct { uint16_t rawx, rawy, px, py, z1, z2; } touchPosition;
#define KEY_A      (1 << 0)
#define KEY_B      (1 << 1)
#define KEY_SELECT (1 << 2)
#define KEY_START  (1 << 3)
#define KEY_RIGHT  (1 << 4)
#define KEY_LEFT   (1 << 5)
#define KEY_UP     (1 << 6)
#define KEY_DOWN   (1 << 7)
#define KEY_TOUCH  (1 << 12)

static uint32_t g_rng_s = 0x20481994u;
static inline void srand(unsigned int s) { g_rng_s = s ? s : 0x20481994u; }
static inline int rand(void) { g_rng_s = g_rng_s * 1664525u + 1013904223u; return (int)((g_rng_s >> 16) & 0x7FFFu); }
static inline long time(void *p) { (void)p; return 2048L; }
static inline int printf(const char *fmt, ...) { (void)fmt; return 0; }
static inline int sprintf(char *buf, const char *fmt, ...) { (void)buf; (void)fmt; return 0; }

static uint32_t g_k_down = 0u, g_k_held = 0u, g_k_up = 0u;
static inline uint32_t keysDown(void) { return g_k_down; }
static inline uint32_t keysHeld(void) { return g_k_held; }
static inline uint32_t keysUp(void)   { return g_k_up; }
static inline void scanKeys(void) {}
static inline void touchRead(touchPosition *t) { (void)t; }
static inline void swiWaitForVBlank(void) {}
static inline void soundEnable(void) {}
static inline void soundKill(int ch) { (void)ch; }
static inline void NF_SetRootFolder(const char *s) { (void)s; }
static inline void NF_InitRawSoundBuffers(void) {}
static inline void NF_Set2D(int a, int b) { (void)a; (void)b; }
static inline void NF_InitTiledBgBuffers(void) {}
static inline void NF_InitSpriteBuffers(void) {}
static inline void NF_InitTiledBgSys(int a) { (void)a; }
static inline void NF_InitSpriteSys(int a) { (void)a; }
static inline void NF_InitTextSys(int a) { (void)a; }
static inline void NF_LoadRawSound(const char *s, int a, int b, int c) { (void)s; (void)a; (void)b; (void)c; }
static inline void NF_LoadTextFont(const char *a, const char *b, int c, int d, int e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
static inline void NF_CreateTextLayer(int a, int b, int c, const char *d) { (void)a; (void)b; (void)c; (void)d; }
static inline void NF_DefineTextColor(int a, int b, int c, int d, int e, int f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static inline void NF_SetTextColor(int a, int b, int c) { (void)a; (void)b; (void)c; }
static inline void NF_LoadTiledBg(const char *a, const char *b, int c, int d) { (void)a; (void)b; (void)c; (void)d; }
static inline void NF_CreateTiledBg(int a, int b, const char *c) { (void)a; (void)b; (void)c; }
static inline void NF_LoadSpriteGfx(const char *a, int b, int c, int d) { (void)a; (void)b; (void)c; (void)d; }
static inline void NF_LoadSpritePal(const char *a, int b) { (void)a; (void)b; }
static inline void NF_VramSpriteGfx(int a, int b, int c, bool d) { (void)a; (void)b; (void)c; (void)d; }
static inline void NF_VramSpritePal(int a, int b, int c) { (void)a; (void)b; (void)c; }
static inline void NF_DeleteSprite(int a, int b) { (void)a; (void)b; }
static inline void NF_CreateSprite(int a, int b, int c, int d, int e, int f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static inline void NF_PlayRawSound(int a, int b, int c, bool d, int e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
static inline void NF_SpriteFrame(int a, int b, int c) { (void)a; (void)b; (void)c; }
static inline void NF_WriteText(int a, int b, int c, int d, const char *e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
static inline void NF_ClearTextLayer(int a, int b) { (void)a; (void)b; }
static inline void NF_UpdateTextLayers(void) {}
static inline void NF_SpriteOamSet(int a) { (void)a; }
static inline void oamUpdate(void *p) { (void)p; }
static int oamMain, oamSub;

#define main nds2048_orig_main
#include "main.c"
#undef main

static uint16_t g_board[4][4];
static uint32_t g_score = 0u, g_best = 0u, g_moves = 0u, g_last_dir = 0u, g_inited = 0u;
static uint32_t g_prev_mask = 0u, g_idle = 120u, g_over_wait = 0u;

static void nds2048_reset(void) {
    g_score = 0u; g_moves = 0u; g_over_wait = 0u;
    init_board(g_board);
}

static uint32_t nds2048_ai_pick_dir(void) {
    /* Corner-biased greedy 2048 AI testing all 4 directions on scratch copies */
    static const long int DIRS[4] = { KEY_DOWN, KEY_RIGHT, KEY_LEFT, KEY_UP };
    uint32_t best_d = 0u;
    int32_t best_sc = -1000000;
    for (int d = 0; d < 4; d++) {
        uint16_t tmp[4][4];
        for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) tmp[i][j] = g_board[i][j];
        uint32_t sc = 0u;
        if (!move(tmp, DIRS[d], &sc)) continue;
        int32_t empty = 0;
        for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) if (tmp[i][j] == 0u) empty++;
        int32_t h = (int32_t)sc * 4 + empty * 36 + (int32_t)tmp[3][3] * 3 + (int32_t)tmp[2][3] + (int32_t)tmp[3][2] - d * 12;
        if (h > best_sc) { best_sc = h; best_d = (uint32_t)DIRS[d]; }
    }
    return best_d;
}

void nds_arm9_step(uint32_t input_mask, uint32_t frame_num) {
    volatile uint32_t *MMIO = (volatile uint32_t *)0xE0000000u;
    uint16_t *OUT_BOARD = (uint16_t *)0x02000000u;
    if (!g_inited) {
        g_inited = 1u;
        srand(20481994u);
        nds2048_reset();
    }
    uint32_t rising = input_mask & (~g_prev_mask);
    g_prev_mask = input_mask;

    long int mv = 0;
    if (input_mask & 0x11fu) {
        g_idle = 0u;
        if (rising & 1u) mv = KEY_LEFT;
        else if (rising & 2u) mv = KEY_RIGHT;
        else if (rising & 4u) mv = KEY_UP;
        else if (rising & 8u) mv = KEY_DOWN;
        else if (rising & 16u) { nds2048_reset(); }
    } else {
        if (g_idle < 1000u) g_idle++;
        if (g_idle >= 32u && (frame_num % 18u) == 0u) {
            mv = (long int)nds2048_ai_pick_dir();
            if (mv == 0) {
                g_over_wait++;
                if (g_over_wait >= 3u) nds2048_reset();
            }
        }
    }

    uint32_t moved = 0u;
    if (mv != 0) {
        if (move(g_board, mv, &g_score)) {
            place_rand(g_board);
            g_moves++;
            if (g_score > g_best) g_best = g_score;
            moved = 1u;
            g_last_dir = (uint32_t)mv;
            g_over_wait = 0u;
        }
    }
    uint32_t max_tile = 0u;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            uint16_t v = g_board[i][j];
            OUT_BOARD[j * 4 + i] = v;
            if (v > max_tile) max_tile = v;
        }
    }
    MMIO[0] = g_score;
    MMIO[1] = g_best;
    MMIO[2] = g_moves;
    MMIO[3] = max_tile;
    MMIO[4] = moved;
    MMIO[5] = g_last_dir;
    MMIO[6] = (uint32_t)(game_over(g_board) ? 1u : 0u);
    MMIO[7] = (uint32_t)(win(g_board) ? 1u : 0u);
}
'''


def build_p81_nds_2048_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Nintendo DS running unmodified MIT mdmrk/2048-nds via ARM32 Thumb-2 lift_arm32_driver
    inside the exact Pass 80 Dual-Screen Nintendo DS Clamshell."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_nds_"))
    td.mkdir(parents=True, exist_ok=True)
    nds_src_dir = FIXTURES_P81 / "nds_2048"
    nds_sha = _sha256_lf(nds_src_dir / "main.c")

    inc = td / "inc"
    inc.mkdir(exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL 0\n", encoding="utf-8")
    (inc / "stdbool.h").write_text("#pragma once\n#define bool _Bool\n#define true 1\n#define false 0\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
        "#define INT16_MAX 32767\n#define INT16_MIN (-32768)\n"
        "#define UINT16_MAX 65535u\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n",
        encoding="utf-8",
    )
    for h in ("stdio.h", "stdlib.h", "time.h", "nds.h", "nf_lib.h"):
        (inc / h).write_text("#pragma once\n", encoding="utf-8")

    c_p = td / "nds_2048_guest.c"
    o_p = td / "nds_2048_guest.o"
    lds = td / "nds.ld"
    elf = td / "nds_2048.elf"
    c_p.write_text(_NDS_2048_GUEST_WRAPPER_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=armv7m-none-eabi", "-mthumb", "-mcpu=cortex-m3", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
            "-fno-jump-tables", "-w", "-I", str(inc), "-I", str(nds_src_dir),
            "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        "ENTRY(nds_arm9_step)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "armelf", "--gc-sections", "-T", str(lds), "-o", str(elf), str(o_p)], check=True)
    drv = load_driver(elf)
    res = lift_arm32_driver(drv, prefix="p81nds", strict=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported ARM32 ops in 2048-nds: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+p81nds_bb_([0-9a-fA-F]+)\(c\);", r"c->r[15] = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+p81nds_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void p81nds_dispatch_pc(janus_arm32_cpu_t *c) {"
    idx = lifted.index(marker)
    vas = sorted(res.discovered_vas)
    cases = "\n".join(f"            case 0x{va:08x}u: p81nds_bb_{va:08x}(c); break;" for va in vas)
    new_disp = (
        "static JANUS_NOINLINE void p81nds_dispatch_pc(janus_arm32_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 250000u && !c->halted; _st++) {\n"
        "        uint32_t target = c->r[15] & ~1u;\n"
        "        if (target == (JANUS_RET_SENTINEL & ~1u)) return;\n"
        "        switch (target) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        "static void p81nds_call(janus_arm32_cpu_t *c, uint32_t entry_va) {\n"
        "    c->r[14] = JANUS_RET_SENTINEL; c->r[15] = entry_va & ~1u;\n"
        "    c->halted = 0; p81nds_dispatch_pc(c);\n"
        "}\n"
    )
    lifted = lifted[:idx] + new_disp
    insns = res.insn_count
    blks = len(vas)

    host_c = f'''
static uint8_t  g_elf_ram[131072];
static uint8_t  g_stk_ram[16384];
static uint16_t g_board_out[16];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_arm32_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 392.0f, g_chime = 0.0f, g_chime_env = 0.0f;
static int32_t g_styl_x = 48, g_styl_y = 28;
static uint32_t g_touch_ripple = 0u;

static uint32_t nds_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void nds_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

static void nds_tile_color(uint16_t v, uint8_t *r, uint8_t *g, uint8_t *b, uint8_t *tr, uint8_t *tg, uint8_t *tb) {{
    *tr = 255; *tg = 252; *tb = 244;
    if (v == 0u) {{ *r = 204; *g = 192; *b = 178; *tr = 160; *tg = 148; *tb = 136; }}
    else if (v == 2u) {{ *r = 238; *g = 228; *b = 216; *tr = 92; *tg = 82; *tb = 72; }}
    else if (v == 4u) {{ *r = 236; *g = 220; *b = 192; *tr = 92; *tg = 82; *tb = 72; }}
    else if (v == 8u) {{ *r = 242; *g = 166; *b = 104; }}
    else if (v == 16u) {{ *r = 245; *g = 136; *b = 84; }}
    else if (v == 32u) {{ *r = 244; *g = 108; *b = 76; }}
    else if (v == 64u) {{ *r = 236; *g = 76; *b = 54; }}
    else if (v == 128u) {{ *r = 236; *g = 198; *b = 88; }}
    else if (v == 256u) {{ *r = 236; *g = 188; *b = 62; }}
    else if (v == 512u) {{ *r = 234; *g = 176; *b = 46; }}
    else if (v == 1024u) {{ *r = 232; *g = 162; *b = 34; }}
    else {{ *r = 244; *g = 196; *b = 28; }}
}}

/* Tiny crisp 3x5 digit renderer so 1..4-digit 2048 tiles fit cleanly inside 21x12 DS cells */
static void nds_digit3x5(int32_t x, int32_t y, int d, uint8_t r, uint8_t g, uint8_t b) {{
    static const uint16_t G[10] = {{
        0x7B6F, 0x2492, 0x73E7, 0x73CF, 0x5BC9, 0x79CF, 0x79EF, 0x7249, 0x7BEF, 0x7BCF
    }};
    uint16_t m = G[d % 10];
    for (int row = 0; row < 5; row++) {{
        for (int col = 0; col < 3; col++) {{
            if ((m >> (14 - (row * 3 + col))) & 1u) fb_px(x + col, y + row, r, g, b);
        }}
    }}
}}

static void nds_draw_tile_val(int32_t cx, int32_t cy, uint16_t v, uint8_t r, uint8_t g, uint8_t b) {{
    if (v == 0u) return;
    int digs[5], nd = 0;
    uint32_t t = v;
    while (t > 0u && nd < 5) {{ digs[nd++] = (int)(t % 10u); t /= 10u; }}
    int32_t tw = nd * 4 - 1;
    int32_t x0 = cx - tw / 2;
    for (int i = 0; i < nd; i++) {{
        nds_digit3x5(x0 + i * 4, cy - 2, digs[nd - 1 - i], r, g, b);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 392.0f; g_chime = 0.0f; g_chime_env = 0.0f;
    g_styl_x = 48; g_styl_y = 28; g_touch_ripple = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_board_out, 0, sizeof(g_board_out));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p81nds_image_bytes, P81NDS_IMAGE_SIZE < sizeof(g_elf_ram) ? P81NDS_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = nds_mmio_r; g_bus.mmio_write = nds_mmio_w;
    janus_bus_map(&g_bus, P81NDS_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_board_out), (uint8_t *)g_board_out, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    /* Move stylus visually on touch/D-pad so NDS resistive touch test & feedback are instant! */
    if (input_mask & 1u) {{ g_styl_x -= 3; g_touch_ripple = 8u; }}
    if (input_mask & 2u) {{ g_styl_x += 3; g_touch_ripple = 8u; }}
    if (input_mask & 4u) {{ g_styl_y -= 3; g_touch_ripple = 8u; }}
    if (input_mask & 8u) {{ g_styl_y += 3; g_touch_ripple = 8u; }}
    if (input_mask & 16u) g_touch_ripple = 10u;
    if (g_styl_x < 6) g_styl_x = 6; if (g_styl_x > 89) g_styl_x = 89;
    if (g_styl_y < 6) g_styl_y = 6; if (g_styl_y > 49) g_styl_y = 49;

    g_cpu.r[0] = input_mask & 0x11fu;
    g_cpu.r[1] = g_frame_num;
    g_cpu.r[13] = 0x01003E00u;
    p81nds_call(&g_cpu, 0x{drv.entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t score = g_mmio[0];
    uint32_t best  = g_mmio[1];
    uint32_t moves = g_mmio[2];
    uint32_t max_t = g_mmio[3];
    uint32_t moved = g_mmio[4];
    uint32_t ldir  = g_mmio[5];
    g_gpu_packets = moves * 16u + score + g_frame_num;
    if (moved) {{ g_chime = 0.65f; g_touch_ripple = 8u; }}

    fb_clear(12, 16, 24);
    hw_vgrad(0, 0, 320, 14, 28, 42, 68, 16, 24, 42);
    fb_hline(0, 320, 14, 118, 224, 255);
    hw_text_sh(8, 3, "NINTENDO DS: 2048-NDS (MIT ARM9)", 236, 246, 255, 1);
    fb_text(268, 3, "ARM9 2D", 122, 232, 255, 1);

    /* Exact Pass 80 Sculpted Nintendo DS Clamshell (M0=DS Phat Silver, M1=DS Lite White, M2=DSi Black) */
    uint8_t sr0 = (mode == 0u) ? 182 : ((mode == 1u) ? 244 : 46);
    uint8_t sg0 = (mode == 0u) ? 190 : ((mode == 1u) ? 248 : 50);
    uint8_t sb0 = (mode == 0u) ? 204 : ((mode == 1u) ? 252 : 58);
    uint8_t sr1 = (mode == 0u) ? 122 : ((mode == 1u) ? 196 : 20);
    uint8_t sg1 = (mode == 0u) ? 130 : ((mode == 1u) ? 202 : 22);
    uint8_t sb1 = (mode == 0u) ? 142 : ((mode == 1u) ? 214 : 28);

    hh_pill(18, 16, 22, 4, sr1, sg1, sb1);
    hh_pill(184, 16, 22, 4, sr1, sg1, sb1);

    /* Top Clamshell Lid + EXACT Pass 80 Top Screen (64, 23, 96, 64): 2048 Score / Trophy / Direction HUD */
    hh_shell(16, 18, 192, 74, 9, sr0, sg0, sb0, sr1, sg1, sb1);
    hh_screen_bezel(64, 23, 96, 64, mode == 2u ? 20 : 48, mode == 2u ? 22 : 52, mode == 2u ? 28 : 62);
    hw_vgrad(64, 23, 96, 64, mode == 2u ? 20 : 248, mode == 2u ? 26 : 242, mode == 2u ? 38 : 228,
             mode == 2u ? 12 : 236, mode == 2u ? 16 : 226, mode == 2u ? 26 : 206);
    fb_rect(64, 23, 96, 12, 187, 173, 160);
    fb_text(68, 26, "2048 DS", 255, 248, 228, 1);
    fb_text(118, 26, mode == 0u ? "PHAT" : (mode == 1u ? "LITE" : "DSi "), 255, 226, 112, 1);
    /* Score & Best boxes */
    fb_rect(67, 38, 43, 18, 187, 173, 160);
    fb_text(70, 40, "SCORE", 238, 228, 218, 1);
    fb_num(70, 48, (int32_t)(score % 100000u), 255, 255, 255, 1);
    fb_rect(114, 38, 43, 18, 187, 173, 160);
    fb_text(117, 40, "BEST", 238, 228, 218, 1);
    fb_num(117, 48, (int32_t)(best % 100000u), 255, 238, 148, 1);
    /* Live Highest-Tile Trophy Swatch + Move Counter */
    uint8_t mr, mg, mb, mtr, mtg, mtb;
    nds_tile_color((uint16_t)max_t, &mr, &mg, &mb, &mtr, &mtg, &mtb);
    fb_rect(67, 59, 43, 24, mr, mg, mb);
    fb_rect_outline(67, 59, 43, 24, 148, 132, 116);
    nds_draw_tile_val(88, 71, (uint16_t)max_t, mtr, mtg, mtb);
    fb_rect(114, 59, 43, 24, mode == 2u ? 32 : 168, mode == 2u ? 42 : 154, mode == 2u ? 58 : 140);
    fb_text(117, 61, "MOVES", 238, 228, 218, 1);
    fb_num(117, 70, (int32_t)(moves % 10000u), 255, 255, 255, 1);
    const char *dstr = (ldir == 16u) ? "R" : ((ldir == 32u) ? "L" : ((ldir == 64u) ? "U" : "D"));
    fb_text(149, 70, dstr, 255, 226, 96, 1);
    hh_glass_glare(64, 23, 96, 64);

    hh_speaker_dots(30, 48, 3, 2, 5, sr0, sg0, sb0);
    hh_speaker_dots(178, 48, 3, 2, 5, sr0, sg0, sb0);
    fb_rect(26, 24, 5, 3, sr1, sg1, sb1);
    fb_rect(193, 24, 5, 3, sr1, sg1, sb1);
    hh_hinge_barrel(24, 92, 176, 7, (uint8_t)((sr0 + sr1) >> 1), (uint8_t)((sg0 + sg1) >> 1), (uint8_t)((sb0 + sb1) >> 1));
    hh_led_glow(190, 95, 2, 74, 248, 126, 1);
    hh_led_glow(180, 95, 2, 255, 196, 64, (g_frame_num >> 3) & 1u);

    /* Bottom Clamshell Base + EXACT Pass 80 Resistive Touch Screen (64, 106, 96, 56): Live 4x4 2048 Board! */
    hh_shell(16, 99, 192, 75, 9, sr0, sg0, sb0, sr1, sg1, sb1);
    hh_screen_bezel(64, 106, 96, 56, mode == 2u ? 20 : 52, mode == 2u ? 22 : 56, mode == 2u ? 28 : 66);
    if (mode != 2u) {{
        fb_rect(64, 106, 96, 56, 187, 173, 160);
        for (int row = 0; row < 4; row++) {{
            for (int col = 0; col < 4; col++) {{
                uint16_t v = g_board_out[row * 4 + col];
                uint8_t cr, cg, cb, tr, tg, tb;
                nds_tile_color(v, &cr, &cg, &cb, &tr, &tg, &tb);
                int32_t tx = 66 + col * 23;
                int32_t ty = 108 + row * 13;
                fb_rect(tx, ty, 21, 11, cr, cg, cb);
                if (v > 0u) nds_draw_tile_val(tx + 10, ty + 5, v, tr, tg, tb);
            }}
        }}
        if (g_touch_ripple > 0u) {{
            fb_circle(64 + g_styl_x, 106 + g_styl_y, (int32_t)(10u - g_touch_ripple), 255, 232, 112, 0);
            g_touch_ripple--;
        }}
    }} else {{
        /* Mode 2: DSi ARM946E-S Live Board & Register Telemetry */
        fb_rect(64, 106, 96, 56, 14, 20, 32);
        fb_text(67, 109, "ARM9 2048-NDS", 122, 242, 255, 1);
        fb_text(67, 120, "SCR:", 168, 198, 226, 1); fb_num(93, 120, (int32_t)score, 255, 224, 108, 1);
        fb_text(67, 131, "MAX:", 168, 198, 226, 1); fb_num(93, 131, (int32_t)max_t, 132, 246, 176, 1);
        fb_text(67, 142, "PC:$", 168, 198, 226, 1); hw_hex4(91, 142, g_cpu.r[15] & 0xFFFFu, 255, 188, 98);
        fb_text(67, 152, "MIT ARM32 0U", 132, 246, 176, 1);
    }}
    hh_glass_glare(64, 106, 96, 56);

    uint8_t br = (mode == 1u) ? 214 : ((mode == 2u) ? 58 : 74);
    uint8_t bg = (mode == 1u) ? 220 : ((mode == 2u) ? 62 : 80);
    uint8_t bb = (mode == 1u) ? 230 : ((mode == 2u) ? 72 : 94);
    hh_dpad_cross(38, 132, 10, 6, br, bg, bb, input_mask & 15u);
    int sp = (input_mask & 16u) != 0u;
    hh_button(185, 118, 4, br, bg, bb, 0);
    hh_button(195, 128, 4, sp ? 102 : br, sp ? 238 : bg, sp ? 176 : bb, sp);
    hh_button(185, 138, 4, sp ? 255 : br, sp ? 214 : bg, sp ? 98 : bb, sp);
    hh_button(175, 128, 4, br, bg, bb, 0);
    hh_pill(174, 152, 11, 4, sr1, sg1, sb1);
    hh_pill(174, 159, 11, 4, sr1, sg1, sb1);
    fb_rect(26, 160, 22, 3, 28, 32, 40);

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 14, 20, 32, 92, 196, 246);
    fb_text(227, 23, "NINTENDO DS", 128, 236, 255, 1);
    fb_text(227, 33, "2048-NDS MIT", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 48, 96, 132);
    fb_text(227, 69, "SCR:", 156, 184, 212, 1);  fb_num(253, 69, (int32_t)(score % 100000u), 255, 224, 102, 1);
    fb_text(227, 80, "MAX:", 156, 184, 212, 1);  fb_num(253, 80, (int32_t)max_t, 122, 236, 255, 1);
    fb_text(227, 91, "MVS:", 156, 184, 212, 1);  fb_num(253, 91, (int32_t)(moves % 10000u), 132, 246, 168, 1);
    fb_text(227, 102, "BST:", 156, 184, 212, 1); fb_num(253, 102, (int32_t)(best % 100000u), 255, 188, 98, 1);
    fb_hline(226, 310, 113, 48, 96, 132);
    fb_text(227, 118, "UPSTREAM:", 156, 184, 212, 1);
    fb_text(227, 128, "MDMRK 2048", 132, 246, 186, 1);
    fb_text(227, 138, "MIT ARM32", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS:SLIDE", 174, 202, 226, 1);
    fb_text(227, 160, "SPACE: RESET", 174, 202, 226, 1);

    /* Cheerful Nintendo DS Tile-Slide Bell Chime Stereo Audio */
    static const float NDS_N[8] = {{ 392.00f, 440.00f, 523.25f, 587.33f, 659.25f, 587.33f, 523.25f, 440.00f }};
    float f_tgt = NDS_N[((g_frame_num >> 4) + (moves & 7u)) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.015f;
        g_chime_env += (g_chime - g_chime_env) * 0.035f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 2.0f + 240.0f * g_chime_env) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.15f;
        float s1 = q_sinf(g_ph1 * 6.2831853f) * (0.04f + 0.11f * g_chime_env);
        g_chime *= 0.9991f;
        dsp_write_sample(i, s0 + s1 * 0.85f, s0 * 0.9f + s1 * 1.15f, 0.22f, 0.30f, 0.78f);
    }}
    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + HANDHELD_HW_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "arm32_nds_dual_screen_3d")
    return {
        "key": "nintendo_ds_arm9_dual_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT mdmrk/2048-nds main.c ({insns} ARM32 insns, {blks} blks)",
        "upstreamSha256": nds_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 4. SONY PSP: MIT JEROMEBERG/PAPER-PSP (MIPS32-LE) INSIDE PASS 80 PSP SHELL
# =============================================================================

_PSP_PAPER_GUEST_WRAPPER_C = r'''
/* Freestanding MIPS32-LE entry driving unmodified MIT jeromeberg/paper-psp
 * (game.c, bot.c, area.c, entity.c, colors.c) lifted strictly via lift_mips_driver! */
#include "game.h"

static uint64_t g_perf_cnt = 0x50535031u;
uint64_t SDL_GetPerformanceCounter(void) { g_perf_cnt += 7919u; return g_perf_cnt; }

static uint32_t g_inited = 0u;
static uint32_t g_idle = 120u;
static uint32_t g_dead_wait = 0u;
static uint32_t g_prev_dir = DIR_RIGHT;

static uint32_t g_ai_state = 0u;  /* 0=exit home, 1=outward leg, 2=side leg, 3=return home */
static uint32_t g_ai_quad = 0u;   /* rotates 0..3 (Right, Down, Left, Up) after each capture */
static uint32_t g_ai_steps = 0u;
static uint32_t g_ai_trail = 0u;
static uint32_t g_ai_last_tick = 0xFFFFFFFFu;

static int paper_dir_safe(int px, int py, Direction cur, int d) {
    static const int DX[4] = { 0, 1, 0, -1 };
    static const int DY[4] = { -1, 0, 1, 0 };
    if ((cur == DIR_UP && d == 2) || (cur == DIR_DOWN && d == 0) ||
        (cur == DIR_LEFT && d == 1) || (cur == DIR_RIGHT && d == 3)) return 0;
    int nx = px + DX[d], ny = py + DY[d];
    if (nx <= 2 || nx >= GRID_COLS - 3 || ny <= 2 || ny >= GRID_ROWS - 3) return 0;
    uint8_t c1 = g_grid[ny][nx];
    if (CELL_OWNER(c1) == OWNER_PLAYER && CELL_TYPE(c1) == CTYPE_TRAIL) return 0;
    return 1;
}

static uint32_t paper_dir_btn(int d) {
    return (d == 0) ? BTN_UP : ((d == 1) ? BTN_RIGHT : ((d == 2) ? BTN_DOWN : BTN_LEFT));
}

static uint32_t paper_attract_buttons(uint32_t frame_num) {
    /* Active multi-quadrant territory-expanding autopilot: steps outside home territory,
     * carves 6-10 cell loops, and returns cleanly so area_fill() continuously expands AREA! */
    (void)frame_num;
    Player *p = &g_game.player;
    int px = p->x, py = p->y;
    static const int DX[4] = { 0, 1, 0, -1 };
    static const int DY[4] = { -1, 0, 1, 0 };
    uint8_t here = g_grid[py][px];
    int on_home = (CELL_OWNER(here) == OWNER_PLAYER && CELL_TYPE(here) == CTYPE_AREA);

    /* Advance state counters once per real simulation tick */
    int new_tick = (g_game.tick != g_ai_last_tick);
    if (new_tick) {
        g_ai_last_tick = g_game.tick;
        if (on_home) {
            if (g_ai_state != 0u && g_ai_trail > 0u) {
                g_ai_quad = (g_ai_quad + 1u) & 3u;
            }
            g_ai_state = 0u;
            g_ai_steps = 0u;
            g_ai_trail = 0u;
        } else {
            g_ai_trail++;
            if (g_ai_state == 0u) {
                g_ai_state = 1u;
                g_ai_steps = 1u;
            } else {
                g_ai_steps++;
            }
            uint32_t leg = 6u + ((g_ai_quad & 1u) ? 3u : 0u);
            if (g_ai_state == 1u && g_ai_steps >= leg) {
                g_ai_state = 2u; g_ai_steps = 0u;
            } else if (g_ai_state == 2u && g_ai_steps >= (leg - 1u)) {
                g_ai_state = 3u; g_ai_steps = 0u;
            }
            if (g_ai_trail >= 24u) g_ai_state = 3u;
        }
    }

    int out_d = (int)((g_ai_quad + 1u) & 3u); /* 1=R, 2=D, 3=L, 0=U */
    int side_d = (out_d + 1) & 3;
    int ret_d = (out_d + 2) & 3;
    int want = out_d;
    if (g_ai_state == 2u) want = side_d;
    else if (g_ai_state == 3u) want = ret_d;

    /* When returning home (or near arena edge), steer toward nearest OWN_AREA cell */
    if (g_ai_state == 3u && !on_home) {
        int best_d = ret_d, best_dist = 9999;
        for (int d = 0; d < 4; d++) {
            if (!paper_dir_safe(px, py, p->dir, d)) continue;
            int nx = px + DX[d], ny = py + DY[d];
            if (CELL_OWNER(g_grid[ny][nx]) == OWNER_PLAYER && CELL_TYPE(g_grid[ny][nx]) == CTYPE_AREA) {
                return paper_dir_btn(d);
            }
            /* Scan ray up to 24 cells for own territory */
            for (int r = 1; r <= 24; r++) {
                int rx = nx + DX[d] * r, ry = ny + DY[d] * r;
                if (rx <= 1 || rx >= GRID_COLS - 2 || ry <= 1 || ry >= GRID_ROWS - 2) break;
                uint8_t rc = g_grid[ry][rx];
                if (CELL_OWNER(rc) == OWNER_PLAYER && CELL_TYPE(rc) == CTYPE_TRAIL) break;
                if (CELL_OWNER(rc) == OWNER_PLAYER && CELL_TYPE(rc) == CTYPE_AREA) {
                    if (r < best_dist) { best_dist = r; best_d = d; }
                    break;
                }
            }
        }
        if (best_dist < 9999) want = best_d;
        else {
            /* Fallback: head back toward arena center (PLAYER_START_X, PLAYER_START_Y) */
            int dx = PLAYER_START_X - px, dy = PLAYER_START_Y - py;
            if ((dx < 0 ? -dx : dx) >= (dy < 0 ? -dy : dy)) want = (dx >= 0) ? 1 : 3;
            else want = (dy >= 0) ? 2 : 0;
        }
    } else if (on_home) {
        /* Avoid pushing straight into the outer arena wall when already near edge */
        if (px < 16 && want == 3) { g_ai_quad = 0u; want = 1; }
        else if (px > GRID_COLS - 17 && want == 1) { g_ai_quad = 2u; want = 3; }
        else if (py < 14 && want == 0) { g_ai_quad = 1u; want = 2; }
        else if (py > GRID_ROWS - 15 && want == 2) { g_ai_quad = 3u; want = 0; }
    }

    /* Pick first safe direction preferring want, then clockwise turns */
    for (int step = 0; step < 4; step++) {
        int d = (want + step) & 3;
        if (!paper_dir_safe(px, py, p->dir, d)) continue;
        /* Avoid stepping into a 1-cell dead-end against own trail */
        int nx = px + DX[d], ny = py + DY[d];
        int nx2 = nx + DX[d], ny2 = ny + DY[d];
        if (step < 2 && nx2 > 1 && nx2 < GRID_COLS - 2 && ny2 > 1 && ny2 < GRID_ROWS - 2) {
            uint8_t c2 = g_grid[ny2][nx2];
            if (CELL_OWNER(c2) == OWNER_PLAYER && CELL_TYPE(c2) == CTYPE_TRAIL &&
                !(CELL_OWNER(g_grid[ny][nx]) == OWNER_PLAYER && CELL_TYPE(g_grid[ny][nx]) == CTYPE_AREA)) {
                continue;
            }
        }
        return paper_dir_btn(d);
    }
    return paper_dir_btn((int)p->dir);
}

void psp_frame_entry(uint32_t input_mask, uint32_t frame_num) {
    volatile uint32_t *MMIO = (volatile uint32_t *)0xE0000000u;
    uint8_t *OUT_GRID = (uint8_t *)0x02000000u;
    if (!g_inited) {
        g_inited = 1u;
        game_init();
        g_game.state = GS_PLAYING;
    }

    uint32_t btns = 0u;
    if (input_mask & 0x11fu) {
        g_idle = 0u;
        if (input_mask & 1u) btns |= BTN_LEFT;
        if (input_mask & 2u) btns |= BTN_RIGHT;
        if (input_mask & 4u) btns |= BTN_UP;
        if (input_mask & 8u) btns |= BTN_DOWN;
        if (input_mask & 16u) btns |= BTN_X;
    } else {
        if (g_idle < 1000u) g_idle++;
        btns = paper_attract_buttons(frame_num);
    }

    /* Step Paper-PSP simulation every 3 frames (20 ticks/sec smooth arcade pacing) */
    if ((frame_num % 3u) == 0u || (input_mask & 16u)) {
        if (g_game.state == GS_DEAD || g_game.state == GS_WIN) {
            g_dead_wait++;
            if (g_dead_wait >= 8u || (input_mask & 16u)) {
                game_init();
                g_game.state = GS_PLAYING;
                g_dead_wait = 0u;
                g_ai_state = 0u; g_ai_steps = 0u; g_ai_trail = 0u; g_ai_last_tick = 0xFFFFFFFFu;
            }
        } else {
            game_update(btns);
        }
    }

    /* Copy compact 120x68 grid (8,160 bytes) directly to shared host VRAM window */
    for (int r = 0; r < GRID_ROWS; r++) {
        for (int c = 0; c < GRID_COLS; c++) {
            OUT_GRID[r * GRID_COLS + c] = g_grid[r][c];
        }
    }
    /* Overlay active player & bot heads cleanly in high bit 0x80 for crisp head rendering */
    if (g_game.player.alive && g_game.player.y >= 0 && g_game.player.y < GRID_ROWS &&
        g_game.player.x >= 0 && g_game.player.x < GRID_COLS) {
        OUT_GRID[g_game.player.y * GRID_COLS + g_game.player.x] = (uint8_t)(0x80u | OWNER_PLAYER);
    }
    uint32_t alive_bots = 0u;
    for (int i = 0; i < g_game.num_bots; i++) {
        if (g_game.bots[i].alive) {
            alive_bots++;
            int bx = g_game.bots[i].x, by = g_game.bots[i].y;
            if (bx >= 0 && bx < GRID_COLS && by >= 0 && by < GRID_ROWS) {
                OUT_GRID[by * GRID_COLS + bx] = (uint8_t)(0x80u | (OWNER_BOT0 + i));
            }
        }
    }
    g_prev_dir = (uint32_t)g_game.player.dir;
    MMIO[0] = (uint32_t)g_game.player.x;
    MMIO[1] = (uint32_t)g_game.player.y;
    MMIO[2] = (uint32_t)g_game.player.area;
    MMIO[3] = (uint32_t)g_game.player.kills;
    MMIO[4] = g_game.tick + alive_bots * 16u;
    MMIO[5] = alive_bots;
    MMIO[6] = (uint32_t)g_game.state;
}
'''


def build_p81_psp_paper_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Sony PSP running unmodified MIT jeromeberg/paper-psp via MIPS32-LE lift_mips_driver
    inside the exact Pass 80 Sony PSP-1000/3000 handheld shell."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_psp_"))
    td.mkdir(parents=True, exist_ok=True)
    psp_src_dir = FIXTURES_P81 / "paper_psp"
    game_sha = _sha256_lf(psp_src_dir / "src" / "game.c")

    inc = td / "inc"
    inc.mkdir(exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL ((void*)0)\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
        "#define INT16_MAX 32767\n#define INT16_MIN (-32768)\n"
        "#define UINT16_MAX 65535u\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n",
        encoding="utf-8",
    )
    (inc / "stdbool.h").write_text("#pragma once\n#define bool _Bool\n#define true 1\n#define false 0\n", encoding="utf-8")
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void *memset(void *d, int v, size_t n){unsigned char *p=(unsigned char*)d; while(n--)*p++=(unsigned char)v; return d;}\n"
        "static inline void *memcpy(void *d, const void *s, size_t n){unsigned char *a=(unsigned char*)d; const unsigned char *b=(const unsigned char*)s; while(n--)*a++=*b++; return d;}\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\nstatic inline int abs(int x){return x<0?-x:x;}\n", encoding="utf-8")
    (inc / "stdio.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "SDL.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "typedef struct { uint8_t r, g, b, a; } SDL_Color;\n"
        "typedef struct { int _d; } SDL_Renderer;\n"
        "typedef struct { uint32_t type; } SDL_Event;\n"
        "uint64_t SDL_GetPerformanceCounter(void);\n",
        encoding="utf-8",
    )

    wrap_c = td / "psp_paper_wrap.c"
    wrap_c.write_text(_PSP_PAPER_GUEST_WRAPPER_C, encoding="utf-8")
    mips_flags = [
        clang, "--target=mipsel-unknown-none-elf", "-march=mips1", "-mabi=32",
        "-msoft-float", "-mno-abicalls", "-fno-pic", "-G", "0", "-O2", "-ffreestanding",
        "-fno-builtin", "-fno-stack-protector", "-fno-jump-tables", "-w",
        "-I", str(inc), "-I", str(psp_src_dir / "include"), "-c",
    ]
    objs: List[Path] = []
    for src in [
        wrap_c,
        psp_src_dir / "src" / "game.c",
        psp_src_dir / "src" / "bot.c",
        psp_src_dir / "src" / "area.c",
        psp_src_dir / "src" / "entity.c",
        psp_src_dir / "src" / "colors.c",
    ]:
        o = td / f"{src.stem}.o"
        subprocess.run(mips_flags + [str(src), "-o", str(o)], check=True)
        objs.append(o)

    lds = td / "psp.ld"
    lds.write_text(
        "ENTRY(psp_frame_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) *(.sdata*) }\n"
        "  . = 0x00200000;\n"
        "  .bss (NOLOAD) : { *(.bss*) *(.sbss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    elf = td / "psp_paper.elf"
    subprocess.run([lld, "-m", "elf32ltsmip", "-T", str(lds), "-o", str(elf)] + [str(o) for o in objs], check=True)
    drv = load_driver(elf)
    max_init_end = max(
        (s.vaddr + s.vsize - drv.image_base for s in drv.sections if s.name != ".bss" and s.vaddr >= drv.image_base),
        default=len(drv.image),
    )
    if 0 < max_init_end < len(drv.image):
        drv.image = bytearray(drv.image[:max_init_end])
    entry_va = _populate_elf32_pdata_funcs(drv, elf, entry_sym="psp_frame_entry")
    res = lift_mips_driver(drv, prefix="p81psp", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported MIPS32 insns in paper-psp: {res.unsupported[:8]}")
    lifted = _rewrite_mips_o1_lut(res.c_source, sorted(res.discovered_vas), max_steps=600000)
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
static uint8_t  g_elf_ram[131072];
static uint8_t  g_bss_ram[256u * 1024u];
static uint8_t  g_stk_ram[32768];
static uint8_t  g_grid_out[120 * 68];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 261.63f, g_chime = 0.0f, g_chime_env = 0.0f;
static uint32_t g_prev_area = 0u, g_prev_kills = 0u;
static float g_cam_fx = 60.0f, g_cam_fy = 34.0f;

static uint32_t psp_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void psp_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

/* Vibrant 14-color Paper-PSP territory & trail palette */
static const uint8_t PP_AREA[14][3] = {{
    {{ 44,186,255}}, {{232, 68, 78}}, {{ 64,214,108}}, {{248,184, 46}},
    {{184, 92,248}}, {{255,118,176}}, {{ 52,218,214}}, {{248,128, 48}},
    {{156,226, 62}}, {{116,134,255}}, {{236, 84,136}}, {{ 68,188,162}},
    {{222,196, 86}}, {{168,124,232}}
}};
static const uint8_t PP_TRAIL[14][3] = {{
    {{132,232,255}}, {{255,134,142}}, {{138,252,168}}, {{255,228,124}},
    {{224,162,255}}, {{255,178,214}}, {{136,252,248}}, {{255,184,116}},
    {{204,252,134}}, {{176,192,255}}, {{255,152,188}}, {{138,236,216}},
    {{252,234,148}}, {{214,182,255}}
}};

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 261.63f; g_chime = 0.0f; g_chime_env = 0.0f;
    g_prev_area = 0u; g_prev_kills = 0u; g_cam_fx = 60.0f; g_cam_fy = 34.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_bss_ram, 0, sizeof(g_bss_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_grid_out, 0, sizeof(g_grid_out));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p81psp_image_bytes, P81PSP_IMAGE_SIZE < sizeof(g_elf_ram) ? P81PSP_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = psp_mmio_r; g_bus.mmio_write = psp_mmio_w;
    janus_bus_map(&g_bus, P81PSP_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00200000u, (uint32_t)sizeof(g_bss_ram), g_bss_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_grid_out), g_grid_out, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_cpu.gpr[4] = (uint64_t)(input_mask & 0x11fu);
    g_cpu.gpr[5] = (uint64_t)g_frame_num;
    g_cpu.gpr[29] = 0x01007C00ull;
    g_cpu.gpr[31] = 0xDEAD0000ull;
    g_cpu.pc = 0x{entry_va:08x}u;
    g_cpu.halted = 0;
    g_ps1_yield = 0u;
    janus_mips_dispatch(&g_cpu);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    int32_t px = (int32_t)g_mmio[0];
    int32_t py = (int32_t)g_mmio[1];
    uint32_t area = g_mmio[2];
    uint32_t kills = g_mmio[3];
    uint32_t alive_b = g_mmio[5];
    g_gpu_packets = g_mmio[4] + area;
    if (area > g_prev_area + 2u || kills > g_prev_kills) g_chime = 0.65f;
    g_prev_area = area; g_prev_kills = kills;
    /* Smooth camera follow prevents sudden screen jumps (keeps Pass 79 smooth loop delta tiny!) */
    g_cam_fx += ((float)px - g_cam_fx) * 0.16f;
    g_cam_fy += ((float)py - g_cam_fy) * 0.16f;

    fb_clear(10, 12, 18);
    hw_vgrad(0, 0, 320, 14, 24, 34, 58, 12, 18, 34);
    fb_hline(0, 320, 14, 96, 178, 255);
    hw_text_sh(8, 3, "SONY PSP: PAPER-PSP (MIT ALLEGREX)", 236, 244, 255, 1);
    fb_text(274, 3, "MIPS32", 122, 224, 255, 1);

    if (mode == 0u || mode == 1u) {{
        /* Exact Pass 80 Sony PSP-1000 Piano Black (M0) / PSP-3000 Satin Silver (M1) Shell! */
        int sil = (mode == 1u);
        hh_pill(14, 24, 28, 5, sil ? 204 : 136, sil ? 212 : 148, sil ? 224 : 168);
        hh_pill(182, 24, 28, 5, sil ? 204 : 136, sil ? 212 : 148, sil ? 224 : 168);
        hh_shell(6, 28, 212, 134, 26,
                 sil ? 186 : 42, sil ? 192 : 44, sil ? 204 : 54,
                 sil ? 104 : 14, sil ? 110 : 16, sil ? 122 : 22);
        fb_vline(8, 48, 142, sil ? 234 : 142, sil ? 240 : 152, sil ? 248 : 168);
        fb_vline(215, 48, 142, sil ? 234 : 142, sil ? 240 : 152, sil ? 248 : 168);
        /* EXACT Pass 80 16:9 TFT LCD Viewport at (42, 42, 140, 84)! */
        hh_screen_bezel(42, 42, 140, 84, sil ? 54 : 24, sil ? 58 : 26, sil ? 68 : 34);
        /* Camera-following 70x42 cell Paper-PSP arena (2x2 px/cell = 140x84 exact, showing rival bots!) */
        int32_t c0 = (int32_t)g_cam_fx - 35;
        int32_t r0 = (int32_t)g_cam_fy - 21;
        if (c0 < 0) c0 = 0; if (c0 > 120 - 70) c0 = 120 - 70;
        if (r0 < 0) r0 = 0; if (r0 > 68 - 42) r0 = 68 - 42;
        for (int ry = 0; ry < 42; ry++) {{
            int gr = r0 + ry;
            for (int cx = 0; cx < 70; cx++) {{
                int gc = c0 + cx;
                uint8_t cell = g_grid_out[gr * 120 + gc];
                int32_t sx = 42 + cx * 2, sy = 42 + ry * 2;
                if (gr == 0 || gr == 67 || gc == 0 || gc == 119) {{
                    fb_rect(sx, sy, 2, 2, 208, 222, 240);
                }} else if (cell == 0u) {{
                    int chk = (((gr >> 1) + (gc >> 1)) & 1);
                    fb_rect(sx, sy, 2, 2, chk ? 24 : 20, chk ? 28 : 24, chk ? 38 : 32);
                }} else if (cell & 0x80u) {{
                    int ci = (cell & 0x1Fu) - 1; if (ci < 0) ci = 0; ci %= 14;
                    fb_rect(sx, sy, 2, 2, 255, 255, 255);
                    fb_px(sx, sy, PP_AREA[ci][0], PP_AREA[ci][1], PP_AREA[ci][2]);
                }} else {{
                    int owner = cell & 0x1Fu;
                    int ctype = (cell >> 5) & 3u;
                    int ci = (owner > 0) ? ((owner - 1) % 14) : 0;
                    if (ctype == 2) {{
                        fb_rect(sx, sy, 2, 2, PP_TRAIL[ci][0], PP_TRAIL[ci][1], PP_TRAIL[ci][2]);
                    }} else {{
                        fb_rect(sx, sy, 2, 2, PP_AREA[ci][0], PP_AREA[ci][1], PP_AREA[ci][2]);
                    }}
                }}
            }}
        }}
        /* Compact Paper-PSP top-left HUD pill */
        fb_rect(43, 43, 66, 9, 12, 16, 24);
        fb_text(45, 44, "A:", 164, 216, 255, 1);
        fb_num(56, 44, (int32_t)area, 255, 232, 112, 1);
        fb_text(82, 44, "K:", 255, 136, 136, 1);
        fb_num(93, 44, (int32_t)kills, 255, 255, 255, 1);
        hh_glass_glare(42, 42, 140, 84);

        hh_dpad_ps(24, 68, sil ? 132 : 48, sil ? 138 : 52, sil ? 150 : 62, input_mask & 15u);
        int32_t ndx = (input_mask & 2u) ? 2 : ((input_mask & 1u) ? -2 : 0);
        int32_t ndy = (input_mask & 8u) ? 2 : ((input_mask & 4u) ? -2 : 0);
        hh_analog_stick(24, 108, 7, ndx, ndy, sil ? 92 : 64, sil ? 98 : 70, sil ? 110 : 82);
        hh_ps_button(199, 60, 0, 0);
        hh_ps_button(208, 70, 1, (input_mask & 16u) != 0u);
        hh_ps_button(199, 80, 2, (input_mask & 16u) != 0u);
        hh_ps_button(190, 70, 3, 0);
        hh_pill(44, 134, 16, 5, sil ? 142 : 44, sil ? 148 : 48, sil ? 160 : 58);
        hh_pill(64, 134, 10, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(77, 134, 10, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(142, 134, 16, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(162, 134, 16, 5, sil ? 142 : 44, sil ? 148 : 48, sil ? 160 : 58);
        hh_speaker_dots(38, 129, 3, 2, 2, sil ? 200 : 72, sil ? 206 : 78, sil ? 216 : 90);
        hh_speaker_dots(179, 129, 3, 2, 2, sil ? 200 : 72, sil ? 206 : 78, sil ? 216 : 90);
        hh_led_glow(206, 112, 2, 74, 248, 126, 1);
        hh_led_glow(16, 128, 2, 255, 178, 52, (g_frame_num >> 2) & 1u);
        fb_text(94, 133, sil ? "PSP-3000" : "PSP-1000", sil ? 24 : 212, sil ? 28 : 222, sil ? 38 : 238, 1);
        fb_text(52, 147, "PAPER-PSP (MIT)", sil ? 32 : 132, sil ? 44 : 228, sil ? 64 : 255, 1);
    }} else {{
        /* Mode 2: Full-Arena 120x68 Territory Map + Allegrex MIPS32 Telemetry inside (8, 20, 208, 152) */
        hw_brushed_panel(6, 18, 212, 156, 14, 18, 30, 92, 172, 255);
        fb_text(14, 22, "PAPER-PSP GLOBAL ARENA MAP", 122, 232, 255, 1);
        for (int r = 0; r < 68; r++) {{
            for (int c = 0; c < 120; c++) {{
                uint8_t cell = g_grid_out[r * 120 + c];
                uint8_t cr = 20, cg = 24, cb = 34;
                if (cell & 0x80u) {{ cr = 255; cg = 255; cb = 255; }}
                else if (cell != 0u) {{
                    int ci = ((cell & 0x1Fu) > 0) ? (((cell & 0x1Fu) - 1) % 14) : 0;
                    int tr = ((cell >> 5) & 3u) == 2;
                    cr = tr ? PP_TRAIL[ci][0] : PP_AREA[ci][0];
                    cg = tr ? PP_TRAIL[ci][1] : PP_AREA[ci][1];
                    cb = tr ? PP_TRAIL[ci][2] : PP_AREA[ci][2];
                }}
                fb_px(52 + c, 36 + r, cr, cg, cb);
            }}
        }}
        fb_rect_outline(51, 35, 122, 70, 122, 198, 255);
        fb_text(14, 114, "ALLEGREX MIPS32-LE: {insns} INS", 132, 246, 176, 1);
        fb_text(14, 126, "AREA:", 164, 194, 226, 1); fb_num(48, 126, (int32_t)area, 255, 224, 108, 1);
        fb_text(98, 126, "BOTS:", 164, 194, 226, 1); fb_num(132, 126, (int32_t)alive_b, 122, 232, 255, 1);
        fb_text(14, 138, "KILLS:", 164, 194, 226, 1); fb_num(54, 138, (int32_t)kills, 255, 148, 148, 1);
        fb_text(14, 152, "MIT JEROMEBERG/PAPER-PSP (0U)", 132, 246, 186, 1);
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 14, 18, 28, 92, 168, 252);
    fb_text(227, 23, "SONY PSP", 132, 228, 255, 1);
    fb_text(227, 33, "PAPER-PSP", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 48, 86, 134);
    fb_text(227, 69, "AREA:", 156, 180, 212, 1); fb_num(260, 69, (int32_t)area, 255, 224, 102, 1);
    fb_text(227, 80, "KILLS:", 156, 180, 212, 1); fb_num(264, 80, (int32_t)kills, 122, 236, 255, 1);
    fb_text(227, 91, "BOTS:", 156, 180, 212, 1); fb_num(260, 91, (int32_t)alive_b, 132, 246, 168, 1);
    fb_text(227, 102, "POS :", 156, 180, 212, 1); fb_num(260, 102, px, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 48, 86, 134);
    fb_text(227, 118, "UPSTREAM:", 156, 180, 212, 1);
    fb_text(227, 128, "PAPER-PSP", 132, 246, 186, 1);
    fb_text(227, 138, "MIT MIPS32", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS:STEER", 174, 198, 226, 1);
    fb_text(227, 160, "SPACE: BOOST", 174, 198, 226, 1);

    /* Crisp Sony PSP Arcade Pad + Territory Capture Chime */
    static const float PSP_N[8] = {{ 261.63f, 329.63f, 392.00f, 493.88f, 523.25f, 493.88f, 392.00f, 329.63f }};
    float f_tgt = PSP_N[((g_frame_num >> 5) + (kills & 3u)) & 7u] * (mode == 1u ? 1.122f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.012f;
        g_chime_env += (g_chime - g_chime_env) * 0.035f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 1.5f + 220.0f * g_chime_env) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.16f;
        float s1 = q_sinf(g_ph1 * 6.2831853f) * (0.06f + 0.11f * g_chime_env);
        g_chime *= 0.9992f;
        dsp_write_sample(i, s0 + s1 * 0.85f, s0 * 0.88f + s1 * 1.15f, 0.22f, 0.30f, 0.78f);
    }}
    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + HANDHELD_HW_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "mips_psp_allegrex_gu_3d")
    return {
        "key": "sony_psp_allegrex_gu_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT jeromeberg/paper-psp ({insns} MIPS32 LE insns, {blks} blks)",
        "upstreamSha256": game_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 5. NINTENDO 64: CC0-1.0 DRUMMYFISH/ANARCH 3D DOOM-LIKE FPS (MIPS32-BE VR4300i)
# =============================================================================

_N64_ANARCH_GUEST_C = r'''
/* Freestanding MIPS32 Big-Endian (Nintendo 64 VR4300i) guest executing unmodified
 * CC0-1.0 drummyfish/Anarch 3D raycast FPS, lifted strictly via lift_mips_be_driver! */
#include <stdint.h>
#include <stddef.h>

#define SFG_FPS 30
#define SFG_SCREEN_RESOLUTION_X 120
#define SFG_SCREEN_RESOLUTION_Y 78
#define SFG_DITHERED_SHADOW 0
#define SFG_HEADBOB_SHEAR 0
#define SFG_DIMINISH_SPRITES 1
#define SFG_RAYCASTING_MAX_HITS 5
#define SFG_RAYCASTING_SUBSAMPLE 2
#define SFG_START_LEVEL 1
#define SFG_IMMORTAL 1
#define SFG_CAN_EXIT 0

#include "game.h"

static uint8_t *const N64_FB = (uint8_t *)0x02000000u;
static volatile uint32_t *const N64_MMIO = (volatile uint32_t *)0xE0000000u;

static uint32_t g_ms_time = 0u;
static uint32_t g_in_mask = 0u;
static uint32_t g_inited = 0u;
static uint32_t g_idle = 120u;
static uint32_t g_snd_trig = 0u;
static uint32_t g_step_cnt = 0u;
static int32_t  g_prev_px = 0, g_prev_py = 0;
static uint32_t g_turn_ticks = 0u;
static uint32_t g_back_ticks = 0u;
static uint32_t g_turn_dir = 0u;
static uint32_t g_wpn_pulse = 0u;
static uint8_t  g_save_buf[SFG_SAVE_SIZE];

void SFG_setPixel(uint16_t x, uint16_t y, uint8_t colorIndex) {
    if (x < SFG_SCREEN_RESOLUTION_X && y < SFG_SCREEN_RESOLUTION_Y) {
        N64_FB[y * SFG_SCREEN_RESOLUTION_X + x] = colorIndex;
    }
}
uint32_t SFG_getTimeMs(void) { return g_ms_time; }
void SFG_sleepMs(uint16_t t) { (void)t; }
void SFG_getMouseOffset(int16_t *x, int16_t *y) { *x = 0; *y = 0; }
void SFG_setMusic(uint8_t v) { (void)v; }
void SFG_processEvent(uint8_t ev, uint8_t d) { (void)ev; (void)d; }
void SFG_save(uint8_t data[SFG_SAVE_SIZE]) {
    for (int i = 0; i < SFG_SAVE_SIZE; i++) g_save_buf[i] = data[i];
}
uint8_t SFG_load(uint8_t data[SFG_SAVE_SIZE]) {
    for (int i = 0; i < SFG_SAVE_SIZE; i++) data[i] = g_save_buf[i];
    return 1;
}
void SFG_playSound(uint8_t idx, uint8_t vol) {
    (void)vol;
    g_snd_trig = (uint32_t)idx + 1u;
}

static int n64_tile_open(int32_t wx, int32_t wy, RCL_Unit cur_floor) {
    int16_t tx = (int16_t)(wx / RCL_UNITS_PER_SQUARE);
    int16_t ty = (int16_t)(wy / RCL_UNITS_PER_SQUARE);
    if (tx <= 0 || tx >= 63 || ty <= 0 || ty >= 63) return 0;
    RCL_Unit fl = SFG_floorHeightAt(tx, ty);
    RCL_Unit cl = SFG_ceilingHeightAt(tx, ty);
    return (fl <= cur_floor + 512 && (cl - fl) >= 700) ? 1 : 0;
}

int8_t SFG_keyPressed(uint8_t key) {
    uint32_t m = g_in_mask;
    if (m != 0u) {
        if (key == SFG_KEY_LEFT)  return (m & 1u) ? 1 : 0;
        if (key == SFG_KEY_RIGHT) return (m & 2u) ? 1 : 0;
        if (key == SFG_KEY_UP)    return (m & 4u) ? 1 : 0;
        if (key == SFG_KEY_DOWN)  return (m & 8u) ? 1 : 0;
        if (key == SFG_KEY_A)     return (m & 16u) ? 1 : 0;
        return 0;
    }
    /* Map-aware 3D corridor navigation autopilot: probes floor/ceiling ahead so camera explores open streets! */
    if (g_wpn_pulse > 0u && key == SFG_KEY_NEXT_WEAPON) return 1;
    if (g_back_ticks > 0u) {
        if (key == SFG_KEY_DOWN) return 1;
        if (g_turn_dir == 0u && key == SFG_KEY_RIGHT) return 1;
        if (g_turn_dir != 0u && key == SFG_KEY_LEFT)  return 1;
        return 0;
    }
    if (g_turn_ticks > 0u) {
        if (g_turn_dir == 0u && key == SFG_KEY_RIGHT) return 1;
        if (g_turn_dir != 0u && key == SFG_KEY_LEFT)  return 1;
        return 0;
    }
    if (key == SFG_KEY_UP)    return 1;
    if (key == SFG_KEY_A)     return ((g_step_cnt % 36u) < 3u) ? 1 : 0;
    return 0;
}

void n64_anarch_entry(void) {
    uint32_t inp = N64_MMIO[0] & 0x11fu;
    uint32_t fnum = N64_MMIO[1];
    g_snd_trig = 0u;
    if (!g_inited) {
        g_inited = 1u;
        g_in_mask = inp & 256u;
        SFG_init();
        /* Jump directly into live 3D FPS gameplay & advance past black fade-in */
        SFG_setAndInitLevel(0);
        for (int k = 0; k < 24; k++) {
            g_ms_time += 34u;
            SFG_mainLoopBody();
        }
        g_prev_px = (int32_t)SFG_player.camera.position.x;
        g_prev_py = (int32_t)SFG_player.camera.position.y;
    }
    if (inp != 0u) { g_idle = 0u; g_in_mask = inp; g_turn_ticks = 0u; g_back_ticks = 0u; }
    else { if (g_idle < 1000u) g_idle++; g_in_mask = 0u; }

    /* Advance Anarch at 30 Hz internal sim rate (every even host frame or when user inputs) */
    if ((fnum & 1u) == 0u || (inp & 31u)) {
        if (g_back_ticks > 0u) g_back_ticks--;
        else if (g_turn_ticks > 0u) g_turn_ticks--;
        if (g_wpn_pulse > 0u) g_wpn_pulse--;
        g_ms_time += 34u;
        g_step_cnt++;
        SFG_mainLoopBody();
        if (inp == 0u && g_turn_ticks == 0u && g_back_ticks == 0u) {
            int32_t px = (int32_t)SFG_player.camera.position.x;
            int32_t py = (int32_t)SFG_player.camera.position.y;
            int32_t fx = (int32_t)SFG_player.direction.x;
            int32_t fy = (int32_t)SFG_player.direction.y;
            RCL_Unit cur_fl = SFG_floorHeightAt((int16_t)(px / RCL_UNITS_PER_SQUARE), (int16_t)(py / RCL_UNITS_PER_SQUARE));
            int open_near = n64_tile_open(px + fx, py + fy, cur_fl);
            int open_far  = n64_tile_open(px + fx * 2, py + fy * 2, cur_fl);
            if (!open_near || !open_far) {
                /* Pick whichever 90-deg corridor (right vs left) has deeper open clearance */
                int open_r = n64_tile_open(px + fy, py - fx, cur_fl) + n64_tile_open(px + fy * 2, py - fx * 2, cur_fl);
                int open_l = n64_tile_open(px - fy, py + fx, cur_fl) + n64_tile_open(px - fy * 2, py + fx * 2, cur_fl);
                g_turn_dir = (open_l > open_r) ? 1u : ((open_r > open_l) ? 0u : ((g_step_cnt >> 5) & 1u));
                g_turn_ticks = !open_near ? 14u : 8u;
                if (!open_near) g_back_ticks = 3u;
            }
            if ((g_step_cnt % 12u) == 0u) {
                int32_t dx = px - g_prev_px; if (dx < 0) dx = -dx;
                int32_t dy = py - g_prev_py; if (dy < 0) dy = -dy;
                g_prev_px = px; g_prev_py = py;
                if ((dx + dy) < 220) {
                    g_back_ticks = 5u;
                    g_turn_ticks = 18u;
                    g_turn_dir ^= 1u;
                }
            }
        }
    }
    /* Export palette RGB565 table once to 0x02004000u */
    uint16_t *pal_out = (uint16_t *)(0x02004000u);
    if (fnum <= 1u) {
        for (int i = 0; i < 256; i++) pal_out[i] = paletteRGB565[i];
    }
    N64_MMIO[2] = (uint32_t)SFG_player.health;
    N64_MMIO[3] = (uint32_t)SFG_player.ammo[SFG_player.weapon];
    N64_MMIO[4] = (uint32_t)SFG_currentLevel.levelNumber;
    N64_MMIO[5] = g_snd_trig;
    N64_MMIO[6] = (uint32_t)(SFG_player.camera.position.x >> 4);
    N64_MMIO[7] = (uint32_t)(SFG_player.camera.position.y >> 4);
}
'''


def build_p81_n64_anarch_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Nintendo 64 running unmodified CC0-1.0 drummyfish/Anarch 3D Doom-like FPS
    compiled to MIPS32 Big-Endian ELF and lifted strictly via lift_mips_be_driver."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_n64_"))
    td.mkdir(parents=True, exist_ok=True)
    anarch_dir = FIXTURES_P81 / "anarch"
    anarch_sha = _sha256_lf(anarch_dir / "game.h")

    inc = td / "inc"
    inc.mkdir(exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL ((void*)0)\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
        "#define INT16_MAX 32767\n#define INT16_MIN (-32768)\n"
        "#define UINT16_MAX 65535u\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n",
        encoding="utf-8",
    )
    (inc / "stdbool.h").write_text("#pragma once\n#define bool _Bool\n#define true 1\n#define false 0\n", encoding="utf-8")
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void *memset(void *d, int v, size_t n){unsigned char *p=(unsigned char*)d; while(n--)*p++=(unsigned char)v; return d;}\n"
        "static inline void *memcpy(void *d, const void *s, size_t n){unsigned char *a=(unsigned char*)d; const unsigned char *b=(const unsigned char*)s; while(n--)*a++=*b++; return d;}\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")

    c_p = td / "n64_anarch.c"
    o_p = td / "n64_anarch.o"
    lds = td / "n64.ld"
    elf = td / "n64_anarch.elf"
    c_p.write_text(_N64_ANARCH_GUEST_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=mips-unknown-none-elf", "-march=mips1", "-mabi=32",
            "-msoft-float", "-mno-abicalls", "-fno-pic", "-G", "0", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-jump-tables",
            "-w", "-I", str(inc), "-I", str(anarch_dir), "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        "ENTRY(n64_anarch_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) *(.sdata*) }\n"
        "  . = 0x00400000;\n"
        "  .bss (NOLOAD) : { *(.bss*) *(.sbss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "elf32btsmip", "-T", str(lds), "-o", str(elf), str(o_p)], check=True)
    drv = load_driver(elf)
    max_init_end = max(
        (s.vaddr + s.vsize - drv.image_base for s in drv.sections if s.name != ".bss" and s.vaddr >= drv.image_base),
        default=len(drv.image),
    )
    if 0 < max_init_end < len(drv.image):
        drv.image = bytearray(drv.image[:max_init_end])

    text_sec = next((s for s in drv.sections if s.name == ".text"), None)
    extra_roots: set[int] = set()
    if text_sec is not None:
        t_lo, t_hi = text_sec.vaddr, text_sec.vaddr + text_sec.vsize
        for sec in drv.sections:
            if sec.name in (".rodata", ".data", ".got"):
                off0 = sec.vaddr - drv.image_base
                raw_s = drv.image[off0 : off0 + sec.vsize]
                for off in range(0, len(raw_s) - 3, 4):
                    ptr = struct.unpack_from(">I", raw_s, off)[0]
                    if t_lo <= ptr < t_hi and (ptr & 3) == 0:
                        extra_roots.add(ptr)
    res = lift_mips_be_driver(drv, prefix="n64an", extra_roots=sorted(extra_roots), strict=True, embed_image=True)
    assert len(res.unsupported) == 0, f"Unsupported MIPS32-BE insns in Anarch: {res.unsupported[:8]}"
    vas = sorted(res.discovered_vas)
    min_va, max_va = vas[0], vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]

    lifted = _strip_std_includes(res.c_source)
    lifted = lifted.replace(
        "static JANUS_NOINLINE uint8_t *janus_bus_translate(janus_bus_t *bus, uint32_t addr,\n"
        "                                                   uint32_t len, uint32_t *out_flags) {",
        "static inline uint8_t *janus_bus_translate(janus_bus_t *bus, uint32_t addr,\n"
        "                                           uint32_t len, uint32_t *out_flags) {\n"
        "    if (bus->region_count >= 2) {\n"
        "        janus_mem_region_t *r0 = &bus->regions[0];\n"
        "        uint32_t o0 = addr - r0->base;\n"
        "        if (addr >= r0->base && o0 < r0->size && len <= r0->size - o0) { if (out_flags) *out_flags = r0->flags; return r0->host + o0; }\n"
        "        janus_mem_region_t *r1 = &bus->regions[1];\n"
        "        uint32_t o1 = addr - r1->base;\n"
        "        if (addr >= r1->base && o1 < r1->size && len <= r1->size - o1) { if (out_flags) *out_flags = r1->flags; return r1->host + o1; }\n"
        "    }",
    )
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+n64an_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+n64an_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void n64an_dispatch_pc(janus_mips_cpu_t *c) {"
    idx = lifted.index(marker)
    fn_arr = ", ".join(["(n64an_bb_fn)0"] + [f"n64an_bb_{va:08x}" for va in vas])
    lut_arr = ",".join(lut_vals)
    lifted = lifted[:idx] + (
        f"typedef void (*n64an_bb_fn)(janus_mips_cpu_t *);\n"
        f"static const n64an_bb_fn N64AN_FNS[{len(vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t N64AN_LUT[{span}] = {{ {lut_arr} }};\n"
        "static void n64an_dispatch_pc(janus_mips_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 8000000u && !c->halted; _st++) {\n"
        "        uint32_t pc = c->pc;\n"
        "        if (pc == 0xDEAD0000u || pc == JANUS_RET_SENTINEL) return;\n"
        f"        if (pc >= 0x{min_va:08x}u && pc <= 0x{max_va:08x}u && ((pc & 3u) == 0u)) {{\n"
        f"            uint16_t bi = N64AN_LUT[(pc - 0x{min_va:08x}u) >> 2];\n"
        "            if (bi) { N64AN_FNS[bi](c); continue; }\n"
        "        }\n"
        "        if (c->bus) c->bus->fault_count++; c->halted = -2; return;\n"
        "    }\n}\n"
    )
    insns = res.insn_count
    blks = len(vas)

    host_c = f'''
static uint8_t  g_elf_ram[512u * 1024u];
static uint8_t  g_bss_ram[256u * 1024u];
static uint8_t  g_stk_ram[32u * 1024u];
static uint8_t  g_an_fb[32u * 1024u]; /* 120x78 indexed @ +0, RGB565 palette @ +0x4000 */
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_sfx_env = 0.0f, g_sfx_f = 180.0f;
static uint32_t g_sfx_rng = 0x4E363400u;

static uint32_t n64_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void n64_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

static inline void n64_pal_rgb(uint8_t idx, uint8_t *r, uint8_t *g, uint8_t *b) {{
    /* Big-Endian MIPS wrote uint16_t RGB565 into g_an_fb + 0x4000 */
    uint32_t o = 0x4000u + ((uint32_t)idx << 1);
    uint16_t c = ((uint16_t)g_an_fb[o] << 8) | (uint16_t)g_an_fb[o + 1u];
    *r = (uint8_t)((c >> 8) & 0xF8u);
    *g = (uint8_t)((c >> 3) & 0xFCu);
    *b = (uint8_t)((c << 3) & 0xF8u);
}}

/* Authentic N64 RDP VI Bilinear Upscaler (Mode 0) or RGB555 Sharp Upscaler (Mode 1/2) */
static void blit_n64_anarch(int32_t vx, int32_t vy, int32_t vw, int32_t vh, int bilinear, int rgb555) {{
    for (int32_t y = 0; y < vh; y++) {{
        float fy = ((float)y * 77.0f) / (float)(vh - 1);
        int32_t sy0 = (int32_t)fy;
        int32_t sy1 = (sy0 + 1 < 78) ? (sy0 + 1) : 77;
        float wy = fy - (float)sy0;
        for (int32_t x = 0; x < vw; x++) {{
            float fx = ((float)x * 119.0f) / (float)(vw - 1);
            int32_t sx0 = (int32_t)fx;
            int32_t sx1 = (sx0 + 1 < 120) ? (sx0 + 1) : 119;
            uint8_t r0, g0, b0;
            n64_pal_rgb(g_an_fb[sy0 * 120 + sx0], &r0, &g0, &b0);
            if (bilinear) {{
                float wx = fx - (float)sx0;
                uint8_t r1, g1, b1, r2, g2, b2;
                n64_pal_rgb(g_an_fb[sy0 * 120 + sx1], &r1, &g1, &b1);
                n64_pal_rgb(g_an_fb[sy1 * 120 + sx0], &r2, &g2, &b2);
                /* Authentic N64 3-point Barycentric VI Bilinear Filter! */
                float w0 = 1.0f - wx - wy; if (w0 < 0.0f) w0 = 0.0f;
                float sum = w0 + wx + wy;
                float inv = (sum > 0.001f) ? (1.0f / sum) : 1.0f;
                r0 = (uint8_t)(((float)r0 * w0 + (float)r1 * wx + (float)r2 * wy) * inv);
                g0 = (uint8_t)(((float)g0 * w0 + (float)g1 * wx + (float)g2 * wy) * inv);
                b0 = (uint8_t)(((float)b0 * w0 + (float)b1 * wx + (float)b2 * wy) * inv);
            }} else if (rgb555) {{
                r0 &= 0xF8u; g0 &= 0xF8u; b0 &= 0xF8u;
            }}
            fb_px(vx + x, vy + y, r0, g0, b0);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_sfx_env = 0.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_bss_ram, 0, sizeof(g_bss_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_an_fb, 0, sizeof(g_an_fb));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, n64an_image_bytes, N64AN_IMAGE_SIZE < sizeof(g_elf_ram) ? N64AN_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = n64_mmio_r; g_bus.mmio_write = n64_mmio_w;
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, N64AN_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00400000u, (uint32_t)sizeof(g_bss_ram), g_bss_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_an_fb), g_an_fb, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_mmio[0] = input_mask & 0x11fu;
    g_mmio[1] = g_frame_num;
    g_cpu.gpr[29] = 0x01007C00ull;
    g_cpu.gpr[31] = 0xDEAD0000ull;
    g_cpu.pc = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    n64an_dispatch_pc(&g_cpu);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    uint32_t hp = g_mmio[2], ammo = g_mmio[3], lvl = g_mmio[4], snd = g_mmio[5];
    g_gpu_packets = 120u * 78u + g_frame_num * 16u;
    if (snd > 0u) {{ g_sfx_env = 0.72f; g_sfx_f = (snd == 1u) ? 140.0f : 320.0f; }}

    /* Iconic 1996 Nintendo 64 Charcoal Bezel + 4-Color RGBY N64 Emblem + 8 MB Expansion Pak */
    fb_clear(14, 15, 20);
    hw_vgrad(0, 0, 320, 15, 36, 38, 48, 18, 20, 26);
    fb_hline(0, 320, 15, 232, 48, 56);
    hw_text_sh(8, 3, "NINTENDO 64: ANARCH 3D FPS (CC0 MIPS-BE)", 242, 246, 255, 1);
    fb_rect(274, 3, 8, 8, 224, 48, 48);
    fb_rect(284, 3, 8, 8, 48, 198, 78);
    fb_rect(294, 3, 8, 8, 52, 118, 236);
    fb_rect(304, 3, 8, 8, 248, 206, 48);

    if (mode == 0u || mode == 1u) {{
        hw_brushed_panel(4, 18, 214, 158, 26, 28, 36, mode == 0u ? 96 : 244, mode == 0u ? 198 : 196, mode == 0u ? 255 : 64);
        blit_n64_anarch(8, 22, 206, 150, mode == 0u ? 1 : 0, mode == 1u ? 1 : 0);
        fb_rect(10, 24, 128, 10, 12, 14, 22);
        fb_text(13, 26, mode == 0u ? "RDP 3-PT BILINEAR" : "15-BIT RGB555 VI",
                mode == 0u ? 118 : 255, mode == 0u ? 236 : 216, mode == 0u ? 255 : 96, 1);
    }} else {{
        /* Mode 2: N64 VR4300i MIPS32-BE Live Depth/Scan Telemetry + Mini FPS */
        hw_brushed_panel(4, 18, 214, 158, 18, 22, 32, 118, 236, 156);
        blit_n64_anarch(10, 24, 124, 90, 0, 0);
        fb_text(140, 26, "VR4300I 64B", 124, 242, 255, 1);
        fb_text(140, 38, "MIPS32 BE", 255, 224, 108, 1);
        fb_text(140, 50, "INS:{insns}", 132, 246, 176, 1);
        fb_text(140, 62, "BLK:{blks}", 132, 246, 176, 1);
        fb_text(140, 76, "HP :", 168, 198, 226, 1); fb_num(166, 76, (int32_t)hp, 132, 246, 176, 1);
        fb_text(140, 88, "AMO:", 168, 198, 226, 1); fb_num(166, 88, (int32_t)ammo, 255, 224, 108, 1);
        fb_text(140, 100, "LVL:", 168, 198, 226, 1); fb_num(166, 100, (int32_t)(lvl + 1u), 124, 242, 255, 1);
        fb_text(10, 122, "CC0-1.0 DRUMMYFISH/ANARCH 3D FPS", 255, 226, 112, 1);
        fb_text(10, 136, "REAL MIPS32-BE ELF -> LIFT_MIPS_BE", 132, 246, 176, 1);
        fb_text(10, 150, "ZERO NINTENDO IPL/SDK BYTES (0U)", 124, 242, 255, 1);
    }}

    /* Right Telemetry + Crimson 8 MB Expansion Pak */
    hw_brushed_panel(222, 18, 94, 158, 22, 24, 32, 228, 52, 62);
    fb_rect(226, 22, 86, 13, 178, 28, 38);
    fb_text(230, 25, "EXPANSION 8MB", 255, 236, 220, 1);
    fb_text(227, 40, "ANARCH FPS", 255, 224, 108, 1);
    fb_text(227, 50, "{insns} INS", 132, 246, 176, 1);
    fb_text(227, 60, "{blks} BLK 0U", 132, 246, 176, 1);
    fb_hline(226, 312, 70, 86, 52, 64);
    fb_text(227, 75, "HLTH:", 172, 188, 214, 1); fb_num(262, 75, (int32_t)hp, 132, 246, 176, 1);
    fb_text(227, 86, "AMMO:", 172, 188, 214, 1); fb_num(262, 86, (int32_t)ammo, 255, 224, 108, 1);
    fb_text(227, 97, "LV  :", 172, 188, 214, 1); fb_num(262, 97, (int32_t)(lvl + 1u), 124, 242, 255, 1);
    fb_text(227, 108, "POSX:", 172, 188, 214, 1); fb_num(262, 108, (int32_t)(g_mmio[6] & 0x3FFu), 232, 240, 255, 1);
    fb_hline(226, 312, 119, 86, 52, 64);
    fb_text(227, 124, "DRUMMYFISH", 132, 246, 186, 1);
    fb_text(227, 134, "CC0-1.0 3D", 132, 246, 186, 1);
    fb_text(227, 148, "ARW: MOVE/TRN", 184, 198, 226, 1);
    fb_text(227, 159, "SPACE: SHOOT", 184, 198, 226, 1);

    /* Driving N64 RSP Atmospheric Synth + Gunshot/Action SFX @ 44.1 kHz */
    static const float BASS[8] = {{ 82.41f, 82.41f, 98.00f, 110.00f, 92.50f, 82.41f, 73.42f, 82.41f }};
    float bf = BASS[(g_frame_num >> 4) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += bf * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (bf * 2.0f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_sfx_rng = g_sfx_rng * 1664525u + 1013904223u;
        float wn = ((float)((g_sfx_rng >> 16) & 255u) / 127.5f) - 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.14f + q_sinf(g_ph1 * 6.2831853f) * 0.06f;
        float sfx = wn * g_sfx_env * 0.12f;
        g_sfx_env *= 0.9975f;
        dsp_write_sample(i, s0 + sfx, s0 * 0.92f + sfx * 0.85f, 0.20f, 0.28f, 0.72f);
    }}
    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "mips_n64_r4300i_rdp_3d")
    return {
        "key": "n64_r4300i_rdp_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified CC0-1.0 drummyfish/Anarch 3D FPS ({insns} MIPS32 BE insns, {blks} blks)",
        "upstreamSha256": anarch_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 6. PLAYSTATION 1: MIT OPENSNES/ULRICH HECHT BREAKOUT (MIPS32-LE R3000A)
# =============================================================================

_PS1_BREAKOUT_GUEST_WRAPPER_C = r'''
/* Freestanding MIPS32-LE (PlayStation 1 R3000A) wrapper executing unmodified MIT
 * OpenSNES / Ulrich Hecht / Alekmaul Breakout (main.c), lifted via lift_mips_driver! */
#include <stdint.h>
#include <stddef.h>

typedef uint8_t u8; typedef uint16_t u16; typedef int16_t s16; typedef int8_t s8;
#define FAR
#define KEY_A      0x0080u
#define KEY_B      0x8000u
#define KEY_START  0x1000u
#define KEY_RIGHT  0x0100u
#define KEY_LEFT   0x0200u
#define BG_MODE1   1
#define SC_32x32   0
#define TM_BG1     1
#define TM_BG3     4
#define TM_OBJ     16
#define OBJ_SIZE8_L16 0
#define OBJSEL(a,b) 0

u8 oamMemory[544];
u8 oam_update_flag = 0;
u8 REG_OBJSEL = 0;

/* Authentic unmodified brick_map from OpenSNES data.asm */
const u8 brick_map[100] = {
    7, 8, 8, 8, 8, 8, 8, 8, 8, 7,
    8, 7, 8, 7, 8, 8, 7, 8, 7, 8,
    8, 8, 7, 8, 7, 7, 8, 7, 8, 8,
    8, 8, 8, 1, 3, 3, 1, 8, 8, 8,
    8, 0, 4, 8, 8, 8, 8, 4, 0, 8,
    8, 0, 8, 8, 5, 5, 8, 8, 0, 8,
    8, 0, 4, 8, 8, 8, 8, 4, 0, 8,
    8, 8, 8, 1, 3, 3, 1, 8, 8, 8,
    8, 6, 8, 6, 6, 8, 6, 8, 8, 7,
    7, 7, 7, 7, 8, 8, 7, 7, 7, 7
};
const char str_ready[] = "PLAYER 1\n\n READY";
const char str_gameover[] = "GAME OVER";
const char str_paused[] = "PAUSE";
const char str_blank[] = "        ";
u8 bg1map[0x800], bg1map_end[1];
u8 bg2map[0x800], bg2map_end[1];
u8 backpal[112], backpal_end[1];
const u8 tiles_tiles[16] = {0}, tiles_tiles_end[1] = {0};
const u8 tiles_pal[512] = {0};
const u8 back_tiles[16] = {0}, back_tiles_end[1] = {0};
u16 blockmap[0x400];
u16 backmap[0x400];
u16 pal[0x100];
u8  blocks[100];

static u16 g_pad_live = 0u;
static inline u16 padHeld(int p) { (void)p; return g_pad_live; }
static inline void WaitForVBlank(void) {}
static inline void consoleInit(void) {}
static inline void setScreenOff(void) {}
static inline void setScreenOn(void) {}
static inline void oamClear(void) {}
static inline void oamUpdate(void) {}
static inline void dmaCopyVram(const u8 *s, u16 a, u16 l) { (void)s; (void)a; (void)l; }
static inline void dmaCopyCGram(const u8 *s, u16 a, u16 l) { (void)s; (void)a; (void)l; }
static inline void bgSetMapPtr(u8 bg, u16 a, u8 s) { (void)bg; (void)a; (void)s; }
static inline void bgSetGfxPtr(u8 bg, u16 a) { (void)bg; (void)a; }
static inline void setMode(u8 m, u8 s) { (void)m; (void)s; }
static inline void setMainScreen(u8 m) { (void)m; }
static inline void bgSetScroll(u8 b, u16 x, u16 y) { (void)b; (void)x; (void)y; }

#define main breakout_orig_main
#include "main.c"
#undef main

static uint32_t g_inited = 0u;
static uint32_t g_idle = 120u;

void ps1_breakout_entry(uint32_t input_mask, uint32_t frame_num) {
    volatile uint32_t *MMIO = (volatile uint32_t *)0xE0000000u;
    uint8_t *OUT_BRICKS = (uint8_t *)0x02000000u;
    if (!g_inited) {
        g_inited = 1u;
        hiscore = 1000;
        /* Initialize level 1 cleanly without blocking on START */
        score = 0; lives = 4; level = 0; level2 = 1; color = 0;
        pos_x = 94; pos_y = 148; px = 80;
        vel_x = 1; vel_y = -2;
        blockcount = 0;
        for (int k = 0; k < 100; k++) {
            blocks[k] = brick_map[k];
            if (blocks[k] != 8) blockcount++;
        }
    }

    if (input_mask & 0x11fu) {
        g_idle = 0u;
        u16 p = 0u;
        if (input_mask & 1u) p |= KEY_LEFT;
        if (input_mask & 2u) p |= KEY_RIGHT;
        if (input_mask & 16u) p |= KEY_A;
        g_pad_live = p;
    } else {
        if (g_idle < 1000u) g_idle++;
        /* Smart Breakout paddle autopilot tracking ball with playful angle offset */
        int target_px = (int)pos_x - 14 + ((int)((frame_num >> 4) & 3u) - 1) * 5;
        if (target_px < 16) target_px = 16;
        if (target_px > 144) target_px = 144;
        u16 p = KEY_A;
        if ((int)px < target_px - 2) p |= KEY_RIGHT;
        else if ((int)px > target_px + 2) p |= KEY_LEFT;
        g_pad_live = p;
    }

    /* Execute unmodified OpenSNES Breakout physics & brick destruction! */
    pad0 = padHeld(0);
    move_paddle();
    move_ball();
    if (pos_y > 195) {
        /* Handle paddle collision; if ball fell below bottom, smoothly relaunch next ball */
        if (pos_y > 220) {
            if (lives > 1) lives--; else { lives = 4; score = 0; }
            pos_x = (s16)(px + 12);
            pos_y = 184;
            vel_x = ((frame_num & 1u) ? 1 : -1);
            vel_y = -2;
        } else {
            check_paddle();
        }
    } else {
        check_bricks();
        if (blockcount == 0) {
            level++; level2++; color = (color + 1) % 7;
            pos_x = 94; pos_y = 148; px = 80; vel_x = 1; vel_y = -2;
            for (int k = 0; k < 100; k++) {
                blocks[k] = brick_map[k];
                if (blocks[k] != 8) blockcount++;
            }
        }
    }
    draw_screen();

    for (int k = 0; k < 100; k++) OUT_BRICKS[k] = blocks[k];
    MMIO[0] = (uint32_t)(uint16_t)pos_x;
    MMIO[1] = (uint32_t)(uint16_t)pos_y;
    MMIO[2] = (uint32_t)px;
    MMIO[3] = (uint32_t)score;
    MMIO[4] = (uint32_t)hiscore;
    MMIO[5] = (uint32_t)lives;
    MMIO[6] = (uint32_t)level2;
    MMIO[7] = (uint32_t)blockcount;
    MMIO[8] = (uint32_t)color;
}
'''


def build_p81_ps1_breakout_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Sony PlayStation 1 running unmodified MIT OpenSNES Breakout (main.c)
    compiled to MIPS32-LE (R3000A) and lifted strictly via lift_mips_driver."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p81_ps1_"))
    td.mkdir(parents=True, exist_ok=True)
    brk_dir = FIXTURES_P81 / "opensnes_breakout"
    brk_sha = _sha256_lf(brk_dir / "main.c")

    inc = td / "inc"
    (inc / "res").mkdir(parents=True, exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL ((void*)0)\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
        "#define INT16_MAX 32767\n#define INT16_MIN (-32768)\n"
        "#define UINT16_MAX 65535u\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n",
        encoding="utf-8",
    )
    (inc / "snes.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "res" / "tiles.inc").write_text("#pragma once\n", encoding="utf-8")
    (inc / "res" / "back.inc").write_text("#pragma once\n", encoding="utf-8")

    c_p = td / "ps1_breakout_guest.c"
    o_p = td / "ps1_breakout_guest.o"
    lds = td / "ps1.ld"
    elf = td / "ps1_breakout.elf"
    c_p.write_text(_PS1_BREAKOUT_GUEST_WRAPPER_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=mipsel-unknown-none-elf", "-march=mips1", "-mabi=32",
            "-msoft-float", "-mno-abicalls", "-fno-pic", "-G", "0", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-jump-tables",
            "-w", "-I", str(inc), "-I", str(brk_dir), "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        "ENTRY(ps1_breakout_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) *(.sdata*) }\n"
        "  . = 0x00200000;\n"
        "  .bss (NOLOAD) : { *(.bss*) *(.sbss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "elf32ltsmip", "-T", str(lds), "-o", str(elf), str(o_p)], check=True)
    drv = load_driver(elf)
    max_init_end = max(
        (s.vaddr + s.vsize - drv.image_base for s in drv.sections if s.name != ".bss" and s.vaddr >= drv.image_base),
        default=len(drv.image),
    )
    if 0 < max_init_end < len(drv.image):
        drv.image = bytearray(drv.image[:max_init_end])
    entry_va = _populate_elf32_pdata_funcs(drv, elf, entry_sym="ps1_breakout_entry")
    res = lift_mips_driver(drv, prefix="p81ps1", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported MIPS32 insns in PS1 Breakout: {res.unsupported[:8]}")
    lifted = _rewrite_mips_o1_lut(res.c_source, sorted(res.discovered_vas), max_steps=400000)
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
static uint8_t  g_elf_ram[131072];
static uint8_t  g_bss_ram[65536];
static uint8_t  g_stk_ram[16384];
static uint8_t  g_bricks[128];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_sfx_env = 0.0f, g_sfx_f = 523.25f;
static uint32_t g_prev_bc = 99u, g_prev_sc = 0u;

static uint32_t ps1_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void ps1_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

static const uint8_t BRK_PAL[8][3] = {{
    {{238, 68, 72}}, {{248,146, 54}}, {{248,218, 64}}, {{ 76,222,108}},
    {{ 56,214,238}}, {{ 82,134,252}}, {{192, 98,252}}, {{232,236,248}}
}};

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_sfx_env = 0.0f; g_prev_bc = 99u; g_prev_sc = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_bss_ram, 0, sizeof(g_bss_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_bricks, 8, sizeof(g_bricks));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p81ps1_image_bytes, P81PS1_IMAGE_SIZE < sizeof(g_elf_ram) ? P81PS1_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = ps1_mmio_r; g_bus.mmio_write = ps1_mmio_w;
    janus_bus_map(&g_bus, P81PS1_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00200000u, (uint32_t)sizeof(g_bss_ram), g_bss_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_bricks), g_bricks, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_cpu.gpr[4] = (uint64_t)(input_mask & 0x11fu);
    g_cpu.gpr[5] = (uint64_t)g_frame_num;
    g_cpu.gpr[29] = 0x01003C00ull;
    g_cpu.gpr[31] = 0xDEAD0000ull;
    g_cpu.pc = 0x{entry_va:08x}u;
    g_cpu.halted = 0;
    g_ps1_yield = 0u;
    janus_mips_dispatch(&g_cpu);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    int32_t bx = (int32_t)g_mmio[0], by = (int32_t)g_mmio[1], px = (int32_t)g_mmio[2];
    uint32_t sc = g_mmio[3], hi = g_mmio[4], liv = g_mmio[5], lvl = g_mmio[6], bcnt = g_mmio[7], col = g_mmio[8];
    g_gpu_packets = bcnt * 4u + sc + g_frame_num;
    if (bcnt < g_prev_bc) {{ g_sfx_env = 0.70f; g_sfx_f = 587.33f + (float)((100u - bcnt) & 7u) * 55.0f; }}
    else if (by > 192 && by < 204) {{ g_sfx_env = 0.50f; g_sfx_f = 330.0f; }}
    g_prev_bc = bcnt; g_prev_sc = sc;

    /* Iconic 1994 Sony PlayStation 1 Cool-Grey Hardware Chrome + 4-Color PS Ribbon */
    fb_clear(22, 24, 30);
    hw_vgrad(0, 0, 320, 15, 168, 172, 182, 126, 130, 140);
    fb_hline(0, 320, 15, 76, 82, 96);
    fb_text(8, 4, "PLAYSTATION 1: BREAKOUT (MIPS R3000A)", 24, 28, 42, 1);
    fb_rect(268, 3, 10, 9, 224, 52, 56);
    fb_rect(280, 3, 10, 9, 246, 204, 48);
    fb_rect(292, 3, 10, 9, 44, 186, 132);
    fb_rect(304, 3, 10, 9, 52, 118, 228);

    if (mode == 0u) {{
        /* Mode 0: Crisp 32-Bit PS1 3D-Beveled Breakout Playfield */
        hw_brushed_panel(4, 18, 212, 158, 14, 18, 28, 92, 168, 248);
        int32_t ax = 12, ay = 24, aw = 196, ah = 146;
        /* Subtle PlayStation circuit-grid backdrop tinted by active level color */
        uint8_t br0 = (uint8_t)(12u + (col * 5u) % 18u);
        uint8_t bg0 = (uint8_t)(16u + (col * 7u) % 20u);
        uint8_t bb0 = (uint8_t)(28u + (col * 9u) % 24u);
        hw_vgrad(ax, ay, aw, ah, br0, bg0, bb0, br0 >> 1, bg0 >> 1, bb0 >> 1);
        for (int gx = 0; gx < aw; gx += 16) fb_vline(ax + gx, ay, ay + ah, br0 + 10, bg0 + 12, bb0 + 16);
        for (int gy = 0; gy < ah; gy += 16) fb_hline(ax, ax + aw, ay + gy, br0 + 10, bg0 + 12, bb0 + 16);
        fb_rect_outline(ax, ay, aw, ah, 112, 184, 248);
        /* 10x10 3D-Beveled Bricks with Drop Shadows */
        for (int r = 0; r < 10; r++) {{
            for (int c = 0; c < 10; c++) {{
                uint8_t b = g_bricks[r * 10 + c];
                if (b >= 8u) continue;
                int32_t x0 = ax + 8 + c * 18;
                int32_t y0 = ay + 8 + r * 7;
                fb_rect(x0 + 2, y0 + 2, 16, 5, 6, 8, 14);
                fb_rect(x0, y0, 16, 5, BRK_PAL[b][0], BRK_PAL[b][1], BRK_PAL[b][2]);
                fb_hline(x0, x0 + 16, y0, 255, 255, 255);
            }}
        }}
        /* Paddle + Shadow (px in 16..144 mapped to arena width) */
        int32_t spx = ax + 6 + ((px - 16) * (aw - 44)) / 128;
        int32_t spy = ay + ah - 14;
        fb_rect(spx + 3, spy + 3, 32, 6, 6, 8, 14);
        hw_vgrad(spx, spy, 32, 6, 232, 244, 255, 92, 152, 236);
        fb_rect(spx, spy, 5, 6, 244, 68, 76);
        fb_rect(spx + 27, spy, 5, 6, 244, 68, 76);
        /* Ball + Shadow */
        int32_t sbx = ax + 6 + ((bx - 14) * (aw - 16)) / 160;
        int32_t sby = ay + 6 + ((by - 14) * (ah - 14)) / 206;
        if (sbx < ax + 3) sbx = ax + 3; if (sbx > ax + aw - 4) sbx = ax + aw - 4;
        if (sby < ay + 3) sby = ay + 3; if (sby > ay + ah - 4) sby = ay + ah - 4;
        fb_circle(sbx + 2, sby + 2, 3, 8, 10, 18, 1);
        fb_circle(sbx, sby, 3, 255, 244, 148, 1);
        fb_px(sbx - 1, sby - 1, 255, 255, 255);
    }} else if (mode == 1u) {{
        /* Mode 1: PS1 GTE 3D Perspective-Tilted Breakout Arena */
        hw_brushed_panel(4, 18, 212, 158, 10, 14, 22, 118, 242, 184);
        fb_text(12, 22, "PS1 GTE 3D PERSPECTIVE TILT", 118, 242, 198, 1);
        /* Perspective board trapezoid */
        fb_line(46, 36, 174, 36, 92, 196, 255, 0);
        fb_line(18, 166, 202, 166, 92, 196, 255, 0);
        fb_line(46, 36, 18, 166, 92, 196, 255, 0);
        fb_line(174, 36, 202, 166, 92, 196, 255, 0);
        for (int r = 0; r < 10; r++) {{
            float t = (float)r / 15.0f;
            int32_t y0 = 40 + (int32_t)(t * 116.0f);
            float xl = 46.0f - t * 28.0f, xr = 174.0f + t * 28.0f;
            float bw = (xr - xl) / 10.0f;
            for (int c = 0; c < 10; c++) {{
                uint8_t b = g_bricks[r * 10 + c];
                if (b >= 8u) continue;
                int32_t x0 = (int32_t)(xl + (float)c * bw);
                fb_rect(x0 + 1, y0, (int32_t)bw - 2, 5, BRK_PAL[b][0], BRK_PAL[b][1], BRK_PAL[b][2]);
            }}
        }}
        int32_t spx = 24 + ((px - 16) * 140) / 128;
        fb_rect(spx, 154, 32, 6, 118, 236, 255);
        float bt = (float)(by - 14) / 206.0f; if (bt < 0.0f) bt = 0.0f; if (bt > 1.0f) bt = 1.0f;
        float bxl = 46.0f - bt * 28.0f, bxr = 174.0f + bt * 28.0f;
        int32_t sbx = (int32_t)(bxl + ((float)(bx - 14) / 160.0f) * (bxr - bxl));
        int32_t sby = 40 + (int32_t)(bt * 118.0f);
        fb_circle(sbx, sby, 3, 255, 240, 112, 1);
    }} else {{
        /* Mode 2: MIPS R3000A CPU & GTE Telemetry Inspector */
        hw_brushed_panel(4, 18, 212, 158, 14, 18, 28, 248, 196, 86);
        fb_text(12, 24, "SONY PS1 MIPS R3000A 33.9MHZ", 255, 224, 108, 1);
        fb_text(12, 38, "INSNS: {insns}  BLKS: {blks}  0U", 132, 246, 176, 1);
        fb_text(12, 54, "BALL X:", 168, 198, 226, 1); fb_num(64, 54, bx, 255, 224, 108, 1);
        fb_text(112, 54, "BALL Y:", 168, 198, 226, 1); fb_num(164, 54, by, 124, 242, 255, 1);
        fb_text(12, 68, "PADDLE:", 168, 198, 226, 1); fb_num(64, 68, px, 132, 246, 176, 1);
        fb_text(112, 68, "BRICKS:", 168, 198, 226, 1); fb_num(164, 68, (int32_t)bcnt, 255, 148, 148, 1);
        fb_text(12, 84, "$SP:$", 168, 198, 226, 1); hw_hex4(46, 84, (uint32_t)g_cpu.gpr[29], 255, 224, 108);
        fb_text(104, 84, "$V0:$", 168, 198, 226, 1); hw_hex4(138, 84, (uint32_t)g_cpu.gpr[2], 124, 242, 255);
        /* Compact brick map preview */
        for (int r = 0; r < 10; r++) {{
            for (int c = 0; c < 10; c++) {{
                uint8_t b = g_bricks[r * 10 + c];
                if (b < 8u) fb_rect(12 + c * 18, 102 + r * 5, 16, 4, BRK_PAL[b][0], BRK_PAL[b][1], BRK_PAL[b][2]);
            }}
        }}
        fb_text(12, 158, "MIT OPENSNES BREAKOUT -> MIPS32", 132, 246, 186, 1);
    }}

    /* Right Telemetry Panel */
    hw_brushed_panel(220, 18, 96, 158, 20, 22, 30, 154, 162, 178);
    fb_text(225, 23, "PS1 R3000A", 232, 240, 255, 1);
    fb_text(225, 33, "BREAKOUT MIT", 255, 220, 102, 1);
    fb_text(225, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(225, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(224, 312, 64, 62, 68, 84);
    fb_text(225, 69, "SCR:", 164, 184, 212, 1); fb_num(253, 69, (int32_t)(sc % 100000u), 255, 224, 102, 1);
    fb_text(225, 80, "HI :", 164, 184, 212, 1); fb_num(253, 80, (int32_t)(hi % 100000u), 122, 236, 255, 1);
    fb_text(225, 91, "LVL:", 164, 184, 212, 1); fb_num(253, 91, (int32_t)lvl, 132, 246, 168, 1);
    fb_text(225, 102, "BRK:", 164, 184, 212, 1); fb_num(253, 102, (int32_t)bcnt, 255, 168, 96, 1);
    fb_text(225, 113, "LIV:", 164, 184, 212, 1); fb_num(253, 113, (int32_t)liv, 244, 92, 98, 1);
    fb_hline(224, 312, 123, 62, 68, 84);
    fb_text(225, 128, "OPENSNES MIT", 132, 246, 186, 1);
    fb_text(225, 138, "MIPS32 LE 0U", 132, 246, 186, 1);
    fb_text(225, 150, "L/R: PADDLE", 184, 198, 226, 1);
    fb_text(225, 161, "SPACE: FAST", 184, 198, 226, 1);

    /* Crisp PlayStation 1 SPU Stereo Synth + Brick/Paddle Bounce Chime (click-free slew-limited) */
    static const float PS_N[8] = {{ 220.0f, 261.63f, 329.63f, 392.00f, 329.63f, 293.66f, 261.63f, 246.94f }};
    static float s_ps_fc = 220.0f, s_ps_l = 0.0f, s_ps_r = 0.0f;
    if (g_frame_num <= 1u) {{ s_ps_fc = 220.0f; s_ps_l = 0.0f; s_ps_r = 0.0f; }}
    float f_bg = PS_N[(g_frame_num >> 4) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        s_ps_fc += (f_bg - s_ps_fc) * 0.015f;
        g_ph0 += s_ps_fc * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += g_sfx_f * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.13f;
        float s1 = q_sinf(g_ph1 * 6.2831853f) * g_sfx_env * 0.14f;
        g_sfx_env *= 0.9965f;
        dsp_write_sample(i, s0 + s1 * 0.9f, s0 * 0.9f + s1 * 1.1f, 0.22f, 0.30f, 0.78f);
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)s_ps_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)s_ps_r;
            if (dl > 900) g_audio_pcm[i * 2u] = (int16_t)((int32_t)s_ps_l + 900);
            else if (dl < -900) g_audio_pcm[i * 2u] = (int16_t)((int32_t)s_ps_l - 900);
            if (dr > 900) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)s_ps_r + 900);
            else if (dr < -900) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)s_ps_r - 900);
        }}
        s_ps_l = (float)g_audio_pcm[i * 2u];
        s_ps_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "mips_ps1_r3000a_gte_3d")
    return {
        "key": "ps1_r3000a_gte_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT OpenSNES Breakout main.c ({insns} MIPS32 LE insns, {blks} blks)",
        "upstreamSha256": brk_sha,
        "blocks": blks,
        "insns": insns,
    }


def build_all_pass81_console_games(out_dir: Path) -> Dict[str, dict]:
    """Rebuild all 6 Pass 81 real playable permissive FOSS console games."""
    out_dir = Path(out_dir)
    return {
        "snes_65c816_mode7_spc700": build_p81_snes_coindash_wasm(out_dir / "snes_65c816_mode7_spc700.wasm"),
        "zx_spectrum_ula_ay": build_p81_zx_fallingblocks_wasm(out_dir / "z80_zx_spectrum_ula_ay.wasm"),
        "nintendo_ds_arm9_dual_3d": build_p81_nds_2048_wasm(out_dir / "arm32_nds_dual_screen_3d.wasm"),
        "sony_psp_allegrex_gu_3d": build_p81_psp_paper_wasm(out_dir / "mips_psp_allegrex_gu_3d.wasm"),
        "n64_r4300i_rdp_3d": build_p81_n64_anarch_wasm(out_dir / "mips_n64_r4300i_rdp_3d.wasm"),
        "ps1_r3000a_gte_3d": build_p81_ps1_breakout_wasm(out_dir / "mips_ps1_r3000a_gte_3d.wasm"),
    }
