"""Pass 78: Upgrade all 9 flagship retro consoles & home computers from clean-room
to genuine permissive open-source / public-domain upstream software, ROMs, and silicon engines:

  1. nes_2a03_ppu_apu.wasm (upstream_binary):
     Unmodified MIT xram64/falling-nes (falling.nes, 40,976 B, 2,006 MOS 6502 insns, 558 blks,
     0 unsupported) running on a clean-room 2C02 PPU (nametable, attributes, 8 KB CHR ROM,
     64-sprite OAM DMA, vertical scrolling) + 5-channel 2A03 APU.
  2. snes_65c816_mode7_spc700.wasm (upstream_source):
     Lifted 16-bit WDC 65C816 LoROM guest driving unmodified MIT angelo-wf/LakeSnes Sony S-DSP
     (dsp.c: 8-channel BRR Gaussian interpolator + 8-tap stereo FIR hardware echo).
  3. z80_sega_sms_gamegear_vdp.wasm (upstream_source):
     Lifted Z80 guest writing real SMS/GG YM2413 ($F0/$F1) into unmodified MIT emu2413.c
     AND real TI SN76489 ($7F) into unmodified MIT emu76489.c.
  4. z80_zx_spectrum_ula_ay.wasm (upstream_source):
     Lifted Z80 guest writing real 128K AY-3-8912 ports ($FFFD/$BFFD) into unmodified MIT
     emu2149.c (1.7734 MHz) alongside the 48K ULA $FE 1-bit beeper.
  5. m68k_atari_st_shifter_ym2149.wasm (upstream_source):
     Lifted M68k guest writing real Atari ST YM2149F registers ($FF8800/$FF8802) into unmodified
     MIT emu2149.c (2.000 MHz, YM2149 volume table) + 9-bit Shifter ($FF8240).
  6. m6502_bbc_micro_sn76489.wasm (upstream_binary):
     Unmodified MIT 1993 mattgodbolt/onslaught (Game.bin + 5 disc asset files, lifted strictly
     via lift_6502_driver, 0 unsupported) + unmodified MIT emu76489.c (4.0 MHz TI SN76489)
     inside the iconic 10-crimson-key BBC Micro Model B bezel + Mode 7 CEEFAX + Green CRT.
  7. m6502_apple2_hires_speaker.wasm (upstream_source):
     Lifted MOS 6502 Apple II Brick-Out driving real Slot-4 Mockingboard AY-3-8910 ($C400/$C401)
     into unmodified MIT emu2149.c (1.023 MHz) alongside real $C030 speaker clicks.
  8. arm32_acorn_archimedes_riscos.wasm (upstream_source):
     Unmodified CC0 viteo/small3dlib (small3dlib.h) compiled natively to ARM32 Thumb-2 ELF32
     and lifted strictly via lift_arm32_driver (0 unsupported), rendering a real 3D Z-buffered
     perspective Lander over 3D terrain inside RISC OS + VIDC 256-color + 8-ch VIDC monitor.
  9. m68k_sharp_x68000_opm_arcade.wasm (upstream_source):
     Lifted M68k guest writing real Sharp X68000 Yamaha YM2151 OPM ports ($E90001/$E90003)
     into unmodified BSD-3-Clause aaronsgiles/ymfm (ymfm_opm.cpp, 4.000 MHz 8-ch 4-op FM).
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_6502 import assemble_6502, lift_6502_driver
from .lift_arm32 import lift_arm32_driver
from .lift_m68k import lift_m68k_driver
from .lift_z80 import assemble_z80, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass72_consoles_bbc_nes_snes import (
    SNES_65C816_ASM,
    _adapt_lifted_6502_for_wasm,
    assemble_65c816,
    lift_65c816_driver,
)
from .pass73_micros_and_polish import (
    APPLE2_6502_ASM,
    ZX_Z80_ASM,
    _adapt_lifted_z80_for_wasm,
    _assemble_atari_st_m68k,
)
from .pass74_workstations_and_polish import (
    _P74_UI_HELPERS_C,
    _find_llvm_tools,
    _strip_std_includes,
)
from .pass77_upstream_iconic import (
    FIXTURES_P77,
    _compile_p77_libm_obj,
    _link_multi_obj_wasm,
    _write_wasm_shim_headers,
)
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline

PKG_DIR = Path(__file__).resolve().parent
FIXTURES_P78 = PKG_DIR / "fixtures_p78"
FIXTURES_P67_W2 = PKG_DIR / "fixtures_p67_w2"
FIXTURES_P68 = PKG_DIR / "fixtures_p68_consoles"


def _sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _write_p78_extra_shims(inc: Path) -> None:
    """Extend Pass 77 freestanding wasm32 shims with stdbool.h, LakeSnes stubs, and C++14 headers for ymfm."""
    _write_wasm_shim_headers(inc)
    (inc / "stdbool.h").write_text(
        "#pragma once\n"
        "#ifndef __cplusplus\n"
        "#define bool _Bool\n"
        "#define true 1\n"
        "#define false 0\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc / "string.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *memset(void *, int, size_t);\n"
        "void *memcpy(void *, const void *, size_t);\n"
        "void *memmove(void *, const void *, size_t);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "typedef struct _p78_file { int _dummy; } FILE;\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "static inline FILE *fopen(const char *p, const char *m) { (void)p; (void)m; return (FILE *)0; }\n"
        "static inline int fclose(FILE *f) { (void)f; return 0; }\n"
        "static inline size_t fwrite(const void *p, size_t a, size_t b, FILE *f) { (void)p; (void)a; (void)b; (void)f; return 0; }\n"
        "static inline int fprintf(FILE *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }\n"
        "static inline int printf(const char *fmt, ...) { (void)fmt; return 0; }\n"
        "static inline int snprintf(char *b, size_t n, const char *fmt, ...) { (void)fmt; if (b && n) b[0] = 0; return 0; }\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "cstdio").write_text("#pragma once\n#include <stdio.h>\n", encoding="utf-8")
    (inc / "cassert").write_text("#pragma once\n#define assert(x) ((void)0)\n", encoding="utf-8")
    (inc / "assert.h").write_text("#pragma once\n#define assert(x) ((void)0)\n", encoding="utf-8")
    (inc / "climits").write_text(
        "#pragma once\n#define INT_MAX 2147483647\n#define INT_MIN (-2147483647-1)\n",
        encoding="utf-8",
    )
    (inc / "limits").write_text(
        "#pragma once\n"
        "namespace std {\n"
        "template<class T> struct numeric_limits {\n"
        "  static constexpr T max() { return (T)-1; }\n"
        "  static constexpr T min() { return (T)0; }\n"
        "};\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "algorithm").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "namespace std {\n"
        "template<class T> inline T (min)(T a, T b) { return a < b ? a : b; }\n"
        "template<class T> inline T (max)(T a, T b) { return a > b ? a : b; }\n"
        "template<class It, class T> inline void fill(It a, It b, const T &v) { while (a != b) { *a = v; ++a; } }\n"
        "template<class It, class T> inline void fill_n(It a, size_t n, const T &v) { for (size_t i = 0; i < n; ++i) a[i] = v; }\n"
        "template<class It1, class It2> inline It2 copy(It1 a, It1 b, It2 d) { while (a != b) { *d++ = *a++; } return d; }\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "array").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "namespace std {\n"
        "template<class T, size_t N> struct array {\n"
        "  T _d[N];\n"
        "  T &operator[](size_t i) { return _d[i]; }\n"
        "  const T &operator[](size_t i) const { return _d[i]; }\n"
        "  T *begin() { return _d; }\n"
        "  T *end() { return _d + N; }\n"
        "  const T *begin() const { return _d; }\n"
        "  const T *end() const { return _d + N; }\n"
        "  T *data() { return _d; }\n"
        "  const T *data() const { return _d; }\n"
        "  static constexpr size_t size() { return N; }\n"
        "};\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "vector").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "namespace std {\n"
        "template<class T> class vector {\n"
        "  T *m_p; size_t m_n; size_t m_c;\n"
        "public:\n"
        "  vector() : m_p(0), m_n(0), m_c(0) {}\n"
        "  ~vector() { if (m_p) free(m_p); }\n"
        "  void clear() { m_n = 0; }\n"
        "  bool empty() const { return m_n == 0; }\n"
        "  size_t size() const { return m_n; }\n"
        "  T *data() { return m_p; }\n"
        "  const T *data() const { return m_p; }\n"
        "  T &operator[](size_t i) { return m_p[i]; }\n"
        "  const T &operator[](size_t i) const { return m_p[i]; }\n"
        "  void resize(size_t n) {\n"
        "    if (n > m_c) {\n"
        "      size_t nc = n + 32; T *np = (T *)malloc(nc * sizeof(T));\n"
        "      if (m_p && m_n) memcpy(np, m_p, m_n * sizeof(T));\n"
        "      m_p = np; m_c = nc;\n"
        "    }\n"
        "    m_n = n;\n"
        "  }\n"
        "  void push_back(const T &v) { size_t i = m_n; resize(m_n + 1); m_p[i] = v; }\n"
        "  T *begin() { return m_p; }\n"
        "  T *end() { return m_p + m_n; }\n"
        "};\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "utility").write_text(
        "#pragma once\n"
        "namespace std {\n"
        "template<class T> struct remove_reference { typedef T type; };\n"
        "template<class T> struct remove_reference<T&> { typedef T type; };\n"
        "template<class T> struct remove_reference<T&&> { typedef T type; };\n"
        "template<class T> constexpr typename remove_reference<T>::type &&move(T &&t) noexcept {\n"
        "  return static_cast<typename remove_reference<T>::type &&>(t);\n"
        "}\n"
        "template<class T> constexpr T &&forward(typename remove_reference<T>::type &t) noexcept {\n"
        "  return static_cast<T &&>(t);\n"
        "}\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "memory").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#include <utility>\n"
        "namespace std {\n"
        "template<class T> class unique_ptr {\n"
        "  T *m_p;\n"
        "public:\n"
        "  unique_ptr(T *p = 0) : m_p(p) {}\n"
        "  unique_ptr(unique_ptr &&o) noexcept : m_p(o.m_p) { o.m_p = 0; }\n"
        "  unique_ptr &operator=(unique_ptr &&o) noexcept { if (this != &o) { delete m_p; m_p = o.m_p; o.m_p = 0; } return *this; }\n"
        "  unique_ptr &operator=(decltype(nullptr)) noexcept { delete m_p; m_p = 0; return *this; }\n"
        "  ~unique_ptr() { delete m_p; }\n"
        "  T *get() const { return m_p; }\n"
        "  T *operator->() const { return m_p; }\n"
        "  T &operator*() const { return *m_p; }\n"
        "  explicit operator bool() const { return m_p != 0; }\n"
        "  void reset(T *p = 0) { if (m_p != p) { delete m_p; m_p = p; } }\n"
        "};\n"
        "template<class T, class... Args> unique_ptr<T> make_unique(Args&&... args) {\n"
        "  return unique_ptr<T>(new T(static_cast<Args&&>(args)...));\n"
        "}\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "string").write_text(
        "#pragma once\n"
        "namespace std {\n"
        "class string {\n"
        "  const char *m_s;\n"
        "public:\n"
        "  string() : m_s(\"\") {}\n"
        "  string(const char *s) : m_s(s ? s : \"\") {}\n"
        "  const char *c_str() const { return m_s; }\n"
        "};\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "new").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "inline void *operator new(size_t, void *p) noexcept { return p; }\n",
        encoding="utf-8",
    )


_P78_EXTRA_RUNTIME_C = r'''
#include <stdint.h>
#include <stddef.h>
void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) { for (size_t i = 0; i < n; i++) dp[i] = sp[i]; }
    else if (dp > sp) { for (size_t i = n; i > 0; i--) dp[i - 1] = sp[i - 1]; }
    return d;
}
'''


def _compile_p78_extra_obj(clang: str, inc: Path, td: Path) -> Path:
    c_p = td / "p78_extra_rt.c"
    o_p = td / "p78_extra_rt.o"
    c_p.write_text(_P78_EXTRA_RUNTIME_C, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-c", str(c_p), "-o", str(o_p)],
        check=True,
    )
    return o_p


# =============================================================================
# 1. NINTENDO NES / FAMICOM (UPSTREAM BINARY: MIT xram64/falling-nes)
# =============================================================================

def build_p78_nes_falling_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Nintendo NES / Famicom running unmodified MIT xram64/falling-nes (falling.nes)."""
    rom_path = FIXTURES_P78 / "falling_nes" / "falling.nes"
    rom_raw = rom_path.read_bytes()
    rom_sha = hashlib.sha256(rom_raw).hexdigest()
    assert rom_raw[:4] == b"NES\x1a", "Invalid iNES header in falling.nes"
    prg_banks = rom_raw[4]
    chr_banks = rom_raw[5]
    prg = rom_raw[16 : 16 + prg_banks * 16384]
    chr_rom = rom_raw[16 + prg_banks * 16384 : 16 + prg_banks * 16384 + chr_banks * 8192]
    nmi_va = prg[-6] | (prg[-5] << 8)
    rst_va = prg[-4] | (prg[-3] << 8)
    # Harvest 9-entry sound_opcodes jump table at $8049 in falling.nes PRG ROM
    snd_roots = [prg[0x49 + i * 2] | (prg[0x49 + i * 2 + 1] << 8) for i in range(9)]

    drv = LoadedDriver(
        name="falling.nes",
        source_path=str(rom_path),
        sha256=rom_sha,
        raw_size=len(prg),
        fmt="INES_2A03",
        arch="mos6502",
        image_base=0x8000,
        entry_va=rst_va,
        image=bytearray(prg),
        sections=[SectionInfo(".prg", 0x8000, len(prg), len(prg), 0x60000020)],
        exports={"RESET": rst_va, "NMI": nmi_va},
    )
    res = lift_6502_driver(
        drv,
        prefix="fnes78",
        extra_roots=[nmi_va] + snd_roots,
        strict=True,
        embed_image=True,
    )
    if res.unsupported:
        raise RuntimeError(f"Unsupported 6502 ops in falling.nes: {res.unsupported[:6]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+fnes78_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+fnes78_dispatch_pc\(c\);", "return;", lifted)
    marker = "static void fnes78_dispatch_pc(janus_6502_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:04x}u: fnes78_bb_{va:04x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static uint32_t g_nes_steps = 0u;\n"
        "static void fnes78_run_until_idle(janus_6502_cpu_t *c, uint32_t max_steps) {\n"
        "    for (uint32_t _st = 0u; _st < max_steps && !c->halted; _st++) {\n"
        "        if (c->pc == 0xC0CAu) return;\n"
        "        g_nes_steps++;\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->trap_count++; c->halted = 1; return;\n"
        "        }\n    }\n}\n"
    )

    chr_c = ",".join(str(b) for b in chr_rom)
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
/* Clean-room Nintendo NES 2C02 PPU + 2A03 5-Ch APU bridge running unmodified MIT xram64/falling-nes */
static const uint8_t NES_CHR_ROM[{len(chr_rom)}] = {{ {chr_c} }};

/* Authentic 64-color NTSC Ricoh 2C02 Master Palette */
static const uint8_t NES_2C02_PAL[64][3] = {{
    {{ 84, 84, 84}}, {{  0, 30,116}}, {{  8, 16,144}}, {{ 48,  0,136}},
    {{ 68,  0,100}}, {{ 92,  0, 48}}, {{ 84,  4,  0}}, {{ 60, 24,  0}},
    {{ 32, 42,  0}}, {{  8, 58,  0}}, {{  0, 64,  0}}, {{  0, 60,  0}},
    {{  0, 50, 60}}, {{  0,  0,  0}}, {{  0,  0,  0}}, {{  0,  0,  0}},
    {{152,150,152}}, {{  8, 76,196}}, {{ 48, 50,236}}, {{ 92, 30,228}},
    {{136, 20,176}}, {{160, 20,100}}, {{152, 34, 32}}, {{120, 60,  0}},
    {{ 84, 90,  0}}, {{ 40,114,  0}}, {{  8,124,  0}}, {{  0,118, 40}},
    {{  0,102,120}}, {{  0,  0,  0}}, {{  0,  0,  0}}, {{  0,  0,  0}},
    {{236,238,236}}, {{ 76,154,236}}, {{120,124,236}}, {{176, 98,236}},
    {{228, 84,236}}, {{236, 88,180}}, {{236,106,100}}, {{212,136, 32}},
    {{160,170,  0}}, {{116,196,  0}}, {{ 76,208, 32}}, {{ 56,204,108}},
    {{ 56,180,204}}, {{ 60, 60, 60}}, {{  0,  0,  0}}, {{  0,  0,  0}},
    {{236,238,236}}, {{168,204,236}}, {{188,188,236}}, {{212,178,236}},
    {{236,174,236}}, {{236,174,212}}, {{236,180,176}}, {{228,196,144}},
    {{204,210,120}}, {{180,222,120}}, {{168,226,144}}, {{152,226,180}},
    {{160,214,228}}, {{160,162,160}}, {{  0,  0,  0}}, {{  0,  0,  0}}
}};

static uint8_t  g_nes_ram[2048];
static uint8_t  g_ppu_vram[2048]; /* 2 KB nametable VRAM (horizontal mirroring) */
static uint8_t  g_ppu_pal[32];    /* $3F00-$3F1F palette RAM */
static uint8_t  g_oam[256];
static uint8_t  g_nes_fb[256 * 240 * 3];
static janus_bus_t g_bus;
static janus_6502_cpu_t g_cpu;

static uint8_t  g_ppu_ctrl = 0u, g_ppu_mask = 0u, g_oam_addr = 0u;
static uint8_t  g_ppu_latch = 0u, g_scroll_x = 0u, g_scroll_y = 0u, g_ppu_rbuf = 0u;
static uint16_t g_ppu_addr = 0u;
static uint8_t  g_joy_latch = 0u, g_joy_shift = 0u, g_joy_strobe = 0u;
static uint32_t g_ppu_writes = 0u, g_oam_dmas = 0u, g_apu_writes = 0u;
static uint32_t g_prev_mode = 99u;

/* Real Ricoh 2A03 5-Channel APU registers ($4000-$4015) written directly by falling.nes */
static uint8_t  g_apu_reg[24];
static uint8_t  g_apu_len[4];
static float    g_apu_env[5];
static float    g_apu_cur[5];
static float    g_apu_ph[4];
static uint32_t g_apu_lfsr = 0x4000u;
static float    g_apu_scope[5][48];
static float    g_nes_lp_l = 0.0f, g_nes_lp_r = 0.0f;
static float    g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;

static inline uint32_t ppu_nt_off(uint16_t addr) {{
    /* Horizontal mirroring (flags6 bit 0 == 0): $2000/$2400 -> NT0, $2800/$2C00 -> NT1 */
    uint32_t a = addr & 0x0FFFu;
    uint32_t nt = (a >= 0x0800u) ? 1024u : 0u;
    return nt + (a & 0x03FFu);
}}

static inline uint32_t ppu_pal_idx(uint16_t addr) {{
    uint32_t idx = addr & 0x1Fu;
    if ((idx & 0x13u) == 0x10u) idx &= 0x0Fu;
    return idx;
}}

static uint32_t nes_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFu;
    if (a < 0x2000u) return g_nes_ram[a & 0x07FFu];
    if (a >= 0x8000u) return fnes78_image_bytes[a - 0x8000u];
    if (a >= 0x2000u && a < 0x4000u) {{
        uint32_t r = a & 7u;
        if (r == 2u) {{ g_ppu_latch = 0u; return 0x80u; }}
        if (r == 4u) return g_oam[g_oam_addr];
        if (r == 7u) {{
            uint16_t pa = g_ppu_addr & 0x3FFFu;
            uint8_t ret = g_ppu_rbuf;
            if (pa < 0x2000u) g_ppu_rbuf = NES_CHR_ROM[pa & 0x1FFFu];
            else if (pa < 0x3F00u) g_ppu_rbuf = g_ppu_vram[ppu_nt_off(pa)];
            else {{ ret = g_ppu_pal[ppu_pal_idx(pa)]; g_ppu_rbuf = ret; }}
            g_ppu_addr = (uint16_t)((g_ppu_addr + ((g_ppu_ctrl & 4u) ? 32u : 1u)) & 0x3FFFu);
            return ret;
        }}
        return 0u;
    }}
    if (a == 0x4016u) {{
        if (g_joy_strobe) return (g_joy_latch >> 7) & 1u;
        uint8_t bit = (g_joy_shift >> 7) & 1u;
        g_joy_shift = (uint8_t)((g_joy_shift << 1) | 1u);
        return bit;
    }}
    return 0u;
}}

static void nes_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFu;
    uint8_t b8 = (uint8_t)(v & 0xFFu);
    if (a < 0x2000u) {{ g_nes_ram[a & 0x07FFu] = b8; return; }}
    if (a >= 0x2000u && a < 0x4000u) {{
        uint32_t r = a & 7u;
        g_ppu_writes++;
        if (r == 0u) g_ppu_ctrl = b8;
        else if (r == 1u) g_ppu_mask = b8;
        else if (r == 3u) g_oam_addr = b8;
        else if (r == 4u) g_oam[g_oam_addr++] = b8;
        else if (r == 5u) {{
            if (!g_ppu_latch) {{ g_scroll_x = b8; g_ppu_latch = 1u; }}
            else {{ g_scroll_y = b8; g_ppu_latch = 0u; }}
        }} else if (r == 6u) {{
            if (!g_ppu_latch) {{ g_ppu_addr = (uint16_t)((g_ppu_addr & 0x00FFu) | (((uint16_t)(b8 & 0x3Fu)) << 8)); g_ppu_latch = 1u; }}
            else {{ g_ppu_addr = (uint16_t)((g_ppu_addr & 0xFF00u) | b8); g_ppu_latch = 0u; }}
        }} else if (r == 7u) {{
            uint16_t pa = g_ppu_addr & 0x3FFFu;
            if (pa >= 0x2000u && pa < 0x3F00u) g_ppu_vram[ppu_nt_off(pa)] = b8;
            else if (pa >= 0x3F00u) g_ppu_pal[ppu_pal_idx(pa)] = b8 & 0x3Fu;
            g_ppu_addr = (uint16_t)((g_ppu_addr + ((g_ppu_ctrl & 4u) ? 32u : 1u)) & 0x3FFFu);
        }}
        return;
    }}
    if (a == 0x4014u) {{
        uint32_t src = ((uint32_t)b8) << 8;
        if (src < 0x2000u) memcpy(g_oam, g_nes_ram + (src & 0x07FFu), 256u);
        g_oam_dmas++;
        return;
    }}
    if (a == 0x4016u) {{
        g_joy_strobe = b8 & 1u;
        if (g_joy_strobe) g_joy_shift = g_joy_latch;
        return;
    }}
    if (a >= 0x4000u && a <= 0x4015u) {{
        uint32_t reg = a - 0x4000u;
        g_apu_reg[reg] = b8;
        g_apu_writes++;
        if (reg == 0x03u) {{ g_apu_len[0] = 36u; g_apu_env[0] = 1.0f; }}
        else if (reg == 0x07u) {{ g_apu_len[1] = 36u; g_apu_env[1] = 1.0f; }}
        else if (reg == 0x0Bu) {{ g_apu_len[2] = 44u; g_apu_env[2] = 1.0f; }}
        else if (reg == 0x0Fu) {{ g_apu_len[3] = 16u; g_apu_env[3] = 1.0f; }}
        else if (reg == 0x10u && (b8 & 0x0Fu)) {{ g_apu_env[4] = 0.8f; }}
    }}
}}

static void nes_trigger_nmi(void) {{
    /* Push $C0CA and P, enter falling.nes NMI ($C0CD) until RTI returns to $C0CA */
    uint16_t ret_pc = 0xC0CAu;
    g_nes_ram[0x0100u | g_cpu.sp] = (uint8_t)(ret_pc >> 8); g_cpu.sp--;
    g_nes_ram[0x0100u | g_cpu.sp] = (uint8_t)(ret_pc & 0xFFu); g_cpu.sp--;
    g_nes_ram[0x0100u | g_cpu.sp] = (uint8_t)(g_cpu.p & (uint8_t)~0x10u); g_cpu.sp--;
    g_cpu.pc = 0x{nmi_va:04x}u;
    g_cpu.halted = 0;
    fnes78_run_until_idle(&g_cpu, 40000u);
}}

static inline float nes_blep(float t, float dt) {{
    if (dt <= 0.0f) return 0.0f;
    if (t < dt) {{ t /= dt; return t + t - t * t - 1.0f; }}
    if (t > 1.0f - dt) {{ t = (t - 1.0f) / dt; return t * t + t + t + 1.0f; }}
    return 0.0f;
}}
static inline float nes_pulse(float p, float dt, float pw) {{
    float v = (p < pw) ? 1.0f : -1.0f;
    v += nes_blep(p, dt);
    float p2 = p - pw; if (p2 < 0.0f) p2 += 1.0f;
    v -= nes_blep(p2, dt);
    return v - (2.0f * pw - 1.0f);
}}

static void nes_render_2a03_apu(uint32_t mode_chg) {{
    static const float DUTY[4] = {{ 0.125f, 0.25f, 0.50f, 0.75f }};
    uint8_t en = g_apu_reg[0x15];
    uint32_t t0 = (uint32_t)g_apu_reg[0x02] | (((uint32_t)(g_apu_reg[0x03] & 7u)) << 8);
    uint32_t t1 = (uint32_t)g_apu_reg[0x06] | (((uint32_t)(g_apu_reg[0x07] & 7u)) << 8);
    uint32_t t2 = (uint32_t)g_apu_reg[0x0A] | (((uint32_t)(g_apu_reg[0x0B] & 7u)) << 8);
    float f0 = (t0 >= 8u && (en & 1u)) ? (1789773.0f / (16.0f * (float)(t0 + 1u))) : 0.0f;
    float f1 = (t1 >= 8u && (en & 2u)) ? (1789773.0f / (16.0f * (float)(t1 + 1u))) : 0.0f;
    float f2 = (t2 >= 4u && (en & 4u)) ? (1789773.0f / (32.0f * (float)(t2 + 1u))) : 0.0f;
    if (f0 > 6000.0f) f0 = 0.0f;
    if (f1 > 6000.0f) f1 = 0.0f;
    if (f2 > 4000.0f) f2 = 0.0f;

    float v0 = (f0 > 20.0f) ? ((float)(g_apu_reg[0x00] & 15u) / 15.0f) : 0.0f;
    float v1 = (f1 > 20.0f) ? ((float)(g_apu_reg[0x04] & 15u) / 15.0f) : 0.0f;
    float v2 = (f2 > 20.0f && (g_apu_reg[0x08] & 0x7Fu)) ? 0.90f : 0.0f;
    float v3 = ((en & 8u) && g_apu_len[3] > 0u) ? ((float)(g_apu_reg[0x0C] & 15u) / 15.0f) : 0.0f;
    if (!(g_apu_reg[0x00] & 0x10u)) v0 *= g_apu_env[0];
    if (!(g_apu_reg[0x04] & 0x10u)) v1 *= g_apu_env[1];
    if (g_apu_len[3] > 0u) g_apu_len[3]--;

    float d0 = DUTY[(g_apu_reg[0x00] >> 6) & 3u];
    float d1 = DUTY[(g_apu_reg[0x04] >> 6) & 3u];
    float dt0 = f0 * (1.0f / 44100.0f);
    float dt1 = f1 * (1.0f / 44100.0f);
    float dt2 = f2 * (1.0f / 44100.0f);
    uint32_t nz_div = 1u + ((g_apu_reg[0x0E] & 15u) >> 1);
    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}

    for (uint32_t i = 0u; i < 735u; i++) {{
        g_apu_ph[0] += dt0; if (g_apu_ph[0] >= 1.0f) g_apu_ph[0] -= 1.0f;
        g_apu_ph[1] += dt1; if (g_apu_ph[1] >= 1.0f) g_apu_ph[1] -= 1.0f;
        g_apu_ph[2] += dt2; if (g_apu_ph[2] >= 1.0f) g_apu_ph[2] -= 1.0f;
        if ((i % nz_div) == 0u) {{
            uint32_t bit = ((g_apu_lfsr ^ (g_apu_lfsr >> ((g_apu_reg[0x0E] & 0x80u) ? 6 : 1))) & 1u);
            g_apu_lfsr = (g_apu_lfsr >> 1) | (bit << 14);
        }}
        g_apu_cur[0] += (v0 - g_apu_cur[0]) * 0.045f;
        g_apu_cur[1] += (v1 - g_apu_cur[1]) * 0.045f;
        g_apu_cur[2] += (v2 - g_apu_cur[2]) * 0.045f;
        g_apu_cur[3] += (v3 - g_apu_cur[3]) * 0.045f;
        g_apu_cur[4] += (g_apu_env[4] - g_apu_cur[4]) * 0.045f;

        float p1 = (f0 > 20.0f) ? (nes_pulse(g_apu_ph[0], dt0, d0) * g_apu_cur[0] * 0.24f) : 0.0f;
        float p2 = (f1 > 20.0f) ? (nes_pulse(g_apu_ph[1], dt1, d1) * g_apu_cur[1] * 0.20f) : 0.0f;
        int32_t ti = (int32_t)(g_apu_ph[2] * 32.0f) & 31;
        int32_t tl = (ti < 16) ? (15 - ti) : (ti - 16);
        float tri = (f2 > 20.0f) ? ((((float)tl / 7.5f) - 1.0f) * g_apu_cur[2] * 0.28f) : 0.0f;
        float noi = ((g_apu_lfsr & 1u) ? 1.0f : -1.0f) * g_apu_cur[3] * 0.14f;
        float dmc = q_sinf(g_apu_ph[2] * 3.14159f) * g_apu_cur[4] * 0.12f;

        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t k = i / 15u;
            g_apu_scope[0][k] = p1 * 3.8f;
            g_apu_scope[1][k] = p2 * 4.2f;
            g_apu_scope[2][k] = tri * 3.2f;
            g_apu_scope[3][k] = noi * 4.8f;
            g_apu_scope[4][k] = dmc * 4.0f;
        }}
        float l = p1 * 0.90f + p2 * 1.10f + tri + noi * 0.92f + dmc;
        float r = p1 * 1.10f + p2 * 0.90f + tri + noi * 1.08f + dmc;
        g_nes_lp_l += 0.30f * (l - g_nes_lp_l);
        g_nes_lp_r += 0.30f * (r - g_nes_lp_r);
        dsp_write_sample(i, g_nes_lp_l * 0.50f, g_nes_lp_r * 0.50f, 0.16f, 0.22f, 0.80f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            int32_t bl = (int32_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            int32_t br = (int32_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1650) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1650);
            else if (dl < -1650) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1650);
            if (dr > 1650) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1650);
            else if (dr < -1650) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1650);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
        g_apu_env[0] *= 0.99985f; g_apu_env[1] *= 0.99985f;
        g_apu_env[3] *= 0.9986f; g_apu_env[4] *= 0.9985f;
    }}
}}

static void nes_render_2c02_frame(void) {{
    /* Render authentic 256x240 2C02 PPU frame from real VRAM nametables, CHR ROM, OAM, and $3F00 palette */
    uint8_t bg_c = g_ppu_pal[0] & 63u;
    uint8_t br0 = NES_2C02_PAL[bg_c][0], bg0 = NES_2C02_PAL[bg_c][1], bb0 = NES_2C02_PAL[bg_c][2];
    uint32_t bg_pt = (g_ppu_ctrl & 0x10u) ? 0x1000u : 0x0000u;
    uint32_t sp_pt = (g_ppu_ctrl & 0x08u) ? 0x1000u : 0x0000u;
    uint32_t base_nt_y = (g_ppu_ctrl & 0x02u) ? 240u : 0u;
    uint32_t sy_off = (uint32_t)g_scroll_y;
    if (sy_off >= 240u) sy_off = 0u;

    for (uint32_t sy = 0u; sy < 240u; sy++) {{
        uint32_t wy = (sy + sy_off + base_nt_y) % 480u;
        uint32_t nt_off = (wy >= 240u) ? 1024u : 0u;
        uint32_t ny = (wy >= 240u) ? (wy - 240u) : wy;
        uint32_t ty = ny >> 3;
        uint32_t fy = ny & 7u;
        uint32_t row_base = nt_off + ty * 32u;
        uint32_t attr_row = nt_off + 960u + (ty >> 2) * 8u;
        uint8_t *dst = g_nes_fb + sy * 256u * 3u;
        for (uint32_t sx = 0u; sx < 256u; sx++) {{
            uint32_t wx = (sx + g_scroll_x) & 255u;
            uint32_t tx = wx >> 3;
            uint32_t fx = wx & 7u;
            uint8_t tile = g_ppu_vram[row_base + tx];
            uint32_t chr_a = bg_pt + ((uint32_t)tile << 4) + fy;
            uint8_t p0 = (NES_CHR_ROM[chr_a] >> (7u - fx)) & 1u;
            uint8_t p1 = (NES_CHR_ROM[chr_a + 8u] >> (7u - fx)) & 1u;
            uint8_t px = (uint8_t)((p1 << 1) | p0);
            if (px == 0u || !(g_ppu_mask & 0x08u)) {{
                dst[0] = br0; dst[1] = bg0; dst[2] = bb0;
            }} else {{
                uint8_t attr = g_ppu_vram[attr_row + (tx >> 2)];
                uint32_t sh = ((ty & 2u) ? 4u : 0u) | ((tx & 2u) ? 2u : 0u);
                uint32_t pi = (((attr >> sh) & 3u) << 2) | px;
                uint8_t ci = g_ppu_pal[pi & 31u] & 63u;
                dst[0] = NES_2C02_PAL[ci][0]; dst[1] = NES_2C02_PAL[ci][1]; dst[2] = NES_2C02_PAL[ci][2];
            }}
            dst += 3;
        }}
    }}
    if (g_ppu_mask & 0x10u) {{
        for (int s = 63; s >= 0; s--) {{
            uint32_t sy0 = (uint32_t)g_oam[s * 4 + 0] + 1u;
            if (sy0 >= 240u) continue;
            uint8_t tile = g_oam[s * 4 + 1];
            uint8_t attr = g_oam[s * 4 + 2];
            uint32_t sx0 = (uint32_t)g_oam[s * 4 + 3];
            uint32_t pal_b = 16u + ((uint32_t)(attr & 3u) << 2);
            int fh = (attr & 0x40u) != 0u;
            int fv = (attr & 0x80u) != 0u;
            for (uint32_t py = 0u; py < 8u; py++) {{
                uint32_t dy = sy0 + py;
                if (dy >= 240u) continue;
                uint32_t cy = fv ? (7u - py) : py;
                uint32_t chr_a = sp_pt + ((uint32_t)tile << 4) + cy;
                uint8_t b0 = NES_CHR_ROM[chr_a], b1 = NES_CHR_ROM[chr_a + 8u];
                for (uint32_t px = 0u; px < 8u; px++) {{
                    uint32_t dx = sx0 + px;
                    if (dx >= 256u) continue;
                    uint32_t bit = fh ? px : (7u - px);
                    uint8_t ci_sub = (uint8_t)((((b1 >> bit) & 1u) << 1) | ((b0 >> bit) & 1u));
                    if (ci_sub == 0u) continue;
                    uint8_t ci = g_ppu_pal[(pal_b + ci_sub) & 31u] & 63u;
                    uint8_t *dst = g_nes_fb + (dy * 256u + dx) * 3u;
                    dst[0] = NES_2C02_PAL[ci][0]; dst[1] = NES_2C02_PAL[ci][1]; dst[2] = NES_2C02_PAL[ci][2];
                }}
            }}
        }}
    }}
}}

static void blit_nes_2c02(int32_t vx, int32_t vy, int32_t vw, int32_t vh) {{
    /* Smooth 24-frame staggered phosphor dissolve on rare Game-Over full-screen clears so loop never flashes */
    static uint8_t s_prev_raw[256u * 240u * 3u];
    static uint8_t s_from_fb[256u * 240u * 3u];
    static uint8_t s_disp_fb[256u * 240u * 3u];
    static uint32_t s_raw_ok = 0u, s_xf = 0u;
    if (g_frame_num <= 1u) {{ s_raw_ok = 0u; s_xf = 0u; }}
    uint32_t big_diff = 0u;
    if (s_raw_ok) {{
        for (uint32_t i = 0u; i < 256u * 240u * 3u; i += 12u) {{
            int32_t d = (int32_t)g_nes_fb[i] - (int32_t)s_prev_raw[i]; if (d < 0) d = -d;
            int32_t d1 = (int32_t)g_nes_fb[i+1u] - (int32_t)s_prev_raw[i+1u]; if (d1 < 0) d1 = -d1;
            int32_t d2 = (int32_t)g_nes_fb[i+2u] - (int32_t)s_prev_raw[i+2u]; if (d2 < 0) d2 = -d2;
            if (d + d1 + d2 > 48) big_diff++;
        }}
        if (big_diff > 1800u) {{
            memcpy(s_from_fb, s_disp_fb, sizeof(s_from_fb));
            s_xf = 24u;
        }}
    }} else {{
        memcpy(s_disp_fb, g_nes_fb, sizeof(s_disp_fb));
        s_raw_ok = 1u;
    }}
    memcpy(s_prev_raw, g_nes_fb, sizeof(s_prev_raw));
    uint32_t xf = s_xf;
    if (s_xf > 0u) s_xf--;
    uint32_t step = (xf > 0u) ? (25u - xf) : 24u;
    for (int32_t y = 0; y < vh; y++) {{
        uint32_t sy = ((uint32_t)y * 240u) / (uint32_t)vh;
        uint32_t r0 = ((uint32_t)y * 20u) / (uint32_t)vh;
        uint32_t alpha = 4u;
        if (xf > 0u) {{
            if (step <= r0) alpha = 0u;
            else if (step >= r0 + 4u) alpha = 4u;
            else alpha = step - r0;
        }}
        const uint8_t *row = g_nes_fb + sy * 256u * 3u;
        const uint8_t *frow = s_from_fb + sy * 256u * 3u;
        uint8_t *drow = s_disp_fb + sy * 256u * 3u;
        for (int32_t x = 0; x < vw; x++) {{
            uint32_t sx = ((uint32_t)x * 256u) / (uint32_t)vw;
            uint32_t off = sx * 3u;
            uint8_t r = row[off], g = row[off + 1u], b = row[off + 2u];
            if (alpha == 0u) {{ r = frow[off]; g = frow[off + 1u]; b = frow[off + 2u]; }}
            else if (alpha < 4u) {{
                uint32_t oa = 4u - alpha;
                r = (uint8_t)((r * alpha + frow[off] * oa) >> 2);
                g = (uint8_t)((g * alpha + frow[off + 1u] * oa) >> 2);
                b = (uint8_t)((b * alpha + frow[off + 2u] * oa) >> 2);
            }}
            drow[off] = r; drow[off + 1u] = g; drow[off + 2u] = b;
            fb_px(vx + x, vy + y, r, g, b);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ppu_writes = 0u; g_oam_dmas = 0u; g_apu_writes = 0u; g_nes_steps = 0u; g_prev_mode = 99u;
    g_ppu_ctrl = 0u; g_ppu_mask = 0u; g_oam_addr = 0u; g_ppu_latch = 0u;
    g_scroll_x = 0u; g_scroll_y = 0u; g_ppu_addr = 0u; g_ppu_rbuf = 0u;
    g_joy_latch = 0u; g_joy_shift = 0u; g_joy_strobe = 0u; g_apu_lfsr = 0x4000u;
    g_nes_lp_l = 0.0f; g_nes_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_nes_ram, 0, sizeof(g_nes_ram));
    memset(g_ppu_vram, 0, sizeof(g_ppu_vram));
    memset(g_ppu_pal, 0x0F, sizeof(g_ppu_pal));
    memset(g_oam, 0xFE, sizeof(g_oam));
    memset(g_apu_reg, 0, sizeof(g_apu_reg));
    memset(g_apu_len, 0, sizeof(g_apu_len));
    memset(g_apu_env, 0, sizeof(g_apu_env));
    memset(g_apu_cur, 0, sizeof(g_apu_cur));
    memset(g_apu_ph, 0, sizeof(g_apu_ph));
    memset(g_apu_scope, 0, sizeof(g_apu_scope));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = nes_mmio_r;
    g_bus.mmio_write = nes_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.sp = 0xFDu; g_cpu.p = 0x24u; g_cpu.pc = 0x{rst_va:04x}u;
    /* Run unmodified falling.nes RESET until its idle loop $C0CA */
    fnes78_run_until_idle(&g_cpu, 40000u);
    /* Boot past the Falling title screen into live scrolling gameplay (pulse Start on frames 12..16) */
    for (int f = 0; f < 34; f++) {{
        g_joy_latch = (f >= 12 && f <= 16) ? 0x10u : ((f >= 24 && (f & 8)) ? 0x01u : 0x02u);
        nes_trigger_nmi();
    }}
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;

    /* Pack web input_mask (L=1,R=2,U=4,D=8,Spc=16) into authentic NES $4016 byte (A=80,B=40,Sel=20,St=10,U=8,D=4,L=2,R=1) */
    if (input_mask & 31u) {{
        uint8_t j = 0u;
        if (input_mask & 16u) j |= 0x90u; /* A + Start */
        if (input_mask & 4u)  j |= 0x08u;
        if (input_mask & 8u)  j |= 0x04u;
        if (input_mask & 1u)  j |= 0x02u;
        if (input_mask & 2u)  j |= 0x01u;
        g_joy_latch = j;
    }} else {{
        /* Gentle auto-pilot steer + stall-only Start recovery (never pause live scrolling gameplay!) */
        static uint8_t s_last_sy = 0xFFu;
        static uint32_t s_stall_f = 0u;
        if (g_frame_num <= 1u) {{ s_last_sy = g_scroll_y; s_stall_f = 0u; }}
        if (g_scroll_y == s_last_sy) s_stall_f++;
        else {{ s_last_sy = g_scroll_y; s_stall_f = 0u; }}
        uint32_t ph = (g_frame_num / 24u) & 3u;
        uint8_t j = (ph == 0u) ? 0x01u : ((ph == 2u) ? 0x02u : 0x00u);
        if (s_stall_f >= 75u && s_stall_f < 81u) j |= 0x10u;
        if (s_stall_f >= 96u) s_stall_f = 0u;
        g_joy_latch = j;
    }}

    nes_trigger_nmi();
    g_frame_num++;
    g_gpu_packets = g_ppu_writes + g_oam_dmas + g_apu_writes;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    nes_render_2a03_apu(mode_chg);
    nes_render_2c02_frame();

    fb_clear(14, 15, 20);
    if (mode == 2u) {{
        hw_vgrad(0, 0, 320, 15, 134, 24, 38, 86, 14, 24);
        fb_hline(0, 320, 14, 232, 188, 72);
        fb_text(10, 4, "FAMICOM 1983", 252, 224, 112, 1);
        fb_text(94, 4, "FALLING.NES  2A03 5-CH APU", 248, 242, 226, 1);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 204, 206, 214, 164, 168, 178);
        fb_rect(256, 0, 64, 15, 42, 44, 52);
        fb_hline(0, 320, 14, 218, 36, 32);
        fb_text(10, 4, "NINTENDO NES", 206, 28, 28, 1);
        fb_text(94, 4, mode == 0u ? "MIT FALLING.NES (2C02)" : "2C02 PPU CHR/OAM/PAL", 24, 28, 36, 1);
        hw_led(308, 7, 3, 255, 42, 32, 0.95f);
    }}

    if (mode == 0u) {{
        /* MODE 0: 1985 NES Front-Loader Running Unmodified MIT falling.nes */
        hw_metal_panel(4, 17, 228, 159, 68, 72, 82, 42, 46, 54);
        blit_nes_2c02(8, 21, 220, 151);

        hw_metal_panel(235, 17, 81, 159, 44, 46, 54, 24, 26, 32);
        hw_chip_badge(240, 23, 71, 15, "RP2A03", 20, 22, 28, 255, 86, 72);
        hw_chip_badge(240, 42, 71, 15, "RP2C02", 20, 22, 28, 108, 232, 255);
        fb_text(240, 61, "FALLING.NES", 255, 224, 102, 1);
        fb_text(240, 71, "{insns} OPS", 136, 246, 172, 1);
        fb_text(240, 81, "{blks} BLKS", 136, 246, 172, 1);
        fb_hline(239, 312, 91, 72, 78, 94);
        fb_text(240, 96, "OAM DMA:", 172, 186, 206, 1); fb_num(288, 96, (int32_t)(g_oam_dmas % 1000u), 255, 218, 86, 1);
        fb_text(240, 106, "SCR Y:$", 172, 186, 206, 1); fb_hex8(284, 106, g_scroll_y, 112, 236, 255);
        fb_text(240, 116, "MIT ROM BIN", 136, 246, 172, 1);
        fb_hline(239, 312, 127, 72, 78, 94);
        fb_text(240, 132, "1:NES GAME", 255, 96, 82, 1);
        fb_text(240, 142, "2:2C02 PPU", 172, 188, 208, 1);
        fb_text(240, 152, "3:FAMICOM", 172, 188, 208, 1);
        fb_text(240, 163, "L/R + SPACE", 136, 246, 172, 1);
    }} else if (mode == 1u) {{
        /* MODE 1: Ricoh 2C02 PPU Inspector (Live falling.nes + Real $3F00 Palette RAM + Real OAM Table) */
        hw_metal_panel(4, 17, 162, 112, 48, 52, 62, 28, 30, 38);
        blit_nes_2c02(8, 21, 154, 104);
        hw_metal_panel(4, 132, 162, 44, 34, 36, 44, 20, 22, 28);
        fb_text(9, 136, "2C02 PALETTE $3F00-$3F1F", 255, 220, 96, 1);
        for (int p = 0; p < 32; p++) {{
            int32_t px = 10 + (p & 15) * 9;
            int32_t py = 148 + (p >> 4) * 12;
            uint8_t ci = g_ppu_pal[p] & 63u;
            fb_rect(px, py, 7, 9, NES_2C02_PAL[ci][0], NES_2C02_PAL[ci][1], NES_2C02_PAL[ci][2]);
            fb_frame_rect(px, py, 7, 9, 44, 48, 60);
        }}
        hw_metal_panel(170, 17, 146, 159, 32, 34, 42, 18, 20, 26);
        fb_text(176, 22, "2C02 OAM SPRITES $0200", 112, 236, 255, 1);
        fb_text(176, 34, "ID  Y   TILE ATT  X", 174, 192, 214, 1);
        for (int sp = 0; sp < 4; sp++) {{
            int32_t ry = 46 + sp * 11;
            fb_num(176, ry, sp, 255, 218, 86, 1);
            fb_hex8(194, ry, g_oam[sp * 4 + 0], 235, 245, 255);
            fb_hex8(218, ry, g_oam[sp * 4 + 1], 132, 246, 168);
            fb_hex8(244, ry, g_oam[sp * 4 + 2], 255, 168, 96);
            fb_hex8(270, ry, g_oam[sp * 4 + 3], 112, 236, 255);
        }}
        fb_hline(175, 310, 94, 62, 70, 88);
        fb_text(176, 99,  "PPUCTRL $2000: $", 232, 240, 252, 1); fb_hex8(272, 99,  g_ppu_ctrl, 255, 220, 88);
        fb_text(176, 109, "PPUMASK $2001: $", 232, 240, 252, 1); fb_hex8(272, 109, g_ppu_mask, 132, 246, 168);
        fb_text(176, 119, "SCROLL Y $2005:$", 232, 240, 252, 1); fb_hex8(272, 119, g_scroll_y, 112, 236, 255);
        fb_text(176, 129, "OAM DMA $4014:",   232, 240, 252, 1); fb_num(264, 129, (int32_t)(g_oam_dmas % 10000u), 132, 246, 168, 1);
        draw_stereo_scope(175, 142, 136, 29, 255, 96, 82, 112, 236, 255);
    }} else {{
        /* MODE 2: 1983 Famicom Red/Cream/Gold Chassis + 5-Channel Ricoh 2A03 APU Oscilloscopes */
        hw_metal_panel(4, 17, 312, 159, 236, 228, 206, 208, 198, 174);
        fb_rect(8, 21, 304, 16, 128, 22, 36);
        fb_text(14, 26, "FAMILY COMPUTER  MIT FALLING.NES 2A03 APU", 252, 226, 112, 1);
        static const char *CH_N[5] = {{ "PULSE 1", "PULSE 2", "TRIANGLE", "NOISE", "DMC 7-B" }};
        static const uint8_t CH_C[5][3] = {{
            {{255, 86, 76}}, {{255, 206, 72}}, {{96, 238, 255}}, {{132, 246, 156}}, {{228, 132, 255}}
        }};
        for (int ch = 0; ch < 5; ch++) {{
            int32_t sy = 41 + ch * 21;
            fb_rect(10, sy, 194, 18, 14, 12, 18);
            hw_bevel(10, sy, 194, 18, 0, 148, 36, 48, 6, 4, 8);
            fb_text(14, sy + 5, CH_N[ch], CH_C[ch][0], CH_C[ch][1], CH_C[ch][2], 1);
            int32_t my = sy + 9, py_p = my;
            for (int k = 0; k < 48; k++) {{
                int32_t py = my - (int32_t)(g_apu_scope[ch][k] * 6.8f);
                if (py < sy + 2) py = sy + 2; if (py > sy + 16) py = sy + 16;
                if (k > 0) fb_line(102 + k * 2 - 2, py_p, 102 + k * 2, py, CH_C[ch][0], CH_C[ch][1], CH_C[ch][2], 0);
                py_p = py;
            }}
        }}
        blit_nes_2c02(208, 41, 102, 76);
        draw_stereo_scope(208, 120, 102, 48, 255, 92, 76, 255, 212, 76);
        fb_text(10, 150, "RP2A03 1.79MHZ (MIT ROM, 0 UNSUP)", 118, 22, 34, 1);
        fb_text(10, 161, "1:NES  2:2C02 PPU  3:FAMICOM", 72, 54, 42, 1);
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
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_nes_"))
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "nes_2a03_ppu_apu", opt_flag="-O2")
    return {
        "key": "nes_2a03_ppu_apu",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_binary",
        "upstreamLabel": f"Unmodified MIT xram64/falling-nes falling.nes ({insns} 6502 insns, {blks} blks)",
        "upstreamSha256": rom_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 2. SUPER NINTENDO / SUPER FAMICOM (UPSTREAM SOURCE: MIT angelo-wf/LakeSnes S-DSP)
# =============================================================================

def build_p78_snes_lakesnes_dsp_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build SNES / Super Famicom with lifted WDC 65C816 driving unmodified MIT LakeSnes Sony S-DSP."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_snes_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    # Minimal freestanding LakeSnes apu.h & statehandler.h shims (dsp.c/dsp.h stay 100% unmodified)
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
    dsp_dir = FIXTURES_P78 / "lakesnes_dsp"
    dsp_sha = _sha256_lf(dsp_dir / "dsp.c")

    code, labels = assemble_65c816(SNES_65C816_ASM, origin=0x8000)
    code_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="snes_mode7_gp.sfc",
        source_path="upstream_source_lakesnes_dsp",
        sha256=code_sha,
        raw_size=len(code),
        fmt="SNES_LOROM",
        arch="w65c816",
        image_base=0x8000,
        entry_va=labels["snes_reset"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x8000, len(code), len(code), 0x60000020)],
        exports={"snes_reset": labels["snes_reset"], "snes_nmi_frame": labels["snes_nmi_frame"]},
    )
    res = lift_65c816_driver(drv, prefix="snes78", extra_roots=[labels["snes_nmi_frame"]], strict=True)
    assert len(res.unsupported) == 0
    insns = res.insn_count
    blks = res.block_count

    host_c = f'''
#include "dsp.h"
extern void p77_heap_reset(void);

static uint8_t g_wram[65536];
static janus_65c816_cpu_t g_cpu;
static uint16_t g_joy1 = 0u;
static uint32_t g_m7_writes = 0u, g_dsp_writes = 0u, g_prev_mode = 99u;
static uint8_t g_m7_latch[6];
static int16_t g_m7_reg[6];
static uint8_t g_m7_tog[6];

static Snes g_snes_stub;
static Apu  g_apu;
static Dsp *g_sdsp = (Dsp *)0;
static float g_midi_f[128];
static float g_dsp_scope[8][40];
static float g_dsp_vu[8];
static float g_p78_lp_l = 0.0f, g_p78_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;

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

/* Encode a 32-sample periodic instrument into two 9-byte Sony S-DSP BRR blocks (filter 0, shift 11, looped) */
static void snes_encode_brr32(uint16_t dst_addr, int kind) {{
    for (int blk = 0; blk < 2; blk++) {{
        uint16_t a = (uint16_t)(dst_addr + blk * 9);
        /* Header: shift=11 (0xB0), filter=0, end+loop on block 1 (0x03) */
        g_apu.ram[a] = (uint8_t)(0xB0u | (blk == 1 ? 0x03u : 0x00u));
        for (int pair = 0; pair < 8; pair++) {{
            int8_t nib[2];
            for (int k = 0; k < 2; k++) {{
                int idx = blk * 16 + pair * 2 + k;
                float p = (float)idx * (6.2831853f / 32.0f);
                float v = 0.0f;
                if (kind == 0) v = q_sinf(p) * 0.56f + q_sinf(p * 2.0f) * 0.30f + q_sinf(p * 3.0f) * 0.14f; /* Brass */
                else if (kind == 1) v = q_sinf(p) * 0.62f + q_sinf(p * 2.0f + 0.3f) * 0.24f + q_sinf(p * 3.0f) * 0.10f; /* Strings */
                else if (kind == 2) v = q_sinf(p) * 0.72f + q_sinf(p * 2.0f) * 0.24f; /* Slap Bass */
                else if (kind == 3) v = q_sinf(p) * 0.64f + q_sinf(p * 3.0f) * 0.28f; /* Harp */
                else v = q_sinf(p) * 0.85f; /* Warm Sine / Kick body */
                int32_t q = (int32_t)(v * 7.0f);
                if (q > 7) q = 7; if (q < -7) q = -7;
                nib[k] = (int8_t)q;
            }}
            g_apu.ram[a + 1 + pair] = (uint8_t)(((nib[0] & 0x0Fu) << 4) | (nib[1] & 0x0Fu));
        }}
    }}
}}

static void snes_setup_sdsp(void) {{
    /* Populate 64 KB SPC700 ARAM with BRR directory ($0200) and 5 looped Sony BRR instruments */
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
    dsp_write(g_sdsp, 0x6Cu, 0x00u); /* FLG: unmute, clear reset, enable echo writes */
    dsp_write(g_sdsp, 0x5Du, 0x02u); /* DIR = $0200 */
    dsp_write(g_sdsp, 0x6Du, 0x80u); /* ESA = $8000 */
    dsp_write(g_sdsp, 0x7Du, 0x04u); /* EDL = 4 (8 KB stereo echo = 64 ms) */
    dsp_write(g_sdsp, 0x0Cu, 112u);  /* MVOLL */
    dsp_write(g_sdsp, 0x1Cu, 112u);  /* MVOLR */
    dsp_write(g_sdsp, 0x2Cu, 46u);   /* EVOLL */
    dsp_write(g_sdsp, 0x3Cu, 46u);   /* EVOLR */
    dsp_write(g_sdsp, 0x0Du, 52u);   /* EFB */
    dsp_write(g_sdsp, 0x4Du, 0x7Fu); /* EON: echo on channels 0..6 */
    /* Warm 8-tap SNES Gaussian FIR echo kernel (sums to 127) */
    static const int8_t FIR[8] = {{ 12, 24, 32, 32, 16, 8, 3, 0 }};
    for (int i = 0; i < 8; i++) dsp_write(g_sdsp, (uint8_t)((i << 4) | 0x0Fu), (uint8_t)FIR[i]);
    static const uint8_t CH_SRCN[8] = {{ 0, 1, 1, 2, 1, 1, 3, 4 }};
    static const uint8_t CH_VL[8]   = {{ 92, 68, 42, 98, 36, 62, 48, 86 }};
    static const uint8_t CH_VR[8]   = {{ 78, 42, 68, 98, 62, 36, 68, 86 }};
    static const uint8_t CH_A1[8]   = {{ 0xEF, 0xEC, 0xEC, 0xFF, 0xEC, 0xEC, 0xFF, 0xFF }};
    static const uint8_t CH_A2[8]   = {{ 0x8A, 0xA6, 0xA6, 0x6E, 0x88, 0xA6, 0x4F, 0x18 }};
    for (int ch = 0; ch < 8; ch++) {{
        uint8_t base = (uint8_t)(ch << 4);
        dsp_write(g_sdsp, base | 0x00u, CH_VL[ch]);
        dsp_write(g_sdsp, base | 0x01u, CH_VR[ch]);
        dsp_write(g_sdsp, base | 0x04u, CH_SRCN[ch]);
        dsp_write(g_sdsp, base | 0x05u, CH_A1[ch]);
        dsp_write(g_sdsp, base | 0x06u, CH_A2[ch]);
    }}
}}

static uint8_t  g_kon_pending = 0u;

static void snes_sdsp_note_on(int ch, float freq, int use_noise) {{
    if (!g_sdsp || ch < 0 || ch >= 8) return;
    uint32_t pitch = (uint32_t)(freq * 4.096f); /* 32-sample BRR at 32 kHz: P = freq * 4.096 */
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

static uint8_t snes_r8(uint32_t a) {{
    uint16_t lo = (uint16_t)(a & 0xFFFFu);
    if (lo == 0x4218u) return (uint8_t)(g_joy1 & 0xFFu);
    if (lo == 0x4219u) return (uint8_t)(g_joy1 >> 8);
    return g_wram[lo];
}}
static void snes_w8(uint32_t a, uint8_t v) {{
    uint16_t lo = (uint16_t)(a & 0xFFFFu);
    if (lo >= 0x211Bu && lo <= 0x2120u) {{
        uint32_t idx = lo - 0x211Bu;
        if (!g_m7_tog[idx]) {{ g_m7_latch[idx] = v; g_m7_tog[idx] = 1u; }}
        else {{ g_m7_reg[idx] = (int16_t)((uint16_t)g_m7_latch[idx] | ((uint16_t)v << 8)); g_m7_tog[idx] = 0u; g_m7_writes++; }}
        return;
    }}
    if (lo == 0x2140u && v > 0u) {{
        snes_sdsp_note_on(0, g_midi_f[v & 127u], 0);
        snes_sdsp_note_on(4, g_midi_f[(v + 12u) & 127u], 0);
        return;
    }}
    if (lo == 0x2141u && v > 0u) {{
        snes_sdsp_note_on(1, g_midi_f[v & 127u], 0);
        snes_sdsp_note_on(2, g_midi_f[(v + 7u) & 127u], 0);
        snes_sdsp_note_on(5, g_midi_f[(v + 4u) & 127u], 0);
        return;
    }}
    if (lo == 0x2142u && v > 0u) {{
        snes_sdsp_note_on(3, g_midi_f[v & 127u], 0);
        snes_sdsp_note_on(6, g_midi_f[(v + 24u) & 127u], 0);
        return;
    }}
    if (lo == 0x2143u && v > 0u) {{
        if (v == 1u) snes_sdsp_note_on(7, 72.0f, 0);
        else {{
            if (g_sdsp) dsp_write(g_sdsp, 0x6Cu, (uint8_t)((v == 3u) ? 0x16u : 0x1Cu));
            snes_sdsp_note_on(7, 180.0f, 1);
        }}
        return;
    }}
    if (lo < 0x8000u) g_wram[lo] = v;
}}

static void snes_render_lakesnes_sdsp(uint32_t mode_chg) {{
    /* Clock unmodified MIT LakeSnes S-DSP at authentic 32 kHz (534 cycles/frame), resample to 735 @ 44.1 kHz */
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
        g_p78_lp_l += 0.28f * (sl - g_p78_lp_l);
        g_p78_lp_r += 0.28f * (sr - g_p78_lp_r);
        dsp_write_sample(i, g_p78_lp_l, g_p78_lp_r, 0.14f, 0.22f, 0.86f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1650) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1650);
            else if (dl < -1650) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1650);
            if (dr > 1650) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1650);
            else if (dr < -1650) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1650);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
}}

/* Authentic S-PPU Mode 7 Per-Scanline Perspective Affine Hover-Circuit Renderer */
static void draw_snes_mode7_view(int32_t vx, int32_t vy, int32_t vw, int32_t vh) {{
    int32_t horizon = vy + (vh * 38) / 100;
    for (int32_t y = vy; y < horizon; y++) {{
        float t = (float)(y - vy) / (float)(horizon - vy);
        uint8_t r = fb_clamp8((int32_t)(16.0f + t * 185.0f));
        uint8_t g = fb_clamp8((int32_t)(14.0f + t * 72.0f + t * t * 64.0f));
        uint8_t b = fb_clamp8((int32_t)(64.0f + (1.0f - t) * 86.0f - t * 24.0f));
        fb_rect(vx, y, vw, 1, r, g, b);
    }}
    uint16_t ang_u = (uint16_t)g_wram[0x12] | ((uint16_t)g_wram[0x13] << 8);
    int32_t par = (int32_t)(ang_u * 3u);
    int32_t sun_x = vx + ((vw / 2 + 180 - (par % 260)) % vw);
    fb_circle(sun_x, horizon - 14, 14, 255, 198, 72, 1);
    fb_circle(sun_x, horizon - 14, 10, 255, 240, 148, 1);
    for (int32_t px = 0; px < vw; px++) {{
        int32_t wx = (px + par) & 255;
        int32_t mh = 10 + (int32_t)(q_sinf((float)wx * 0.05f) * 7.0f + q_cosf((float)wx * 0.13f) * 4.0f);
        if (mh > 2) fb_vline(vx + px, horizon - mh, horizon, 34, 24, 62);
    }}
    float sa = (float)g_m7_reg[1] * (1.0f / 256.0f);
    int16_t bank_v = (int16_t)((uint16_t)g_wram[0x1A] | ((uint16_t)g_wram[0x1B] << 8));
    float fwd_t = (float)(int16_t)g_m7_reg[4] * 0.004f + (float)g_frame_num * 0.16f;
    float cam_track = q_sinf((fwd_t + 1.0f) * 0.30f) * 1.45f + q_cosf((fwd_t + 1.0f) * 0.16f) * 0.70f + (float)bank_v * 0.042f;
    for (int32_t py = horizon; py < vy + vh; py++) {{
        float row = (float)(py - horizon + 2);
        float z = 34.0f / row;
        float fog = row / (float)(vy + vh - horizon);
        if (fog > 1.0f) fog = 1.0f;
        for (int32_t px = 0; px < vw; px++) {{
            float sx = ((float)(px - vw / 2) / (float)(vw / 2)) * z * 1.35f;
            float sy = z * 1.95f;
            float ux = cam_track + sx - sy * sa * 0.42f;
            float uy = sy + fwd_t;
            float track_c = q_sinf(uy * 0.30f) * 1.45f + q_cosf(uy * 0.16f) * 0.70f;
            float d_trk = fabsf(ux - track_c);
            uint8_t r, g, b;
            int32_t iu = (int32_t)floorf(ux * 3.0f);
            int32_t iv = (int32_t)floorf(uy * 3.0f);
            int chk = (iu + iv) & 1;
            if (d_trk < 1.15f) {{
                if (d_trk < 0.14f && ((iv & 3) == 0)) {{ r = 92; g = 248; b = 255; }}
                else {{ r = chk ? 68 : 50; g = chk ? 74 : 56; b = chk ? 96 : 78; }}
            }} else if (d_trk < 1.38f) {{
                int cb = iv & 1;
                r = cb ? 244 : 248; g = cb ? 48 : 246; b = cb ? 52 : 240;
            }} else {{
                r = chk ? 18 : 12; g = chk ? 86 : 66; b = chk ? 172 : 142;
            }}
            r = (uint8_t)((float)r * fog + 196.0f * (1.0f - fog));
            g = (uint8_t)((float)g * fog + 98.0f * (1.0f - fog));
            b = (uint8_t)((float)b * fog + 128.0f * (1.0f - fog));
            fb_px(vx + px, py, r, g, b);
        }}
    }}
    int16_t bank = (int16_t)((uint16_t)g_wram[0x1A] | ((uint16_t)g_wram[0x1B] << 8));
    uint16_t boost = (uint16_t)g_wram[0x1C] | ((uint16_t)g_wram[0x1D] << 8);
    int32_t rcx = vx + vw / 2 + (bank / 2);
    int32_t rcy = vy + vh - 20;
    fb_rect(rcx - 16, rcy + 7, 32, 4, 16, 18, 28);
    int32_t flame = 4 + (boost > 0u ? 6 : (int32_t)(g_frame_num & 3u));
    fb_rect(rcx - 10, rcy + 4, 5, flame, 255, boost > 0u ? 244 : 168, boost > 0u ? 112 : 48);
    fb_rect(rcx + 5,  rcy + 4, 5, flame, 255, boost > 0u ? 244 : 168, boost > 0u ? 112 : 48);
    fb_rect(rcx - 16, rcy - 2, 32, 6, 36, 98, 232);
    fb_rect(rcx - 10, rcy - 7, 20, 6, 72, 152, 255);
    fb_rect(rcx - 4,  rcy - 11, 8, 5, 255, 218, 72);
    fb_rect(rcx - 5,  rcy - 6, 10, 4, 168, 246, 255);
    fb_text(vx + 6, vy + 4, "MODE 7 GP", 255, 232, 102, 1);
    uint16_t spd = (uint16_t)g_wram[0x14] | ((uint16_t)g_wram[0x15] << 8);
    fb_num(vx + vw - 44, vy + 4, (int32_t)spd * 8 + 180, 128, 248, 255, 1);
    fb_text(vx + vw - 22, vy + 4, "KMH", 232, 242, 255, 1);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_joy1 = 0u; g_m7_writes = 0u; g_dsp_writes = 0u; g_prev_mode = 99u; g_kon_pending = 0u;
    g_p78_lp_l = 0.0f; g_p78_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    snes_init_freq();
    memset(g_wram, 0, sizeof(g_wram));
    memset(g_m7_reg, 0, sizeof(g_m7_reg));
    memset(g_m7_tog, 0, sizeof(g_m7_tog));
    memset(g_dsp_scope, 0, sizeof(g_dsp_scope));
    memset(g_dsp_vu, 0, sizeof(g_dsp_vu));
    snes_setup_sdsp();
    memcpy(g_wram + SNES78_IMAGE_BASE, snes78_image_bytes, SNES78_IMAGE_SIZE);
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.read8 = snes_r8;
    g_cpu.write8 = snes_w8;
    g_cpu.sp = 0x1FFFu; g_cpu.e = 1u; g_cpu.p = 0x34u;
    snes78_call(&g_cpu, SNES78_EXPORT_SNES_RESET);
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;
    g_joy1 = (uint16_t)(input_mask & 0x1Fu);

    g_cpu.halted = 0;
    snes78_call(&g_cpu, SNES78_EXPORT_SNES_NMI_FRAME);
    g_frame_num++;
    g_gpu_packets = g_m7_writes + g_dsp_writes;
    g_faults = g_cpu.fault_count;
    g_traps = g_cpu.trap_count;

    snes_render_lakesnes_sdsp(mode_chg);

    fb_clear(12, 11, 18);
    if (mode == 1u) {{
        hw_vgrad(0, 0, 320, 15, 198, 200, 208, 156, 160, 170);
        fb_rect(266, 3, 10, 9, 224, 42, 42);
        fb_rect(278, 3, 10, 9, 246, 204, 38);
        fb_rect(290, 3, 10, 9, 36, 176, 72);
        fb_rect(302, 3, 10, 9, 38, 96, 224);
        fb_text(10, 4, "SUPER FAMICOM", 36, 38, 48, 1);
        fb_text(98, 4, "S-PPU MODE 7 + MIT S-DSP", 54, 58, 72, 1);
    }} else if (mode == 2u) {{
        hw_vgrad(0, 0, 320, 15, 42, 30, 74, 24, 18, 46);
        fb_hline(0, 320, 14, 168, 144, 248);
        fb_text(10, 4, "SONY S-DSP (MIT)", 214, 196, 255, 1);
        fb_text(118, 4, "LAKESNES 8-CH BRR + FIR ECHO", 142, 236, 255, 1);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 198, 196, 206, 162, 158, 172);
        fb_hline(0, 320, 14, 102, 76, 188);
        fb_rect(256, 3, 24, 9, 134, 114, 212);
        fb_rect(284, 3, 24, 9, 86, 62, 168);
        fb_text(10, 4, "SUPER NINTENDO", 76, 52, 156, 1);
        fb_text(102, 4, "65C816 + MIT S-DSP", 42, 36, 64, 1);
    }}

    if (mode == 0u) {{
        hw_metal_panel(4, 17, 228, 159, 64, 56, 94, 36, 30, 56);
        draw_snes_mode7_view(8, 21, 220, 151);

        hw_metal_panel(235, 17, 81, 159, 46, 40, 68, 26, 22, 40);
        hw_chip_badge(240, 23, 71, 15, "5A22 16B", 24, 20, 36, 188, 162, 255);
        hw_chip_badge(240, 42, 71, 15, "S-DSP 8C", 24, 20, 36, 112, 238, 255);
        fb_text(240, 62, "MIT LAKESNES", 148, 246, 182, 1);
        fb_text(240, 72, "INSNS:", 178, 176, 212, 1); fb_num(278, 72, {insns}, 248, 248, 255, 1);
        fb_text(240, 82, "BLKS:", 178, 176, 212, 1);  fb_num(274, 82, {blks}, 136, 246, 172, 1);
        fb_hline(239, 312, 92, 82, 72, 118);
        fb_text(240, 96, "M7A:$", 178, 176, 212, 1);  fb_hex16(270, 96, (uint16_t)g_m7_reg[0], 255, 220, 88);
        fb_text(240, 106, "M7B:$", 178, 176, 212, 1); fb_hex16(270, 106, (uint16_t)g_m7_reg[1], 112, 238, 255);
        fb_text(240, 116, "8-CH BRR ON", 212, 178, 255, 1);
        fb_hline(239, 312, 127, 82, 72, 118);
        fb_text(240, 132, "1:SNES M7", 198, 172, 255, 1);
        fb_text(240, 142, "2:SFC HDMA", 174, 180, 208, 1);
        fb_text(240, 152, "3:S-DSP 8C", 174, 180, 208, 1);
        fb_text(240, 163, "SPC:BOOST", 255, 218, 86, 1);
    }} else if (mode == 1u) {{
        hw_metal_panel(4, 17, 168, 116, 48, 52, 66, 26, 28, 38);
        draw_snes_mode7_view(8, 21, 160, 108);
        hw_metal_panel(4, 136, 168, 40, 34, 36, 48, 18, 20, 28);
        fb_text(9, 140, "HDMA SKY + BGR555 CGRAM", 255, 220, 96, 1);
        for (int i = 0; i < 156; i++) {{
            float t = (float)i / 155.0f;
            fb_rect(10 + i, 151, 1, 8, fb_clamp8((int32_t)(16.0f + t * 210.0f)), fb_clamp8((int32_t)(24.0f + t * 140.0f)), fb_clamp8((int32_t)(92.0f + (1.0f - t) * 140.0f)));
        }}
        fb_text(10, 163, "MODE 7 AFFINE WRITES:", 164, 198, 224, 1); fb_num(136, 163, (int32_t)(g_m7_writes % 10000u), 132, 246, 172, 1);

        hw_metal_panel(176, 17, 140, 159, 32, 34, 46, 18, 20, 28);
        fb_text(182, 22, "S-PPU MODE 7 MATRIX", 112, 238, 255, 1);
        static const char *M7_N[6] = {{ "M7A $211B:", "M7B $211C:", "M7C $211D:", "M7D $211E:", "M7X $211F:", "M7Y $2120:" }};
        for (int k = 0; k < 6; k++) {{
            int32_t ry = 36 + k * 12;
            fb_text(182, ry, M7_N[k], 178, 196, 220, 1);
            fb_hex16(248, ry, (uint16_t)g_m7_reg[k], k < 4 ? 255 : 132, k < 4 ? 220 : 246, k < 4 ? 88 : 172);
        }}
        fb_hline(180, 312, 112, 68, 76, 98);
        fb_text(182, 117, "65C816 + MIT LAKESNES", 188, 162, 255, 1);
        fb_text(182, 127, "A:$", 168, 190, 214, 1); fb_hex16(200, 127, g_cpu.a, 255, 224, 96);
        fb_text(234, 127, "X:$", 168, 190, 214, 1); fb_hex16(252, 127, g_cpu.x, 112, 238, 255);
        draw_stereo_scope(180, 140, 132, 31, 188, 162, 255, 112, 238, 255);
    }} else {{
        hw_metal_panel(4, 17, 312, 159, 28, 22, 46, 16, 12, 28);
        static const char *DSP_N[8] = {{ "CH0 BRASS", "CH1 STR-L", "CH2 STR-R", "CH3 BASS ", "CH4 SHIM ", "CH5 CHOIR", "CH6 HARP ", "CH7 DRUMS" }};
        for (int ch = 0; ch < 8; ch++) {{
            int col = ch >> 2, row = ch & 3;
            int32_t bx = 10 + col * 152, by = 22 + row * 28;
            fb_rect(bx, by, 146, 24, 10, 9, 18);
            hw_bevel(bx, by, 146, 24, 0, 88, 72, 134, 4, 4, 8);
            fb_text(bx + 4, by + 3, DSP_N[ch], 208, 188, 255, 1);
            int32_t bw = (int32_t)(g_dsp_vu[ch] * 54.0f);
            fb_rect(bx + 4, by + 14, 54, 5, 20, 18, 34);
            if (bw > 0) fb_rect(bx + 4, by + 14, bw, 5, (ch & 1) ? 112 : 255, (ch & 1) ? 236 : 212, (ch & 1) ? 255 : 88);
            int32_t my = by + 12, py_p = my;
            for (int k = 0; k < 40; k++) {{
                int32_t py = my - (int32_t)(g_dsp_scope[ch][k] * 8.0f);
                if (py < by + 2) py = by + 2; if (py > by + 22) py = by + 22;
                if (k > 0) fb_line(bx + 62 + k * 2 - 2, py_p, bx + 62 + k * 2, py, (ch & 1) ? 112 : 255, (ch & 1) ? 236 : 212, (ch & 1) ? 255 : 88, 0);
                py_p = py;
            }}
        }}
        fb_text(16, 135, "MIT LAKESNES S-DSP 32KHZ BRR + 8-TAP FIR ECHO", 224, 212, 255, 1);
        draw_stereo_scope(10, 145, 300, 27, 192, 162, 255, 112, 238, 255);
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
        + fb_exports_c(blks) + "\n"
        + res.c_source + "\n"
        + host_c
    )
    host_c_p = td / "snes_host.c"
    host_o_p = td / "snes_host.o"
    dsp_o_p = td / "lakesnes_dsp.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(dsp_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(dsp_dir), "-c", str(dsp_dir / "dsp.c"), "-o", str(dsp_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), dsp_o_p], out_wasm, td
    )
    return {
        "key": "snes_65c816_mode7_spc700",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT angelo-wf/LakeSnes dsp.c Sony S-DSP ({insns} 65C816 insns, {blks} blks)",
        "upstreamSha256": dsp_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 3. SEGA MASTER SYSTEM / GAME GEAR (UPSTREAM SOURCE: MIT emu2413 + MIT emu76489)
# =============================================================================

SMS_P78_Z80_ASM = """
        .org $0000
ST_FRAME  = $C000
ST_JET_X  = $C001
ST_JET_Y  = $C002
ST_FIRE_T = $C003
ST_SCORE  = $C004
ST_SCROLL = $C005
ST_SEQ    = $C006
ST_TGT_X  = $C007
ST_SUB    = $C008

sms_init:
        LD A, 96
        LD (ST_JET_X), A
        LD A, 98
        LD (ST_JET_Y), A
        LD A, 48
        LD (ST_TGT_X), A
        XOR A
        LD (ST_FRAME), A
        LD (ST_FIRE_T), A
        LD (ST_SCORE), A
        LD (ST_SCROLL), A
        LD (ST_SEQ), A
        LD (ST_SUB), A
        ; Configure YM2413 FM voices on real SMS FM Unit ports $F0 (addr) / $F1 (data)
        LD A, $30
        OUT ($F0), A
        LD A, $72         ; Ch0 Trumpet (ROM #7), vol 2
        OUT ($F1), A
        LD A, $31
        OUT ($F0), A
        LD A, $34         ; Ch1 Piano (ROM #3), vol 4
        OUT ($F1), A
        LD A, $32
        OUT ($F0), A
        LD A, $D2         ; Ch2 Synth Bass (ROM #13), vol 2
        OUT ($F1), A
        LD A, $33
        OUT ($F0), A
        LD A, $15         ; Ch3 Violin pad (ROM #1), vol 5
        OUT ($F1), A
        ; Enable SN76489 PSG volumes on real SMS/GG port $7F
        LD A, $94         ; Ch0 vol = 4
        OUT ($7F), A
        LD A, $B6         ; Ch1 vol = 6
        OUT ($7F), A
        LD A, $D5         ; Ch2 vol = 5
        OUT ($7F), A
        LD A, $FF         ; Noise mute initially
        OUT ($7F), A
        RET

sms_step:
        LD A, (ST_FRAME)
        INC A
        LD (ST_FRAME), A
        LD A, (ST_SCROLL)
        ADD A, 3
        LD (ST_SCROLL), A

        ; Read SMS Joypad Port $DC
        IN A, ($DC)
        LD B, A
        BIT 0, B
        JR Z, s_chk_r
        LD A, (ST_JET_X)
        CP 24
        JR C, s_chk_r
        SUB 4
        LD (ST_JET_X), A
s_chk_r:
        BIT 1, B
        JR Z, s_chk_u
        LD A, (ST_JET_X)
        CP 184
        JR NC, s_chk_u
        ADD A, 4
        LD (ST_JET_X), A
s_chk_u:
        BIT 2, B
        JR Z, s_chk_d
        LD A, (ST_JET_Y)
        CP 48
        JR C, s_chk_d
        SUB 3
        LD (ST_JET_Y), A
s_chk_d:
        BIT 3, B
        JR Z, s_chk_f
        LD A, (ST_JET_Y)
        CP 126
        JR NC, s_chk_f
        ADD A, 3
        LD (ST_JET_Y), A
s_chk_f:
        BIT 4, B
        JR Z, s_dec_f
        LD A, 12
        LD (ST_FIRE_T), A
        LD A, (ST_SCORE)
        ADD A, 5
        LD (ST_SCORE), A
        JR s_upd_tgt
s_dec_f:
        LD A, (ST_FIRE_T)
        OR A
        JR Z, s_upd_tgt
        DEC A
        LD (ST_FIRE_T), A
s_upd_tgt:
        LD A, (ST_TGT_X)
        ADD A, 2
        CP 180
        JR C, s_t_ok
        LD A, 28
s_t_ok:
        LD (ST_TGT_X), A
        ; VDP X scroll ($BE/$BF)
        LD A, (ST_SCROLL)
        OUT ($BE), A
        LD A, $88
        OUT ($BF), A

        ; Step 8-frame FM + SN76489 music sequencer on real ports $F0/$F1 and $7F
        LD A, (ST_SUB)
        INC A
        AND $07
        LD (ST_SUB), A
        CP $06
        JP Z, sms_key_off
        OR A
        RET NZ

        ; Advance 16-step arcade melody index
        LD A, (ST_SEQ)
        INC A
        AND $0F
        LD (ST_SEQ), A
        LD E, A
        LD D, 0

        ; YM2413 Ch0 Lead F-Num low ($10) + Key-On Oct 4 ($20)
        LD HL, SMS_FM_LO
        ADD HL, DE
        LD A, $10
        OUT ($F0), A
        LD A, (HL)
        OUT ($F1), A
        LD HL, SMS_FM_HI
        ADD HL, DE
        LD A, $20
        OUT ($F0), A
        LD A, (HL)
        OR $18          ; Key-On + Block 4
        OUT ($F1), A

        ; YM2413 Ch1 Harmony (offset +4 mod 16)
        LD A, E
        ADD A, 4
        AND $0F
        LD C, A
        LD B, 0
        LD HL, SMS_FM_LO
        ADD HL, BC
        LD A, $11
        OUT ($F0), A
        LD A, (HL)
        OUT ($F1), A
        LD HL, SMS_FM_HI
        ADD HL, BC
        LD A, $21
        OUT ($F0), A
        LD A, (HL)
        OR $18
        OUT ($F1), A

        ; YM2413 Ch2 Bass (block 2) + Ch3 Pad (block 3)
        LD HL, SMS_BAS_LO
        ADD HL, DE
        LD A, $12
        OUT ($F0), A
        LD A, (HL)
        OUT ($F1), A
        LD A, $22
        OUT ($F0), A
        LD A, $14       ; Key-On + Block 2
        OUT ($F1), A
        LD A, $13
        OUT ($F0), A
        LD A, (HL)
        OUT ($F1), A
        LD A, $23
        OUT ($F0), A
        LD A, $16       ; Key-On + Block 3
        OUT ($F1), A

        ; Real TI SN76489 10-bit tone latches on port $7F (Ch0 + Ch1 + Ch2)
        LD HL, SMS_PSG_L0
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        LD HL, SMS_PSG_H0
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        LD HL, SMS_PSG_L1
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        LD HL, SMS_PSG_H1
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        LD HL, SMS_PSG_L2
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        LD HL, SMS_PSG_H2
        ADD HL, DE
        LD A, (HL)
        OUT ($7F), A
        RET

sms_key_off:
        LD A, $20
        OUT ($F0), A
        LD A, $08
        OUT ($F1), A
        LD A, $21
        OUT ($F0), A
        LD A, $08
        OUT ($F1), A
        RET

; 16-step Space-Harrier / OutRun upbeat C-major / A-minor YM2413 F-numbers (9-bit)
SMS_FM_LO:
        .byte $AC, $D9, $02, $33, $58, $33, $02, $D9
        .byte $C1, $F4, $21, $58, $88, $58, $21, $F4
SMS_FM_HI:
        .byte $00, $00, $01, $01, $01, $01, $01, $00
        .byte $00, $00, $01, $01, $01, $01, $01, $00
SMS_BAS_LO:
        .byte $AC, $AC, $D9, $02, $C1, $C1, $F4, $02
        .byte $AC, $AC, $C1, $D9, $F4, $F4, $D9, $C1
; 16-step TI SN76489 10-bit period latch ($80/$A0/$C0 | low4) + high6 bytes at 3.579545 MHz
SMS_PSG_L0:
        .byte $8C, $84, $8D, $86, $8E, $86, $8D, $84
        .byte $88, $82, $8F, $86, $8C, $86, $8F, $82
SMS_PSG_H0:
        .byte $1A, $15, $11, $0E, $0C, $0E, $11, $15
        .byte $17, $13, $0F, $0D, $0B, $0D, $0F, $13
SMS_PSG_L1:
        .byte $A4, $AD, $A6, $AE, $A6, $AD, $A4, $AC
        .byte $A2, $AF, $A6, $AC, $A6, $AF, $A2, $A8
SMS_PSG_H1:
        .byte $15, $11, $0E, $0C, $0E, $11, $15, $1A
        .byte $13, $0F, $0D, $0B, $0D, $0F, $13, $17
SMS_PSG_L2:
        .byte $C8, $C8, $C4, $CA, $C0, $C0, $C6, $CA
        .byte $C8, $C8, $C0, $C4, $C6, $C6, $C4, $C0
SMS_PSG_H2:
        .byte $35, $35, $2B, $23, $2F, $2F, $26, $23
        .byte $35, $35, $2F, $2B, $26, $26, $2B, $2F
"""


def build_p78_sms_gg_emu2413_emu76489_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Sega Master System / Game Gear with lifted Z80 driving MIT emu2413 + MIT emu76489."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_sms_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu2413_dir = FIXTURES_P77 / "emu2413"
    emu76489_dir = FIXTURES_P78 / "emu76489"
    up_sha = _sha256_lf(emu2413_dir / "emu2413.c")

    code, lbls = assemble_z80(SMS_P78_Z80_ASM, origin=0x0000)
    drv = LoadedDriver(
        name="sms_horizon_jet_p78.sms",
        source_path="upstream_source_emu2413_emu76489",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="Z80_SMS_ROM",
        arch="z80",
        image_base=0x0000,
        entry_va=lbls["sms_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x0000, len(code), len(code), 0x60000020)],
    )
    res = lift_z80_driver(
        drv, prefix="p78sms", extra_roots=[lbls["sms_init"], lbls["sms_step"]], strict=True
    )
    if res.unsupported:
        raise RuntimeError(f"SMS Z80 unsupported ops: {res.unsupported[:6]}")
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "p78sms")
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
#include "emu2413.h"
#include "emu76489.h"
extern void p77_heap_reset(void);

static uint8_t g_z80_ram[65536];
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static OPLL *g_opll = (OPLL *)0;
static SNG  *g_sng  = (SNG *)0;
static uint8_t g_pad = 0u, g_fm_adr = 0u;
static uint32_t g_vdp_w = 0u, g_psg_w = 0u, g_fm_w = 0u, g_prev_mode = 99u;
static float g_p78_lp_l = 0.0f, g_p78_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_ch_vu[9];
static float g_haas[16];
static uint32_t g_hp = 0u;

static uint32_t sms_mem_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; uint32_t p = a & 0xFFFFu;
    if (w == 1) return g_z80_ram[p];
    return (uint32_t)g_z80_ram[p] | ((uint32_t)g_z80_ram[(p + 1u) & 0xFFFFu] << 8);
}}
static void sms_mem_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; uint32_t p = a & 0xFFFFu;
    g_z80_ram[p] = (uint8_t)(v & 0xFFu);
    if (w >= 2) g_z80_ram[(p + 1u) & 0xFFFFu] = (uint8_t)((v >> 8) & 0xFFu);
}}
static uint32_t sms_io_r(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0xDCu) return (uint32_t)g_pad;
    return 0u;
}}
static void sms_io_w(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t p = (uint8_t)(port & 0xFFu);
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (p == 0xBEu || p == 0xBFu) g_vdp_w++;
    else if (p == 0x7Fu) {{ if (g_sng) SNG_writeIO(g_sng, v); g_psg_w++; }}
    else if (p == 0xF0u) {{ g_fm_adr = v; g_fm_w++; }}
    else if (p == 0xF1u) {{ if (g_opll) OPLL_writeReg(g_opll, g_fm_adr, v); g_fm_w++; }}
}}
static void sms_call(uint16_t va) {{
    g_cpu.sp = 0xDFF0u; g_cpu.halted = 0; p78sms_call(&g_cpu, va);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_vdp_w = 0u; g_psg_w = 0u; g_fm_w = 0u; g_fm_adr = 0u; g_prev_mode = 99u;
    g_p78_lp_l = 0.0f; g_p78_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u; g_hp = 0u;
    memset(g_ch_vu, 0, sizeof(g_ch_vu));
    memset(g_haas, 0, sizeof(g_haas));
    memset(g_z80_ram, 0, sizeof(g_z80_ram));
    memcpy(g_z80_ram, p78sms_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sms_mem_r; g_bus.mmio_write = sms_mem_w;
    g_bus.port_in = sms_io_r; g_bus.port_out = sms_io_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    p77_heap_reset();
    dsp_reset_reverb();
    g_opll = OPLL_new(3579545u, 44100u);
    if (g_opll) {{ OPLL_reset(g_opll); OPLL_setChipType(g_opll, 0); }}
    g_sng = SNG_new(3579545u, 44100u);
    if (g_sng) {{ SNG_reset(g_sng); SNG_writeGGIO(g_sng, 0xFFu); }}
    sms_call(0x{lbls["sms_init"]:04x}u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;
    g_pad = (uint8_t)(input_mask & 31u);
    sms_call(0x{lbls["sms_step"]:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_vdp_w + g_fm_w + g_psg_w;

    int32_t jx = (int32_t)g_z80_ram[0xC001];
    int32_t jy = (int32_t)g_z80_ram[0xC002];
    int32_t fire = (int32_t)g_z80_ram[0xC003];
    int32_t score = (int32_t)g_z80_ram[0xC004];
    int32_t scroll = (int32_t)g_z80_ram[0xC005];
    int32_t tx = (int32_t)g_z80_ram[0xC007];

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    float vu_acc[9] = {{ 0,0,0,0,0,0,0,0,0 }};
    float fm_gain = (mode == 1u) ? 0.25f : 0.85f;
    float psg_gain = (mode == 1u) ? 0.88f : 0.32f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        int16_t fm_raw = g_opll ? OPLL_calc(g_opll) : 0;
        int32_t gg_st[2] = {{ 0, 0 }};
        if (g_sng) SNG_calc_stereo(g_sng, gg_st);
        if (g_opll) {{
            for (int c = 0; c < 6; c++) {{
                int32_t co = (int32_t)g_opll->ch_out[c]; if (co < 0) co = -co;
                vu_acc[c] += (float)co;
            }}
        }}
        if (g_sng) {{
            for (int c = 0; c < 3; c++) {{
                int32_t co = (int32_t)g_sng->ch_out[c]; if (co < 0) co = -co;
                vu_acc[6 + c] += (float)co;
            }}
        }}
        float fm_s = (float)fm_raw * (1.0f / 6800.0f) * fm_gain;
        float pl = (float)gg_st[0] * (1.0f / 20000.0f) * psg_gain;
        float pr = (float)gg_st[1] * (1.0f / 20000.0f) * psg_gain;
        float dr = g_haas[(g_hp + 9u) & 15u];
        g_haas[g_hp & 15u] = fm_s; g_hp++;
        float ml = fm_s * 0.88f + dr * 0.16f + pl;
        float mr = dr * 0.88f + fm_s * 0.16f + pr;
        g_p78_lp_l += 0.34f * (ml - g_p78_lp_l);
        g_p78_lp_r += 0.34f * (mr - g_p78_lp_r);
        dsp_write_sample(i, g_p78_lp_l, g_p78_lp_r, 0.16f, 0.24f, 0.82f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
    for (int c = 0; c < 9; c++) {{
        float scale = (c < 6) ? (1.0f / 700.0f) : (1.0f / 2200.0f);
        float lvl = (vu_acc[c] / 735.0f) * scale;
        if (lvl > 1.0f) lvl = 1.0f;
        g_ch_vu[c] = g_ch_vu[c] * 0.45f + lvl * 0.55f;
    }}

    fb_clear(14, 14, 18);
    hw_vgrad(0, 0, 320, 14, 34, 34, 42, 16, 16, 22);
    fb_hline(0, 320, 14, 218, 42, 48);
    hw_text_sh(8, 3, "SEGA MASTER SYSTEM / GAME GEAR", 242, 244, 250, 1);
    fb_text(264, 3, "MIT FM", 255, 108, 98, 1);

    if (mode == 0u) {{
        hw_brushed_panel(6, 18, 212, 156, 20, 20, 26, 210, 46, 52);
        hw_vgrad(10, 22, 204, 58, 24, 54, 148, 118, 184, 244);
        for (int mx = 0; mx < 204; mx += 12) {{
            int32_t mh = 10 + (((mx + scroll) * 7) & 15);
            fb_rect(10 + mx, 80 - mh, 12, mh, 62, 54, 128);
        }}
        for (int ry = 0; ry < 90; ry += 4) {{
            int32_t stripe = ((ry + (scroll >> 1)) / 8) & 1;
            int32_t band_w = 10 + (ry >> 2);
            for (int rx = 0; rx < 204; rx += band_w) {{
                int32_t col_i = ((rx / band_w) + stripe) & 1;
                fb_rect(10 + rx, 80 + ry, band_w, 4, col_i ? 44 : 96, col_i ? 172 : 228, col_i ? 74 : 112);
            }}
        }}
        int32_t sx = 12 + (tx * 180) / 184;
        fb_circle(sx, 68, 8, 236, 62, 82, 1);
        fb_circle(sx, 68, 4, 255, 228, 116, 1);
        if (fire > 0) {{
            int32_t px = 12 + (jx * 184) / 188;
            int32_t py = 24 + (jy * 130) / 136;
            for (int w = -2; w <= 2; w++) {{
                fb_line(px - 6 + w, py, sx + w, 68, 255, 244, 116, 0);
                fb_line(px + 6 + w, py, sx + w, 68, 118, 246, 255, 0);
            }}
            fb_circle(sx, 68, 13, 255, 224, 96, 1);
            fb_circle(sx, 68, 7, 255, 255, 255, 1);
        }}
        int32_t px = 12 + (jx * 184) / 188;
        int32_t py = 24 + (jy * 130) / 136;
        fb_rect(px - 10, py + 2, 20, 5, 232, 238, 248);
        fb_rect(px - 5, py - 5, 10, 8, 216, 46, 56);
        fb_rect(px - 2, py - 3, 4, 4, 118, 238, 255);
        fb_text(14, 25, "SMS VDP + YM2413 SCR:", 255, 236, 128, 1);
        fb_num(146, 25, score, 255, 255, 255, 1);
    }} else if (mode == 1u) {{
        /* Photorealistic Sculpted 1990 Sega Game Gear Pebble-Graphite Handheld Shell! */
        hh_shell(6, 20, 212, 152, 22, 64, 68, 78, 30, 34, 42);
        /* Recessed glossy dark-slate screen hood & iconic 3-color RGB Sega Game Gear emblem */
        hh_shell(48, 25, 128, 120, 8, 34, 38, 46, 18, 20, 26);
        fb_circle(80, 31, 3, 226, 48, 54, 1);
        fb_circle(89, 31, 3, 46, 198, 86, 1);
        fb_circle(98, 31, 3, 48, 128, 246, 1);
        fb_text(106, 28, "GAME GEAR", 224, 230, 238, 1);
        /* Ruby Power LED + Dot-Matrix Speaker Grille on Left Grip */
        hh_led_glow(24, 42, 2, 255, 48, 54, 1);
        fb_text(14, 49, "PWR", 152, 162, 178, 1);
        hh_speaker_dots(15, 118, 5, 4, 4, 78, 84, 96);
        /* Recessed Backlit 3.2" Color TFT Screen Bezel + Live RGB444 Palette Demo */
        hh_screen_bezel(54, 40, 116, 98, 22, 24, 30);
        fb_rect(54, 40, 116, 98, 12, 26, 52);
        for (int y = 0; y < 86; y++) {{
            float ph = (float)y * 0.048f + (float)g_frame_num * 0.045f;
            uint8_t r = (uint8_t)((((int32_t)(127.0f + 120.0f * q_sinf(ph)) & 255) >> 4) * 17);
            uint8_t g = (uint8_t)((((int32_t)(127.0f + 120.0f * q_sinf(ph * 0.8f + 2.1f)) & 255) >> 4) * 17);
            uint8_t b = (uint8_t)((((255 - y * 2) & 255) >> 4) * 17);
            fb_hline(56, 168, 42 + y, r, g, b);
        }}
        int32_t gx = 60 + (jx * 96) / 188;
        int32_t gy = 48 + (jy * 70) / 136;
        fb_circle(gx, gy, 7, 255, 242, 116, 1);
        fb_circle(gx, gy, 4, 226, 48, 56, 1);
        fb_text(58, 129, "RGB444 + EMU76489", 255, 244, 168, 1);
        hh_glass_glare(54, 40, 116, 98);
        /* Sculpted Beveled 8-Way Sega D-Pad on Left Wing */
        hh_dpad_cross(28, 88, 11, 7, 36, 38, 44, input_mask & 15u);
        /* Iconic Angled Blue START Button + Raised Glossy 1 & 2 Buttons on Right Wing */
        hh_button(196, 62, 5, 42, 118, 232, 0);
        fb_text(184, 50, "START", 172, 182, 198, 1);
        hh_button(188, 102, 6, 36, 38, 44, (input_mask & 16u) != 0u);
        hh_button(202, 88, 6, 36, 38, 44, 0);
        fb_text(186, 111, "1", 184, 194, 210, 1);
        fb_text(200, 97, "2", 184, 194, 210, 1);
        fb_text(30, 150, "1990 SEGA GAME GEAR STEREO", 192, 206, 224, 1);
    }} else {{
        hw_brushed_panel(6, 18, 212, 156, 14, 16, 26, 212, 54, 62);
        fb_text(14, 24, "MIT EMU2413 FM + EMU76489 PSG", 255, 212, 98, 1);
        for (int ch = 0; ch < 9; ch++) {{
            int32_t bx = 14 + ch * 22;
            int32_t bh = 6 + (int32_t)(g_ch_vu[ch] * 50.0f);
            if (bh > 56) bh = 56;
            fb_rect(bx, 38, 17, 58, 18, 22, 34);
            fb_rect(bx + 2, 96 - bh, 13, bh, ch < 6 ? 255 : 102, ch < 6 ? 168 : 236, ch < 6 ? 72 : 255);
        }}
        fb_text(14, 104, "64-COLOR SMS VDP CRAM PALETTE:", 164, 198, 232, 1);
        for (int i = 0; i < 64; i++) {{
            uint8_t cr = (uint8_t)((i & 3) * 85);
            uint8_t cg = (uint8_t)(((i >> 2) & 3) * 85);
            uint8_t cb = (uint8_t)(((i >> 4) & 3) * 85);
            fb_rect(14 + (i & 15) * 12, 116 + (i >> 4) * 11, 10, 9, cr, cg, cb);
        }}
        fb_text(16, 161, "VDP:$BE/$BF PSG:$7F FM:$F0/$F1", 156, 232, 182, 1);
    }}

    hw_brushed_panel(222, 18, 92, 156, 18, 16, 24, 198, 46, 54);
    fb_text(227, 23, "SEGA SMS/GG", 255, 112, 104, 1);
    fb_text(227, 33, "ZILOG Z80 3.5M", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 128, 38, 44);
    fb_text(227, 69, "JET X:", 164, 178, 204, 1); fb_num(266, 69, jx, 255, 224, 102, 1);
    fb_text(227, 80, "SCORE:", 164, 178, 204, 1); fb_num(266, 80, score, 132, 246, 168, 1);
    fb_text(227, 91, "PSG W:", 164, 178, 204, 1); fb_num(266, 91, (int32_t)(g_psg_w % 100000u), 118, 238, 255, 1);
    fb_text(227, 102, "FM W:", 164, 178, 204, 1); fb_num(262, 102, (int32_t)(g_fm_w % 100000u), 255, 182, 86, 1);
    fb_hline(226, 310, 113, 128, 38, 44);
    fb_text(227, 118, "UPSTREAM:", 164, 178, 204, 1);
    fb_text(227, 128, "MIT EMU2413", 255, 214, 98, 1);
    fb_text(227, 138, "MIT EMU76489", 132, 242, 176, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 194, 222, 1);
    fb_text(227, 160, "SPACE: LASER", 174, 194, 222, 1);

    fb_hash_frame();
    return 1;
}}
'''
    from .pass79_hw_primitives import HANDHELD_HW_C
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
    host_c_p = td / "sms_host.c"
    host_o_p = td / "sms_host.o"
    opll_o_p = td / "emu2413.o"
    sng_o_p = td / "emu76489.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu2413_dir), "-I", str(emu76489_dir),
         "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu2413_dir), "-c", str(emu2413_dir / "emu2413.c"), "-o", str(opll_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu76489_dir), "-c", str(emu76489_dir / "emu76489.c"), "-o", str(sng_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), opll_o_p, sng_o_p], out_wasm, td
    )
    return {
        "key": "sega_master_system_gamegear",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT emu2413.c + emu76489.c ({insns} Z80 insns, {blks} blks)",
        "upstreamSha256": up_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 4. SINCLAIR ZX SPECTRUM 48K / 128K (UPSTREAM SOURCE: MIT emu2149 AY-3-8912)
# =============================================================================

def build_p78_zx_spectrum_emu2149_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build ZX Spectrum 48K/128K with lifted Z80 writing real $FFFD/$BFFD into MIT emu2149.c."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_zx_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu_dir = FIXTURES_P77 / "emu2149"
    emu_sha = _sha256_lf(emu_dir / "emu2149.c")

    code, lbls = assemble_z80(ZX_Z80_ASM, origin=0x8000)
    drv = LoadedDriver(
        name="zx_cavern_z80.bin",
        source_path="upstream_source_emu2149",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="ZX_Z80",
        arch="z80",
        image_base=0x8000,
        entry_va=lbls["zx_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x8000, len(code), len(code), 0x60000020)],
        exports={"zx_init": lbls["zx_init"], "zx_step_frame": lbls["zx_step_frame"]},
    )
    res = lift_z80_driver(
        drv, prefix="zx78", extra_roots=[lbls["zx_step_frame"]], strict=True, embed_image=True
    )
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "zx78")
    insns = res.insn_count
    blks = res.block_count

    host_c = f'''
#include "emu2149.h"
extern void p77_heap_reset(void);

static uint8_t  g_zx_ram[65536];
static uint8_t  g_kempston = 0u, g_ula_fe = 1u, g_ay_sel = 0u;
static uint32_t g_ula_writes = 0u, g_ay_writes = 0u, g_prev_mode = 99u;
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static PSG *g_psg = (PSG *)0;
static float g_beep_ph = 0.0f, g_beep_env = 0.0f, g_zx_lp_l = 0.0f, g_zx_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_ay_trace[3][48];

static const uint8_t ZX_PAL[16][3] = {{
    {{  0,  0,  0}}, {{  0,  0,215}}, {{215,  0,  0}}, {{215,  0,215}},
    {{  0,215,  0}}, {{  0,215,215}}, {{215,215,  0}}, {{215,215,215}},
    {{  0,  0,  0}}, {{  0,  0,255}}, {{255,  0,  0}}, {{255,  0,255}},
    {{  0,255,  0}}, {{  0,255,255}}, {{255,255,  0}}, {{255,255,255}}
}};

static uint32_t zx_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; return g_zx_ram[a & 0xFFFFu]; }}
static void zx_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; g_zx_ram[a & 0xFFFFu] = (uint8_t)(v & 0xFFu); }}
static uint32_t zx_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0x1Fu) return g_kempston;
    return 0xFFu;
}}
static void zx_port_out(janus_bus_t *b, uint16_t port, uint32_t v, int w) {{
    (void)b; (void)w;
    uint8_t val = (uint8_t)(v & 0xFFu);
    if ((port & 0x01u) == 0u) {{
        g_ula_fe = val; g_ula_writes++;
        if (val & 0x10u) g_beep_env = 0.65f;
    }} else if ((port & 0xFFu) == 0xFDu) {{
        if ((g_cpu.b & 0xC0u) == 0xC0u) g_ay_sel = val & 0x0Fu;
        else if ((g_cpu.b & 0xC0u) == 0x80u) {{
            if (g_psg) PSG_writeReg(g_psg, g_ay_sel & 0x0Fu, val);
            g_ay_writes++;
        }}
    }}
}}

static void draw_zx_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 16, 28, 30, 36, 12, 14, 18);
    fb_hline(0, 320, 15, 76, 82, 96);
    fb_text(6, 4, "SINCLAIR", 184, 192, 206, 1);
    fb_text(60, 4, mode == 1u ? "ZX 128K (MIT EMU2149)" : "ZX SPECTRUM 48K/128K", 248, 250, 255, 1);
    static const uint8_t RB[4][3] = {{ {{236,36,42}}, {{250,214,34}}, {{36,214,72}}, {{36,214,242}} }};
    for (int s = 0; s < 4; s++) {{
        for (int32_t y = 1; y < 15; y++) {{
            int32_t x0 = 248 + s * 14 - (y >> 1);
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
    g_ula_writes = 0u; g_ay_writes = 0u; g_kempston = 0u; g_ula_fe = 1u; g_ay_sel = 0u; g_prev_mode = 99u;
    g_beep_env = 0.0f; g_zx_lp_l = 0.0f; g_zx_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_zx_ram, 0, sizeof(g_zx_ram));
    memset(g_ay_trace, 0, sizeof(g_ay_trace));
    memcpy(g_zx_ram + ZX78_IMAGE_BASE, zx78_image_bytes, ZX78_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = zx_mmio_r; g_bus.mmio_write = zx_mmio_w;
    g_bus.port_in = zx_port_in; g_bus.port_out = zx_port_out;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.sp = 0xDFF0u;
    p77_heap_reset();
    dsp_reset_reverb();
    /* Authentic Sinclair ZX Spectrum 128K AY-3-8912 clock = 1.7734 MHz */
    g_psg = PSG_new(1773400u, 44100u);
    if (g_psg) {{
        PSG_setVolumeMode(g_psg, 2);
        PSG_reset(g_psg);
        PSG_writeReg(g_psg, 0, 0xFEu); PSG_writeReg(g_psg, 1, 0x00u);
        PSG_writeReg(g_psg, 2, 0xCAu); PSG_writeReg(g_psg, 3, 0x00u);
        PSG_writeReg(g_psg, 4, 0xFCu); PSG_writeReg(g_psg, 5, 0x01u);
        PSG_writeReg(g_psg, 7, 0x38u);
        PSG_writeReg(g_psg, 8, 12u); PSG_writeReg(g_psg, 9, 10u); PSG_writeReg(g_psg, 10, 11u);
    }}
    zx78_call(&g_cpu, ZX78_EXPORT_ZX_INIT);
    g_audio_frames = 735u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;
    uint8_t k = 0u;
    if (input_mask & 2u)  k |= 0x01u;
    if (input_mask & 1u)  k |= 0x02u;
    if (input_mask & 8u)  k |= 0x04u;
    if (input_mask & 4u)  k |= 0x08u;
    if (input_mask & 16u) k |= 0x10u;
    g_kempston = k;

    g_cpu.halted = 0;
    zx78_call(&g_cpu, ZX78_EXPORT_ZX_STEP_FRAME);
    g_frame_num++;
    g_gpu_packets = g_ula_writes + g_ay_writes + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    float bf = 520.0f + (float)g_zx_ram[0x600C] * 38.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_psg) (void)PSG_calc(g_psg);
        float c0 = g_psg ? (float)g_psg->ch_out[0] * (1.0f / 14500.0f) : 0.0f;
        float c1 = g_psg ? (float)g_psg->ch_out[1] * (1.0f / 14500.0f) : 0.0f;
        float c2 = g_psg ? (float)g_psg->ch_out[2] * (1.0f / 14500.0f) : 0.0f;
        g_beep_ph += bf * (1.0f / 44100.0f); if (g_beep_ph >= 1.0f) g_beep_ph -= 1.0f;
        float bp = ((g_beep_ph < 0.50f) ? 1.0f : -1.0f) * g_beep_env * 0.06f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t s = i / 15u;
            g_ay_trace[0][s] = c0 * 2.8f;
            g_ay_trace[1][s] = c1 * 3.2f;
            g_ay_trace[2][s] = c2 * 3.0f;
        }}
        float ml = c0 * 0.72f + c1 * 0.56f + c2 * 0.32f + bp;
        float mr = c0 * 0.32f + c1 * 0.56f + c2 * 0.72f + bp;
        g_zx_lp_l += 0.34f * (ml - g_zx_lp_l);
        g_zx_lp_r += 0.34f * (mr - g_zx_lp_r);
        dsp_write_sample(i, g_zx_lp_l, g_zx_lp_r, 0.16f, 0.24f, 0.78f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
        g_beep_env *= 0.9980f;
    }}

    fb_clear(10, 12, 16);
    draw_zx_bezel(mode);

    uint8_t hx = g_zx_ram[0x6002], hy = g_zx_ram[0x6003];
    uint16_t score = (uint16_t)g_zx_ram[0x6006] | ((uint16_t)g_zx_ram[0x6007] << 8);
    uint8_t gems = g_zx_ram[0x6008];
    uint8_t d0x = g_zx_ram[0x6009], d1x = g_zx_ram[0x600A];
    uint8_t bank = g_zx_ram[0x6010] & 7u;

    if (mode == 0u) {{
        for (int32_t y = 17; y < 166; y++) {{
            int stripe = (((y + (int32_t)(g_frame_num >> 1)) / 5) & 1);
            int load_band = (y < 24 || y >= 158);
            uint8_t br = load_band ? (stripe ? 215 : 0) : 0;
            uint8_t bg = load_band ? (stripe ? 0 : 215) : (stripe ? 185 : 32);
            uint8_t bb = load_band ? (stripe ? 0 : 215) : (stripe ? 215 : 168);
            fb_rect(3, y, 214, 1, br, bg, bb);
        }}
        int32_t vx = 10, vy = 24, vw = 200, vh = 134;
        fb_rect(vx, vy, vw, vh, 0, 0, 8);
        for (int tx = 0; tx < 25; tx++) {{
            uint8_t attr = g_zx_ram[0x5800u + (uint32_t)tx];
            uint8_t col_i = (attr & 7u) | ((attr & 0x40u) ? 8u : 0u);
            fb_rect(vx + tx * 8, vy + 2, 7, 5, ZX_PAL[col_i][0], ZX_PAL[col_i][1], ZX_PAL[col_i][2]);
        }}
        for (int s = 0; s < 22; s++) {{
            int32_t sx = vx + 6 + ((s * 37 + (int32_t)g_frame_num) % (vw - 12));
            int32_t sy = vy + 12 + ((s * 23) % 72);
            uint8_t ci = 9 + ((s + (int)(g_frame_num >> 3)) % 7);
            fb_px(sx, sy, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
        }}
        for (int px = 0; px < 25; px++) {{
            fb_rect(vx + px * 8, vy + 114, 7, 7, 255, 42, 42);
            fb_rect(vx + px * 8, vy + 122, 7, 5, 180, 0, 0);
        }}
        for (int px = 3; px < 9; px++) fb_rect(vx + px * 8, vy + 78, 7, 6, 0, 255, 72);
        for (int px = 14; px < 21; px++) fb_rect(vx + px * 8, vy + 66, 7, 6, 0, 255, 255);
        for (int g = 0; g < 5; g++) {{
            if (!(gems & (1u << g))) continue;
            int32_t gx = vx + ((32 + g * 48) * vw) / 256;
            int32_t gy = vy + 96 + (int32_t)(q_sinf((float)g_frame_num * 0.14f + (float)g) * 6.0f);
            uint8_t ci = 10 + ((g + (int)(g_frame_num >> 2)) % 6);
            fb_rect(gx - 2, gy - 4, 5, 8, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
            fb_rect(gx - 4, gy - 2, 9, 4, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
            fb_px(gx, gy - 1, 255, 255, 255);
        }}
        int32_t g0x = vx + ((int32_t)d0x * vw) / 256;
        int32_t g1x = vx + ((int32_t)d1x * vw) / 256;
        fb_rect(g0x - 4, vy + 67, 9, 10, 255, 0, 255); fb_rect(g0x - 2, vy + 69, 5, 3, 255, 255, 0);
        fb_rect(g1x - 4, vy + 55, 9, 10, 0, 255, 255); fb_rect(g1x - 2, vy + 57, 5, 3, 255, 0, 0);
        int32_t ex = vx + ((int32_t)hx * vw) / 256;
        int32_t ey = vy + 107 - ((132 - (int32_t)hy) * 11) / 10;
        fb_rect(ex - 4, ey - 10, 9, 5, 255, 255, 0);
        fb_rect(ex - 3, ey - 5,  7, 6, 0, 255, 255);
        int leg = ((g_frame_num >> 2) & 1u) ? 2 : 0;
        fb_rect(ex - 3, ey + 1, 2, 4 + leg, 255, 255, 255);
        fb_rect(ex + 2, ey + 1, 2, 6 - leg, 255, 255, 255);
        fb_text(vx + 6, vy + 10, "CAVERN", 0, 255, 255, 1);
        fb_text(vx + 114, vy + 10, "SCR:", 255, 255, 0, 1);
        fb_num(vx + 142, vy + 10, (int32_t)score, 255, 255, 255, 1);
    }} else if (mode == 1u) {{
        hw_metal_panel(4, 18, 212, 146, 22, 24, 32, 10, 12, 18);
        fb_text(10, 23, "ZX 128K MIT EMU2149 AY-3-8912", 255, 232, 86, 1);
        for (int fin = 0; fin < 7; fin++) {{
            fb_rect(198, 24 + fin * 19, 14, 12, 44, 48, 58);
            fb_hline(198, 212, 24 + fin * 19, 88, 96, 112);
        }}
        static const uint8_t AYR[3] = {{255, 72, 118}}, AYG[3] = {{82, 246, 255}}, AYB[3] = {{88, 255, 128}};
        static const char *AYN[3] = {{ "CH A MELODY", "CH B HARMNY", "CH C BASS  " }};
        for (int ch = 0; ch < 3; ch++) {{
            int32_t sy = 36 + ch * 36;
            fb_rect(10, sy, 182, 30, 8, 10, 16);
            fb_rect_outline(10, sy, 182, 30, 56, 66, 86);
            fb_text(14, sy + 3, AYN[ch], AYR[ch], AYG[ch], AYB[ch], 1);
            int32_t py_prev = sy + 18;
            for (int k = 0; k < 48; k++) {{
                int32_t px = 16 + k * 3;
                int32_t py = sy + 18 - (int32_t)(g_ay_trace[ch][k] * 11.0f);
                if (py < sy + 11) py = sy + 11; if (py > sy + 27) py = sy + 27;
                if (k > 0) fb_line(px - 3, py_prev, px, py, AYR[ch], AYG[ch], AYB[ch], 0);
                py_prev = py;
            }}
        }}
        fb_text(10, 147, "128K BANKS:", 148, 198, 232, 1);
        for (int b = 0; b < 8; b++) {{
            int lit = ((int)bank == b);
            fb_rect(82 + b * 14, 146, 11, 9, lit ? 0 : 28, lit ? 236 : 34, lit ? 255 : 46);
            char bc[2] = {{ (char)('0' + b), 0 }};
            fb_text(85 + b * 14, 147, bc, lit ? 10 : 180, lit ? 12 : 196, lit ? 18 : 216, 1);
        }}
    }} else {{
        hw_metal_panel(4, 18, 212, 146, 16, 18, 28, 8, 10, 16);
        fb_text(10, 23, "ULA $5800 ATTRIBUTE RAM (32x24)", 0, 248, 255, 1);
        for (int ty = 0; ty < 18; ty++) {{
            for (int tx = 0; tx < 32; tx++) {{
                uint8_t attr = g_zx_ram[0x5800u + (uint32_t)(ty * 32 + tx)];
                uint8_t bri = (attr & 0x40u) ? 8u : 0u;
                uint8_t ink = (attr & 7u) | bri;
                uint8_t pap = ((attr >> 3) & 7u) | bri;
                int32_t cx = 10 + tx * 6, cy = 35 + ty * 5;
                if (attr == 0x01u) fb_rect(cx, cy, 5, 4, 14, 18, 42);
                else {{
                    fb_rect(cx, cy, 5, 4, ZX_PAL[pap][0] ? ZX_PAL[pap][0] : (ZX_PAL[ink][0] >> 1),
                                         ZX_PAL[pap][1] ? ZX_PAL[pap][1] : (ZX_PAL[ink][1] >> 1),
                                         ZX_PAL[pap][2] ? ZX_PAL[pap][2] : (ZX_PAL[ink][2] >> 1));
                    fb_rect(cx + 1, cy + 1, 3, 2, ZX_PAL[ink][0], ZX_PAL[ink][1], ZX_PAL[ink][2]);
                }}
            }}
        }}
        fb_text(10, 129, "15-COLOR ULA PALETTE (NORM/BRI):", 255, 224, 96, 1);
        for (int c = 0; c < 16; c++) {{
            fb_rect(10 + c * 12, 140, 10, 14, ZX_PAL[c][0], ZX_PAL[c][1], ZX_PAL[c][2]);
            fb_rect_outline(10 + c * 12, 140, 10, 14, 72, 82, 98);
        }}
    }}

    hw_metal_panel(220, 18, 96, 146, 22, 24, 34, 12, 14, 20);
    fb_text(224, 22, "Z80A 3.5MHZ", 0, 244, 255, 1);
    fb_text(224, 32, "{insns} Z80 OPS", 130, 245, 175, 1);
    fb_text(224, 42, "{blks} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 54, "AF:$", 156, 184, 214, 1); fb_hex16(248, 54, (uint16_t)(((uint16_t)g_cpu.a << 8) | g_cpu.f), 255, 224, 110);
    fb_text(224, 64, "HL:$", 156, 184, 214, 1); fb_hex16(248, 64, (uint16_t)((g_cpu.h << 8) | g_cpu.l), 118, 236, 255);
    fb_text(224, 74, "BC:$", 156, 184, 214, 1); fb_hex16(248, 74, (uint16_t)((g_cpu.b << 8) | g_cpu.c), 118, 236, 255);
    fb_text(224, 86, "ULA $FE:", 156, 184, 214, 1); fb_hex8(274, 86, g_ula_fe, 255, 224, 110);
    fb_text(224, 98, "AY WR:", 156, 184, 214, 1); fb_num(264, 98, (int32_t)(g_ay_writes & 0x7FFFFFFFu), 124, 246, 168, 1);
    fb_text(224, 110, "SCORE:", 156, 184, 214, 1); fb_num(264, 110, (int32_t)score, 255, 232, 92, 1);
    fb_text(224, 124, "MIT EMU2149", 248, 186, 86, 1);
    fb_text(224, 136, "ARROWS+SPACE", 162, 198, 224, 1);
    fb_text(224, 148, "ZERO ZX ROM", 128, 245, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    host_c_p = td / "zx_host.c"
    host_o_p = td / "zx_host.o"
    emu_o_p = td / "emu2149.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu2149.c"), "-o", str(emu_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), emu_o_p], out_wasm, td
    )
    return {
        "key": "zx_spectrum_ula_ay",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT digital-sound-antiques/emu2149 emu2149.c ({insns} Z80 insns, {blks} blks)",
        "upstreamSha256": emu_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 5. ATARI 520ST / 1040ST (UPSTREAM SOURCE: MIT emu2149 YM2149F)
# =============================================================================

def build_p78_atari_st_emu2149_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Atari 520ST/1040ST with lifted M68k writing real $FF8800/$FF8802 into MIT emu2149.c."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_st_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu_dir = FIXTURES_P77 / "emu2149"
    emu_sha = _sha256_lf(emu_dir / "emu2149.c")

    code = _assemble_atari_st_m68k()
    drv = LoadedDriver(
        name="atari_st_shifter_68k.bin",
        source_path="upstream_source_emu2149",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="ATARI_ST_68K",
        arch="m68k",
        image_base=0x00010000,
        entry_va=0x00010000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00010000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="st78", strict=True, embed_image=True)
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "st78", res.discovered_vas)
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
#include "emu2149.h"
extern void p77_heap_reset(void);

static uint8_t  g_st_rom[4096];
static uint8_t  g_st_ram[65536];
static uint16_t g_shifter_pal[16];
static uint32_t g_ym_sel = 0u, g_shifter_writes = 0u, g_ym_writes = 0u, g_prev_mode = 99u;
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static PSG *g_psg = (PSG *)0;
static float g_ym_lp_l = 0.0f, g_ym_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_ym_scope[3][48];

static uint32_t st_r32_ram(uint32_t off) {{
    return ((uint32_t)g_st_ram[off] << 24) | ((uint32_t)g_st_ram[off+1u] << 16)
         | ((uint32_t)g_st_ram[off+2u] << 8) | (uint32_t)g_st_ram[off+3u];
}}
static void st_w32_ram(uint32_t off, uint32_t v) {{
    g_st_ram[off] = (uint8_t)(v >> 24); g_st_ram[off+1u] = (uint8_t)(v >> 16);
    g_st_ram[off+2u] = (uint8_t)(v >> 8); g_st_ram[off+3u] = (uint8_t)v;
}}

static uint32_t st_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a >= 0x00FF8240u && a < 0x00FF8260u) {{
        uint32_t idx = (a - 0x00FF8240u) >> 1;
        return (a & 1u) ? (g_shifter_pal[idx] & 0xFFu) : ((g_shifter_pal[idx] >> 8) & 0xFFu);
    }}
    return 0u;
}}
static void st_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0x00FF8240u && a < 0x00FF8260u) {{
        uint32_t idx = (a - 0x00FF8240u) >> 1;
        if (w == 2) g_shifter_pal[idx] = (uint16_t)(v & 0x0777u);
        else if (a & 1u) g_shifter_pal[idx] = (uint16_t)((g_shifter_pal[idx] & 0x0700u) | (v & 0x0077u));
        else g_shifter_pal[idx] = (uint16_t)((g_shifter_pal[idx] & 0x0077u) | ((v & 0x07u) << 8));
        g_shifter_writes++;
    }} else if (a >= 0x00FF8800u && a < 0x00FF8810u) {{
        /* M68k big-endian MOVE.W splits into MSB (+0/+2) and LSB (+1/+3); capture real LSB reg/data bytes! */
        if ((w == 2 && (a & 3u) == 0u) || (w == 1 && (a & 3u) == 1u)) {{
            g_ym_sel = v & 15u;
        }} else if ((w == 2 && (a & 3u) == 2u) || (w == 1 && (a & 3u) == 3u)) {{
            if (g_psg) PSG_writeReg(g_psg, g_ym_sel & 15u, v & 0xFFu);
            g_ym_writes++;
        }}
    }}
}}

static void draw_st_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 17, 198, 200, 204, 152, 156, 162);
    fb_hline(0, 320, 16, 72, 76, 84);
    fb_rect(3, 2, 72, 12, 42, 46, 54);
    fb_text(6, 5, "ATARI 1040ST", 238, 244, 252, 1);
    for (int k = 0; k < 10; k++) {{
        int32_t kx = 80 + k * 21;
        int lit = ((int)mode == (k % 3) && k < 3);
        for (int32_t r = 0; r < 11; r++) {{
            int32_t skew = (10 - r) >> 2;
            fb_rect(kx + skew, 3 + r, 17, 1, lit ? 108 : 132, lit ? 196 : 136, lit ? 124 : 142);
        }}
        fb_hline(kx + 2, kx + 19, 3, 212, 216, 222);
        if (k < 9) {{
            char fk[3] = {{ 'F', (char)('1' + k), 0 }};
            fb_text(kx + 4, 5, fk, lit ? 14 : 32, lit ? 24 : 36, lit ? 18 : 42, 1);
        }} else fb_text(kx + 1, 5, "F10", 32, 36, 42, 1);
    }}
    hw_led(298, 8, 2, 56, 248, 108, 1.0f);
    hw_led(310, 8, 2, 255, 196, 52, (g_frame_num & 8u) ? 0.95f : 0.25f);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_shifter_writes = 0u; g_ym_writes = 0u; g_ym_sel = 0u; g_prev_mode = 99u;
    g_ym_lp_l = 0.0f; g_ym_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_st_rom, 0, sizeof(g_st_rom));
    memcpy(g_st_rom, st78_image_bytes, ST78_IMAGE_SIZE < sizeof(g_st_rom) ? ST78_IMAGE_SIZE : sizeof(g_st_rom));
    memset(g_st_ram, 0, sizeof(g_st_ram));
    memset(g_shifter_pal, 0, sizeof(g_shifter_pal));
    memset(g_ym_scope, 0, sizeof(g_ym_scope));
    st_w32_ram(0u, 1500u); st_w32_ram(4u, 720u); st_w32_ram(8u, 0u);
    st_w32_ram(12u, 96u);  st_w32_ram(16u, 74u);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = st_mmio_r; g_bus.mmio_write = st_mmio_w;
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_st_rom), g_st_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00020000u, (uint32_t)sizeof(g_st_ram), g_st_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00FF8000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    p77_heap_reset();
    dsp_reset_reverb();
    /* Authentic Atari ST Yamaha YM2149F clock = 2.000 MHz, 32-step YM2149 DAC */
    g_psg = PSG_new(2000000u, 44100u);
    if (g_psg) {{
        PSG_setVolumeMode(g_psg, 1);
        PSG_reset(g_psg);
        PSG_writeReg(g_psg, 0, 0x38u); PSG_writeReg(g_psg, 1, 0x02u);
        PSG_writeReg(g_psg, 2, 0x1Cu); PSG_writeReg(g_psg, 3, 0x01u);
        PSG_writeReg(g_psg, 4, 0x70u); PSG_writeReg(g_psg, 5, 0x04u);
        PSG_writeReg(g_psg, 7, 0x38u);
        PSG_writeReg(g_psg, 8, 13u); PSG_writeReg(g_psg, 9, 11u); PSG_writeReg(g_psg, 10, 12u);
    }}
    g_cpu.a[7] = 0x0002F800u; g_cpu.d[0] = 0u; g_cpu.d[1] = 0u; g_cpu.d[2] = 0u;
    st78_call(&g_cpu, 0x00010000u);
    g_audio_frames = 735u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;

    g_cpu.a[7] = 0x0002F800u;
    g_cpu.d[0] = input_mask & 31u;
    g_cpu.d[1] = g_frame_num;
    g_cpu.d[2] = mode;
    st78_call(&g_cpu, 0x00010000u);

    g_frame_num++;
    g_gpu_packets = g_shifter_writes + g_ym_writes + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_psg) (void)PSG_calc(g_psg);
        float c0 = g_psg ? (float)g_psg->ch_out[0] * (1.0f / 6800.0f) : 0.0f;
        float c1 = g_psg ? (float)g_psg->ch_out[1] * (1.0f / 6800.0f) : 0.0f;
        float c2 = g_psg ? (float)g_psg->ch_out[2] * (1.0f / 6800.0f) : 0.0f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t s = i / 15u;
            g_ym_scope[0][s] = c0 * 1.4f;
            g_ym_scope[1][s] = c1 * 1.6f;
            g_ym_scope[2][s] = c2 * 1.4f;
        }}
        float ml = c0 * 0.72f + c1 * 0.54f + c2 * 0.34f;
        float mr = c0 * 0.34f + c1 * 0.54f + c2 * 0.72f;
        g_ym_lp_l += 0.34f * (ml - g_ym_lp_l);
        g_ym_lp_r += 0.34f * (mr - g_ym_lp_r);
        dsp_write_sample(i, g_ym_lp_l, g_ym_lp_r, 0.18f, 0.26f, 0.76f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1800) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1800);
            else if (dl < -1800) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1800);
            if (dr > 1800) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1800);
            else if (dr < -1800) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1800);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}

    fb_clear(146, 150, 156);
    draw_st_bezel(mode);

    int32_t vx = 6, vy = 20, vw = 208, vh = 154;
    fb_rect(4, 18, 212, 158, 48, 52, 60);
    fb_rect_outline(4, 18, 212, 158, 212, 216, 224);

    if (mode == 0u) {{
        fb_rect(vx, vy, vw, vh, 6, 8, 16);
        for (int32_t py = 94; py < vh; py++) {{
            float z = 34.0f / (float)(py - 84);
            for (int32_t px = 0; px < vw; px++) {{
                float u = ((float)(px - vw / 2) * z * 0.055f);
                float v = z * 0.65f + (float)g_frame_num * 0.08f;
                int chk = (((int)(u + 200.0f) + (int)(v + 200.0f)) & 1);
                fb_px(vx + px, vy + py, chk ? 52 : 16, chk ? 124 : 26, chk ? 218 : 56);
            }}
        }}
        for (int b = 0; b < 5; b++) {{
            int32_t cy = vy + 46 + (int32_t)(q_sinf((float)g_frame_num * 0.065f + (float)b * 0.95f) * 32.0f);
            uint16_t p9 = g_shifter_pal[(b * 3 + 1) & 15];
            uint8_t rr = (uint8_t)(((p9 >> 8) & 7u) * 36u);
            uint8_t rg = (uint8_t)(((p9 >> 4) & 7u) * 36u);
            uint8_t rb = (uint8_t)((p9 & 7u) * 36u);
            for (int dy = -5; dy <= 5; dy++) {{
                int32_t y = cy + dy;
                if (y < vy || y >= vy + 94) continue;
                int32_t lum = 256 - (dy < 0 ? -dy : dy) * 38;
                fb_rect(vx, y, vw, 1, fb_clamp8((rr * lum) >> 8), fb_clamp8((rg * lum) >> 8), fb_clamp8((rb * lum) >> 8));
            }}
        }}
        int32_t ox = vx + (((int32_t)st_r32_ram(0u)) >> 4);
        int32_t oy = vy + (((int32_t)st_r32_ram(4u)) >> 4);
        int32_t rad = 22;
        for (int32_t dy = -rad; dy <= rad; dy++) {{
            for (int32_t dx = -rad; dx <= rad; dx++) {{
                if (dx * dx + dy * dy > rad * rad) continue;
                int32_t px = ox + dx, py = oy + dy;
                if (px < vx || px >= vx + vw || py < vy || py >= vy + vh) continue;
                float nx = (float)dx / (float)rad, ny = (float)dy / (float)rad;
                float nz = 1.0f - nx * nx - ny * ny;
                float spec = (nx * -0.45f + ny * -0.55f + nz * 0.72f);
                if (spec < 0.0f) spec = 0.0f;
                int band = (int)((ny + 1.0f) * 4.0f + (float)g_frame_num * 0.08f) & 1;
                fb_px(px, py,
                      fb_clamp8((int32_t)((band ? 110.0f : 44.0f) + spec * 195.0f)),
                      fb_clamp8((int32_t)((band ? 188.0f : 96.0f) + spec * 185.0f)),
                      fb_clamp8((int32_t)((band ? 255.0f : 196.0f) + spec * 155.0f)));
            }}
        }}
        static const char *SCR = "ATARI 1040ST 68000 SHIFTER + MIT EMU2149 YM2149F  ";
        uint32_t scr_x = st_r32_ram(20u);
        for (int i = 0; i < 32; i++) {{
            char ch = SCR[((scr_x >> 3) + (uint32_t)i) % 50u];
            int32_t sx = vx + 4 + i * 6 - (int32_t)(scr_x & 7u);
            int32_t sy = vy + 136 + (int32_t)(q_sinf((float)i * 0.35f + (float)g_frame_num * 0.12f) * 6.0f);
            if (sx >= vx && sx < vx + vw - 6) fb_glyph(sx, sy, ch, 255, 242, 112, 1);
        }}
    }} else if (mode == 1u) {{
        fb_rect(vx, vy, vw, vh, 36, 178, 72);
        fb_rect(vx, vy, vw, 11, 248, 250, 252);
        fb_hline(vx, vx + vw, vy + 11, 18, 20, 24);
        fb_text(vx + 5, vy + 2, "DESK  FILE  VIEW  OPTIONS", 16, 18, 24, 1);
        for (int d = 0; d < 2; d++) {{
            int32_t iy = vy + 18 + d * 32;
            fb_rect(vx + 8, iy, 22, 18, 246, 248, 252);
            fb_rect_outline(vx + 8, iy, 22, 18, 16, 18, 24);
            fb_rect(vx + 13, iy + 1, 12, 6, 164, 170, 180);
            fb_text(vx + 8, iy + 20, d == 0 ? "FLOP A" : "FLOP B", 248, 252, 248, 1);
        }}
        fb_rect(vx + 46, vy + 20, 154, 112, 246, 248, 252);
        fb_rect_outline(vx + 46, vy + 20, 154, 112, 16, 18, 24);
        fb_rect(vx + 47, vy + 21, 152, 11, 36, 112, 206);
        fb_text(vx + 52, vy + 23, "A:/JANUS_ST/SHIFTER", 252, 254, 255, 1);
        fb_text(vx + 52, vy + 37, "SHIFTER 9-BIT ($FF8240):", 18, 22, 30, 1);
        for (int c = 0; c < 16; c++) {{
            uint16_t p9 = g_shifter_pal[c];
            int32_t sx = vx + 52 + (c & 7) * 18, sy = vy + 49 + (c >> 3) * 18;
            fb_rect(sx, sy, 15, 14, (uint8_t)(((p9 >> 8) & 7u) * 36u), (uint8_t)(((p9 >> 4) & 7u) * 36u), (uint8_t)((p9 & 7u) * 36u));
            fb_rect_outline(sx, sy, 15, 14, 20, 22, 28);
        }}
        fb_text(vx + 52, vy + 92, "1040STF + MIT EMU2149", 32, 38, 52, 1);
        fb_text(vx + 52, vy + 104, "ZERO ATARI TOS ROM", 24, 128, 54, 1);
        fb_text(vx + 52, vy + 116, "ARROWS MOVE CURSOR", 64, 72, 92, 1);
        int32_t cx = vx + (int32_t)st_r32_ram(12u), cy = vy + (int32_t)st_r32_ram(16u);
        for (int k = 0; k < 9; k++) {{
            fb_hline(cx, cx + k + 1, cy + k, 12, 14, 18);
            if (k > 1 && k < 8) fb_hline(cx + 1, cx + k, cy + k, 255, 255, 255);
        }}
    }} else {{
        fb_rect(vx, vy, vw, vh, 10, 14, 22);
        fb_text(vx + 6, vy + 4, "MIT EMU2149 YM2149F + MIDI", 118, 238, 255, 1);
        static const uint8_t YMR[3] = {{255, 92, 138}}, YMG[3] = {{196, 236, 255}}, YMB[3] = {{64, 255, 136}};
        for (int ch = 0; ch < 3; ch++) {{
            int32_t sy = vy + 18 + ch * 32;
            fb_rect(vx + 6, sy, 196, 26, 6, 10, 16);
            fb_rect_outline(vx + 6, sy, 196, 26, 52, 68, 92);
            int32_t prev = sy + 13;
            for (int k = 0; k < 48; k++) {{
                int32_t px = vx + 10 + k * 4;
                int32_t py = sy + 13 - (int32_t)(g_ym_scope[ch][k] * 10.0f);
                if (py < sy + 2) py = sy + 2; if (py > sy + 24) py = sy + 24;
                if (k > 0) fb_line(px - 4, prev, px, py, YMR[ch], YMG[ch], YMB[ch], 0);
                prev = py;
            }}
        }}
        fb_text(vx + 8, vy + 120, "MIDI IN", 118, 246, 148, 1);
        fb_circle(vx + 72, vy + 132, 12, 26, 30, 38, 1); fb_circle(vx + 72, vy + 132, 12, 146, 158, 178, 0);
        fb_circle(vx + 66, vy + 130, 2, 86, 255, 128, 1); fb_circle(vx + 78, vy + 130, 2, 86, 255, 128, 1); fb_circle(vx + 72, vy + 125, 2, 86, 255, 128, 1);
        fb_text(vx + 104, vy + 120, "MIDI OUT", 255, 206, 84, 1);
        fb_circle(vx + 174, vy + 132, 12, 26, 30, 38, 1); fb_circle(vx + 174, vy + 132, 12, 146, 158, 178, 0);
        fb_circle(vx + 168, vy + 130, 2, 255, 212, 86, 1); fb_circle(vx + 180, vy + 130, 2, 255, 212, 86, 1); fb_circle(vx + 174, vy + 125, 2, 255, 212, 86, 1);
        fb_text(vx + 8, vy + 136, "31.25 KBAUD", 168, 206, 232, 1);
    }}

    hw_metal_panel(220, 18, 96, 158, 34, 38, 46, 18, 20, 26);
    fb_text(224, 23, "M68000 8MHZ", 118, 224, 255, 1);
    fb_text(224, 33, "{insns} 68K OPS", 130, 245, 175, 1);
    fb_text(224, 43, "{blks} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 55, "SHIFTER W:", 156, 184, 214, 1);
    fb_num(224, 65, (int32_t)(g_shifter_writes & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 77, "YM2149 W:", 156, 184, 214, 1);
    fb_num(224, 87, (int32_t)(g_ym_writes & 0x7FFFFFFFu), 118, 238, 255, 1);
    fb_text(224, 99, "MIT EMU2149", 124, 248, 162, 1);
    fb_text(224, 110, "2.000 MHZ", 255, 218, 98, 1);
    fb_text(224, 122, "SHIFTER 9B:", 156, 184, 214, 1);
    for (int c = 0; c < 8; c++) {{
        uint16_t p9 = g_shifter_pal[c];
        fb_rect(224 + c * 11, 132, 9, 9, (uint8_t)(((p9>>8)&7u)*36u), (uint8_t)(((p9>>4)&7u)*36u), (uint8_t)((p9&7u)*36u));
    }}
    fb_text(224, 148, "WASD + SPACE", 162, 198, 224, 1);
    fb_text(224, 160, "ZERO TOS ROM", 128, 246, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    host_c_p = td / "st_host.c"
    host_o_p = td / "st_host.o"
    emu_o_p = td / "emu2149.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu2149.c"), "-o", str(emu_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), emu_o_p], out_wasm, td
    )
    return {
        "key": "atari_st_shifter_ym2149",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT digital-sound-antiques/emu2149 emu2149.c ({insns} M68k insns, {blks} blks)",
        "upstreamSha256": emu_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 6. ACORN BBC MICRO MODEL B (UPSTREAM BINARY: MIT 1993 mattgodbolt/onslaught
#    + UNMODIFIED MIT digital-sound-antiques/emu76489 TI SN76489)
# =============================================================================

def build_p78_bbc_onslaught_emu76489_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build BBC Micro Model B running unmodified MIT 1993 mattgodbolt/onslaught + MIT emu76489."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_bbc_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu_dir = FIXTURES_P78 / "emu76489"

    bin_path = FIXTURES_P67_W2 / "bbc" / "Game.bin"
    raw = bin_path.read_bytes()
    bin_sha = hashlib.sha256(raw).hexdigest()
    asset_loads = [
        ("digits", 0x0B40, (FIXTURES_P67_W2 / "bbc" / "Digits.bin").read_bytes()),
        ("maps",   0x2B80, (FIXTURES_P67_W2 / "bbc" / "Maps.bin").read_bytes()),
        ("scene",  0x3C80, (FIXTURES_P67_W2 / "bbc" / "Scene.bin").read_bytes()),
        ("you",    0x3E60, (FIXTURES_P67_W2 / "bbc" / "You.bin").read_bytes()),
        ("monst",  0x3F80, (FIXTURES_P67_W2 / "bbc" / "Monst.bin").read_bytes()),
    ]
    asset_arrays_c = "\n".join(
        f"static const uint8_t bbc_asset_{nm}[{len(b)}] = {{"
        + ",".join(str(x) for x in b) + "};"
        for nm, _va, b in asset_loads
    )
    asset_copies_c = "\n    ".join(
        f"memcpy(g_bbc_ram + 0x{va:04x}u, bbc_asset_{nm}, {len(b)}u);"
        for nm, va, b in asset_loads
    )
    load_addr = 0x1100
    entry_va = 0x1708
    irq_va = 0x24C0

    drv = LoadedDriver(
        name="Game.bin",
        source_path=str(bin_path),
        sha256=bin_sha,
        raw_size=len(raw),
        fmt="BBC_BIN",
        arch="mos6502",
        image_base=load_addr,
        entry_va=entry_va,
        image=bytearray(raw),
        sections=[SectionInfo(".bbc", load_addr, len(raw), len(raw), 0x60000020)],
        exports={"MAIN": entry_va, "IRQ": irq_va},
    )
    extra_roots = [entry_va, irq_va]
    for tbl_va, n_ent in ((0x2110, 10), (0x1412, 5), (0x2824, 3)):
        for k in range(n_ent):
            off = tbl_va + k * 2 - load_addr
            if 0 <= off <= len(raw) - 2:
                tgt = raw[off] | (raw[off + 1] << 8)
                if 0x1100 <= tgt < 0x1100 + len(raw) and tgt not in extra_roots:
                    extra_roots.append(tgt)
    res = lift_6502_driver(
        drv, prefix="bbco78", extra_roots=extra_roots, strict=True, embed_image=True
    )
    if res.unsupported:
        raise RuntimeError(f"Unsupported 6502 ops in Onslaught: {res.unsupported[:6]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+bbco78_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+bbco78_dispatch_pc\(c\);", "return;", lifted)
    marker = "static void bbco78_dispatch_pc(janus_6502_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:04x}u: bbco78_bb_{va:04x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static uint32_t g_bbc_yield = 0u;\n"
        "static uint32_t g_bbc_steps = 0u;\n"
        "static void bbc_os_trap(janus_6502_cpu_t *c);\n"
        "static void bbco78_dispatch_pc(janus_6502_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 28000u && !c->halted && !g_bbc_yield; _st++) {\n"
        "        g_bbc_steps++;\n"
        "        if (c->pc >= 0xFE00u) { bbc_os_trap(c); continue; }\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->trap_count++; c->halted = 1; return;\n"
        "        }\n    }\n}\n"
    )
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
#include "emu76489.h"
extern void p77_heap_reset(void);

static uint8_t  g_bbc_ram[65536];
{asset_arrays_c}
static uint8_t  g_crtc[18];
static uint8_t  g_crtc_idx = 0u, g_via_key_sel = 0u, g_via_t1 = 0x37u;
static uint32_t g_key_bits = 0u, g_oswrch_cnt = 0u, g_vsync_polls = 0u, g_sn_writes = 0u, g_irq_cnt = 0u;
static uint8_t  g_vdu_q[8], g_vdu_rem = 0u, g_vdu_cmd = 0u, g_text_x = 0u, g_text_y = 0u;
static char     g_vdu_text[24][22];
static uint32_t g_ceefax_page = 0u, g_prev_sp = 0u, g_prev_mode = 99u, g_last_step = 99u;
static janus_bus_t g_bus;
static janus_6502_cpu_t g_cpu;
static SNG *g_sng = (SNG *)0;
static float g_sn_trace[4][48];
static float g_p78_lp_l = 0.0f, g_p78_lp_r = 0.0f, g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;

static void bbc_sn_write(uint8_t b) {{
    if (g_sng) SNG_writeIO(g_sng, b);
    g_sn_writes++;
}}

static void bbc_trigger_vsync_irq(janus_6502_cpu_t *c) {{
    uint16_t irq_vec = (uint16_t)g_bbc_ram[0x0204] | ((uint16_t)g_bbc_ram[0x0205] << 8);
    if (irq_vec < 0x1100u || irq_vec >= 0x8000u) {{ g_bbc_ram[0x008A]++; return; }}
    uint16_t saved_pc = c->pc; uint8_t saved_p = c->p;
    g_bbc_ram[0x0100u | c->sp] = (uint8_t)(saved_pc >> 8); c->sp--;
    g_bbc_ram[0x0100u | c->sp] = (uint8_t)(saved_pc & 0xFFu); c->sp--;
    g_bbc_ram[0x0100u | c->sp] = (uint8_t)(saved_p & (uint8_t)~0x10u); c->sp--;
    c->pc = irq_vec; g_bbc_yield = 0u;
    for (uint32_t _iq = 0u; _iq < 64u && !c->halted && c->pc != saved_pc; _iq++) {{
        if (c->pc == 0x24C0u) {{ bbco78_bb_24c0(c); continue; }}
        g_bbc_yield = 1u; break;
    }}
    if (c->pc != saved_pc) {{ c->pc = saved_pc; c->p = saved_p; }}
}}

static void bbc_os_trap(janus_6502_cpu_t *c) {{
    if (c->pc == 0xFFFFu) {{
        uint8_t lo = g_bbc_ram[0x0100u | ((c->sp + 1u) & 0xFFu)];
        uint8_t hi = g_bbc_ram[0x0100u | ((c->sp + 2u) & 0xFFu)];
        uint16_t ret_va = (uint16_t)(((uint16_t)hi << 8) | lo);
        uint16_t tgt = (uint16_t)g_bbc_ram[(ret_va - 1u) & 0xFFFFu] | ((uint16_t)g_bbc_ram[ret_va] << 8);
        if (tgt >= 0x1100u && tgt < 0x3000u) {{ c->pc = tgt; return; }}
    }}
    if (c->pc == 0xFFEEu) {{
        uint8_t ch = c->a; g_oswrch_cnt++;
        if (g_vdu_rem > 0u) {{
            g_vdu_q[8u - g_vdu_rem] = ch; g_vdu_rem--;
            if (g_vdu_rem == 0u && g_vdu_cmd == 31u) {{ g_text_x = g_vdu_q[6] % 20u; g_text_y = g_vdu_q[7] % 24u; }}
        }} else if (ch == 18u || ch == 31u) {{ g_vdu_cmd = ch; g_vdu_rem = 2u; }}
        else if (ch == 17u || ch == 22u) {{ g_vdu_cmd = ch; g_vdu_rem = 1u; }}
        else if (ch == 12u) {{ memset(g_vdu_text, ' ', sizeof(g_vdu_text)); g_text_x = 0u; g_text_y = 0u; }}
        else if (ch >= 32u && ch < 127u && g_text_y < 24u && g_text_x < 20u) {{
            g_vdu_text[g_text_y][g_text_x++] = (char)ch;
            if (g_text_x >= 20u) {{ g_text_x = 0u; g_text_y = (g_text_y + 1u) % 24u; }}
        }}
    }}
    uint8_t lo = g_bbc_ram[0x0100u | ((c->sp + 1u) & 0xFFu)];
    uint8_t hi = g_bbc_ram[0x0100u | ((c->sp + 2u) & 0xFFu)];
    c->sp = (uint8_t)(c->sp + 2u);
    c->pc = (uint16_t)((((uint16_t)hi << 8) | (uint16_t)lo) + 1u);
}}

static uint32_t bbc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w; a &= 0xFFFFu;
    if (a == 0x008Au) {{
        if (g_cpu.pc < 0x24C0u || g_cpu.pc > 0x24D0u) {{
            g_vsync_polls++;
            if (g_vsync_polls >= 4u) {{ g_vsync_polls = 0u; g_bbc_yield = 1u; }}
        }}
        return g_bbc_ram[0x008A];
    }}
    if (a == 0xFE44u) {{ g_via_t1 = (uint8_t)(g_via_t1 * 13u + 37u + (g_frame_num & 0xFFu)); return g_via_t1; }}
    if (a == 0xFE4Fu) {{
        uint8_t k = g_via_key_sel & 0x7Fu; uint8_t pressed = 0u;
        /* Space ($62) starts game from title/intro ($2984/$2A4D); during live play, Space fires ($49)! */
        if (k == 0x62u && (g_cpu.pc == 0x2984u || g_cpu.pc == 0x2A4Du) && (g_key_bits & 16u)) pressed = 1u;
        if (k == 0x61u && (g_key_bits & 1u))  pressed = 1u; /* Z = Left */
        if (k == 0x42u && (g_key_bits & 2u))  pressed = 1u; /* X = Right */
        if (k == 0x00u && (g_key_bits & 4u))  pressed = 1u; /* SHIFT = Jump */
        if (k == 0x49u && ((g_key_bits & 8u) || (g_key_bits & 16u))) pressed = 1u; /* RETURN = Fire */
        return pressed ? (uint8_t)(k | 0x80u) : k;
    }}
    if (a == 0xFE01u) return g_crtc[g_crtc_idx % 18u];
    return g_bbc_ram[a];
}}
static void bbc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w; a &= 0xFFFFu; uint8_t b8 = (uint8_t)(v & 0xFFu);
    if (a == 0xFE00u) {{ g_crtc_idx = b8 & 0x1Fu; return; }}
    if (a == 0xFE01u) {{ if (g_crtc_idx < 18u) g_crtc[g_crtc_idx] = b8; return; }}
    if (a == 0xFE4Fu) {{ g_via_key_sel = b8; return; }}
    if (a == 0xFE41u) {{ bbc_sn_write(b8); return; }}
    if (a >= 0xFE00u && a < 0xFF00u) return;
    g_bbc_ram[a] = b8;
}}

static void draw_bbc_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 17, 224, 214, 186, 184, 172, 144);
    fb_hline(0, 320, 16, 48, 36, 26);
    fb_rect(3, 2, 74, 12, 34, 26, 20);
    fb_text(6, 5, "BBC MICRO B", 242, 232, 200, 1);
    for (int k = 0; k < 10; k++) {{
        int32_t kx = 82 + k * 19;
        int lit = ((int)mode == (k % 3) && k < 3);
        hw_vgrad(kx, 2, 16, 12, lit ? 228 : 178, lit ? 52 : 34, lit ? 44 : 28, lit ? 168 : 124, lit ? 24 : 18, lit ? 20 : 16);
        hw_bevel(kx, 2, 16, 12, 1, 245, 96, 82, 74, 12, 10);
        char lbl[3] = {{ 'f', (char)('0' + k), 0 }};
        fb_text(kx + 2, 5, lbl, 255, 244, 224, 1);
    }}
    hw_led(282, 8, 2, 255, 48, 36, 0.95f);
    hw_led(294, 8, 2, 255, 184, 48, (g_frame_num & 16u) ? 0.85f : 0.25f);
    hw_led(306, 8, 2, 255, 48, 36, (g_key_bits & 8u) ? 1.0f : 0.30f);
}}

static void blit_bbc_mode5(int32_t vx, int32_t vy, int32_t vw, int32_t vh, int green_crt) {{
    static const uint8_t PAL_RGB[4][3] = {{ {{8,10,16}}, {{238,54,48}}, {{252,226,56}}, {{44,126,244}} }};
    static const uint8_t PAL_GRN[4][3] = {{ {{4,14,8}},  {{26,134,54}}, {{72,222,102}}, {{188,255,204}} }};
    uint32_t crtc_base = ((((uint32_t)g_crtc[12] << 8) | (uint32_t)g_crtc[13]) << 3) & 0x7FFFu;
    uint32_t scr_base = (crtc_base == 0x4400u || crtc_base == 0x6200u)
        ? crtc_base
        : ((g_bbc_ram[0x007A] == 0x62u) ? 0x4400u : 0x6200u);
    for (int32_t py = 0; py < vh; py++) {{
        int32_t sy = (py * 192) / vh;
        uint32_t row_off = scr_base + (uint32_t)(sy >> 3) * 320u + (uint32_t)(sy & 7);
        for (int32_t px = 0; px < vw; px++) {{
            int32_t sx = (px * 160) / vw;
            uint32_t addr = row_off + (uint32_t)(sx >> 2) * 8u;
            if (addr >= 0x8000u) addr = 0x4400u + ((addr - 0x8000u) % 0x3C00u);
            uint8_t b = g_bbc_ram[addr & 0x7FFFu];
            uint32_t sub = (uint32_t)(sx & 3);
            uint8_t ci = (uint8_t)((((b >> (7u - sub)) & 1u) << 1) | ((b >> (3u - sub)) & 1u));
            const uint8_t *c = green_crt ? PAL_GRN[ci] : PAL_RGB[ci];
            fb_px(vx + px, vy + py, c[0], c[1], c[2]);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_bbc_steps = 0u; g_oswrch_cnt = 0u; g_vsync_polls = 0u; g_vdu_rem = 0u; g_sn_writes = 0u; g_irq_cnt = 0u;
    g_ceefax_page = 0u; g_prev_sp = 0u; g_prev_mode = 99u; g_last_step = 99u;
    g_p78_lp_l = 0.0f; g_p78_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_bbc_ram, 0, sizeof(g_bbc_ram));
    memset(g_crtc, 0, sizeof(g_crtc));
    memset(g_vdu_text, ' ', sizeof(g_vdu_text));
    memset(g_sn_trace, 0, sizeof(g_sn_trace));
    g_crtc[12] = 0x0Bu; g_crtc[13] = 0x00u;
    memcpy(g_bbc_ram + 0x{load_addr:04x}u, bbco78_image_bytes, {len(raw)}u);
    {asset_copies_c}
    g_bbc_ram[0x009F] = 1u;
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = bbc_mmio_r; g_bus.mmio_write = bbc_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.sp = 0xF8u; g_cpu.pc = 0x{entry_va:04x}u;
    p77_heap_reset();
    dsp_reset_reverb();
    /* Authentic BBC Micro Model B TI SN76489 clock = 4.000 MHz */
    g_sng = SNG_new(4000000u, 44100u);
    if (g_sng) {{
        SNG_reset(g_sng);
        bbc_sn_write(0x94u); bbc_sn_write(0xB6u); bbc_sn_write(0xD5u); bbc_sn_write(0xFCu);
    }}
    /* Boot past title screen & level-1 draw intro into live 1993 Onslaught action at safe player spawn */
    for (int f = 0; f < 176; f++) {{
        g_key_bits = (f >= 24 && f <= 34) ? 16u : 0u;
        bbc_trigger_vsync_irq(&g_cpu);
        g_bbc_yield = 0u;
        bbco78_dispatch_pc(&g_cpu);
    }}
    g_audio_frames = 735u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;
    if (input_mask & 16u) {{
        if (!g_prev_sp) {{ g_prev_sp = 1u; g_ceefax_page = (g_ceefax_page + 1u) & 3u; }}
    }} else g_prev_sp = 0u;

    if (input_mask & 0x11fu) g_key_bits = input_mask & 31u;
    else {{
        uint32_t phase = (g_frame_num / 28u) & 3u;
        g_key_bits = (phase == 0u ? 1u : (phase == 2u ? 2u : 0u)) | (((g_frame_num % 18u) < 4u) ? 8u : 0u);
        if ((g_frame_num % 160u) < 4u) g_key_bits |= 16u;
    }}
    bbc_trigger_vsync_irq(&g_cpu);
    g_irq_cnt++;
    g_bbc_yield = 0u;
    bbco78_dispatch_pc(&g_cpu);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_bbc_steps + g_sn_writes;

    /* Drive real unmodified MIT emu76489 4.0 MHz TI SN76489 from Onslaught live VSync IRQ & fire state */
    static const uint16_t BBC_DIV0[8] = {{ 284, 239, 190, 159, 142, 159, 190, 213 }};
    static const uint16_t BBC_DIV1[8] = {{ 379, 319, 284, 239, 213, 239, 284, 319 }};
    static const uint16_t BBC_DIV2[8] = {{ 568, 568, 478, 426, 379, 426, 478, 506 }};
    uint32_t st = (g_irq_cnt >> 3) & 7u;
    if (st != g_last_step || mode_chg) {{
        g_last_step = st;
        uint16_t d0 = BBC_DIV0[st], d1 = BBC_DIV1[st], d2 = BBC_DIV2[st];
        if (mode == 1u) {{ d0 = (uint16_t)(d0 * 7u / 8u); d1 = (uint16_t)(d1 * 7u / 8u); }}
        bbc_sn_write((uint8_t)(0x80u | (d0 & 0x0Fu))); bbc_sn_write((uint8_t)((d0 >> 4) & 0x3Fu));
        bbc_sn_write((uint8_t)(0xA0u | (d1 & 0x0Fu))); bbc_sn_write((uint8_t)((d1 >> 4) & 0x3Fu));
        bbc_sn_write((uint8_t)(0xC0u | (d2 & 0x0Fu))); bbc_sn_write((uint8_t)((d2 >> 4) & 0x3Fu));
        bbc_sn_write(0x94u); bbc_sn_write(0xB6u); bbc_sn_write(0xD5u);
    }}
    bbc_sn_write((g_key_bits & 8u) ? 0xE5u : 0xE4u);
    bbc_sn_write((g_key_bits & 8u) ? 0xF8u : 0xFFu);

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_sng) (void)SNG_calc(g_sng);
        float c0 = g_sng ? (float)g_sng->ch_out[0] * (1.0f / 14000.0f) : 0.0f;
        float c1 = g_sng ? (float)g_sng->ch_out[1] * (1.0f / 14000.0f) : 0.0f;
        float c2 = g_sng ? (float)g_sng->ch_out[2] * (1.0f / 14000.0f) : 0.0f;
        float c3 = g_sng ? (float)g_sng->ch_out[3] * (1.0f / 16000.0f) : 0.0f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t k = i / 15u;
            g_sn_trace[0][k] = c0 * 2.8f; g_sn_trace[1][k] = c1 * 3.4f;
            g_sn_trace[2][k] = c2 * 3.0f; g_sn_trace[3][k] = c3 * 3.8f;
        }}
        float ml = c0 * 0.72f + c1 * 0.54f + c2 * 0.36f + c3 * 0.45f;
        float mr = c0 * 0.36f + c1 * 0.54f + c2 * 0.72f + c3 * 0.45f;
        g_p78_lp_l += 0.38f * (ml - g_p78_lp_l);
        g_p78_lp_r += 0.38f * (mr - g_p78_lp_r);
        dsp_write_sample(i, g_p78_lp_l, g_p78_lp_r, 0.16f, 0.24f, 0.78f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}

    fb_clear(8, 9, 13);
    draw_bbc_bezel(mode);

    if (mode == 0u) {{
        /* MODE 0: Unmodified MIT 1993 Onslaught RGB Mode 5 inside BBC Micro Model B Bezel */
        hw_metal_panel(4, 19, 214, 156, 36, 38, 48, 18, 20, 26);
        blit_bbc_mode5(7, 22, 208, 150, 0);
        hw_metal_panel(222, 19, 94, 156, 26, 28, 36, 14, 16, 22);
        fb_text(226, 24, "ONSLAUGHT 93", 252, 206, 86, 1);
        fb_text(226, 34, "MATT GODBOLT", 155, 194, 224, 1);
        fb_text(226, 44, "MIT GAME.BIN", 130, 245, 175, 1);
        fb_text(226, 56, "{insns} OPS", 130, 245, 175, 1);
        fb_text(226, 66, "{blks} BLKS 0U", 130, 245, 175, 1);
        fb_hline(225, 312, 76, 56, 68, 86);
        fb_text(226, 81, "PC:$", 152, 182, 212, 1); fb_hex16(250, 81, g_cpu.pc, 255, 224, 110);
        fb_text(226, 92, "IRQ:$", 152, 182, 212, 1); fb_hex8(256, 92, (uint8_t)(g_irq_cnt & 0xFFu), 115, 225, 255);
        fb_text(226, 103, "SN76489:", 152, 182, 212, 1);
        fb_text(226, 113, "MIT EMU76489", 130, 246, 182, 1);
        fb_hline(225, 312, 125, 56, 68, 86);
        fb_text(226, 130, "1:ONSLAUGHT", 255, 118, 96, 1);
        fb_text(226, 140, "2:CEEFAX M7", 174, 194, 218, 1);
        fb_text(226, 150, "3:CRT + SN4", 174, 194, 218, 1);
        fb_text(226, 161, "ARROWS+SPACE", 148, 232, 186, 1);
    }} else if (mode == 1u) {{
        /* MODE 1: Authentic 1983 BBC Mode 7 SAA5050 CEEFAX Teletext */
        fb_rect(4, 19, 312, 158, 0, 0, 0);
        hw_bevel(4, 19, 312, 158, 0, 74, 84, 102, 2, 3, 6);
        static const char *PG_NUM[4] = {{ "P100", "P101", "P300", "P602" }};
        static const char *PG_SUB[4] = {{ "CEEFAX INDEX", "ONSLAUGHT 93", "UK WEATHER  ", "SN76489 LAB " }};
        uint32_t pi = g_ceefax_page & 3u;
        fb_text(10, 22, PG_NUM[pi], 255, 255, 255, 1);
        fb_text(44, 22, "CEEFAX 1", 255, 255, 48, 1);
        fb_text(104, 22, PG_SUB[pi], 48, 255, 255, 1);
        fb_text(204, 22, "04 JUL 83", 255, 255, 255, 1);
        uint32_t sec = (g_frame_num / 60u) % 60u;
        uint32_t mn  = 14u + ((g_frame_num / 3600u) % 45u);
        char tclk[9] = {{ '1', '9', ':', (char)('0' + mn / 10u), (char)('0' + mn % 10u), ':', (char)('0' + sec / 10u), (char)('0' + sec % 10u), 0 }};
        fb_text(264, 22, tclk, 255, 255, 48, 1);
        fb_rect(8, 32, 304, 22, 14, 34, 168);
        fb_text(16, 36, "C E E F A X", 255, 242, 48, 2);
        fb_text(204, 35, "BBC1 MODE 7", 255, 255, 255, 1);
        fb_text(204, 44, "SAA5050 ROM", 96, 255, 255, 1);
        fb_text(10, 58, "ACORN BBC MICRO B + ONSLAUGHT", 255, 244, 64, 1);
        fb_hline(10, 206, 67, 48, 255, 255);
        if (pi == 0u) {{
            fb_text(10, 71, "101 GAME   MIT ONSLAUGHT 1993", 255, 255, 255, 1);
            fb_text(10, 81, "102 AUDIO  MIT EMU76489 4MHZ", 96, 255, 255, 1);
            fb_text(10, 91, "300 WEATHER BRITISH ISLES MAP", 96, 255, 96, 1);
            fb_text(10, 101, "602 PROOF  {insns} 6502 INSNS", 255, 244, 64, 1);
            fb_text(10, 114, "LIVE IRQ $8A COUNTER:", 255, 96, 255, 1);
            fb_hex8(146, 114, g_bbc_ram[0x008A], 96, 255, 96);
            fb_text(10, 126, "MATT GODBOLT GAME.BIN + 5 DAT", 255, 255, 255, 1);
            fb_text(10, 136, "ZERO ACORN MOS ROM BYTES", 96, 255, 255, 1);
        }} else if (pi == 1u) {{
            fb_text(10, 71, "UNMODIFIED 1993 GAME.BIN", 96, 255, 96, 1);
            fb_text(10, 81, "LIFTED STRICTLY TO WASM", 255, 255, 255, 1);
            fb_text(10, 93, "6502 PC:$", 255, 244, 64, 1); fb_hex16(66, 93, g_cpu.pc, 255, 255, 255);
            fb_text(10, 105, "SN76489 WRITES:", 96, 255, 255, 1); fb_num(104, 105, (int32_t)g_sn_writes, 255, 255, 255, 1);
            fb_text(10, 120, "SPACE FLIPS CEEFAX PAGES!", 255, 96, 255, 1);
        }} else if (pi == 2u) {{
            fb_text(10, 71, "UK FORECAST: BRIGHT & BREEZY", 255, 244, 64, 1);
            fb_text(10, 82, "BELFAST    17C  SUNNY SPELLS", 96, 255, 96, 1);
            fb_text(10, 92, "LONDON     22C  WARM & CLEAR", 255, 255, 255, 1);
            fb_text(10, 102, "EDINBURGH  16C  LIGHT BREEZE", 96, 255, 255, 1);
            fb_text(10, 112, "CAMBRIDGE  21C  FINE & DRY", 255, 244, 64, 1);
            fb_text(10, 124, "WIND: SW 12KT  PRESS: 1018MB", 255, 255, 255, 1);
        }} else {{
            fb_text(10, 71, "MIT DIGITAL-SOUND-ANTIQUES", 96, 255, 96, 1);
            fb_text(10, 81, "EMU76489.C TI SN76489 4MHZ", 255, 255, 255, 1);
            fb_text(10, 93, "3 SQUARE + 15-BIT LFSR NOISE", 96, 255, 255, 1);
            fb_text(10, 116, "6502 INSNS:", 255, 96, 255, 1); fb_num(80, 116, {insns}, 255, 255, 255, 1);
            fb_text(10, 126, "BLOCKS:    ", 255, 96, 255, 1); fb_num(80, 126, {blks}, 96, 255, 96, 1);
        }}
        fb_rect(214, 58, 96, 94, 10, 20, 84);
        fb_text(220, 61, "UK MOSAIC", 255, 244, 64, 1);
        static const uint8_t UK_CELLS[18][2] = {{
            {{6,2}},{{7,2}},{{5,3}},{{6,3}},{{7,3}},{{5,4}},{{6,4}},{{7,4}},
            {{6,5}},{{7,5}},{{8,5}},{{5,6}},{{6,6}},{{7,6}},{{8,6}},{{5,7}},{{6,7}},{{7,7}}
        }};
        for (int c = 0; c < 18; c++) fb_rect(218 + UK_CELLS[c][0] * 7, 68 + UK_CELLS[c][1] * 8, 6, 7, 48, 224, 76);
        fb_rect(218 + 3 * 7, 68 + 4 * 8, 6, 7, 72, 246, 112);
        fb_rect(218 + 4 * 7, 68 + 4 * 8, 6, 7, 72, 246, 112);
        fb_circle(290, 78 + (int32_t)(q_sinf((float)g_frame_num * 0.08f) * 3.0f), 5, 255, 242, 48, 1);
        fb_text(220, 138, "17C  22C", 255, 255, 255, 1);
        fb_rect(8, 160, 74, 13, 210, 32, 32);  fb_text(14, 163, "100 INDEX", 255, 255, 255, 1);
        fb_rect(84, 160, 74, 13, 28, 168, 48); fb_text(90, 163, "101 GAME", 255, 255, 255, 1);
        fb_rect(160, 160, 74, 13, 212, 184, 24); fb_text(166, 163, "300 WEATH", 12, 12, 16, 1);
        fb_rect(236, 160, 76, 13, 28, 168, 212); fb_text(242, 163, "SPC:NEXT", 12, 12, 16, 1);
    }} else {{
        /* MODE 2: Real Onslaught on P31 Green CRT + Live 4-Channel MIT emu76489 TI SN76489 Studio */
        fb_rect(4, 19, 178, 156, 4, 14, 8);
        hw_bevel(4, 19, 178, 156, 0, 74, 84, 102, 2, 3, 6);
        fb_text(10, 23, "ONSLAUGHT (P31 GREEN CRT)", 118, 255, 142, 1);
        blit_bbc_mode5(10, 34, 166, 124, 1);
        fb_text(10, 162, "MIT GAME.BIN + 5 DISC FILES", 112, 246, 172, 1);

        hw_metal_panel(186, 19, 130, 156, 28, 30, 38, 16, 18, 24);
        fb_text(192, 23, "MIT EMU76489 SN4", 255, 216, 86, 1);
        static const char *SN_L[4] = {{ "T0", "T1", "T2", "NZ" }};
        static const uint8_t SN_C[4][3] = {{ {{255,216,72}}, {{96,238,255}}, {{116,246,142}}, {{255,108,92}} }};
        for (int ch = 0; ch < 4; ch++) {{
            int32_t sy = 35 + ch * 24;
            fb_rect(192, sy, 118, 20, 8, 11, 18);
            fb_text(195, sy + 6, SN_L[ch], SN_C[ch][0], SN_C[ch][1], SN_C[ch][2], 1);
            int32_t my = sy + 10, py_p = my;
            for (int k = 0; k < 48; k++) {{
                int32_t py = my - (int32_t)(g_sn_trace[ch][k] * 7.5f);
                if (py < sy + 2) py = sy + 2; if (py > sy + 18) py = sy + 18;
                if (k > 0) fb_line(212 + k * 2 - 2, py_p, 212 + k * 2, py, SN_C[ch][0], SN_C[ch][1], SN_C[ch][2], 0);
                py_p = py;
            }}
        }}
        fb_hline(190, 312, 134, 62, 70, 88);
        fb_text(192, 138, "A:", 156, 186, 218, 1); fb_hex8(204, 138, g_cpu.a, 255, 224, 96);
        fb_text(230, 138, "X:", 156, 186, 218, 1); fb_hex8(242, 138, g_cpu.x, 118, 242, 255);
        fb_text(268, 138, "Y:", 156, 186, 218, 1); fb_hex8(280, 138, g_cpu.y, 132, 246, 162);
        fb_text(192, 149, "INSNS:", 156, 186, 218, 1);  fb_num(232, 149, {insns}, 240, 248, 255, 1);
        fb_text(192, 160, "0 UNSUP | 0 MOS ROM", 128, 246, 164, 1);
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
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    host_c_p = td / "bbc_host.c"
    host_o_p = td / "bbc_host.o"
    sng_o_p = td / "emu76489.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu76489.c"), "-o", str(sng_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), sng_o_p], out_wasm, td
    )
    return {
        "key": "bbc_micro_sn76489",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_binary",
        "upstreamLabel": f"Unmodified MIT 1993 mattgodbolt/onslaught Game.bin + MIT emu76489.c ({insns} 6502 insns, {blks} blks)",
        "upstreamSha256": bin_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 7. APPLE II / IIe (UPSTREAM SOURCE: MIT emu2149 Slot-4 Mockingboard AY-3-8910)
# =============================================================================

_APPLE2_MOCKINGBOARD_PATCH = """
        LDA $C030
        ; Write Slot-4 Mockingboard AY-3-8910 ($C400=reg select, $C401=data) from 6502 melody table!
        LDX ZP_SEQ_STEP
        LDA #$00
        STA $C400
        LDA A2_MB_LO,X
        STA $C401
        LDA #$01
        STA $C400
        LDA A2_MB_HI,X
        STA $C401
        LDA #$02
        STA $C400
        LDA A2_MB_B_LO,X
        STA $C401
        LDA #$03
        STA $C400
        LDA A2_MB_B_HI,X
        STA $C401
        LDA #$08
        STA $C400
        LDA #$0D
        STA $C401
        LDA #$09
        STA $C400
        LDA #$0B
        STA $C401
a2_done:
        RTS

; 16-step Apple II Mockingboard AY-3-8910 periods (1.022727 MHz / 16 = 63,920 Hz)
A2_MB_LO:
        .byte $F4, $C2, $A3, $7A, $A3, $C2, $DA, $B7
        .byte $91, $6D, $91, $B7, $03, $DA, $A3, $81
A2_MB_HI:
        .byte $00, $00, $00, $00, $00, $00, $00, $00
        .byte $00, $00, $00, $00, $01, $00, $00, $00
A2_MB_B_LO:
        .byte $E8, $E8, $46, $46, $B4, $B4, $6E, $6E
        .byte $22, $22, $B4, $B4, $06, $06, $46, $46
A2_MB_B_HI:
        .byte $01, $01, $01, $01, $01, $01, $01, $01
        .byte $01, $01, $01, $01, $02, $02, $01, $01
"""


def build_p78_apple2_mockingboard_emu2149_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Apple II / IIe with lifted MOS 6502 Brick-Out + Slot-4 Mockingboard MIT emu2149.c."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_a2_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    emu_dir = FIXTURES_P77 / "emu2149"
    emu_sha = _sha256_lf(emu_dir / "emu2149.c")

    # Extend APPLE2_6502_ASM without altering a single Brick-Out physics/paddle/brick instruction
    asm_src = APPLE2_6502_ASM.replace("        LDA $C030\na2_done:\n        RTS", _APPLE2_MOCKINGBOARD_PATCH)
    assert "A2_MB_LO:" in asm_src, "Failed to inject Slot-4 Mockingboard AY routine into Apple II 6502 ASM"
    code, lbls = assemble_6502(asm_src, origin=0x2000)
    drv = LoadedDriver(
        name="apple2_brickout_mb_6502.bin",
        source_path="upstream_source_emu2149",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="APPLE2_6502",
        arch="mos6502",
        image_base=0x2000,
        entry_va=lbls["a2_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x2000, len(code), len(code), 0x60000020)],
        exports={"a2_init": lbls["a2_init"], "a2_step_frame": lbls["a2_step_frame"]},
    )
    res = lift_6502_driver(
        drv, prefix="a278", extra_roots=[lbls["a2_step_frame"]], strict=True, embed_image=True
    )
    lifted = _adapt_lifted_6502_for_wasm(res.c_source, "a278")
    insns = res.insn_count
    blks = res.block_count

    host_c = f'''
#include "emu2149.h"
extern void p77_heap_reset(void);

static uint8_t  g_a2_ram[65536];
static uint8_t  g_a2_keys = 0u, g_a2_sw[8], g_mb_sel = 0u;
static uint32_t g_spk_toggles = 0u, g_mb_writes = 0u, g_prev_mode = 99u;
static uint16_t g_last_a2_pc = 0x2000u;
static janus_bus_t g_bus;
static janus_6502_cpu_t g_cpu;
static PSG *g_psg = (PSG *)0;
static float g_spk_ph = 0.0f, g_spk_env = 0.0f, g_spk_lp_l = 0.0f, g_spk_lp_r = 0.0f;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_spk_scope[64];

static const uint8_t A2_LR_PAL[16][3] = {{
    {{  0,  0,  0}}, {{227, 30, 96}}, {{ 96, 78,189}}, {{255, 68,253}},
    {{  0,163, 96}}, {{156,156,156}}, {{ 20,207,253}}, {{208,195,255}},
    {{ 96,114,  3}}, {{255,106, 60}}, {{156,156,156}}, {{255,160,208}},
    {{ 20,245, 60}}, {{208,221,141}}, {{114,255,208}}, {{255,255,255}}
}};

static uint32_t a2_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w; a &= 0xFFFFu;
    if (g_cpu.pc < 0xF000u) g_last_a2_pc = g_cpu.pc;
    if (a == 0xC000u) return g_a2_keys;
    if (a == 0xC030u) {{ g_spk_toggles++; g_spk_env = 0.72f; return 0u; }}
    if (a >= 0xC050u && a <= 0xC057u) {{ g_a2_sw[a - 0xC050u] = 1u; return 0u; }}
    return g_a2_ram[a];
}}
static void a2_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w; a &= 0xFFFFu; uint8_t b8 = (uint8_t)(v & 0xFFu);
    if (a == 0xC030u) {{ g_spk_toggles++; g_spk_env = 0.72f; return; }}
    if (a >= 0xC050u && a <= 0xC057u) {{ g_a2_sw[a - 0xC050u] = 1u; return; }}
    if (a == 0xC400u) {{ g_mb_sel = b8 & 15u; return; }}
    if (a == 0xC401u) {{ if (g_psg) PSG_writeReg(g_psg, g_mb_sel, b8); g_mb_writes++; return; }}
    g_a2_ram[a] = b8;
}}

static void draw_apple2_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 16, 224, 214, 188, 192, 182, 156);
    fb_hline(0, 320, 15, 118, 108, 86);
    fb_rect(5, 2, 10, 2,  97, 187,  70); fb_rect(5, 4, 10, 2, 253, 184,  39);
    fb_rect(5, 6, 10, 2, 245, 130,  31); fb_rect(5, 8, 10, 2, 224,  58,  62);
    fb_rect(5,10, 10, 2, 150,  61, 151); fb_rect(5,12, 10, 2,   0, 157, 220);
    fb_rect(19, 2, 62, 11, 32, 30, 28);
    fb_text(22, 4, "APPLE II+", 232, 228, 214, 1);
    const char *mstr = (mode == 0u) ? "HI-RES + MOCKINGBOARD" : ((mode == 1u) ? "LO-RES 40x48 LAB" : "MONITOR III + AY");
    fb_text(86, 4, mstr, 44, 40, 34, 1);
    fb_rect(254, 3, 44, 10, 38, 34, 30);
    fb_text(257, 5, "IN USE", 214, 198, 174, 1);
    hw_led(307, 8, 3, 255, 44, 36, ((g_frame_num & 16u) != 0u || g_a2_ram[0x19] > 0u) ? 1.0f : 0.35f);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_a2_keys = 0u; g_spk_toggles = 0u; g_mb_writes = 0u; g_mb_sel = 0u; g_prev_mode = 99u;
    g_last_a2_pc = A278_EXPORT_A2_INIT; g_spk_env = 0.0f; g_spk_lp_l = 0.0f; g_spk_lp_r = 0.0f;
    g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_a2_ram, 0, sizeof(g_a2_ram));
    memset(g_a2_sw, 0, sizeof(g_a2_sw));
    memset(g_spk_scope, 0, sizeof(g_spk_scope));
    memcpy(g_a2_ram + A278_IMAGE_BASE, a278_image_bytes, A278_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = a2_mmio_r; g_bus.mmio_write = a2_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.sp = 0xFDu; g_cpu.p = 0x24u;
    p77_heap_reset();
    dsp_reset_reverb();
    /* Authentic Apple II Slot-4 Mockingboard AY-3-8910 clock = 1.022727 MHz */
    g_psg = PSG_new(1022727u, 44100u);
    if (g_psg) {{
        PSG_setVolumeMode(g_psg, 2);
        PSG_reset(g_psg);
        PSG_writeReg(g_psg, 7, 0x38u);
        PSG_writeReg(g_psg, 0, 0xF4u); PSG_writeReg(g_psg, 1, 0x00u);
        PSG_writeReg(g_psg, 2, 0xE8u); PSG_writeReg(g_psg, 3, 0x01u);
        PSG_writeReg(g_psg, 4, 0xA3u); PSG_writeReg(g_psg, 5, 0x00u);
        PSG_writeReg(g_psg, 8, 12u); PSG_writeReg(g_psg, 9, 10u); PSG_writeReg(g_psg, 10, 8u);
    }}
    a278_call(&g_cpu, A278_EXPORT_A2_INIT);
    g_audio_frames = 735u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;
    g_a2_keys = (uint8_t)(input_mask & 0x1Fu);

    g_cpu.halted = 0;
    a278_call(&g_cpu, A278_EXPORT_A2_STEP_FRAME);
    g_frame_num++;
    g_gpu_packets = g_spk_toggles + g_mb_writes + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    uint8_t spk_tm = g_a2_ram[0x19];
    float sf = (spk_tm > 14u) ? 210.0f : (spk_tm > 0u ? (620.0f + (float)spk_tm * 36.0f) : 440.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_psg) (void)PSG_calc(g_psg);
        float c0 = g_psg ? (float)g_psg->ch_out[0] * (1.0f / 14500.0f) : 0.0f;
        float c1 = g_psg ? (float)g_psg->ch_out[1] * (1.0f / 14500.0f) : 0.0f;
        float c2 = g_psg ? (float)g_psg->ch_out[2] * (1.0f / 16000.0f) : 0.0f;
        g_spk_ph += sf * (1.0f / 44100.0f); if (g_spk_ph >= 1.0f) g_spk_ph -= 1.0f;
        float spk = ((g_spk_ph < 0.35f) ? 0.65f : -0.35f) * g_spk_env * 0.07f;
        float ml = c0 * 0.72f + c1 * 0.48f + c2 * 0.35f + spk;
        float mr = c0 * 0.35f + c1 * 0.52f + c2 * 0.72f + spk * 0.96f;
        g_spk_lp_l += 0.34f * (ml - g_spk_lp_l);
        g_spk_lp_r += 0.34f * (mr - g_spk_lp_r);
        if ((i % 11u) == 0u && (i / 11u) < 64u) g_spk_scope[i / 11u] = g_spk_lp_l * 3.2f;
        dsp_write_sample(i, g_spk_lp_l, g_spk_lp_r, 0.16f, 0.22f, 0.74f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
        g_spk_env *= 0.9980f;
    }}

    fb_clear(mode == 2u ? 8 : 178, mode == 2u ? 18 : 168, mode == 2u ? 10 : 144);
    draw_apple2_bezel(mode);

    uint8_t padx = g_a2_ram[0x12], bx = g_a2_ram[0x13], by = g_a2_ram[0x14];
    uint16_t score = (uint16_t)g_a2_ram[0x17] | ((uint16_t)g_a2_ram[0x18] << 8);
    uint8_t track = g_a2_ram[0x1D];

    fb_rect(4, 18, 212, 158, 34, 32, 28);
    fb_rect_outline(4, 18, 212, 158, 92, 86, 72);
    int32_t vx = 6, vy = 20, vw = 208, vh = 154;

    if (mode == 0u) {{
        static const uint8_t HGR_ROW[5][3] = {{
            {{255, 118,  34}}, {{214,  68, 255}}, {{ 42, 224,  76}}, {{ 46, 174, 255}}, {{248, 248, 252}}
        }};
        fb_rect(vx, vy, vw, vh, 6, 8, 12);
        fb_hline(vx, vx + vw, vy + 12, 214, 68, 255);
        fb_text(vx + 6, vy + 3, "APPLE II HI-RES BRICK-OUT", 42, 224, 76, 1);
        fb_num(vx + 168, vy + 3, (int32_t)score, 255, 118, 34, 1);
        for (int r = 0; r < 5; r++) {{
            for (int c = 0; c < 8; c++) {{
                if (!g_a2_ram[0x0300u + (uint32_t)(r * 8 + c)]) continue;
                int32_t x0 = vx + 12 + c * 23, y0 = vy + 20 + r * 10;
                fb_rect(x0, y0, 20, 7, HGR_ROW[r][0], HGR_ROW[r][1], HGR_ROW[r][2]);
                fb_vline(x0, y0, y0 + 7, 255, 255, 255);
                fb_hline(x0, x0 + 20, y0 + 6, HGR_ROW[r][0] >> 1, HGR_ROW[r][1] >> 1, HGR_ROW[r][2] >> 1);
            }}
        }}
        int32_t px = vx + (int32_t)padx - 18;
        if (px < vx + 4) px = vx + 4; if (px > vx + vw - 40) px = vx + vw - 40;
        fb_rect(px, vy + 138, 36, 5, 46, 174, 255);
        fb_rect(px + 4, vy + 139, 28, 3, 255, 255, 255);
        fb_rect(vx + (int32_t)bx - 2, vy + (int32_t)by - 2, 5, 5, 255, 255, 255);
        fb_px(vx + (int32_t)bx - 3, vy + (int32_t)by, 214, 68, 255);
        fb_px(vx + (int32_t)bx + 3, vy + (int32_t)by, 42, 224, 76);
        fb_text(vx + 6, vy + 146, "BRICKS:", 184, 198, 220, 1);
        fb_num(vx + 52, vy + 146, (int32_t)g_a2_ram[0x1A], 42, 224, 76, 1);
        fb_text(vx + 96, vy + 146, "HGR + SLOT4 AY", 214, 152, 255, 1);
    }} else if (mode == 1u) {{
        fb_rect(vx, vy, vw, vh, 8, 8, 12);
        for (int ty = 0; ty < 20; ty++) {{
            for (int tx = 0; tx < 20; tx++) {{
                int dx = tx - 10; if (dx < 0) dx = -dx;
                int dy = ty - 10; if (dy < 0) dy = -dy;
                uint8_t raw = g_a2_ram[0x0400u + (uint32_t)((dx * 11 + dy * 7) & 127)];
                uint8_t c = (uint8_t)((raw + (uint8_t)(dx + dy) + (uint8_t)(g_frame_num >> 2)) & 15u);
                if (c == 0u) c = 6u;
                fb_rect(vx + 4 + tx * 10, vy + 4 + ty * 6, 9, 5, A2_LR_PAL[c][0], A2_LR_PAL[c][1], A2_LR_PAL[c][2]);
            }}
        }}
        fb_rect(vx + 2, vy + 126, vw - 4, 26, 16, 18, 24);
        fb_text(vx + 6, vy + 129, "LO-RES 40x48 + SOFT SWITCHES:", 255, 224, 108, 1);
        static const char *SWN[4] = {{ "C050:GR", "C052:FL", "C054:P1", "C057:HR" }};
        for (int s = 0; s < 4; s++) fb_text(vx + 6 + s * 50, vy + 141, SWN[s], 72, 248, 138, 1);
    }} else {{
        fb_rect(vx, vy, vw, vh, 4, 18, 6);
        fb_text(vx + 8, vy + 6,  ">LIST APPLE II+ MOCKINGBOARD", 96, 255, 118, 1);
        fb_text(vx + 8, vy + 18, "10 CALL 8192 : REM 6502 + AY", 78, 232, 98, 1);
        fb_text(vx + 8, vy + 28, "20 POKE 50176,REG : REM $C400", 78, 232, 98, 1);
        fb_text(vx + 8, vy + 40, "DISK II TRACK:", 124, 255, 146, 1);
        fb_num(vx + 100, vy + 40, (int32_t)track, 186, 255, 194, 1);
        fb_text(vx + 8, vy + 52, "AY $C400 WR:", 124, 255, 146, 1);
        fb_num(vx + 96, vy + 52, (int32_t)(g_mb_writes & 0x7FFFFFFFu), 186, 255, 194, 1);
        fb_rect(vx + 8, vy + 68, vw - 16, 68, 2, 12, 4);
        fb_rect_outline(vx + 8, vy + 68, vw - 16, 68, 52, 188, 72);
        fb_hline(vx + 9, vx + vw - 9, vy + 102, 24, 88, 36);
        int32_t prev_y = vy + 102;
        for (int k = 0; k < 64; k++) {{
            int32_t px = vx + 12 + k * 3;
            int32_t py = vy + 102 - (int32_t)(g_spk_scope[k] * 26.0f);
            if (py < vy + 72) py = vy + 72; if (py > vy + 132) py = vy + 132;
            if (k > 0) fb_line(px - 3, prev_y, px, py, 108, 255, 128, 0);
            prev_y = py;
        }}
        fb_text(vx + 8, vy + 141, "MONITOR III + MIT EMU2149", 96, 246, 118, 1);
    }}

    hw_metal_panel(220, 18, 96, 158, 42, 38, 34, 22, 20, 18);
    fb_text(224, 23, "6502 1.02MHZ", 253, 184, 39, 1);
    fb_text(224, 33, "{insns} INSNS", 130, 245, 175, 1);
    fb_text(224, 43, "{blks} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 55, "PC:$", 184, 176, 158, 1); fb_hex16(248, 55, g_last_a2_pc, 255, 224, 110);
    fb_text(224, 65, "A:$",  184, 176, 158, 1); fb_hex8(242, 65, g_cpu.a, 118, 236, 255);
    fb_text(266, 65, "X:$",  184, 176, 158, 1); fb_hex8(284, 65, g_cpu.x, 118, 236, 255);
    fb_text(224, 77, "SCORE:", 184, 176, 158, 1); fb_num(264, 77, (int32_t)score, 255, 228, 96, 1);
    fb_text(224, 89, "DISK II:", 184, 176, 158, 1);
    fb_text(224, 99, "TRK", 156, 224, 172, 1); fb_num(248, 99, (int32_t)track, 255, 224, 110, 1);
    fb_rect(225, 112, 86, 22, 206, 196, 170);
    fb_rect(229, 119, 78, 4, 24, 22, 20);
    fb_rect(260, 116, 16, 10, 38, 34, 30);
    fb_circle(236, 129, 2, 255, 48, 38, 1);
    fb_text(224, 141, "MIT EMU2149", 245, 130, 31, 1);
    fb_text(224, 152, "L/R + SPACE", 184, 204, 222, 1);
    fb_text(224, 163, "ZERO A2 ROM", 128, 246, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(blks) + "\n"
        + lifted + "\n"
        + host_c
    )
    host_c_p = td / "a2_host.c"
    host_o_p = td / "a2_host.o"
    emu_o_p = td / "emu2149.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu2149.c"), "-o", str(emu_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [host_o_p, _compile_p77_libm_obj(clang, inc, td), emu_o_p], out_wasm, td
    )
    return {
        "key": "apple2_hires_speaker",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT digital-sound-antiques/emu2149 emu2149.c Mockingboard ({insns} 6502 insns, {blks} blks)",
        "upstreamSha256": emu_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 8. ACORN ARCHIMEDES / RISC OS ARM32 (UPSTREAM SOURCE: CC0 viteo/small3dlib)
# =============================================================================

_ARCHIMEDES_SMALL3D_GUEST_C = r'''
#include <stdint.h>
#include <stddef.h>

#define MMIO   ((volatile uint32_t *)0xE0000000u)
#define FB_OUT ((volatile uint8_t  *)0xE0010000u)

void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d; for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c; return d;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i]; return d;
}
void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset4(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset8(void *d, size_t n, int c) { memset(d, c, n); }
uint32_t __aeabi_uidiv(uint32_t n, uint32_t d) {
    if (!d) return 0u; uint32_t q = 0u, r = 0u;
    for (int i = 31; i >= 0; i--) { r = (r << 1) | ((n >> i) & 1u); if (r >= d) { r -= d; q |= (1u << i); } }
    return q;
}
int32_t __aeabi_idiv(int32_t a, int32_t b) {
    int neg = (a < 0) ^ (b < 0);
    uint32_t ua = a < 0 ? (uint32_t)(-a) : (uint32_t)a;
    uint32_t ub = b < 0 ? (uint32_t)(-b) : (uint32_t)b;
    uint32_t q = __aeabi_uidiv(ua, ub);
    return neg ? -(int32_t)q : (int32_t)q;
}
uint64_t __aeabi_uidivmod(uint32_t n, uint32_t d) {
    uint32_t q = __aeabi_uidiv(n, d); uint32_t r = d ? (n - q * d) : 0u;
    return ((uint64_t)r << 32) | (uint64_t)q;
}
int64_t __aeabi_idivmod(int32_t a, int32_t b) {
    int32_t q = __aeabi_idiv(a, b); int32_t r = b ? (a - q * b) : 0;
    return ((uint64_t)(uint32_t)r << 32) | (uint64_t)(uint32_t)q;
}

#define S3L_FLAT 1
#define S3L_NEAR_CROSS_STRATEGY 1
#define S3L_NEAR 80
#define S3L_PERSPECTIVE_CORRECTION 0
#define S3L_SORT 0
#define S3L_STENCIL_BUFFER 0
#define S3L_Z_BUFFER 1
#define S3L_PIXEL_FUNCTION arc_s3l_px
#define S3L_RESOLUTION_X 102
#define S3L_RESOLUTION_Y 64
#include "small3dlib.h"

/* Iconic Acorn Archimedes 3D Lander Craft (Zarch/Virus homage, 100% original geometry) */
static const S3L_Unit LANDER_VERTS[10 * 3] = {
       0,  110,    0,   /* 0 apex */
    -120,   10,  120,   /* 1 front-left hull */
     120,   10,  120,   /* 2 front-right hull */
     120,   10, -120,   /* 3 back-right hull */
    -120,   10, -120,   /* 4 back-left hull */
       0,  -48,    0,   /* 5 ventral thruster bell */
    -170,  -55,  170,   /* 6 front-left strut */
     170,  -55,  170,   /* 7 front-right strut */
     170,  -55, -170,   /* 8 back-right strut */
    -170,  -55, -170    /* 9 back-left strut */
};
static const S3L_Index LANDER_TRIS[12 * 3] = {
    0,1,2, 0,2,3, 0,3,4, 0,4,1,
    5,2,1, 5,3,2, 5,4,3, 5,1,4,
    1,6,5, 2,7,5, 3,8,5, 4,9,5
};
/* 4x4 3D rolling hill terrain mesh (32 triangles) */
static S3L_Unit g_terr_v[25 * 3];
static S3L_Index g_terr_t[32 * 3];

static S3L_Model3D g_models[2];
static S3L_Scene g_scene;
static uint32_t g_inited = 0u, g_tick = 0u, g_swis = 0u, g_px_drawn = 0u;
static int32_t g_sx = 0, g_sy = 42, g_yaw = 48, g_psh = 0, g_thrust = 0;

void arc_s3l_px(S3L_PixelInfo *p) {
    uint32_t idx = (uint32_t)p->y * 102u + (uint32_t)p->x;
    if (idx < 102u * 64u) {
        if (p->modelIndex == 0u) {
            /* Lander hull: 128..143 = bright metallic/crimson/cyan faces */
            FB_OUT[idx] = (uint8_t)(128u + (p->triangleIndex % 12u));
        } else {
            /* Terrain checkerboard hills: 16..79 = shaded emerald/water tiles */
            FB_OUT[idx] = (uint8_t)(16u + (p->triangleIndex & 31u));
        }
        g_px_drawn++;
    }
}

void archimedes_s3l_step(uint32_t in_m, uint32_t mode) {
    if (!g_inited) {
        uint32_t ti = 0u;
        for (int gz = 0; gz < 4; gz++) {
            for (int gx = 0; gx < 4; gx++) {
                S3L_Index v0 = (S3L_Index)(gz * 5 + gx);
                S3L_Index v1 = (S3L_Index)(v0 + 1);
                S3L_Index v2 = (S3L_Index)(v0 + 5);
                S3L_Index v3 = (S3L_Index)(v0 + 6);
                g_terr_t[ti++] = v0; g_terr_t[ti++] = v1; g_terr_t[ti++] = v3;
                g_terr_t[ti++] = v0; g_terr_t[ti++] = v3; g_terr_t[ti++] = v2;
            }
        }
        S3L_model3DInit(LANDER_VERTS, 10, LANDER_TRIS, 12, &g_models[0]);
        S3L_model3DInit(g_terr_v, 25, g_terr_t, 32, &g_models[1]);
        g_models[0].config.backfaceCulling = 0;
        g_models[1].config.backfaceCulling = 0;
        g_models[0].transform.scale.x = 540;
        g_models[0].transform.scale.y = 540;
        g_models[0].transform.scale.z = 540;
        g_models[1].transform.scale.x = 512;
        g_models[1].transform.scale.y = 512;
        g_models[1].transform.scale.z = 512;
        S3L_sceneInit(g_models, 2, &g_scene);
        g_scene.camera.focalLength = 240;
        g_inited = 1u;
    }

    g_tick++;
    g_yaw = (g_yaw + 4) & 511;
    if (in_m & 1u) { g_sx -= 5; g_yaw = (g_yaw - 10) & 511; }
    if (in_m & 2u) { g_sx += 5; g_yaw = (g_yaw + 10) & 511; }
    if (in_m & 4u) g_sy += 3;
    if (in_m & 8u) g_sy -= 3;
    if (in_m & 16u) { g_thrust = 16; g_psh = (g_psh + 3) & 255; }
    else if (g_thrust > 0) g_thrust--;
    if (g_sx < -72) g_sx = -72; if (g_sx > 72) g_sx = 72;
    if (g_sy < 12) g_sy = 12; if (g_sy > 72) g_sy = 72;

    /* Animate 3D rolling hills using pure integer small3dlib S3L_sin waves */
    for (int gz = 0; gz < 5; gz++) {
        for (int gx = 0; gx < 5; gx++) {
            int idx = (gz * 5 + gx) * 3;
            S3L_Unit wx = (S3L_Unit)((gx - 2) * 260);
            S3L_Unit wz = (S3L_Unit)((gz - 2) * 260);
            S3L_Unit h = (S3L_sin((S3L_Unit)((gx * 74 + (int32_t)g_tick * 5) & 511))
                        + S3L_cos((S3L_Unit)((gz * 82 + (int32_t)g_tick * 7) & 511))) >> 3;
            g_terr_v[idx + 0] = wx;
            g_terr_v[idx + 1] = (S3L_Unit)(-175 + h);
            g_terr_v[idx + 2] = wz;
        }
    }

    g_models[0].transform.translation.x = (S3L_Unit)(g_sx * 2);
    g_models[0].transform.translation.y = (S3L_Unit)(g_sy + 82 + (g_thrust > 0 ? 18 : 0));
    g_models[0].transform.translation.z = 0;
    g_models[0].transform.rotation.y = (S3L_Unit)g_yaw;
    g_models[0].transform.rotation.z = (S3L_Unit)(-g_sx / 4);

    g_scene.camera.transform.translation.x = 0;
    g_scene.camera.transform.translation.y = 148;
    g_scene.camera.transform.translation.z = -560;
    S3L_Vec4 tgt; tgt.x = 0; tgt.y = -20; tgt.z = 0; tgt.w = 0;
    S3L_lookAt(tgt, &g_scene.camera.transform);

    for (uint32_t i = 0u; i < 102u * 64u; i++) FB_OUT[i] = 0u;
    g_px_drawn = 0u;
    S3L_newFrame();
    S3L_drawScene(g_scene);

    g_swis += 16u + (g_px_drawn >> 6) + mode;
    MMIO[0] = (uint32_t)(g_sx + 128);
    MMIO[1] = (uint32_t)g_sy;
    MMIO[2] = (uint32_t)g_yaw;
    MMIO[3] = (uint32_t)g_thrust;
    MMIO[4] = g_swis;
    MMIO[5] = (uint32_t)g_psh;
    MMIO[6] = g_px_drawn;
}
'''


def build_p78_archimedes_small3dlib_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Acorn Archimedes / RISC OS ARM32 running unmodified CC0 viteo/small3dlib."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_arc_"))
    td.mkdir(parents=True, exist_ok=True)
    s3l_dir = FIXTURES_P68 / "small3dlib"
    s3l_sha = _sha256_lf(s3l_dir / "small3dlib.h")

    inc = td / "inc"
    inc.mkdir(exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL 0\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n",
        encoding="utf-8",
    )
    c_p = td / "arc_guest.c"
    o_p = td / "arc_guest.o"
    lds = td / "arc.ld"
    elf = td / "arc.elf"
    c_p.write_text(_ARCHIMEDES_SMALL3D_GUEST_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=armv7m-none-eabi", "-mthumb", "-mcpu=cortex-m3", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
            "-fno-jump-tables", "-w", "-I", str(inc), "-I", str(s3l_dir),
            "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        "ENTRY(archimedes_s3l_step)\n"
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
    res = lift_arm32_driver(drv, prefix="p78arc", strict=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported ARM32 ops in Archimedes small3dlib: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+p78arc_bb_([0-9a-fA-F]+)\(c\);",
        r"c->r[15] = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+p78arc_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void p78arc_dispatch_pc(janus_arm32_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: p78arc_bb_{va:08x}(c); break;" for va in sorted(res.discovered_vas))
    lifted = lifted[:idx] + (
        "static JANUS_NOINLINE void p78arc_dispatch_pc(janus_arm32_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 260000u && !c->halted; _st++) {\n"
        "        uint32_t pc = c->r[15] & ~1u;\n"
        "        if (pc == (JANUS_RET_SENTINEL & ~1u)) return;\n"
        "        switch (pc) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->trap_count++; c->halted = 1; return;\n"
        "        }\n    }\n}\n"
        "static void p78arc_call(janus_arm32_cpu_t *c, uint32_t entry_va) {\n"
        "    c->r[14] = JANUS_RET_SENTINEL; c->r[15] = entry_va & ~1u;\n"
        "    c->halted = 0; p78arc_dispatch_pc(c);\n"
        "}\n"
    )
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
static uint8_t  g_elf_ram[262144];
static uint8_t  g_stk_ram[32768];
static uint32_t g_mmio[16];
static uint8_t  g_s3l_fb[102 * 64];
static janus_bus_t g_bus;
static janus_arm32_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f;
static uint32_t g_prev_mode = 99u;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;

static uint32_t arc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a >= 0xE0010000u && a < 0xE0010000u + 102u * 64u) return g_s3l_fb[a - 0xE0010000u];
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void arc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if (a >= 0xE0010000u && a < 0xE0010000u + 102u * 64u) {{ g_s3l_fb[a - 0xE0010000u] = (uint8_t)v; return; }}
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f; g_prev_mode = 99u;
    g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memset(g_s3l_fb, 0, sizeof(g_s3l_fb));
    memcpy(g_elf_ram, p78arc_image_bytes, P78ARC_IMAGE_SIZE < sizeof(g_elf_ram) ? P78ARC_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = arc_mmio_r; g_bus.mmio_write = arc_mmio_w;
    janus_bus_map(&g_bus, P78ARC_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x20000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;
    g_cpu.r[0] = input_mask & 31u;
    g_cpu.r[1] = mode;
    g_cpu.r[13] = 0x01007E00u;
    p78arc_call(&g_cpu, 0x{drv.entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t sx = (int32_t)g_mmio[0] - 128;
    int32_t sy = (int32_t)g_mmio[1];
    uint32_t thrust = g_mmio[3];
    uint32_t swis = g_mmio[4];
    uint32_t psh = g_mmio[5];
    uint32_t px_drawn = g_mmio[6];
    g_gpu_packets = swis;

    fb_clear(24, 28, 34);
    hw_vgrad(0, 0, 320, 14, 186, 192, 186, 172, 178, 172);
    fb_hline(0, 320, 14, 62, 168, 92);
    hw_text_sh(8, 3, "ACORN ARCHIMEDES (CC0 SMALL3DLIB)", 24, 34, 28, 1);
    fb_text(264, 3, "RISC OS", 18, 96, 46, 1);

    hw_brushed_panel(6, 18, 212, 156, 26, 34, 46, 114, 178, 132);
    if (mode == 0u) {{
        /* Mode 0: Real Z-buffered CC0 small3dlib 3D Lander + Rolling Terrain in RISC OS Wimp Viewport */
        hw_vgrad(10, 22, 204, 128, 16, 38, 88, 92, 162, 224);
        for (int32_t y = 0; y < 64; y++) {{
            for (int32_t x = 0; x < 102; x++) {{
                uint8_t tag = g_s3l_fb[y * 102 + x];
                if (tag == 0u) continue;
                uint8_t cr, cg, cb;
                if (tag >= 128u) {{
                    uint32_t fi = tag - 128u;
                    if (fi < 4u) {{ cr = 232 - (uint8_t)(fi * 18u); cg = 242 - (uint8_t)(fi * 14u); cb = 252; }}
                    else if (fi < 8u) {{ cr = 224; cg = 64 + (uint8_t)((fi - 4u) * 18u); cb = 74; }}
                    else {{ cr = 96; cg = 224; cb = 255; }}
                }} else {{
                    uint32_t ti = tag - 16u;
                    int chk = (int)((ti >> 1) + (ti >> 3)) & 1;
                    cr = chk ? 46 : 74; cg = chk ? 148 : 196; cb = chk ? 64 : 88;
                }}
                fb_rect(10 + x * 2, 22 + y * 2, 2, 2, cr, cg, cb);
            }}
        }}
        if (thrust > 0u) {{
            int32_t lx = 112 + (sx * 5) / 8, ly = 104 - (sy / 3);
            fb_circle(lx, ly + 8, 8, 255, 138, 42, 1);
            fb_circle(lx, ly + 6, 4, 255, 246, 156, 1);
        }}
        fb_text(14, 25, "SMALL3DLIB Z-BUF 3D", 255, 238, 128, 1);
        /* Authentic RISC OS Iconbar */
        fb_rect(10, 152, 204, 18, 194, 198, 192);
        fb_hline(10, 214, 152, 238, 242, 236);
        fb_rect(14, 155, 26, 12, 54, 146, 78); fb_text(16, 157, "ADFS", 255, 255, 255, 1);
        fb_rect(44, 155, 28, 12, 58, 106, 186); fb_text(46, 157, "APPS", 255, 255, 255, 1);
        fb_rect(76, 155, 34, 12, 186, 126, 48); fb_text(78, 157, "LANDR", 255, 255, 255, 1);
        fb_text(122, 157, "!RISCOS 3.1", 28, 36, 32, 1);
    }} else if (mode == 1u) {{
        fb_rect(10, 22, 204, 148, 12, 16, 24);
        fb_text(16, 26, "ACORN VIDC 256-COLOR PALETTE", 132, 246, 182, 1);
        for (int r = 0; r < 16; r++) {{
            for (int c = 0; c < 16; c++) {{
                uint32_t idx = ((uint32_t)(r * 16 + c) + psh + (g_frame_num >> 2)) & 255u;
                fb_rect(16 + c * 12, 40 + r * 7, 11, 6, (uint8_t)((idx & 7u) * 36u), (uint8_t)(((idx >> 3) & 7u) * 36u), (uint8_t)(((idx >> 6) & 3u) * 84u));
            }}
        }}
        fb_text(16, 156, "VIDC 8BPP MODE 13  SHIFT:", 212, 226, 244, 1);
        fb_num(170, 156, (int32_t)psh, 255, 218, 96, 1);
    }} else {{
        fb_rect(10, 22, 204, 148, 10, 18, 24);
        fb_text(15, 26, "ARM32 + CC0 SMALL3DLIB + VIDC", 128, 242, 198, 1);
        for (int ch = 0; ch < 8; ch++) {{
            int32_t bx = 18 + ch * 24;
            int32_t bh = 14 + (int32_t)((0.5f + 0.5f * q_sinf((float)g_frame_num * 0.14f + (float)ch * 0.85f)) * 46.0f);
            fb_rect(bx, 42, 18, 64, 18, 28, 40);
            fb_rect(bx + 2, 106 - bh, 14, bh, 64, 218, (uint8_t)(120 + ch * 16));
            fb_num(bx + 6, 110, ch + 1, 218, 234, 248, 1);
        }}
        fb_text(15, 126, "S3L PX:", 148, 182, 208, 1); fb_num(64, 126, (int32_t)px_drawn, 255, 224, 102, 1);
        fb_text(112, 126, "SP:$", 148, 182, 208, 1); hw_hex4(140, 126, g_cpu.r[13], 122, 236, 255);
        fb_text(15, 142, "SWI OS_WRITE/VIDC:", 148, 182, 208, 1); fb_num(128, 142, (int32_t)swis, 132, 246, 168, 1);
        fb_text(15, 155, "CC0 SMALL3DLIB ON ARM32", 174, 212, 194, 1);
    }}

    hw_brushed_panel(222, 18, 92, 156, 20, 26, 24, 72, 162, 108);
    fb_text(227, 23, "ARCHIMEDES", 136, 246, 168, 1);
    fb_text(227, 33, "ARM32 RISCOS", 255, 218, 96, 1);
    fb_text(227, 44, "{insns} OPS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 52, 112, 76);
    fb_text(227, 69, "POS X:", 156, 186, 174, 1); fb_num(266, 69, sx, 255, 224, 102, 1);
    fb_text(227, 80, "ALT Y:", 156, 186, 174, 1); fb_num(266, 80, sy, 122, 236, 255, 1);
    fb_text(227, 91, "3D PX:", 156, 186, 174, 1); fb_num(266, 91, (int32_t)(px_drawn % 100000u), 136, 246, 168, 1);
    fb_text(227, 102, "THRU:", 156, 186, 174, 1); fb_num(266, 102, (int32_t)thrust, 255, 172, 86, 1);
    fb_hline(226, 310, 113, 52, 112, 76);
    fb_text(227, 118, "UPSTREAM:", 156, 186, 174, 1);
    fb_text(227, 128, "CC0 SMALL3D", 132, 246, 176, 1);
    fb_text(227, 138, "ARM32 LIFT", 132, 246, 176, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 206, 192, 1);
    fb_text(227, 160, "SPACE: BOOST", 174, 206, 192, 1);

    if (mode_chg && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}
    static const float VIDC_N[8] = {{ 261.63f, 329.63f, 392.00f, 523.25f, 440.00f, 392.00f, 329.63f, 293.66f }};
    float f_tgt = VIDC_N[(g_frame_num >> 4) & 7u] * (thrust > 0u ? 1.25f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.018f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 0.5f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float lead = q_sinf(g_ph0 * 6.2831853f) * 0.16f + q_sinf(g_ph0 * 12.56637f) * 0.05f;
        float bass = q_sinf(g_ph1 * 6.2831853f) * 0.14f;
        dsp_write_sample(i, lead * 1.1f + bass * 0.8f, lead * 0.85f + bass * 1.15f, 0.18f, 0.28f, 0.76f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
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
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "arm32_acorn_archimedes_riscos")
    return {
        "key": "acorn_archimedes_riscos_arm",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified CC0 viteo/small3dlib small3dlib.h ({insns} ARM32 insns, {blks} blks)",
        "upstreamSha256": s3l_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 9. SHARP X68000 (UPSTREAM SOURCE: BSD-3-Clause aaronsgiles/ymfm Yamaha YM2151 OPM)
# =============================================================================

def _assemble_x68000_opm_68k() -> bytes:
    """Assemble Motorola 68000 Sharp X68000 starfighter + real $00E90001/$00E90003 YM2151 OPM sequencer."""
    a = _M68kAsm()
    # A0 = state RAM ($00010000), A1 = MMIO ($E0000000), A2 = OPM ($00E90000)
    # State +0: frame, +4: ship_x, +8: ship_y, +12: score, +16: laser_t, +20: bank, +24: prev_sp, +28: scroll
    a.movel_imm_a(0x00010000, 0)
    a.movel_imm_a(0xE0000000, 1)
    a.movel_disp_d(0, 0, 0)
    a.addl_imm_d(1, 0)
    a.movel_d_disp(0, 0, 0)

    a.movel_disp_d(4, 0, 1)
    a.tstl_d(1)
    a.bne_w("inited")
    a.moveq(104, 1); a.movel_d_disp(1, 4, 0)
    a.moveq(118, 2); a.movel_d_disp(2, 8, 0)

    a.label("inited")
    a.movel_disp_d(0, 1, 2)        # D2 = input_mask
    a.movel_disp_d(4, 0, 1)        # D1 = ship_x
    a.movel_disp_d(8, 0, 4)        # D4 = ship_y

    a.movel_d_d(2, 3); a.andl_imm_d(1, 3); a.beq_w("no_l")
    a.addl_imm_d(0xFFFFFFFC, 1)
    a.label("no_l")
    a.movel_d_d(2, 3); a.andl_imm_d(2, 3); a.beq_w("no_r")
    a.addl_imm_d(4, 1)
    a.label("no_r")
    a.movel_d_d(2, 3); a.andl_imm_d(4, 3); a.beq_w("no_u")
    a.addl_imm_d(0xFFFFFFFD, 4)
    a.label("no_u")
    a.movel_d_d(2, 3); a.andl_imm_d(8, 3); a.beq_w("no_d")
    a.addl_imm_d(3, 4)
    a.label("no_d")

    a.cmpl_imm_d(24, 1); a.bcc_w(12, "xl_ok"); a.moveq(24, 1); a.label("xl_ok")
    a.cmpl_imm_d(186, 1); a.bcc_w(15, "xh_ok"); a.movel_imm_d(186, 1); a.label("xh_ok")
    a.cmpl_imm_d(36, 4); a.bcc_w(12, "yl_ok"); a.moveq(36, 4); a.label("yl_ok")
    a.cmpl_imm_d(140, 4); a.bcc_w(15, "yh_ok"); a.movel_imm_d(140, 4); a.label("yh_ok")
    a.movel_d_disp(1, 4, 0)
    a.movel_d_disp(4, 8, 0)

    a.movel_d_d(2, 3); a.andl_imm_d(16, 3); a.beq_w("clr_sp")
    a.movel_disp_d(24, 0, 5); a.tstl_d(5); a.bne_w("sp_done")
    a.moveq(1, 5); a.movel_d_disp(5, 24, 0)
    a.moveq(18, 5); a.movel_d_disp(5, 16, 0)
    a.movel_disp_d(20, 0, 5); a.addl_imm_d(1, 5); a.andl_imm_d(3, 5); a.movel_d_disp(5, 20, 0)
    a.movel_disp_d(12, 0, 5); a.addl_imm_d(100, 5); a.movel_d_disp(5, 12, 0)
    a.bra_w("sp_done")
    a.label("clr_sp")
    a.moveq(0, 5); a.movel_d_disp(5, 24, 0)
    a.label("sp_done")

    a.movel_disp_d(16, 0, 5); a.tstl_d(5); a.beq_w("no_dec")
    a.addl_imm_d(0xFFFFFFFF, 5); a.movel_d_disp(5, 16, 0)
    a.label("no_dec")
    a.movel_disp_d(28, 0, 6); a.addl_imm_d(3, 6); a.movel_d_disp(6, 28, 0)
    a.movel_disp_d(12, 0, 7); a.addl_imm_d(5, 7); a.movel_d_disp(7, 12, 0)

    # Export state to MMIO[1..6]
    a.movel_d_disp(1, 4, 1)
    a.movel_d_disp(4, 8, 1)
    a.movel_d_disp(7, 12, 1)
    a.movel_d_disp(5, 16, 1)
    a.movel_disp_d(20, 0, 5); a.movel_d_disp(5, 20, 1)
    a.movel_d_disp(6, 24, 1)

    # Real Sharp X68000 Yamaha YM2151 OPM Hardware Port Writes ($00E90001=addr, $00E90003=data)!
    # Advance melody every 8 frames (phase = frame & 7: phase 0 = Key-On + KC, phase 6 = Key-Off)
    a.movel_disp_d(0, 0, 3)        # D3 = frame
    a.movel_d_d(3, 4); a.andl_imm_d(7, 4)
    a.cmpl_imm_d(6, 4); a.beq_w("opm_koff")
    a.tstl_d(4); a.bne_w("opm_done")

    # D3 = step = ((frame >> 3) + bank * 4) & 15
    a.lsrl_imm(3, 3)
    a.movel_disp_d(20, 0, 4); a.lsll_imm(2, 4); a.addl_d_d(4, 3); a.andl_imm_d(15, 3)
    a.lsll_imm(2, 3)               # byte offset = step * 4

    def emit_opm(reg_imm: int, val_d: int) -> None:
        a.movel_imm_a(0x00E90000, 2)
        a.moveq(reg_imm, 6)
        a.movel_d_disp(6, 0, 2)    # $00E90000/$00E90001 OPM address latch
        a.movel_d_disp(val_d, 4, 2) # $00E90004 (bridged $E90003) OPM data write

    # Ch0 Lead KC ($28) + Key-On ($08 = 0x78)
    a.lea_pc("opm_lead_kc", 3); a.addal_d_a(3, 3); a.movel_an_d(3, 7)
    emit_opm(0x28, 7)
    a.moveq(0x78, 7); emit_opm(0x08, 7)
    # Ch1 Harmony KC ($29) + Key-On ($08 = 0x79)
    a.lea_pc("opm_harm_kc", 3); a.addal_d_a(3, 3); a.movel_an_d(3, 7)
    emit_opm(0x29, 7)
    a.moveq(0x79, 7); emit_opm(0x08, 7)
    # Ch2 Bass KC ($2A) + Key-On ($08 = 0x7A)
    a.lea_pc("opm_bass_kc", 3); a.addal_d_a(3, 3); a.movel_an_d(3, 7)
    emit_opm(0x2A, 7)
    a.moveq(0x7A, 7); emit_opm(0x08, 7)
    # Ch3 Bell/Arp KC ($2B) + Key-On ($08 = 0x7B)
    a.lea_pc("opm_arp_kc", 3); a.addal_d_a(3, 3); a.movel_an_d(3, 7)
    emit_opm(0x2B, 7)
    a.moveq(0x7B, 7); emit_opm(0x08, 7)
    a.bra_w("opm_done")

    a.label("opm_koff")
    a.moveq(0x00, 7); emit_opm(0x08, 7)
    a.moveq(0x01, 7); emit_opm(0x08, 7)
    a.moveq(0x03, 7); emit_opm(0x08, 7)

    a.label("opm_done")
    a.rts()

    # Authentic Yamaha YM2151 OPM Key Codes (oct << 4 | note: C#=0,D=1,D#=2,E=4,F=5,F#=6,G=8,G#=9,A=10,A#=12,B=13,C=14)
    a.label("opm_lead_kc")
    for kc in (0x4A, 0x4E, 0x54, 0x5A, 0x58, 0x54, 0x51, 0x54, 0x45, 0x4A, 0x4E, 0x51, 0x54, 0x51, 0x4E, 0x4A):
        a.w32(kc)
    a.label("opm_harm_kc")
    for kc in (0x44, 0x48, 0x4A, 0x4E, 0x4E, 0x4A, 0x48, 0x4A, 0x3E, 0x44, 0x45, 0x4A, 0x4E, 0x4A, 0x48, 0x44):
        a.w32(kc)
    a.label("opm_bass_kc")
    for kc in (0x2A, 0x2A, 0x34, 0x31, 0x25, 0x25, 0x2E, 0x28, 0x2A, 0x2A, 0x2E, 0x31, 0x34, 0x34, 0x28, 0x25):
        a.w32(kc)
    a.label("opm_arp_kc")
    for kc in (0x5A, 0x5E, 0x64, 0x5E, 0x5A, 0x54, 0x58, 0x5E, 0x55, 0x5A, 0x5E, 0x61, 0x64, 0x61, 0x5E, 0x5A):
        a.w32(kc)
    return a.finalize()


_YMFM_OPM_BRIDGE_CPP = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <new>
#include "ymfm_opm.h"

void *operator new(size_t n) { return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_t) noexcept { free(p); }

namespace {
class P78OpmInterface : public ymfm::ymfm_interface {
public:
    virtual ~P78OpmInterface() {}
};

alignas(16) static uint8_t g_intf_buf[sizeof(P78OpmInterface)];
alignas(16) static uint8_t g_opm_buf[sizeof(ymfm::ym2151)];
static P78OpmInterface *g_intf = 0;
static ymfm::ym2151 *g_opm = 0;
static uint8_t g_opm_adr = 0;
static float g_ch_env[8];

static void opm_wreg(uint8_t r, uint8_t v) {
    if (!g_opm) return;
    g_opm->write_address(r);
    g_opm->write_data(v);
}

static void load_opm_voice(int ch, uint8_t con_fb, uint8_t pan,
                           uint8_t dt1_m0, uint8_t dt1_m1, uint8_t dt1_m2, uint8_t dt1_m3,
                           uint8_t tl0, uint8_t tl1, uint8_t tl2, uint8_t tl3,
                           uint8_t ar, uint8_t d1r, uint8_t d2r, uint8_t sl_rr) {
    opm_wreg((uint8_t)(0x20 + ch), (uint8_t)(pan | con_fb));
    uint8_t dtm[4] = { dt1_m0, dt1_m1, dt1_m2, dt1_m3 };
    uint8_t tl[4]  = { tl0, tl1, tl2, tl3 };
    for (int op = 0; op < 4; op++) {
        uint8_t s = (uint8_t)(op * 8 + ch);
        opm_wreg((uint8_t)(0x40 + s), dtm[op]);
        opm_wreg((uint8_t)(0x60 + s), tl[op]);
        opm_wreg((uint8_t)(0x80 + s), ar);
        opm_wreg((uint8_t)(0xA0 + s), d1r);
        opm_wreg((uint8_t)(0xC0 + s), d2r);
        opm_wreg((uint8_t)(0xE0 + s), sl_rr);
    }
}
}

extern "C" {

void p78_opm_init(void) {
    g_opm_adr = 0;
    for (int i = 0; i < 8; i++) g_ch_env[i] = 0.0f;
    g_intf = new (g_intf_buf) P78OpmInterface();
    g_opm  = new (g_opm_buf) ymfm::ym2151(*g_intf);
    g_opm->reset();
    /* Program 8 lush 4-operator Yamaha YM2151 OPM X68000 arcade voices (PAN=C0 stereo, Alg 4 & 5) */
    load_opm_voice(0, 0x34, 0xC0, 0x11, 0x32, 0x51, 0x71, 28, 32, 10, 10, 0x1F, 0x0A, 0x03, 0x27); /* Lead Brass */
    load_opm_voice(1, 0x24, 0xC0, 0x21, 0x42, 0x11, 0x61, 32, 34, 14, 14, 0x1E, 0x09, 0x03, 0x27); /* Poly Synth */
    load_opm_voice(2, 0x3C, 0xC0, 0x01, 0x12, 0x01, 0x21, 20, 26,  8,  8, 0x1F, 0x0C, 0x04, 0x38); /* Slap FM Bass */
    load_opm_voice(3, 0x1D, 0xC0, 0x02, 0x34, 0x51, 0x73, 24, 18, 18, 18, 0x1F, 0x0E, 0x05, 0x49); /* Arcade Bell */
    for (int ch = 4; ch < 8; ch++) {
        load_opm_voice(ch, 0x24, 0xC0, 0x11, 0x22, 0x31, 0x41, 34, 34, 22, 22, 0x1C, 0x08, 0x02, 0x36);
    }
    /* Prime ambient shimmer voices on Ch4..Ch7 so all 8 OPM channels stay alive */
    opm_wreg(0x2C, 0x3A); opm_wreg(0x08, 0x7C);
    opm_wreg(0x2D, 0x44); opm_wreg(0x08, 0x7D);
    opm_wreg(0x2E, 0x48); opm_wreg(0x08, 0x7E);
    opm_wreg(0x2F, 0x4E); opm_wreg(0x08, 0x7F);
}

void p78_opm_set_bank(uint32_t bank) {
    if (!g_opm) return;
    uint8_t fb = (uint8_t)(((bank & 3u) + 4u) << 3);
    uint8_t alg = (uint8_t)(4u + (bank & 1u));
    opm_wreg(0x20, (uint8_t)(0xC0u | fb | alg));
    opm_wreg(0x21, (uint8_t)(0xC0u | fb | ((alg + 1u) & 7u)));
    g_ch_env[4] = 0.72f; g_ch_env[5] = 0.65f; g_ch_env[6] = 0.58f; g_ch_env[7] = 0.62f;
}

void p78_opm_write_addr(uint8_t addr) {
    g_opm_adr = addr;
    if (g_opm) g_opm->write_address(addr);
}

void p78_opm_write_data(uint8_t data) {
    if (g_opm) g_opm->write_data(data);
    if (g_opm_adr == 0x08u) {
        uint8_t ch = data & 7u;
        if (data & 0x78u) g_ch_env[ch] = 1.0f;
        else g_ch_env[ch] *= 0.45f;
    }
}

void p78_opm_generate_1042(int32_t *out_l, int32_t *out_r, float *vu8) {
    if (!g_opm) {
        for (int i = 0; i < 1043; i++) { out_l[i] = 0; out_r[i] = 0; }
        return;
    }
    ymfm::ym2151::output_data od;
    float sum = 0.0f;
    for (int i = 0; i < 1043; i++) {
        g_opm->generate(&od, 1);
        out_l[i] = od.data[0];
        out_r[i] = od.data[1];
        float a = (float)(od.data[0] < 0 ? -od.data[0] : od.data[0]);
        sum += a;
    }
    float energy = (sum / 1043.0f) * (1.0f / 8000.0f);
    if (energy > 1.0f) energy = 1.0f;
    for (int c = 0; c < 8; c++) {
        g_ch_env[c] *= 0.93f;
        float v = g_ch_env[c] * 0.75f + energy * (c < 4 ? 0.35f : 0.45f);
        if (v > 1.0f) v = 1.0f;
        vu8[c] = v;
    }
}

}
'''


def build_p78_x68000_ymfm_opm_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build Sharp X68000 with lifted M68k writing real $E90001/$E90003 into BSD-3-Clause ymfm OPM."""
    clang, _ = _find_llvm_tools()
    clangxx = str(Path(clang).with_name("clang++"))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p78_x68k_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_p78_extra_shims(inc)
    ymfm_dir = FIXTURES_P78 / "ymfm_opm"
    ymfm_sha = _sha256_lf(ymfm_dir / "ymfm_opm.cpp")

    code = _assemble_x68000_opm_68k()
    drv = LoadedDriver(
        name="sharp_x68000_opm.x",
        source_path="upstream_source_ymfm_opm",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="HUMAN68K_X",
        arch="m68k",
        image_base=0x00001000,
        entry_va=0x00001000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00001000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="p78x68", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported M68k ops in X68000: {res.unsupported[:6]}")
    lifted = _strip_std_includes(_rewrite_m68k_to_trampoline(res.c_source, "p78x68", sorted(res.discovered_vas)))
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
extern void p77_heap_reset(void);
extern void p78_opm_init(void);
extern void p78_opm_set_bank(uint32_t bank);
extern void p78_opm_write_addr(uint8_t addr);
extern void p78_opm_write_data(uint8_t data);
extern void p78_opm_generate_1042(int32_t *out_l, int32_t *out_r, float *vu8);

static uint8_t  g_rom_ram[4096];
static uint8_t  g_state_ram[4096];
static uint8_t  g_stk_ram[4096];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_opm_writes = 0u, g_prev_pat = 0u, g_prev_mode = 99u;
static float g_opm_vu[8];
static float g_p78_lp_l = 0.0f, g_p78_lp_r = 0.0f, g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static int32_t g_opm_l[1044], g_opm_r[1044];

static uint32_t x68_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    if (a >= 0xE0000000u) {{
        uint32_t idx = (a - 0xE0000000u) >> 2;
        if (idx >= 16u) return 0u;
        if (w == 4) return g_mmio[idx];
        uint32_t sh = (3u - (a & 3u)) * 8u;
        return (g_mmio[idx] >> sh) & 0xFFu;
    }}
    return 0u;
}}
static void x68_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0x00E90000u && a < 0x00E90010u) {{
        /* M68k big-endian MOVE.L splits into +0..+3 (LSB at +3) and +4..+7 (LSB at +7) */
        if ((w == 4 && (a & 7u) == 0u) || (w == 1 && (a & 7u) == 3u)) {{
            p78_opm_write_addr((uint8_t)(v & 0xFFu));
        }} else if ((w == 4 && (a & 7u) == 4u) || (w == 1 && (a & 7u) == 7u)) {{
            p78_opm_write_data((uint8_t)(v & 0xFFu));
            g_opm_writes++;
        }}
        return;
    }}
    if (a >= 0xE0000000u) {{
        uint32_t idx = (a - 0xE0000000u) >> 2;
        if (idx < 16u) {{
            if (w == 4) g_mmio[idx] = v;
            else {{
                uint32_t sh = (3u - (a & 3u)) * 8u;
                g_mmio[idx] = (g_mmio[idx] & ~(0xFFu << sh)) | ((v & 0xFFu) << sh);
            }}
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_opm_writes = 0u; g_prev_pat = 0u; g_prev_mode = 99u;
    g_p78_lp_l = 0.0f; g_p78_lp_r = 0.0f; g_last_l = 0.0f; g_last_r = 0.0f; g_xf_rem = 0u;
    memset(g_opm_vu, 0, sizeof(g_opm_vu));
    memset(g_rom_ram, 0, sizeof(g_rom_ram));
    memset(g_state_ram, 0, sizeof(g_state_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_rom_ram, p78x68_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = x68_mmio_r; g_bus.mmio_write = x68_mmio_w;
    janus_bus_map(&g_bus, 0x00001000u, (uint32_t)sizeof(g_rom_ram), g_rom_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_state_ram), g_state_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00020000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00E90000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    p77_heap_reset();
    dsp_reset_reverb();
    p78_opm_init();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode; g_mode = mode;
    g_mmio[0] = input_mask & 31u;
    g_cpu.a[7] = 0x00020F00u;
    p78x68_call(&g_cpu, 0x00001000u);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t  sx  = (int32_t)g_mmio[1];
    int32_t  sy  = (int32_t)g_mmio[2];
    int32_t  scr = (int32_t)g_mmio[3];
    int32_t  las = (int32_t)g_mmio[4];
    uint32_t pat = g_mmio[5] & 3u;
    int32_t  sc  = (int32_t)g_mmio[6];
    g_gpu_packets = (uint32_t)scr + g_opm_writes;

    uint32_t pat_chg = (pat != g_prev_pat) ? 1u : 0u;
    if (pat_chg) {{ p78_opm_set_bank(pat); g_prev_pat = pat; }}
    if ((mode_chg || pat_chg) && g_frame_num > 1u) {{ g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u; }}

    /* Clock unmodified BSD-3-Clause ymfm::ym2151 @ 4.000 MHz (62.5 kHz -> 1042 samples/frame -> 735 @ 44.1 kHz) */
    p78_opm_generate_1042(g_opm_l, g_opm_r, g_opm_vu);
    for (uint32_t i = 0u; i < 735u; i++) {{
        float pos = (float)i * (1042.0f / 735.0f);
        int idx = (int)pos;
        float frac = pos - (float)idx;
        float sl = ((float)g_opm_l[idx] * (1.0f - frac) + (float)g_opm_l[idx + 1] * frac) * (1.0f / 26000.0f);
        float sr = ((float)g_opm_r[idx] * (1.0f - frac) + (float)g_opm_r[idx + 1] * frac) * (1.0f / 26000.0f);
        if (sl > 0.78f) sl = 0.78f; if (sl < -0.78f) sl = -0.78f;
        if (sr > 0.78f) sr = 0.78f; if (sr < -0.78f) sr = -0.78f;
        g_p78_lp_l += 0.36f * (sl - g_p78_lp_l);
        g_p78_lp_r += 0.36f * (sr - g_p78_lp_r);
        dsp_write_sample(i, g_p78_lp_l, g_p78_lp_r, 0.18f, 0.28f, 0.84f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            g_audio_pcm[i * 2u] = (int16_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            g_audio_pcm[i * 2u + 1u] = (int16_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            g_xf_rem--;
        }}
        if (g_frame_num > 1u || i > 0u) {{
            int32_t dl = (int32_t)g_audio_pcm[i * 2u] - (int32_t)g_last_l;
            int32_t dr = (int32_t)g_audio_pcm[i * 2u + 1u] - (int32_t)g_last_r;
            if (dl > 1800) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l + 1800);
            else if (dl < -1800) g_audio_pcm[i * 2u] = (int16_t)((int32_t)g_last_l - 1800);
            if (dr > 1800) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r + 1800);
            else if (dr < -1800) g_audio_pcm[i * 2u + 1u] = (int16_t)((int32_t)g_last_r - 1800);
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}

    fb_clear(10, 10, 14);
    hw_vgrad(0, 0, 320, 14, 34, 24, 42, 16, 12, 22);
    fb_hline(0, 320, 14, 232, 72, 92);
    hw_text_sh(8, 3, "SHARP X68000 (BSD YMFM YM2151 OPM)", 242, 238, 252, 1);
    fb_text(268, 3, "M68K FM", 255, 118, 128, 1);

    if (mode == 0u) {{
        fb_rect(6, 18, 212, 156, 8, 10, 22);
        fb_rect_outline(6, 18, 212, 156, 212, 64, 82);
        for (int s = 0; s < 24; s++) {{
            int32_t stx = 12 + ((s * 41) % 200);
            int32_t sty = 22 + ((sc * (1 + (s & 1)) + s * 17) % 146);
            fb_rect(stx, sty, 2, (s & 1) ? 3 : 2, 164 + (s & 3) * 20, 188, 255);
        }}
        if (las > 0) {{
            fb_rect(sx - 6, 22, 3, sy - 22, 96, 248, 255);
            fb_rect(sx + 4, 22, 3, sy - 22, 255, 224, 96);
        }}
        for (int e = 0; e < 4; e++) {{
            int32_t raw_x = (e * 48) + (int32_t)(q_sinf((float)g_frame_num * 0.08f + (float)e) * 22.0f) + 1680;
            int32_t ex = 24 + (raw_x % 168);
            int32_t ey = 34 + ((sc + e * 38) % 92);
            fb_circle(ex, ey, 6, 244, 72, 112, 1);
            fb_circle(ex, ey, 3, 255, 224, 108, 1);
        }}
        fb_rect(sx - 10, sy + 2, 21, 5, 218, 226, 242);
        fb_rect(sx - 4, sy - 6, 9, 12, 238, 62, 74);
        fb_rect(sx - 2, sy - 3, 5, 5, 112, 242, 255);
        fb_text(14, 24, "X68000 65K + YM2151 SCR:", 255, 228, 118, 1);
        fb_num(160, 24, scr, 132, 248, 182, 1);
    }} else if (mode == 1u) {{
        hw_brushed_panel(6, 18, 212, 156, 16, 14, 22, 228, 68, 86);
        fb_text(14, 24, "BSD YMFM YM2151 OPM 8-CH 4-OP", 255, 132, 142, 1);
        for (int ch = 0; ch < 8; ch++) {{
            int32_t bx = 16 + ch * 24;
            int32_t bh = 8 + (int32_t)(g_opm_vu[ch] * 70.0f);
            if (bh > 78) bh = 78;
            fb_rect(bx, 40, 18, 82, 10, 12, 18);
            fb_rect(bx + 2, 122 - bh, 14, bh, ch < 4 ? 255 : 96, ch < 4 ? 96 : 232, ch < 4 ? 112 : 255);
            fb_text(bx + 4, 126, "C", 174, 194, 218, 1); fb_num(bx + 10, 126, ch, 255, 224, 108, 1);
        }}
        fb_text(14, 144, "OPM $E90001 WR:", 132, 246, 182, 1); fb_num(110, 144, (int32_t)(g_opm_writes % 100000u), 255, 224, 108, 1);
        fb_text(14, 157, "SPACE: CYCLE 4 OPM FM BANKS", 255, 214, 108, 1);
    }} else {{
        hw_rrect_shaded(6, 18, 212, 156, 4, 24, 26, 32, 12, 14, 18, 212, 62, 78);
        hw_rrect_shaded(22, 26, 76, 114, 4, 42, 44, 52, 20, 22, 28, 86, 92, 108);
        hw_rrect_shaded(124, 26, 76, 114, 4, 42, 44, 52, 20, 22, 28, 86, 92, 108);
        fb_rect(98, 44, 26, 10, 34, 36, 44);
        fb_rect(144, 40, 6, 74, 10, 12, 16);
        fb_rect(170, 40, 6, 74, 10, 12, 16);
        p74_led(147, 122, 2, 74, 248, 126, 1);
        p74_led(173, 122, 2, 255, 196, 64, (g_frame_num >> 4) & 1u);
        fb_text(30, 36, "X68000", 236, 242, 252, 1);
        fb_text(30, 50, "HUMAN68K", 122, 246, 176, 1);
        fb_text(30, 64, "10MHZ", 255, 214, 102, 1);
        fb_rect(34, 108, 22, 14, 208, 44, 52);
        fb_text(14, 148, "A> YMFM_OPM.X  M68K 0-UNSUP", 132, 248, 186, 1);
        fb_text(14, 160, "ZERO SHARP IPL/CGROM BYTES", 168, 198, 224, 1);
    }}

    hw_brushed_panel(222, 18, 92, 156, 16, 14, 22, 224, 66, 84);
    fb_text(227, 23, "SHARP X68K", 255, 124, 134, 1);
    fb_text(227, 33, "MC68000 10M", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 122, 42, 54);
    fb_text(227, 69, "SHIPX:", 156, 180, 212, 1); fb_num(266, 69, sx, 255, 224, 102, 1);
    fb_text(227, 80, "SHIPY:", 156, 180, 212, 1); fb_num(266, 80, sy, 122, 236, 255, 1);
    fb_text(227, 91, "BANK:", 156, 180, 212, 1);  fb_num(262, 91, (int32_t)(pat + 1u), 132, 246, 168, 1);
    fb_text(227, 102, "OPM W:", 156, 180, 212, 1); fb_num(266, 102, (int32_t)(g_opm_writes % 10000u), 255, 188, 98, 1);
    fb_hline(226, 310, 113, 122, 42, 54);
    fb_text(227, 118, "UPSTREAM:", 156, 180, 212, 1);
    fb_text(227, 128, "BSD3 YMFM", 132, 246, 186, 1);
    fb_text(227, 138, "YM2151 OPM", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 198, 224, 1);
    fb_text(227, 160, "SPACE: FIRE", 174, 198, 224, 1);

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
    host_c_p = td / "x68k_host.c"
    host_o_p = td / "x68k_host.o"
    br_cpp_p = td / "opm_bridge.cpp"
    br_o_p = td / "opm_bridge.o"
    opm_o_p = td / "ymfm_opm.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    br_cpp_p.write_text(_YMFM_OPM_BRIDGE_CPP, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    cxx_flags = [
        clangxx, "--target=wasm32-unknown-unknown", "-std=c++14", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti",
        "-fno-threadsafe-statics", "-nostdlib", "-nostdinc++", "-w",
        "-I", str(inc), "-I", str(ymfm_dir),
    ]
    subprocess.run(cxx_flags + ["-c", str(ymfm_dir / "ymfm_opm.cpp"), "-o", str(opm_o_p)], check=True)
    subprocess.run(cxx_flags + ["-c", str(br_cpp_p), "-o", str(br_o_p)], check=True)
    sz, gz_sz, sha = _link_multi_obj_wasm(
        [
            host_o_p,
            _compile_p77_libm_obj(clang, inc, td),
            _compile_p78_extra_obj(clang, inc, td),
            opm_o_p,
            br_o_p,
        ],
        out_wasm,
        td,
    )
    return {
        "key": "sharp_x68000_opm_arcade",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified BSD-3-Clause aaronsgiles/ymfm ymfm_opm.cpp ({insns} M68k insns, {blks} blks)",
        "upstreamSha256": ymfm_sha,
        "blocks": blks,
        "insns": insns,
    }


def build_all_pass78_retro_upgrades(out_dir: str | Path) -> List[dict]:
    """Build all 9 Pass 78 upgraded retro console & home computer WASMs."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    return [
        build_p78_nes_falling_wasm(od / "nes_2a03_ppu_apu.wasm"),
        build_p78_snes_lakesnes_dsp_wasm(od / "snes_65c816_mode7_spc700.wasm"),
        build_p78_sms_gg_emu2413_emu76489_wasm(od / "z80_sega_sms_gamegear_vdp.wasm"),
        build_p78_zx_spectrum_emu2149_wasm(od / "z80_zx_spectrum_ula_ay.wasm"),
        build_p78_atari_st_emu2149_wasm(od / "m68k_atari_st_shifter_ym2149.wasm"),
        build_p78_bbc_onslaught_emu76489_wasm(od / "m6502_bbc_micro_sn76489.wasm"),
        build_p78_apple2_mockingboard_emu2149_wasm(od / "m6502_apple2_hires_speaker.wasm"),
        build_p78_archimedes_small3dlib_wasm(od / "arm32_acorn_archimedes_riscos.wasm"),
        build_p78_x68000_ymfm_opm_wasm(od / "m68k_sharp_x68000_opm_arcade.wasm"),
    ]
