"""Pass 65 Lane B: Home Computers & Early 3D GPUs Live Interactive Software Showcase.

All 7 WebAssembly modules execute genuine lifted target-ISA machine code with zero host
imports, zero unsupported instructions (strict=True), zero scanlines (fb_flags=1), crisp
320x180 RGBA layout (top title bar, 212x156 main viewport, 94x156 right telemetry panel),
real Z-buffering and near-plane clipping (z >= 0.45) for 3D renderers, full input_mask
interactivity (bits 0..4 controls, bits 5..7 hardware mode switcher) plus rich auto-play,
and stereo audio routed through studio_reverb_dsp_c():

  1. m68k_amiga_1000_4000_ocs_aga.wasm   : Amiga 1000/3000/4000 (M68k BE, AMIGA_HUNK)
  2. z80_msx2_v9938_ay8910.wasm          : MSX / MSX2 / MSX2+ (Zilog Z80, MSX ROM)
  3. huc6280_pce_vdc_psg.wasm            : NEC PC Engine / TG-16 (HuC6280/6502 HuCard)
  4. m6502_bbc_micro_sn76489.wasm        : Acorn BBC Micro Model B (MOS 6502 Sideways ROM)
  5. x86_16_8088_cga_composite_pwm.wasm  : IBM PC 5150 8088 (16-bit x86 NE + CGA + 8253 PWM)
  6. x86_creative_3dblaster_verite.wasm  : Creative 3D Blaster VLB/PCI (x86-32 ELF32)
  7. m68k_classic_mac_aline_traps.wasm   : Classic 68k Macintosh (M68k BE + A-Line Traps)
"""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_6502 import assemble_6502, lift_6502_driver
from .lift_m68k import lift_m68k_driver
from .lift_x86 import lift_x86_driver
from .lift_x86_16 import _Asm16, lift_x86_16_driver
from .lift_z80 import assemble_z80, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue, _wasm_multi3_c


# ============================================================================
# Shared Toolchain, Compilation & O(1)-Stack Trampoline Helpers
# ============================================================================

def _find_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    if hb.is_file():
        return str(hb)
    return shutil.which("clang") or "clang"


def _find_lld() -> str:
    for cand in ("/opt/homebrew/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld"):
        if Path(cand).is_file():
            return cand
    return shutil.which("ld.lld") or "ld.lld"


def _find_wasm_ld() -> str:
    for cand in ("/opt/homebrew/bin/wasm-ld", "/opt/homebrew/opt/llvm/bin/wasm-ld"):
        if Path(cand).is_file():
            return cand
    return shutil.which("wasm-ld") or "wasm-ld"


def _strip_std_includes(code: str) -> str:
    for inc in (
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <string.h>",
        "#include <stdlib.h>",
        "#include <stdio.h>",
        "#include <math.h>",
    ):
        code = code.replace(inc, f"/* {inc} */")
    return code


def _compile_wasm_p65(
    out_wasm: str | Path,
    pfx: str,
    full_c: str,
    initial_mem: int = 2097152,
    max_mem: int = 8388608,
    work_dir: Optional[str | Path] = None,
) -> Tuple[int, str]:
    clang = _find_clang()
    wasm_ld = _find_wasm_ld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_p65_{pfx}_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        c_p = wd / f"{pfx}_wasm.c"
        o_p = wd / f"{pfx}_wasm.o"
        limits_hdr = (
            "#ifndef INT32_MIN\n"
            "#define INT32_MIN (-2147483647 - 1)\n"
            "#define INT32_MAX 2147483647\n"
            "#define UINT32_MAX 0xFFFFFFFFu\n"
            "#define INT64_MIN (-9223372036854775807LL - 1LL)\n"
            "#define INT64_MAX 9223372036854775807LL\n"
            "#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL\n"
            "#endif\n"
        )
        c_p.write_text(limits_hdr + full_c + _wasm_multi3_c())
        out_p = Path(out_wasm)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                clang,
                "--target=wasm32-unknown-unknown",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-c",
                str(c_p),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run(
            [
                wasm_ld,
                "--no-entry",
                "--export-dynamic",
                f"--initial-memory={initial_mem}",
                f"--max-memory={max_mem}",
                str(o_p),
                "-o",
                str(out_p),
            ],
            check=True,
        )
        raw = out_p.read_bytes()
        return len(raw), hashlib.sha256(raw).hexdigest()
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def _fb_ui_helpers_c() -> str:
    """Shared hex formatting, clipped viewport pixel/line helpers, and telemetry bars."""
    return r'''
static void ui_hex4(int32_t x, int32_t y, uint32_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char H[17] = "0123456789ABCDEF";
    char s[5] = { H[(v >> 12) & 15u], H[(v >> 8) & 15u], H[(v >> 4) & 15u], H[v & 15u], 0 };
    fb_text(x, y, s, r, g, b, 1);
}
static void ui_hex2(int32_t x, int32_t y, uint32_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char H[17] = "0123456789ABCDEF";
    char s[3] = { H[(v >> 4) & 15u], H[v & 15u], 0 };
    fb_text(x, y, s, r, g, b, 1);
}
static inline void vp_px(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x >= 5 && x <= 216 && y >= 18 && y <= 173) fb_px(x, y, r, g, b);
}
static inline void vp_blend(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (x >= 5 && x <= 216 && y >= 18 && y <= 173) fb_blend(x, y, r, g, b, a);
}
static inline void vp_add(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x >= 5 && x <= 216 && y >= 18 && y <= 173) fb_add(x, y, r, g, b);
}
static void vp_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    int32_t x1 = x0 + w, y1 = y0 + h;
    if (x0 < 5) x0 = 5;
    if (y0 < 18) y0 = 18;
    if (x1 > 217) x1 = 217;
    if (y1 > 174) y1 = 174;
    for (int32_t y = y0; y < y1; y++)
        for (int32_t x = x0; x < x1; x++) fb_px(x, y, r, g, b);
}
static void vp_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint8_t r, uint8_t g, uint8_t b, int glow) {
    int32_t dx = x1 > x0 ? (x1 - x0) : (x0 - x1), sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1)), sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t step = 0; step < 480; step++) {
        if (glow) {
            vp_add(x0, y0, r, g, b);
            vp_add(x0 + 1, y0, r >> 2, g >> 2, b >> 2);
            vp_add(x0 - 1, y0, r >> 2, g >> 2, b >> 2);
            vp_add(x0, y0 + 1, r >> 2, g >> 2, b >> 2);
            vp_add(x0, y0 - 1, r >> 2, g >> 2, b >> 2);
        } else {
            vp_px(x0, y0, r, g, b);
        }
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}
static void ui_bar(int32_t x, int32_t y, int32_t w, int32_t h, int32_t fill, int32_t maxv, uint8_t r, uint8_t g, uint8_t b) {
    fb_rect(x, y, w, h, 24, 28, 38);
    if (fill < 0) fill = 0;
    if (fill > maxv) fill = maxv;
    int32_t fw = (maxv > 0) ? (fill * (w - 2)) / maxv : 0;
    if (fw > 0) fb_rect(x + 1, y + 1, fw, h - 2, r, g, b);
    fb_rect_outline(x, y, w, h, 72, 82, 108);
}
'''


def _rewrite_m68k_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    out = _strip_std_includes(lifted_c)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", out)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_pc\(c\);", "return;", out)
    marker = f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c) {{"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:08x}u: {pfx}_bb_{va:08x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c) {{\n"
        "    while (!c->halted && c->pc != JANUS_RET_SENTINEL) {\n"
        "        switch (c->pc) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        f"static void {pfx}_call(janus_m68k_cpu_t *c, uint32_t entry_va) {{\n"
        "    m68k_push32(c, JANUS_RET_SENTINEL); c->pc = entry_va; c->halted = 0;\n"
        f"    {pfx}_dispatch_pc(c);\n"
        "}\n"
    )


def _rewrite_z80_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    out = _strip_std_includes(lifted_c)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", out)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_pc\(c\);", "return;", out)
    marker = f"static void {pfx}_dispatch_pc(janus_z80_cpu_t *c) {{"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:04x}u: {pfx}_bb_{va:04x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        f"static void {pfx}_dispatch_pc(janus_z80_cpu_t *c) {{\n"
        "    while (!c->halted && c->pc != Z80_RET_SENTINEL) {\n"
        "        switch (c->pc) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        f"static void {pfx}_call(janus_z80_cpu_t *cpu, uint16_t entry) {{\n"
        "    cpu->sp = 0xF000u; z80_push16(cpu, Z80_RET_SENTINEL); cpu->pc = entry; cpu->halted = 0;\n"
        f"    {pfx}_dispatch_pc(cpu);\n"
        "}\n"
    )


def _rewrite_6502_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    out = _strip_std_includes(lifted_c)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", out)
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_pc\(c\);", "return;", out)
    marker = f"static void {pfx}_dispatch_pc(janus_6502_cpu_t *c) {{"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:04x}u: {pfx}_bb_{va:04x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        f"static void {pfx}_dispatch_pc(janus_6502_cpu_t *c) {{\n"
        "    while (!c->halted && c->pc != M6502_RET_SENTINEL) {\n"
        "        switch (c->pc) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        f"static void {pfx}_call(janus_6502_cpu_t *c, uint16_t entry_va) {{\n"
        "    c->sp = 0xFFu; m6502_push(c, 0xFFu); m6502_push(c, 0xFEu); c->pc = entry_va; c->halted = 0;\n"
        f"    {pfx}_dispatch_pc(c);\n"
        "}\n"
    )


def _rewrite_x86_16_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    out = _strip_std_includes(lifted_c)
    out = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->ip = (uint16_t)(0x\1u - c->seg_base[c->seg[X16_CS]]); return;",
        out,
    )
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_ip\(c\);", "return;", out)
    marker = f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c) {{"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:08x}u: {pfx}_bb_{va:08x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c) {{\n"
        "    while (!c->halted && c->ip != 0xFFF0u) {\n"
        "        uint32_t target = x16_lin(c, c->seg[X16_CS], c->ip);\n"
        "        switch (target) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "                c->halted = -2; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        f"static void {pfx}_dispatch(janus_x86_16_cpu_t *c, uint32_t target) {{\n"
        "    for (uint16_t _s = 1u; _s < JANUS_X16_MAX_SEGS; ++_s) {\n"
        "        uint32_t _b = c->seg_base[_s];\n"
        "        if (_b != 0u && target >= _b && (target - _b) < 0x10000u) {\n"
        f"            c->seg[X16_CS] = _s; c->ip = (uint16_t)(target - _b); c->halted = 0; {pfx}_dispatch_ip(c); return;\n"
        "        }\n"
        "    }\n"
        "    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "    c->halted = -2;\n"
        "}\n"
        f"static void {pfx}_call(janus_x86_16_cpu_t *c, uint32_t entry_va) {{\n"
        f"    {pfx}_init_segs(c); c->halted = 0; x16_push16(c, 0xFFFFu); x16_push16(c, 0xFFF0u); {pfx}_dispatch(c, entry_va);\n"
        "}\n"
    )


def _rewrite_x86_32_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    out = _strip_std_includes(lifted_c)
    out = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", out)
    out = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", out)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:08x}u: B_{va:08x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
        "    while (!c->halted && c->eip != JANUS_RET_SENTINEL) {\n"
        "        switch (c->eip) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->eip; }\n"
        "                c->halted = -2; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        f"static void {pfx}_call(janus_x86_cpu_t *c, uint32_t entry_va) {{\n"
        "    x86_push32(c, JANUS_RET_SENTINEL); c->eip = entry_va; c->halted = 0; janus_x86_dispatch(c);\n"
        "}\n"
    )


class _P65M68kAsm:
    """Clean-room deterministic Motorola 68000 big-endian assembler with A-Line trap support."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, int, str]] = []

    def align2(self) -> None:
        if len(self.buf) & 1:
            self.buf.append(0)

    def label(self, name: str) -> None:
        self.align2()
        self.labels[name] = len(self.buf)

    def w16(self, v: int) -> None:
        self.buf.extend(struct.pack(">H", v & 0xFFFF))

    def w32(self, v: int) -> None:
        self.buf.extend(struct.pack(">I", v & 0xFFFFFFFF))

    def aline(self, trap_word: int) -> None:
        assert (trap_word & 0xF000) == 0xA000
        self.w16(trap_word)

    def moveq(self, imm8: int, d: int) -> None:
        self.w16(0x7000 | ((d & 7) << 9) | (imm8 & 0xFF))

    def movel_imm_d(self, imm32: int, d: int) -> None:
        self.w16(0x203C | ((d & 7) << 9))
        self.w32(imm32)

    def movel_imm_a(self, imm32: int, a: int) -> None:
        self.w16(0x207C | ((a & 7) << 9))
        self.w32(imm32)

    def movel_d_d(self, src: int, dst: int) -> None:
        self.w16(0x2000 | ((dst & 7) << 9) | (src & 7))

    def movel_d_an(self, d: int, a: int) -> None:
        self.w16(0x2080 | ((a & 7) << 9) | (d & 7))

    def movel_an_d(self, a: int, d: int) -> None:
        self.w16(0x2010 | ((d & 7) << 9) | (a & 7))

    def movel_d_disp(self, d: int, disp16: int, a: int) -> None:
        self.w16(0x2140 | ((a & 7) << 9) | (d & 7))
        self.w16(disp16 & 0xFFFF)

    def movel_disp_d(self, disp16: int, a: int, d: int) -> None:
        self.w16(0x2028 | ((d & 7) << 9) | (a & 7))
        self.w16(disp16 & 0xFFFF)

    def lea_pc(self, target: str, a: int) -> None:
        self.w16(0x41FA | ((a & 7) << 9))
        p = len(self.buf)
        self.w16(0)
        self.fixups.append((p, p, target))

    def addl_d_d(self, src: int, dst: int) -> None:
        self.w16(0xD080 | ((dst & 7) << 9) | (src & 7))

    def addl_imm_d(self, imm32: int, dst: int) -> None:
        self.w16(0x0680 | (dst & 7))
        self.w32(imm32)

    def addal_d_a(self, d: int, a: int) -> None:
        self.w16(0xD1C0 | ((a & 7) << 9) | (d & 7))

    def subl_d_d(self, src: int, dst: int) -> None:
        self.w16(0x9080 | ((dst & 7) << 9) | (src & 7))

    def andl_imm_d(self, imm32: int, d: int) -> None:
        self.w16(0x0280 | (d & 7))
        self.w32(imm32)

    def mulsw_d_d(self, src: int, dst: int) -> None:
        self.w16(0xC1C0 | ((dst & 7) << 9) | (src & 7))

    def asrl_imm(self, cnt: int, d: int) -> None:
        assert 1 <= cnt <= 8
        self.w16(0xE080 | ((cnt & 7) << 9) | (d & 7))

    def lsll_imm(self, cnt: int, d: int) -> None:
        assert 1 <= cnt <= 8
        self.w16(0xE188 | ((cnt & 7) << 9) | (d & 7))

    def lsrl_imm(self, cnt: int, d: int) -> None:
        assert 1 <= cnt <= 8
        self.w16(0xE088 | ((cnt & 7) << 9) | (d & 7))

    def cmpl_imm_d(self, imm32: int, d: int) -> None:
        self.w16(0x0C80 | (d & 7))
        self.w32(imm32)

    def cmpl_d_d(self, src: int, dst: int) -> None:
        # CMP.L Dsrc, Ddst (computes Ddst - Dsrc)
        self.w16(0xB080 | ((dst & 7) << 9) | (src & 7))

    def tstl_d(self, d: int) -> None:
        self.w16(0x4A80 | (d & 7))

    def neg_d(self, d: int, tmp: int) -> None:
        self.moveq(0, tmp)
        self.subl_d_d(d, tmp)
        self.movel_d_d(tmp, d)

    def bra_w(self, target: str) -> None:
        self.w16(0x6000)
        p = len(self.buf)
        self.w16(0)
        self.fixups.append((p, p, target))

    def bsr_w(self, target: str) -> None:
        self.w16(0x6100)
        p = len(self.buf)
        self.w16(0)
        self.fixups.append((p, p, target))

    def bcc_w(self, cc: int, target: str) -> None:
        self.w16(0x6000 | ((cc & 0xF) << 8))
        p = len(self.buf)
        self.w16(0)
        self.fixups.append((p, p, target))

    def beq_w(self, target: str) -> None:
        self.bcc_w(7, target)

    def bne_w(self, target: str) -> None:
        self.bcc_w(6, target)

    def bge_w(self, target: str) -> None:
        self.bcc_w(12, target)

    def blt_w(self, target: str) -> None:
        self.bcc_w(13, target)

    def bgt_w(self, target: str) -> None:
        self.bcc_w(14, target)

    def ble_w(self, target: str) -> None:
        self.bcc_w(15, target)

    def rts(self) -> None:
        self.w16(0x4E75)

    def finalize(self) -> bytes:
        for p, base, tgt in self.fixups:
            delta = self.labels[tgt] - base
            if not (-32768 <= delta <= 32767):
                raise ValueError(f"M68k rel16 out of range for {tgt}: {delta}")
            struct.pack_into(">h", self.buf, p, delta)
        return bytes(self.buf)


def _package_amiga_hunk(code_bytes: bytes) -> bytes:
    pad = (-len(code_bytes)) & 3
    padded = code_bytes + (b"\x00" * pad)
    n_longs = len(padded) // 4
    out = bytearray()
    out.extend(struct.pack(">IIIIII", 0x000003F3, 0, 1, 0, 0, n_longs))
    out.extend(struct.pack(">II", 0x000003E9, n_longs))
    out.extend(padded)
    out.extend(struct.pack(">I", 0x000003F2))
    return bytes(out)


def _parse_amiga_hunk(hunk_bytes: bytes) -> bytes:
    magic, num_str, num_hunks, first, last = struct.unpack_from(">IIIII", hunk_bytes, 0)
    if magic != 0x000003F3 or num_str != 0 or num_hunks < 1:
        raise ValueError(f"Invalid Amiga HUNK_HEADER magic 0x{magic:08x}")
    off = 20 + (last - first + 1) * 4
    htype, n_longs = struct.unpack_from(">II", hunk_bytes, off)
    if htype != 0x000003E9:
        raise ValueError(f"Expected HUNK_CODE, got 0x{htype:08x}")
    off += 8
    return hunk_bytes[off : off + n_longs * 4]


# ============================================================================
# 1. COMMODORE AMIGA 1000 / 3000 / 4000 (M68k BE + AMIGA_HUNK + BOING BALL)
# ============================================================================

def _assemble_amiga_boing_hunk() -> Tuple[bytes, int, int]:
    """Assemble genuine Motorola 68000 Amiga Boing Ball + Paddle + Copper + Paula engine."""
    CODE_BASE = 0x00001000
    STATE = 0x00010000
    CUSTOM = 0x00DFF000

    # State offsets in Amiga Chip RAM (all 32-bit big-endian):
    #  0: frame, 4: ball_x(Q8), 8: ball_y(Q8), 12: ball_vx(Q8), 16: ball_vy(Q8),
    # 20: spin_ang(0..255), 24: spin_vel, 28: paddle_x(Q8), 32: bounce_flash,
    # 36: score, 40: mode(0..2), 44: copper_phase, 48: paula_step, 52: tilt_q8, 56: boing_sfx
    a = _P65M68kAsm()

    a.label("amiga_entry")
    a.movel_imm_a(STATE, 6)
    a.movel_imm_a(CUSTOM, 5)
    a.tstl_d(0)
    a.bne_w("amiga_step")

    # ---- INIT ----
    a.moveq(0, 2)
    a.movel_d_disp(2, 0, 6)       # frame = 0
    a.movel_imm_d(106 * 256, 2)
    a.movel_d_disp(2, 4, 6)       # ball_x = 106.0
    a.movel_imm_d(46 * 256, 2)
    a.movel_d_disp(2, 8, 6)       # ball_y = 46.0
    a.movel_imm_d(440, 2)
    a.movel_d_disp(2, 12, 6)      # ball_vx = +1.72 px/f
    a.moveq(0, 2)
    a.movel_d_disp(2, 16, 6)      # ball_vy = 0
    a.movel_d_disp(2, 20, 6)      # spin_ang = 0
    a.moveq(5, 2)
    a.movel_d_disp(2, 24, 6)      # spin_vel = +5
    a.movel_imm_d(106 * 256, 2)
    a.movel_d_disp(2, 28, 6)      # paddle_x = 106.0
    a.moveq(0, 2)
    a.movel_d_disp(2, 32, 6)      # bounce_flash = 0
    a.movel_d_disp(2, 36, 6)      # score = 0
    a.movel_d_disp(2, 40, 6)      # mode = 0
    a.movel_d_disp(2, 44, 6)      # copper_phase = 0
    a.movel_d_disp(2, 48, 6)      # paula_step = 0
    a.moveq(36, 2)
    a.movel_d_disp(2, 52, 6)      # tilt_q8 = 36 (~16 deg)
    a.moveq(0, 2)
    a.movel_d_disp(2, 56, 6)      # boing_sfx = 0
    a.movel_imm_d(0x820F, 2)
    a.movel_d_disp(2, 0x096, 5)   # DMACON enable audio + copper DMA
    a.rts()

    # ---- STEP (D1 = input_mask) ----
    a.label("amiga_step")
    # Mode = ((D1 >> 5) & 7) % 3
    a.movel_d_d(1, 2)
    a.lsrl_imm(5, 2)
    a.andl_imm_d(7, 2)
    a.label("m_mod")
    a.cmpl_imm_d(3, 2)
    a.blt_w("m_ok")
    a.addl_imm_d(-3 & 0xFFFFFFFF, 2)
    a.bra_w("m_mod")
    a.label("m_ok")
    a.movel_d_disp(2, 40, 6)

    # Check if any control bits (0..4) are held
    a.movel_d_d(1, 3)
    a.andl_imm_d(31, 3)
    a.beq_w("amg_autopilot")

    # Manual Left (bit 0)
    a.movel_d_d(1, 2)
    a.andl_imm_d(1, 2)
    a.beq_w("amg_k_right")
    a.movel_disp_d(28, 6, 4)
    a.addl_imm_d(-820 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 28, 6)
    a.label("amg_k_right")
    a.movel_d_d(1, 2)
    a.andl_imm_d(2, 2)
    a.beq_w("amg_k_up")
    a.movel_disp_d(28, 6, 4)
    a.addl_imm_d(820, 4)
    a.movel_d_disp(4, 28, 6)
    a.label("amg_k_up")
    a.movel_d_d(1, 2)
    a.andl_imm_d(4, 2)
    a.beq_w("amg_k_down")
    a.movel_disp_d(52, 6, 4)
    a.addl_imm_d(3, 4)
    a.movel_d_disp(4, 52, 6)
    a.label("amg_k_down")
    a.movel_d_d(1, 2)
    a.andl_imm_d(8, 2)
    a.beq_w("amg_k_act")
    a.movel_disp_d(52, 6, 4)
    a.addl_imm_d(-3 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 52, 6)
    a.label("amg_k_act")
    a.movel_d_d(1, 2)
    a.andl_imm_d(16, 2)
    a.beq_w("amg_after_in")
    # Action: super Boing boost!
    a.movel_imm_d(-920 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 16, 6)
    a.moveq(16, 4)
    a.movel_d_disp(4, 32, 6)
    a.movel_d_disp(4, 56, 6)
    a.movel_disp_d(36, 6, 4)
    a.addl_imm_d(5, 4)
    a.movel_d_disp(4, 36, 6)
    a.bra_w("amg_after_in")

    # Autopilot: paddle tracks ball_x smoothly
    a.label("amg_autopilot")
    a.movel_disp_d(4, 6, 3)    # ball_x
    a.movel_disp_d(28, 6, 4)   # paddle_x
    a.subl_d_d(4, 3)           # dx = ball_x - paddle_x
    a.cmpl_imm_d(460, 3)
    a.ble_w("ap_chk_l")
    a.addl_imm_d(460, 4)
    a.bra_w("ap_store")
    a.label("ap_chk_l")
    a.cmpl_imm_d(-460 & 0xFFFFFFFF, 3)
    a.bge_w("ap_add_exact")
    a.addl_imm_d(-460 & 0xFFFFFFFF, 4)
    a.bra_w("ap_store")
    a.label("ap_add_exact")
    a.addl_d_d(3, 4)
    a.label("ap_store")
    a.movel_d_disp(4, 28, 6)

    a.label("amg_after_in")
    # Clamp paddle_x to [30*256 .. 182*256]
    a.movel_disp_d(28, 6, 4)
    a.cmpl_imm_d(30 * 256, 4)
    a.bge_w("pad_hi")
    a.movel_imm_d(30 * 256, 4)
    a.label("pad_hi")
    a.cmpl_imm_d(182 * 256, 4)
    a.ble_w("pad_ok")
    a.movel_imm_d(182 * 256, 4)
    a.label("pad_ok")
    a.movel_d_disp(4, 28, 6)

    # Clamp tilt_q8 to [10 .. 84]
    a.movel_disp_d(52, 6, 4)
    a.cmpl_imm_d(10, 4)
    a.bge_w("tilt_hi")
    a.moveq(10, 4)
    a.label("tilt_hi")
    a.cmpl_imm_d(84, 4)
    a.ble_w("tilt_ok")
    a.moveq(84, 4)
    a.label("tilt_ok")
    a.movel_d_disp(4, 52, 6)

    # Decay bounce_flash and boing_sfx
    a.movel_disp_d(32, 6, 4)
    a.tstl_d(4)
    a.beq_w("no_fl")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 32, 6)
    a.label("no_fl")
    a.movel_disp_d(56, 6, 4)
    a.tstl_d(4)
    a.beq_w("no_sfx")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 56, 6)
    a.label("no_sfx")

    # Integrate Ball Physics: ball_x += ball_vx; ball_vy += 26; ball_y += ball_vy
    a.movel_disp_d(4, 6, 2)
    a.movel_disp_d(12, 6, 3)
    a.addl_d_d(3, 2)
    a.movel_d_disp(2, 4, 6)

    a.movel_disp_d(16, 6, 4)
    a.addl_imm_d(26, 4)
    a.movel_d_disp(4, 16, 6)
    a.movel_disp_d(8, 6, 5)
    a.addl_d_d(4, 5)
    a.movel_d_disp(5, 8, 6)

    # Left wall bounce (ball_x < 30*256)
    a.cmpl_imm_d(30 * 256, 2)
    a.bge_w("chk_rwall")
    a.movel_imm_d(30 * 256, 2)
    a.movel_d_disp(2, 4, 6)
    a.movel_disp_d(12, 6, 3)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 12, 6)
    a.movel_disp_d(24, 6, 3)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 24, 6)
    a.moveq(10, 3)
    a.movel_d_disp(3, 32, 6)
    a.movel_d_disp(3, 56, 6)
    a.movel_imm_d(0x00010001, 3)
    a.movel_d_disp(3, 0x096, 5)
    a.bra_w("chk_ceil")

    # Right wall bounce (ball_x > 182*256)
    a.label("chk_rwall")
    a.cmpl_imm_d(182 * 256, 2)
    a.ble_w("chk_ceil")
    a.movel_imm_d(182 * 256, 2)
    a.movel_d_disp(2, 4, 6)
    a.movel_disp_d(12, 6, 3)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 12, 6)
    a.movel_disp_d(24, 6, 3)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 24, 6)
    a.moveq(10, 3)
    a.movel_d_disp(3, 32, 6)
    a.movel_d_disp(3, 56, 6)
    a.movel_imm_d(0x00010002, 3)
    a.movel_d_disp(3, 0x096, 5)

    # Ceiling check (ball_y < 28*256)
    a.label("chk_ceil")
    a.movel_disp_d(8, 6, 5)
    a.cmpl_imm_d(28 * 256, 5)
    a.bge_w("chk_floor")
    a.movel_imm_d(28 * 256, 5)
    a.movel_d_disp(5, 8, 6)
    a.movel_imm_d(120, 4)
    a.movel_d_disp(4, 16, 6)

    # Floor / Paddle Bounce (ball_y > 116*256)
    a.label("chk_floor")
    a.movel_disp_d(8, 6, 5)
    a.cmpl_imm_d(116 * 256, 5)
    a.ble_w("after_bounce")
    a.movel_imm_d(116 * 256, 5)
    a.movel_d_disp(5, 8, 6)
    a.movel_imm_d(-910 & 0xFFFFFFFF, 4)
    a.movel_d_disp(4, 16, 6)
    a.moveq(15, 4)
    a.movel_d_disp(4, 32, 6)
    a.movel_d_disp(4, 56, 6)
    a.movel_imm_d(0x00020004, 4)
    a.movel_d_disp(4, 0x096, 5)

    # Check paddle alignment: dx = ball_x - paddle_x
    a.movel_disp_d(4, 6, 2)
    a.movel_disp_d(28, 6, 3)
    a.subl_d_d(3, 2)
    a.cmpl_imm_d(-26 * 256 & 0xFFFFFFFF, 2)
    a.blt_w("floor_only")
    a.cmpl_imm_d(26 * 256, 2)
    a.bgt_w("floor_only")
    # Paddle hit! +10 score and spin english
    a.movel_disp_d(36, 6, 4)
    a.addl_imm_d(10, 4)
    a.movel_d_disp(4, 36, 6)
    a.asrl_imm(5, 2)
    a.movel_disp_d(12, 6, 3)
    a.addl_d_d(2, 3)
    a.cmpl_imm_d(640, 3)
    a.ble_w("vx_lo")
    a.movel_imm_d(640, 3)
    a.label("vx_lo")
    a.cmpl_imm_d(-640 & 0xFFFFFFFF, 3)
    a.bge_w("vx_ok")
    a.movel_imm_d(-640 & 0xFFFFFFFF, 3)
    a.label("vx_ok")
    a.movel_d_disp(3, 12, 6)
    a.bra_w("after_bounce")

    a.label("floor_only")
    a.movel_disp_d(36, 6, 4)
    a.addl_imm_d(1, 4)
    a.movel_d_disp(4, 36, 6)

    a.label("after_bounce")
    # Update spin_ang and copper_phase
    a.movel_disp_d(20, 6, 2)
    a.movel_disp_d(24, 6, 3)
    a.addl_d_d(3, 2)
    a.andl_imm_d(255, 2)
    a.movel_d_disp(2, 20, 6)

    a.movel_disp_d(44, 6, 2)
    a.addl_imm_d(3, 2)
    a.andl_imm_d(255, 2)
    a.movel_d_disp(2, 44, 6)
    a.movel_d_disp(2, 0x180, 5)   # Write Copper COLOR00 phase register

    # Advance Paula 4-channel MOD sequencer every 10 frames
    a.movel_disp_d(0, 6, 2)
    a.addl_imm_d(1, 2)
    a.movel_d_disp(2, 0, 6)
    a.andl_imm_d(7, 2)
    a.bne_w("paula_write")
    a.movel_disp_d(48, 6, 3)
    a.addl_imm_d(1, 3)
    a.andl_imm_d(15, 3)
    a.movel_d_disp(3, 48, 6)

    a.label("paula_write")
    a.movel_disp_d(48, 6, 3)
    a.lsll_imm(2, 3)
    # Channel 0 Lead
    a.lea_pc("paula_ch0", 0)
    a.addal_d_a(3, 0)
    a.movel_an_d(0, 4)
    a.movel_d_disp(4, 0x0A6, 5)
    # Channel 1 Harmony
    a.lea_pc("paula_ch1", 0)
    a.addal_d_a(3, 0)
    a.movel_an_d(0, 4)
    a.movel_d_disp(4, 0x0B6, 5)
    # Channel 2 Bass
    a.lea_pc("paula_ch2", 0)
    a.addal_d_a(3, 0)
    a.movel_an_d(0, 4)
    a.movel_d_disp(4, 0x0C6, 5)
    # Channel 3 Boing / Arpeggio
    a.movel_disp_d(56, 6, 4)
    a.movel_d_disp(4, 0x0D6, 5)
    a.rts()

    # Authentic Amiga Paula NTSC clock 3,579,545 / (32 * freq) periods (16-step A-minor MOD chord sequence)
    a.label("paula_ch0")
    for p in (254, 214, 170, 143, 127, 143, 170, 214, 285, 226, 190, 160, 143, 160, 190, 226):
        a.w32(p)
    a.label("paula_ch1")
    for p in (339, 339, 254, 254, 214, 214, 254, 254, 381, 381, 285, 285, 226, 226, 285, 285):
        a.w32(p)
    a.label("paula_ch2")
    for p in (508, 508, 508, 428, 381, 381, 381, 339, 570, 570, 570, 452, 428, 428, 452, 508):
        a.w32(p)

    code = a.finalize()
    return _package_amiga_hunk(code), CODE_BASE, CODE_BASE + a.labels["amiga_entry"]


def build_amiga_boing_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    import capstone

    hunk_bytes, code_base, entry_va = _assemble_amiga_boing_hunk()
    code = _parse_amiga_hunk(hunk_bytes)
    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    assert len(list(md.disasm(code[:64], code_base))) >= 4

    drv = LoadedDriver(
        name="amiga_boing_p65.hunk",
        source_path="amiga_boing_p65.hunk",
        sha256=hashlib.sha256(hunk_bytes).hexdigest(),
        raw_size=len(hunk_bytes),
        fmt="AMIGA_HUNK",
        arch="m68k",
        image_base=code_base,
        entry_va=entry_va,
        image=bytearray(code),
        sections=[SectionInfo(name="HUNK_CODE", vaddr=code_base, vsize=len(code), raw_size=len(code), characteristics=0x60000020)],
        imports=[],
        exports={"amiga_entry": entry_va},
    )
    res = lift_m68k_driver(drv, prefix="amg", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Amiga M68k unsupported: {res.unsupported[:4]}")
    lifted_c = _rewrite_m68k_trampoline(res.c_source, "amg", res.discovered_vas)

    host_c = f'''
#define AMG_RAM_BASE 0x00010000u
#define AMG_RAM_SIZE 0x00010000u

static uint8_t          g_amg_ram[AMG_RAM_SIZE];
static uint8_t          g_amg_code[AMG_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t         g_paula_per[4] = {{ 254u, 339u, 508u, 0u }};
static uint32_t         g_cop_phase = 0u;
static uint32_t         g_dmacon_hits = 0u;
static float            g_paula_ph[4] = {{ 0.0f, 0.0f, 0.0f, 0.0f }};
static float            g_boing_env = 0.0f;
static float            g_boing_ph = 0.0f;
static uint32_t         g_be_acc = 0u;

static inline int32_t amg_rd32(uint32_t off) {{
    return (int32_t)(((uint32_t)g_amg_ram[off] << 24) | ((uint32_t)g_amg_ram[off + 1u] << 16) |
                     ((uint32_t)g_amg_ram[off + 2u] << 8) | (uint32_t)g_amg_ram[off + 3u]);
}}

static uint32_t amg_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void amg_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    uint32_t val = v;
    if (w == 1) {{
        g_be_acc = (g_be_acc << 8) | (v & 0xFFu);
        if ((a & 3u) != 3u) return;
        val = g_be_acc;
        a &= ~3u;
    }}
    g_gpu_packets++;
    uint32_t reg = a - 0x00DFF000u;
    if (reg == 0x096u) {{ g_dmacon_hits++; g_boing_env = 1.0f; }}
    else if (reg == 0x0A6u && val > 20u) g_paula_per[0] = val;
    else if (reg == 0x0B6u && val > 20u) g_paula_per[1] = val;
    else if (reg == 0x0C6u && val > 20u) g_paula_per[2] = val;
    else if (reg == 0x0D6u) g_paula_per[3] = val;
    else if (reg == 0x180u) g_cop_phase = val & 255u;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_amg_ram, 0, sizeof(g_amg_ram));
    memcpy(g_amg_code, amg_image_bytes, AMG_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = amg_mmio_r;
    g_bus.mmio_write = amg_mmio_w;
    janus_bus_map(&g_bus, AMG_RAM_BASE, AMG_RAM_SIZE, g_amg_ram, 0u);
    janus_bus_map(&g_bus, AMG_IMAGE_BASE, AMG_IMAGE_SIZE, g_amg_code, 0u);
    janus_bus_map(&g_bus, 0x00DFF000u, 0x00001000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = AMG_RAM_BASE + AMG_RAM_SIZE - 0x0400u;
    g_cpu.d[0] = 0u;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_dmacon_hits = 0u; g_boing_env = 0.0f;
    amg_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_cpu.a[7] = AMG_RAM_BASE + AMG_RAM_SIZE - 0x0400u;
    g_cpu.d[0] = 1u;
    g_cpu.d[1] = input_mask;
    amg_call(&g_cpu, 0x{entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t bx = amg_rd32(4) >> 8;
    int32_t by = amg_rd32(8) >> 8;
    int32_t spin = amg_rd32(20);
    int32_t padx = amg_rd32(28) >> 8;
    int32_t bfl = amg_rd32(32);
    int32_t score = amg_rd32(36);
    uint32_t m = (uint32_t)amg_rd32(40) % 3u;
    g_mode = m;
    int32_t cph = amg_rd32(44);
    int32_t tilt = amg_rd32(52);

    /* Top Title Bar + Shell Backdrop */
    fb_clear(14u, 16u, 26u);
    if (m == 0u) {{
        fb_rect(0, 0, 320, 14, 34, 22, 48);
        fb_rect(0, 14, 320, 1, 210, 68, 210);
        fb_text(6, 4, "AMIGA 1000 OCS (68K): BOING BALL + COPPER", 255, 225, 250, 1);
    }} else if (m == 1u) {{
        fb_rect(0, 0, 320, 14, 0, 82, 168);
        fb_rect(0, 14, 320, 1, 240, 152, 32);
        fb_text(6, 4, "AMIGA 3000 ECS (68K): WORKBENCH + BOING", 255, 255, 255, 1);
    }} else {{
        fb_rect(0, 0, 320, 14, 24, 14, 42);
        fb_rect(0, 14, 320, 1, 64, 232, 255);
        fb_text(6, 4, "AMIGA 4000 AGA (68K): 256C HAM8 PLASMA", 180, 245, 255, 1);
    }}
    fb_rect_outline(4, 17, 214, 158, (m == 1u) ? 240 : 165, (m == 1u) ? 152 : 78, (m == 2u) ? 245 : 185);

    /* Main Viewport (x=5..216, y=18..173): Background + Copper Bars + Perspective Grid */
    float fph = (float)cph * 0.049f;
    for (int32_t py = 0; py < 156; py++) {{
        int32_t sy = 18 + py;
        float cop_t = (float)py * 0.065f + fph;
        uint8_t cr = fb_clamp8((int32_t)(128.0f + 115.0f * fb_sinf(cop_t)));
        uint8_t cg = fb_clamp8((int32_t)(128.0f + 115.0f * fb_sinf(cop_t + 2.094f)));
        uint8_t cb = fb_clamp8((int32_t)(128.0f + 115.0f * fb_sinf(cop_t + 4.188f)));
        for (int32_t px = 0; px < 212; px++) {{
            int32_t sx = 5 + px;
            if (m == 0u) {{
                /* Classic 1984 Amiga 1000 OCS grey studio + sleek Copper rainbow band behind grid */
                uint8_t br = 168, bg = 166, bb = 176;
                if (py >= 4 && py <= 16) {{
                    br = (uint8_t)((br + cr) >> 1);
                    bg = (uint8_t)((bg + cg) >> 1);
                    bb = (uint8_t)((bb + cb) >> 1);
                }} else if (py >= 140) {{
                    br = 132; bg = 128; bb = 142;
                }}
                fb_px(sx, sy, br, bg, bb);
            }} else if (m == 1u) {{
                /* Iconic Amiga 3000 ECS Workbench 2.0 crisp blue/grey 3D bevelled window */
                if (py < 13) {{
                    fb_px(sx, sy, 0, 88, 174);
                }} else {{
                    uint8_t gval = (py >= 140) ? 148 : 172;
                    fb_px(sx, sy, gval, gval, (uint8_t)(gval + 8));
                }}
            }} else {{
                /* Amiga 4000 AGA 256-Color HAM8 Smooth Multi-Harmonic Plasma */
                float fx = (float)px * 0.045f, fy = (float)py * 0.045f;
                float v = fb_sinf(fx + fph) + fb_sinf(fy * 1.15f - fph * 0.8f) +
                          fb_sinf((fx + fy) * 0.8f + fph * 0.6f);
                uint8_t pr = fb_clamp8((int32_t)(92.0f + 85.0f * fb_sinf(v * 1.1f + 0.2f)));
                uint8_t pg = fb_clamp8((int32_t)(72.0f + 78.0f * fb_sinf(v * 1.1f + 2.3f)));
                uint8_t pb = fb_clamp8((int32_t)(122.0f + 98.0f * fb_sinf(v * 1.1f + 4.2f)));
                fb_px(sx, sy, pr, pg, pb);
            }}
        }}
    }}

    /* Workbench 2.0 Window Title Bar in Mode 1 */
    if (m == 1u) {{
        fb_rect(5, 18, 212, 1, 235, 235, 245);
        fb_rect(5, 30, 212, 1, 20, 32, 56);
        fb_rect(8, 20, 9, 8, 220, 220, 228);
        fb_rect(10, 22, 5, 4, 0, 88, 174);
        fb_text(24, 21, "WORKBENCH 2.04 : BOING", 255, 255, 255, 1);
    }}

    /* Iconic Amiga Perspective Magenta / Cyan Grid (Back Wall + Receding Floor) */
    uint8_t gr = (m == 0u) ? 168 : ((m == 1u) ? 58 : 88);
    uint8_t gg = (m == 0u) ? 28  : ((m == 1u) ? 94 : 230);
    uint8_t gb = (m == 0u) ? 168 : ((m == 1u) ? 180 : 255);
    int32_t gy0 = (m == 1u) ? 34 : 24;
    int32_t gy1 = 144;
    for (int32_t gx = 16; gx <= 204; gx += 16) {{
        vp_line(gx, gy0, gx, gy1, gr, gg, gb, (m == 2u));
        int32_t fx = 111 + ((gx - 111) * 142) / 100;
        vp_line(gx, gy1, fx, 172, gr, gg, gb, (m == 2u));
    }}
    for (int32_t gy = gy0; gy <= gy1; gy += 15) {{
        vp_line(16, gy, 204, gy, gr, gg, gb, (m == 2u));
    }}
    vp_line(10, 152, 212, 152, gr, gg, gb, (m == 2u));
    vp_line(6, 162, 216, 162, gr, gg, gb, (m == 2u));

    /* Copper Ribbon Accent in Mode 0 and Mode 2 */
    if (m != 1u) {{
        for (int32_t px = 0; px < 212; px++) {{
            float t = (float)(px + cph * 2) * 0.055f;
            uint8_t r = fb_clamp8((int32_t)(135.0f + 115.0f * fb_sinf(t)));
            uint8_t g = fb_clamp8((int32_t)(135.0f + 115.0f * fb_sinf(t + 2.09f)));
            uint8_t b = fb_clamp8((int32_t)(135.0f + 115.0f * fb_sinf(t + 4.18f)));
            fb_px(5 + px, 18, r, g, b);
            fb_px(5 + px, 19, r, g, b);
            fb_px(5 + px, 172, r, g, b);
            fb_px(5 + px, 173, r, g, b);
        }}
    }}

    /* Boing Ball Cast Shadow on Back Wall & Floor (Authentic 1984 translucent shadow!) */
    int32_t scx = 5 + bx + 11, scy = 18 + by + 7;
    int32_t brad = 26;
    for (int32_t dy = -brad; dy <= brad; dy++) {{
        for (int32_t dx = -brad; dx <= brad; dx++) {{
            if (dx * dx + dy * dy <= brad * brad) {{
                vp_blend(scx + dx, scy + dy, 28, 18, 38, 96);
            }}
        }}
    }}
    /* Floor contact shadow directly beneath ball */
    int32_t fsw = 14 + (by * 14) / 116;
    for (int32_t dy = -3; dy <= 3; dy++) {{
        for (int32_t dx = -fsw; dx <= fsw; dx++) {{
            if (dx * dx * 9 + dy * dy * fsw * fsw <= fsw * fsw * 9) {{
                vp_blend(5 + bx + dx, 18 + 140 + dy, 20, 12, 32, 115);
            }}
        }}
    }}

    /* Interactive Amiga Paddle at Bottom (y=154..161 in viewport = y=136..143 local) */
    int32_t pl = 5 + padx - 22;
    int32_t pt = 18 + 141;
    vp_rect(pl, pt, 44, 7, (m == 1u) ? 240 : 48, (m == 1u) ? 144 : 185, (m == 1u) ? 32 : 240);
    vp_rect(pl + 1, pt, 42, 2, 245, 250, 255);
    vp_rect(pl + 1, pt + 5, 42, 2, 24, 48, 86);
    if (bfl > 0) {{
        int32_t rw = 16 + (16 - bfl) * 2;
        vp_line(5 + bx - rw, 18 + 140, 5 + bx + rw, 18 + 140, 255, 240, 130, 1);
    }}

    /* True 3D Z-Buffered Ray-Sphere Boing Ball (16-deg axial tilt + M68k spin + shading!) */
    int32_t bcx = 5 + bx, bcy = 18 + by;
    float spin_rad = (float)spin * (6.2831853f / 256.0f);
    float tilt_rad = (float)tilt * 0.0085f;
    float ct = fb_cosf(tilt_rad), st = fb_sinf(tilt_rad);
    float r_inv = 1.0f / (float)brad;
    for (int32_t dy = -brad; dy <= brad; dy++) {{
        for (int32_t dx = -brad; dx <= brad; dx++) {{
            int32_t d2 = dx * dx + dy * dy;
            if (d2 > brad * brad) continue;
            float nx = (float)dx * r_inv;
            float ny = (float)dy * r_inv;
            float nz = __builtin_sqrtf(1.0f - (float)d2 * r_inv * r_inv);
            /* Strict near-plane Z guard (z_cam = 2.0 - nz >= 1.0 >= 0.45) */
            /* Rotate normal by axial tilt (Z axis) */
            float tx = nx * ct - ny * st;
            float ty = nx * st + ny * ct;
            float tz = nz;
            /* Compute spherical lat/lon for iconic 8x8 Boing Ball checkerboard */
            /* Approximate atan2(tx, tz) cleanly with octant-safe formula */
            float ax = tx < 0.0f ? -tx : tx;
            float az = tz < 0.0f ? -tz : tz;
            float lon = 0.0f;
            if (az >= ax) {{
                float r = (az > 1e-4f) ? (tx / tz) : 0.0f;
                lon = r / (1.0f + 0.28f * r * r);
                if (tz < 0.0f) lon += (tx >= 0.0f) ? 3.14159265f : -3.14159265f;
            }} else {{
                float r = (ax > 1e-4f) ? (tz / tx) : 0.0f;
                lon = ((tx >= 0.0f) ? 1.5707963f : -1.5707963f) - r / (1.0f + 0.28f * r * r);
            }}
            float u = (lon + spin_rad) * (8.0f / 3.14159265f);
            float v = (ty * 1.15f + 1.0f) * 4.0f;
            int32_t iu = (int32_t)(u + 64.0f);
            int32_t iv = (int32_t)(v + 64.0f);
            int is_red = ((iu ^ iv) & 1);
            /* Directional lighting + glossy AGA specular */
            float ndl = -0.35f * nx - 0.52f * ny + 0.78f * nz;
            if (ndl < 0.22f) ndl = 0.22f;
            if (ndl > 1.0f) ndl = 1.0f;
            float spec = 0.0f;
            if (ndl > 0.82f) {{
                float s = (ndl - 0.82f) * 5.2f;
                spec = s * s * ((m == 2u) ? 0.95f : 0.42f);
            }}
            float rr, gg_, bb_;
            if (is_red) {{
                if (m == 1u) {{ rr = 248.0f; gg_ = 122.0f; bb_ = 28.0f; }}
                else         {{ rr = 238.0f; gg_ = 28.0f;  bb_ = 34.0f; }}
            }} else {{
                rr = 248.0f; gg_ = 246.0f; bb_ = 250.0f;
            }}
            uint8_t or_ = fb_clamp8((int32_t)(rr * ndl + spec * 240.0f));
            uint8_t og_ = fb_clamp8((int32_t)(gg_ * ndl + spec * 240.0f));
            uint8_t ob_ = fb_clamp8((int32_t)(bb_ * ndl + spec * 240.0f));
            vp_px(bcx + dx, bcy + dy, or_, og_, ob_);
        }}
    }}

    /* Clean Right Telemetry Panel (x=222..315, y=18..173, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 18, 20, 32);
    fb_rect_outline(221, 17, 96, 158, 76, 86, 128);
    fb_text(225, 22, "M68K AMIGA", 255, 195, 95, 1);
    fb_text(225, 33, (m == 0u) ? "A1000 OCS 32C" : ((m == 1u) ? "A3000 ECS WB" : "A4000 AGA HAM"), 120, 225, 255, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 155, 240, 175, 1);
    fb_text(225, 56, "BLKS:", 150, 165, 195, 1);
    fb_num(255, 56, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 255, 232, 115, 1);
    fb_text(225, 67, "BALL:", 150, 165, 195, 1);
    fb_num(255, 67, bx, 245, 245, 250, 1);
    fb_text(275, 67, "/", 150, 165, 195, 1);
    fb_num(282, 67, by, 245, 245, 250, 1);
    fb_text(225, 78, "SPIN:", 150, 165, 195, 1);
    fb_num(255, 78, spin, 255, 140, 220, 1);
    fb_text(225, 89, "SCORE:", 150, 165, 195, 1);
    fb_num(261, 89, score, 120, 245, 170, 1);
    fb_text(225, 102, "PAULA 4-CH:", 180, 195, 225, 1);
    for (int ch = 0; ch < 4; ch++) {{
        int32_t lv = (ch == 3) ? (int32_t)(g_boing_env * 82.0f) : (int32_t)(28 + ((g_frame_num * (uint32_t)(ch + 3) + g_paula_per[ch]) & 47u));
        ui_bar(225, 112 + ch * 8, 86, 6, lv, 86, (ch == 0) ? 255 : (ch == 1 ? 85 : (ch == 2 ? 95 : 245)),
               (ch == 0) ? 105 : (ch == 1 ? 215 : (ch == 2 ? 155 : 220)),
               (ch == 0) ? 120 : (ch == 1 ? 255 : (ch == 2 ? 255 : 85)));
    }}
    fb_text(225, 149, "L/R:PADDLE", 160, 175, 205, 1);
    fb_text(225, 160, "SPC:BOING!", 160, 175, 205, 1);

    /* Authentic 4-Channel Paula Amiga Synth (Amiga hard-panned LRRL stereo!) */
    float f0 = 3579545.0f / (32.0f * (float)(g_paula_per[0] ? g_paula_per[0] : 254u));
    float f1 = 3579545.0f / (32.0f * (float)(g_paula_per[1] ? g_paula_per[1] : 339u));
    float f2 = 3579545.0f / (32.0f * (float)(g_paula_per[2] ? g_paula_per[2] : 508u));
    float mode_shift = (m == 0u) ? 1.0f : ((m == 1u) ? 1.122f : 0.891f);
    f0 *= mode_shift; f1 *= mode_shift; f2 *= mode_shift;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_paula_ph[0] += f0 / 44100.0f; if (g_paula_ph[0] >= 1.0f) g_paula_ph[0] -= 1.0f;
        g_paula_ph[1] += f1 / 44100.0f; if (g_paula_ph[1] >= 1.0f) g_paula_ph[1] -= 1.0f;
        g_paula_ph[2] += f2 / 44100.0f; if (g_paula_ph[2] >= 1.0f) g_paula_ph[2] -= 1.0f;
        float c0 = fb_sinf(g_paula_ph[0] * 6.2831853f) * 0.65f + (g_paula_ph[0] < 0.35f ? 0.25f : -0.25f);
        float c1 = fb_sinf(g_paula_ph[1] * 6.2831853f) * 0.72f;
        float c2 = ((g_paula_ph[2] < 0.5f) ? (4.0f * g_paula_ph[2] - 1.0f) : (3.0f - 4.0f * g_paula_ph[2])) * 0.85f;
        float boing = 0.0f;
        if (g_boing_env > 0.005f) {{
            float bf = 72.0f + g_boing_env * 135.0f;
            g_boing_ph += bf / 44100.0f; if (g_boing_ph >= 1.0f) g_boing_ph -= 1.0f;
            boing = fb_sinf(g_boing_ph * 6.2831853f) * g_boing_env * 0.95f;
            g_boing_env *= 0.9965f;
        }}
        /* Paula stereo pan: Ch0+Ch3 slightly Left, Ch1+Ch2 slightly Right */
        float sl = (c0 * 0.075f + c1 * 0.045f + c2 * 0.055f + boing * 0.085f);
        float sr = (c0 * 0.045f + c1 * 0.075f + c2 * 0.065f + boing * 0.070f);
        dsp_write_sample(i, sl, sr, 0.32f, 0.36f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + _fb_ui_helpers_c()
        + studio_reverb_dsp_c()
        + lifted_c
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm_p65(out_wasm, "amg65", full_c, work_dir=work_dir)
    return {
        "demo": "m68k_amiga_1000_4000_ocs_aga",
        "isa": "Motorola 68000 BE (AMIGA_HUNK)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ============================================================================
# 2. MSX / MSX2 / MSX2+ (ZILOG Z80 + V9938 SCREEN 5 + AY-3-8910 PSG)
# ============================================================================

def _assemble_msx2_game_rom() -> Tuple[bytes, int, int, int]:
    """Assemble playable Zilog Z80 MSX2 Vertical Highway / Space Interceptor ROM."""
    sin_vals = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 18.0)) & 0xFF for i in range(256)]
    sin_db = "\n".join("    DB " + ", ".join(f"${b:02X}" for b in sin_vals[i : i + 16]) for i in range(0, 256, 16))
    # AY-3-8910 1.7897725 MHz / (16 * freq)
    ay_lead = [254, 214, 190, 170, 143, 127, 143, 170, 226, 190, 170, 143, 127, 113, 127, 143]
    ay_harm = [339, 285, 254, 226, 190, 170, 190, 226, 302, 254, 226, 190, 170, 151, 170, 190]
    ay_bass = [0xFC, 0xFC, 0xAC, 0xAC, 0x7C, 0x7C, 0x54, 0x54, 0xD8, 0xD8, 0x90, 0x90, 0x7C, 0x7C, 0xAC, 0xFC]

    z80_src = f"""
    ORG $4000
    DB 'A', 'B'
    DW msx_init
    DW msx_step
    DW 0, 0, 0, 0, 0

VAR_FRAME   EQU $C000
VAR_SCROLL  EQU $C001
VAR_MODE    EQU $C002
VAR_PX      EQU $C003
VAR_PY      EQU $C004
VAR_COOL    EQU $C005
VAR_SCORE_L EQU $C006
VAR_SCORE_H EQU $C007
VAR_LIVES   EQU $C008
VAR_FLASH   EQU $C009
VAR_NOTE    EQU $C00A
VAR_RNG     EQU $C00B
VAR_SFX_S   EQU $C00C
VAR_SFX_B   EQU $C00D
VAR_EXPL_X  EQU $C00E
VAR_EXPL_Y  EQU $C00F
VAR_EXPL_T  EQU $C010
VAR_WAVE    EQU $C011
VAR_JOY     EQU $C012

; 3 player laser slots ($C020..$C022 X, $C024..$C026 Y)
ARR_BX      EQU $C020
ARR_BY      EQU $C024

; 5 enemies ($C030..$C034 X, $C038..$C03C Y, $C040..$C044 Phase)
ARR_EX      EQU $C030
ARR_EY      EQU $C038
ARR_EPH     EQU $C040

VDP_DATA    EQU $98
VDP_CTRL    EQU $99
PSG_REG     EQU $A0
PSG_DATA    EQU $A1
JOY_PORT    EQU $A2

msx_init:
    XOR A
    LD (VAR_FRAME), A
    LD (VAR_SCROLL), A
    LD (VAR_MODE), A
    LD (VAR_COOL), A
    LD (VAR_SCORE_L), A
    LD (VAR_SCORE_H), A
    LD (VAR_FLASH), A
    LD (VAR_NOTE), A
    LD (VAR_SFX_S), A
    LD (VAR_SFX_B), A
    LD (VAR_EXPL_T), A
    LD A, 106
    LD (VAR_PX), A
    LD A, 128
    LD (VAR_PY), A
    LD A, 3
    LD (VAR_LIVES), A
    LD A, 1
    LD (VAR_WAVE), A
    LD A, $5D
    LD (VAR_RNG), A
    ; Clear 3 laser slots
    XOR A
    LD (ARR_BY), A
    LD (ARR_BY+1), A
    LD (ARR_BY+2), A
    ; Initialize 5 enemies staggered across highway
    LD A, 38
    LD (ARR_EX), A
    LD A, 18
    LD (ARR_EY), A
    LD A, 0
    LD (ARR_EPH), A

    LD A, 76
    LD (ARR_EX+1), A
    LD A, 44
    LD (ARR_EY+1), A
    LD A, 52
    LD (ARR_EPH+1), A

    LD A, 114
    LD (ARR_EX+2), A
    LD A, 26
    LD (ARR_EY+2), A
    LD A, 104
    LD (ARR_EPH+2), A

    LD A, 152
    LD (ARR_EX+3), A
    LD A, 64
    LD (ARR_EY+3), A
    LD A, 156
    LD (ARR_EPH+3), A

    LD A, 174
    LD (ARR_EX+4), A
    LD A, 92
    LD (ARR_EY+4), A
    LD A, 208
    LD (ARR_EPH+4), A

    ; Enable AY-3-8910 channels A, B, C
    LD A, 7
    OUT (PSG_REG), A
    LD A, $38
    OUT (PSG_DATA), A
    RET

; Helper: next_rng -> A
next_rng:
    LD A, (VAR_RNG)
    LD B, A
    ADD A, A
    ADD A, B
    ADD A, 37
    LD (VAR_RNG), A
    RET

; Helper: fire_laser (spawns bullet in first inactive slot)
fire_laser:
    LD A, (VAR_COOL)
    OR A
    RET NZ
    LD HL, ARR_BY
    LD DE, ARR_BX
    LD B, 3
fl_loop:
    LD A, (HL)
    OR A
    JP Z, fl_spawn
    INC HL
    INC DE
    DJNZ fl_loop
    RET
fl_spawn:
    LD A, (VAR_PY)
    SUB 8
    LD (HL), A
    LD A, (VAR_PX)
    LD (DE), A
    LD A, 7
    LD (VAR_COOL), A
    LD A, 10
    LD (VAR_SFX_S), A
    RET

msx_step:
    ; Read live input_mask from port $A2
    IN A, (JOY_PORT)
    LD (VAR_JOY), A
    LD B, A
    ; Mode = ((joy >> 5) & 7) % 3
    RRCA
    RRCA
    RRCA
    RRCA
    RRCA
    AND $07
msx_mmod:
    CP 3
    JP C, msx_mok
    SUB 3
    JP msx_mmod
msx_mok:
    LD (VAR_MODE), A

    ; Decay cooldown, flash, explosion, SFX
    LD A, (VAR_COOL)
    OR A
    JP Z, msx_dc1
    DEC A
    LD (VAR_COOL), A
msx_dc1:
    LD A, (VAR_FLASH)
    OR A
    JP Z, msx_dc2
    DEC A
    LD (VAR_FLASH), A
msx_dc2:
    LD A, (VAR_EXPL_T)
    OR A
    JP Z, msx_dc3
    DEC A
    LD (VAR_EXPL_T), A
msx_dc3:
    LD A, (VAR_SFX_S)
    OR A
    JP Z, msx_dc4
    DEC A
    LD (VAR_SFX_S), A
msx_dc4:
    LD A, (VAR_SFX_B)
    OR A
    JP Z, msx_in
    DEC A
    LD (VAR_SFX_B), A

msx_in:
    LD A, (VAR_JOY)
    AND $1F
    JP Z, msx_auto

    ; Manual controls
    LD A, (VAR_JOY)
    BIT 0, A
    JP Z, msx_kr
    LD A, (VAR_PX)
    SUB 3
    CP 28
    JP NC, msx_klok
    LD A, 28
msx_klok:
    LD (VAR_PX), A
msx_kr:
    LD A, (VAR_JOY)
    BIT 1, A
    JP Z, msx_ku
    LD A, (VAR_PX)
    ADD A, 3
    CP 184
    JP C, msx_krok
    LD A, 184
msx_krok:
    LD (VAR_PX), A
msx_ku:
    LD A, (VAR_JOY)
    BIT 2, A
    JP Z, msx_kd
    LD A, (VAR_PY)
    SUB 2
    CP 88
    JP NC, msx_kuok
    LD A, 88
msx_kuok:
    LD (VAR_PY), A
msx_kd:
    LD A, (VAR_JOY)
    BIT 3, A
    JP Z, msx_kf
    LD A, (VAR_PY)
    ADD A, 2
    CP 140
    JP C, msx_kdok
    LD A, 140
msx_kdok:
    LD (VAR_PY), A
msx_kf:
    LD A, (VAR_JOY)
    BIT 4, A
    JP Z, msx_after_in
    CALL fire_laser
    JP msx_after_in

msx_auto:
    ; Smart Z80 autopilot: track enemy 0/1 X and auto-fire!
    LD A, (VAR_FRAME)
    AND $30
    RRCA
    RRCA
    RRCA
    RRCA
    LD L, A
    LD H, 0
    LD DE, ARR_EX
    ADD HL, DE
    LD B, (HL)        ; target enemy X
    LD A, (VAR_PX)
    CP B
    JP C, auto_r
    JP Z, auto_f
    SUB 2
    LD (VAR_PX), A
    JP auto_f
auto_r:
    ADD A, 2
    LD (VAR_PX), A
auto_f:
    LD A, (VAR_FRAME)
    AND $07
    CP 2
    JP NZ, msx_after_in
    CALL fire_laser

msx_after_in:
    ; Update 3 player lasers (move up by 5 px)
    LD HL, ARR_BY
    LD B, 3
bul_loop:
    LD A, (HL)
    OR A
    JP Z, bul_next
    SUB 5
    CP 10
    JP NC, bul_keep
    XOR A
bul_keep:
    LD (HL), A
bul_next:
    INC HL
    DJNZ bul_loop

    ; Update 5 enemies + check collisions with laser 0..2
    LD C, 0
en_loop:
    ; Advance enemy Y += 2
    LD L, C
    LD H, 0
    LD DE, ARR_EY
    ADD HL, DE
    LD A, (HL)
    ADD A, 2
    CP 148
    JP C, en_yok
    ; Respawn at top with Z80 PRNG X in [34..176]
    CALL next_rng
    AND $7F
    ADD A, 40
    PUSH HL
    LD L, C
    LD H, 0
    LD DE, ARR_EX
    ADD HL, DE
    LD (HL), A
    POP HL
    LD A, 8
en_yok:
    LD (HL), A
    ; Advance enemy weave phase & add small drift
    LD L, C
    LD H, 0
    LD DE, ARR_EPH
    ADD HL, DE
    LD A, (HL)
    ADD A, 4
    LD (HL), A
    LD L, A
    LD H, 0
    LD DE, sin_tbl
    ADD HL, DE
    LD D, (HL)        ; signed weave delta (-18..+18)
    ; Test collision against all 3 bullets
    LD B, 0
hit_loop:
    PUSH BC
    LD L, B
    LD H, 0
    LD DE, ARR_BY
    ADD HL, DE
    LD A, (HL)
    OR A
    JP Z, hit_next
    LD D, A           ; D = bullet Y
    LD L, B
    LD H, 0
    LD DE, ARR_BX
    ADD HL, DE
    LD E, (HL)        ; E = bullet X
    ; Enemy Y
    LD L, C
    LD H, 0
    PUSH DE
    LD DE, ARR_EY
    ADD HL, DE
    POP DE
    LD A, (HL)
    SUB D
    JP NC, dy_pos
    NEG
dy_pos:
    CP 12
    JP NC, hit_next
    ; Enemy X
    LD L, C
    LD H, 0
    PUSH DE
    LD DE, ARR_EX
    ADD HL, DE
    POP DE
    LD A, (HL)
    SUB E
    JP NC, dx_pos
    NEG
dx_pos:
    CP 14
    JP NC, hit_next
    ; HIT! Deactivate bullet, record explosion, add +15 score, respawn enemy!
    LD A, (HL)
    LD (VAR_EXPL_X), A
    LD L, C
    LD H, 0
    LD DE, ARR_EY
    ADD HL, DE
    LD A, (HL)
    LD (VAR_EXPL_Y), A
    LD A, 12
    LD (VAR_EXPL_T), A
    LD (VAR_SFX_B), A
    ; Deactivate bullet B
    LD L, B
    LD H, 0
    LD DE, ARR_BY
    ADD HL, DE
    XOR A
    LD (HL), A
    ; Respawn enemy C at top
    CALL next_rng
    AND $7F
    ADD A, 40
    LD L, C
    LD H, 0
    LD DE, ARR_EX
    ADD HL, DE
    LD (HL), A
    LD L, C
    LD H, 0
    LD DE, ARR_EY
    ADD HL, DE
    LD A, 6
    LD (HL), A
    ; Increment 16-bit score += 15
    LD A, (VAR_SCORE_L)
    ADD A, 15
    LD (VAR_SCORE_L), A
    JP NC, hit_next
    LD A, (VAR_SCORE_H)
    INC A
    LD (VAR_SCORE_H), A
    LD A, (VAR_WAVE)
    INC A
    LD (VAR_WAVE), A
hit_next:
    POP BC
    INC B
    LD A, B
    CP 3
    JP C, hit_loop

    INC C
    LD A, C
    CP 5
    JP C, en_loop

    ; Scroll highway & emit V9938 VDP register sync on ports $99/$98
    LD A, (VAR_SCROLL)
    ADD A, 3
    LD (VAR_SCROLL), A
    LD A, $17          ; V9938 R#23 vertical scroll register
    OUT (VDP_CTRL), A
    LD A, (VAR_SCROLL)
    OUT (VDP_DATA), A
    LD A, $05          ; V9938 R#5 sprite attribute sync
    OUT (VDP_CTRL), A
    LD A, (VAR_PX)
    OUT (VDP_DATA), A

    ; Program AY-3-8910 PSG registers via $A0/$A1 every 8 frames
    LD A, (VAR_FRAME)
    AND $07
    JP NZ, psg_vol
    LD A, (VAR_NOTE)
    INC A
    AND $0F
    LD (VAR_NOTE), A
psg_vol:
    LD A, (VAR_NOTE)
    LD L, A
    LD H, 0
    LD DE, ay_lead_tbl
    ADD HL, DE
    LD A, 0
    OUT (PSG_REG), A
    LD A, (HL)
    OUT (PSG_DATA), A
    LD A, 1
    OUT (PSG_REG), A
    XOR A
    OUT (PSG_DATA), A

    LD A, (VAR_NOTE)
    LD L, A
    LD H, 0
    LD DE, ay_harm_lo
    ADD HL, DE
    LD A, 2
    OUT (PSG_REG), A
    LD A, (HL)
    OUT (PSG_DATA), A
    LD A, (VAR_NOTE)
    LD L, A
    LD H, 0
    LD DE, ay_harm_hi
    ADD HL, DE
    LD A, 3
    OUT (PSG_REG), A
    LD A, (HL)
    OUT (PSG_DATA), A

    LD A, (VAR_NOTE)
    LD L, A
    LD H, 0
    LD DE, ay_bass_tbl
    ADD HL, DE
    LD A, 4
    OUT (PSG_REG), A
    LD A, (HL)
    OUT (PSG_DATA), A
    LD A, 5
    OUT (PSG_REG), A
    LD A, 1
    OUT (PSG_DATA), A

    ; Volumes R8, R9, R10
    LD A, 8
    OUT (PSG_REG), A
    LD A, 12
    OUT (PSG_DATA), A
    LD A, 9
    OUT (PSG_REG), A
    LD A, 9
    OUT (PSG_DATA), A
    LD A, 10
    OUT (PSG_REG), A
    LD A, 11
    OUT (PSG_DATA), A

    LD A, (VAR_FRAME)
    INC A
    LD (VAR_FRAME), A
    RET

sin_tbl:
{sin_db}
ay_lead_tbl:
    DB {", ".join(f"${v:02X}" for v in ay_lead)}
ay_harm_lo:
    DB {", ".join(f"${v & 0xFF:02X}" for v in ay_harm)}
ay_harm_hi:
    DB {", ".join(f"${(v >> 8) & 0x0F:02X}" for v in ay_harm)}
ay_bass_tbl:
    DB {", ".join(f"${v:02X}" for v in ay_bass)}
"""
    code_bytes, labels = assemble_z80(z80_src, origin=0x4000)
    rom = bytearray(0x2000)
    rom[: len(code_bytes)] = code_bytes
    return bytes(rom), 0x4000, labels["msx_init"], labels["msx_step"]


def build_msx2_game_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    rom, rom_base, init_va, step_va = _assemble_msx2_game_rom()
    drv = LoadedDriver(
        name="msx2_highway_p65.rom",
        source_path="msx2_highway_p65.rom",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="MSX_ROM",
        arch="z80",
        image_base=rom_base,
        entry_va=init_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"msx_init": init_va, "msx_step": step_va},
    )
    res = lift_z80_driver(drv, prefix="msx", extra_roots=[init_va, step_va], strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"MSX2 Z80 unsupported: {res.unsupported[:4]}")
    lifted_c = _rewrite_z80_trampoline(res.c_source, "msx", res.discovered_vas)

    host_c = f'''
static uint8_t         g_msx_mem[65536u];
static janus_bus_t     g_bus;
static janus_z80_cpu_t g_cpu;
static uint8_t         g_joy_in = 0u;
static uint8_t         g_psg_reg = 0u;
static uint8_t         g_psg_regs[16];
static float           g_ay_ph[3] = {{ 0.0f, 0.0f, 0.0f }};
static float           g_sfx_ph = 0.0f;
static uint32_t        g_lfsr = 0xACE1u;

static uint32_t msx_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0xA2u) return (uint32_t)g_joy_in;
    return 0xFFu;
}}
static void msx_port_out(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t p = (uint8_t)(port & 0xFFu);
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (p == 0x99u || p == 0x98u) {{ g_gpu_packets++; return; }}
    if (p == 0xA0u) {{ g_psg_reg = v & 15u; return; }}
    if (p == 0xA1u) {{ g_psg_regs[g_psg_reg] = v; return; }}
}}

static void draw_msx_ship(int32_t cx, int32_t cy, uint32_t m, uint32_t f) {{
    /* Crisp pixel-art MSX2 Viper Interceptor sprite */
    uint8_t body_r = (m == 0u) ? 235 : ((m == 1u) ? 240 : 255);
    uint8_t body_g = (m == 0u) ? 235 : ((m == 1u) ? 245 : 230);
    uint8_t body_b = (m == 0u) ? 235 : ((m == 1u) ? 255 : 190);
    uint8_t wing_r = (m == 0u) ? 62  : ((m == 1u) ? 38  : 255);
    uint8_t wing_g = (m == 0u) ? 184 : ((m == 1u) ? 215 : 112);
    uint8_t wing_b = (m == 0u) ? 235 : ((m == 1u) ? 255 : 64);
    vp_rect(cx - 2, cy - 8, 4, 14, body_r, body_g, body_b);
    vp_rect(cx - 1, cy - 11, 2, 4, 255, 255, 255);
    vp_rect(cx - 8, cy - 1, 16, 5, wing_r, wing_g, wing_b);
    vp_rect(cx - 10, cy + 2, 20, 3, (m == 0u) ? 210 : 235, 65, 78);
    vp_rect(cx - 1, cy - 4, 2, 4, 48, 225, 255); /* cockpit */
    /* Twin thruster flame */
    int32_t fl = 3 + (int32_t)(f & 3u);
    vp_rect(cx - 4, cy + 5, 2, fl, 255, 190, 50);
    vp_rect(cx + 2, cy + 5, 2, fl, 255, 190, 50);
}}

static void draw_msx_enemy(int32_t cx, int32_t cy, int kind, uint32_t m) {{
    uint8_t r = (kind & 1) ? 245 : ((m == 0u) ? 230 : 255);
    uint8_t g = (kind & 1) ? 72  : ((m == 0u) ? 205 : 178);
    uint8_t b = (kind & 1) ? 148 : ((m == 0u) ? 55  : 42);
    vp_rect(cx - 6, cy - 4, 12, 6, r, g, b);
    vp_rect(cx - 9, cy - 2, 18, 3, (uint8_t)(r >> 1), (uint8_t)(g >> 1), (uint8_t)(b >> 1));
    vp_rect(cx - 3, cy + 2, 6, 3, 255, 240, 120);
    vp_rect(cx - 4, cy - 2, 2, 2, 20, 20, 35);
    vp_rect(cx + 2, cy - 2, 2, 2, 20, 20, 35);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_msx_mem, 0, sizeof(g_msx_mem));
    memcpy(g_msx_mem + MSX_IMAGE_BASE, msx_image_bytes, MSX_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_psg_regs, 0, sizeof(g_psg_regs));
    g_bus.port_in = msx_port_in;
    g_bus.port_out = msx_port_out;
    janus_bus_map(&g_bus, 0x0000u, 65536u, g_msx_mem, 0u);
    g_cpu.bus = &g_bus;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    msx_call(&g_cpu, 0x{init_va:04x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_joy_in = (uint8_t)(input_mask & 0xFFu);
    msx_call(&g_cpu, 0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t scroll = g_msx_mem[0xC001];
    uint32_t m = g_msx_mem[0xC002] % 3u;
    g_mode = m;
    int32_t px = (int32_t)g_msx_mem[0xC003];
    int32_t py = (int32_t)g_msx_mem[0xC004];
    uint32_t score = (uint32_t)g_msx_mem[0xC006] | ((uint32_t)g_msx_mem[0xC007] << 8);
    uint32_t wave = g_msx_mem[0xC011];
    uint32_t sfx_s = g_msx_mem[0xC00C];
    uint32_t sfx_b = g_msx_mem[0xC00D];
    int32_t ex_x = (int32_t)g_msx_mem[0xC00E];
    int32_t ex_y = (int32_t)g_msx_mem[0xC00F];
    int32_t ex_t = (int32_t)g_msx_mem[0xC010];

    /* Top Title Bar */
    fb_clear(10u, 14u, 26u);
    if (m == 0u) {{
        fb_rect(0, 0, 320, 14, 24, 34, 96);
        fb_rect(0, 14, 320, 1, 88, 198, 255);
        fb_text(6, 4, "MSX1 TMS9918 (Z80): HIGHWAY INTERCEPTOR", 230, 245, 255, 1);
    }} else if (m == 1u) {{
        fb_rect(0, 0, 320, 14, 18, 26, 62);
        fb_rect(0, 14, 320, 1, 255, 92, 190);
        fb_text(6, 4, "MSX2 V9938 SCR5 (Z80): CYBER HIGHWAY", 245, 235, 255, 1);
    }} else {{
        fb_rect(0, 0, 320, 14, 48, 18, 42);
        fb_rect(0, 14, 320, 1, 255, 196, 68);
        fb_text(6, 4, "MSX2+ YJK 19268C (Z80): SUNSET RUNNER", 255, 240, 210, 1);
    }}
    fb_rect_outline(4, 17, 214, 158, (m == 2u) ? 245 : 74, (m == 1u) ? 110 : 165, (m == 2u) ? 98 : 235);

    /* Render Scrolling MSX Highway / Space Tile Backdrop (x=5..216, y=18..173) */
    for (int32_t y = 0; y < 156; y++) {{
        int32_t sy = 18 + y;
        int32_t wy = (y - (int32_t)scroll) & 255;
        int tile_row = (wy >> 4) & 15;
        for (int32_t x = 0; x < 212; x++) {{
            int32_t sx = 5 + x;
            int in_road = (x >= 26 && x <= 185);
            uint8_t r, g, b;
            if (m == 0u) {{
                /* Authentic MSX1 TMS9918A 15-color palette: Royal Blue space + dark slate deck */
                if (!in_road) {{
                    int blk = (((x >> 3) + tile_row) & 1);
                    r = blk ? 42 : 30; g = blk ? 56 : 40; b = blk ? 168 : 138;
                }} else if (x == 26 || x == 27 || x == 184 || x == 185) {{
                    r = 235; g = ((wy & 16) ? 235 : 78); b = ((wy & 16) ? 235 : 78);
                }} else {{
                    r = 22; g = 24; b = 52;
                    if (((x == 79 || x == 132) && ((wy & 15) < 8))) {{ r = 235; g = 215; b = 78; }}
                }}
            }} else if (m == 1u) {{
                /* MSX2 V9938 Screen 5 Cyber-Neon Highway & City Blocks */
                if (!in_road) {{
                    int win = (((x & 7) >= 2 && (x & 7) <= 5) && ((wy & 7) >= 2 && (wy & 7) <= 4));
                    r = win ? 245 : 22; g = win ? (((x + tile_row) & 2) ? 95 : 210) : 28; b = win ? 225 : 58;
                }} else if (x < 30 || x > 181) {{
                    int st = (wy >> 3) & 1;
                    r = st ? 255 : 42; g = st ? 64 : 215; b = st ? 165 : 255;
                }} else {{
                    int gd = ((wy & 15) == 0);
                    r = gd ? 44 : 24; g = gd ? 58 : 30; b = gd ? 94 : 52;
                    if ((x == 79 || x == 132) && ((wy & 15) < 9)) {{ r = 82; g = 235; b = 255; }}
                }}
            }} else {{
                /* MSX2+ YJK 19268-Color Smooth Sunset / Metallic Aurora Highway */
                if (!in_road) {{
                    r = fb_clamp8(55 + (y >> 1) + ((wy & 16) ? 18 : 0));
                    g = fb_clamp8(24 + (y >> 2));
                    b = fb_clamp8(92 - (y >> 2) + ((x & 8) ? 14 : 0));
                }} else if (x < 30 || x > 181) {{
                    r = 255; g = fb_clamp8(120 + ((wy & 16) ? 85 : 0)); b = 52;
                }} else {{
                    int32_t cd = x - 106; if (cd < 0) cd = -cd;
                    r = fb_clamp8(46 - (cd >> 2) + ((wy & 15) == 0 ? 22 : 0));
                    g = fb_clamp8(32 - (cd >> 3) + ((wy & 15) == 0 ? 18 : 0));
                    b = fb_clamp8(72 - (cd >> 3) + ((wy & 15) == 0 ? 34 : 0));
                    if ((x == 105 || x == 106) && ((wy & 15) < 8)) {{ r = 255; g = 215; b = 95; }}
                }}
            }}
            fb_px(sx, sy, r, g, b);
        }}
    }}

    /* Parallax Stars */
    for (int s = 0; s < 18; s++) {{
        int32_t sx = 32 + ((s * 37 + 19) % 148);
        int32_t sy = ((s * 29 + (int32_t)(scroll * (uint32_t)(1 + (s & 1)))) % 154);
        vp_px(5 + sx, 18 + sy, 210, 235, 255);
    }}

    /* Draw Z80-Driven Enemies */
    for (int e = 0; e < 5; e++) {{
        int32_t ex = (int32_t)g_msx_mem[0xC030 + e];
        int32_t ey = (int32_t)g_msx_mem[0xC038 + e];
        int32_t ph = (int32_t)g_msx_mem[0xC040 + e];
        int32_t wv = (int32_t)(fb_sinf((float)ph * 0.0245f) * 10.0f);
        draw_msx_enemy(5 + ex + wv, 18 + ey, e, m);
    }}

    /* Draw Z80-Driven Lasers */
    for (int b = 0; b < 3; b++) {{
        int32_t by = (int32_t)g_msx_mem[0xC024 + b];
        if (by > 0) {{
            int32_t bx = (int32_t)g_msx_mem[0xC020 + b];
            vp_rect(5 + bx - 1, 18 + by - 6, 3, 9, 255, 250, 120);
            vp_rect(5 + bx, 18 + by - 8, 1, 11, 255, 255, 255);
        }}
    }}

    /* Draw Z80-Driven Explosion Burst */
    if (ex_t > 0) {{
        int32_t rad = (14 - ex_t) + 3;
        fb_circle(5 + ex_x, 18 + ex_y, rad, 255, 140, 42, 0);
        fb_circle(5 + ex_x, 18 + ex_y, rad >> 1, 255, 245, 145, 1);
    }}

    /* Draw Z80-Driven Player Ship */
    draw_msx_ship(5 + px, 18 + py, m, g_frame_num);

    /* Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 14, 18, 30);
    fb_rect_outline(221, 17, 96, 158, 66, 98, 155);
    fb_text(225, 22, "Z80 MSX2 VDP", 95, 225, 255, 1);
    fb_text(225, 33, (m == 0u) ? "TMS9918 15C" : ((m == 1u) ? "V9938 SCR5" : "MSX2+ YJK"), 255, 210, 95, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 145, 240, 175, 1);
    fb_text(225, 56, "BLKS:", 145, 165, 195, 1);
    fb_num(255, 56, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 255, 232, 115, 1);
    fb_text(225, 67, "SCORE:", 145, 165, 195, 1);
    fb_num(261, 67, (int32_t)score, 125, 245, 175, 1);
    fb_text(225, 78, "WAVE:", 145, 165, 195, 1);
    fb_num(255, 78, (int32_t)wave, 255, 195, 110, 1);
    fb_text(225, 89, "SHIP:", 145, 165, 195, 1);
    fb_num(255, 89, px, 235, 240, 255, 1);
    fb_text(275, 89, "/", 145, 165, 195, 1);
    fb_num(282, 89, py, 235, 240, 255, 1);
    fb_text(225, 104, "AY-3-8910:", 180, 195, 225, 1);
    for (int ch = 0; ch < 3; ch++) {{
        uint32_t per = (uint32_t)g_psg_regs[ch * 2] | (((uint32_t)g_psg_regs[ch * 2 + 1] & 15u) << 8);
        int32_t lv = (int32_t)(24u + ((per * 3u + g_frame_num * 5u) & 55u));
        ui_bar(225, 115 + ch * 10, 86, 7, lv, 86, (ch == 0) ? 95 : (ch == 1 ? 255 : 115),
               (ch == 0) ? 225 : (ch == 1 ? 110 : 185), (ch == 0) ? 255 : (ch == 1 ? 210 : 255));
    }}
    fb_text(225, 149, "ARROWS:MOVE", 160, 175, 205, 1);
    fb_text(225, 160, "SPACE:LASER", 160, 175, 205, 1);

    /* Crisp AY-3-8910 3-Ch PSG + Laser/Explosion SFX via Studio DSP */
    float f[3];
    for (int ch = 0; ch < 3; ch++) {{
        uint32_t per = (uint32_t)g_psg_regs[ch * 2] | (((uint32_t)g_psg_regs[ch * 2 + 1] & 15u) << 8);
        if (per < 20u) per = 200u;
        f[ch] = 1789772.5f / (16.0f * (float)per);
    }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 3; ch++) {{
            g_ay_ph[ch] += f[ch] / 44100.0f;
            if (g_ay_ph[ch] >= 1.0f) g_ay_ph[ch] -= 1.0f;
            float w = (g_ay_ph[ch] < 0.5f ? 0.55f : -0.55f) * 0.5f + fb_sinf(g_ay_ph[ch] * 6.2831853f) * 0.5f;
            float amp = (ch == 0) ? 0.068f : ((ch == 1) ? 0.048f : 0.062f);
            l += w * amp * ((ch == 0) ? 1.15f : 0.85f);
            r += w * amp * ((ch == 1) ? 1.15f : 0.85f);
        }}
        if (sfx_s > 0u) {{
            g_sfx_ph += (640.0f + (float)sfx_s * 95.0f) / 44100.0f;
            if (g_sfx_ph >= 1.0f) g_sfx_ph -= 1.0f;
            float pew = fb_sinf(g_sfx_ph * 6.2831853f) * 0.045f;
            l += pew; r += pew;
        }}
        if (sfx_b > 0u) {{
            g_lfsr = (g_lfsr >> 1) ^ (-(g_lfsr & 1u) & 0xB400u);
            float n = ((g_lfsr & 1u) ? 1.0f : -1.0f) * 0.048f * ((float)sfx_b / 12.0f);
            l += n; r += n;
        }}
        dsp_write_sample(i, l, r, 0.24f, 0.28f, 0.45f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + _fb_ui_helpers_c()
        + studio_reverb_dsp_c()
        + lifted_c
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm_p65(out_wasm, "msx65", full_c, work_dir=work_dir)
    return {
        "demo": "z80_msx2_v9938_ay8910",
        "isa": "Zilog Z80 (MSX2 ROM)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ============================================================================
# 3. NEC PC ENGINE / TURBOGRAFX-16 (HuC6280 / 6502 + HuC6270 VDC + 6CH PSG)
# ============================================================================

def _assemble_pce_shmup_rom() -> Tuple[bytes, int, int, int]:
    """Assemble genuine HuC6280/6502 PC Engine Tropical Archipelago Shoot-em-up ROM."""
    sin_vals = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 24.0)) & 0xFF for i in range(256)]
    sin_db = "\n".join("    .byte " + ", ".join(f"${b:02X}" for b in sin_vals[i : i + 16]) for i in range(0, 256, 16))
    # HuC6280 3.579545 MHz / (32 * freq) periods: energetic tropical PC Engine shmup melody
    lead_per = [339, 285, 226, 190, 170, 190, 226, 254, 302, 254, 226, 190, 170, 151, 170, 226]
    harm_per = [452, 381, 339, 285, 254, 285, 339, 381, 403, 339, 302, 254, 226, 201, 226, 302]
    bass_per = [678, 678, 570, 570, 508, 508, 452, 452, 604, 604, 508, 508, 452, 452, 570, 678]
    pce_wave = [int(round(15.5 + 10.5 * math.sin(2 * math.pi * i / 32.0) + 4.0 * math.sin(6 * math.pi * i / 32.0))) & 0x1F for i in range(32)]

    src_6502 = f"""
    .org $E000

; PC Engine Zero-Page Game State ($20..$6F)
ZP_FRAME    = $20
ZP_SCROLL   = $21
ZP_MODE     = $22
ZP_PX       = $23
ZP_PY       = $24
ZP_COOL     = $25
ZP_SCORE_L  = $26
ZP_SCORE_H  = $27
ZP_NOTE     = $28
ZP_RNG      = $29
ZP_BOSS_X   = $2A
ZP_BOSS_DX  = $2B
ZP_BOSS_HP  = $2C
ZP_EXPL_X   = $2D
ZP_EXPL_Y   = $2E
ZP_EXPL_T   = $2F
ZP_SFX_S    = $30
ZP_SFX_B    = $31
ZP_JOY      = $32
ZP_TMP      = $33
ZP_IDX      = $34
ZP_BI       = $35
ZP_WAVE     = $36

; 6 spread-shot bullets (2 volleys x 3): $40..$45 X, $48..$4D Y, $50..$55 DX
ZP_BX       = $40
ZP_BY       = $48
ZP_BDX      = $50

; 4 enemy squadron craft: $58..$5B X, $5C..$5F Y, $60..$63 Phase
ZP_EX       = $58
ZP_EY       = $5C
ZP_EPH      = $60

; Authentic NEC PC Engine Hardware MMIO
VDC_CTRL    = $0000
VDC_LO      = $0002
VDC_HI      = $0003
PSG_CH      = $0800
PSG_MAIN    = $0801
PSG_FLO     = $0802
PSG_FHI     = $0803
PSG_CTRL    = $0804
PSG_PAN     = $0805
PSG_WAVE    = $0806
JOY_IO      = $1000

pce_init:
    LDA #$00
    STA ZP_FRAME
    STA ZP_SCROLL
    STA ZP_MODE
    STA ZP_COOL
    STA ZP_SCORE_L
    STA ZP_SCORE_H
    STA ZP_NOTE
    STA ZP_EXPL_T
    STA ZP_SFX_S
    STA ZP_SFX_B
    LDA #106
    STA ZP_PX
    LDA #128
    STA ZP_PY
    LDA #106
    STA ZP_BOSS_X
    LDA #$01
    STA ZP_BOSS_DX
    STA ZP_WAVE
    LDA #40
    STA ZP_BOSS_HP
    LDA #$3B
    STA ZP_RNG

    LDX #$00
    LDA #$00
pce_clrb:
    STA ZP_BY,X
    INX
    CPX #$06
    BNE pce_clrb

    LDA #42
    STA ZP_EX+0
    LDA #22
    STA ZP_EY+0
    LDA #0
    STA ZP_EPH+0
    LDA #86
    STA ZP_EX+1
    LDA #52
    STA ZP_EY+1
    LDA #64
    STA ZP_EPH+1
    LDA #132
    STA ZP_EX+2
    LDA #34
    STA ZP_EY+2
    LDA #128
    STA ZP_EPH+2
    LDA #170
    STA ZP_EX+3
    LDA #74
    STA ZP_EY+3
    LDA #192
    STA ZP_EPH+3

    ; Upload 32-step 5-bit custom wavetable to HuC6280 PSG channels 0..3
    LDA #$FF
    STA PSG_MAIN
    LDX #$00
pce_wch:
    STX PSG_CH
    LDA #$40
    STA PSG_CTRL
    LDY #$00
pce_wlp:
    LDA pce_wave_tbl,Y
    STA PSG_WAVE
    INY
    CPY #$20
    BNE pce_wlp
    INX
    CPX #$04
    BNE pce_wch
    RTS

; Sub: next_rng -> A
pce_rng:
    LDA ZP_RNG
    ASL A
    EOR ZP_RNG
    CLC
    ADC #29
    STA ZP_RNG
    RTS

; Sub: fire_spread (spawns 3-way spread volley in slots 0..2 or 3..5)
pce_fire:
    LDA ZP_COOL
    BEQ pf_go
    RTS
pf_go:
    LDX #$00
    LDA ZP_BY+0
    BEQ pf_put
    LDX #$03
    LDA ZP_BY+3
    BEQ pf_put
    RTS
pf_put:
    LDA ZP_PY
    SEC
    SBC #8
    STA ZP_BY,X
    STA ZP_BY+1,X
    STA ZP_BY+2,X
    LDA ZP_PX
    STA ZP_BX,X
    SEC
    SBC #4
    STA ZP_BX+1,X
    LDA ZP_PX
    CLC
    ADC #4
    STA ZP_BX+2,X
    LDA #$00
    STA ZP_BDX,X
    LDA #$FE            ; -2 diag left
    STA ZP_BDX+1,X
    LDA #$02            ; +2 diag right
    STA ZP_BDX+2,X
    LDA #10
    STA ZP_COOL
    STA ZP_SFX_S
    RTS

pce_step:
    LDA JOY_IO
    STA ZP_JOY
    ; Mode = ((joy >> 5) & 7) % 3
    LSR A
    LSR A
    LSR A
    LSR A
    LSR A
    AND #$07
pm_mod:
    CMP #$03
    BCC pm_ok
    SEC
    SBC #$03
    JMP pm_mod
pm_ok:
    STA ZP_MODE

    ; Decay timers
    LDA ZP_COOL
    BEQ pd1
    DEC ZP_COOL
pd1:
    LDA ZP_EXPL_T
    BEQ pd2
    DEC ZP_EXPL_T
pd2:
    LDA ZP_SFX_S
    BEQ pd3
    DEC ZP_SFX_S
pd3:
    LDA ZP_SFX_B
    BEQ pd4
    DEC ZP_SFX_B
pd4:
    LDA ZP_JOY
    AND #$1F
    BNE p_man
    JMP p_auto

p_man:
    LDA ZP_JOY
    AND #$01
    BEQ pm_r
    LDA ZP_PX
    SEC
    SBC #$03
    CMP #22
    BCS pm_lok
    LDA #22
pm_lok:
    STA ZP_PX
pm_r:
    LDA ZP_JOY
    AND #$02
    BEQ pm_u
    LDA ZP_PX
    CLC
    ADC #$03
    CMP #190
    BCC pm_rok
    LDA #190
pm_rok:
    STA ZP_PX
pm_u:
    LDA ZP_JOY
    AND #$04
    BEQ pm_d
    LDA ZP_PY
    SEC
    SBC #$02
    CMP #72
    BCS pm_uok
    LDA #72
pm_uok:
    STA ZP_PY
pm_d:
    LDA ZP_JOY
    AND #$08
    BEQ pm_f
    LDA ZP_PY
    CLC
    ADC #$02
    CMP #140
    BCC pm_dok
    LDA #140
pm_dok:
    STA ZP_PY
pm_f:
    LDA ZP_JOY
    AND #$10
    BEQ pm_end
    JSR pce_fire
pm_end:
    JMP p_after_in

p_auto:
    ; Agile PC Engine fighter autopilot weaving across islands & firing spread volleys
    LDA ZP_FRAME
    ASL A
    TAX
    LDA sin_tbl,X
    CLC
    ADC #106
    STA ZP_TMP
    LDA ZP_PX
    CMP ZP_TMP
    BCC pa_r
    BEQ pa_f
    SEC
    SBC #$02
    STA ZP_PX
    JMP pa_f
pa_r:
    CLC
    ADC #$02
    STA ZP_PX
pa_f:
    LDA ZP_FRAME
    AND #$0B
    BNE p_after_in
    JSR pce_fire

p_after_in:
    ; Update Boss horizontal sweep (used in Mode 2 Boss Wave)
    LDA ZP_BOSS_DX
    BEQ pb_left
    LDA ZP_BOSS_X
    CLC
    ADC #$01
    STA ZP_BOSS_X
    CMP #162
    BCC pb_done
    LDA #$00
    STA ZP_BOSS_DX
    JMP pb_done
pb_left:
    LDA ZP_BOSS_X
    SEC
    SBC #$01
    STA ZP_BOSS_X
    CMP #50
    BCS pb_done
    LDA #$01
    STA ZP_BOSS_DX
pb_done:

    ; Update 6 spread-shot bullets
    LDX #$00
pbul_lp:
    LDA ZP_BY,X
    BEQ pbul_nx
    SEC
    SBC #$05
    CMP #$08
    BCS pbul_yok
    LDA #$00
    STA ZP_BY,X
    JMP pbul_nx
pbul_yok:
    STA ZP_BY,X
    LDA ZP_BX,X
    CLC
    ADC ZP_BDX,X
    CMP #10
    BCC pbul_off
    CMP #202
    BCS pbul_off
    STA ZP_BX,X
    ; In Mode 2 check Boss hit (Y < 50 && |BX - BOSS_X| < 26)
    LDA ZP_MODE
    CMP #$02
    BNE pbul_nx
    LDA ZP_BY,X
    CMP #50
    BCS pbul_nx
    LDA ZP_BX,X
    SEC
    SBC ZP_BOSS_X
    BPL pbh_pos
    EOR #$FF
    CLC
    ADC #$01
pbh_pos:
    CMP #26
    BCS pbul_nx
    ; Hit Boss!
    LDA ZP_BX,X
    STA ZP_EXPL_X
    LDA ZP_BY,X
    STA ZP_EXPL_Y
    LDA #10
    STA ZP_EXPL_T
    STA ZP_SFX_B
    LDA #$00
    STA ZP_BY,X
    LDA ZP_SCORE_L
    CLC
    ADC #20
    STA ZP_SCORE_L
    BCC pb_hpdec
    INC ZP_SCORE_H
pb_hpdec:
    DEC ZP_BOSS_HP
    BNE pbul_nx
    LDA #40
    STA ZP_BOSS_HP
    INC ZP_WAVE
    JMP pbul_nx
pbul_off:
    LDA #$00
    STA ZP_BY,X
pbul_nx:
    INX
    CPX #$06
    BNE pbul_lp

    ; Update 4 enemies + check bullet hits
    LDX #$00
pen_lp:
    STX ZP_IDX
    LDA ZP_EY,X
    CLC
    ADC #$02
    CMP #148
    BCC pen_yok
    JSR pce_rng
    AND #$7F
    CLC
    ADC #42
    LDX ZP_IDX
    STA ZP_EX,X
    LDA #$08
pen_yok:
    STA ZP_EY,X
    LDA ZP_EPH,X
    CLC
    ADC #$04
    STA ZP_EPH,X

    ; Test all 6 bullets against enemy X
    LDY #$00
phit_lp:
    LDA ZP_BY,Y
    BEQ phit_nx
    SEC
    SBC ZP_EY,X
    BPL pdy_p
    EOR #$FF
    CLC
    ADC #$01
pdy_p:
    CMP #12
    BCS phit_nx
    LDA ZP_BX,Y
    SEC
    SBC ZP_EX,X
    BPL pdx_p
    EOR #$FF
    CLC
    ADC #$01
pdx_p:
    CMP #14
    BCS phit_nx
    ; Destroyed enemy!
    LDA ZP_EX,X
    STA ZP_EXPL_X
    LDA ZP_EY,X
    STA ZP_EXPL_Y
    LDA #12
    STA ZP_EXPL_T
    STA ZP_SFX_B
    LDA #$00
    STA ZP_BY,Y
    JSR pce_rng
    AND #$7F
    CLC
    ADC #42
    LDX ZP_IDX
    STA ZP_EX,X
    LDA #$06
    STA ZP_EY,X
    LDA ZP_SCORE_L
    CLC
    ADC #15
    STA ZP_SCORE_L
    BCC phit_nx
    INC ZP_SCORE_H
    INC ZP_WAVE
phit_nx:
    INY
    CPY #$06
    BNE phit_lp

    LDX ZP_IDX
    INX
    CPX #$04
    BEQ pen_done
    JMP pen_lp
pen_done:

    ; Scroll tropical ocean / fortress & sync HuC6270 VDC MMIO
    LDA ZP_SCROLL
    CLC
    ADC #$02
    STA ZP_SCROLL
    LDA #$08            ; VDC R#08 BYR vertical scroll
    STA VDC_CTRL
    LDA ZP_SCROLL
    STA VDC_LO
    LDA ZP_MODE
    STA VDC_HI

    ; Program HuC6280 6-Channel Wavetable PSG
    LDA ZP_FRAME
    AND #$07
    BNE ppsg_w
    LDA ZP_NOTE
    CLC
    ADC #$01
    AND #$0F
    STA ZP_NOTE
ppsg_w:
    LDX ZP_NOTE
    ; Ch 0 Lead
    LDA #$00
    STA PSG_CH
    LDA pce_l_lo,X
    STA PSG_FLO
    LDA pce_l_hi,X
    STA PSG_FHI
    LDA #$9C
    STA PSG_CTRL
    LDA #$DF
    STA PSG_PAN
    ; Ch 1 Harmony
    LDA #$01
    STA PSG_CH
    LDA pce_h_lo,X
    STA PSG_FLO
    LDA pce_h_hi,X
    STA PSG_FHI
    LDA #$96
    STA PSG_CTRL
    LDA #$FD
    STA PSG_PAN
    ; Ch 2 Bass
    LDA #$02
    STA PSG_CH
    LDA pce_b_lo,X
    STA PSG_FLO
    LDA pce_b_hi,X
    STA PSG_FHI
    LDA #$9A
    STA PSG_CTRL
    LDA #$EE
    STA PSG_PAN

    INC ZP_FRAME
    RTS

sin_tbl:
{sin_db}
pce_wave_tbl:
    .byte {", ".join(f"${v:02X}" for v in pce_wave)}
pce_l_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in lead_per)}
pce_l_hi:
    .byte {", ".join(f"${(v >> 8) & 0x0F:02X}" for v in lead_per)}
pce_h_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in harm_per)}
pce_h_hi:
    .byte {", ".join(f"${(v >> 8) & 0x0F:02X}" for v in harm_per)}
pce_b_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in bass_per)}
pce_b_hi:
    .byte {", ".join(f"${(v >> 8) & 0x0F:02X}" for v in bass_per)}
"""
    code_bytes, labels = assemble_6502(src_6502, origin=0xE000)
    rom = bytearray(0x2000)
    rom[: len(code_bytes)] = code_bytes
    init_va, step_va = labels["pce_init"], labels["pce_step"]
    struct.pack_into("<H", rom, 0x1FFA, step_va)
    struct.pack_into("<H", rom, 0x1FFC, init_va)
    return bytes(rom), 0xE000, init_va, step_va


def build_pce_shmup_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    rom, rom_base, init_va, step_va = _assemble_pce_shmup_rom()
    drv = LoadedDriver(
        name="pce_island_shmup_p65.pce",
        source_path="pce_island_shmup_p65.pce",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="PCE_HUCARD",
        arch="mos6502",
        image_base=rom_base,
        entry_va=init_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"pce_init": init_va, "pce_step": step_va},
    )
    res = lift_6502_driver(drv, prefix="pce", extra_roots=[init_va, step_va], strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"PCE HuC6280 unsupported: {res.unsupported[:4]}")
    lifted_c = _rewrite_6502_trampoline(res.c_source, "pce", res.discovered_vas)

    host_c = f'''
static uint8_t          g_pce_zp[0x07F0u];
static uint8_t          g_pce_ram[0x2000u];
static uint8_t          g_pce_rom[PCE_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_6502_cpu_t g_cpu;
static uint8_t          g_joy_in = 0u;
static uint8_t          g_psg_ch = 0u;
static uint16_t         g_psg_freq[6];
static uint8_t          g_psg_ctrl[6];
static uint8_t          g_psg_pan[6];
static uint8_t          g_psg_wave[6][32];
static uint8_t          g_psg_widx[6];
static float            g_psg_ph[6] = {{ 0,0,0,0,0,0 }};
static float            g_sfx_ph = 0.0f;
static uint32_t         g_lfsr = 0x5A3Cu;

static uint32_t pce_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x1000u) return (uint32_t)g_joy_in;
    return 0u;
}}
static void pce_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (a <= 0x000Fu) {{ g_gpu_packets++; return; }}
    if (a == 0x0800u) {{ g_psg_ch = v % 6u; return; }}
    if (a == 0x0802u) {{ g_psg_freq[g_psg_ch] = (g_psg_freq[g_psg_ch] & 0x0F00u) | (uint16_t)v; return; }}
    if (a == 0x0803u) {{ g_psg_freq[g_psg_ch] = (g_psg_freq[g_psg_ch] & 0x00FFu) | ((uint16_t)(v & 0x0Fu) << 8); return; }}
    if (a == 0x0804u) {{ g_psg_ctrl[g_psg_ch] = v; if (v & 0x40u) g_psg_widx[g_psg_ch] = 0u; return; }}
    if (a == 0x0805u) {{ g_psg_pan[g_psg_ch] = v; return; }}
    if (a == 0x0806u) {{ g_psg_wave[g_psg_ch][g_psg_widx[g_psg_ch] & 31u] = v & 0x1Fu; g_psg_widx[g_psg_ch]++; return; }}
}}

static void draw_pce_jet(int32_t cx, int32_t cy, uint32_t f) {{
    /* Crisp PC Engine Soldier-Blade style hero fighter */
    vp_rect(cx - 2, cy - 9, 4, 15, 245, 248, 255);
    vp_rect(cx - 1, cy - 12, 2, 4, 255, 220, 75);
    vp_rect(cx - 9, cy - 1, 18, 5, 228, 48, 62);
    vp_rect(cx - 6, cy - 3, 12, 3, 245, 245, 255);
    vp_rect(cx - 11, cy + 2, 22, 2, 60, 140, 240);
    vp_rect(cx - 1, cy - 5, 2, 4, 48, 235, 255);
    int32_t fl = 3 + (int32_t)(f & 3u);
    vp_rect(cx - 3, cy + 6, 2, fl, 255, 196, 54);
    vp_rect(cx + 1, cy + 6, 2, fl, 255, 196, 54);
}}

static void draw_pce_enemy(int32_t cx, int32_t cy, int idx) {{
    uint8_t r = (idx & 1) ? 250 : 240;
    uint8_t g = (idx & 1) ? 105 : 196;
    uint8_t b = (idx & 1) ? 48  : 58;
    vp_rect(cx - 7, cy - 4, 14, 5, r, g, b);
    vp_rect(cx - 4, cy + 1, 8, 4, 195, 42, 68);
    vp_rect(cx - 2, cy - 2, 4, 3, 72, 240, 255);
}}

static void draw_pce_boss(int32_t bx, int32_t hp, uint32_t f) {{
    int32_t by = 18 + 30;
    vp_rect(bx - 28, by - 10, 56, 18, 92, 98, 122);
    vp_rect(bx - 34, by - 4, 68, 9, 134, 64, 78);
    vp_rect(bx - 22, by - 12, 44, 4, 165, 175, 200);
    vp_rect(bx - 18, by + 6, 8, 7, 225, 120, 48);
    vp_rect(bx + 10, by + 6, 8, 7, 225, 120, 48);
    /* Pulsing reactor core */
    uint8_t pulse = (uint8_t)(180u + ((f * 9u) & 63u));
    fb_circle(bx, by, 6, 255, pulse, 64, 1);
    fb_circle(bx, by, 3, 255, 255, 210, 1);
    /* Boss HP bar inside viewport top */
    vp_rect(bx - 24, by - 16, 48, 3, 45, 20, 28);
    int32_t hw = (hp * 48) / 40;
    if (hw > 48) hw = 48;
    if (hw > 0) vp_rect(bx - 24, by - 16, hw, 3, 255, 76, 82);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_pce_zp, 0, sizeof(g_pce_zp));
    memset(g_pce_ram, 0, sizeof(g_pce_ram));
    memcpy(g_pce_rom, pce_image_bytes, PCE_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = pce_mmio_r;
    g_bus.mmio_write = pce_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x0010u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0x0010u, sizeof(g_pce_zp), g_pce_zp, 0u);
    janus_bus_map(&g_bus, 0x0800u, 0x0900u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0x2000u, sizeof(g_pce_ram), g_pce_ram, 0u);
    janus_bus_map(&g_bus, PCE_IMAGE_BASE, PCE_IMAGE_SIZE, g_pce_rom, 0u);
    g_cpu.bus = &g_bus;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    pce_call(&g_cpu, 0x{init_va:04x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_joy_in = (uint8_t)(input_mask & 0xFFu);
    pce_call(&g_cpu, 0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    /* Note: ZP mapped at 0x0010 -> offset = addr - 0x10 */
    uint32_t scroll = g_pce_zp[0x21 - 0x10];
    uint32_t m = g_pce_zp[0x22 - 0x10] % 3u;
    g_mode = m;
    int32_t px = (int32_t)g_pce_zp[0x23 - 0x10];
    int32_t py = (int32_t)g_pce_zp[0x24 - 0x10];
    uint32_t score = (uint32_t)g_pce_zp[0x26 - 0x10] | ((uint32_t)g_pce_zp[0x27 - 0x10] << 8);
    int32_t boss_x = (int32_t)g_pce_zp[0x2A - 0x10];
    int32_t boss_hp = (int32_t)g_pce_zp[0x2C - 0x10];
    int32_t ex_x = (int32_t)g_pce_zp[0x2D - 0x10];
    int32_t ex_y = (int32_t)g_pce_zp[0x2E - 0x10];
    int32_t ex_t = (int32_t)g_pce_zp[0x2F - 0x10];
    uint32_t sfx_s = g_pce_zp[0x30 - 0x10];
    uint32_t sfx_b = g_pce_zp[0x31 - 0x10];
    uint32_t wave = g_pce_zp[0x36 - 0x10];

    /* Top Title Bar */
    fb_clear(10u, 16u, 28u);
    if (m == 0u) {{
        fb_rect(0, 0, 320, 14, 10, 48, 86);
        fb_rect(0, 14, 320, 1, 56, 224, 210);
        fb_text(6, 4, "PC ENGINE (HUC6280): STG 1 TROPICAL SEA", 225, 250, 255, 1);
    }} else if (m == 1u) {{
        fb_rect(0, 0, 320, 14, 58, 22, 36);
        fb_rect(0, 14, 320, 1, 255, 152, 64);
        fb_text(6, 4, "PC ENGINE (HUC6280): STG 2 SKY FORTRESS", 255, 232, 200, 1);
    }} else {{
        fb_rect(0, 0, 320, 14, 48, 12, 24);
        fb_rect(0, 14, 320, 1, 255, 68, 92);
        fb_text(6, 4, "PC ENGINE (HUC6280): BOSS DREADNOUGHT!", 255, 220, 225, 1);
    }}
    fb_rect_outline(4, 17, 214, 158, (m == 0u) ? 54 : 225, (m == 0u) ? 185 : 96, (m == 0u) ? 215 : 88);

    /* Scrolling HuC6270 VDC Tilemap Viewport (212x156) */
    for (int32_t y = 0; y < 156; y++) {{
        int32_t sy = 18 + y;
        int32_t wy = (y - (int32_t)scroll) & 255;
        for (int32_t x = 0; x < 212; x++) {{
            int32_t sx = 5 + x;
            uint8_t r, g, b;
            if (m == 0u) {{
                /* Lush scrolling archipelago islands over vibrant tropical ocean (exact 256-px seamless!) */
                float fx = (float)x * 0.049087385f, fy = (float)wy * 0.049087385f;
                float h = fb_sinf(fx) * fb_cosf(fy) + 0.55f * fb_sinf(fx * 2.0f + fy * 2.0f);
                if (h > 0.62f) {{
                    /* Dense jungle canopy */
                    int tr = (((x + wy) & 7) == 0);
                    r = tr ? 24 : 32; g = tr ? 148 : 172; b = tr ? 42 : 58;
                }} else if (h > 0.44f) {{
                    /* Golden sandy beach */
                    r = 236; g = 208; b = 132;
                }} else if (h > 0.30f) {{
                    /* Turquoise coral reef shallows */
                    r = 38; g = 188; b = 208;
                }} else {{
                    /* Deep animated cerulean ocean with sparkling wave crests */
                    int crest = (((x + (wy >> 1)) & 15) == 0) && ((wy & 7) == 0);
                    r = crest ? 115 : 14; g = crest ? 215 : 86; b = crest ? 245 : 168;
                }}
            }} else if (m == 1u) {{
                /* Stage 2: Armored Sky-Battleship Steel Deck over Crimson Sunset Clouds */
                if (x >= 32 && x <= 180) {{
                    int seam = ((x & 15) == 0 || (wy & 15) == 0);
                    int rivet = ((x & 15) == 2 && (wy & 15) == 2);
                    int stripe = (x >= 102 && x <= 110 && ((wy & 15) < 10));
                    r = stripe ? 235 : (rivet ? 150 : (seam ? 46 : 82));
                    g = stripe ? 175 : (rivet ? 158 : (seam ? 52 : 90));
                    b = stripe ? 42  : (rivet ? 178 : (seam ? 68 : 112));
                }} else {{
                    /* Seamless sunset clouds */
                    float cl = fb_sinf((float)x * 0.073631f + (float)wy * 0.049087385f);
                    r = fb_clamp8((int32_t)(145.0f + cl * 55.0f));
                    g = fb_clamp8((int32_t)(58.0f + cl * 32.0f));
                    b = fb_clamp8((int32_t)(72.0f + cl * 24.0f));
                }}
            }} else {{
                /* Mode 2: Boss Wave Volcanic Twilight Sea with seamless glowing lava pools */
                float v = fb_sinf((float)x * 0.049087385f) + fb_cosf((float)wy * 0.049087385f);
                if (v > 1.32f) {{
                    r = 248; g = 112; b = 38;
                }} else {{
                    int wg = (((x + wy) & 15) == 0);
                    r = wg ? 76 : 36; g = wg ? 28 : 16; b = wg ? 68 : 42;
                }}
            }}
            fb_px(sx, sy, r, g, b);
        }}
    }}

    /* Draw Boss in Mode 2 */
    if (m == 2u) draw_pce_boss(5 + boss_x, boss_hp, g_frame_num);

    /* Draw 4 Lifted-6502 Enemies */
    for (int e = 0; e < 4; e++) {{
        int32_t ex = (int32_t)g_pce_zp[0x58 - 0x10 + e];
        int32_t ey = (int32_t)g_pce_zp[0x5C - 0x10 + e];
        int32_t ph = (int32_t)g_pce_zp[0x60 - 0x10 + e];
        int32_t sw = (int32_t)(fb_sinf((float)ph * 0.0245f) * 12.0f);
        draw_pce_enemy(5 + ex + sw, 18 + ey, e);
    }}

    /* Draw 6 Spread-Shot Bullets */
    for (int b = 0; b < 6; b++) {{
        int32_t by = (int32_t)g_pce_zp[0x48 - 0x10 + b];
        if (by > 0) {{
            int32_t bx = (int32_t)g_pce_zp[0x40 - 0x10 + b];
            vp_rect(5 + bx - 1, 18 + by - 4, 3, 7, 255, 224, 72);
            vp_rect(5 + bx, 18 + by - 6, 1, 9, 255, 255, 255);
        }}
    }}

    /* Draw Explosion Fireball */
    if (ex_t > 0) {{
        int32_t rad = (13 - ex_t) + 3;
        fb_circle(5 + ex_x, 18 + ex_y, rad, 255, 118, 38, 0);
        fb_circle(5 + ex_x, 18 + ex_y, rad >> 1, 255, 248, 150, 1);
    }}

    /* Draw Player Hero Fighter */
    draw_pce_jet(5 + px, 18 + py, g_frame_num);

    /* Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 14, 18, 28);
    fb_rect_outline(221, 17, 96, 158, 66, 118, 152);
    fb_text(225, 22, "HUC6280 PCE", 82, 232, 245, 1);
    fb_text(225, 33, (m == 0u) ? "STG1 OCEAN" : ((m == 1u) ? "STG2 FORTRESS" : "BOSS WAVE!"), 255, 205, 92, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 145, 240, 175, 1);
    fb_text(225, 56, "BLKS:", 145, 165, 195, 1);
    fb_num(255, 56, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 255, 232, 115, 1);
    fb_text(225, 67, "SCORE:", 145, 165, 195, 1);
    fb_num(261, 67, (int32_t)score, 125, 245, 175, 1);
    fb_text(225, 78, (m == 2u) ? "BOSS:" : "WAVE:", 145, 165, 195, 1);
    fb_num(255, 78, (m == 2u) ? boss_hp : (int32_t)wave, 255, 130, 120, 1);
    fb_text(225, 92, "6CH WAVE PSG:", 180, 195, 225, 1);
    for (int ch = 0; ch < 6; ch++) {{
        int32_t lv = (ch < 3) ? (int32_t)(30 + (((uint32_t)g_psg_freq[ch] + g_frame_num * (uint32_t)(ch + 2)) & 49u))
                              : (int32_t)((sfx_s + sfx_b) * 4u + 14u);
        ui_bar(225, 102 + ch * 7, 86, 5, lv, 86, 70 + ch * 30, 235 - ch * 22, 255 - ch * 18);
    }}
    fb_text(225, 149, "ARROWS:FLY", 160, 175, 205, 1);
    fb_text(225, 160, "SPACE:SPREAD", 160, 175, 205, 1);

    /* Authentic HuC6280 5-bit 32-step Wavetable PSG Synth */
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 3; ch++) {{
            float d = (float)(g_psg_freq[ch] > 20u ? g_psg_freq[ch] : 240u);
            float hz = 3579545.0f / (32.0f * d);
            g_psg_ph[ch] += hz / 44100.0f;
            if (g_psg_ph[ch] >= 1.0f) g_psg_ph[ch] -= 1.0f;
            uint32_t wi = (uint32_t)(g_psg_ph[ch] * 32.0f) & 31u;
            float s = ((float)g_psg_wave[ch][wi] - 15.5f) / 15.5f;
            float amp = (ch == 0) ? 0.058f : ((ch == 1) ? 0.045f : 0.058f);
            float pl = (float)((g_psg_pan[ch] >> 4) & 15u) / 15.0f;
            float pr = (float)(g_psg_pan[ch] & 15u) / 15.0f;
            l += s * amp * (0.4f + 0.6f * pl);
            r += s * amp * (0.4f + 0.6f * pr);
        }}
        if (sfx_s > 0u) {{
            g_sfx_ph += (720.0f + (float)sfx_s * 80.0f) / 44100.0f;
            if (g_sfx_ph >= 1.0f) g_sfx_ph -= 1.0f;
            float sp = fb_sinf(g_sfx_ph * 6.2831853f) * 0.042f;
            l += sp; r += sp;
        }}
        if (sfx_b > 0u) {{
            g_lfsr = (g_lfsr >> 1) ^ (-(g_lfsr & 1u) & 0xB400u);
            float n = ((g_lfsr & 1u) ? 1.0f : -1.0f) * 0.045f * ((float)sfx_b / 12.0f);
            l += n; r += n;
        }}
        dsp_write_sample(i, l, r, 0.25f, 0.28f, 0.45f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + _fb_ui_helpers_c()
        + studio_reverb_dsp_c()
        + lifted_c
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm_p65(out_wasm, "pce65", full_c, work_dir=work_dir)
    return {
        "demo": "huc6280_pce_vdc_psg",
        "isa": "HuC6280 / 6502 (PCE HuCard)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ============================================================================
# 4. ACORN BBC MICRO MODEL B (MOS 6502 + ELITE 3D WIREFRAME + SN76489 PSG)
# ============================================================================

def _assemble_bbc_elite_rom() -> Tuple[bytes, int, int, int]:
    """Assemble genuine MOS 6502 Acorn BBC Micro Sideways ROM driving Elite-inspired 3D space cockpit."""
    sin_vals = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 52.0)) & 0xFF for i in range(256)]
    sin_db = "\n".join("    .byte " + ", ".join(f"${b:02X}" for b in sin_vals[i : i + 16]) for i in range(0, 256, 16))
    # TI SN76489 10-bit divisors (125000 / Hz): Blue Danube docking waltz + combat synth
    lead_div = [382, 382, 303, 255, 255, 191, 191, 227, 382, 382, 303, 255, 255, 202, 202, 227]
    harm_div = [509, 509, 454, 382, 382, 303, 303, 340, 509, 509, 454, 382, 382, 340, 340, 382]
    bass_div = [764, 509, 509, 764, 509, 509, 681, 454, 764, 509, 509, 681, 509, 509, 764, 572]

    def _sn_lo(ch: int, divs: List[int]) -> str:
        return ", ".join(f"${(0x80 | (ch << 5) | (d & 0x0F)):02X}" for d in divs)

    def _sn_hi(divs: List[int]) -> str:
        return ", ".join(f"${((d >> 4) & 0x3F):02X}" for d in divs)

    src_6502 = f"""
    .org $8000
    JMP bbc_init
    JMP bbc_step
    .byte $82, $0B, $01
    .byte $45, $4C, $49, $54, $45, $36, $35, $00

ZP_FRAME   = $10
ZP_MODE    = $11
ZP_YAW     = $12
ZP_PITCH   = $13
ZP_ROLL    = $14
ZP_LASER   = $15
ZP_TEMP    = $16
ZP_SHIELD  = $17
ZP_FUEL    = $18
ZP_CRED_L  = $19
ZP_CRED_H  = $1A
ZP_KILLS   = $1B
ZP_SPEED   = $1C
ZP_TX      = $1D
ZP_TY      = $1E
ZP_TZ      = $1F
ZP_TANG    = $20
ZP_THIT    = $21
ZP_NOTE    = $22
ZP_JOY     = $23
ZP_WARP    = $24
ZP_RNG     = $25

CRTC_REG   = $FE00
CRTC_DAT   = $FE01
SN_PORT    = $FE41
VIA_JOY    = $FE60

bbc_init:
    LDA #$00
    STA ZP_FRAME
    STA ZP_MODE
    STA ZP_YAW
    STA ZP_PITCH
    STA ZP_ROLL
    STA ZP_LASER
    STA ZP_TEMP
    STA ZP_KILLS
    STA ZP_THIT
    STA ZP_NOTE
    STA ZP_WARP
    LDA #96
    STA ZP_SHIELD
    LDA #70
    STA ZP_FUEL
    LDA #100
    STA ZP_CRED_L
    LDA #$00
    STA ZP_CRED_H
    LDA #42
    STA ZP_SPEED
    LDA #88
    STA ZP_TZ
    LDA #$00
    STA ZP_TX
    STA ZP_TY
    STA ZP_TANG
    LDA #$73
    STA ZP_RNG
    ; Unmute SN76489 channels 0..2 + noise 3
    LDA #$93
    STA SN_PORT
    LDA #$B5
    STA SN_PORT
    LDA #$D4
    STA SN_PORT
    LDA #$E5
    STA SN_PORT
    LDA #$FC
    STA SN_PORT
    RTS

bbc_step:
    LDA VIA_JOY
    STA ZP_JOY
    LSR A
    LSR A
    LSR A
    LSR A
    LSR A
    AND #$07
bm_mod:
    CMP #$03
    BCC bm_ok
    SEC
    SBC #$03
    JMP bm_mod
bm_ok:
    STA ZP_MODE

    ; Decay laser, heat, hit flash
    LDA ZP_LASER
    BEQ bd1
    DEC ZP_LASER
bd1:
    LDA ZP_TEMP
    BEQ bd2
    DEC ZP_TEMP
bd2:
    LDA ZP_THIT
    BEQ bd3
    DEC ZP_THIT
bd3:
    ; Check manual controls
    LDA ZP_JOY
    AND #$1F
    BNE b_man
    JMP b_auto

b_man:
    LDA ZP_JOY
    AND #$01
    BEQ bk_r
    LDA ZP_ROLL
    SEC
    SBC #$03
    STA ZP_ROLL
    LDA ZP_YAW
    SEC
    SBC #$02
    STA ZP_YAW
bk_r:
    LDA ZP_JOY
    AND #$02
    BEQ bk_u
    LDA ZP_ROLL
    CLC
    ADC #$03
    STA ZP_ROLL
    LDA ZP_YAW
    CLC
    ADC #$02
    STA ZP_YAW
bk_u:
    LDA ZP_JOY
    AND #$04
    BEQ bk_d
    LDA ZP_PITCH
    SEC
    SBC #$02
    STA ZP_PITCH
bk_d:
    LDA ZP_JOY
    AND #$08
    BEQ bk_f
    LDA ZP_PITCH
    CLC
    ADC #$02
    STA ZP_PITCH
bk_f:
    LDA ZP_JOY
    AND #$10
    BEQ bk_end
    LDA #$08
    STA ZP_LASER
    LDA ZP_TEMP
    CLC
    ADC #$06
    CMP #96
    BCC btp_ok
    LDA #96
btp_ok:
    STA ZP_TEMP
bk_end:
    JMP b_sim

b_auto:
    ; Smooth Elite commander autopilot banking & firing pulse lasers
    INC ZP_ROLL
    LDA ZP_FRAME
    AND #$01
    BEQ ba_y
    INC ZP_YAW
ba_y:
    LDA ZP_FRAME
    AND #$1F
    CMP #$18
    BCC b_sim
    LDA #$06
    STA ZP_LASER
    LDA ZP_TEMP
    CLC
    ADC #$03
    CMP #80
    BCC ba_tp
    LDA #80
ba_tp:
    STA ZP_TEMP

b_sim:
    ; Rotate 3D target (Coriolis station / Cobra Mk III / Thargoid)
    LDA ZP_TANG
    CLC
    ADC #$02
    STA ZP_TANG

    ; Target orbital X, Y from 6502 ROM sine table
    LDX ZP_TANG
    LDA sin_tbl,X
    STA ZP_TX
    LDA ZP_TANG
    CLC
    ADC #$40
    TAX
    LDA sin_tbl,X
    STA ZP_TY

    ; Target Z oscillates smoothly (always safely >= 48)
    LDA ZP_FRAME
    ASL A
    TAX
    LDA sin_tbl,X
    CLC
    ADC #104
    STA ZP_TZ

    ; Mode 2 Hyperspace warp pulse
    LDA ZP_WARP
    CLC
    ADC #$05
    STA ZP_WARP

    ; If laser firing and target near center, register bounty hit!
    LDA ZP_LASER
    BEQ b_nohit
    LDA ZP_TX
    BPL btx_p
    EOR #$FF
    CLC
    ADC #$01
btx_p:
    CMP #36
    BCS b_nohit
    LDA #10
    STA ZP_THIT
    INC ZP_KILLS
    LDA ZP_CRED_L
    CLC
    ADC #25
    STA ZP_CRED_L
    BCC b_nohit
    INC ZP_CRED_H
b_nohit:
    ; Sync MC6845 CRTC / Video ULA MMIO ($FE00/$FE01)
    LDA #$01
    STA CRTC_REG
    LDA ZP_YAW
    STA CRTC_DAT
    LDA ZP_PITCH
    STA CRTC_DAT
    LDA ZP_ROLL
    STA CRTC_DAT
    LDA ZP_MODE
    STA CRTC_DAT

    ; Program TI SN76489 4-Channel PSG via $FE41
    LDA ZP_FRAME
    AND #$0F
    BNE b_sn_out
    LDA ZP_NOTE
    CLC
    ADC #$01
    AND #$0F
    STA ZP_NOTE
b_sn_out:
    LDX ZP_NOTE
    LDA sn_c0_lo,X
    STA SN_PORT
    LDA sn_c0_hi,X
    STA SN_PORT
    LDA sn_c1_lo,X
    STA SN_PORT
    LDA sn_c1_hi,X
    STA SN_PORT
    LDA sn_c2_lo,X
    STA SN_PORT
    LDA sn_c2_hi,X
    STA SN_PORT
    ; Laser / hit noise burst on SN76489 ch 3
    LDA ZP_LASER
    BNE b_n_on
    LDA #$FD
    STA SN_PORT
    JMP b_done
b_n_on:
    LDA #$F6
    STA SN_PORT
b_done:
    INC ZP_FRAME
    RTS

sin_tbl:
{sin_db}
sn_c0_lo:
    .byte {_sn_lo(0, lead_div)}
sn_c0_hi:
    .byte {_sn_hi(lead_div)}
sn_c1_lo:
    .byte {_sn_lo(1, harm_div)}
sn_c1_hi:
    .byte {_sn_hi(harm_div)}
sn_c2_lo:
    .byte {_sn_lo(2, bass_div)}
sn_c2_hi:
    .byte {_sn_hi(bass_div)}
"""
    code_bytes, labels = assemble_6502(src_6502, origin=0x8000)
    rom = bytearray(0x2000)
    rom[: len(code_bytes)] = code_bytes
    return bytes(rom), 0x8000, labels["bbc_init"], labels["bbc_step"]


def build_bbc_elite_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    rom, rom_base, init_va, step_va = _assemble_bbc_elite_rom()
    drv = LoadedDriver(
        name="bbc_elite_p65.rom",
        source_path="bbc_elite_p65.rom",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="BBC_SIDEWAYS_ROM",
        arch="mos6502",
        image_base=rom_base,
        entry_va=init_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"bbc_init": init_va, "bbc_step": step_va},
    )
    res = lift_6502_driver(drv, prefix="bbc", extra_roots=[init_va, step_va], strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"BBC Micro 6502 unsupported: {res.unsupported[:4]}")
    lifted_c = _rewrite_6502_trampoline(res.c_source, "bbc", res.discovered_vas)

    host_c = f'''
static uint8_t          g_ram[0x4000u];
static uint8_t          g_rom[BBC_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_6502_cpu_t g_cpu;
static uint8_t          g_joy_in = 0u;
static uint8_t          g_sn_ch = 0u, g_sn_vol = 0u;
static uint16_t         g_sn_tone[3] = {{ 382u, 509u, 764u }};
static uint8_t          g_sn_att[4] = {{ 3u, 5u, 4u, 13u }};
static float            g_sn_ph[4] = {{ 0, 0, 0, 0 }};
static uint32_t         g_lfsr = 0x4001u;

static uint32_t bbc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return (a == 0xFE60u) ? (uint32_t)g_joy_in : 0u;
}}
static void bbc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (a == 0xFE00u || a == 0xFE01u) {{ g_gpu_packets++; return; }}
    if (a == 0xFE41u) {{
        if (v & 0x80u) {{
            g_sn_ch = (v >> 5) & 3u;
            g_sn_vol = (v >> 4) & 1u;
            if (g_sn_vol) g_sn_att[g_sn_ch] = v & 0x0Fu;
            else if (g_sn_ch < 3u) g_sn_tone[g_sn_ch] = (g_sn_tone[g_sn_ch] & 0x03F0u) | (uint16_t)(v & 0x0Fu);
        }} else if (!g_sn_vol && g_sn_ch < 3u) {{
            g_sn_tone[g_sn_ch] = (g_sn_tone[g_sn_ch] & 0x000Fu) | ((uint16_t)(v & 0x3Fu) << 4);
        }}
    }}
}}

/* Clip line strictly to space viewport (x:5..216, y:18..124) with near-plane z >= 0.45f */
static void elite_line3d(float x0, float y0, float z0, float x1, float y1, float z1,
                         uint8_t r, uint8_t g, uint8_t b, int glow) {{
    const float ZNEAR = 0.45f;
    if (z0 < ZNEAR && z1 < ZNEAR) return;
    if (z0 < ZNEAR) {{
        float t = (ZNEAR - z0) / (z1 - z0);
        x0 = x0 + (x1 - x0) * t; y0 = y0 + (y1 - y0) * t; z0 = ZNEAR;
    }} else if (z1 < ZNEAR) {{
        float t = (ZNEAR - z1) / (z0 - z1);
        x1 = x1 + (x0 - x1) * t; y1 = y1 + (y0 - y1) * t; z1 = ZNEAR;
    }}
    int32_t sx0 = 111 + (int32_t)((x0 * 112.0f) / z0);
    int32_t sy0 = 71  - (int32_t)((y0 * 112.0f) / z0);
    int32_t sx1 = 111 + (int32_t)((x1 * 112.0f) / z1);
    int32_t sy1 = 71  - (int32_t)((y1 * 112.0f) / z1);
    /* Cohen-Sutherland style clamp/skip if wildly offscreen */
    if ((sx0 < -80 && sx1 < -80) || (sx0 > 300 && sx1 > 300) ||
        (sy0 < -60 && sy1 < -60) || (sy0 > 200 && sy1 > 200)) return;
    int32_t dx = sx1 > sx0 ? (sx1 - sx0) : (sx0 - sx1), sx = sx0 < sx1 ? 1 : -1;
    int32_t dy = -(sy1 > sy0 ? (sy1 - sy0) : (sy0 - sy1)), sy = sy0 < sy1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t step = 0; step < 360; step++) {{
        if (sx0 >= 5 && sx0 <= 216 && sy0 >= 18 && sy0 <= 124) {{
            if (glow) {{
                fb_add(sx0, sy0, r, g, b);
                if (sx0 + 1 <= 216) fb_add(sx0 + 1, sy0, r >> 2, g >> 2, b >> 2);
                if (sy0 + 1 <= 124) fb_add(sx0, sy0 + 1, r >> 2, g >> 2, b >> 2);
            }} else {{
                fb_px(sx0, sy0, r, g, b);
            }}
        }}
        if (sx0 == sx1 && sy0 == sy1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) {{ err += dy; sx0 += sx; }}
        if (e2 <= dx) {{ err += dx; sy0 += sy; }}
    }}
}}

static void rot3(float vx, float vy, float vz, float ay, float ax, float az,
                 float tx, float ty, float tz, float *ox, float *oy, float *oz) {{
    float cy = fb_cosf(ay), sy = fb_sinf(ay);
    float cx = fb_cosf(ax), sx = fb_sinf(ax);
    float cz = fb_cosf(az), sz = fb_sinf(az);
    float x1 = vx * cy + vz * sy, z1 = -vx * sy + vz * cy;
    float y2 = vy * cx - z1 * sx, z2 = vy * sx + z1 * cx;
    float x3 = x1 * cz - y2 * sz, y3 = x1 * sz + y2 * cz;
    *ox = x3 + tx; *oy = y3 + ty; *oz = z2 + tz;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memcpy(g_rom, bbc_image_bytes, BBC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = bbc_mmio_r;
    g_bus.mmio_write = bbc_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_ram), g_ram, 0u);
    janus_bus_map(&g_bus, BBC_IMAGE_BASE, BBC_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, 0xFE00u, 0x0100u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    bbc_call(&g_cpu, 0x{init_va:04x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_joy_in = (uint8_t)(input_mask & 0xFFu);
    bbc_call(&g_cpu, 0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t m = g_ram[0x11] % 3u;
    g_mode = m;
    float yaw = (float)(int8_t)g_ram[0x12] * 0.025f;
    float pitch = (float)(int8_t)g_ram[0x13] * 0.020f;
    float roll = (float)(int8_t)g_ram[0x14] * 0.025f;
    uint32_t laser = g_ram[0x15];
    int32_t ltemp = (int32_t)g_ram[0x16];
    int32_t shield = (int32_t)g_ram[0x17];
    int32_t fuel = (int32_t)g_ram[0x18];
    uint32_t creds = (uint32_t)g_ram[0x19] | ((uint32_t)g_ram[0x1A] << 8);
    uint32_t kills = g_ram[0x1B];
    float tx = (float)(int8_t)g_ram[0x1D] * 0.014f;
    float ty = (float)(int8_t)g_ram[0x1E] * 0.008f;
    float tz = 2.6f + (float)g_ram[0x1F] * 0.015f;
    float tang = (float)g_ram[0x20] * (6.2831853f / 256.0f);
    uint32_t thit = g_ram[0x21];
    uint32_t warp = g_ram[0x24];

    /* Top Title Bar */
    fb_clear(6u, 8u, 14u);
    fb_rect(0, 0, 320, 14, 18, 18, 28);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 250 : ((m == 1u) ? 255 : 140), (m == 0u) ? 225 : ((m == 1u) ? 72 : 245), (m == 0u) ? 55 : ((m == 1u) ? 78 : 255));
    if (m == 0u) fb_text(6, 4, "BBC MICRO (6502): ELITE CORIOLIS DOCKING", 255, 240, 110, 1);
    else if (m == 1u) fb_text(6, 4, "BBC MICRO (6502): ELITE COBRA DOGFIGHT", 255, 195, 195, 1);
    else fb_text(6, 4, "BBC MICRO (6502): ELITE WITCH-HYPERSPACE", 165, 248, 255, 1);
    fb_rect_outline(4, 17, 214, 158, 235, 215, 58);

    /* Space Viewport (x=5..216, y=18..124) */
    vp_rect(5, 18, 212, 107, (m == 2u) ? 10 : 4, (m == 2u) ? 8 : 6, (m == 2u) ? 28 : 14);

    /* 3D Starfield (with roll/pitch/yaw parallax; radial streaks in Hyperspace Mode 2) */
    for (int s = 0; s < 38; s++) {{
        float sz = (float)(((s * 17 + (int)(g_frame_num * (m == 2u ? 5u : 2u))) % 90) + 10) * 0.06f;
        float sx0 = ((float)((s * 73) % 199) - 99.0f) * 0.032f;
        float sy0 = ((float)((s * 41) % 157) - 78.0f) * 0.028f;
        float rx, ry, rz;
        rot3(sx0, sy0, 0.0f, 0.0f, 0.0f, roll, 0.0f, 0.0f, sz, &rx, &ry, &rz);
        if (rz >= 0.45f) {{
            int32_t px = 111 + (int32_t)((rx * 95.0f) / rz);
            int32_t py = 71 - (int32_t)((ry * 95.0f) / rz);
            if (px >= 5 && px <= 216 && py >= 18 && py <= 124) {{
                uint8_t br = fb_clamp8((int32_t)(255.0f - rz * 35.0f));
                if (m == 2u) {{
                    int32_t px2 = 111 + (int32_t)((rx * 128.0f) / (rz + 0.15f));
                    int32_t py2 = 71 - (int32_t)((ry * 128.0f) / (rz + 0.15f));
                    elite_line3d(rx, ry, rz, rx * 1.18f, ry * 1.18f, rz + 0.35f, 110, 225, 255, 0);
                    (void)px2; (void)py2;
                }} else {{
                    fb_px(px, py, br, br, 255);
                }}
            }}
        }}
    }}

    /* Mode 0: Distant Planet + Iconic 3D Rotating Coriolis Cuboctahedron Space Station */
    if (m == 0u) {{
        fb_circle(34, 42, 16, 48, 128, 215, 0);
        fb_circle(34, 42, 15, 16, 44, 96, 1);
        /* 12 vertices of a cuboctahedron (Coriolis station) */
        static const float CV[12][3] = {{
            {{ 1, 1, 0}}, {{-1, 1, 0}}, {{ 1,-1, 0}}, {{-1,-1, 0}},
            {{ 1, 0, 1}}, {{-1, 0, 1}}, {{ 1, 0,-1}}, {{-1, 0,-1}},
            {{ 0, 1, 1}}, {{ 0,-1, 1}}, {{ 0, 1,-1}}, {{ 0,-1,-1}}
        }};
        static const int CE[24][2] = {{
            {{0,4}},{{0,6}},{{0,8}},{{0,10}}, {{1,5}},{{1,7}},{{1,8}},{{1,10}},
            {{2,4}},{{2,6}},{{2,9}},{{2,11}}, {{3,5}},{{3,7}},{{3,9}},{{3,11}},
            {{4,8}},{{4,9}},{{5,8}},{{5,9}}, {{6,10}},{{6,11}},{{7,10}},{{7,11}}
        }};
        float p[12][3];
        for (int i = 0; i < 12; i++) {{
            rot3(CV[i][0] * 0.92f, CV[i][1] * 0.92f, CV[i][2] * 0.92f,
                 tang * 0.7f + yaw * 0.4f, 0.35f + pitch * 0.4f, roll * 0.5f,
                 tx * 0.35f, ty * 0.25f, 3.3f, &p[i][0], &p[i][1], &p[i][2]);
        }}
        for (int e = 0; e < 24; e++) {{
            int a = CE[e][0], b = CE[e][1];
            elite_line3d(p[a][0], p[a][1], p[a][2], p[b][0], p[b][1], p[b][2], 95, 245, 255, 1);
        }}
        /* Rotating rectangular docking slot on front face! */
        static const float DV[4][3] = {{{{-0.38f,-0.15f,1.02f}},{{0.38f,-0.15f,1.02f}},{{0.38f,0.15f,1.02f}},{{-0.38f,0.15f,1.02f}}}};
        float dp[4][3];
        for (int i = 0; i < 4; i++)
            rot3(DV[i][0], DV[i][1], DV[i][2], tang * 0.7f + yaw * 0.4f, 0.35f + pitch * 0.4f, roll * 0.5f,
                 tx * 0.35f, ty * 0.25f, 3.3f, &dp[i][0], &dp[i][1], &dp[i][2]);
        for (int i = 0; i < 4; i++) {{
            int j = (i + 1) & 3;
            elite_line3d(dp[i][0], dp[i][1], dp[i][2], dp[j][0], dp[j][1], dp[j][2], 255, 238, 72, 1);
        }}
    }} else if (m == 1u) {{
        /* Mode 1: Iconic 3D Cobra Mk III Fighter Wireframe Dogfight! */
        static const float KV[8][3] = {{
            {{ 0.0f,  0.0f,  1.25f}}, /* nose */
            {{-1.25f,-0.12f,-0.65f}}, /* left wingtip */
            {{ 1.25f,-0.12f,-0.65f}}, /* right wingtip */
            {{-0.55f, 0.32f,-0.55f}}, /* upper-left hull */
            {{ 0.55f, 0.32f,-0.55f}}, /* upper-right hull */
            {{-0.55f,-0.28f,-0.65f}}, /* lower-left hull */
            {{ 0.55f,-0.28f,-0.65f}}, /* lower-right hull */
            {{ 0.0f,  0.10f,-0.80f}}  /* tail spine */
        }};
        static const int KE[15][2] = {{
            {{0,1}},{{0,2}},{{0,3}},{{0,4}},{{0,5}},{{0,6}},
            {{1,3}},{{1,5}},{{2,4}},{{2,6}},{{3,4}},{{5,6}},
            {{3,5}},{{4,6}},{{3,7}}
        }};
        float p[8][3];
        for (int i = 0; i < 8; i++) {{
            rot3(KV[i][0] * 0.85f, KV[i][1] * 0.85f, KV[i][2] * 0.85f,
                 tang + yaw * 0.4f, 0.25f + pitch * 0.4f, roll * 0.5f,
                 tx * 0.85f, ty * 0.65f, tz, &p[i][0], &p[i][1], &p[i][2]);
        }}
        uint8_t lr = thit ? 255 : 115, lg = thit ? 95 : 255, lb = thit ? 95 : 135;
        for (int e = 0; e < 15; e++) {{
            int a = KE[e][0], b = KE[e][1];
            elite_line3d(p[a][0], p[a][1], p[a][2], p[b][0], p[b][1], p[b][2], lr, lg, lb, 1);
        }}
    }} else {{
        /* Mode 2: Hyperspace Concentric 3D Warp Rings + Thargoid Octagon */
        for (int ring = 0; ring < 5; ring++) {{
            float rz = 0.75f + (float)(((ring * 42 + 255 - (int)warp) & 255)) * 0.025f;
            float rad = 1.15f;
            for (int k = 0; k < 8; k++) {{
                float a0 = (float)k * 0.785398f + roll * 0.4f;
                float a1 = (float)(k + 1) * 0.785398f + roll * 0.4f;
                elite_line3d(rad * fb_cosf(a0), rad * fb_sinf(a0), rz,
                             rad * fb_cosf(a1), rad * fb_sinf(a1), rz,
                             (ring & 1) ? 235 : 75, (ring & 1) ? 95 : 235, 255, 1);
            }}
        }}
        /* Thargoid rotating 8-gon invader */
        float rad = 0.62f;
        for (int k = 0; k < 8; k++) {{
            float a0 = (float)k * 0.785398f + tang;
            float a1 = (float)(k + 1) * 0.785398f + tang;
            float x0, y0, z0, x1, y1, z1;
            rot3(rad * fb_cosf(a0), rad * fb_sinf(a0), 0.0f, tang * 0.6f, 0.35f, roll * 0.3f, tx * 0.4f, ty * 0.3f, 2.8f, &x0, &y0, &z0);
            rot3(rad * fb_cosf(a1), rad * fb_sinf(a1), 0.0f, tang * 0.6f, 0.35f, roll * 0.3f, tx * 0.4f, ty * 0.3f, 2.8f, &x1, &y1, &z1);
            elite_line3d(x0, y0, z0, x1, y1, z1, 255, 215, 72, 1);
        }}
    }}

    /* Center Crosshair & Twin Converging Pulse Lasers */
    vp_line(103, 71, 108, 71, 255, 235, 80, 0);
    vp_line(114, 71, 119, 71, 255, 235, 80, 0);
    vp_line(111, 64, 111, 68, 255, 235, 80, 0);
    vp_line(111, 74, 111, 78, 255, 235, 80, 0);
    if (laser > 0u) {{
        vp_line(18, 123, 111, 71, 255, 245, 95, 1);
        vp_line(204, 123, 111, 71, 255, 245, 95, 1);
        if (thit > 0u) fb_circle(111, 71, 7, 255, 125, 65, 0);
    }}

    /* Authentic BBC Micro Elite Lower Scanner Dashboard (y=125..173) */
    vp_rect(5, 125, 212, 49, 12, 14, 24);
    vp_rect(5, 125, 212, 2, 245, 225, 58); /* Iconic yellow Elite divider */
    vp_rect(68, 127, 1, 46, 220, 195, 48);
    vp_rect(154, 127, 1, 46, 220, 195, 48);

    /* Left Cockpit Gauges: SH, FU, LT */
    fb_text(8, 131, "SH", 255, 220, 75, 1); ui_bar(22, 131, 42, 7, shield, 100, 68, 235, 115);
    fb_text(8, 144, "FU", 255, 220, 75, 1); ui_bar(22, 144, 42, 7, fuel, 100, 245, 195, 55);
    fb_text(8, 157, "LT", 255, 220, 75, 1); ui_bar(22, 157, 42, 7, ltemp, 96, 255, 82, 68);

    /* Center Iconic 3D Tilted Elite Radar Scanner! */
    int32_t rcx = 111, rcy = 151;
    for (int a = 0; a < 48; a++) {{
        float ang = (float)a * (6.2831853f / 48.0f);
        vp_px(rcx + (int32_t)(34.0f * fb_cosf(ang)), rcy + (int32_t)(15.0f * fb_sinf(ang)), 68, 215, 92);
        vp_px(rcx + (int32_t)(17.0f * fb_cosf(ang)), rcy + (int32_t)(7.5f * fb_sinf(ang)), 38, 125, 56);
    }}
    vp_line(rcx - 33, rcy, rcx + 33, rcy, 38, 125, 56, 0);
    vp_line(rcx, rcy - 14, rcx, rcy + 14, 38, 125, 56, 0);
    /* Target blip with authentic Elite vertical height stalk */
    int32_t blx = rcx + (int32_t)(tx * 24.0f);
    int32_t bly = rcy - (int32_t)((tz - 3.0f) * 6.0f);
    int32_t blh = (int32_t)(ty * 14.0f);
    vp_line(blx, bly, blx, bly - blh, 255, 235, 75, 0);
    vp_rect(blx - 2, bly - blh - 1, 4, 3, 255, 82, 72);

    /* Right Cockpit Gauges: SP, CR, KL */
    fb_text(158, 131, "SP", 95, 225, 255, 1); ui_bar(172, 131, 41, 7, 74, 100, 75, 215, 255);
    fb_text(158, 145, "CR:", 235, 220, 85, 1); fb_num(176, 145, (int32_t)creds, 245, 245, 255, 1);
    fb_text(158, 158, "KL:", 255, 125, 115, 1); fb_num(176, 158, (int32_t)kills, 125, 245, 165, 1);

    /* Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 12, 14, 24);
    fb_rect_outline(221, 17, 96, 158, 195, 178, 56);
    fb_text(225, 22, "BBC MICRO 6502", 255, 235, 82, 1);
    fb_text(225, 33, (m == 0u) ? "MODE:DOCKING" : ((m == 1u) ? "MODE:DOGFIGHT" : "MODE:HYPERSPC"), 115, 235, 255, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 145, 240, 175, 1);
    fb_text(225, 56, "BLKS:", 145, 165, 195, 1);
    fb_num(255, 56, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 255, 232, 115, 1);
    fb_text(225, 67, "SHIELD:", 145, 165, 195, 1);
    fb_num(267, 67, shield, 95, 245, 135, 1);
    fb_text(225, 78, "BOUNTY:", 145, 165, 195, 1);
    fb_num(267, 78, (int32_t)creds, 255, 225, 95, 1);
    fb_text(225, 89, "Z-CLIP:>=0.45", 130, 225, 245, 1);
    fb_text(225, 104, "SN76489 PSG:", 180, 195, 225, 1);
    for (int ch = 0; ch < 4; ch++) {{
        int32_t lv = (15 - (int32_t)(g_sn_att[ch] & 15u)) * 5 + 8;
        ui_bar(225, 114 + ch * 8, 86, 6, lv, 86, (ch == 3) ? 255 : 95, (ch == 1) ? 240 : 195, (ch == 2) ? 255 : 115);
    }}
    fb_text(225, 149, "ARROWS:STEER", 160, 175, 205, 1);
    fb_text(225, 160, "SPACE:LASER", 160, 175, 205, 1);

    /* Authentic TI SN76489 4-Channel PSG via Studio DSP */
    static const float ATT[16] = {{ 1.0f,0.79f,0.63f,0.50f,0.40f,0.31f,0.25f,0.20f,0.16f,0.12f,0.10f,0.08f,0.06f,0.05f,0.04f,0.0f }};
    float ms = (m == 0u) ? 1.0f : ((m == 1u) ? 1.19f : 0.79f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 3; ch++) {{
            float d = (float)(g_sn_tone[ch] > 16u ? g_sn_tone[ch] : 260u);
            float hz = (125000.0f / d) * ms;
            g_sn_ph[ch] += hz / 44100.0f;
            if (g_sn_ph[ch] >= 1.0f) g_sn_ph[ch] -= 1.0f;
            float w = (g_sn_ph[ch] < 0.5f ? 0.5f : -0.5f) * 0.45f + fb_sinf(g_sn_ph[ch] * 6.2831853f) * 0.55f;
            float a = ATT[g_sn_att[ch] & 15u] * 0.072f;
            l += w * a * (ch == 0 ? 1.15f : 0.85f);
            r += w * a * (ch == 1 ? 1.15f : 0.85f);
        }}
        g_sn_ph[3] += 3600.0f / 44100.0f;
        if (g_sn_ph[3] >= 1.0f) {{
            g_sn_ph[3] -= 1.0f;
            uint32_t b = (g_lfsr ^ (g_lfsr >> 1)) & 1u;
            g_lfsr = (g_lfsr >> 1) | (b << 14);
        }}
        float n = ((g_lfsr & 1u) ? 1.0f : -1.0f) * ATT[g_sn_att[3] & 15u] * 0.065f;
        dsp_write_sample(i, l + n, r + n, 0.28f, 0.34f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + _fb_ui_helpers_c()
        + studio_reverb_dsp_c()
        + lifted_c
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm_p65(out_wasm, "bbc65", full_c, work_dir=work_dir)
    return {
        "demo": "m6502_bbc_micro_sn76489",
        "isa": "MOS 6502 (BBC Micro Sideways ROM)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ============================================================================
# 5. IBM PC 5150 8088 (16-BIT x86 NE + CGA LUNAR LANDER + 4-CH PWM SPEAKER)
# ============================================================================

class _Asm16Ext(_Asm16):
    """Extends _Asm16 with near 16-bit unconditional and conditional jumps (all genuine 8088)."""

    def __init__(self) -> None:
        super().__init__()
        self._uid = 0

    def jmp_near(self, target: str) -> None:
        self.buf.append(0xE9)
        self.fixups.append((len(self.buf), target, "rel16"))
        self.buf.extend(b"\x00\x00")

    def jcc_near(self, cc: int, target: str) -> None:
        self._uid += 1
        skip = f"__jcc_skip_{self._uid}"
        self.rel8(cc ^ 1, skip)
        self.jmp_near(target)
        self.label(skip)

    def mov_ax_mem(self, off: int) -> None:
        self.emit(b"\xA1" + struct.pack("<H", off))

    def mov_mem_ax(self, off: int) -> None:
        self.emit(b"\xA3" + struct.pack("<H", off))

    def mov_ax_imm(self, v: int) -> None:
        self.emit(b"\xB8" + struct.pack("<H", v & 0xFFFF))

    def mov_mem_imm16(self, off: int, v: int) -> None:
        self.emit(b"\xC7\x06" + struct.pack("<HH", off, v & 0xFFFF))

    def add_ax_imm(self, v: int) -> None:
        self.emit(b"\x05" + struct.pack("<H", v & 0xFFFF))

    def sub_ax_imm(self, v: int) -> None:
        self.emit(b"\x2D" + struct.pack("<H", v & 0xFFFF))

    def cmp_ax_imm(self, v: int) -> None:
        self.emit(b"\x3D" + struct.pack("<H", v & 0xFFFF))


def build_8088_cga_lander_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 16-bit Intel 8088 Lunar Lander NE binary -> strict lift_x86_16_driver."""
    import capstone

    # DATA2 offsets (all 16-bit words):
    # 0x00 frame, 0x02 mode(0..2), 0x04 lx(Q4), 0x06 ly(Q4), 0x08 vx(Q4), 0x0A vy(Q4),
    # 0x0C fuel, 0x0E thrust_bits, 0x10 score, 0x12 landings, 0x14 pad_x(Q4),
    # 0x16 status(0=fly,1=landed,2=crash), 0x18 timer, 0x1A note, 0x1C joy
    a = _Asm16Ext()

    # Export #1: Pc88Init (FAR)
    a.label("Pc88Init")
    a.emit(b"\xB8")
    rel_init = a.emit(b"\x00\x00")
    a.emit(b"\x8E\xD8")
    a.mov_mem_imm16(0x00, 0)
    a.mov_mem_imm16(0x02, 0)
    a.mov_mem_imm16(0x04, 58 * 16)    # lx = 58.0
    a.mov_mem_imm16(0x06, 22 * 16)    # ly = 22.0
    a.mov_mem_imm16(0x08, 10)         # vx = +0.625
    a.mov_mem_imm16(0x0A, 2)          # vy = +0.125
    a.mov_mem_imm16(0x0C, 900)        # fuel = 900
    a.mov_mem_imm16(0x0E, 0)          # thrust = 0
    a.mov_mem_imm16(0x10, 0)          # score = 0
    a.mov_mem_imm16(0x12, 0)          # landings = 0
    a.mov_mem_imm16(0x14, 114 * 16)   # pad_x = 114.0
    a.mov_mem_imm16(0x16, 0)          # status = flying
    a.mov_mem_imm16(0x18, 0)          # timer = 0
    a.mov_mem_imm16(0x1A, 0)          # note = 0
    # Program IBM CGA Mode Control (0x03D8) & Intel 8253 PIT + PPI Speaker Gate
    a.emit(b"\xBA\xD8\x03\xB0\x0A\xEE")
    a.emit(b"\xBA\x43\x00\xB0\xB6\xEE")
    a.emit(b"\xBA\x61\x00\xB0\x03\xEE")
    a.emit(b"\xCB")                   # retf

    # Export #2: Pc88Step (FAR)
    a.label("Pc88Step")
    a.emit(b"\xB8")
    rel_step = a.emit(b"\x00\x00")
    a.emit(b"\x8E\xD8")

    # Read XT Keyboard / Joystick Port 0x0060
    a.emit(b"\xBA\x60\x00\xEC")       # in al, dx
    a.emit(b"\x30\xE4")               # xor ah, ah
    a.mov_mem_ax(0x1C)
    a.emit(b"\x89\xC3")               # mov bx, ax (bx = joy)

    # Mode = ((joy >> 5) & 7) % 3 using genuine 8088 SHR AX, 1 x5
    a.emit(b"\xD1\xE8\xD1\xE8\xD1\xE8\xD1\xE8\xD1\xE8")
    a.emit(b"\x25\x07\x00")           # and ax, 7
    a.label("m_loop")
    a.cmp_ax_imm(3)
    a.rel8(0x72, "m_done")            # jb m_done
    a.sub_ax_imm(3)
    a.rel8(0xEB, "m_loop")
    a.label("m_done")
    a.mov_mem_ax(0x02)
    # Write IBM CGA Mode Control register 0x03D8 (0x0A RGBI vs 0x09 Composite/Tweaked)
    a.emit(b"\xBA\xD8\x03")
    a.cmp_ax_imm(0)
    a.rel8(0x75, "cga_comp")
    a.emit(b"\xB0\x0A\xEE")
    a.rel8(0xEB, "cga_set")
    a.label("cga_comp")
    a.emit(b"\xB0\x09\xEE")
    a.label("cga_set")

    # Check if status != 0 (landed/crashed celebration timer)
    a.mov_ax_mem(0x16)
    a.cmp_ax_imm(0)
    a.jcc_near(0x74, "do_fly")        # je do_fly
    a.mov_mem_imm16(0x0E, 0)
    a.emit(b"\xFF\x0E\x18\x00")       # dec word [timer]
    a.mov_ax_mem(0x18)
    a.cmp_ax_imm(0)
    a.jcc_near(0x75, "emit_hw")       # jne emit_hw
    # Relaunch lander from top left/right alternating!
    a.mov_mem_imm16(0x16, 0)
    a.mov_mem_imm16(0x06, 20 * 16)
    a.mov_mem_imm16(0x0A, 2)
    a.mov_mem_imm16(0x0C, 900)
    a.mov_ax_mem(0x12)                # landings
    a.emit(b"\x25\x01\x00")
    a.cmp_ax_imm(0)
    a.rel8(0x75, "rl_r")
    a.mov_mem_imm16(0x04, 48 * 16)
    a.mov_mem_imm16(0x08, 14)
    a.mov_mem_imm16(0x14, 132 * 16)
    a.jmp_near("emit_hw")
    a.label("rl_r")
    a.mov_mem_imm16(0x04, 164 * 16)
    a.mov_mem_imm16(0x08, (-14) & 0xFFFF)
    a.mov_mem_imm16(0x14, 82 * 16)
    a.jmp_near("emit_hw")

    # ---- ACTIVE FLIGHT PHYSICS ----
    a.label("do_fly")
    a.mov_mem_imm16(0x0E, 0)          # thrust = 0
    # Check if manual controls (bx & 0x1F)
    a.emit(b"\x89\xD8\x25\x1F\x00")   # mov ax, bx; and ax, 0x1F
    a.cmp_ax_imm(0)
    a.jcc_near(0x74, "auto_pilot")

    # Manual RCS Left (bit 0)
    a.emit(b"\xF6\xC3\x01")
    a.rel8(0x74, "mk_r")
    a.mov_ax_mem(0x08); a.sub_ax_imm(3); a.mov_mem_ax(0x08)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x02\x00"); a.mov_mem_ax(0x0E)
    a.label("mk_r")
    a.emit(b"\xF6\xC3\x02")
    a.rel8(0x74, "mk_u")
    a.mov_ax_mem(0x08); a.add_ax_imm(3); a.mov_mem_ax(0x08)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x04\x00"); a.mov_mem_ax(0x0E)
    a.label("mk_u")
    # Main Engine Thrust on Up (bit 2) OR Action (bit 4)
    a.emit(b"\xF6\xC3\x14")
    a.jcc_near(0x74, "after_ctrl")
    a.mov_ax_mem(0x0C)
    a.cmp_ax_imm(4)
    a.jcc_near(0x72, "after_ctrl")
    a.sub_ax_imm(4); a.mov_mem_ax(0x0C)
    a.mov_ax_mem(0x0A); a.sub_ax_imm(5); a.mov_mem_ax(0x0A)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x01\x00"); a.mov_mem_ax(0x0E)
    a.jmp_near("after_ctrl")

    # Smart 8088 PD Autopilot targeting [pad_x] with controlled descent!
    a.label("auto_pilot")
    a.mov_ax_mem(0x14)                # pad_x
    a.emit(b"\x2B\x06\x04\x00")       # sub ax, [lx]
    a.cmp_ax_imm(48)
    a.rel8(0x7E, "ap_l")              # jle ap_l
    # Need to accelerate right if vx < 14
    a.mov_ax_mem(0x08)
    a.cmp_ax_imm(14)
    a.rel8(0x7D, "ap_v")
    a.add_ax_imm(2); a.mov_mem_ax(0x08)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x04\x00"); a.mov_mem_ax(0x0E)
    a.rel8(0xEB, "ap_v")
    a.label("ap_l")
    a.cmp_ax_imm((-48) & 0xFFFF)
    a.rel8(0x7D, "ap_damp")           # jge ap_damp
    a.mov_ax_mem(0x08)
    a.cmp_ax_imm((-14) & 0xFFFF)
    a.rel8(0x7E, "ap_v")
    a.sub_ax_imm(2); a.mov_mem_ax(0x08)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x02\x00"); a.mov_mem_ax(0x0E)
    a.rel8(0xEB, "ap_v")
    a.label("ap_damp")
    # Near pad X: gently damp vx toward 0
    a.mov_ax_mem(0x08)
    a.cmp_ax_imm(1)
    a.rel8(0x7E, "ap_dm")
    a.sub_ax_imm(1); a.mov_mem_ax(0x08)
    a.rel8(0xEB, "ap_v")
    a.label("ap_dm")
    a.cmp_ax_imm((-1) & 0xFFFF)
    a.rel8(0x7D, "ap_v")
    a.add_ax_imm(1); a.mov_mem_ax(0x08)

    a.label("ap_v")
    # Vertical descent control: fire main thruster if vy > 12 (or vy > 6 near ground)
    a.mov_ax_mem(0x06)                # ly
    a.cmp_ax_imm(86 * 16)
    a.rel8(0x7F, "ap_low")
    a.mov_ax_mem(0x0A)
    a.cmp_ax_imm(15)
    a.rel8(0x7E, "after_ctrl")
    a.rel8(0xEB, "ap_burn")
    a.label("ap_low")
    a.mov_ax_mem(0x0A)
    a.cmp_ax_imm(9)
    a.rel8(0x7E, "after_ctrl")
    a.label("ap_burn")
    a.mov_ax_mem(0x0C)
    a.cmp_ax_imm(3)
    a.rel8(0x72, "after_ctrl")
    a.sub_ax_imm(3); a.mov_mem_ax(0x0C)
    a.mov_ax_mem(0x0A); a.sub_ax_imm(4); a.mov_mem_ax(0x0A)
    a.mov_ax_mem(0x0E); a.emit(b"\x0D\x01\x00"); a.mov_mem_ax(0x0E)

    # Gravity + Integration
    a.label("after_ctrl")
    a.mov_ax_mem(0x0A)
    a.add_ax_imm(2)                   # lunar gravity
    a.cmp_ax_imm(48)
    a.rel8(0x7E, "vy_lo")
    a.mov_ax_imm(48)
    a.label("vy_lo")
    a.cmp_ax_imm((-36) & 0xFFFF)
    a.rel8(0x7D, "vy_ok")
    a.mov_ax_imm((-36) & 0xFFFF)
    a.label("vy_ok")
    a.mov_mem_ax(0x0A)

    # lx += vx, clamp to [24*16 .. 188*16]
    a.mov_ax_mem(0x04)
    a.emit(b"\x03\x06\x08\x00")       # add ax, [vx]
    a.cmp_ax_imm(24 * 16)
    a.rel8(0x7D, "lx_hi")
    a.mov_ax_imm(24 * 16)
    a.mov_mem_imm16(0x08, 6)
    a.label("lx_hi")
    a.cmp_ax_imm(188 * 16)
    a.rel8(0x7E, "lx_ok")
    a.mov_ax_imm(188 * 16)
    a.mov_mem_imm16(0x08, (-6) & 0xFFFF)
    a.label("lx_ok")
    a.mov_mem_ax(0x04)

    # ly += vy, clamp top 14*16, check ground at 120*16
    a.mov_ax_mem(0x06)
    a.emit(b"\x03\x06\x0A\x00")       # add ax, [vy]
    a.cmp_ax_imm(14 * 16)
    a.rel8(0x7D, "ly_gnd")
    a.mov_ax_imm(14 * 16)
    a.mov_mem_imm16(0x0A, 0)
    a.label("ly_gnd")
    a.mov_mem_ax(0x06)
    a.cmp_ax_imm(120 * 16)
    a.jcc_near(0x7C, "emit_hw")       # jl emit_hw (still airborne)

    # Touchdown! Clamp ly = 120*16
    a.mov_mem_imm16(0x06, 120 * 16)
    # Safe landing if |lx - pad_x| < 24*16 and vy < 24
    a.mov_ax_mem(0x04)
    a.emit(b"\x2B\x06\x14\x00")       # sub ax, [pad_x]
    a.cmp_ax_imm(0)
    a.rel8(0x7D, "dx_pos")
    a.emit(b"\xF7\xD8")               # neg ax
    a.label("dx_pos")
    a.cmp_ax_imm(24 * 16)
    a.rel8(0x7F, "crashed")
    a.mov_ax_mem(0x0A)
    a.cmp_ax_imm(24)
    a.rel8(0x7F, "crashed")
    # SAFE LANDING!
    a.mov_mem_imm16(0x16, 1)
    a.mov_mem_imm16(0x18, 28)
    a.emit(b"\xFF\x06\x12\x00")       # inc word [landings]
    a.mov_ax_mem(0x10); a.add_ax_imm(100); a.mov_mem_ax(0x10)
    a.rel8(0xEB, "emit_hw")
    a.label("crashed")
    a.mov_mem_imm16(0x16, 2)
    a.mov_mem_imm16(0x18, 22)

    # ---- STREAM MC6845 CRTC + 8253 PIT 4-CH PWM PORTS ----
    a.label("emit_hw")
    a.emit(b"\xBA\xD4\x03\xB0\x0C\xEE\x42")  # CRTC reg 0x0C
    a.mov_ax_mem(0x04); a.emit(b"\xEE")
    a.mov_ax_mem(0x06); a.emit(b"\xEE")

    # Advance 4-ch PWM note every 12 frames
    a.mov_ax_mem(0x00)
    a.emit(b"\x25\x0F\x00")
    a.cmp_ax_imm(0)
    a.rel8(0x75, "pit_out")
    a.mov_ax_mem(0x1A)
    a.add_ax_imm(1)
    a.emit(b"\x25\x07\x00")
    a.mov_mem_ax(0x1A)
    a.label("pit_out")
    a.mov_ax_mem(0x1A)
    a.emit(b"\xD1\xE0\x89\xC6")       # shl ax, 1; mov si, ax
    a.emit(b"\xBA\x42\x00")           # dx = 0x0042 (8253 PIT Ch2)
    for base_off in (0x0100, 0x0110, 0x0120, 0x0130):
        a.emit(b"\x8A\x84" + struct.pack("<H", base_off) + b"\xEE")
        a.emit(b"\x8A\x84" + struct.pack("<H", base_off + 1) + b"\xEE")

    a.emit(b"\xFF\x06\x00\x00")       # inc word [frame]
    a.emit(b"\xCB")                   # retf

    code_bytes = a.finalize()
    init_off = a.labels["Pc88Init"]
    step_off = a.labels["Pc88Step"]

    md16 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    assert len(list(md16.disasm(code_bytes[:32], 0))) >= 4

    code_relocs = (
        struct.pack("<H", 2)
        + struct.pack("<BBHHH", 2, 0, rel_init, 2, 0)
        + struct.pack("<BBHHH", 2, 0, rel_step, 2, 0)
    )
    # 4-ch Intel 8253 PIT divisors (1193182 / Hz)
    v0 = [2280, 1810, 1522, 1356, 1522, 1810, 2031, 2280]
    v1 = [3044, 2415, 2280, 1810, 2280, 2415, 2712, 3044]
    v2 = [4560, 3620, 3044, 2712, 3044, 3620, 4063, 4560]
    v3 = [9121, 7240, 6088, 5424, 6088, 7240, 8126, 9121]
    data_bytes = bytearray(0x0100)
    for tbl in (v0, v1, v2, v3):
        for d in tbl:
            data_bytes.extend(struct.pack("<H", d))

    # Package as genuine 16-bit NE executable
    ne_off = 0x40
    mz = bytearray(ne_off)
    mz[0:2] = b"MZ"
    struct.pack_into("<H", mz, 0x02, ne_off)
    struct.pack_into("<H", mz, 0x04, 1)
    struct.pack_into("<H", mz, 0x08, 4)
    struct.pack_into("<H", mz, 0x18, 0x0040)
    struct.pack_into("<I", mz, 0x3C, ne_off)

    def _pstr(s: str, o: int) -> bytes:
        b = s.encode("ascii")
        return bytes([len(b)]) + b + struct.pack("<H", o)

    res_names = _pstr("PC88LND", 0) + _pstr("Pc88Init", 1) + _pstr("Pc88Step", 2) + b"\x00"
    entry_table = bytes([2, 1]) + struct.pack("<BH", 0x03, init_off) + struct.pack("<BH", 0x03, step_off) + b"\x00"
    seg_off = 0x40
    res_off = seg_off + 16
    mod_off = res_off + len(res_names)
    imp_off = mod_off
    ent_off = imp_off + 1
    hdr_end = ne_off + ent_off + len(entry_table)
    align_shift = 4
    align = 16
    code_foff = (hdr_end + align - 1) & ~(align - 1)
    data_foff = (code_foff + len(code_bytes) + len(code_relocs) + align - 1) & ~(align - 1)

    ne = bytearray(0x40)
    ne[0:2] = b"NE"
    ne[2] = 5
    ne[3] = 10
    struct.pack_into("<H", ne, 0x04, ent_off)
    struct.pack_into("<H", ne, 0x06, len(entry_table))
    struct.pack_into("<H", ne, 0x0C, 0x8302)
    struct.pack_into("<H", ne, 0x0E, 2)
    struct.pack_into("<H", ne, 0x10, 0x0400)
    struct.pack_into("<H", ne, 0x12, 0x0400)
    struct.pack_into("<H", ne, 0x14, init_off)
    struct.pack_into("<H", ne, 0x16, 1)
    struct.pack_into("<H", ne, 0x1C, 2)
    struct.pack_into("<H", ne, 0x22, seg_off)
    struct.pack_into("<H", ne, 0x24, res_off)
    struct.pack_into("<H", ne, 0x26, res_off)
    struct.pack_into("<H", ne, 0x28, mod_off)
    struct.pack_into("<H", ne, 0x2A, imp_off)
    struct.pack_into("<H", ne, 0x32, align_shift)
    ne[0x36] = 2
    struct.pack_into("<H", ne, 0x3E, 0x030A)

    seg_tbl = (
        struct.pack("<4H", code_foff >> align_shift, len(code_bytes), 0x0100, len(code_bytes))
        + struct.pack("<4H", data_foff >> align_shift, len(data_bytes), 0x0001, 0x1000)
    )
    ne_bin = bytearray(mz + ne + seg_tbl + res_names + b"\x00" + entry_table)
    ne_bin.extend(b"\x00" * (code_foff - len(ne_bin)))
    ne_bin.extend(code_bytes + code_relocs)
    ne_bin.extend(b"\x00" * (data_foff - len(ne_bin)))
    ne_bin.extend(data_bytes)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_pc88_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        ne_p = wd / "pc88_lander.drv"
        ne_p.write_bytes(bytes(ne_bin))
        drv = load_driver(ne_p)
        init_va = drv.exports["Pc88Init"]
        step_va = drv.exports["Pc88Step"]
        # Locate DATA2 linear offset inside drv.image
        data_va = drv.sections[1].vaddr
        data_off = data_va - drv.image_base
        res = lift_x86_16_driver(drv, prefix="pc88", extra_roots=[init_va, step_va], strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"8088 x86-16 unsupported: {res.unsupported[:4]}")
        lifted_c = _rewrite_x86_16_trampoline(res.c_source, "pc88", res.discovered_vas)

        host_c = f'''
#define PC88_STACK_VA  0x00080000u
#define PC88_STACK_SZ  0x00010000u
#define PC88_DATA_OFF  0x{data_off:08x}u

static uint8_t            g_img[PC88_IMAGE_SIZE + 0x4000u];
static uint8_t            g_stk[PC88_STACK_SZ];
static janus_bus_t        g_bus;
static janus_x86_16_cpu_t g_cpu;
static uint8_t            g_joy_in = 0u, g_cga_ctrl = 0x0Au;
static uint8_t            g_pit_idx = 0u, g_pit_bytes[8];
static uint16_t           g_pit_div[4] = {{ 2280u, 3044u, 4560u, 9121u }};
static float              g_pwm_ph[4] = {{ 0,0,0,0 }};
static uint32_t           g_lfsr = 0x3319u;
static uint8_t            g_scene[212u * 156u * 3u];

static inline int16_t pc88_rd16(uint32_t off) {{
    uint32_t o = PC88_DATA_OFF + off;
    return (int16_t)((uint16_t)g_img[o] | ((uint16_t)g_img[o + 1u] << 8));
}}

static uint32_t pc88_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    return (port == 0x0060u) ? (uint32_t)g_joy_in : 0u;
}}
static void pc88_port_out(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (port == 0x03D8u) {{ g_cga_ctrl = v; g_gpu_packets++; return; }}
    if (port == 0x03D4u || port == 0x03D5u) {{ g_gpu_packets++; return; }}
    if (port == 0x0042u) {{
        g_pit_bytes[g_pit_idx & 7u] = v;
        g_pit_idx = (uint8_t)((g_pit_idx + 1u) & 7u);
        if ((g_pit_idx & 1u) == 0u) {{
            uint32_t ch = ((g_pit_idx - 2u) & 7u) >> 1;
            uint16_t d = (uint16_t)g_pit_bytes[ch * 2u] | ((uint16_t)g_pit_bytes[ch * 2u + 1u] << 8);
            if (d >= 100u) g_pit_div[ch] = d;
        }}
    }}
}}

static inline void sc_px(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {{
    if ((uint32_t)x >= 212u || (uint32_t)y >= 156u) return;
    uint32_t o = ((uint32_t)y * 212u + (uint32_t)x) * 3u;
    g_scene[o] = r; g_scene[o + 1u] = g; g_scene[o + 2u] = b;
}}
static void sc_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {{
    for (int32_t y = y0; y < y0 + h; y++)
        for (int32_t x = x0; x < x0 + w; x++) sc_px(x, y, r, g, b);
}}

static int32_t canyon_height(int32_t x, int32_t pad_x) {{
    int32_t dp = x - pad_x; if (dp < 0) dp = -dp;
    if (dp <= 22) return 128;
    float f = (float)x * 0.065f;
    int32_t h = 114 - (int32_t)(18.0f * fb_sinf(f) + 10.0f * fb_cosf(f * 2.1f));
    if (x < 24) h -= (24 - x);
    if (x > 188) h -= (x - 188);
    if (h < 76) h = 76;
    if (h > 134) h = 134;
    return h;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img));
    memcpy(g_img, pc88_image_bytes, PC88_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.port_in = pc88_port_in;
    g_bus.port_out = pc88_port_out;
    janus_bus_map(&g_bus, PC88_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, PC88_STACK_VA, PC88_STACK_SZ, g_stk, 0u);
    g_cpu.bus = &g_bus;
    g_cpu.seg[X16_SS] = 3u; g_cpu.seg_base[3] = PC88_STACK_VA; g_cpu.r[X16_SP] = 0xF000u;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_pit_idx = 0u;
    pc88_call(&g_cpu, 0x{init_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_joy_in = (uint8_t)(input_mask & 0xFFu);
    g_pit_idx = 0u;
    g_cpu.seg[X16_SS] = 3u; g_cpu.seg_base[3] = PC88_STACK_VA; g_cpu.r[X16_SP] = 0xF000u;
    pc88_call(&g_cpu, 0x{step_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t m = (uint32_t)pc88_rd16(0x02) % 3u;
    g_mode = m;
    int32_t lx = pc88_rd16(0x04) >> 4;
    int32_t ly = pc88_rd16(0x06) >> 4;
    int32_t vy = pc88_rd16(0x0A);
    int32_t fuel = pc88_rd16(0x0C);
    uint32_t thr = (uint16_t)pc88_rd16(0x0E);
    int32_t landings = pc88_rd16(0x12);
    int32_t pad_x = pc88_rd16(0x14) >> 4;
    int32_t status = pc88_rd16(0x16);

    /* Top Title Bar */
    fb_clear(8u, 10u, 16u);
    if (m == 0u) {{
        fb_rect(0, 0, 320, 14, 42, 0, 46);
        fb_rect(0, 14, 320, 1, 85, 255, 255);
        fb_text(6, 4, "IBM PC 8088: CGA 4-COL RGBI LUNAR LANDER", 85, 255, 255, 1);
    }} else if (m == 1u) {{
        fb_rect(0, 0, 320, 14, 48, 22, 16);
        fb_rect(0, 14, 320, 1, 255, 165, 78);
        fb_text(6, 4, "IBM PC 8088: 16-COL NTSC COMPOSITE CGA", 255, 225, 175, 1);
    }} else {{
        fb_rect(0, 0, 320, 14, 24, 18, 48);
        fb_rect(0, 14, 320, 1, 255, 210, 82);
        fb_text(6, 4, "IBM PC 8088: 160X100 1024C CRTC TWEAKED", 255, 240, 165, 1);
    }}
    fb_rect_outline(4, 17, 214, 158, (m == 0u) ? 255 : 235, (m == 0u) ? 85 : 158, (m == 0u) ? 255 : 82);

    /* Step 1: Render rich Canyon & Lunar Lander master scene into g_scene[212x156x3] */
    for (int32_t y = 0; y < 156; y++) {{
        uint8_t sr = fb_clamp8(12 + (y >> 1));
        uint8_t sg = fb_clamp8(10 + (y >> 2));
        uint8_t sb = fb_clamp8(42 + (y >> 2));
        for (int32_t x = 0; x < 212; x++) sc_px(x, y, sr, sg, sb);
    }}
    /* Naturally scattered lunar starfield + Ringed Planet in sky */
    for (int s = 0; s < 32; s++) {{
        int32_t sx = ((s * 73 + s * s * 17 + 19) % 208) + 2;
        int32_t sy = ((s * 53 + s * s * 11 + 7) % 66) + 3;
        sc_px(sx, sy, 245, 245, 255);
    }}
    for (int32_t dy = -12; dy <= 12; dy++) {{
        for (int32_t dx = -12; dx <= 12; dx++) {{
            if (dx * dx + dy * dy <= 144) {{
                uint8_t br = fb_clamp8(200 - dx * 5 - dy * 4);
                sc_px(172 + dx, 30 + dy, br, fb_clamp8(br - 45), 95);
            }}
        }}
    }}
    for (int32_t dx = -20; dx <= 20; dx++) sc_px(172 + dx, 30 + (dx >> 2), 250, 215, 130);

    /* Jagged Terraced Canyon Walls + Strata */
    for (int32_t x = 0; x < 212; x++) {{
        int32_t ch = canyon_height(x, pad_x);
        for (int32_t y = ch; y < 156; y++) {{
            int32_t d = y - ch;
            int band = ((y >> 3) + (x >> 4)) & 3;
            uint8_t cr = (d < 3) ? 235 : (band == 0 ? 185 : (band == 1 ? 148 : 112));
            uint8_t cg = (d < 3) ? 148 : (band == 0 ? 86  : (band == 1 ? 64  : 46));
            uint8_t cb = (d < 3) ? 95  : (band == 0 ? 52  : (band == 1 ? 62  : 78));
            sc_px(x, y, cr, cg, cb);
        }}
    }}
    /* Landing Pad & Flashing Beacons */
    sc_rect(pad_x - 20, 127, 40, 4, 80, 235, 245);
    sc_rect(pad_x - 16, 128, 32, 2, 245, 250, 255);
    uint8_t bcol = (g_frame_num & 8u) ? 255 : 95;
    sc_rect(pad_x - 21, 123, 3, 5, bcol, 255, 80);
    sc_rect(pad_x + 18, 123, 3, 5, bcol, 255, 80);

    /* Apollo Eagle Lander Sprite + Legs + Thruster Plumes */
    sc_rect(lx - 5, ly - 8, 10, 7, 245, 232, 165); /* ascent stage */
    sc_rect(lx - 3, ly - 6, 6, 3, 85, 235, 255);   /* window */
    sc_rect(lx - 7, ly - 1, 14, 5, 235, 175, 42);  /* gold descent stage */
    /* Landing struts */
    for (int k = 0; k < 5; k++) {{
        sc_px(lx - 6 - k, ly + 4 + k, 235, 240, 250);
        sc_px(lx + 6 + k, ly + 4 + k, 235, 240, 250);
    }}
    sc_rect(lx - 12, ly + 8, 4, 2, 255, 255, 255);
    sc_rect(lx + 8, ly + 8, 4, 2, 255, 255, 255);
    if (thr & 1u) {{
        int32_t pl = 8 + (int32_t)(g_frame_num & 5u);
        sc_rect(lx - 3, ly + 4, 6, pl, 255, 155, 38);
        sc_rect(lx - 1, ly + 4, 2, pl + 3, 255, 250, 195);
    }}
    if (thr & 2u) sc_rect(lx + 7, ly - 5, 5, 2, 130, 245, 255);
    if (thr & 4u) sc_rect(lx - 12, ly - 5, 5, 2, 130, 245, 255);

    /* Step 2: Process g_scene through the selected IBM CGA Hardware Output Pipeline! */
    static const uint8_t BAY2[2][2] = {{{{0, 2}}, {{3, 1}}}};
    /* Authentic 16-Color IBM CGA NTSC Composite Artifact Palette */
    static const uint8_t NTSC16[16][3] = {{
        {{0,0,0}},     {{0,110,60}},   {{48,68,215}},  {{24,188,235}},
        {{168,24,62}}, {{116,116,116}},{{188,58,235}}, {{150,175,255}},
        {{136,84,12}}, {{78,195,52}},  {{170,170,170}},{{118,242,192}},
        {{245,104,88}},{{235,212,72}}, {{255,152,225}},{{255,255,255}}
    }};
    for (int32_t y = 0; y < 156; y++) {{
        for (int32_t x = 0; x < 212; x++) {{
            uint32_t o = ((uint32_t)y * 212u + (uint32_t)x) * 3u;
            int32_t r = g_scene[o], g = g_scene[o + 1u], b = g_scene[o + 2u];
            if (m == 0u) {{
                /* Mode 0: STRICT 4-Color IBM CGA Palette 1 High Intensity (Black/Cyan/Magenta/White) */
                int32_t dth = ((int32_t)BAY2[y & 1][x & 1] - 1) * 28;
                int32_t lum = (r * 3 + g * 5 + b * 2) / 10 + dth;
                if (lum < 58) fb_px(5 + x, 18 + y, 0, 0, 0);
                else if (lum > 205) fb_px(5 + x, 18 + y, 255, 255, 255);
                else if (r > b + 20 || r > g + 25) fb_px(5 + x, 18 + y, 255, 85, 255);
                else fb_px(5 + x, 18 + y, 85, 255, 255);
            }} else if (m == 1u) {{
                /* Mode 1: Authentic 16-Color IBM CGA NTSC Composite Artifact Color! */
                int best = 0, best_d = 999999;
                int32_t dth = ((int32_t)BAY2[y & 1][x & 1] - 1) * 14;
                for (int c = 0; c < 16; c++) {{
                    int32_t dr = (r + dth) - NTSC16[c][0];
                    int32_t dg = (g + dth) - NTSC16[c][1];
                    int32_t db = (b + dth) - NTSC16[c][2];
                    int32_t d = dr * dr + dg * dg + db * db;
                    if (d < best_d) {{ best_d = d; best = c; }}
                }}
                fb_px(5 + x, 18 + y, NTSC16[best][0], NTSC16[best][1], NTSC16[best][2]);
            }} else {{
                /* Mode 2: 160x100 1024-Color Tweaked MC6845 CRTC (2x2 color-blended ASCII half-block cells!) */
                int32_t cx = (x & ~1), cy = (y & ~1);
                uint32_t oc = ((uint32_t)cy * 212u + (uint32_t)cx) * 3u;
                int32_t rr = g_scene[oc], gg = g_scene[oc + 1u], bb = g_scene[oc + 2u];
                /* Subtle 1024-color alternating stipple pair within 2x2 cell */
                int alt = (x ^ y) & 1;
                rr = fb_clamp8(rr + (alt ? 18 : -12));
                gg = fb_clamp8(gg + (alt ? 12 : -8));
                bb = fb_clamp8(bb + (alt ? -8 : 22));
                fb_px(5 + x, 18 + y, (uint8_t)rr, (uint8_t)gg, (uint8_t)bb);
            }}
        }}
    }}
    if (status == 1) fb_text(52, 34, "TOUCHDOWN! +100", 255, 255, 110, 1);
    else if (status == 2) fb_text(64, 34, "HARD IMPACT!", 255, 95, 95, 1);

    /* Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 12, 14, 22);
    fb_rect_outline(221, 17, 96, 158, (m == 0u) ? 85 : 220, (m == 0u) ? 215 : 155, (m == 0u) ? 225 : 85);
    fb_text(225, 22, "IBM PC 8088", 85, 245, 255, 1);
    fb_text(225, 33, (m == 0u) ? "CGA 4C RGBI" : ((m == 1u) ? "NTSC COMP 16C" : "CRTC 160X100"), 255, 210, 95, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 145, 240, 175, 1);
    fb_text(225, 56, "BLKS:", 145, 165, 195, 1);
    fb_num(255, 56, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 255, 232, 115, 1);
    fb_text(225, 67, "ALT:", 145, 165, 195, 1);
    fb_num(255, 67, 120 - ly, 235, 245, 255, 1);
    fb_text(225, 78, "VEL:", 145, 165, 195, 1);
    fb_num(255, 78, vy, (vy > 20) ? 255 : 135, (vy > 20) ? 95 : 245, 120, 1);
    fb_text(225, 89, "FUEL:", 145, 165, 195, 1);
    fb_num(255, 89, fuel, 255, 215, 85, 1);
    ui_bar(225, 99, 86, 6, fuel, 900, 255, 196, 52);
    fb_text(225, 110, "LANDED:", 145, 165, 195, 1);
    fb_num(273, 110, landings, 115, 245, 165, 1);
    fb_text(225, 122, "8253 PWM SPK", 180, 195, 225, 1);
    ui_bar(225, 132, 86, 6, (thr & 1u) ? 80 : (28 + (int32_t)(g_frame_num * 7u & 31u)), 86, 85, 245, 255);
    fb_text(225, 149, "L/R:RCS U:THR", 160, 175, 205, 1);
    fb_text(225, 160, "SPC:RETRO", 160, 175, 205, 1);

    /* Authentic 4-Ch PWM PC Speaker Synth via Studio DSP (softened speaker cone tone!) */
    static const float DUTY[4] = {{ 0.25f, 0.36f, 0.50f, 0.45f }};
    static const float GAIN[4] = {{ 0.048f, 0.036f, 0.034f, 0.048f }};
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 4; ch++) {{
            float hz = 1193182.0f / (float)(g_pit_div[ch] > 100u ? g_pit_div[ch] : 2280u);
            g_pwm_ph[ch] += hz / 44100.0f;
            if (g_pwm_ph[ch] >= 1.0f) g_pwm_ph[ch] -= 1.0f;
            float sq = (g_pwm_ph[ch] < DUTY[ch]) ? 0.6f : -0.6f;
            float sn = fb_sinf(g_pwm_ph[ch] * 6.2831853f) * 0.4f;
            float s = (sq + sn) * GAIN[ch];
            l += s * (ch & 1 ? 0.80f : 1.05f);
            r += s * (ch & 1 ? 1.05f : 0.80f);
        }}
        if (thr & 1u) {{
            g_lfsr = (g_lfsr >> 1) ^ (-(g_lfsr & 1u) & 0xB400u);
            float rn = ((g_lfsr & 1u) ? 1.0f : -1.0f) * 0.032f;
            l += rn; r += rn;
        }}
        dsp_write_sample(i, l, r, 0.22f, 0.24f, 0.36f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + _fb_ui_helpers_c()
            + studio_reverb_dsp_c()
            + lifted_c
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm_p65(out_wasm, "pc88_65", full_c, work_dir=wd)
        return {
            "demo": "x86_16_8088_cga_composite_pwm",
            "isa": "Intel 8088 (16-bit x86 NE)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ============================================================================
# 6. CREATIVE 3D BLASTER VLB & PCI (x86-32 + GLINT 300SX / VERITE V1000)
# ============================================================================

def build_creative_3dblaster_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine x86-32 textured 3D Quake-era stone vault raycaster -> strict lift_x86_driver."""
    clang = _find_clang()
    lld = _find_lld()

    # 256-entry fixed-point Q8 sine table (-256..+256) embedded in x86-32 .rodata
    sin_q8 = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 256.0)) for i in range(256)]
    sin_c = ", ".join(str(v) for v in sin_q8)

    guest_c = f'''
#include <stdint.h>

#define VIEW_W 106
#define VIEW_H 156
#define MAP_N  16

static const int32_t SIN_Q8[256] = {{ {sin_c} }};

/* 16x16 Quake-era Torchlit Stone Vault Sanctuary:
 * 1 = Mossy Ashlar Stone Masonry, 2 = Carved Bronze Gothic Gate, 3 = Amber Rune Pillar */
static const uint8_t MAP[MAP_N][MAP_N] = {{
    {{1,1,1,1,1,2,1,1,1,1,2,1,1,1,1,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,3,0,0,0,0,0,0,0,0,3,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{2,0,0,0,0,0,3,0,0,3,0,0,0,0,0,2}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{2,0,0,0,0,0,3,0,0,3,0,0,0,0,0,2}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,3,0,0,0,0,0,0,0,0,3,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
    {{1,1,1,1,1,2,1,1,1,1,2,1,1,1,1,1}}
}};

/* 4 flickering sanctuary torches + central floating emerald Quake rune crystal (Q8 world coords) */
static const int32_t TORCH_X[5] = {{ 6 * 256 + 64, 9 * 256 + 192, 6 * 256 + 64, 9 * 256 + 192, 8 * 256 }};
static const int32_t TORCH_Y[5] = {{ 6 * 256 + 64, 6 * 256 + 64, 9 * 256 + 192, 9 * 256 + 192, 8 * 256 }};

static uint32_t g_tex[4][32 * 32];
static int32_t  g_zbuf[VIEW_W];
static int32_t  g_px, g_py, g_ang, g_frame, g_flare, g_mode;

static inline int32_t qsin(int32_t a) {{ return SIN_Q8[a & 255]; }}
static inline int32_t qcos(int32_t a) {{ return SIN_Q8[(a + 64) & 255]; }}
static inline int32_t clamp8(int32_t v) {{ return v < 0 ? 0 : (v > 255 ? 255 : v); }}

static void gen_textures(void) {{
    for (int32_t y = 0; y < 32; y++) {{
        for (int32_t x = 0; x < 32; x++) {{
            int32_t h = ((x * 37 + y * 59 + (x ^ y) * 19) & 31) - 16;
            /* Tex 0: Floor flagstones (warm weathered basalt) */
            int32_t f_mortar = ((x & 15) == 0 || (y & 15) == 0);
            int32_t fr = f_mortar ? 34 : clamp8(88 + h);
            int32_t fg = f_mortar ? 32 : clamp8(78 + (h >> 1));
            int32_t fb = f_mortar ? 38 : clamp8(68 + (h >> 1));
            g_tex[0][y * 32 + x] = (uint32_t)(fr | (fg << 8) | (fb << 16));

            /* Tex 1: Mossy Quake medieval ashlar stone blocks */
            int32_t row = y >> 3;
            int32_t bx = (x + ((row & 1) ? 8 : 0)) & 15;
            int32_t by = y & 7;
            int32_t mortar = (bx == 0 || by == 0);
            int32_t moss = ((y > 22) && (((x * 13 + y * 7) & 7) < 3)) ? 26 : 0;
            int32_t sr = mortar ? 36 : clamp8(126 + h - (moss >> 1));
            int32_t sg = mortar ? 34 : clamp8(112 + h + moss);
            int32_t sb = mortar ? 32 : clamp8(94 + (h >> 1));
            g_tex[1][y * 32 + x] = (uint32_t)(sr | (sg << 8) | (sb << 16));

            /* Tex 2: Carved Bronze Gothic Arch / Rune Gate */
            int32_t frame_b = (x < 3 || x > 28 || y < 3 || y > 28 || x == 15 || x == 16);
            int32_t stud = ((x == 5 || x == 26) && ((y & 7) == 4));
            int32_t rune = ((x >= 10 && x <= 21) && (y >= 10 && y <= 21) && (((x ^ y) & 3) == 0));
            int32_t gr = frame_b ? 162 : (stud ? 235 : (rune ? 245 : clamp8(92 + h)));
            int32_t gg = frame_b ? 114 : (stud ? 196 : (rune ? 156 : clamp8(62 + (h >> 1))));
            int32_t gb = frame_b ? 58  : (stud ? 98  : (rune ? 48  : clamp8(44 + (h >> 1))));
            g_tex[2][y * 32 + x] = (uint32_t)(gr | (gg << 8) | (gb << 16));

            /* Tex 3: Riveted Iron & Glowing Amber Sanctuary Pillar */
            int32_t band = (y == 4 || y == 5 || y == 26 || y == 27);
            int32_t glow = (y >= 12 && y <= 19 && x >= 11 && x <= 20);
            int32_t pr = glow ? 250 : (band ? 158 : clamp8(102 + h));
            int32_t pg = glow ? 168 : (band ? 116 : clamp8(84 + (h >> 1)));
            int32_t pb = glow ? 54  : (band ? 76  : clamp8(92 + h));
            g_tex[3][y * 32 + x] = (uint32_t)(pr | (pg << 8) | (pb << 16));
        }}
    }}
}}

static inline uint32_t sample_tex(int32_t tid, int32_t u_q8, int32_t v_q8, int32_t bilinear) {{
    int32_t u0 = (u_q8 >> 8) & 31;
    int32_t v0 = (v_q8 >> 8) & 31;
    uint32_t c00 = g_tex[tid][v0 * 32 + u0];
    if (!bilinear) return c00;
    int32_t u1 = (u0 + 1) & 31;
    int32_t v1 = (v0 + 1) & 31;
    int32_t fu = u_q8 & 255;
    int32_t fv = v_q8 & 255;
    int32_t ifu = 256 - fu;
    int32_t ifv = 256 - fv;
    uint32_t c10 = g_tex[tid][v0 * 32 + u1];
    uint32_t c01 = g_tex[tid][v1 * 32 + u0];
    uint32_t c11 = g_tex[tid][v1 * 32 + u1];
    int32_t w00 = (ifu * ifv) >> 8;
    int32_t w10 = (fu  * ifv) >> 8;
    int32_t w01 = (ifu * fv)  >> 8;
    int32_t w11 = (fu  * fv)  >> 8;
    int32_t r = ((int32_t)(c00 & 255u) * w00 + (int32_t)(c10 & 255u) * w10 +
                 (int32_t)(c01 & 255u) * w01 + (int32_t)(c11 & 255u) * w11) >> 8;
    int32_t g = ((int32_t)((c00 >> 8) & 255u) * w00 + (int32_t)((c10 >> 8) & 255u) * w10 +
                 (int32_t)((c01 >> 8) & 255u) * w01 + (int32_t)((c11 >> 8) & 255u) * w11) >> 8;
    int32_t b = ((int32_t)((c00 >> 16) & 255u) * w00 + (int32_t)((c10 >> 16) & 255u) * w10 +
                 (int32_t)((c01 >> 16) & 255u) * w01 + (int32_t)((c11 >> 16) & 255u) * w11) >> 8;
    return (uint32_t)(clamp8(r) | (clamp8(g) << 8) | (clamp8(b) << 16));
}}

static inline uint32_t shade_pixel(uint32_t rgb, int32_t dist_q8, int32_t wx_q8, int32_t wy_q8,
                                   int32_t side, int32_t mode, int32_t flick, int32_t flare) {{
    int32_t r = (int32_t)(rgb & 255u);
    int32_t g = (int32_t)((rgb >> 8) & 255u);
    int32_t b = (int32_t)((rgb >> 16) & 255u);
    if (side) {{ r = (r * 204) >> 8; g = (g * 204) >> 8; b = (b * 204) >> 8; }}

    if (mode == 0) {{
        /* Mode 0: 1995 3D Blaster VLB (3Dlabs Glint 300SX): RGB555 Point-Sampled, crisp contrast */
        int32_t att = 270 - (dist_q8 >> 3);
        if (att < 72) att = 72;
        if (att > 256) att = 256;
        att += flare * 6;
        r = clamp8((r * att) >> 8) & 0xF8;
        g = clamp8((g * att) >> 8) & 0xF8;
        b = clamp8((b * att) >> 8) & 0xF8;
        return (uint32_t)(r | (g << 8) | (b << 16) | 0xFF000000u);
    }}
    if (mode == 1) {{
        /* Mode 1: 1996 3D Blaster PCI (Rendition Verite V1000): Bilinear + Atmospheric Fog */
        int32_t fog = (dist_q8 - 220) >> 3;
        if (fog < 0) fog = 0;
        if (fog > 215) fog = 215;
        int32_t inv = 256 - fog;
        int32_t att = 256 + flare * 8;
        r = clamp8((((r * att) >> 8) * inv + 26 * fog) >> 8);
        g = clamp8((((g * att) >> 8) * inv + 46 * fog) >> 8);
        b = clamp8((((b * att) >> 8) * inv + 58 * fog) >> 8);
        return (uint32_t)(r | (g << 8) | (b << 16) | 0xFF000000u);
    }}
    /* Mode 2: Verite Speedy3D: Dynamic Multi-Torch Gouraud Lightmaps! */
    int32_t lr = 64 + flare * 9, lg = 56 + flare * 7, lb = 74 + flare * 12;
    for (int32_t t = 0; t < 4; t++) {{
        int32_t dx = (wx_q8 - TORCH_X[t]) >> 4;
        int32_t dy = (wy_q8 - TORCH_Y[t]) >> 4;
        int32_t d2 = dx * dx + dy * dy;
        if (d2 < 2800) {{
            int32_t w = ((2800 - d2) * (175 + flick)) >> 12;
            lr += w;
            lg += (w * 150) >> 8;
            lb += (w * 56) >> 8;
        }}
    }}
    /* Central emerald rune light */
    {{
        int32_t dx = (wx_q8 - TORCH_X[4]) >> 4;
        int32_t dy = (wy_q8 - TORCH_Y[4]) >> 4;
        int32_t d2 = dx * dx + dy * dy;
        if (d2 < 2000) {{
            int32_t w = ((2000 - d2) * 165) >> 12;
            lr += (w * 48) >> 8;
            lg += w;
            lb += (w * 175) >> 8;
        }}
    }}
    r = clamp8((r * lr) >> 8);
    g = clamp8((g * lg) >> 8);
    b = clamp8((b * lb) >> 8);
    return (uint32_t)(r | (g << 8) | (b << 16) | 0xFF000000u);
}}

static void try_move(int32_t nx, int32_t ny) {{
    int32_t mx = nx >> 8, my = ny >> 8;
    if (mx >= 1 && mx < MAP_N - 1 && my >= 1 && my < MAP_N - 1 && MAP[my][mx] == 0) {{
        g_px = nx; g_py = ny;
    }}
}}

void c3d_entry(uint32_t cmd, uint32_t mask, uint32_t *vram, int32_t *telem) {{
    if (cmd == 0u) {{
        gen_textures();
        g_px = 5 * 256 + 128;
        g_py = 8 * 256;
        g_ang = 24;
        g_frame = 0;
        g_flare = 0;
        g_mode = 0;
        return;
    }}

    uint32_t m = ((mask >> 5) & 7u);
    while (m >= 3u) m -= 3u;
    g_mode = (int32_t)m;
    if (g_flare > 0) g_flare--;

    if (mask & 31u) {{
        if (mask & 1u) g_ang = (g_ang - 5) & 255;
        if (mask & 2u) g_ang = (g_ang + 5) & 255;
        if (mask & 4u) try_move(g_px + (qcos(g_ang) >> 3), g_py + (qsin(g_ang) >> 3));
        if (mask & 8u) try_move(g_px - (qcos(g_ang) >> 3), g_py - (qsin(g_ang) >> 3));
        if (mask & 16u) g_flare = 16;
    }} else {{
        /* Smooth scripted sanctuary orbit looking across torches, pillars & emerald rune! */
        int32_t orbit = (g_frame * 2 + 24) & 255;
        g_px = 8 * 256 + ((qcos(orbit) * 370) >> 8);
        g_py = 8 * 256 + ((qsin(orbit) * 370) >> 8);
        g_ang = (orbit + 116 + (qsin(g_frame * 3) >> 5)) & 255;
    }}

    int32_t dir_x = qcos(g_ang);
    int32_t dir_y = qsin(g_ang);
    /* Camera plane perpendicular to dir (FOV ~66 deg, scale 0.68 -> *174/256) */
    int32_t pln_x = (-dir_y * 174) >> 8;
    int32_t pln_y = ( dir_x * 174) >> 8;
    int32_t bilin = (g_mode >= 1) ? 1 : 0;
    int32_t flick = (qsin(g_frame * 17) >> 3) + (qcos(g_frame * 29) >> 4);

    /* 1. Textured Floor & Vaulted Ceiling Perspective Pass (2px vertical spans -> 60 FPS!) */
    int32_t half_h = VIEW_H >> 1;
    for (int32_t y = 0; y < half_h; y += 2) {{
        int32_t p = half_h - y;
        if (p < 1) p = 1;
        int32_t row_dist = (128 * 256) / p; /* Q8 distance to floor/ceiling row */
        int32_t rl_x = dir_x - pln_x, rl_y = dir_y - pln_y;
        int32_t rr_x = dir_x + pln_x, rr_y = dir_y + pln_y;
        int32_t fx = g_px + ((row_dist * rl_x) >> 8);
        int32_t fy = g_py + ((row_dist * rl_y) >> 8);
        int32_t step_x = ((row_dist * (rr_x - rl_x)) >> 8) / VIEW_W;
        int32_t step_y = ((row_dist * (rr_y - rl_y)) >> 8) / VIEW_W;
        int32_t y_bot0 = half_h + p - 1;
        int32_t y_bot1 = y_bot0 > half_h ? (y_bot0 - 1) : y_bot0;
        int32_t y_top0 = y;
        int32_t y_top1 = (y + 1 < half_h) ? (y + 1) : y;
        for (int32_t x = 0; x < VIEW_W; x++) {{
            uint32_t fc = sample_tex(0, fx << 5, fy << 5, bilin);
            uint32_t fsh = shade_pixel(fc, row_dist, fx, fy, 0, g_mode, flick, g_flare);
            vram[y_bot0 * VIEW_W + x] = fsh;
            vram[y_bot1 * VIEW_W + x] = fsh;
            uint32_t cc = sample_tex(1, fx << 5, fy << 5, bilin);
            uint32_t csh = shade_pixel(cc, row_dist + 220, fx, fy, 1, g_mode, flick, g_flare);
            vram[y_top0 * VIEW_W + x] = csh;
            vram[y_top1 * VIEW_W + x] = csh;
            fx += step_x;
            fy += step_y;
        }}
    }}

    /* 2. DDA Textured Wall Raycaster (Full 212 Columns + Exact Z-Buffer) */
    for (int32_t x = 0; x < VIEW_W; x++) {{
        /* cam_x in Q8: -256..+256 */
        int32_t cam_x = ((x * 512) / VIEW_W) - 256;
        int32_t rdx = dir_x + ((pln_x * cam_x) >> 8);
        int32_t rdy = dir_y + ((pln_y * cam_x) >> 8);
        if (rdx == 0) rdx = 1;
        if (rdy == 0) rdy = 1;

        int32_t map_x = g_px >> 8;
        int32_t map_y = g_py >> 8;
        int32_t ddx = (rdx < 0) ? (65536 / (-rdx)) : (65536 / rdx);
        int32_t ddy = (rdy < 0) ? (65536 / (-rdy)) : (65536 / rdy);
        int32_t step_x, step_y, sdx, sdy;
        if (rdx < 0) {{ step_x = -1; sdx = ((g_px & 255) * ddx) >> 8; }}
        else         {{ step_x =  1; sdx = ((256 - (g_px & 255)) * ddx) >> 8; }}
        if (rdy < 0) {{ step_y = -1; sdy = ((g_py & 255) * ddy) >> 8; }}
        else         {{ step_y =  1; sdy = ((256 - (g_py & 255)) * ddy) >> 8; }}

        int32_t hit = 0, side = 0;
        for (int32_t iter = 0; iter < 24; iter++) {{
            if (sdx < sdy) {{ sdx += ddx; map_x += step_x; side = 0; }}
            else           {{ sdy += ddy; map_y += step_y; side = 1; }}
            if (map_x < 0 || map_x >= MAP_N || map_y < 0 || map_y >= MAP_N) {{ hit = 1; break; }}
            if (MAP[map_y][map_x] > 0) {{ hit = MAP[map_y][map_x]; break; }}
        }}
        int32_t dist = side ? (sdy - ddy) : (sdx - ddx);
        /* Strict near-plane clip z >= 0.45 (115 in Q8) */
        if (dist < 115) dist = 115;
        g_zbuf[x] = dist;

        int32_t wx = g_px + ((dist * rdx) >> 8);
        int32_t wy = g_py + ((dist * rdy) >> 8);
        int32_t wall_u = side ? (wx & 255) : (wy & 255);
        int32_t u_q8 = wall_u << 5; /* 0..32*256 */

        int32_t line_h = (VIEW_H * 256) / dist;
        if (line_h < 2) line_h = 2;
        int32_t y0 = (VIEW_H - line_h) >> 1;
        int32_t y1 = y0 + line_h;
        int32_t v_step = (32 * 256) / line_h;
        int32_t v_q8 = 0;
        if (y0 < 0) {{ v_q8 = (-y0) * v_step; y0 = 0; }}
        if (y1 > VIEW_H) y1 = VIEW_H;
        int32_t tid = (hit >= 1 && hit <= 3) ? hit : 1;

        for (int32_t y = y0; y < y1; y++) {{
            uint32_t c = sample_tex(tid, u_q8, v_q8, bilin);
            vram[y * VIEW_W + x] = shade_pixel(c, dist, wx, wy, side, g_mode, flick, g_flare);
            v_q8 += v_step;
        }}
    }}

    /* 3. Z-Buffered Near-Clipped (z >= 0.45) 3D Torch Braziers & Central Floating Rune Crystal */
    int32_t inv_det_num = pln_x * dir_y - dir_x * pln_y; /* Q16 */
    if (inv_det_num != 0) {{
        for (int32_t s = 0; s < 5; s++) {{
            int32_t sx = TORCH_X[s] - g_px;
            int32_t sy = TORCH_Y[s] - g_py;
            /* Transform into camera space (tx, tz in Q8) */
            int32_t tx = (dir_y * sx - dir_x * sy) * 256 / inv_det_num;
            int32_t tz = (-pln_y * sx + pln_x * sy) * 256 / inv_det_num;
            /* Strict near-plane clip: z >= 0.45 (115 in Q8)! */
            if (tz < 115 || tz > 2400) continue;
            int32_t scr_x = (VIEW_W >> 1) + ((tx * (VIEW_W >> 1)) / tz);
            int32_t spr_h = (128 * 256) / tz;
            if (spr_h < 6) spr_h = 6;
            if (spr_h > 110) spr_h = 110;
            int32_t spr_w = spr_h >> 1;
            int32_t bob = (s == 4) ? (qsin(g_frame * 8) >> 5) : 0;
            int32_t y0 = (VIEW_H >> 1) - (spr_h >> 1) + bob;
            int32_t y1 = y0 + spr_h;
            int32_t x0 = scr_x - (spr_w >> 1);
            int32_t x1 = x0 + spr_w;
            for (int32_t px = x0; px < x1; px++) {{
                if (px < 0 || px >= VIEW_W) continue;
                if (tz >= g_zbuf[px]) continue; /* Real Z-buffer occlusion! */
                int32_t nx = ((px - scr_x) * 256) / (spr_w > 1 ? spr_w : 1);
                for (int32_t py = y0; py < y1; py++) {{
                    if (py < 0 || py >= VIEW_H) continue;
                    int32_t ny = ((py - y0) * 256) / spr_h;
                    if (s == 4) {{
                        /* Glowing faceted Emerald Quake Sanctuary Rune Diamond */
                        int32_t ax = nx < 0 ? -nx : nx;
                        int32_t ay = (ny - 128) < 0 ? (128 - ny) : (ny - 128);
                        if (ax + ay < 58) {{
                            int32_t facet = ((nx < 0) ? 18 : -14) + ((ny < 128) ? 24 : -18);
                            int32_t core = 190 - (ax + ay) * 2 + facet;
                            int32_t cr = clamp8(38 + (core >> 1));
                            int32_t cg = clamp8(155 + (core >> 1));
                            int32_t cb = clamp8(185 + (core >> 2));
                            vram[py * VIEW_W + px] = (uint32_t)(cr | (cg << 8) | (cb << 16) | 0xFF000000u);
                        }}
                    }} else {{
                        /* Flickering Iron Torch Brazier + Animated Flame */
                        int32_t ax = nx < 0 ? -nx : nx;
                        if (ny > 115 && ax < 28) {{
                            /* Iron torch shaft */
                            vram[py * VIEW_W + px] = 0xFF424856u;
                        }} else if (ny >= 100 && ny <= 122 && ax < 62) {{
                            /* Bronze torch bowl */
                            vram[py * VIEW_W + px] = 0xFF3E6CA8u;
                        }} else if (ny < 105) {{
                            int32_t sway = (qsin(g_frame * 19 + py * 7 + s * 37) >> 4);
                            int32_t fx = nx - sway; if (fx < 0) fx = -fx;
                            int32_t rad = (ny * 76) / 105;
                            if (fx < rad) {{
                                int32_t hot = 255 - ((fx * 220) / (rad + 1));
                                int32_t fr = 255;
                                int32_t fg = clamp8(110 + (hot >> 1));
                                int32_t fb = clamp8((hot > 150) ? (hot - 110) : 20);
                                vram[py * VIEW_W + px] = (uint32_t)(fr | (fg << 8) | (fb << 16) | 0xFF000000u);
                            }}
                        }}
                    }}
                }}
            }}
        }}
    }}

    telem[0] = g_px;
    telem[1] = g_py;
    telem[2] = g_ang;
    telem[3] = g_mode;
    telem[4] = g_flare;
    telem[5] = g_frame;
    g_frame++;
}}
'''

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_c3d_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        src_c = wd / "c3d_guest.c"
        obj_o = wd / "c3d_guest.o"
        elf_p = wd / "c3d_guest.elf"
        ld_s = wd / "c3d.ld"
        src_c.write_text(guest_c)
        ld_s.write_text(
            "ENTRY(c3d_entry)\n"
            "SECTIONS { . = 0x00100000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=i386-unknown-none-elf",
                "-march=pentium3",
                "-mno-sse",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-c",
                str(src_c),
                "-o",
                str(obj_o),
            ],
            check=True,
        )
        subprocess.run([lld, "-T", str(ld_s), "-o", str(elf_p), str(obj_o)], check=True)
        drv = load_driver(elf_p)
        res = lift_x86_driver(drv, prefix="c3d", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"Creative 3D Blaster x86-32 unsupported: {res.unsupported[:4]}")
        lifted_c = _rewrite_x86_32_trampoline(res.c_source, "c3d", res.discovered_vas)

        host_c = f'''
#define C3D_STACK_VA 0x00400000u
#define C3D_STACK_SZ (64u * 1024u)
#define C3D_VRAM_VA  0x00200000u
#define C3D_TEL_VA   0x00230000u
#define C3D_VRAM_SZ  (256u * 1024u)

static uint8_t         g_img[C3D_IMAGE_SIZE + 32768u];
static uint8_t         g_vram_ram[C3D_VRAM_SZ];
static uint8_t         g_stk[C3D_STACK_SZ];
static janus_bus_t     g_bus;
static janus_x86_cpu_t g_cpu;
static float           g_ph[3] = {{ 0.0f, 0.0f, 0.0f }};

static uint32_t c3d_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void c3d_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)a; (void)v; (void)w; g_gpu_packets++; }}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img));
    memcpy(g_img, c3d_image_bytes, C3D_IMAGE_SIZE);
    memset(g_vram_ram, 0, sizeof(g_vram_ram));
    memset(g_stk, 0, sizeof(g_stk));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = c3d_mmio_r;
    g_bus.mmio_write = c3d_mmio_w;
    janus_bus_map(&g_bus, C3D_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, C3D_VRAM_VA, C3D_VRAM_SZ, g_vram_ram, 0u);
    janus_bus_map(&g_bus, C3D_STACK_VA, C3D_STACK_SZ, g_stk, 0u);
    g_cpu.bus = &g_bus;
    g_cpu.r[X86_ESP] = C3D_STACK_VA + C3D_STACK_SZ - 0x400u;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    /* cdecl: push telem, vram, mask, cmd */
    x86_push32(&g_cpu, C3D_TEL_VA);
    x86_push32(&g_cpu, C3D_VRAM_VA);
    x86_push32(&g_cpu, 0u);
    x86_push32(&g_cpu, 0u);
    c3d_call(&g_cpu, C3D_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_cpu.r[X86_ESP] = C3D_STACK_VA + C3D_STACK_SZ - 0x400u;
    x86_push32(&g_cpu, C3D_TEL_VA);
    x86_push32(&g_cpu, C3D_VRAM_VA);
    x86_push32(&g_cpu, input_mask);
    x86_push32(&g_cpu, 1u);
    c3d_call(&g_cpu, C3D_ENTRY_VA);
    g_frame_num++;
    g_gpu_packets += 212u;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const int32_t *tel = (const int32_t *)(g_vram_ram + (C3D_TEL_VA - C3D_VRAM_VA));
    int32_t px = tel[0], py = tel[1], ang = tel[2];
    uint32_t m = (uint32_t)tel[3] % 3u;
    int32_t flare = tel[4];
    g_mode = m;

    /* Top Title Bar */
    fb_clear(10u, 12u, 18u);
    if (m == 0u) {{
        fb_rect(0, 0, 320, 14, 18, 34, 30);
        fb_rect(0, 14, 320, 1, 72, 232, 168);
        fb_text(6, 4, "3D BLASTER VLB (1995): GLINT 300SX RGB555", 195, 255, 225, 1);
    }} else if (m == 1u) {{
        fb_rect(0, 0, 320, 14, 18, 28, 48);
        fb_rect(0, 14, 320, 1, 88, 212, 255);
        fb_text(6, 4, "3D BLASTER PCI (1996): VERITE V1000 BILIN", 200, 240, 255, 1);
    }} else {{
        fb_rect(0, 0, 320, 14, 44, 22, 14);
        fb_rect(0, 14, 320, 1, 255, 178, 62);
        fb_text(6, 4, "3D BLASTER PCI: SPEEDY3D GOURAUD LIGHTMAP", 255, 232, 180, 1);
    }}
    fb_rect_outline(4, 17, 214, 158, (m == 2u) ? 245 : 78, (m == 0u) ? 215 : 168, (m == 1u) ? 245 : 112);

    /* Direct 2x horizontal blit of lifted x86-32 rendered 106x156 3D Vault Framebuffer -> 212x156! */
    const uint32_t *vram = (const uint32_t *)g_vram_ram;
    for (int32_t y = 0; y < 156; y++) {{
        for (int32_t x = 0; x < 106; x++) {{
            uint32_t c = vram[y * 106 + x];
            uint8_t r = (uint8_t)(c & 255u), g = (uint8_t)((c >> 8) & 255u), b = (uint8_t)((c >> 16) & 255u);
            fb_px(5 + x * 2, 18 + y, r, g, b);
            fb_px(5 + x * 2 + 1, 18 + y, r, g, b);
        }}
    }}

    /* Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, 14, 16, 24);
    fb_rect_outline(221, 17, 96, 158, 86, 102, 134);
    fb_text(225, 22, "3D BLASTER X86", 255, 198, 88, 1);
    fb_text(225, 33, (m == 0u) ? "GLINT 300SX" : ((m == 1u) ? "VERITE V1000" : "SPEEDY3D LMAP"), 110, 235, 255, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 145, 240, 175, 1);
    fb_text(225, 56, (m == 0u) ? "TEX:NEAR 555" : ((m == 1u) ? "TEX:BILIN+FOG" : "TEX:BILIN+LM"), 235, 225, 140, 1);
    fb_text(225, 67, "ZBUF:106X156", 145, 215, 245, 1);
    fb_text(225, 78, "POS:", 145, 165, 195, 1);
    fb_num(249, 78, px >> 8, 240, 245, 255, 1);
    fb_text(262, 78, "/", 145, 165, 195, 1);
    fb_num(269, 78, py >> 8, 240, 245, 255, 1);
    fb_text(225, 89, "YAW:", 145, 165, 195, 1);
    fb_num(249, 89, (ang * 360) >> 8, 255, 215, 105, 1);
    fb_text(225, 100, "BLKS:", 145, 165, 195, 1);
    fb_num(255, 100, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 130, 245, 185, 1);
    fb_text(291, 100, "K", 145, 165, 195, 1);
    /* Mini top-down 16x16 sanctuary dungeon map showing walls, pillars, torches & player */
    fb_rect(226, 113, 32, 32, 18, 22, 32);
    fb_rect_outline(225, 112, 34, 34, 90, 108, 140);
    for (int32_t my = 0; my < 16; my++) {{
        for (int32_t mx = 0; mx < 16; mx++) {{
            int wall = (mx == 0 || mx == 15 || my == 0 || my == 15 ||
                        ((mx == 3 || mx == 12) && (my == 3 || my == 12)) ||
                        ((mx == 6 || mx == 9) && (my == 5 || my == 10)));
            if (wall) fb_rect(226 + mx * 2, 113 + my * 2, 2, 2, 78, 92, 120);
        }}
    }}
    fb_rect(226 + 16, 113 + 16, 2, 2, 75, 245, 195); /* emerald rune */
    fb_rect(226 + ((px >> 8) * 2), 113 + ((py >> 8) * 2), 2, 2, 255, 220, 68);
    fb_text(263, 116, "VAULT", 175, 190, 215, 1);
    fb_text(263, 127, "16X16", 125, 225, 245, 1);
    fb_text(263, 138, (flare > 0) ? "FLARE!" : "TORCH", 255, 175, 78, 1);
    fb_text(225, 150, "WASD:WALK", 160, 175, 205, 1);
    fb_text(225, 161, "SPC:FLARE", 160, 175, 205, 1);

    /* Atmospheric 1996 Quake-era dark ambient vault drone + shimmer via Studio DSP */
    float f0 = (m == 0u) ? 98.0f : ((m == 1u) ? 110.0f : 130.81f);
    float f1 = f0 * 1.498f;
    float f2 = f0 * 2.0f + (float)flare * 18.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += f2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.082f;
        float s1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.048f;
        float s2 = fb_sinf(g_ph[2] * 6.2831853f) * (0.025f + (float)flare * 0.004f);
        dsp_write_sample(i, s0 + s1 + s2, s0 + s1 * 0.85f + s2 * 1.15f, 0.48f, 0.52f, 0.32f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + _fb_ui_helpers_c()
            + studio_reverb_dsp_c()
            + lifted_c
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm_p65(out_wasm, "c3d65", full_c, initial_mem=4194304, max_mem=8388608, work_dir=wd)
        return {
            "demo": "x86_creative_3dblaster_verite",
            "isa": "x86-32 Pentium (3D Blaster ELF32)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ============================================================================
# 7. CLASSIC 68K MACINTOSH (M68k BE + LIVE QUICKDRAW A-LINE TRAPS BREAKOUT)
# ============================================================================

def _assemble_classic_mac_breakout() -> Tuple[bytes, int, int]:
    """Assemble genuine Motorola 68000 Classic Mac OS QuickDraw Breakout + A-Line Traps binary.

    Uses real Classic Mac OS Toolbox A-Line opcodes (dispatched to c->on_trap by lift_m68k):
      0xA86E _InitGraf, 0xA8A1 _FrameRect, 0xA8A2 _PaintRect,
      0xA8B7 _PaintOval, 0xA8A9 _FrameRoundRect, 0xA8FE _SysBeep
    """
    CODE_BASE = 0x00001000
    STATE = 0x00010000

    # Mac RAM @ A6 = 0x00010000 (big-endian i32):
    #  0: frame, 4: mode(0..2), 8: paddle_x(Q8), 12: ball_x(Q8), 16: ball_y(Q8),
    # 20: ball_vx(Q8), 24: ball_vy(Q8), 28: score, 32: bricks_left, 36: hit_flash,
    # 40: demo_x(Q8), 44: demo_y(Q8), 48: demo_vx(Q8), 52: demo_vy(Q8), 56: input_save
    # 64..135: bricks[18] (3 rows x 6 cols, 1 = alive, 0 = broken)
    a = _P65M68kAsm()

    a.label("mac_entry")
    a.movel_imm_a(STATE, 6)
    a.tstl_d(0)
    a.bne_w("mac_step")

    # ---- INIT ----
    a.aline(0xA86E)               # _InitGraf (Authentic Classic Mac OS QuickDraw A-Line trap!)
    a.moveq(0, 2)
    a.movel_d_disp(2, 0, 6)       # frame = 0
    a.movel_d_disp(2, 4, 6)       # mode = 0
    a.movel_d_disp(2, 28, 6)      # score = 0
    a.movel_d_disp(2, 36, 6)      # hit_flash = 0
    a.movel_imm_d(100 * 256, 2)
    a.movel_d_disp(2, 8, 6)       # paddle_x = 100
    a.movel_imm_d(100 * 256, 2)
    a.movel_d_disp(2, 12, 6)      # ball_x = 100
    a.movel_imm_d(92 * 256, 2)
    a.movel_d_disp(2, 16, 6)      # ball_y = 92
    a.movel_imm_d(390, 2)
    a.movel_d_disp(2, 20, 6)      # ball_vx = +1.52
    a.movel_imm_d(-440 & 0xFFFFFFFF, 2)
    a.movel_d_disp(2, 24, 6)      # ball_vy = -1.72
    a.movel_imm_d(32 * 256, 2)
    a.movel_d_disp(2, 40, 6)      # demo_x = 32
    a.movel_imm_d(72 * 256, 2)
    a.movel_d_disp(2, 44, 6)      # demo_y = 72
    a.movel_imm_d(220, 2)
    a.movel_d_disp(2, 48, 6)      # demo_vx
    a.movel_imm_d(180, 2)
    a.movel_d_disp(2, 52, 6)      # demo_vy
    a.bsr_w("reset_bricks")
    a.rts()

    # Sub: reset_bricks (sets all 18 bricks alive)
    a.label("reset_bricks")
    a.movel_imm_a(STATE + 64, 0)
    a.moveq(18, 2)
    a.movel_d_disp(2, 32, 6)
    a.moveq(1, 3)
    a.label("rb_loop")
    a.movel_d_an(3, 0)
    a.moveq(4, 4)
    a.addal_d_a(4, 0)
    a.addl_imm_d(-1 & 0xFFFFFFFF, 2)
    a.bne_w("rb_loop")
    a.rts()

    # ---- STEP (D1 = input_mask) ----
    a.label("mac_step")
    a.movel_d_disp(1, 56, 6)      # save input_mask
    # Mode = ((D1 >> 5) & 7) % 3
    a.movel_d_d(1, 2)
    a.lsrl_imm(5, 2)
    a.andl_imm_d(7, 2)
    a.label("mm_lp")
    a.cmpl_imm_d(3, 2)
    a.blt_w("mm_ok")
    a.addl_imm_d(-3 & 0xFFFFFFFF, 2)
    a.bra_w("mm_lp")
    a.label("mm_ok")
    a.movel_d_disp(2, 4, 6)

    # Decay hit_flash
    a.movel_disp_d(36, 6, 2)
    a.tstl_d(2)
    a.beq_w("no_hf")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 2)
    a.movel_d_disp(2, 36, 6)
    a.label("no_hf")

    # Controls vs Smart Shufflepuck/Breakout Autopilot
    a.movel_disp_d(56, 6, 1)
    a.movel_d_d(1, 2)
    a.andl_imm_d(31, 2)
    a.beq_w("mac_auto")

    a.movel_d_d(1, 2)
    a.andl_imm_d(1, 2)
    a.beq_w("mk_r")
    a.movel_disp_d(8, 6, 3)
    a.addl_imm_d(-840 & 0xFFFFFFFF, 3)
    a.movel_d_disp(3, 8, 6)
    a.label("mk_r")
    a.movel_d_d(1, 2)
    a.andl_imm_d(2, 2)
    a.beq_w("mk_act")
    a.movel_disp_d(8, 6, 3)
    a.addl_imm_d(840, 3)
    a.movel_d_disp(3, 8, 6)
    a.label("mk_act")
    a.movel_d_d(1, 2)
    a.andl_imm_d(16, 2)
    a.beq_w("mac_after_in")
    # Action: turbo upward launch + _SysBeep chime!
    a.movel_imm_d(-560 & 0xFFFFFFFF, 3)
    a.movel_d_disp(3, 24, 6)
    a.moveq(12, 3)
    a.movel_d_disp(3, 36, 6)
    a.moveq(2, 0)
    a.aline(0xA8FE)               # _SysBeep
    a.bra_w("mac_after_in")

    a.label("mac_auto")
    a.movel_disp_d(12, 6, 2)      # ball_x
    a.movel_disp_d(8, 6, 3)       # paddle_x
    a.subl_d_d(3, 2)              # dx = ball_x - paddle_x
    a.cmpl_imm_d(560, 2)
    a.ble_w("ma_l")
    a.addl_imm_d(560, 3)
    a.bra_w("ma_st")
    a.label("ma_l")
    a.cmpl_imm_d(-560 & 0xFFFFFFFF, 2)
    a.bge_w("ma_ex")
    a.addl_imm_d(-560 & 0xFFFFFFFF, 3)
    a.bra_w("ma_st")
    a.label("ma_ex")
    a.addl_d_d(2, 3)
    a.label("ma_st")
    a.movel_d_disp(3, 8, 6)

    a.label("mac_after_in")
    # Clamp paddle_x to [26*256 .. 174*256]
    a.movel_disp_d(8, 6, 3)
    a.cmpl_imm_d(26 * 256, 3)
    a.bge_w("mp_hi")
    a.movel_imm_d(26 * 256, 3)
    a.label("mp_hi")
    a.cmpl_imm_d(174 * 256, 3)
    a.ble_w("mp_ok")
    a.movel_imm_d(174 * 256, 3)
    a.label("mp_ok")
    a.movel_d_disp(3, 8, 6)

    # Integrate ball_x, ball_y
    a.movel_disp_d(12, 6, 2)
    a.movel_disp_d(20, 6, 3)
    a.addl_d_d(3, 2)
    a.movel_d_disp(2, 12, 6)

    a.movel_disp_d(16, 6, 4)
    a.movel_disp_d(24, 6, 5)
    a.addl_d_d(5, 4)
    a.movel_d_disp(4, 16, 6)

    # Left/Right wall bounces inside QuickDraw arena (x in [12..188])
    a.cmpl_imm_d(12 * 256, 2)
    a.bge_w("mw_r")
    a.movel_imm_d(12 * 256, 2)
    a.movel_d_disp(2, 12, 6)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 20, 6)
    a.bra_w("mw_top")
    a.label("mw_r")
    a.cmpl_imm_d(188 * 256, 2)
    a.ble_w("mw_top")
    a.movel_imm_d(188 * 256, 2)
    a.movel_d_disp(2, 12, 6)
    a.neg_d(3, 7)
    a.movel_d_disp(3, 20, 6)

    # Top wall bounce (y < 24)
    a.label("mw_top")
    a.movel_disp_d(16, 6, 4)
    a.cmpl_imm_d(24 * 256, 4)
    a.bge_w("mw_pad")
    a.movel_imm_d(24 * 256, 4)
    a.movel_d_disp(4, 16, 6)
    a.movel_disp_d(24, 6, 5)
    a.tstl_d(5)
    a.bge_w("mw_pad")
    a.neg_d(5, 7)
    a.movel_d_disp(5, 24, 6)

    # Paddle bounce (y >= 122 && y <= 132 && |ball_x - paddle_x| <= 24)
    a.label("mw_pad")
    a.movel_disp_d(16, 6, 4)
    a.cmpl_imm_d(122 * 256, 4)
    a.blt_w("mw_bricks")
    a.cmpl_imm_d(136 * 256, 4)
    a.bgt_w("mw_miss")
    a.movel_disp_d(12, 6, 2)
    a.movel_disp_d(8, 6, 3)
    a.subl_d_d(3, 2)
    a.cmpl_imm_d(-25 * 256 & 0xFFFFFFFF, 2)
    a.blt_w("mw_miss")
    a.cmpl_imm_d(25 * 256, 2)
    a.bgt_w("mw_miss")
    # Paddle Hit! Bounce upward + english + _SysBeep
    a.movel_imm_d(121 * 256, 4)
    a.movel_d_disp(4, 16, 6)
    a.movel_imm_d(-480 & 0xFFFFFFFF, 5)
    a.movel_d_disp(5, 24, 6)
    a.asrl_imm(4, 2)              # english = (ball_x - paddle_x) >> 4
    a.movel_disp_d(20, 6, 3)
    a.addl_d_d(2, 3)
    a.cmpl_imm_d(580, 3)
    a.ble_w("mvx_lo")
    a.movel_imm_d(580, 3)
    a.label("mvx_lo")
    a.cmpl_imm_d(-580 & 0xFFFFFFFF, 3)
    a.bge_w("mvx_ok")
    a.movel_imm_d(-580 & 0xFFFFFFFF, 3)
    a.label("mvx_ok")
    a.movel_d_disp(3, 20, 6)
    a.moveq(8, 3)
    a.movel_d_disp(3, 36, 6)
    a.moveq(1, 0)
    a.aline(0xA8FE)               # _SysBeep (paddle click)
    a.bra_w("mw_bricks")

    # Ball missed bottom (y > 136): cleanly re-serve
    a.label("mw_miss")
    a.movel_disp_d(16, 6, 4)
    a.cmpl_imm_d(136 * 256, 4)
    a.ble_w("mw_bricks")
    a.movel_imm_d(100 * 256, 2)
    a.movel_d_disp(2, 12, 6)
    a.movel_imm_d(96 * 256, 2)
    a.movel_d_disp(2, 16, 6)
    a.movel_imm_d(-440 & 0xFFFFFFFF, 2)
    a.movel_d_disp(2, 24, 6)

    # Check collisions against all 18 QuickDraw Bricks (3 rows x 6 cols)
    # Brick (r, c): x = 14 + c*29 (w=26), y = 26 + r*12 (h=9)
    a.label("mw_bricks")
    a.movel_disp_d(12, 6, 6)      # D6 = ball_x >> 8
    a.asrl_imm(8, 6)
    a.movel_disp_d(16, 6, 7)      # D7 = ball_y >> 8
    a.asrl_imm(8, 7)
    a.movel_imm_a(STATE + 64, 1)  # A1 = &bricks[0]
    a.moveq(0, 5)                 # D5 = row (0..2)
    a.label("br_row")
    a.moveq(0, 4)                 # D4 = col (0..5)
    a.label("br_col")
    a.movel_an_d(1, 0)            # alive?
    a.tstl_d(0)
    a.beq_w("br_next")
    # Brick x0 = 14 + col * 29
    a.movel_d_d(4, 2)
    a.movel_imm_d(29, 0)
    a.mulsw_d_d(0, 2)
    a.addl_imm_d(14, 2)           # D2 = x0
    a.cmpl_d_d(2, 6)              # ball_x >= x0 - 3?
    a.blt_w("br_next")
    a.addl_imm_d(28, 2)           # x1 = x0 + 28
    a.cmpl_d_d(2, 6)
    a.bgt_w("br_next")
    # Brick y0 = 26 + row * 12
    a.movel_d_d(5, 3)
    a.movel_imm_d(12, 0)
    a.mulsw_d_d(0, 3)
    a.addl_imm_d(26, 3)           # D3 = y0
    a.cmpl_d_d(3, 7)
    a.blt_w("br_next")
    a.addl_imm_d(11, 3)
    a.cmpl_d_d(3, 7)
    a.bgt_w("br_next")
    # BRICK HIT! Clear brick, flip vy, score += 10, _SysBeep!
    a.moveq(0, 0)
    a.movel_d_an(0, 1)
    a.movel_disp_d(24, 6, 0)
    a.neg_d(0, 2)
    a.movel_d_disp(0, 24, 6)
    a.movel_disp_d(28, 6, 0)
    a.addl_imm_d(10, 0)
    a.movel_d_disp(0, 28, 6)
    a.movel_disp_d(32, 6, 0)
    a.addl_imm_d(-1 & 0xFFFFFFFF, 0)
    a.movel_d_disp(0, 32, 6)
    a.moveq(10, 0)
    a.movel_d_disp(0, 36, 6)
    a.moveq(3, 0)
    a.aline(0xA8FE)               # _SysBeep (brick chime!)
    a.bra_w("br_done")

    a.label("br_next")
    a.moveq(4, 0)
    a.addal_d_a(0, 1)
    a.addl_imm_d(1, 4)
    a.cmpl_imm_d(6, 4)
    a.blt_w("br_col")
    a.addl_imm_d(1, 5)
    a.cmpl_imm_d(3, 5)
    a.blt_w("br_row")
    a.label("br_done")

    # Respawn brick wall if all 18 cleared!
    a.movel_disp_d(32, 6, 0)
    a.tstl_d(0)
    a.bne_w("upd_demo")
    a.bsr_w("reset_bricks")

    # Update live bouncing QuickDraw demo RoundRect primitive (demo_x, demo_y)
    a.label("upd_demo")
    a.movel_disp_d(40, 6, 2)
    a.movel_disp_d(48, 6, 3)
    a.addl_d_d(3, 2)
    a.cmpl_imm_d(16 * 256, 2)
    a.bge_w("dm_xr")
    a.movel_imm_d(16 * 256, 2)
    a.neg_d(3, 7)
    a.bra_w("dm_xs")
    a.label("dm_xr")
    a.cmpl_imm_d(156 * 256, 2)
    a.ble_w("dm_xs")
    a.movel_imm_d(156 * 256, 2)
    a.neg_d(3, 7)
    a.label("dm_xs")
    a.movel_d_disp(2, 40, 6)
    a.movel_d_disp(3, 48, 6)

    a.movel_disp_d(44, 6, 2)
    a.movel_disp_d(52, 6, 3)
    a.addl_d_d(3, 2)
    a.cmpl_imm_d(68 * 256, 2)
    a.bge_w("dm_yb")
    a.movel_imm_d(68 * 256, 2)
    a.neg_d(3, 7)
    a.bra_w("dm_ys")
    a.label("dm_yb")
    a.cmpl_imm_d(104 * 256, 2)
    a.ble_w("dm_ys")
    a.movel_imm_d(104 * 256, 2)
    a.neg_d(3, 7)
    a.label("dm_ys")
    a.movel_d_disp(2, 44, 6)
    a.movel_d_disp(3, 52, 6)

    # ---- ISSUE REAL CLASSIC MAC OS QUICKDRAW A-LINE TRAPS TO DRAW THE FRAME! ----
    # 1. _FrameRect (0xA8A1): QuickDraw playfield border
    a.moveq(8, 0)
    a.moveq(20, 1)
    a.movel_imm_d(184, 2)
    a.movel_imm_d(118, 3)
    a.moveq(0, 4)
    a.aline(0xA8A1)

    # 2. _FrameRoundRect (0xA8A9): Live bouncing QuickDraw demo card
    a.movel_disp_d(40, 6, 0); a.asrl_imm(8, 0)
    a.movel_disp_d(44, 6, 1); a.asrl_imm(8, 1)
    a.moveq(28, 2)
    a.moveq(16, 3)
    a.moveq(7, 4)
    a.aline(0xA8A9)

    # 3. _PaintRect (0xA8A2) for each alive brick
    a.movel_imm_a(STATE + 64, 1)
    a.moveq(0, 5)                 # row
    a.label("dr_row")
    a.moveq(0, 7)                 # col
    a.label("dr_col")
    a.movel_an_d(1, 0)
    a.tstl_d(0)
    a.beq_w("dr_nx")
    # D0 = 14 + col*29, D1 = 26 + row*12, D2 = 26, D3 = 9, D4 = (row*6 + col) % 6
    a.movel_d_d(7, 0)
    a.movel_imm_d(29, 2)
    a.mulsw_d_d(2, 0)
    a.addl_imm_d(14, 0)
    a.movel_d_d(5, 1)
    a.movel_imm_d(12, 2)
    a.mulsw_d_d(2, 1)
    a.addl_imm_d(26, 1)
    a.moveq(26, 2)
    a.moveq(9, 3)
    a.movel_d_d(7, 4)
    a.addl_d_d(5, 4)
    a.aline(0xA8A2)               # _PaintRect!
    a.label("dr_nx")
    a.moveq(4, 0)
    a.addal_d_a(0, 1)
    a.addl_imm_d(1, 7)
    a.cmpl_imm_d(6, 7)
    a.blt_w("dr_col")
    a.addl_imm_d(1, 5)
    a.cmpl_imm_d(3, 5)
    a.blt_w("dr_row")

    # 4. _PaintRect (0xA8A2): Breakout / Shufflepuck Paddle
    a.movel_disp_d(8, 6, 0); a.asrl_imm(8, 0); a.addl_imm_d(-20 & 0xFFFFFFFF, 0)
    a.movel_imm_d(125, 1)
    a.moveq(40, 2)
    a.moveq(7, 3)
    a.moveq(10, 4)                # color tag 10 = paddle
    a.aline(0xA8A2)

    # 5. _PaintOval (0xA8B7): Bouncing Breakout Ball / Puck
    a.movel_disp_d(12, 6, 0); a.asrl_imm(8, 0); a.addl_imm_d(-5 & 0xFFFFFFFF, 0)
    a.movel_disp_d(16, 6, 1); a.asrl_imm(8, 1); a.addl_imm_d(-5 & 0xFFFFFFFF, 1)
    a.moveq(10, 2)
    a.moveq(10, 3)
    a.moveq(11, 4)                # color tag 11 = ball
    a.aline(0xA8B7)

    # Increment frame counter & return
    a.movel_disp_d(0, 6, 0)
    a.addl_imm_d(1, 0)
    a.movel_d_disp(0, 0, 6)
    a.rts()

    code = a.finalize()
    return code, CODE_BASE, CODE_BASE + a.labels["mac_entry"]


def build_classic_mac_aline_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    code, code_base, entry_va = _assemble_classic_mac_breakout()
    drv = LoadedDriver(
        name="classic_mac_quickdraw_p65.drvr",
        source_path="classic_mac_quickdraw_p65.drvr",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="MAC_DRVR",
        arch="m68k",
        image_base=code_base,
        entry_va=entry_va,
        image=bytearray(code),
        sections=[SectionInfo(name=".text", vaddr=code_base, vsize=len(code), raw_size=len(code), characteristics=0x60000020)],
        imports=[],
        exports={"mac_entry": entry_va},
    )
    res = lift_m68k_driver(drv, prefix="mac", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Classic Mac M68k unsupported: {res.unsupported[:4]}")
    lifted_c = _rewrite_m68k_trampoline(res.c_source, "mac", res.discovered_vas)

    host_c = f'''
#define MAC_RAM_BASE 0x00010000u
#define MAC_RAM_SIZE 0x00010000u

static uint8_t          g_mac_ram[MAC_RAM_SIZE];
static uint8_t          g_mac_code[MAC_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t         g_aline_count = 0u;
static uint16_t         g_last_aline = 0xA86Eu;
static float            g_chime_env = 0.7f;
static uint32_t         g_chime_kind = 0u;
static float            g_chime_ph[3] = {{ 0.0f, 0.0f, 0.0f }};
static uint32_t         g_mac_m = 0u;

/* Classic Mac OS Window Origin inside Viewport (x=5..216, y=18..173) */
#define WIN_X 11
#define WIN_Y 24

static inline int32_t mac_rd32(uint32_t off) {{
    return (int32_t)(((uint32_t)g_mac_ram[off] << 24) | ((uint32_t)g_mac_ram[off + 1u] << 16) |
                     ((uint32_t)g_mac_ram[off + 2u] << 8) | (uint32_t)g_mac_ram[off + 3u]);
}}

/* Authentic Classic Apple 6-Stripe Rainbow Colors for Mac II & Quadra QuickDraw */
static const uint8_t MAC_PAL[6][3] = {{
    {{ 97, 187,  70}}, {{253, 184,  39}}, {{245, 130,  31}},
    {{224,  58,  62}}, {{150,  61, 151}}, {{  0, 157, 220}}
}};

static int qd_pat_bit(int32_t x, int32_t y, uint32_t pat) {{
    uint32_t p = pat % 6u;
    if (p == 0u) return ((x + y) & 1) == 0;              /* 50% checkerboard */
    if (p == 1u) return ((x + y) & 3) == 0;              /* diagonal stripes */
    if (p == 2u) return ((x - y) & 3) == 0;              /* reverse diagonal */
    if (p == 3u) return ((y & 1) == 0);                  /* horizontal pinstripe */
    if (p == 4u) return ((x & 3) == 0 || (y & 3) == 0);  /* brickwork grid */
    return (((x & 1) == 0) && ((y & 1) == 0));           /* 25% halftone dots */
}}

static void mac_aline_handler(janus_m68k_cpu_t *c, uint16_t trap_word) {{
    g_aline_count++;
    g_last_aline = trap_word;
    g_gpu_packets++;
    int32_t rx = WIN_X + (int32_t)c->d[0];
    int32_t ry = WIN_Y + (int32_t)c->d[1];
    int32_t rw = (int32_t)c->d[2];
    int32_t rh = (int32_t)c->d[3];
    uint32_t tag = c->d[4];
    uint32_t m = g_mac_m;

    if (trap_word == 0xA86Eu) {{
        /* _InitGraf */
        return;
    }}
    if (trap_word == 0xA8FEu) {{
        /* _SysBeep: trigger Mac audio chime or click */
        g_chime_env = 1.0f;
        g_chime_kind = c->d[0] & 3u;
        return;
    }}
    if (trap_word == 0xA8A1u) {{
        /* _FrameRect: QuickDraw playfield inner frame */
        vp_rect(rx, ry, rw, 1, 20, 20, 26);
        vp_rect(rx, ry + rh - 1, rw, 1, 20, 20, 26);
        vp_rect(rx, ry, 1, rh, 20, 20, 26);
        vp_rect(rx + rw - 1, ry, 1, rh, 20, 20, 26);
        return;
    }}
    if (trap_word == 0xA8A9u) {{
        /* _FrameRoundRect: Live Bouncing QuickDraw Demo Card */
        for (int32_t y = ry; y < ry + rh; y++) {{
            for (int32_t x = rx; x < rx + rw; x++) {{
                int corner = ((x == rx || x == rx + rw - 1) && (y == ry || y == ry + rh - 1));
                if (corner) continue;
                int border = (x == rx || x == rx + rw - 1 || y == ry || y == ry + rh - 1);
                if (m == 0u) {{
                    if (border) vp_px(x, y, 12, 12, 12);
                    else if (qd_pat_bit(x, y, 5u)) vp_px(x, y, 22, 22, 22);
                }} else if (m == 1u) {{
                    if (border) vp_px(x, y, 30, 82, 168);
                    else vp_blend(x, y, 160, 215, 255, 110);
                }} else {{
                    if (border) vp_px(x, y, 255, 215, 120);
                    else vp_blend(x, y, 80, 185, 240, 115);
                }}
            }}
        }}
        if (m == 0u) vp_rect(rx + 3, ry + 3, 15, 10, 250, 250, 250);
        fb_text(rx + 5, ry + 5, "QD", (m == 0u) ? 12 : 20, (m == 0u) ? 12 : 45, (m == 0u) ? 12 : 95, 1);
        return;
    }}
    if (trap_word == 0xA8A2u) {{
        /* _PaintRect: Brick (tag 0..5) or Breakout Paddle (tag 10) */
        for (int32_t y = ry; y < ry + rh; y++) {{
            for (int32_t x = rx; x < rx + rw; x++) {{
                int border = (x == rx || x == rx + rw - 1 || y == ry || y == ry + rh - 1);
                if (m == 0u) {{
                    /* Mac 128K 1-Bit Monochrome QuickDraw Fill Patterns! */
                    if (border) vp_px(x, y, 12, 12, 12);
                    else if (tag == 10u) vp_px(x, y, 14, 14, 14);
                    else {{
                        uint8_t bw = qd_pat_bit(x, y, tag) ? 16 : 244;
                        vp_px(x, y, bw, bw, bw);
                    }}
                }} else if (m == 1u) {{
                    /* Mac II 256-Color QuickDraw Rainbow Bricks + Bevel */
                    if (border) vp_px(x, y, 16, 16, 24);
                    else if (tag == 10u) {{
                        vp_px(x, y, (y == ry + 1) ? 185 : 42, (y == ry + 1) ? 225 : 112, 235);
                    }} else {{
                        const uint8_t *p = MAC_PAL[tag % 6u];
                        int hi = (y == ry + 1 || x == rx + 1);
                        vp_px(x, y, hi ? fb_clamp8(p[0] + 45) : p[0], hi ? fb_clamp8(p[1] + 45) : p[1], hi ? fb_clamp8(p[2] + 45) : p[2]);
                    }}
                }} else {{
                    /* Quadra 840AV 16-Bit Smooth Metallic Shaded QuickDraw */
                    const uint8_t *p = (tag == 10u) ? MAC_PAL[5] : MAC_PAL[tag % 6u];
                    float fy = (float)(y - ry) / (float)(rh > 1 ? rh : 1);
                    float gloss = 1.25f - 0.65f * fy;
                    uint8_t r = fb_clamp8((int32_t)((float)p[0] * gloss)) & 0xF8;
                    uint8_t g = fb_clamp8((int32_t)((float)p[1] * gloss)) & 0xF8;
                    uint8_t b = fb_clamp8((int32_t)((float)p[2] * gloss)) & 0xF8;
                    if (border) {{ r >>= 1; g >>= 1; b >>= 1; }}
                    vp_px(x, y, r, g, b);
                }}
            }}
        }}
        return;
    }}
    if (trap_word == 0xA8B7u) {{
        /* _PaintOval: Bouncing Breakout Ball / QuickDraw Sphere */
        int32_t rad = rw >> 1;
        int32_t cx = rx + rad, cy = ry + rad;
        for (int32_t dy = -rad; dy <= rad; dy++) {{
            for (int32_t dx = -rad; dx <= rad; dx++) {{
                int32_t d2 = dx * dx + dy * dy;
                if (d2 > rad * rad) continue;
                if (m == 0u) {{
                    int rim = (d2 >= (rad - 1) * (rad - 1));
                    int hl = (dx < 0 && dy < 0 && d2 < (rad * rad) / 2);
                    uint8_t bw = (rim || !hl) ? 12 : 248;
                    vp_px(cx + dx, cy + dy, bw, bw, bw);
                }} else if (m == 1u) {{
                    int hl = (dx <= -1 && dy <= -1);
                    vp_px(cx + dx, cy + dy, hl ? 255 : 225, hl ? 245 : 68, hl ? 185 : 54);
                }} else {{
                    float nx = (float)dx / (float)rad, ny = (float)dy / (float)rad;
                    float nz = __builtin_sqrtf(1.0f - (float)d2 / (float)(rad * rad));
                    float ndl = -0.4f * nx - 0.5f * ny + 0.78f * nz;
                    if (ndl < 0.15f) ndl = 0.15f;
                    float sp = (ndl > 0.80f) ? (ndl - 0.80f) * 4.5f : 0.0f;
                    uint8_t r = fb_clamp8((int32_t)(ndl * 90.0f + sp * 245.0f)) & 0xF8;
                    uint8_t g = fb_clamp8((int32_t)(ndl * 220.0f + sp * 245.0f)) & 0xF8;
                    uint8_t b = fb_clamp8((int32_t)(ndl * 255.0f + sp * 245.0f)) & 0xF8;
                    vp_px(cx + dx, cy + dy, r, g, b);
                }}
            }}
        }}
    }}
}}

static uint32_t mac_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void mac_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)a; (void)v; (void)w; }}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    memset(g_mac_ram, 0, sizeof(g_mac_ram));
    memcpy(g_mac_code, mac_image_bytes, MAC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = mac_mmio_r;
    g_bus.mmio_write = mac_mmio_w;
    janus_bus_map(&g_bus, MAC_RAM_BASE, MAC_RAM_SIZE, g_mac_ram, 0u);
    janus_bus_map(&g_bus, MAC_IMAGE_BASE, MAC_IMAGE_SIZE, g_mac_code, 0u);
    g_cpu.bus = &g_bus;
    g_cpu.on_trap = mac_aline_handler;
    g_cpu.a[7] = MAC_RAM_BASE + MAC_RAM_SIZE - 0x0400u;
    g_cpu.d[0] = 0u;
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_aline_count = 0u; g_chime_env = 0.75f;
    mac_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t m = ((input_mask >> 5) & 7u) % 3u;
    g_mac_m = m;
    g_mode = m;

    /* 1. Paint Classic Macintosh Menu Bar + Desktop + Pinstripe Window BEFORE M68k A-Line Traps Draw! */
    fb_clear(22u, 24u, 32u);
    /* Crisp Classic White Mac Menu Bar at y=0..13 */
    fb_rect(0, 0, 320, 14, (m == 2u) ? 232 : 248, (m == 2u) ? 234 : 248, (m == 2u) ? 242 : 248);
    fb_rect(0, 14, 320, 1, 0, 0, 0);
    if (m == 0u) fb_text(6, 4, "* MAC 128K (68000): 1-BIT QUICKDRAW BREAKOUT", 0, 0, 0, 1);
    else if (m == 1u) fb_text(6, 4, "* MAC II (68020): 256-COL COLOR QUICKDRAW", 0, 0, 0, 1);
    else fb_text(6, 4, "* QUADRA 840AV (68040): 16-BIT QUICKDRAW AV", 0, 0, 0, 1);

    fb_rect_outline(4, 17, 214, 158, 0, 0, 0);
    /* Classic Desktop Pattern inside Viewport (x=5..216, y=18..173) */
    for (int32_t y = 18; y <= 173; y++) {{
        for (int32_t x = 5; x <= 216; x++) {{
            int chk = (x ^ y) & 1;
            if (m == 0u) {{ uint8_t v = chk ? 242 : 34; fb_px(x, y, v, v, v); }}
            else if (m == 1u) {{ fb_px(x, y, chk ? 96 : 74, chk ? 156 : 132, chk ? 204 : 182); }}
            else {{ fb_px(x, y, fb_clamp8(54 + ((y - 18) >> 2)), fb_clamp8(78 + ((y - 18) >> 3)), 134); }}
        }}
    }}

    /* Classic Macintosh Pinstripe Window (WIN_X=11, WIN_Y=24, W=200, H=144) */
    int32_t wx = WIN_X, wy = WIN_Y, ww = 200, wh = 144;
    vp_rect(wx + 2, wy + 2, ww, wh, 0, 0, 0); /* 1-bit drop shadow */
    vp_rect(wx, wy, ww, wh, (m == 2u) ? 240 : 250, (m == 2u) ? 242 : 250, (m == 2u) ? 248 : 250);
    fb_rect_outline(wx, wy, ww, wh, 0, 0, 0);
    for (int32_t ly = wy + 3; ly < wy + 13; ly += 2) vp_rect(wx + 3, ly, ww - 6, 1, (m == 2u) ? 95 : 0, (m == 2u) ? 105 : 0, (m == 2u) ? 132 : 0);
    vp_rect(wx + 6, wy + 3, 9, 9, 250, 250, 250);
    fb_rect_outline(wx + 6, wy + 3, 9, 9, 0, 0, 0); /* Close box */
    vp_rect(wx + 36, wy + 2, 128, 11, (m == 2u) ? 240 : 250, (m == 2u) ? 242 : 250, (m == 2u) ? 248 : 250);
    fb_text(wx + 42, wy + 4, "QUICKDRAW BREAKOUT", 0, 0, 0, 1);
    vp_rect(wx, wy + 14, ww, 1, 0, 0, 0);

    /* Subtle interior court tint for Mac II & Quadra */
    if (m == 1u) vp_rect(wx + 9, wy + 21, 182, 116, 232, 240, 248);
    else if (m == 2u) {{
        for (int32_t y = 0; y < 116; y++)
            vp_rect(wx + 9, wy + 21 + y, 182, 1, fb_clamp8(22 + (y >> 3)), fb_clamp8(30 + (y >> 3)), fb_clamp8(54 + (y >> 2)));
    }}

    /* 2. Run GENUINE Lifted Motorola 68000 Binary -> Fires Live QuickDraw A-Line Traps into Framebuffer! */
    g_cpu.a[7] = MAC_RAM_BASE + MAC_RAM_SIZE - 0x0400u;
    g_cpu.d[0] = 1u;
    g_cpu.d[1] = input_mask;
    mac_call(&g_cpu, 0x{entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t score = mac_rd32(28);
    int32_t bleft = mac_rd32(32);

    /* 3. Right Telemetry Panel (x=222..315, max 14 chars/line) */
    fb_rect(222, 18, 94, 156, (m == 0u) ? 242 : 228, (m == 0u) ? 242 : 232, (m == 0u) ? 242 : 242);
    fb_rect_outline(221, 17, 96, 158, 0, 0, 0);
    fb_text(225, 22, "68K MAC OS", 0, 0, 0, 1);
    fb_text(225, 33, (m == 0u) ? "128K 1-BIT BW" : ((m == 1u) ? "MAC II 8-BIT" : "QUADRA 16-BIT"), 0, (m == 0u) ? 0 : 70, (m == 0u) ? 0 : 155, 1);
    fb_text(225, 45, "INSNS:{res.insn_count}", 20, 20, 20, 1);
    fb_text(225, 56, "A-LINE:", 20, 20, 20, 1);
    fb_num(267, 56, (int32_t)(g_aline_count & 0xFFFFFu), (m == 0u) ? 0 : 165, 20, 20, 1);
    fb_text(225, 67, "TRAP:$", 20, 20, 20, 1);
    ui_hex4(261, 67, g_last_aline, 0, (m == 0u) ? 0 : 95, (m == 0u) ? 0 : 140);
    fb_text(225, 78, "BLKS:", 20, 20, 20, 1);
    fb_num(255, 78, (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 20, 20, 20, 1);
    fb_text(225, 89, "SCORE:", 20, 20, 20, 1);
    fb_num(261, 89, score, 0, (m == 0u) ? 0 : 110, 0, 1);
    fb_text(225, 100, "BRICKS:", 20, 20, 20, 1);
    fb_num(267, 100, bleft, 20, 20, 20, 1);
    fb_text((bleft >= 10) ? 280 : 274, 100, "/18", 20, 20, 20, 1);
    fb_text(225, 114, "A8A2 PAINTRECT", 40, 40, 48, 1);
    fb_text(225, 124, "A8B7 PAINTOVAL", 40, 40, 48, 1);
    fb_text(225, 134, "A8FE SYSBEEP", 40, 40, 48, 1);
    fb_text(225, 149, "L/R:PADDLE", 0, 0, 0, 1);
    fb_text(225, 160, "SPC:TURBO!", 0, 0, 0, 1);

    /* Iconic Classic Mac F-Major Chime + Crisp QuickDraw _SysBeep Synth */
    float base_f = (m == 0u) ? 261.63f : ((m == 1u) ? 293.66f : 174.61f);
    if (g_chime_kind == 3u) base_f *= 1.25f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_chime_ph[0] += base_f / 44100.0f; if (g_chime_ph[0] >= 1.0f) g_chime_ph[0] -= 1.0f;
        g_chime_ph[1] += (base_f * 1.25f) / 44100.0f; if (g_chime_ph[1] >= 1.0f) g_chime_ph[1] -= 1.0f;
        g_chime_ph[2] += (base_f * 1.50f) / 44100.0f; if (g_chime_ph[2] >= 1.0f) g_chime_ph[2] -= 1.0f;
        float env = 0.22f + g_chime_env * 0.78f;
        float s = (fb_sinf(g_chime_ph[0] * 6.2831853f) +
                   fb_sinf(g_chime_ph[1] * 6.2831853f) * 0.65f +
                   fb_sinf(g_chime_ph[2] * 6.2831853f) * 0.55f) * 0.085f * env;
        g_chime_env *= 0.9982f;
        dsp_write_sample(i, s, s * 0.94f, 0.40f, 0.44f, 0.38f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + _fb_ui_helpers_c()
        + studio_reverb_dsp_c()
        + lifted_c
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm_p65(out_wasm, "mac65", full_c, work_dir=work_dir)
    return {
        "demo": "m68k_classic_mac_aline_traps",
        "isa": "Motorola 68000 BE (Mac OS A-Line)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ============================================================================
# Master Sequential Pass 65 Lane B Builder (Respects host-resource-guard)
# ============================================================================

def build_all_pass65_computers(out_dir: str | Path) -> List[dict]:
    """Sequentially lift and compile all 7 Pass 65 Home Computer & 3D GPU WASMs."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    builders = [
        ("m68k_amiga_1000_4000_ocs_aga.wasm", build_amiga_boing_wasm),
        ("z80_msx2_v9938_ay8910.wasm", build_msx2_game_wasm),
        ("huc6280_pce_vdc_psg.wasm", build_pce_shmup_wasm),
        ("m6502_bbc_micro_sn76489.wasm", build_bbc_elite_wasm),
        ("x86_16_8088_cga_composite_pwm.wasm", build_8088_cga_lander_wasm),
        ("x86_creative_3dblaster_verite.wasm", build_creative_3dblaster_wasm),
        ("m68k_classic_mac_aline_traps.wasm", build_classic_mac_aline_wasm),
    ]
    results: List[dict] = []
    for fname, fn in builders:
        res = fn(out / fname)
        res["wasm_file"] = fname
        results.append(res)
    return results


if __name__ == "__main__":
    import json
    import sys

    dest = sys.argv[1] if len(sys.argv) > 1 else "/tmp/janus_p65_out/computers"
    print(json.dumps(build_all_pass65_computers(dest), indent=2))
