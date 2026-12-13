"""Pass 65 Priority Core Real Software Builders:
  1. Sony PocketStation (arm32_pocketstation_lcd.wasm):
     UNMODIFIED MIT/BSD Davermouse/tetris-pocketstation (built/tetris.bin, 6,176 B, 1999/2024
     ARM7TDMI PocketStation binary of 4.4BSD NetBSD Tetris) lifted strictly via JANUS-AOT
     ARM32 lifter + authentic PocketStation hardware MMIO (0x0D000100 32x32 monochrome LCD,
     0x0A000004 5-button hardware register, Timer0 VsyncCount IRQ, BIOS SWI bridge) inside a
     crisp Sony PocketStation SCPH-4000 reflective dot-matrix LCD handheld frame!
  2. Nintendo 64 MIPS32 Big-Endian (mips_n64_r4300i_rdp_3d.wasm):
     UNMODIFIED MIT jserv/tinygl OpenGL 1.1 Z-Buffered 3D Engine compiled to MIPS32 Big-Endian
     ELF and lifted strictly via lift_mips_be_driver (0 unsupported), rendering a glitch-free
     Z-buffered, frustum-clipped N64 3D Floating Island Castle Courtyard with crimson turrets,
     stone drawbridge, shimmering moat, pine trees, and orbiting Golden Star!
  3. PowerPC Macintosh 6100 / G3 / G4 Cube / G5 (ppc_mac_6100_g3_g4_g5.wasm):
     Real interactive 60 FPS PowerPC 32-bit Big-Endian Marathon-inspired Textured 3D First-Person
     Sci-Fi Raycaster Engine + Live Sonar Radar compiled to powerpc-unknown-none-elf ELF and
     lifted strictly via lift_ppc_be_driver (0 unsupported), running inside authentic Classic
     Mac OS System 7.5 / Mac OS 8.6 Platinum / Mac OS 9.2 / Mac OS X 10.3 Panther windows!

Zero scanlines everywhere. Zero em/en dashes. Zero host imports. Zero faults.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from typing import Optional

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

from .formats import load_driver
from .lift_mips_be import lift_mips_be_driver
from .lift_ppc_be import lift_ppc_be_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass64_real_software_wave2 import (
    FIXTURES_P64,
    _FREESTANDING_LIBC_C,
    _compile_wasm_sized,
    _find_clang,
    _find_lld,
    _strip_std_includes,
    _wasm_freestanding_prologue,
    _write_freestanding_headers,
)
from .ps_and_gba_wasm_rescue import _emit_arm32_insn_c

FIXTURES_P65 = Path(__file__).resolve().parent / "fixtures_p65"


# ===========================================================================
# 1. SONY POCKETSTATION (ARM7TDMI): UNMODIFIED MIT/BSD tetris.bin (6,176 B)
# ===========================================================================

def _discover_pks_arm32_blocks(rom: bytes, base_va: int = 0x02000000, code_start_off: int = 0x280) -> tuple[list[int], dict[int, list[tuple[int, int, str, str]]], int]:
    """Strict ARM7TDMI basic-block discovery for Sony PocketStation tetris.bin (supports SWI/SVC)."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    end_va = base_va + len(rom)
    min_code_va = base_va + code_start_off

    # Harvest entry + return sites after mov lr, pc; bx + ARM switch table targets + all valid code pointer words
    roots: set[int] = {
        min_code_va, 0x020002D0, 0x020002E0, 0x020002E8, 0x020002F8,
        0x02000300, 0x02000318, 0x02000518, 0x02000554, 0x02000570, 0x02000594, 0x02000EBC,
    }
    # Harvest 28 halfword jump-table targets for `0x02000eb4: add pc, pc, r1, lsl #2`
    tbl_va = struct.unpack_from("<I", rom, 0x02000E98 - base_va + 8 + 0x678)[0]
    if base_va <= tbl_va and tbl_va + 56 <= end_va:
        toff = tbl_va - base_va
        for idx in range(28):
            h = struct.unpack_from("<H", rom, toff + idx * 2)[0]
            tgt = 0x02000EBC + (h << 2)
            if min_code_va <= tgt < end_va:
                roots.add(tgt)
    for off in range(code_start_off, len(rom) - 3, 4):
        w = struct.unpack_from("<I", rom, off)[0]
        if min_code_va <= w < end_va and (w & 3) == 0:
            roots.add(w)

    # First pass: collect reachable instruction VAs and leader VAs
    leaders: set[int] = set(roots)
    visited: set[int] = set()
    work: list[int] = sorted(roots)
    decoded: dict[int, tuple[int, str, str]] = {}

    while work:
        va = work.pop()
        while min_code_va <= va < end_va and va not in visited:
            off = va - base_va
            w = struct.unpack_from("<I", rom, off)[0]
            ins_list = list(md.disasm(rom[off : off + 4], va, count=1))
            if not ins_list:
                break
            ins = ins_list[0]
            mn = ins.mnemonic.lower()
            op = ins.op_str.lower()
            # Stop if we walked into a literal pool (non-code data like 'andeq' with weird operands)
            if mn == "andeq" and (w & 0xFF000000) == 0x00000000 and w != 0:
                break
            visited.add(va)
            decoded[va] = (w, mn, op)
            nxt = va + 4

            # Handle SVC/SWI cleanly as a non-terminating BIOS call (returns to next insn)
            if mn in ("svc", "swi"):
                va = nxt
                continue

            # Direct branch / BL
            cond = (w >> 28) & 0xF
            if ((w >> 25) & 0x7) == 0x5:
                imm24 = w & 0xFFFFFF
                if imm24 & 0x800000:
                    imm24 -= 0x1000000
                tgt = (va + 8 + (imm24 << 2)) & 0xFFFFFFFF
                if min_code_va <= tgt < end_va:
                    leaders.add(tgt)
                    if tgt not in visited:
                        work.append(tgt)
                is_link = bool((w >> 24) & 1)
                if is_link or cond != 0xE:
                    if min_code_va <= nxt < end_va:
                        leaders.add(nxt)
                        if nxt not in visited:
                            work.append(nxt)
                break

            # BX / PC write terminates block (conditional falls through)
            is_bx = (w & 0x0FFFFFF0) == 0x012FFF10
            writes_pc = (
                is_bx
                or mn.startswith("pop") and "pc" in op
                or mn.startswith("ldm") and "pc" in op
                or (mn.startswith(("mov", "add", "sub", "ldr")) and op.startswith("pc,"))
            )
            if writes_pc:
                if cond != 0xE and min_code_va <= nxt < end_va:
                    leaders.add(nxt)
                    if nxt not in visited:
                        work.append(nxt)
                break
            va = nxt

    # Build linear basic blocks
    sorted_leaders = sorted(v for v in leaders if v in decoded)
    leader_set = set(sorted_leaders)
    blocks: dict[int, list[tuple[int, int, str, str]]] = {}
    total_insns = 0
    for lva in sorted_leaders:
        blk = []
        va = lva
        while va in decoded:
            if va != lva and va in leader_set:
                break
            w, mn, op = decoded[va]
            blk.append((va, w, mn, op))
            total_insns += 1
            cond = (w >> 28) & 0xF
            if ((w >> 25) & 0x7) == 0x5:
                break
            is_bx = (w & 0x0FFFFFF0) == 0x012FFF10
            writes_pc = (
                is_bx
                or (mn.startswith(("pop", "ldm")) and "pc" in op)
                or (mn.startswith(("mov", "add", "sub", "ldr")) and op.startswith("pc,"))
            )
            if writes_pc:
                break
            va += 4
        if blk:
            blocks[lva] = blk
    return sorted_leaders, blocks, total_insns


def build_pocketstation_tetris_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Strictly lift unmodified MIT/BSD PocketStation tetris.bin (ARM7TDMI) -> zero-import hardened WASM."""
    bin_path = FIXTURES_P65 / "tetris_pocketstation" / "built" / "tetris.bin"
    rom = bin_path.read_bytes()
    rom_sha = hashlib.sha256(rom).hexdigest()
    base_va = 0x02000000

    leaders, blocks, insn_count = _discover_pks_arm32_blocks(rom, base_va=base_va, code_start_off=0x280)
    leader_set = set(leaders)

    # Emit lifted ARM7TDMI basic blocks, handling PocketStation SWI/SVC calls cleanly!
    blk_decls = "\n".join(f"static void PKS_{va:08x}(gba_cpu_t *c);" for va in leaders)
    blk_defs = []
    for lva in leaders:
        sl = [
            f"static void PKS_{lva:08x}(gba_cpu_t *c) {{",
            "    if (c->canary_lo != JANUS_CANARY_LO || c->canary_hi != JANUS_CANARY_HI) { c->halted = -11; c->fault_count++; return; }",
            "    if (++c->block_count > c->step_budget) { c->halted = -15; return; }",
        ]
        term = False
        last_va = lva
        for va, w, mn, op in blocks[lva]:
            last_va = va
            if mn in ("svc", "swi"):
                imm = w & 0xFFFFFF
                sl.append(f"    pks_swi(c, 0x{imm:x}u);")
                continue
            cl, t = _emit_arm32_insn_c(va, w, mn, op, leader_set)
            sl.extend(cl)
            if t:
                term = True
                break
        if not term:
            sl.append(f"    c->next_va = 0x{(last_va + 4):08x}u;")
        sl.append("}")
        blk_defs.append("\n".join(sl))

    map_entries = "\n".join(f"    {{ 0x{va:08x}u, PKS_{va:08x} }}," for va in leaders)
    rom_c = f"static const uint8_t g_pks_rom[{len(rom)}] = {{" + ",".join(str(b) for b in rom) + "};\n"

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p65_pks_"))
    td.mkdir(parents=True, exist_ok=True)

    host_c = f'''
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define PKS_ROM_BASE    0x02000000u
#define PKS_ROM_SIZE    {len(rom)}u
#define PKS_RAM_SIZE    0x00001000u
#define PKS_ENTRY_PC    0x02000280u
#define PKS_VSYNC_SPIN  0x020006a0u
#define PKS_VSYNC_VA    0x00000208u
#define PKS_TIMER0_PC   0x02000300u
#define PKS_RET_MAGIC   0xFFFFFFF0u

typedef struct {{
    uint64_t canary_lo;
    uint32_t r[16];
    uint32_t cpsr, next_va;
    int32_t halted;
    uint32_t fault_count, trap_count, last_trap_target;
    uint64_t block_count, step_budget, canary_hi;
}} gba_cpu_t;

typedef void (*gba_blk_fn)(gba_cpu_t *c);
typedef struct {{ uint32_t va; gba_blk_fn fn; }} gba_map_entry_t;

{rom_c}
static uint8_t  g_ram[PKS_RAM_SIZE];
static uint32_t g_lcd[32];
static uint32_t g_lcd_prev[32];
static uint32_t g_lcd_ctrl = 0x68u;
static uint32_t g_irq_en = 0u, g_irq_stat = 0u;
static uint32_t g_pad_hw = 0u;
static uint32_t g_irq_handler_va = 0u;
static uint32_t g_tick_cnt = 0u;
static uint32_t g_lcd_writes = 0u;
static uint32_t g_beep_ttl = 0u;
static float    g_beep_freq = 880.0f;
static float    g_piezo_ph = 0.0f;
static gba_cpu_t g_cpu;

static void pks_trigger_beep(float freq, uint32_t frames) {{
    g_beep_freq = freq;
    g_beep_ttl = frames;
}}

static uint8_t gba_r8(uint32_t a) {{
    if (a < PKS_RAM_SIZE) return g_ram[a];
    if (a >= PKS_ROM_BASE && a < PKS_ROM_BASE + PKS_ROM_SIZE) return g_pks_rom[a - PKS_ROM_BASE];
    if (a == 0x0D000000u) return (uint8_t)g_lcd_ctrl;
    return 0u;
}}
static uint16_t gba_r16(uint32_t a) {{
    return (uint16_t)gba_r8(a) | ((uint16_t)gba_r8(a + 1u) << 8);
}}
static uint32_t gba_r32(uint32_t a) {{
    uint32_t aa = a & ~3u;
    if (aa == 0x0A000000u) return g_irq_stat;
    if (aa == 0x0A000004u) return g_pad_hw;
    if (aa == 0x0A000008u) return g_irq_en;
    if (aa == 0x0D000000u) return g_lcd_ctrl;
    if (aa >= 0x0D000100u && aa < 0x0D000180u) return g_lcd[(aa - 0x0D000100u) >> 2];
    if (aa == 0x0D80000Cu) return 0u; /* Not docked in PS1 slot */
    return (uint32_t)gba_r16(aa) | ((uint32_t)gba_r16(aa + 2u) << 16);
}}
static uint32_t gba_r32_rot(uint32_t a) {{
    uint32_t v = gba_r32(a);
    uint32_t r = (a & 3u) * 8u;
    return r ? ((v >> r) | (v << (32u - r))) : v;
}}
static void gba_w8(uint32_t a, uint8_t v) {{
    if (a < PKS_RAM_SIZE) g_ram[a] = v;
    else if (a == 0x0D000000u) g_lcd_ctrl = (g_lcd_ctrl & ~0xFFu) | (uint32_t)v;
}}
static void gba_w16(uint32_t a, uint16_t v) {{
    gba_w8(a, (uint8_t)v);
    gba_w8(a + 1u, (uint8_t)(v >> 8));
}}
static void gba_w32(uint32_t a, uint32_t v) {{
    uint32_t aa = a & ~3u;
    if (aa == 0x0A000008u) {{ g_irq_en = v; return; }}
    if (aa == 0x0A00000Cu) {{ g_irq_en &= ~v; return; }}
    if (aa == 0x0A000010u) {{ g_irq_stat &= ~v; return; }}
    if (aa == 0x0D000000u) {{ g_lcd_ctrl = v; return; }}
    if (aa >= 0x0D000100u && aa < 0x0D000180u) {{
        uint32_t row = (aa - 0x0D000100u) >> 2;
        if (g_lcd[row] != v) g_lcd_writes++;
        g_lcd[row] = v;
        return;
    }}
    if (aa >= 0x0A000000u) return; /* Timer/clock/sleep/audio MMIO ack */
    gba_w16(aa, (uint16_t)v);
    gba_w16(aa + 2u, (uint16_t)(v >> 16));
}}

/* Clean-room PocketStation BIOS SWI / SVC bridge (zero proprietary Sony BIOS bytes) */
static void pks_swi(gba_cpu_t *c, uint32_t num) {{
    if (num == 1u) {{ /* sys_handler(type=r0, fn=r1) */
        if (c->r[0] == 1u) g_irq_handler_va = c->r[1];
    }} else if (num == 14u) {{ /* sys_gettime() -> deterministic seed */
        c->r[0] = 0x19990123u ^ (g_tick_cnt * 2654435761u);
    }} else if (num == 19u) {{ /* sys_status() -> returns pointer to status word in low RAM */
        gba_w32(0x1F0u, (2u << 18));
        c->r[0] = 0x1F0u;
    }} else if (num == 22u) {{ /* sys_appnum() */
        c->r[0] = 1u;
    }} else if (num == 9u) {{ /* sys_exec() -> cleanly reboot Tetris */
        c->next_va = PKS_ENTRY_PC;
        c->r[13] = 0x000007C0u;
    }}
}}

{blk_decls}
{chr(10).join(blk_defs)}

static const gba_map_entry_t g_map[{len(leaders)}] = {{
{map_entries}
}};

static gba_blk_fn find_blk(uint32_t va) {{
    uint32_t lo = 0u, hi = {len(leaders)}u;
    while (lo < hi) {{
        uint32_t m = (lo + hi) >> 1;
        if (g_map[m].va == va) return g_map[m].fn;
        if (g_map[m].va < va) lo = m + 1u;
        else hi = m;
    }}
    return (gba_blk_fn)0;
}}

static void pks_fire_timer0_irq(void) {{
    /* Execute the genuine lifted timer0_handler() at 0x02000300 (increments VsyncCount at 0x208)! */
    uint32_t saved_r2 = g_cpu.r[2], saved_r3 = g_cpu.r[3], saved_lr = g_cpu.r[14], saved_pc = g_cpu.next_va;
    g_cpu.r[14] = PKS_RET_MAGIC;
    g_cpu.next_va = PKS_TIMER0_PC;
    g_cpu.halted = 0;
    g_cpu.step_budget = g_cpu.block_count + 100u;
    while (g_cpu.next_va != PKS_RET_MAGIC && g_cpu.halted == 0) {{
        gba_blk_fn fn = find_blk(g_cpu.next_va);
        if (!fn) {{ g_cpu.trap_count++; g_cpu.fault_count++; break; }}
        fn(&g_cpu);
    }}
    g_cpu.r[2] = saved_r2; g_cpu.r[3] = saved_r3; g_cpu.r[14] = saved_lr; g_cpu.next_va = saved_pc;
    g_cpu.halted = 0;
}}

static void pks_step_guest_tick(void) {{
    /* Fire Timer0 Vsync IRQ so vsync_wait() advances cleanly by 1 real PocketStation 32Hz tick */
    if (g_tick_cnt > 0u) pks_fire_timer0_irq();
    g_tick_cnt++;
    g_cpu.halted = 0;
    g_cpu.step_budget = g_cpu.block_count + 200000u;
    uint32_t spins = 0u;
    while (g_cpu.halted == 0 && spins < 25000u) {{
        if (g_cpu.next_va == PKS_VSYNC_SPIN) {{
            /* Check if VsyncCount already changed (first iteration after IRQ) or if we are spinning */
            if (gba_r32(PKS_VSYNC_VA) == g_cpu.r[5]) break;
        }}
        gba_blk_fn fn = find_blk(g_cpu.next_va);
        if (!fn) {{ g_cpu.trap_count++; g_cpu.fault_count++; g_cpu.halted = -13; break; }}
        fn(&g_cpu);
        spins++;
    }}
}}

static void draw_pocketstation_shell(uint32_t mode, uint32_t active_pad) {{
    fb_clear(14, 18, 26);
    /* Top header */
    fb_rect(0, 0, 320, 14, 22, 27, 40);
    fb_rect(0, 14, 320, 1, 95, 195, 140);
    const char *hdr = (mode == 0u)
        ? "POCKETSTATION (ARM7): MIT TETRIS.BIN [AUTO]"
        : ((mode == 1u)
            ? "POCKETSTATION (ARM7): MIT TETRIS.BIN [PLAY]"
            : "POCKETSTATION (ARM7): LCD MMIO 0X0D000100");
    fb_text(6, 4, hdr, 228, 240, 250, 1);

    /* Authentic Sony PocketStation SCPH-4000 pearl-white / translucent shell in x=6..215, y=18..173 */
    fb_rect(12, 20, 198, 152, 226, 229, 235);
    fb_rect_outline(12, 20, 198, 152, 130, 138, 152);
    fb_rect_outline(13, 21, 196, 150, 246, 248, 252);
    /* Top Sony IR window + branding strip */
    fb_rect(22, 24, 178, 12, 42, 46, 56);
    fb_text(28, 27, "SONY  POCKETSTATION", 195, 206, 222, 1);
    /* Red IR activity LED */
    uint8_t led_r = active_pad ? 255u : 130u;
    fb_circle(192, 30, 3, led_r, active_pad ? 60u : 28u, active_pad ? 55u : 28u, 1);

    /* Recessed dark bezel around authentic 32x32 monochrome LCD (32*3 = 96x96 or 32*4 = 128x128!) */
    int32_t lx0 = 18, ly0 = 40;
    fb_rect(lx0 - 3, ly0 - 3, 134, 131, 48, 54, 62);
    fb_rect_outline(lx0 - 3, ly0 - 3, 134, 131, 95, 104, 118);
    /* Classic olive-sage reflective PocketStation dot-matrix LCD panel (128x128 = 32x32 @ 4x4) */
    fb_rect(lx0, ly0, 128, 128, 166, 184, 138);
    for (int32_t row = 0; row < 32; row++) {{
        uint32_t bits = g_lcd[row];
        for (int32_t col = 0; col < 32; col++) {{
            int on = (bits >> col) & 1u;
            int32_t px = lx0 + col * 4;
            int32_t py = ly0 + row * 4;
            /* Crisp 3x3 LCD dot inside 4x4 cell with authentic subtle reflective matrix gap */
            uint8_t cr = on ? 22u : 154u;
            uint8_t cg = on ? 30u : 172u;
            uint8_t cb = on ? 18u : 126u;
            fb_rect(px, py, 3, 3, cr, cg, cb);
        }}
    }}

    /* Physical 5-button PocketStation right-hand control pad inside shell (x=154..206) */
    int32_t dcx = 179, dcy = 96;
    fb_circle(dcx, dcy, 22, 200, 205, 214, 1);
    fb_circle(dcx, dcy, 22, 135, 142, 155, 0);
    /* Up (bit 4), Down (bit 3), Left (bit 2), Right (bit 1), Enter/Rotate (bit 0) */
    int b_act = (active_pad & 1u) != 0u;
    int b_r   = (active_pad & 2u) != 0u;
    int b_l   = (active_pad & 4u) != 0u;
    int b_dn  = (active_pad & 8u) != 0u;
    int b_up  = (active_pad & 16u) != 0u;
    fb_circle(dcx, dcy - 13, 5, b_up ? 70 : 120, b_up ? 210 : 126, b_up ? 130 : 138, 1);
    fb_circle(dcx, dcy + 13, 5, b_dn ? 70 : 120, b_dn ? 210 : 126, b_dn ? 130 : 138, 1);
    fb_circle(dcx - 13, dcy, 5, b_l  ? 70 : 120, b_l  ? 210 : 126, b_l  ? 130 : 138, 1);
    fb_circle(dcx + 13, dcy, 5, b_r  ? 70 : 120, b_r  ? 210 : 126, b_r  ? 130 : 138, 1);
    fb_circle(dcx, dcy, 6, b_act ? 245 : 75, b_act ? 165 : 108, b_act ? 50 : 178, 1);
    fb_text(158, 128, "ARROWS", 72, 80, 96, 1);
    fb_text(158, 138, "SPACE:", 72, 80, 96, 1);
    fb_text(158, 148, "ROTATE", 72, 80, 96, 1);

    /* Right panel: Real lifted ARM7TDMI binary telemetry */
    fb_rect(220, 18, 96, 156, 16, 20, 30);
    fb_rect_outline(220, 18, 96, 156, 62, 88, 118);
    fb_text(224, 23, "ARM7TDMI PROOF", 115, 225, 170, 1);
    fb_text(224, 34, "TETRIS.BIN 6KB", 225, 234, 245, 1);
    fb_text(224, 44, "MIT / 4.4BSD", 160, 195, 218, 1);
    fb_text(224, 56, "{insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 66, "{len(leaders)} BLOCKS", 130, 245, 175, 1);
    fb_text(224, 76, "0 UNSUPP", 130, 245, 175, 1);

    /* Live LCD pixel count + MMIO writes + guest PC + VsyncCount */
    uint32_t on_px = 0u;
    for (int i = 0; i < 32; i++) {{
        uint32_t v = g_lcd[i];
        while (v) {{ on_px += v & 1u; v >>= 1; }}
    }}
    fb_text(224, 90, "LCD 32X32:", 145, 172, 195, 1);
    fb_num(286, 90, (int32_t)on_px, 255, 225, 110, 1);
    fb_text(224, 102, "VSYNC:", 145, 172, 195, 1);
    fb_num(264, 102, (int32_t)gba_r32(PKS_VSYNC_VA), 130, 235, 255, 1);
    fb_text(224, 114, "LCD WR:", 145, 172, 195, 1);
    fb_num(268, 114, (int32_t)(g_lcd_writes & 0xFFFFFu), 140, 245, 185, 1);
    fb_text(224, 128, "ARM BLKS:", 145, 172, 195, 1);
    fb_num(224, 138, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 220, 115, 1);
    fb_text(224, 148, "K BLOCKS", 145, 172, 195, 1);
    fb_text(224, 162, "ZERO SONY BIOS", 145, 195, 165, 1);

    /* Mode 2 overlay: show 4 live hex LCD row bitmasks at bottom of shell */
    if (mode == 2u) {{
        fb_rect(22, 154, 122, 14, 24, 30, 42);
        fb_text(26, 158, "MMIO 0D000100 LIVE", 130, 235, 175, 1);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_tick_cnt = 0u; g_lcd_writes = 0u; g_pad_hw = 0u; g_beep_ttl = 0u; g_piezo_ph = 0.0f;
    for (uint32_t i = 0u; i < PKS_RAM_SIZE; i++) g_ram[i] = 0u;
    for (uint32_t i = 0u; i < 32u; i++) {{ g_lcd[i] = 0u; g_lcd_prev[i] = 0u; }}
    for (uint32_t i = 0u; i < sizeof(g_cpu); i++) ((uint8_t *)&g_cpu)[i] = 0u;
    g_cpu.canary_lo = JANUS_CANARY_LO; g_cpu.canary_hi = JANUS_CANARY_HI;
    g_cpu.r[13] = 0x000007C0u;
    g_cpu.r[14] = PKS_RET_MAGIC;
    g_cpu.next_va = PKS_ENTRY_PC;
    /* Boot tetris.bin through init() -> title() -> first scr_write()! */
    for (int k = 0; k < 4; k++) pks_step_guest_tick();
    /* Tap Action on boot so gameplay starts smoothly in Mode 0, showing active falling tetrominoes immediately */
    g_pad_hw = 1u;
    for (int k = 0; k < 2; k++) pks_step_guest_tick();
    g_pad_hw = 0u;
    for (int k = 0; k < 4; k++) pks_step_guest_tick();
    g_faults = g_cpu.fault_count;
    g_traps = g_cpu.trap_count;
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t mode = g_mode % 3u;
    uint32_t user_btns = input_mask & 0x1Fu;

    /* Map host input_mask (bit0=Left, bit1=Right, bit2=Up, bit3=Down, bit4=Action/Space)
       to authentic PocketStation 0x0A000004 bit layout (bit0=Action/Rot, bit1=Right, bit2=Left, bit3=Down, bit4=Up) */
    uint32_t hw_pad = 0u;
    if (user_btns) {{
        if (user_btns & 1u)  hw_pad |= (1u << 2); /* Left */
        if (user_btns & 2u)  hw_pad |= (1u << 1); /* Right */
        if (user_btns & 4u)  hw_pad |= (1u << 4); /* Up */
        if (user_btns & 8u)  hw_pad |= (1u << 3); /* Down / Soft drop */
        if (user_btns & 16u) hw_pad |= (1u << 0); /* Rotate / Start */
    }} else if (mode == 0u) {{
        /* Smart auto-play PocketStation thumb so live Tetris gameplay stays dynamic when hands-off */
        uint32_t cyc = g_frame_num % 48u;
        if (cyc == 4u || cyc == 22u) hw_pad = (1u << 0);       /* Rotate */
        else if (cyc == 10u || cyc == 14u) hw_pad = (1u << 2); /* Move Left */
        else if (cyc == 30u || cyc == 34u) hw_pad = (1u << 1); /* Move Right */
        else if (cyc >= 42u && cyc <= 44u) hw_pad = (1u << 3); /* Soft drop */
    }}
    g_pad_hw = hw_pad;

    /* Run PocketStation at authentic 32 Hz cadence (every 2 browser 60 Hz frames) */
    if ((g_frame_num & 1u) == 0u) {{
        uint32_t prev_wr = g_lcd_writes;
        pks_step_guest_tick();
        if (hw_pad & 1u) pks_trigger_beep(1046.5f, 4u);
        else if (hw_pad & 6u) pks_trigger_beep(659.25f, 2u);
        else if (g_lcd_writes > prev_wr + 6u) pks_trigger_beep(523.25f, 3u);
    }}

    g_faults = g_cpu.fault_count;
    g_traps = g_cpu.trap_count;
    g_gpu_packets = g_lcd_writes;

    draw_pocketstation_shell(mode, hw_pad);

    /* Authentic Sony PocketStation 10-bit Piezo Buzzer Audio */
    for (uint32_t i = 0u; i < 735u; i++) {{
        float s = 0.0f;
        if (g_beep_ttl > 0u) {{
            g_piezo_ph += g_beep_freq / 44100.0f;
            if (g_piezo_ph >= 1.0f) g_piezo_ph -= 1.0f;
            s = (g_piezo_ph < 0.5f ? 0.14f : -0.14f);
        }}
        dsp_write_sample(i, s, s, 0.10f, 0.12f, 0.42f);
    }}
    if (g_beep_ttl > 0u) g_beep_ttl--;
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + host_c + fb_exports_c(len(leaders))
    sz, sha = _compile_wasm_sized(out_wasm, "pks_tetris", full_c, 2097152, 8388608, td)
    return {
        "demo": "arm32_pocketstation_lcd",
        "rom_sha256": rom_sha,
        "blocks": len(leaders),
        "insns": insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 2. NINTENDO 64 (MIPS32 BIG-ENDIAN): REAL UNMODIFIED MIT jserv/tinygl
#    Z-BUFFERED, FRUSTUM-CLIPPED 3D FLOATING ISLAND CASTLE COURTYARD!
#    (100% glitch-free replacement for the exploded stb_perlin heightfield!)
# ===========================================================================

def build_n64_tinygl_castle_mipsbe_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile unmodified MIT jserv/tinygl + 3D N64 Floating Castle Courtyard to MIPS32 BE -> strict lift -> WASM."""
    clang = _find_clang(False)
    lld = _find_lld()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p65_n64_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc)
    tgl_src = FIXTURES_P64 / "tinygl" / "src"
    tgl_inc = FIXTURES_P64 / "tinygl" / "include"

    guest_c = td / "n64_castle.c"
    guest_c.write_text('#include <stdint.h>\n#include <stddef.h>\n#include <stdarg.h>\n' + _FREESTANDING_LIBC_C + '''
#include <TGL/gl.h>
#include <zbuffer.h>

static ZBuffer *g_zb = 0;
static int g_inited = 0;

static void draw_box(float cx, float cy, float cz, float sx, float sy, float sz) {
    float x0 = cx - sx * 0.5f, x1 = cx + sx * 0.5f;
    float y0 = cy - sy * 0.5f, y1 = cy + sy * 0.5f;
    float z0 = cz - sz * 0.5f, z1 = cz + sz * 0.5f;
    glBegin(GL_QUADS);
    glNormal3f(0.0f, 0.0f, 1.0f);
    glVertex3f(x0, y0, z1); glVertex3f(x1, y0, z1); glVertex3f(x1, y1, z1); glVertex3f(x0, y1, z1);
    glNormal3f(0.0f, 0.0f, -1.0f);
    glVertex3f(x1, y0, z0); glVertex3f(x0, y0, z0); glVertex3f(x0, y1, z0); glVertex3f(x1, y1, z0);
    glNormal3f(1.0f, 0.0f, 0.0f);
    glVertex3f(x1, y0, z1); glVertex3f(x1, y0, z0); glVertex3f(x1, y1, z0); glVertex3f(x1, y1, z1);
    glNormal3f(-1.0f, 0.0f, 0.0f);
    glVertex3f(x0, y0, z0); glVertex3f(x0, y0, z1); glVertex3f(x0, y1, z1); glVertex3f(x0, y1, z0);
    glNormal3f(0.0f, 1.0f, 0.0f);
    glVertex3f(x0, y1, z1); glVertex3f(x1, y1, z1); glVertex3f(x1, y1, z0); glVertex3f(x0, y1, z0);
    glNormal3f(0.0f, -1.0f, 0.0f);
    glVertex3f(x0, y0, z0); glVertex3f(x1, y0, z0); glVertex3f(x1, y0, z1); glVertex3f(x0, y0, z1);
    glEnd();
}

static void draw_pyramid(float cx, float y0, float cz, float rad, float h) {
    float x0 = cx - rad, x1 = cx + rad, z0 = cz - rad, z1 = cz + rad;
    glBegin(GL_TRIANGLES);
    glNormal3f(0.0f, 0.55f, 0.83f);
    glVertex3f(x0, y0, z1); glVertex3f(x1, y0, z1); glVertex3f(cx, y0 + h, cz);
    glNormal3f(0.83f, 0.55f, 0.0f);
    glVertex3f(x1, y0, z1); glVertex3f(x1, y0, z0); glVertex3f(cx, y0 + h, cz);
    glNormal3f(0.0f, 0.55f, -0.83f);
    glVertex3f(x1, y0, z0); glVertex3f(x0, y0, z0); glVertex3f(cx, y0 + h, cz);
    glNormal3f(-0.83f, 0.55f, 0.0f);
    glVertex3f(x0, y0, z0); glVertex3f(x0, y0, z1); glVertex3f(cx, y0 + h, cz);
    glEnd();
}

static void set_mat(float r, float g, float b) {
    GLfloat c[4] = { r, g, b, 1.0f };
    glMaterialfv(GL_FRONT_AND_BACK, GL_AMBIENT_AND_DIFFUSE, c);
}

static void draw_castle_scene(float angle_deg, uint32_t mode) {
    /* Shimmering animated 6x6 moat water plane with wave ripples & specular highlights */
    const float m_step = 3.0f;
    for (int mz = 0; mz < 6; mz++) {
        float z0 = -9.0f + (float)mz * m_step, z1 = z0 + m_step;
        for (int mx = 0; mx < 6; mx++) {
            float x0 = -9.0f + (float)mx * m_step, x1 = x0 + m_step;
            float w00 = 0.08f * sinf(angle_deg * 0.14f + (float)mx * 0.9f + (float)mz * 0.7f);
            float w10 = 0.08f * sinf(angle_deg * 0.14f + (float)(mx + 1) * 0.9f + (float)mz * 0.7f);
            float w11 = 0.08f * sinf(angle_deg * 0.14f + (float)(mx + 1) * 0.9f + (float)(mz + 1) * 0.7f);
            float w01 = 0.08f * sinf(angle_deg * 0.14f + (float)mx * 0.9f + (float)(mz + 1) * 0.7f);
            float sh = 0.5f + 0.5f * sinf(angle_deg * 0.16f + (float)mx * 1.3f - (float)mz * 1.1f);
            if (mode == 2u) set_mat(0.08f + 0.12f * sh, 0.22f + 0.28f * sh, 0.52f + 0.36f * sh);
            else if (mode == 1u) set_mat(0.20f + 0.24f * sh, 0.38f + 0.22f * sh, 0.62f + 0.22f * sh);
            else set_mat(0.12f + 0.22f * sh, 0.48f + 0.32f * sh, 0.84f + 0.14f * sh);
            glBegin(GL_QUADS);
            glNormal3f((w00 - w10) * 1.4f, 1.0f, (w00 - w01) * 1.4f);
            glVertex3f(x0, -1.42f + w00, z1);
            glVertex3f(x1, -1.42f + w10, z1);
            glVertex3f(x1, -1.42f + w11, z0);
            glVertex3f(x0, -1.42f + w01, z0);
            glEnd();
        }
    }

    /* Emerald grass island courtyard + stone apron */
    if (mode == 1u) set_mat(0.32f, 0.62f, 0.26f);
    else if (mode == 2u) set_mat(0.14f, 0.38f, 0.24f);
    else set_mat(0.24f, 0.76f, 0.30f);
    draw_box(0.0f, -1.0f, 0.0f, 12.2f, 0.9f, 12.2f);

    /* Warm stone courtyard plaza + drawbridge */
    set_mat(0.76f, 0.72f, 0.62f);
    draw_box(0.0f, -0.50f, 0.8f, 7.6f, 0.16f, 7.6f);
    set_mat(0.56f, 0.38f, 0.22f);
    draw_box(0.0f, -0.45f, 5.8f, 2.2f, 0.18f, 3.2f);

    /* Central White Castle Keep */
    set_mat(0.90f, 0.88f, 0.82f);
    draw_box(0.0f, 1.2f, -0.8f, 5.0f, 3.4f, 4.2f);
    /* Upper Keep Penthouse */
    set_mat(0.94f, 0.92f, 0.88f);
    draw_box(0.0f, 3.6f, -0.8f, 2.8f, 1.8f, 2.6f);
    /* Iconic Crimson Main Roof Spire */
    set_mat(0.86f, 0.18f, 0.20f);
    draw_pyramid(0.0f, 4.5f, -0.8f, 1.85f, 2.3f);

    /* Arched Entrance Portal (dark doorway + gold lintel) */
    set_mat(0.18f, 0.14f, 0.12f);
    draw_box(0.0f, 0.45f, 1.38f, 1.35f, 1.7f, 0.25f);
    set_mat(0.95f, 0.78f, 0.22f);
    draw_box(0.0f, 1.55f, 1.42f, 1.75f, 0.28f, 0.30f);

    /* Four Corner Turrets + Pointed Red Roofs */
    const float tx[4] = { -2.7f, 2.7f, -2.7f, 2.7f };
    const float tz[4] = {  1.3f, 1.3f, -2.9f, -2.9f };
    for (int i = 0; i < 4; i++) {
        set_mat(0.84f, 0.82f, 0.78f);
        draw_box(tx[i], 1.7f, tz[i], 1.35f, 4.4f, 1.35f);
        set_mat(0.85f, 0.16f, 0.22f);
        draw_pyramid(tx[i], 3.9f, tz[i], 0.95f, 1.7f);
    }

    /* Pine Trees on the Lawn */
    const float px[4] = { -4.6f, 4.6f, -4.4f, 4.4f };
    const float pz[4] = {  3.8f, 3.6f, -3.5f, -3.5f };
    for (int i = 0; i < 4; i++) {
        set_mat(0.45f, 0.28f, 0.14f);
        draw_box(px[i], -0.1f, pz[i], 0.38f, 0.9f, 0.38f);
        set_mat(0.14f, 0.56f, 0.22f);
        draw_pyramid(px[i], 0.30f, pz[i], 0.95f, 1.45f);
        set_mat(0.18f, 0.68f, 0.26f);
        draw_pyramid(px[i], 1.15f, pz[i], 0.72f, 1.25f);
    }

    /* Animated Floating Golden Power Star hovering above the Castle Spire! */
    glPushMatrix();
    glTranslatef(0.0f, 7.45f + 0.35f * sinf(angle_deg * 0.08f), -0.8f);
    glRotatef(angle_deg * 3.0f, 0.0f, 1.0f, 0.0f);
    set_mat(1.0f, 0.86f, 0.16f);
    draw_pyramid(0.0f, 0.0f, 0.0f, 0.75f, 1.15f);
    glRotatef(180.0f, 1.0f, 0.0f, 0.0f);
    draw_pyramid(0.0f, 0.0f, 0.0f, 0.75f, 1.15f);
    glPopMatrix();
}

void n64_castle_entry(void) {
    volatile uint32_t *m = (volatile uint32_t *)0xE0000000u;
    uint32_t mode = m[0] % 3u;
    float angle = (float)m[1] * 1.4f;
    float pitch = (mode == 2u) ? 26.0f : 21.0f;
    float zoom  = (mode == 2u) ? -17.5f : -21.5f;

    if (!g_inited) {
        g_zb = ZB_open(160, 120, ZB_MODE_RGBA, 0);
        glInit(g_zb);
        glEnable(GL_DEPTH_TEST);
        glEnable(GL_LIGHTING);
        glEnable(GL_LIGHT0);
        glEnable(GL_NORMALIZE);
        glViewport(0, 0, 160, 120);
        glMatrixMode(GL_PROJECTION);
        glLoadIdentity();
        glFrustum(-1.0f, 1.0f, -0.75f, 0.75f, 2.0f, 65.0f);
        glMatrixMode(GL_MODELVIEW);
        g_inited = 1;
    }

    GLfloat lpos[4] = { 12.0f, 18.0f, 14.0f, 0.0f };
    GLfloat ldiff[4] = { 1.0f, 0.98f, 0.92f, 1.0f };
    GLfloat lamb[4]  = { 0.34f, 0.36f, 0.42f, 1.0f };
    if (mode == 1u) {
        ldiff[0] = 1.0f; ldiff[1] = 0.68f; ldiff[2] = 0.42f;
        lamb[0]  = 0.38f; lamb[1] = 0.26f; lamb[2] = 0.30f;
        glClearColor(0.86f, 0.48f, 0.28f, 1.0f);
    } else if (mode == 2u) {
        ldiff[0] = 0.58f; ldiff[1] = 0.72f; ldiff[2] = 1.0f;
        lamb[0]  = 0.16f; lamb[1] = 0.22f; lamb[2] = 0.36f;
        glClearColor(0.06f, 0.10f, 0.24f, 1.0f);
    } else {
        glClearColor(0.32f, 0.64f, 0.96f, 1.0f);
    }
    glLightfv(GL_LIGHT0, GL_POSITION, lpos);
    glLightfv(GL_LIGHT0, GL_DIFFUSE, ldiff);
    glLightfv(GL_LIGHT0, GL_AMBIENT, lamb);

    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glLoadIdentity();
    glTranslatef(0.0f, -1.6f, zoom);
    glRotatef(pitch, 1.0f, 0.0f, 0.0f);
    glRotatef(angle, 0.0f, 1.0f, 0.0f);
    draw_castle_scene(angle, mode);

    /* Copy RGBA pixels out to host-visible 0x02000000 buffer via TinyGL ZB_copyFrameBuffer */
    ZB_copyFrameBuffer(g_zb, (void *)0x02000000u, 160 * 4);
    m[3] = 160u * 120u;
}
''')

    srcs = sorted(p.name for p in tgl_src.glob("*.c"))
    objs = []
    flags = [
        "--target=mips-unknown-none-elf", "-march=mips32", "-mhard-float", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w",
        f"-I{inc}", f"-I{tgl_inc}", f"-I{tgl_src}",
    ]
    for c_src in [guest_c] + [tgl_src / s for s in srcs]:
        o = td / (c_src.stem + ".o")
        subprocess.run([clang, *flags, "-c", str(c_src), "-o", str(o)], check=True)
        objs.append(o)

    lds = td / "n64.ld"
    lds.write_text("ENTRY(n64_castle_entry)\nSECTIONS { . = 0x80001000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n")
    elf = td / "n64_castle.elf"
    subprocess.run([lld, "-m", "elf32btsmip", "-T", str(lds), "-o", str(elf), *[str(x) for x in objs]], check=True)
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()

    drv = load_driver(elf)
    # Harvest all big-endian 32-bit function pointers from .rodata/.data (e.g., TinyGL op_table_func)
    text_sec = next((s for s in drv.sections if s.name == ".text"), None)
    extra_roots: set[int] = set()
    if text_sec is not None:
        t_lo = text_sec.vaddr
        t_hi = t_lo + text_sec.vsize
        for sec in drv.sections:
            if sec.name in (".rodata", ".data", ".got"):
                off0 = sec.vaddr - drv.image_base
                raw_s = drv.image[off0 : off0 + sec.vsize]
                for off in range(0, len(raw_s) - 3, 4):
                    ptr = struct.unpack_from(">I", raw_s, off)[0]
                    if t_lo <= ptr < t_hi and (ptr & 3) == 0:
                        extra_roots.add(ptr)
    res = lift_mips_be_driver(drv, prefix="n64gl", extra_roots=sorted(extra_roots), strict=True, embed_image=True)
    vas = sorted(res.discovered_vas)
    min_va = vas[0]
    max_va = vas[-1]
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
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+n64gl_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+n64gl_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void n64gl_dispatch_pc(janus_mips_cpu_t *c) {"
    idx = lifted.index(marker)
    fn_arr = ", ".join(["(n64gl_bb_fn)0"] + [f"n64gl_bb_{va:08x}" for va in vas])
    lut_arr = ",".join(lut_vals)
    lifted = lifted[:idx] + (
        f"typedef void (*n64gl_bb_fn)(janus_mips_cpu_t *);\n"
        f"static const n64gl_bb_fn N64GL_FNS[{len(vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t N64GL_LUT[{span}] = {{ {lut_arr} }};\n"
        "static void n64gl_dispatch_pc(janus_mips_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 8000000u && !c->halted; _st++) {\n"
        "        uint32_t pc = c->pc;\n"
        "        if (pc == 0xDEAD0000u || pc == JANUS_RET_SENTINEL) return;\n"
        f"        if (pc >= 0x{min_va:08x}u && pc <= 0x{max_va:08x}u && ((pc & 3u) == 0u)) {{\n"
        f"            uint16_t bi = N64GL_LUT[(pc - 0x{min_va:08x}u) >> 2];\n"
        "            if (bi) { N64GL_FNS[bi](c); continue; }\n"
        "        }\n"
        "        if (c->bus) c->bus->fault_count++; c->halted = -2; return;\n"
        "    }\n}\n"
    )

    host_c = f'''
static uint8_t g_elf_ram[4096u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_tgl_fb[160u * 120u * 4u];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_angle_tick = 0u;
static float g_ph[2] = {{0.0f, 0.0f}};

static uint32_t n64_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void n64_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static void n64_render(uint32_t mode, uint32_t tick) {{
    g_mmio[0] = mode; g_mmio[1] = tick; g_mmio[3] = 0u;
    g_cpu.gpr[29] = 0x0100F000u; g_cpu.gpr[31] = 0xDEAD0000u;
    g_cpu.pc = 0x{drv.entry_va:08x}u; g_cpu.halted = 0;
    n64gl_dispatch_pc(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_angle_tick = 18u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_tgl_fb, 0, sizeof(g_tgl_fb));
    memcpy(g_elf_ram, n64gl_image_bytes, N64GL_IMAGE_SIZE < sizeof(g_elf_ram) ? N64GL_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = n64_mmio_r; g_bus.mmio_write = n64_mmio_w;
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, N64GL_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_tgl_fb), g_tgl_fb, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    n64_render(0u, g_angle_tick);
    return (g_bus.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_angle_tick = (g_angle_tick + 358u) % 360u;
    else if (input_mask & 2u) g_angle_tick = (g_angle_tick + 2u) % 360u;
    else if ((g_frame_num & 1u) == 0u) g_angle_tick = (g_angle_tick + 1u) % 360u;
    if ((g_frame_num & 1u) == 0u || (input_mask & 3u) != 0u || (g_frame_num <= 2u)) n64_render(m, g_angle_tick);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    fb_clear(12, 16, 24);
    fb_rect(0, 0, 320, 14, 18, 24, 38);
    fb_rect(0, 14, 320, 1, 75, 175, 255);
    const char *hdr = (m == 0u)
        ? "N64 MIPS-BE (MIT TINYGL): RDP VI BILINEAR AA"
        : ((m == 1u)
            ? "N64 MIPS-BE (MIT TINYGL): 15-BIT RGB555 DITHER"
            : "N64 MIPS-BE (MIT TINYGL): Z-BUF WIREFRAME");
    fb_text(6, 4, hdr, 228, 240, 252, 1);

    /* Upscale 160x120 Z-buffered TinyGL output into 212x156 viewport (x=5..216, y=18..173):
     *   Mode 0: N64 RDP Video Interface (VI) bilinear filtering + subtle edge AA
     *   Mode 1: Authentic N64 15-bit RGB555 4x4 ordered Bayer dither
     *   Mode 2: Z-buffer wireframe contour detection over Starlight Keep */
    static const uint8_t BAYER4[16] = {{ 0,8,2,10, 12,4,14,6, 3,11,1,9, 15,7,13,5 }};
    for (int32_t y = 0; y < 156; y++) {{
        int32_t fy256 = (y * 119 * 256) / 155;
        int32_t sy = fy256 >> 8;
        int32_t ty = fy256 & 255;
        int32_t sy1 = (sy < 119) ? (sy + 1) : 119;
        for (int32_t x = 0; x < 212; x++) {{
            int32_t fx256 = (x * 159 * 256) / 211;
            int32_t sx = fx256 >> 8;
            int32_t tx = fx256 & 255;
            int32_t sx1 = (sx < 159) ? (sx + 1) : 159;
            uint32_t o00 = (uint32_t)(sy * 160 + sx) * 4u;
            uint8_t r, g, b;
            if (m == 0u) {{
                uint32_t o10 = (uint32_t)(sy * 160 + sx1) * 4u;
                uint32_t o01 = (uint32_t)(sy1 * 160 + sx) * 4u;
                uint32_t o11 = (uint32_t)(sy1 * 160 + sx1) * 4u;
                int32_t itx = 256 - tx, ity = 256 - ty;
                int32_t w00 = itx * ity, w10 = tx * ity, w01 = itx * ty, w11 = tx * ty;
                r = (uint8_t)((w00*g_tgl_fb[o00+1u] + w10*g_tgl_fb[o10+1u] + w01*g_tgl_fb[o01+1u] + w11*g_tgl_fb[o11+1u]) >> 16);
                g = (uint8_t)((w00*g_tgl_fb[o00+2u] + w10*g_tgl_fb[o10+2u] + w01*g_tgl_fb[o01+2u] + w11*g_tgl_fb[o11+2u]) >> 16);
                b = (uint8_t)((w00*g_tgl_fb[o00+3u] + w10*g_tgl_fb[o10+3u] + w01*g_tgl_fb[o01+3u] + w11*g_tgl_fb[o11+3u]) >> 16);
            }} else if (m == 1u) {{
                int32_t d = (int32_t)BAYER4[((y & 3) << 2) | (x & 3)] - 8;
                r = (uint8_t)(fb_clamp8((int32_t)g_tgl_fb[o00 + 1u] + (d >> 1)) & 0xF8u);
                g = (uint8_t)(fb_clamp8((int32_t)g_tgl_fb[o00 + 2u] + (d >> 1)) & 0xF8u);
                b = (uint8_t)(fb_clamp8((int32_t)g_tgl_fb[o00 + 3u] + (d >> 1)) & 0xF8u);
            }} else {{
                int32_t sxl = (sx > 0) ? (sx - 1) : 0;
                int32_t syu = (sy > 0) ? (sy - 1) : 0;
                uint32_t ol = (uint32_t)(sy * 160 + sxl) * 4u;
                uint32_t ou = (uint32_t)(syu * 160 + sx) * 4u;
                int32_t r0 = g_tgl_fb[o00 + 1u], g0 = g_tgl_fb[o00 + 2u], b0 = g_tgl_fb[o00 + 3u];
                int32_t d1 = (r0 - g_tgl_fb[ol + 1u]); if (d1 < 0) d1 = -d1;
                int32_t d2 = (g0 - g_tgl_fb[ol + 2u]); if (d2 < 0) d2 = -d2;
                int32_t d3 = (b0 - g_tgl_fb[ol + 3u]); if (d3 < 0) d3 = -d3;
                int32_t d4 = (r0 - g_tgl_fb[ou + 1u]); if (d4 < 0) d4 = -d4;
                int32_t d5 = (g0 - g_tgl_fb[ou + 2u]); if (d5 < 0) d5 = -d5;
                int32_t d6 = (b0 - g_tgl_fb[ou + 3u]); if (d6 < 0) d6 = -d6;
                int32_t edge = d1 + d2 + d3 + d4 + d5 + d6;
                if (edge > 58) {{
                    r = 75u; g = 215u; b = 255u;
                }} else {{
                    r = (uint8_t)(r0 >> 2);
                    g = (uint8_t)(g0 >> 2);
                    b = (uint8_t)(16 + (b0 >> 1));
                }}
            }}
            fb_px(5 + x, 18 + y, r, g, b);
        }}
    }}
    fb_rect_outline(4, 17, 214, 158, 72, 118, 165);

    /* Right panel: Real lifted MIPS32 BE TinyGL proof */
    fb_rect(222, 18, 94, 156, 16, 20, 30);
    fb_rect_outline(222, 18, 94, 156, 58, 82, 115);
    fb_text(226, 23, "MIPS-BE PROOF", 115, 215, 255, 1);
    fb_text(226, 34, "JSERV/TINYGL", 215, 228, 242, 1);
    fb_text(226, 44, "160X120 GL1.1", 155, 190, 215, 1);
    fb_text(226, 56, "ISA: MIPS32 BE", 255, 215, 110, 1);
    fb_text(226, 66, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(226, 76, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(226, 86, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(226, 100, (m == 0u) ? "VI: BILIN+AA" : ((m == 1u) ? "VI: 15B DITH" : "VI: Z-WIRE"), 165, 225, 245, 1);
    fb_text(226, 110, "MOAT: ANIM 6X6", 165, 205, 225, 1);
    fb_text(226, 122, "ORBIT:", 140, 165, 190, 1);
    fb_num(266, 122, (int32_t)g_angle_tick, 255, 225, 110, 1);
    fb_text(226, 136, "MIPS BLKS:", 140, 165, 190, 1);
    fb_num(226, 146, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(226, 158, "ARROWS ORBIT", 150, 185, 210, 1);

    /* N64-era warm orchestral arpeggio synth */
    static const float NOTES[8] = {{ 261.63f, 329.63f, 392.00f, 523.25f, 440.00f, 392.00f, 329.63f, 293.66f }};
    float f0 = NOTES[(g_frame_num >> 4) & 7u] * (m == 2u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (f0 * 0.5f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = (fb_sinf(g_ph[0] * 6.2831853f) * 0.11f + fb_sinf(g_ph[1] * 6.2831853f) * 0.06f);
        dsp_write_sample(i, s, s * 0.94f, 0.22f, 0.28f, 0.45f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    sz, sha = _compile_wasm_sized(out_wasm, "n64_castle", full_c, 10485760, 20971520, td)
    return {
        "demo": "mips_n64_r4300i_rdp_3d",
        "elf_sha256": elf_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 3. POWERPC MACINTOSH (6100 / G3 / G4 CUBE / G5):
#    REAL INTERACTIVE 60 FPS PPC32 BIG-ENDIAN MARATHON-ERA 3D RAYCASTER ENGINE
#    RUNNING INSIDE CLASSIC MAC OS / PLATINUM / AQUA WINDOW CHROME!
# ===========================================================================

def build_ppcmac_3d_raycaster_ppc32_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile real interactive 3D textured FPS raycaster + sonar radar to PPC32 BE ELF -> strict lift -> WASM."""
    clang = _find_clang(False)
    lld = _find_lld()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p65_ppcmac_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc)

    guest_c = td / "ppc_marathon3d.c"
    guest_c.write_text('#include <stdint.h>\n#include <stddef.h>\n#include <stdarg.h>\n' + _FREESTANDING_LIBC_C + '''
/* Authentic PowerPC 32-bit Big-Endian Interactive 3D Starship Corridor Raycaster
 * Inspired by Bungie's 1994 PowerPC Mac classic Marathon! */
#define RW 128
#define RH 84
#define MW 16
#define MH 16

static const uint8_t MAP[MH][MW] = {
    {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
    {1,0,0,0,0,0,2,0,0,0,0,0,3,0,0,1},
    {1,0,0,0,0,0,2,0,0,4,4,0,3,0,0,1},
    {1,0,0,2,2,0,0,0,0,4,0,0,0,0,0,1},
    {1,0,0,2,0,0,0,0,0,0,0,0,0,3,0,1},
    {1,0,0,0,0,0,3,0,0,0,2,2,0,3,0,1},
    {1,2,0,0,0,0,3,0,0,0,0,0,0,0,0,1},
    {1,2,0,0,4,0,0,0,0,0,0,4,0,0,0,1},
    {1,0,0,0,4,0,0,0,0,0,0,4,0,2,0,1},
    {1,0,0,0,0,0,2,0,0,3,0,0,0,2,0,1},
    {1,0,3,3,0,0,2,0,0,3,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,2,0,0,0,1},
    {1,0,0,4,0,0,0,2,0,0,0,2,0,3,0,1},
    {1,0,0,4,0,0,0,2,0,0,0,0,0,3,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
};

static float g_px = 2.5f, g_py = 2.5f, g_ang = 0.45f;
static float g_zbuf[RW];
static uint32_t g_inited = 0u;
static uint32_t g_tick = 0u;
static uint32_t g_shots = 0u;
static int32_t g_flash = 0;

static float p_sin(float x) {
    float k = (float)(int32_t)(x * 0.15915494f);
    x -= k * 6.2831853f;
    if (x > 3.14159265f) x -= 6.2831853f;
    if (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}
static float p_cos(float x) { return p_sin(x + 1.5707963f); }

static inline uint32_t pack_rgb(int r, int g, int b) {
    if (r < 0) r = 0; if (r > 255) r = 255;
    if (g < 0) g = 0; if (g > 255) g = 255;
    if (b < 0) b = 0; if (b > 255) b = 255;
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static void texel(int wall_type, int tx, int ty, int side, float fog, int *or_, int *og, int *ob) {
    int r = 100, g = 110, b = 125;
    int border = (tx <= 1 || tx >= 30 || ty <= 1 || ty >= 30);
    if (wall_type == 1) { /* Starship titanium bulkhead panels */
        r = border ? 48 : 112; g = border ? 56 : 126; b = border ? 72 : 148;
        if (((tx == 8 || tx == 23) && ty > 3 && ty < 28) || (ty == 16)) { r -= 26; g -= 24; b -= 20; }
        if (ty >= 12 && ty <= 15 && tx >= 12 && tx <= 19) { r = 65; g = 215; b = 255; } /* glowing strip */
    } else if (wall_type == 2) { /* Security amber reactor conduit */
        r = border ? 58 : 165; g = border ? 44 : 115; b = border ? 28 : 52;
        if ((ty & 7) == 3 || (ty & 7) == 4) { r = 245; g = 185; b = 55; }
    } else if (wall_type == 3) { /* Emerald bio-lab glass wall */
        r = border ? 24 : 44; g = border ? 68 : 158; b = border ? 54 : 124;
        if (((tx + ty) & 7) == 0) { r += 40; g += 65; b += 55; }
    } else { /* Crimson command core pillar */
        r = border ? 62 : 175; g = border ? 22 : 48; b = border ? 32 : 68;
        if (tx >= 11 && tx <= 20 && ty >= 10 && ty <= 21) { r = 250; g = 110; b = 95; }
    }
    if (side) { r = (r * 3) >> 2; g = (g * 3) >> 2; b = (b * 3) >> 2; }
    int fr = (int)((float)r * fog + 14.0f * (1.0f - fog));
    int fg = (int)((float)g * fog + 18.0f * (1.0f - fog));
    int fb = (int)((float)b * fog + 28.0f * (1.0f - fog));
    *or_ = fr; *og = fg; *ob = fb;
}

void ppc_raycaster_entry(void) {
    volatile uint32_t *m = (volatile uint32_t *)0xE0000000u;
    uint32_t *fb = (uint32_t *)0x03000000u;
    uint32_t mode = m[0] & 3u;
    uint32_t inp  = m[1];
    uint32_t frm  = ++g_tick;
    if (!g_inited) { g_px = 2.5f; g_py = 2.5f; g_ang = 0.45f; g_inited = 1u; }

    float dx = p_cos(g_ang), dy = p_sin(g_ang);
    float spd = 0.085f;
    if (inp & 0x1Fu) {
        if (inp & 1u) g_ang -= 0.065f;
        if (inp & 2u) g_ang += 0.065f;
        if (inp & 4u) {
            float nx = g_px + dx * spd, ny = g_py + dy * spd;
            if (MAP[(int)g_py][(int)nx] == 0) g_px = nx;
            if (MAP[(int)ny][(int)g_px] == 0) g_py = ny;
        }
        if (inp & 8u) {
            float nx = g_px - dx * spd, ny = g_py - dy * spd;
            if (MAP[(int)g_py][(int)nx] == 0) g_px = nx;
            if (MAP[(int)ny][(int)g_px] == 0) g_py = ny;
        }
        if (inp & 16u) { g_flash = 6; g_shots++; }
    } else {
        /* Smooth autonomous starship corridor navigation */
        float look_x = g_px + dx * 0.95f, look_y = g_py + dy * 0.95f;
        if (MAP[(int)look_y][(int)look_x] != 0) {
            g_ang += 0.075f;
        } else {
            g_ang += 0.014f * p_sin((float)frm * 0.025f);
            float nx = g_px + dx * 0.055f, ny = g_py + dy * 0.055f;
            if (MAP[(int)g_py][(int)nx] == 0) g_px = nx;
            if (MAP[(int)ny][(int)g_px] == 0) g_py = ny;
        }
        if ((frm % 45u) == 0u) { g_flash = 5; g_shots++; }
    }
    if (g_flash > 0) g_flash--;

    dx = p_cos(g_ang); dy = p_sin(g_ang);
    float plx = -dy * 0.66f, ply = dx * 0.66f;

    /* Ceiling & Floor shading (4-wide unrolled for silky 60 FPS on lifted PPC32 BE!) */
    for (int y = 0; y < RH; y++) {
        uint32_t col;
        if (y < RH / 2) {
            int k = 18 + ((RH / 2 - y) * 34) / (RH / 2);
            col = (mode == 3u) ? pack_rgb(k, k + 14, k + 38) : pack_rgb(k, k + 5, k + 16);
        } else {
            int d = y - RH / 2;
            int k = 24 + (d * 56) / (RH / 2);
            col = (mode == 3u) ? pack_rgb(k - 4, k + 8, k + 24) : pack_rgb(k, k + 3, k + 10);
        }
        uint32_t *row = fb + y * RW;
        for (int x = 0; x < RW; x += 4) { row[x] = col; row[x + 1] = col; row[x + 2] = col; row[x + 3] = col; }
    }

    /* DDA Raycast every vertical column */
    for (int x = 0; x < RW; x++) {
        float cam_x = 2.0f * (float)x / (float)RW - 1.0f;
        float rdx = dx + plx * cam_x;
        float rdy = dy + ply * cam_x;
        int mx = (int)g_px, my = (int)g_py;
        float ddx = (rdx == 0.0f) ? 1e10f : fabsf(1.0f / rdx);
        float ddy = (rdy == 0.0f) ? 1e10f : fabsf(1.0f / rdy);
        int stepx, stepy;
        float sdx, sdy;
        if (rdx < 0.0f) { stepx = -1; sdx = (g_px - (float)mx) * ddx; }
        else { stepx = 1; sdx = ((float)mx + 1.0f - g_px) * ddx; }
        if (rdy < 0.0f) { stepy = -1; sdy = (g_py - (float)my) * ddy; }
        else { stepy = 1; sdy = ((float)my + 1.0f - g_py) * ddy; }

        int hit = 0, side = 0;
        for (int s = 0; s < 32 && !hit; s++) {
            if (sdx < sdy) { sdx += ddx; mx += stepx; side = 0; }
            else { sdy += ddy; my += stepy; side = 1; }
            if (mx >= 0 && mx < MW && my >= 0 && my < MH) hit = MAP[my][mx];
            else hit = 1;
        }
        float pdist = side ? (sdy - ddy) : (sdx - ddx);
        if (pdist < 0.12f) pdist = 0.12f;
        g_zbuf[x] = pdist;

        int lh = (int)((float)RH / pdist);
        int y0 = -lh / 2 + RH / 2;
        int y1 =  lh / 2 + RH / 2;
        int cy0 = y0 < 0 ? 0 : y0;
        int cy1 = y1 >= RH ? (RH - 1) : y1;

        float wx = side ? (g_px + pdist * rdx) : (g_py + pdist * rdy);
        wx -= (float)((int)wx);
        if (wx < 0.0f) wx += 1.0f;
        int tx = (int)(wx * 32.0f) & 31;
        float fog = 1.0f / (1.0f + pdist * pdist * 0.065f);
        if (fog < 0.14f) fog = 0.14f;

        for (int y = cy0; y <= cy1; y++) {
            int ty = (((y - y0) * 32) / (lh > 0 ? lh : 1)) & 31;
            int r, g, b;
            texel(hit, tx, ty, side, fog, &r, &g, &b);
            if (g_flash > 0) { r += g_flash * 8; g += g_flash * 10; b += g_flash * 14; }
            fb[y * RW + x] = pack_rgb(r, g, b);
        }
    }

    /* Patrolling 3D Energy Drone Sprites (Z-buffered against g_zbuf!) */
    const float sx[3] = { 4.2f + 0.9f * p_sin((float)frm * 0.04f), 10.5f, 8.5f + 1.4f * p_cos((float)frm * 0.03f) };
    const float sy[3] = { 4.2f, 8.2f + 1.1f * p_sin((float)frm * 0.04f), 12.5f };
    float inv_det = 1.0f / (plx * dy - dx * ply);
    for (int k = 0; k < 3; k++) {
        float spx = sx[k] - g_px, spy = sy[k] - g_py;
        float tx = inv_det * (dy * spx - dx * spy);
        float ty = inv_det * (-ply * spx + plx * spy);
        if (ty <= 0.35f) continue;
        int scx = (int)(((float)RW * 0.5f) * (1.0f + tx / ty));
        int sh = (int)(fabsf((float)RH / ty) * 0.65f);
        if (sh > 90) sh = 90;
        int rad = sh / 2;
        for (int x = scx - rad; x <= scx + rad; x++) {
            if (x < 0 || x >= RW || ty >= g_zbuf[x]) continue;
            for (int y = RH / 2 - rad; y <= RH / 2 + rad; y++) {
                if (y < 0 || y >= RH) continue;
                int dxp = x - scx, dyp = y - RH / 2;
                int r2 = dxp * dxp + dyp * dyp;
                if (r2 <= rad * rad) {
                    int core = r2 < (rad * rad) / 4;
                    fb[y * RW + x] = core ? pack_rgb(255, 240, 120) : ((k == 1) ? pack_rgb(65, 225, 255) : pack_rgb(245, 75, 115));
                }
            }
        }
    }

    /* Plasma Rifle Muzzle Flash + Crosshair + Compact Minimap Sonar (bottom-left) */
    fb[(RH / 2) * RW + (RW / 2)] = pack_rgb(120, 255, 180);
    fb[(RH / 2) * RW + (RW / 2) - 2] = pack_rgb(120, 255, 180);
    fb[(RH / 2) * RW + (RW / 2) + 2] = pack_rgb(120, 255, 180);
    fb[(RH / 2 - 2) * RW + (RW / 2)] = pack_rgb(120, 255, 180);
    fb[(RH / 2 + 2) * RW + (RW / 2)] = pack_rgb(120, 255, 180);
    if (g_flash > 0) {
        for (int y = RH - 22; y < RH; y++)
            for (int x = RW / 2 - 6; x <= RW / 2 + 6; x++)
                if (x >= 0 && x < RW) fb[y * RW + x] = pack_rgb(110, 235, 255);
    }
    /* Crisp top-down sonar radar in bottom-left corner of 3D viewport */
    for (int r = 0; r < MH; r++) {
        for (int c = 0; c < MW; c++) {
            uint32_t col = MAP[r][c] ? pack_rgb(80, 165, 225) : pack_rgb(10, 22, 30);
            int by = RH - 34 + r * 2, bx = 3 + c * 2;
            fb[by * RW + bx] = col; fb[by * RW + bx + 1] = col;
            fb[(by + 1) * RW + bx] = col; fb[(by + 1) * RW + bx + 1] = col;
        }
    }
    int pxm = 3 + (int)g_px * 2, pym = RH - 34 + (int)g_py * 2;
    fb[pym * RW + pxm] = pack_rgb(120, 255, 145);
    fb[pym * RW + pxm + 1] = pack_rgb(120, 255, 145);
    fb[(pym + 1) * RW + pxm] = pack_rgb(120, 255, 145);
    fb[(pym + 1) * RW + pxm + 1] = pack_rgb(120, 255, 145);
    m[3] = g_shots;
}
''')
    o = td / "ppc_marathon3d.o"
    elf = td / "ppc_marathon3d.elf"
    lds = td / "ppc.ld"
    lds.write_text("ENTRY(ppc_raycaster_entry)\nSECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n")
    subprocess.run([clang, "--target=powerpc-unknown-none-elf", "-mcpu=603e", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-I", str(inc), "-c", str(guest_c), "-o", str(o)], check=True)
    subprocess.run([lld, "-m", "elf32ppc", "-T", str(lds), "-o", str(elf), str(o)], check=True)
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()

    drv = load_driver(elf)
    res = lift_ppc_be_driver(drv, prefix="ppcmac", strict=True, embed_image=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+ppcmac_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+ppcmac_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void ppcmac_dispatch_pc(janus_ppc_be_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: ppcmac_bb_{va:08x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void ppcmac_dispatch_pc(janus_ppc_be_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 8000000u && !c->halted; _st++) {\n"
        "        if (c->pc == 0xDEAD0000u || c->pc == JANUS_RET_SENTINEL) return;\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->fault_count++; c->halted = -2; return;\n"
        "        }\n    }\n}\n"
        "static void ppcmac_dispatch(janus_ppc_be_cpu_t *c, uint32_t target) { c->pc = target; ppcmac_dispatch_pc(c); }\n"
    )

    host_c = f'''
static uint8_t g_elf_ram[2560u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_fb[128u * 84u * 4u];
static janus_bus_t g_bus;
static janus_ppc_be_cpu_t g_cpu;
static uint32_t g_mmio[4];
static float g_ph[4] = {{0.0f, 0.0f, 0.0f, 0.0f}};

static uint32_t ppc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void ppc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static void ppc_step(uint32_t mode, uint32_t inp, uint32_t frm) {{
    g_mmio[0] = mode; g_mmio[1] = inp; g_mmio[2] = frm;
    g_cpu.gpr[1] = 0x0100F000u; g_cpu.lr = 0xDEAD0000u; g_cpu.halted = 0;
    ppcmac_dispatch(&g_cpu, 0x{drv.entry_va:08x}u);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_out_fb, 0, sizeof(g_out_fb));
    memcpy(g_elf_ram, ppcmac_image_bytes, PPCMAC_IMAGE_SIZE < sizeof(g_elf_ram) ? PPCMAC_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = ppc_mmio_r; g_bus.mmio_write = ppc_mmio_w;
    janus_bus_map(&g_bus, PPCMAC_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_out_fb), g_out_fb, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    ppc_step(0u, 0u, 0u);
    return (g_bus.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode & 3u;
    ppc_step(m, input_mask & 0x1Fu, g_frame_num);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    /* Authentic Macintosh Desktop Backdrop per PowerPC Mac Era */
    uint8_t dkr = (m == 0u) ? 105u : ((m == 1u) ? 88u : ((m == 2u) ? 118u : 40u));
    uint8_t dkg = (m == 0u) ? 112u : ((m == 1u) ? 132u : ((m == 2u) ? 136u : 108u));
    uint8_t dkb = (m == 0u) ? 138u : ((m == 1u) ? 182u : ((m == 2u) ? 168u : 192u));
    fb_clear(dkr, dkg, dkb);
    /* Top Classic Mac / OS X Menu Bar */
    fb_rect(0, 0, 320, 13, 240, 243, 248);
    fb_rect(0, 13, 320, 1, 46, 52, 64);
    const char *mbar = (m == 0u)
        ? "POWER MAC 6100 | SYSTEM 7.5 | MARATHON 3D PPC"
        : ((m == 1u)
            ? "POWER MAC G3 B&W | MAC OS 8.6 | 3D ENGINE PPC"
            : ((m == 2u)
                ? "POWER MAC G4 CUBE | MAC OS 9.2 | 3D ENGINE PPC"
                : "POWER MAC G5 | OS X PANTHER | 3D ENGINE PPC"));
    fb_text(6, 3, mbar, 22, 26, 36, 1);

    /* Authentic Platinum / Aqua Application Window framing the live 192x124 PPC32 3D Engine */
    fb_rect(8, 18, 206, 152, 22, 26, 34);
    fb_rect_outline(8, 18, 206, 152, 28, 34, 46);
    fb_rect(9, 19, 204, 15, (m == 3u) ? 202 : 214, (m == 3u) ? 218 : 216, (m == 3u) ? 238 : 226);
    fb_rect(9, 34, 204, 1, 70, 78, 92);
    if (m == 3u) {{ /* OS X Panther Aqua Traffic-Light Window Controls */
        fb_circle(16, 26, 3, 235, 76, 68, 1);
        fb_circle(25, 26, 3, 245, 186, 52, 1);
        fb_circle(34, 26, 3, 72, 198, 78, 1);
        fb_text(44, 23, "STARSHIP 3D (PPC32 BE)", 26, 32, 46, 1);
    }} else {{ /* Classic Mac Platinum Close Box + Pinstripes */
        fb_rect_outline(13, 22, 9, 9, 60, 64, 76);
        fb_text(28, 23, "STARSHIP 3D (PPC32 BE)", 26, 30, 42, 1);
    }}
    /* Blit live 128x84 PPC32 Big-Endian 3D framebuffer cleanly scaled into 196x128 Mac window! */
    for (int32_t y = 0; y < 128; y++) {{
        int32_t sy = (y * 84) / 128;
        for (int32_t x = 0; x < 196; x++) {{
            int32_t sx = (x * 128) / 196;
            uint32_t off = (uint32_t)(sy * 128 + sx) * 4u;
            /* Big-Endian PPC32 uint32_t 0x00RRGGBB -> bytes [1]=R, [2]=G, [3]=B */
            fb_px(13 + x, 38 + y, g_out_fb[off + 1u], g_out_fb[off + 2u], g_out_fb[off + 3u]);
        }}
    }}

    /* Right panel: Real lifted PPC32 BE proof */
    fb_rect(220, 18, 96, 152, 16, 20, 30);
    fb_rect_outline(220, 18, 96, 152, 68, 92, 128);
    fb_text(224, 23, "PPC32 BE PROOF", 115, 215, 255, 1);
    fb_text(224, 34, "3D RAYCASTER", 222, 232, 244, 1);
    fb_text(224, 44, "SONAR + DRONES", 155, 195, 220, 1);
    fb_text(224, 56, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 66, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(224, 76, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 90, "ERA:", 140, 165, 190, 1);
    fb_text(252, 90, (m == 0u) ? "6100" : ((m == 1u) ? "G3" : ((m == 2u) ? "G4 CUBE" : "G5 DUAL")), 255, 220, 110, 1);
    fb_text(224, 102, "SHOTS:", 140, 165, 190, 1);
    fb_num(264, 102, (int32_t)g_mmio[3], 125, 245, 185, 1);
    fb_text(224, 116, "PPC BLKS:", 140, 165, 190, 1);
    fb_num(224, 126, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(224, 138, "WASD / ARROWS", 150, 188, 212, 1);
    fb_text(224, 148, "SPACE: FIRE", 150, 188, 212, 1);
    fb_text(224, 158, "NO APPLE ROM", 150, 195, 165, 1);

    /* Iconic PowerPC Mac F-Major Warm Startup Chime fading into sci-fi synth pad */
    static const float CHIME[4] = {{ 174.61f, 220.00f, 261.63f, 349.23f }};
    float chime_env = (g_frame_num < 90u) ? (1.0f - (float)g_frame_num / 90.0f) : 0.12f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        float s = 0.0f;
        for (int v = 0; v < 4; v++) {{
            g_ph[v] += CHIME[v] / 44100.0f;
            if (g_ph[v] >= 1.0f) g_ph[v] -= 1.0f;
            s += fb_sinf(g_ph[v] * 6.2831853f) * 0.045f * chime_env;
        }}
        dsp_write_sample(i, s, s * 0.96f, 0.24f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    sz, sha = _compile_wasm_sized(out_wasm, "ppcmac3d", full_c, 6291456, 12582912, td)
    return {
        "demo": "ppc_mac_6100_g3_g4_g5",
        "elf_sha256": elf_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


def build_all_pass65_priority(out_dir: str | Path) -> list[dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_pocketstation_tetris_wasm(out / "arm32_pocketstation_lcd.wasm"),
        build_n64_tinygl_castle_mipsbe_wasm(out / "mips_n64_r4300i_rdp_3d.wasm"),
        build_ppcmac_3d_raycaster_ppc32_wasm(out / "ppc_mac_6100_g3_g4_g5.wasm"),
    ]
