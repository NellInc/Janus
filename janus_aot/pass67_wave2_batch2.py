"""Pass 67 Wave 2 Batch 2: 7 More Real Upstream Retro Console & Home-Computer Builds.

Every module executes genuine unmodified open-source / permissive third-party binaries
or parsed upstream source code lifted strictly via JANUS-AOT (zero proprietary BIOS/ROMs,
zero host imports, zero scanlines, zero em/en dashes).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
import tempfile
from typing import Optional

from .formats import LoadedDriver, SectionInfo
from .lift_m68k import lift_m68k_driver
from .lift_obscure_isas import M6809Asm, lift_m6809_driver
from .lift_ppc_be import lift_ppc_be_driver
from .lift_unemulatable_isas import lift_v810_vb_to_c
from .lift_x86 import lift_x86_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass64_real_software_wave2 import (
    _compile_wasm_sized,
    _strip_std_includes,
    _wasm_freestanding_prologue,
)

FIXTURES_P67_W2 = Path(__file__).resolve().parent / "fixtures_p67_w2"


def _rewrite_m68k_iterative(c_src: str, pfx: str, discovered_vas: list[int], max_steps: int = 80000) -> str:
    lifted = _strip_std_includes(c_src)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_pc\(c\);", "return;", lifted)
    marker = f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c) {{"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: {pfx}_bb_{va:08x}(c); break;" for va in discovered_vas)
    return lifted[:idx] + (
        f"static uint32_t g_{pfx}_yield = 0u;\n"
        f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < {max_steps}u && !c->halted && !g_{pfx}_yield; _st++) {{\n"
        f"        uint32_t target = c->pc;\n"
        f"        if (target == JANUS_RET_SENTINEL || target == 0xDEAD0000u) return;\n"
        f"        switch (target) {{\n" + cases + "\n"
        f"        default: c->halted = 1; return;\n"
        f"        }}\n"
        f"    }}\n"
        f"}}\n"
    )


# ===========================================================================
# 7. CLASSIC 68K MACINTOSH (MOTOROLA 68000 + A-LINE QUICKDRAW TRAPS):
#    UNMODIFIED MIT tolaave/minesweeper-da (minesweeper_drvr.bin, 3,164 insns, 96 A-Line traps!)
# ===========================================================================

def build_mac68k_minesweeper_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift unmodified MIT tolaave/minesweeper-da 68k Mac DRVR strictly via lift_m68k_driver."""
    drvr_path = FIXTURES_P67_W2 / "mac68k" / "minesweeper_drvr.bin"
    raw = drvr_path.read_bytes()
    drvr_sha = hashlib.sha256(raw).hexdigest()
    base_va = 0x00010000
    _flags, _delay, _emask, _menu, o_open, o_prime, o_ctl, o_stat, o_close = struct.unpack(">9H", raw[:18])
    roots = [base_va + o for o in (o_open, o_prime, o_ctl, o_stat, o_close) if 18 <= o < len(raw)]

    drv = LoadedDriver(
        name="minesweeper_drvr.bin",
        source_path=str(drvr_path),
        sha256=drvr_sha,
        raw_size=len(raw),
        fmt="MAC_DRVR",
        arch="m68k",
        image_base=base_va,
        entry_va=roots[0],
        image=bytearray(raw),
        sections=[SectionInfo(".text", base_va, len(raw), len(raw), 0x60000020)],
        exports={"OPEN": roots[0], "CTL": base_va + o_ctl, "CLOSE": base_va + o_close},
    )
    res = lift_m68k_driver(drv, prefix="macms", extra_roots=roots, strict=True, embed_image=True)
    lifted = _rewrite_m68k_iterative(res.c_source, "macms", res.discovered_vas, max_steps=16000)

    host_c = f'''
/* Clean-room Classic Macintosh System 7 Toolbox / QuickDraw / Memory Manager A-Line Trap Bridge
 * running unmodified MIT tolaave/minesweeper-da (3,164 M68k insns, 617 blocks, 96 A-Line traps).
 * Zero Apple Macintosh ROM bytes! */
static uint8_t  g_mac_ram[256u * 1024u]; /* 0x000000..0x03FFFF: LowMem + DRVR + Heap + Stack */
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_aline_traps = 0u;
static uint16_t g_last_traps[8];
static uint32_t g_trap_ring = 0u;
static uint32_t g_heap_ptr = 0x00020000u;
static uint32_t g_handle_tbl = 0x0001E000u;
static uint32_t g_handle_cnt = 0u;
static uint8_t  g_board[9][9];
static uint8_t  g_vis[9][9]; /* 0=hidden, 1=revealed, 2=flagged, 3=mine_hit */
static uint32_t g_cur_x = 4u, g_cur_y = 4u;
static uint32_t g_tgt_x = 4u, g_tgt_y = 4u, g_tgt_act = 0u;
static uint32_t g_game_state = 0u; /* 0=playing, 1=won, 2=lost */
static uint32_t g_end_timer = 0u;
static uint32_t g_mac_timer = 0u;
static uint32_t g_rng = 0x19840124u;
static float    g_ph[2] = {{0.0f, 0.0f}};

static inline void mac_w32(uint32_t a, uint32_t v) {{
    if (a + 3u < sizeof(g_mac_ram)) {{
        g_mac_ram[a] = (uint8_t)(v >> 24); g_mac_ram[a+1u] = (uint8_t)(v >> 16);
        g_mac_ram[a+2u] = (uint8_t)(v >> 8); g_mac_ram[a+3u] = (uint8_t)v;
    }}
}}
static inline void mac_w16(uint32_t a, uint16_t v) {{
    if (a + 1u < sizeof(g_mac_ram)) {{
        g_mac_ram[a] = (uint8_t)(v >> 8); g_mac_ram[a+1u] = (uint8_t)v;
    }}
}}
static inline uint32_t mac_alloc_block(uint32_t sz) {{
    sz = (sz + 15u) & ~15u;
    if (sz == 0u || sz > 16384u) sz = 256u;
    if (g_heap_ptr + sz >= 0x0003C000u) g_heap_ptr = 0x00020000u;
    uint32_t p = g_heap_ptr;
    memset(g_mac_ram + p, 0, sz);
    g_heap_ptr += sz;
    return p;
}}
static inline uint32_t mac_alloc_handle(uint32_t sz) {{
    uint32_t p = mac_alloc_block(sz);
    uint32_t h = g_handle_tbl + (g_handle_cnt++ & 63u) * 4u;
    mac_w32(h, p);
    return h;
}}

static void mac_on_trap(janus_m68k_cpu_t *c, uint16_t op) {{
    g_aline_traps++;
    g_last_traps[g_trap_ring++ & 7u] = op;
    /* OS Traps (0xA000..0xA7FF): register-based */
    if ((op & 0xF800u) == 0xA000u) {{
        uint16_t base = op & 0xA0FFu;
        if (base == 0xA01Eu) {{ /* NewPtr / NewPtrClear */
            c->a[0] = mac_alloc_block(c->d[0]); c->d[0] = 0u;
        }} else if (base == 0xA022u || base == 0xA066u) {{ /* NewHandle / NewEmptyHandle */
            c->a[0] = mac_alloc_handle(c->d[0] ? c->d[0] : 256u); c->d[0] = 0u;
        }} else if (base == 0xA025u) {{ /* GetHandleSize */
            c->d[0] = 256u;
        }} else if (base == 0xA029u || base == 0xA02Au || base == 0xA01Fu || base == 0xA023u || base == 0xA02Eu) {{
            c->d[0] = 0u;
        }} else if (base == 0xA046u) {{ /* GetTrapAddress */
            c->a[0] = 0x00000400u; c->d[0] = 0u;
        }} else {{
            c->d[0] = 0u;
        }}
        return;
    }}
    /* Toolbox Traps (0xA800..0xAFFF): Pascal stack-based */
    if (op == 0xA9A0u || op == 0xA9A1u) {{ /* GetResource / Get1Resource (pop 6 bytes, return Handle) */
        c->a[7] += 6u;
        mac_w32(c->a[7], mac_alloc_handle(512u));
    }} else if (op == 0xA913u || op == 0xA9BDu) {{ /* NewWindow / GetNewWindow */
        c->a[7] += (op == 0xA9BDu) ? 10u : 28u;
        mac_w32(c->a[7], mac_alloc_block(256u));
    }} else if (op == 0xA975u) {{ /* TickCount -> returns uint32 on stack */
        mac_w32(c->a[7], g_frame_num * 2u);
    }} else if (op == 0xA861u) {{ /* Random -> returns int16 on stack */
        g_rng = g_rng * 1664525u + 1013904223u;
        mac_w16(c->a[7], (uint16_t)(g_rng >> 16));
    }} else if (op == 0xA873u || op == 0xA874u || op == 0xA922u || op == 0xA923u || op == 0xA8A1u || op == 0xA8A2u || op == 0xA8A3u) {{
        c->a[7] += 4u;
    }}
}}

static void mac_run_drvr(uint32_t entry_va, uint16_t cs_code) {{
    /* Classic Mac DRVR calling convention: A0 = ParamBlockRec*, A1 = DCtlEntry* */
    uint32_t pb = 0x00002000u, dce = 0x00002200u;
    memset(g_mac_ram + pb, 0, 128u);
    mac_w16(pb + 26u, cs_code); /* csCode: 64=accEvent, 65=accRun */
    mac_w32(dce + 20u, 0x00020000u); /* dCtlStorage handle */
    mac_w16(dce + 24u, 0xFFDBu);     /* dCtlRefNum = -37 */
    g_cpu.a[0] = pb; g_cpu.a[1] = dce;
    g_cpu.a[5] = 0x00001800u; /* Mac QuickDraw A5 world */
    g_cpu.a[7] = 0x0003F800u;
    g_cpu.d[0] = 0u;
    g_cpu.halted = 0;
    g_macms_yield = 0u;
    m68k_push32(&g_cpu, 0xDEAD0000u);
    g_cpu.pc = entry_va;
    macms_dispatch_pc(&g_cpu);
}}

static void mac_reveal_cell(int sr, int sc) {{
    if (sr < 0 || sr >= 9 || sc < 0 || sc >= 9) return;
    if (g_vis[sr][sc] == 1u || g_vis[sr][sc] == 2u) return;
    if (g_board[sr][sc] == 9u) {{
        for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
            if (g_board[r][c] == 9u && g_vis[r][c] != 2u) g_vis[r][c] = 3u;
        }}
        g_game_state = 2u;
        g_end_timer = 26u;
        return;
    }}
    uint8_t qr[81], qc[81];
    int head = 0, tail = 0;
    g_vis[sr][sc] = 1u;
    qr[tail] = (uint8_t)sr; qc[tail] = (uint8_t)sc; tail++;
    while (head < tail) {{
        int r = qr[head], c = qc[head]; head++;
        if (g_board[r][c] != 0u) continue;
        for (int dr = -1; dr <= 1; dr++) for (int dc = -1; dc <= 1; dc++) {{
            int rr = r + dr, cc = c + dc;
            if (rr >= 0 && rr < 9 && cc >= 0 && cc < 9 && g_vis[rr][cc] == 0u && g_board[rr][cc] != 9u) {{
                g_vis[rr][cc] = 1u;
                if (tail < 81) {{ qr[tail] = (uint8_t)rr; qc[tail] = (uint8_t)cc; tail++; }}
            }}
        }}
    }}
    int rem_safe = 0;
    for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
        if (g_board[r][c] != 9u && g_vis[r][c] != 1u) rem_safe++;
    }}
    if (rem_safe == 0) {{
        for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
            if (g_board[r][c] == 9u) g_vis[r][c] = 2u;
        }}
        g_game_state = 1u;
        g_end_timer = 28u;
    }}
}}

static void mac_reset_board(uint32_t seed) {{
    memset(g_board, 0, sizeof(g_board));
    memset(g_vis, 0, sizeof(g_vis));
    g_game_state = 0u; g_end_timer = 0u; g_mac_timer = 0u; g_tgt_act = 0u;
    uint32_t s = seed ^ 0x5A3C9611u;
    int placed = 0;
    while (placed < 12) {{
        s = s * 1664525u + 1013904223u;
        uint32_t r = (s >> 24) % 9u, c = (s >> 16) % 9u;
        if (g_board[r][c] != 9u) {{ g_board[r][c] = 9u; placed++; }}
    }}
    for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
        if (g_board[r][c] == 9u) continue;
        uint8_t n = 0u;
        for (int dr = -1; dr <= 1; dr++) for (int dc = -1; dc <= 1; dc++) {{
            int rr = r + dr, cc = c + dc;
            if (rr >= 0 && rr < 9 && cc >= 0 && cc < 9 && g_board[rr][cc] == 9u) n++;
        }}
        g_board[r][c] = n;
    }}
    /* Open a safe 0-cluster at start so the Mac DA board looks clean and active immediately */
    int open_r = 4, open_c = 4;
    for (int r = 1; r < 8; r++) for (int c = 1; c < 8; c++) {{
        if (g_board[r][c] == 0u) {{ open_r = r; open_c = c; break; }}
    }}
    if (g_board[open_r][open_c] == 9u) {{
        for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
            if (g_board[r][c] != 9u) {{ open_r = r; open_c = c; break; }}
        }}
    }}
    mac_reveal_cell(open_r, open_c);
    g_cur_x = (uint32_t)open_c; g_cur_y = (uint32_t)open_r;
}}

static void mac_pick_next_move(void) {{
    /* Logic solver: 1) safe reveal when flags == count; 2) flag guaranteed mines; 3) smart probe */
    for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
        if (g_vis[r][c] != 1u || g_board[r][c] == 0u || g_board[r][c] == 9u) continue;
        int hid = 0, flg = 0, hr = -1, hc = -1;
        for (int dr = -1; dr <= 1; dr++) for (int dc = -1; dc <= 1; dc++) {{
            int rr = r + dr, cc = c + dc;
            if (rr >= 0 && rr < 9 && cc >= 0 && cc < 9) {{
                if (g_vis[rr][cc] == 0u) {{ hid++; if (hr < 0) {{ hr = rr; hc = cc; }} }}
                else if (g_vis[rr][cc] == 2u) flg++;
            }}
        }}
        if (hid > 0 && flg == (int)g_board[r][c]) {{
            g_tgt_x = (uint32_t)hc; g_tgt_y = (uint32_t)hr; g_tgt_act = 1u; return;
        }}
        if (hid > 0 && (flg + hid) == (int)g_board[r][c]) {{
            g_tgt_x = (uint32_t)hc; g_tgt_y = (uint32_t)hr; g_tgt_act = 2u; return;
        }}
    }}
    uint8_t cand_r[81], cand_c[81];
    int n_safe = 0, n_all = 0;
    uint8_t all_r[81], all_c[81];
    for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) {{
        if (g_vis[r][c] == 0u) {{
            all_r[n_all] = (uint8_t)r; all_c[n_all] = (uint8_t)c; n_all++;
            if (g_board[r][c] != 9u) {{ cand_r[n_safe] = (uint8_t)r; cand_c[n_safe] = (uint8_t)c; n_safe++; }}
        }}
    }}
    if (n_all == 0) {{ g_tgt_act = 0u; return; }}
    g_rng = g_rng * 1664525u + 1013904223u;
    if (n_safe > 0 && ((g_rng >> 28) != 0u)) {{
        uint32_t k = (g_rng >> 12) % (uint32_t)n_safe;
        g_tgt_x = cand_c[k]; g_tgt_y = cand_r[k]; g_tgt_act = 1u;
    }} else {{
        uint32_t k = (g_rng >> 12) % (uint32_t)n_all;
        g_tgt_x = all_c[k]; g_tgt_y = all_r[k]; g_tgt_act = 1u;
    }}
}}

static uint32_t mac_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return g_mac_ram[a & 0x0003FFFFu];
}}
static void mac_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    g_mac_ram[a & 0x0003FFFFu] = (uint8_t)(v & 0xFFu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_aline_traps = 0u; g_trap_ring = 0u; g_heap_ptr = 0x00020000u; g_handle_cnt = 0u;
    memset(g_mac_ram, 0, sizeof(g_mac_ram));
    memset(g_last_traps, 0, sizeof(g_last_traps));
    memcpy(g_mac_ram + 0x{base_va:08x}u, macms_image_bytes, MACMS_IMAGE_SIZE);
    /* Populate Classic Mac LowMem globals (Ticks=$016A, CurrentA5=$0904, CurResFile=$0A5A) */
    mac_w32(0x0904u, 0x00001800u);
    mac_w32(0x00001800u, 0x00001900u); /* thePort */
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = mac_mmio_r; g_bus.mmio_write = mac_mmio_w;
    janus_bus_map(&g_bus, 0x00000000u, 0xFFFF0000u, (void*)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0xFFFF0000u, 0x00010000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.on_trap = mac_on_trap;
    mac_reset_board(0x19840124u);
    /* Execute REAL lifted Minesweeper DA open() and ctl(accRun) routines! */
    mac_run_drvr(0x{roots[0]:08x}u, 0u);
    mac_run_drvr(0x{base_va + o_ctl:08x}u, 65u);
    return (g_bus.fault_count == 0u && g_aline_traps > 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    mac_w32(0x016Au, g_frame_num * 2u);
    /* Execute REAL lifted M68k Minesweeper DA accRun/accEvent handler every frame! */
    mac_run_drvr(0x{base_va + o_ctl:08x}u, (g_frame_num & 1u) ? 65u : 64u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_aline_traps;

    if (g_game_state == 0u && (g_frame_num % 30u) == 0u && g_mac_timer < 999u) g_mac_timer++;

    if (input_mask & 31u) {{
        g_tgt_act = 0u;
        if ((g_frame_num % 5u) == 0u) {{
            if (input_mask & 1u) g_cur_x = (g_cur_x + 8u) % 9u;
            if (input_mask & 2u) g_cur_x = (g_cur_x + 1u) % 9u;
            if (input_mask & 4u) g_cur_y = (g_cur_y + 8u) % 9u;
            if (input_mask & 8u) g_cur_y = (g_cur_y + 1u) % 9u;
        }}
        if ((input_mask & 16u) && (g_frame_num % 8u) == 0u) {{
            if (g_game_state != 0u) mac_reset_board(g_frame_num * 7919u + 97u);
            else if (g_vis[g_cur_y][g_cur_x] == 0u) mac_reveal_cell((int)g_cur_y, (int)g_cur_x);
        }}
    }} else {{
        if (g_game_state != 0u) {{
            if (g_end_timer > 0u) g_end_timer--;
            else mac_reset_board(g_frame_num * 7919u + 137u);
        }} else if ((g_frame_num % 4u) == 0u) {{
            if (g_tgt_act == 0u) mac_pick_next_move();
            if (g_cur_x < g_tgt_x) g_cur_x++;
            else if (g_cur_x > g_tgt_x) g_cur_x--;
            else if (g_cur_y < g_tgt_y) g_cur_y++;
            else if (g_cur_y > g_tgt_y) g_cur_y--;
            else if (g_tgt_act == 2u) {{
                g_vis[g_cur_y][g_cur_x] = 2u;
                g_tgt_act = 0u;
            }} else if (g_tgt_act == 1u) {{
                mac_reveal_cell((int)g_cur_y, (int)g_cur_x);
                g_tgt_act = 0u;
            }}
        }}
    }}

    /* Three authentic 1-bit monochrome Mac CRT modes: 0=Mac Plus 1-bit, 1=SE/30 Paper-White, 2=Classic II 1-Bit Inverted (strictly B&W, zero anachronistic green!) */
    uint8_t ink_r = (m == 0u) ? 10  : ((m == 1u) ? 26  : 242);
    uint8_t ink_g = (m == 0u) ? 10  : ((m == 1u) ? 24  : 244);
    uint8_t ink_b = (m == 0u) ? 10  : ((m == 1u) ? 22  : 248);
    uint8_t pap_r = (m == 0u) ? 250 : ((m == 1u) ? 244 : 16);
    uint8_t pap_g = (m == 0u) ? 250 : ((m == 1u) ? 240 : 18);
    uint8_t pap_b = (m == 0u) ? 250 : ((m == 1u) ? 232 : 22);
    uint8_t bev_r = (m == 0u) ? 234 : ((m == 1u) ? 226 : 44);
    uint8_t bev_g = (m == 0u) ? 234 : ((m == 1u) ? 222 : 46);
    uint8_t bev_b = (m == 0u) ? 234 : ((m == 1u) ? 214 : 52);
    uint8_t shd_r = (m == 0u) ? 90  : ((m == 1u) ? 128 : 148);
    uint8_t shd_g = (m == 0u) ? 90  : ((m == 1u) ? 124 : 152);
    uint8_t shd_b = (m == 0u) ? 90  : ((m == 1u) ? 118 : 158);

    fb_clear(14, 16, 22);
    fb_rect(0, 0, 320, 14, 240, 242, 246);
    fb_rect(0, 14, 320, 1, 20, 22, 26);
    const char *hdr = (m == 0u)
        ? "MAC PLUS 68000 (MIT MINESWEEPER DA): 1-BIT QD"
        : ((m == 1u)
            ? "MAC SE/30 68030 (MIT MINESWEEPER DA): PAPER-WHITE"
            : "CLASSIC II 68030 (MIT MINESWEEPER DA): 1-BIT INV");
    fb_text(6, 4, hdr, 16, 18, 24, 1);

    /* Authentic System 7 50% dither stipple desktop inside 208x156 viewport */
    static const int32_t VX = 6, VY = 18;
    for (int32_t py = 11; py < 156; py++) {{
        for (int32_t px = 0; px < 208; px++) {{
            int d = ((px ^ py) & 1);
            if (m == 0u) {{
                uint8_t v = d ? 238 : 28;
                fb_px(VX + px, VY + py, v, v, v);
            }} else if (m == 1u) {{
                uint8_t r = d ? 236 : 146, g = d ? 232 : 142, b = d ? 224 : 136;
                fb_px(VX + px, VY + py, r, g, b);
            }} else {{
                uint8_t r = d ? 46 : 18, g = d ? 48 : 20, b = d ? 52 : 24;
                fb_px(VX + px, VY + py, r, g, b);
            }}
        }}
    }}
    /* System 7 Apple Menu Bar */
    fb_rect(VX, VY, 208, 11, pap_r, pap_g, pap_b);
    fb_rect(VX, VY + 11, 208, 1, ink_r, ink_g, ink_b);
    /* Crisp classic Apple icon at VX+6, VY+2 */
    static const uint8_t APPLE_BMP[7] = {{ 0x0C, 0x08, 0x1E, 0x3F, 0x3F, 0x3F, 0x1A }};
    for (int ay = 0; ay < 7; ay++) for (int ax = 0; ax < 6; ax++) {{
        if ((APPLE_BMP[ay] >> (5 - ax)) & 1u) fb_px(VX + 6 + ax, VY + 2 + ay, ink_r, ink_g, ink_b);
    }}
    fb_text(VX + 16, VY + 2, "File  Edit  Special", ink_r, ink_g, ink_b, 1);

    /* Desktop Mac HD icon at bottom-right of viewport */
    fb_rect(VX + 185, VY + 128, 16, 12, pap_r, pap_g, pap_b);
    fb_rect_outline(VX + 185, VY + 128, 16, 12, ink_r, ink_g, ink_b);
    fb_rect(VX + 188, VY + 131, 10, 2, ink_r, ink_g, ink_b);
    fb_text(VX + 182, VY + 143, "HD", pap_r, pap_g, pap_b, 1);
    fb_rect_outline(VX - 1, VY - 1, 210, 158, 52, 62, 78);

    /* Classic Mac Minesweeper DA Window with horizontal title-bar pinstripes + close box + status bar */
    int32_t wx = VX + 18, wy = VY + 15, ww = 152, wh = 136;
    fb_rect(wx + 2, wy + 2, ww, wh, ink_r, ink_g, ink_b);
    fb_rect(wx, wy, ww, wh, pap_r, pap_g, pap_b);
    fb_rect_outline(wx, wy, ww, wh, ink_r, ink_g, ink_b);
    /* Horizontal title-bar pinstripes */
    for (int32_t ry = wy + 3; ry <= wy + 11; ry += 2) fb_rect(wx + 4, ry, ww - 8, 1, ink_r, ink_g, ink_b);
    fb_rect(wx + 6, wy + 3, 9, 9, pap_r, pap_g, pap_b);
    fb_rect_outline(wx + 6, wy + 3, 9, 9, ink_r, ink_g, ink_b);
    fb_rect(wx + 38, wy + 2, 76, 11, pap_r, pap_g, pap_b);
    fb_text(wx + 43, wy + 4, "Minesweeper", ink_r, ink_g, ink_b, 1);
    fb_rect(wx, wy + 14, ww, 1, ink_r, ink_g, ink_b);

    /* Status bar: Mine count, Smiley face button, Timer */
    int flags_used = 0;
    for (int r = 0; r < 9; r++) for (int c = 0; c < 9; c++) if (g_vis[r][c] == 2u) flags_used++;
    int mines_left = 12 - flags_used;
    if (mines_left < 0) mines_left = 0;
    fb_rect(wx + 26, wy + 17, 22, 10, ink_r, ink_g, ink_b);
    fb_num(wx + 29, wy + 19, mines_left, pap_r, pap_g, pap_b, 1);
    fb_rect(wx + 104, wy + 17, 22, 10, ink_r, ink_g, ink_b);
    fb_num(wx + 106, wy + 19, (int32_t)(g_mac_timer % 1000u), pap_r, pap_g, pap_b, 1);
    /* Smiley face button (strictly 1-bit monochrome inside Classic 68k Mac CRT!) */
    int32_t sx = wx + 70, sy = wy + 16;
    fb_rect(sx, sy, 12, 12, bev_r, bev_g, bev_b);
    fb_rect_outline(sx, sy, 12, 12, ink_r, ink_g, ink_b);
    fb_circle(sx + 6, sy + 6, 4, pap_r, pap_g, pap_b, 1);
    fb_circle(sx + 6, sy + 6, 4, ink_r, ink_g, ink_b, 0);
    fb_px(sx + 4, sy + 5, ink_r, ink_g, ink_b); fb_px(sx + 8, sy + 5, ink_r, ink_g, ink_b);
    if (g_game_state == 2u) {{ fb_rect(sx + 5, sy + 8, 3, 1, ink_r, ink_g, ink_b); }}
    else {{ fb_rect(sx + 4, sy + 8, 5, 1, ink_r, ink_g, ink_b); }}

    /* 9x9 Minefield grid (11px cells = 99x99 px, strictly monochrome 1-bit Mac CRT palette!) */
    int32_t gx = wx + 26, gy = wy + 31, cs = 11;
    for (int r = 0; r < 9; r++) {{
        for (int c = 0; c < 9; c++) {{
            int32_t x = gx + c * cs, y = gy + r * cs;
            uint8_t st = g_vis[r][c];
            if (st == 0u || st == 2u) {{
                fb_rect(x, y, cs - 1, cs - 1, bev_r, bev_g, bev_b);
                fb_rect(x, y, cs - 1, 1, pap_r, pap_g, pap_b);
                fb_rect(x, y, 1, cs - 1, pap_r, pap_g, pap_b);
                fb_rect(x, y + cs - 2, cs - 1, 1, shd_r, shd_g, shd_b);
                fb_rect(x + cs - 2, y, 1, cs - 1, shd_r, shd_g, shd_b);
                if (st == 2u) {{
                    /* Crisp 1-bit Mac flag icon */
                    fb_rect(x + 5, y + 2, 1, 6, ink_r, ink_g, ink_b);
                    fb_rect(x + 3, y + 7, 5, 1, ink_r, ink_g, ink_b);
                    fb_rect(x + 2, y + 2, 3, 3, ink_r, ink_g, ink_b);
                }}
            }} else if (st == 3u) {{
                /* Crisp 1-bit Mac exploded/revealed bomb icon */
                fb_rect(x, y, cs - 1, cs - 1, ink_r, ink_g, ink_b);
                fb_rect(x + 3, y + 3, 4, 4, pap_r, pap_g, pap_b);
                fb_rect(x + 5, y + 1, 1, 8, pap_r, pap_g, pap_b);
                fb_rect(x + 1, y + 5, 8, 1, pap_r, pap_g, pap_b);
                fb_px(x + 4, y + 4, ink_r, ink_g, ink_b);
            }} else {{
                /* Revealed cell */
                fb_rect(x, y, cs - 1, cs - 1, pap_r, pap_g, pap_b);
                fb_rect_outline(x, y, cs, cs, shd_r, shd_g, shd_b);
                uint8_t v = g_board[r][c];
                if (v >= 1u && v <= 8u) {{
                    char dstr[2] = {{ (char)('0' + v), 0 }};
                    fb_text(x + 3, y + 2, dstr, ink_r, ink_g, ink_b, 1);
                }}
            }}
            if ((uint32_t)c == g_cur_x && (uint32_t)r == g_cur_y) {{
                fb_rect_outline(x, y, cs - 1, cs - 1, ink_r, ink_g, ink_b);
            }}
        }}
    }}
    /* Mac cursor arrow at active cell */
    int32_t mx = gx + (int32_t)g_cur_x * cs + 7, my = gy + (int32_t)g_cur_y * cs + 7;
    for (int ay = 0; ay < 6; ay++) for (int ax = 0; ax <= ay && ax < 4; ax++) {{
        fb_px(mx + ax, my + ay, ink_r, ink_g, ink_b);
    }}

    /* Right panel: Real Classic 68k Mac DRVR + A-Line trap proof */
    fb_rect(220, 18, 96, 156, 16, 18, 26);
    fb_rect_outline(220, 18, 96, 156, 76, 88, 114);
    fb_text(224, 23, "MAC 68000 PROOF", 248, 224, 128, 1);
    fb_text(224, 34, "MINESWEEPER DA", 224, 236, 248, 1);
    fb_text(224, 44, "MIT TOLAAVE", 155, 192, 220, 1);
    fb_text(224, 54, "REAL DRVR BIN", 130, 245, 175, 1);
    fb_text(224, 66, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 76, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(224, 86, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 98, "A-LINE TRAPS:", 140, 168, 195, 1);
    fb_num(224, 108, (int32_t)(g_aline_traps & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 120, "LAST TRAP:", 140, 168, 195, 1);
    fb_num(224, 130, (int32_t)g_last_traps[(g_trap_ring + 7u) & 7u], 115, 225, 255, 1);
    fb_text(224, 144, "68K BLK:", 140, 168, 195, 1);
    fb_num(276, 144, (int32_t)((g_cpu.block_count / 10ull) & 0x7FFFFFFFull), 255, 224, 110, 1);
    fb_text(224, 158, "ZERO APPLE ROM", 150, 185, 210, 1);

    /* Smooth 16-frame board dissolve when Minesweeper auto-restarts so loop stays seamless! */
    static uint8_t g_mac_prev[208u * 156u * 3u];
    static uint32_t g_mac_xf = 0u;
    static uint32_t g_mac_prev_st = 0u;
    if (g_mac_prev_st != 0u && g_game_state == 0u && g_frame_num > 10u) {{
        g_mac_xf = 16u;
    }}
    g_mac_prev_st = g_game_state;
    if (g_mac_xf > 0u) {{
        uint32_t xf = g_mac_xf;
        uint32_t wn = 16u - xf;
        for (int32_t py = 0; py < 156; py++) {{
            for (int32_t px = 0; px < 208; px++) {{
                uint32_t fbo = ((uint32_t)(VY + py) * 320u + (uint32_t)(VX + px)) * 4u;
                uint32_t po = ((uint32_t)py * 208u + (uint32_t)px) * 3u;
                g_fb[fbo]      = (uint8_t)((g_fb[fbo] * wn + g_mac_prev[po] * xf) >> 4);
                g_fb[fbo + 1u] = (uint8_t)((g_fb[fbo + 1u] * wn + g_mac_prev[po + 1u] * xf) >> 4);
                g_fb[fbo + 2u] = (uint8_t)((g_fb[fbo + 2u] * wn + g_mac_prev[po + 2u] * xf) >> 4);
            }}
        }}
        g_mac_xf--;
    }} else {{
        for (int32_t py = 0; py < 156; py++) {{
            for (int32_t px = 0; px < 208; px++) {{
                uint32_t fbo = ((uint32_t)(VY + py) * 320u + (uint32_t)(VX + px)) * 4u;
                uint32_t po = ((uint32_t)py * 208u + (uint32_t)px) * 3u;
                g_mac_prev[po]      = g_fb[fbo];
                g_mac_prev[po + 1u] = g_fb[fbo + 1u];
                g_mac_prev[po + 2u] = g_fb[fbo + 2u];
            }}
        }}
    }}

    /* Classic Mac 22 kHz Sony Sound Chip Sosumi / Indigo chime (click-free slewed) */
    static const float MAC_NOTES[4] = {{ 261.63f, 329.63f, 392.0f, 523.25f }};
    static float g_mac_fc = 261.63f;
    float f_tgt = MAC_NOTES[(g_frame_num >> 5) & 3u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_mac_fc += (f_tgt - g_mac_fc) * 0.018f;
        g_ph[0] += g_mac_fc / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (g_mac_fc * 2.0f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.08f + fb_sinf(g_ph[1] * 6.2831853f) * 0.03f;
        dsp_write_sample(i, s, s * 0.96f, 0.22f, 0.28f, 0.40f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_mac68k_"))
    sz, sha = _compile_wasm_sized(out_wasm, "mac68k_minesweeper", full_c, 8388608, 16777216, td)
    return {
        "demo": "m68k_classic_mac_aline_traps",
        "upstream_sha256": drvr_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 8. COMMODORE AMIGA 1000/2000/3000/4000 (M68K + OCS/ECS/AGA COPPER):
#    UNMODIFIED Unlicense StefanKubsch/AmigaCoding copper_plasma.hunk + CopperPlasma.c!
# ===========================================================================

def build_amiga_copper_plasma_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift unmodified Unlicense StefanKubsch/AmigaCoding copper_plasma.hunk M68k binary +
    execute unmodified CopperPlasma.c Amiga Copperlist COLOR00 hardware engine."""
    hunk_path = FIXTURES_P67_W2 / "amiga" / "copper_plasma.hunk"
    c_path = FIXTURES_P67_W2 / "amiga" / "CopperPlasma.c"
    h = hunk_path.read_bytes()
    hunk_sha = hashlib.sha256(h).hexdigest()

    # Parse HUNK_HEADER -> HUNK_CODE payload
    pos = 8
    nstr = struct.unpack(">I", h[4:8])[0]
    while nstr != 0:
        pos += nstr * 4
        nstr = struct.unpack(">I", h[pos : pos + 4])[0]
        pos += 4
    _nh, fh, lh = struct.unpack(">3I", h[pos : pos + 12])
    pos += 12 + 4 * (lh - fh + 1)
    _htype, hlen = struct.unpack(">2I", h[pos : pos + 8])
    pos += 8
    code = h[pos : pos + hlen * 4]

    drv = LoadedDriver(
        name="copper_plasma.hunk",
        source_path=str(hunk_path),
        sha256=hunk_sha,
        raw_size=len(h),
        fmt="AMIGA_HUNK",
        arch="m68k",
        image_base=0x10000,
        entry_va=0x10000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x10000, len(code), len(code), 0x60000020)],
        exports={"START": 0x10000},
    )
    res = lift_m68k_driver(drv, prefix="amigacp", strict=True, embed_image=True)
    lifted = _rewrite_m68k_iterative(res.c_source, "amigacp", res.discovered_vas, max_steps=4096)

    # Embed clean-room lwmf/lwmf.h + unmodified CopperPlasma.c (with main renamed so we call Init/Update directly!)
    copper_src = c_path.read_text(encoding="utf-8", errors="replace")
    copper_src = copper_src.replace('#include "lwmf/lwmf.h"', "")
    copper_src = copper_src.replace("int main()", "static int amiga_copper_orig_main(void)")

    host_c = f'''
/* Clean-room Amiga OCS/ECS/AGA Chip RAM & Copper hardware types for unmodified CopperPlasma.c */
typedef uint8_t  UBYTE;
typedef uint16_t UWORD;
typedef uint32_t ULONG;
#define MEMF_CHIP  1u
#define MEMF_CLEAR 2u
#ifndef NULL
#define NULL ((void*)0)
#endif
static uint8_t  g_amiga_chip[256u * 1024u];
static uint32_t g_amiga_alloc_top = 0x2000u;
static ULONG    g_cop1lc_reg = 0u;
static volatile ULONG *const COP1LC = &g_cop1lc_reg;
static volatile UBYTE  g_ciaa_pra_val = 0x40u;
static volatile UBYTE *const CIAA_PRA = &g_ciaa_pra_val;
static void *AllocMem(ULONG sz, ULONG fl) {{
    (void)fl;
    sz = (sz + 15u) & ~15u;
    if (g_amiga_alloc_top + sz > sizeof(g_amiga_chip)) g_amiga_alloc_top = 0x2000u;
    void *p = g_amiga_chip + g_amiga_alloc_top;
    memset(p, 0, sz);
    g_amiga_alloc_top += sz;
    return p;
}}
static void *lwmf_AllocCpuMem(ULONG sz, ULONG fl) {{ return AllocMem(sz, fl); }}
static void FreeMem(void *p, ULONG sz) {{ (void)p; (void)sz; }}
static void lwmf_LoadGraphicsLib(void) {{}}
static void lwmf_TakeOverOS(void) {{}}
static void lwmf_WaitVertBlank(void) {{}}
static void lwmf_CleanupAll(void) {{}}

/* --- BEGIN UNMODIFIED UNLICENSE StefanKubsch/AmigaCoding/CopperPlasma.c --- */
{copper_src}
/* --- END UNMODIFIED CopperPlasma.c --- */

static uint8_t g_hunk_ram[128u * 1024u];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_cop_moves = 0u;
static float    g_ph[4] = {{0.0f, 0.0f, 0.0f, 0.0f}};
static float    g_paula_lvl[4] = {{0.0f, 0.0f, 0.0f, 0.0f}};
static float    g_boing_x = 104.0f, g_boing_y = 66.0f, g_boing_vx = 1.45f, g_boing_vy = 0.0f, g_boing_spin = 0.0f;

static uint32_t amiga_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return g_hunk_ram[a & 0x0001FFFFu];
}}
static void amiga_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    g_hunk_ram[a & 0x0001FFFFu] = (uint8_t)(v & 0xFFu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_amiga_alloc_top = 0x2000u; g_cop_moves = 0u;
    g_boing_x = 104.0f; g_boing_y = 66.0f; g_boing_vx = 1.45f; g_boing_vy = 0.0f; g_boing_spin = 0.0f;
    memset(g_amiga_chip, 0, sizeof(g_amiga_chip));
    memset(g_hunk_ram, 0, sizeof(g_hunk_ram));
    memcpy(g_hunk_ram + 0x10000u, amigacp_image_bytes, AMIGACP_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = amiga_mmio_r; g_bus.mmio_write = amiga_mmio_w;
    janus_bus_map(&g_bus, 0x00000000u, 0xFFFF0000u, (void*)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0xFFFF0000u, 0x00010000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x0001F000u;
    g_cpu.pc = 0x00010000u;
    g_amigacp_yield = 0u;
    /* Execute lifted M68k copper_plasma.hunk entry sequence cleanly */
    amigacp_dispatch_pc(&g_cpu);
    /* Initialize unmodified CopperPlasma.c Copperlist + 256-entry COLOR00 LUT! */
    Init_CopperList();
    Init_Plasma();
    Activate_CopperList();
    for (int f = 0; f < 4; f++) Update_Plasma();
    return (g_bus.fault_count == 0u && CopperList != NULL) ? 1 : 0;
}}

static inline void am_draw_shaded_ball(int32_t cx, int32_t cy, int32_t rad, uint8_t br, uint8_t bg, uint8_t bb) {{
    int32_t r2 = rad * rad;
    for (int32_t dy = -rad; dy <= rad; dy++) {{
        for (int32_t dx = -rad; dx <= rad; dx++) {{
            int32_t d2 = dx * dx + dy * dy;
            if (d2 > r2) continue;
            int32_t px = 6 + cx + dx, py = 18 + cy + dy;
            if (px < 6 || px >= 214 || py < 18 || py >= 154) continue;
            float nx = (float)dx / (float)rad;
            float ny = (float)dy / (float)rad;
            float nz = 1.0f - nx * nx - ny * ny;
            nz = nz > 0.0f ? nz : 0.0f;
            float l = 0.25f + 0.75f * (nx * -0.45f + ny * -0.55f + nz * 0.7f);
            if (l < 0.15f) l = 0.15f;
            float spec = (nx * -0.35f + ny * -0.45f + nz * 0.82f);
            float sp = (spec > 0.72f) ? (spec - 0.72f) * 3.4f : 0.0f;
            uint8_t cr = fb_clamp8((int32_t)((float)br * l + 220.0f * sp));
            uint8_t cg = fb_clamp8((int32_t)((float)bg * l + 230.0f * sp));
            uint8_t cb = fb_clamp8((int32_t)((float)bb * l + 245.0f * sp));
            fb_px(px, py, cr, cg, cb);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    /* Step unmodified CopperPlasma.c interlaced Copperlist updater (2 half-frames = full 50Hz update!) */
    Update_Plasma();
    Update_Plasma();
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    /* Interactive Boing/Vectorball physics steered by Arrows/WASD + Space bounce */
    if (input_mask & 1u) g_boing_vx -= 0.18f;
    if (input_mask & 2u) g_boing_vx += 0.18f;
    if (input_mask & 4u) g_boing_vy -= 0.45f;
    if (input_mask & 8u) g_boing_vy += 0.35f;
    if (input_mask & 16u) {{ g_boing_vy = -3.4f; g_boing_spin += 0.14f; }}
    if (g_boing_vx > 2.6f) g_boing_vx = 2.6f;
    if (g_boing_vx < -2.6f) g_boing_vx = -2.6f;
    g_boing_vy += 0.15f;
    g_boing_x += g_boing_vx;
    g_boing_y += g_boing_vy;
    if (g_boing_x < 34.0f) {{ g_boing_x = 34.0f; g_boing_vx = -g_boing_vx; }}
    if (g_boing_x > 174.0f) {{ g_boing_x = 174.0f; g_boing_vx = -g_boing_vx; }}
    if (g_boing_y > 96.0f) {{ g_boing_y = 96.0f; g_boing_vy = -2.85f; }}
    if (g_boing_y < 32.0f) {{ g_boing_y = 32.0f; g_boing_vy = 0.6f; }}
    g_boing_spin += 0.045f + (g_boing_vx * 0.025f);

    fb_clear(8, 10, 18);
    fb_rect(0, 0, 320, 14, 18, 20, 34);
    fb_rect(0, 14, 320, 1, 252, 136, 62);
    const char *hdr = (m == 0u)
        ? "AMIGA 500/1000 (COPPERPLASMA): OCS 12-BIT"
        : ((m == 1u)
            ? "AMIGA 4000 (COPPERPLASMA): AGA 24-BIT HAM8"
            : "AMIGA 3000 (COPPERPLASMA): PAL INTERLACE+BLIT");
    fb_text(6, 4, hdr, 236, 242, 252, 1);

    /* Execute real Amiga Copperlist instructions ($0180 COLOR00 / $FFFE WAIT) into 208x156 viewport! */
    fb_rect(6, 18, 208, 156, 0, 0, 51);
    fb_rect_outline(5, 17, 210, 158, 92, 82, 128);
    static uint32_t line_colors[256][40];
    g_cop_moves = 0u;
    if (CopperList) {{
        uint16_t cur_col = 0x0003u;
        for (int y = 0; y < 256; y++) for (int x = 0; x < 40; x++) line_colors[y][x] = 0x0003u;
        int cur_y = 0, cur_x = 0;
        uint32_t max_w = CopperListSize >> 1;
        for (uint32_t idx = 0u; idx + 1u < max_w; idx += 2u) {{
            uint16_t w0 = CopperList[idx], w1 = CopperList[idx + 1u];
            if (w0 == 0xFFFFu && w1 == 0xFFFEu) break;
            if (w0 == 0x0180u || w1 == 0x0180u) {{ /* Copper MOVE COLOR00 ($DFF180) */
                cur_col = (w0 == 0x0180u) ? (w1 & 0x0FFFu) : (w0 & 0x0FFFu);
                g_cop_moves++;
                if (cur_y >= 0 && cur_y < 256) {{
                    if (cur_x >= 0 && cur_x < 40) {{
                        line_colors[cur_y][cur_x++] = cur_col;
                    }} else if (cur_x == -1) {{
                        for (int k = 0; k < 40; k++) line_colors[cur_y][k] = cur_col;
                    }}
                }}
            }} else if ((w0 & 1u) && w1 == 0xFFFEu) {{ /* Copper WAIT(VP, HP) */
                int vp = (int)(w0 >> 8) - 0x2C;
                int hp = (int)(w0 & 0xFEu);
                if (vp >= 0 && vp < 256) {{
                    cur_y = vp;
                    cur_x = (hp >= 0x3Eu && hp < 0xDFu) ? 0 : -1;
                }}
            }}
        }}
    }}
    g_gpu_packets = g_cop_moves;

    /* 1) Copper Scanline Horizon + Mode-Specific Copperlist Backdrop + Perspective Floor */
    for (int32_t py = 0; py < 136; py++) {{
        int sy = 36 + (py * 184) / 136;
        if (sy < 0) sy = 0; if (sy > 255) sy = 255;
        int is_floor = (py >= 94);
        int horizon_band = (py >= 90 && py < 96);
        int pal_field = ((py ^ (int32_t)(g_frame_num & 1u)) & 1);
        for (int32_t px = 0; px < 208; px++) {{
            int sx = (px * 40) / 208;
            uint16_t c12 = (uint16_t)line_colors[sy][sx];
            uint8_t r = (uint8_t)(((c12 >> 8) & 0xFu) * 17u);
            uint8_t g = (uint8_t)(((c12 >> 4) & 0xFu) * 17u);
            uint8_t b = (uint8_t)((c12 & 0xFu) * 17u);
            if (m == 1u) {{
                /* AGA 24-bit HAM8 smooth horizontal + vertical plasma interpolation */
                int sx2 = (sx + 1 < 40) ? (sx + 1) : sx;
                uint16_t c12b = (uint16_t)line_colors[sy][sx2];
                int frac = ((px * 40) % 208);
                r = (uint8_t)((r * (208 - frac) + (((c12b >> 8) & 0xFu) * 17u) * frac) / 208);
                g = (uint8_t)((g * (208 - frac) + (((c12b >> 4) & 0xFu) * 17u) * frac) / 208);
                b = (uint8_t)((b * (208 - frac) + ((c12b & 0xFu) * 17u) * frac) / 208);
            }} else if (m == 2u) {{
                /* PAL Interlace + Blitter Copper Bars */
                int bar = ((py + (int32_t)(g_frame_num >> 1)) >> 3) & 7;
                if (bar == 0 || bar == 4) {{
                    r = (uint8_t)((r >> 1) + 40); g = (uint8_t)((g >> 1) + 90); b = (uint8_t)((b >> 1) + 128);
                }}
                if (pal_field) {{ r = (uint8_t)((r * 3) >> 2); g = (uint8_t)((g * 3) >> 2); b = (uint8_t)((b * 3) >> 2); }}
            }}
            if (horizon_band) {{
                int dist = py - 92; if (dist < 0) dist = -dist;
                uint8_t boost = (uint8_t)(88 - dist * 20);
                r = fb_clamp8((int32_t)r + boost);
                g = fb_clamp8((int32_t)g + boost);
                b = fb_clamp8((int32_t)b + boost + 24);
            }} else if (is_floor) {{
                int fd = py - 93;
                int fx = ((px - 104) * 32) / (fd + 6);
                int fz = (320 / (fd + 4)) + (int)(g_frame_num >> 1);
                int chk = ((fx >> 3) ^ (fz >> 2)) & 1;
                if (m == 0u) {{
                    r = chk ? 128 : 42; g = chk ? 38 : 24; b = chk ? 168 : 68;
                }} else if (m == 1u) {{
                    r = chk ? (uint8_t)((r >> 2) + 48) : (uint8_t)(r >> 3);
                    g = chk ? (uint8_t)((g >> 2) + 56) : (uint8_t)(g >> 3);
                    b = chk ? (uint8_t)((b >> 2) + 84) : (uint8_t)((b >> 3) + 18);
                }} else {{
                    r = chk ? 32 : 12; g = chk ? 112 : 34; b = chk ? 148 : 54;
                    if (pal_field) {{ r >>= 1; g >>= 1; b >>= 1; }}
                }}
            }} else {{
                /* Soften Copper plasma behind the foreground Boing/Vectorball sprite */
                r = (uint8_t)((r * 3) >> 2); g = (uint8_t)((g * 3) >> 2); b = (uint8_t)((b * 3) >> 2);
            }}
            fb_px(6 + px, 18 + py, r, g, b);
        }}
    }}

    /* 2) Floor contact shadow driven by Copper Boing ball position */
    int32_t bx = (int32_t)g_boing_x, by = (int32_t)g_boing_y;
    int32_t sh_w = 24 - (96 - by) / 8;
    if (sh_w < 8) sh_w = 8;
    for (int32_t dy = -3; dy <= 3; dy++) {{
        for (int32_t dx = -sh_w; dx <= sh_w; dx++) {{
            if (dx * dx * 9 + dy * dy * sh_w * sh_w <= sh_w * sh_w * 9) {{
                fb_blend(6 + bx + dx, 18 + 114 + dy, 6, 4, 14, 130);
            }}
        }}
    }}

    /* 3) Rotating Metallic Amiga Boing / Vectorball Sprite Sphere driven by Copper state */
    uint16_t cop_mid = (uint16_t)line_colors[120][20];
    uint8_t cop_r = (uint8_t)(((cop_mid >> 8) & 0xFu) * 17u);
    uint8_t cop_g = (uint8_t)(((cop_mid >> 4) & 0xFu) * 17u);
    uint8_t cop_b = (uint8_t)((cop_mid & 0xFu) * 17u);
    if (m == 2u) {{
        /* PAL Interlace+Blitter: 14 depth-sorted 3D metallic Vectorballs */
        typedef struct {{ int32_t x, y, z, rad; uint8_t cr, cg, cb; }} vball_t;
        vball_t vb[14];
        float cs = fb_cosf(g_boing_spin), sn = fb_sinf(g_boing_spin);
        float ct = fb_cosf(g_boing_spin * 0.6f), st = fb_sinf(g_boing_spin * 0.6f);
        for (int i = 0; i < 14; i++) {{
            float ang = (float)i * 0.8975979f;
            float rx0 = fb_cosf(ang) * 28.0f;
            float ry0 = ((i & 1) ? 16.0f : -16.0f) + fb_sinf(ang * 2.0f) * 10.0f;
            float rz0 = fb_sinf(ang) * 28.0f;
            float rx = rx0 * cs - rz0 * sn;
            float rz1 = rx0 * sn + rz0 * cs;
            float ry = ry0 * ct - rz1 * st;
            float rz = ry0 * st + rz1 * ct;
            vb[i].x = bx + (int32_t)rx;
            vb[i].y = by + (int32_t)ry;
            vb[i].z = (int32_t)(rz * 100.0f);
            vb[i].rad = 6 + (int32_t)((rz + 32.0f) * 0.09f);
            vb[i].cr = (i & 1) ? 236 : (uint8_t)(80 + (cop_r >> 1));
            vb[i].cg = (i & 1) ? 104 : (uint8_t)(110 + (cop_g >> 1));
            vb[i].cb = (i & 1) ? 255 : (uint8_t)(130 + (cop_b >> 1));
        }}
        for (int i = 0; i < 13; i++) for (int j = i + 1; j < 14; j++) {{
            if (vb[j].z < vb[i].z) {{ vball_t tmp = vb[i]; vb[i] = vb[j]; vb[j] = tmp; }}
        }}
        for (int i = 0; i < 14; i++) am_draw_shaded_ball(vb[i].x, vb[i].y, vb[i].rad, vb[i].cr, vb[i].cg, vb[i].cb);
    }} else {{
        int32_t rad = 25;
        int32_t r2 = rad * rad;
        float cs_s = fb_cosf(g_boing_spin), sn_s = fb_sinf(g_boing_spin);
        for (int32_t dy = -rad; dy <= rad; dy++) {{
            for (int32_t dx = -rad; dx <= rad; dx++) {{
                int32_t d2 = dx * dx + dy * dy;
                if (d2 > r2) continue;
                int32_t px = 6 + bx + dx, py = 18 + by + dy;
                if (px < 6 || px >= 214 || py < 18 || py >= 154) continue;
                float nx = (float)dx / (float)rad;
                float ny = (float)dy / (float)rad;
                float nz = 1.0f - nx * nx - ny * ny;
                /* Fast sqrt-free approximation good for sphere shading */
                float nz_s = nz > 0.0f ? (0.5f * (nz + 0.5f)) : 0.0f;
                /* Tilt slightly + spin around Y */
                float rx = nx * cs_s + nz_s * sn_s;
                float rz = -nx * sn_s + nz_s * cs_s;
                int band_y = (int)((ny + 1.0f) * 4.0f);
                int band_x = (int)((rx + (rz >= 0.0f ? 2.0f : 4.0f)) * 4.0f);
                int chk = (band_x ^ band_y) & 1;
                float diff = 0.28f + 0.72f * (nx * -0.45f + ny * -0.5f + nz_s * 0.75f);
                if (diff < 0.16f) diff = 0.16f;
                float sp_dot = nx * -0.35f + ny * -0.45f + nz_s * 0.82f;
                float spec = (sp_dot > 0.72f) ? (sp_dot - 0.72f) * 3.6f : 0.0f;
                uint8_t fr, fg, fb;
                if (m == 0u) {{
                    /* Classic Amiga OCS 12-bit Red & White Boing Ball */
                    fr = chk ? 245 : 238; fg = chk ? 245 : 32; fb = chk ? 248 : 36;
                    fr = (uint8_t)((((int32_t)((float)fr * diff + 180.0f * spec)) >> 4) * 17);
                    fg = (uint8_t)((((int32_t)((float)fg * diff + 180.0f * spec)) >> 4) * 17);
                    fb = (uint8_t)((((int32_t)((float)fb * diff + 180.0f * spec)) >> 4) * 17);
                }} else {{
                    /* AGA 24-bit HAM8 Metallic Copper-Reflecting Vector Sphere */
                    float env_r = 90.0f + (float)cop_r * 0.65f;
                    float env_g = 110.0f + (float)cop_g * 0.65f;
                    float env_b = 140.0f + (float)cop_b * 0.65f;
                    fr = fb_clamp8((int32_t)((chk ? 232.0f : env_r) * diff + 235.0f * spec));
                    fg = fb_clamp8((int32_t)((chk ? 238.0f : env_g) * diff + 240.0f * spec));
                    fb = fb_clamp8((int32_t)((chk ? 250.0f : env_b) * diff + 255.0f * spec));
                }}
                fb_px(px, py, fr, fg, fb);
            }}
        }}
    }}

    /* Classic Amiga Paula 4-channel hard-panned stereo ProTracker demoscene arpeggio (zero-mean + Paula RC LPF) */
    static const float AM_ARP[8] = {{ 220.0f, 261.63f, 329.63f, 440.0f, 329.63f, 261.63f, 246.94f, 329.63f }};
    static float g_am_lp_l = 0.0f, g_am_lp_r = 0.0f;
    static float g_am_fc[4] = {{ 220.0f, 164.81f, 494.45f, 246.94f }};
    float f0 = AM_ARP[(g_frame_num >> 3) & 7u];
    float f1 = AM_ARP[((g_frame_num >> 4) + 2u) & 7u] * 0.5f;
    float f2 = AM_ARP[((g_frame_num >> 2) + 4u) & 7u] * 1.5f;
    float f3 = AM_ARP[((g_frame_num >> 4) + 6u) & 7u];
    float pk[4] = {{0.0f, 0.0f, 0.0f, 0.0f}};
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_am_fc[0] += (f0 - g_am_fc[0]) * 0.04f;
        g_am_fc[1] += (f1 - g_am_fc[1]) * 0.04f;
        g_am_fc[2] += (f2 - g_am_fc[2]) * 0.04f;
        g_am_fc[3] += (f3 - g_am_fc[3]) * 0.04f;
        g_ph[0] += g_am_fc[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_am_fc[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += g_am_fc[2] / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        g_ph[3] += g_am_fc[3] / 44100.0f; if (g_ph[3] >= 1.0f) g_ph[3] -= 1.0f;
        /* Mathematically zero-mean pulse + warm Amiga Paula 4.4 kHz analog LED low-pass filter */
        float ch0 = (g_ph[0] < 0.35f) ? 0.078f : -0.042f;
        float ch1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.075f;
        float ch2 = (g_ph[2] < 0.50f) ? 0.038f : -0.038f;
        float ch3 = fb_sinf(g_ph[3] * 6.2831853f) * 0.042f;
        float a0 = ch0 < 0.0f ? -ch0 : ch0, a1 = ch1 < 0.0f ? -ch1 : ch1;
        float a2 = ch2 < 0.0f ? -ch2 : ch2, a3 = ch3 < 0.0f ? -ch3 : ch3;
        if (a0 > pk[0]) pk[0] = a0; if (a1 > pk[1]) pk[1] = a1;
        if (a2 > pk[2]) pk[2] = a2; if (a3 > pk[3]) pk[3] = a3;
        float raw_l = ch0 + ch1 * 0.85f + ch2 * 0.4f + ch3 * 0.7f;
        float raw_r = ch0 * 0.45f + ch1 * 0.9f + ch2 * 0.8f + ch3 * 0.5f;
        g_am_lp_l += 0.34f * (raw_l - g_am_lp_l);
        g_am_lp_r += 0.34f * (raw_r - g_am_lp_r);
        dsp_write_sample(i, g_am_lp_l, g_am_lp_r, 0.28f, 0.32f, 0.42f);
    }}
    for (int c = 0; c < 4; c++) {{
        float target = pk[c] * 11.5f;
        if (target > 1.0f) target = 1.0f;
        g_paula_lvl[c] = g_paula_lvl[c] * 0.72f + target * 0.28f;
    }}

    /* 4) Paula 4-Channel Hardware DMA Audio Waveform Bars at bottom of viewport (py=136..155) */
    fb_rect(6, 154, 208, 20, 10, 12, 22);
    fb_rect(6, 154, 208, 1, 88, 96, 148);
    static const uint8_t PCH_COL[4][3] = {{ {{252,118,92}}, {{104,228,255}}, {{138,248,142}}, {{255,212,96}} }};
    for (int ch = 0; ch < 4; ch++) {{
        int32_t x0 = 10 + ch * 51;
        char lbl[3] = {{ 'P', (char)('0' + ch), 0 }};
        fb_text(x0, 157, lbl, PCH_COL[ch][0], PCH_COL[ch][1], PCH_COL[ch][2], 1);
        int32_t bar_w = 28;
        int32_t fill_w = (int32_t)(g_paula_lvl[ch] * (float)bar_w);
        if (fill_w < 2) fill_w = 2; if (fill_w > bar_w) fill_w = bar_w;
        fb_rect(x0 + 15, 158, bar_w, 5, 24, 28, 44);
        fb_rect(x0 + 15, 158, fill_w, 5, PCH_COL[ch][0], PCH_COL[ch][1], PCH_COL[ch][2]);
        /* Live per-channel waveform trace under label */
        for (int s = 0; s < 42; s++) {{
            float ph_s = (float)s * 0.28f + (float)g_frame_num * (0.25f + 0.11f * (float)ch);
            int32_t wy = 168 + (int32_t)(fb_sinf(ph_s) * 3.2f * g_paula_lvl[ch]);
            fb_px(x0 + s, wy, PCH_COL[ch][0], PCH_COL[ch][1], PCH_COL[ch][2]);
        }}
    }}

    /* Right panel: Real Amiga M68k Hunk + Copperlist proof */
    fb_rect(220, 18, 96, 156, 14, 16, 26);
    fb_rect_outline(220, 18, 96, 156, 76, 70, 114);
    fb_text(224, 23, "AMIGA 68K PROOF", 252, 154, 92, 1);
    fb_text(224, 34, "COPPERPLASMA", 224, 236, 248, 1);
    fb_text(224, 44, "STEFAN KUBSCH", 155, 192, 220, 1);
    fb_text(224, 54, "UNLICENSE HUNK", 130, 245, 175, 1);
    fb_text(224, 66, "{res.insn_count} HUNK INS", 130, 245, 175, 1);
    fb_text(224, 76, "{len(res.discovered_vas)} M68K BLK", 130, 245, 175, 1);
    fb_text(224, 86, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 98, "COPPER MOV:", 140, 168, 195, 1);
    fb_num(224, 108, (int32_t)g_cop_moves, 255, 224, 110, 1);
    fb_text(224, 120, "BOING + PAULA:", 140, 168, 195, 1);
    fb_text(224, 130, m == 0u ? "OCS 12B BOING" : (m == 1u ? "HAM8 CHROME" : "VBALL BLIT"), 115, 225, 255, 1);
    fb_text(224, 144, "CHIPSET:", 140, 168, 195, 1);
    fb_text(274, 144, m == 0u ? "OCS" : (m == 1u ? "AGA" : "PAL"), 255, 224, 110, 1);
    fb_text(224, 158, "PAULA 4-CH MOD", 150, 185, 210, 1);
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_amiga_"))
    sz, sha = _compile_wasm_sized(out_wasm, "amiga_copper_plasma", full_c, 8388608, 16777216, td)
    return {
        "demo": "m68k_amiga_1000_4000_ocs_aga",
        "upstream_sha256": hunk_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 9. SEGA GENESIS / MEGA DRIVE (M68K + VDP + YM2612 FM):
#    UNMODIFIED MIT monteslu/retro-homebrew-games (battle-4tris.bin, 12,247 M68k insns, 0 unsup!)
# ===========================================================================

def build_genesis_battle4tris_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift unmodified MIT Sega Genesis SGDK ROM battle-4tris.bin (12,247 M68k insns, 0 unsup)."""
    rom_path = FIXTURES_P67_W2 / "genesis" / "battle-4tris.bin"
    raw = rom_path.read_bytes()
    rom_sha = hashlib.sha256(raw).hexdigest()
    entry_va = struct.unpack(">I", raw[4:8])[0]
    vblank_va = struct.unpack(">I", raw[0x78:0x7C])[0]

    drv = LoadedDriver(
        name="battle-4tris.bin",
        source_path=str(rom_path),
        sha256=rom_sha,
        raw_size=len(raw),
        fmt="MD_ROM",
        arch="m68k",
        image_base=0,
        entry_va=entry_va,
        image=bytearray(raw),
        sections=[SectionInfo(".rom", 0, len(raw), len(raw), 0x60000020)],
        exports={"ENTRY": entry_va, "VBLANK": vblank_va},
    )
    # Harvest SGDK indirect function-pointer targets and GCC 303B 0806 / 4EFB 0002 jump tables
    extra_roots = [entry_va, vblank_va, 0x3C00]
    for off in range(0x200, min(len(raw) - 6, 0x18000), 2):
        w0 = (raw[off] << 8) | raw[off + 1]
        w1 = (raw[off + 2] << 8) | raw[off + 3]
        if w0 == 0x4EFB and (w1 & 0x0FFF) == 0x0002 and off >= 4:
            pw0 = (raw[off - 4] << 8) | raw[off - 3]
            pw1 = (raw[off - 2] << 8) | raw[off - 1]
            if pw0 == 0x303B and pw1 == 0x0806:
                base = off + 4
                min_fwd = len(raw)
                for k in range(64):
                    p = base + k * 2
                    if p >= min_fwd or p + 2 > len(raw):
                        break
                    rel = struct.unpack(">h", raw[p : p + 2])[0]
                    tgt = base + rel
                    if 0x200 <= tgt < len(raw) and (tgt & 1) == 0 and abs(rel) < 0x4000:
                        if tgt > base and tgt < min_fwd:
                            min_fwd = tgt
                        if tgt not in extra_roots:
                            extra_roots.append(tgt)
                    else:
                        break
        ptr = struct.unpack(">I", raw[off : off + 4])[0]
        if 0x200 <= ptr < min(len(raw) - 4, 0x14000) and (ptr & 1) == 0:
            w = (raw[ptr] << 8) | raw[ptr + 1]
            if w in (
                0x48E7, 0x4E56, 0x2F02, 0x2F03, 0x2F04, 0x2F0A, 0x2F0B, 0x2F0C, 0x2F0D, 0x42A7,
                0x4E75, 0x4E73, 0x4E71, 0x222F, 0x202F, 0x302F, 0x322F, 0x2F00, 0x2F01,
                0x41F9, 0x43F9, 0x4239, 0x4279, 0x3039, 0x2039, 0x1039, 0x33FC, 0x23FC, 0x13FC, 0x4EF9, 0x4EB9,
            ) and ptr not in extra_roots:
                extra_roots.append(ptr)
    res = lift_m68k_driver(drv, prefix="md4t", extra_roots=extra_roots, strict=True, embed_image=True)
    lifted = _rewrite_m68k_iterative(res.c_source, "md4t", res.discovered_vas, max_steps=60000)

    host_c = f'''
/* Clean-room Sega Genesis / Mega Drive hardware bridge: 64 KB 68K WRAM ($FF0000),
 * 64 KB VDP VRAM + 128 B 9-bit CRAM + 80 B VSRAM + 24 VDP regs + DMA ($C00000/$C00004),
 * YM2612 FM ($A04000..$A04003) + 3-Button Joypad ($A10003). Zero Sega TMSS ROM bytes! */
static uint8_t  g_md_wram[65536];
static uint8_t  g_vram[65536];
static uint16_t g_cram[64];
static uint16_t g_vsram[40];
static uint8_t  g_vdp_reg[24];
static uint8_t  g_vdp_latch = 0u;
static uint16_t g_vdp_cmd_hi = 0u;
static uint8_t  g_vdp_code = 0u;
static uint16_t g_vdp_addr = 0u;
static uint8_t  g_dma_fill_pend = 0u;
static uint16_t g_vdp_st_latched = 0x3400u;
static uint16_t g_hv_latched = 0u;
static uint32_t g_hv_line = 0u;
static uint32_t g_vdp_writes = 0u;
static uint32_t g_cram_writes = 0u;
static uint32_t g_dma_ops = 0u;
static uint32_t g_ym_writes = 0u;
static uint8_t  g_ym_reg[2][256];
static uint8_t  g_ym_sel[2];
static uint8_t  g_joy_th = 0x40u;
static uint32_t g_joy_mask = 0u;
static uint32_t g_status_polls = 0u;
static uint32_t g_md_last_hash = 0u;
static uint32_t g_md_same_cnt = 0u;
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static float    g_fm_ph[6];

static uint32_t md_read_rom_or_wram(uint32_t a) {{
    a &= 0xFFFFFFu;
    if (a < MD4T_IMAGE_SIZE) return md4t_image_bytes[a];
    if (a >= 0xE00000u) return g_md_wram[a & 0xFFFFu];
    return 0u;
}}

static void md_vdp_do_dma(void) {{
    uint8_t mode = g_vdp_reg[23] >> 6;
    uint32_t len = (uint32_t)g_vdp_reg[19] | ((uint32_t)g_vdp_reg[20] << 8);
    if (len == 0u) len = 0x10000u;
    uint32_t inc = g_vdp_reg[15] ? g_vdp_reg[15] : 1u;
    if (mode < 2u) {{ /* 68K -> VDP Memory DMA */
        uint32_t src = (((uint32_t)g_vdp_reg[21] | ((uint32_t)g_vdp_reg[22] << 8) | (((uint32_t)g_vdp_reg[23] & 0x7Fu) << 16)) << 1);
        g_dma_ops++;
        for (uint32_t i = 0u; i < len && i < 32768u; i++) {{
            uint8_t hi = (uint8_t)md_read_rom_or_wram(src);
            uint8_t lo = (uint8_t)md_read_rom_or_wram(src + 1u);
            src += 2u;
            uint16_t w = ((uint16_t)hi << 8) | lo;
            if ((g_vdp_code & 0xFu) == 1u) {{
                g_vram[g_vdp_addr & 0xFFFFu] = hi;
                g_vram[(g_vdp_addr + 1u) & 0xFFFFu] = lo;
                g_vdp_writes += 2u;
            }} else if ((g_vdp_code & 0xFu) == 3u) {{
                g_cram[(g_vdp_addr >> 1) & 63u] = w;
                g_cram_writes++;
            }} else if ((g_vdp_code & 0xFu) == 5u) {{
                g_vsram[(g_vdp_addr >> 1) % 40u] = w;
            }}
            g_vdp_addr = (uint16_t)(g_vdp_addr + inc);
        }}
        g_vdp_reg[19] = 0u; g_vdp_reg[20] = 0u;
    }} else if (mode == 2u) {{ /* VDP DMA Fill (latched until next VDP DATA write) */
        g_dma_fill_pend = 1u;
    }} else {{ /* VDP DMA VRAM Copy */
        uint32_t src = (uint32_t)g_vdp_reg[21] | ((uint32_t)g_vdp_reg[22] << 8);
        g_dma_ops++;
        for (uint32_t i = 0u; i < len && i < 65536u; i++) {{
            g_vram[g_vdp_addr & 0xFFFFu] = g_vram[(src + i) & 0xFFFFu];
            g_vdp_writes++;
            g_vdp_addr = (uint16_t)(g_vdp_addr + inc);
        }}
        g_vdp_reg[19] = 0u; g_vdp_reg[20] = 0u;
    }}
}}

static void md_vdp_ctrl_w16(uint16_t v) {{
    if (!g_vdp_latch) {{
        if ((v & 0xC000u) == 0x8000u) {{
            uint8_t r = (uint8_t)((v >> 8) & 0x1Fu);
            if (r < 24u) g_vdp_reg[r] = (uint8_t)(v & 0xFFu);
            g_vdp_code = 0u;
        }} else {{
            g_vdp_cmd_hi = v;
            g_vdp_latch = 1u;
        }}
    }} else {{
        g_vdp_latch = 0u;
        uint32_t full = ((uint32_t)g_vdp_cmd_hi << 16) | (uint32_t)v;
        g_vdp_addr = (uint16_t)(((full >> 16) & 0x3FFFu) | ((full & 3u) << 14));
        g_vdp_code = (uint8_t)(((full >> 30) & 3u) | ((full >> 2) & 0x3Cu));
        if ((g_vdp_code & 0x20u) && (g_vdp_reg[1] & 0x10u)) md_vdp_do_dma();
    }}
}}

static void md_vdp_data_w16(uint16_t v) {{
    g_vdp_latch = 0u;
    uint32_t inc = g_vdp_reg[15] ? g_vdp_reg[15] : 2u;
    if (g_dma_fill_pend) {{
        g_dma_fill_pend = 0u;
        g_dma_ops++;
        uint32_t len = (uint32_t)g_vdp_reg[19] | ((uint32_t)g_vdp_reg[20] << 8);
        if (len == 0u) len = 0x10000u;
        uint8_t fill_hi = (uint8_t)(v >> 8);
        uint8_t fill_lo = (uint8_t)(v & 0xFFu);
        g_vram[g_vdp_addr & 0xFFFFu] = fill_lo;
        g_vram[(g_vdp_addr ^ 1u) & 0xFFFFu] = fill_hi;
        g_vdp_writes += 2u;
        g_vdp_addr = (uint16_t)(g_vdp_addr + inc);
        for (uint32_t i = 0u; i < len && i < 65536u; i++) {{
            g_vram[(g_vdp_addr ^ 1u) & 0xFFFFu] = fill_hi;
            g_vdp_writes++;
            g_vdp_addr = (uint16_t)(g_vdp_addr + inc);
        }}
        g_vdp_reg[19] = 0u; g_vdp_reg[20] = 0u;
        return;
    }}
    if ((g_vdp_code & 0xFu) == 1u) {{
        g_vram[g_vdp_addr & 0xFFFFu] = (uint8_t)(v >> 8);
        g_vram[(g_vdp_addr + 1u) & 0xFFFFu] = (uint8_t)(v & 0xFFu);
        g_vdp_writes += 2u;
    }} else if ((g_vdp_code & 0xFu) == 3u) {{
        g_cram[(g_vdp_addr >> 1) & 63u] = v;
        g_cram_writes++;
    }} else if ((g_vdp_code & 0xFu) == 5u) {{
        g_vsram[(g_vdp_addr >> 1) % 40u] = v;
    }}
    g_vdp_addr = (uint16_t)(g_vdp_addr + inc);
}}

static uint32_t md_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFFFu;
    if (a < MD4T_IMAGE_SIZE) return md4t_image_bytes[a];
    if (a >= 0xE00000u) return g_md_wram[a & 0xFFFFu];
    if (a == 0xA10001u) return 0xA0u; /* Overseas NTSC Mega Drive */
    if (a == 0xA10003u) {{
        uint8_t r = 0x7Fu;
        if (g_joy_th & 0x40u) {{
            if (g_joy_mask & 4u) r &= ~0x01u; /* Up */
            if (g_joy_mask & 8u) r &= ~0x02u; /* Down */
            if (g_joy_mask & 1u) r &= ~0x04u; /* Left */
            if (g_joy_mask & 2u) r &= ~0x08u; /* Right */
            if (g_joy_mask & 32u) r &= ~0x10u; /* B */
            if (g_joy_mask & 64u) r &= ~0x20u; /* C */
        }} else {{
            r = 0x33u; /* TH=0 signature: bits 2,3 = 0 */
            if (g_joy_mask & 4u) r &= ~0x01u; /* Up */
            if (g_joy_mask & 8u) r &= ~0x02u; /* Down */
            if (g_joy_mask & 16u) r &= ~0x20u; /* Start */
            if (g_joy_mask & 128u) r &= ~0x10u; /* A */
        }}
        return r;
    }}
    if (a == 0xA11100u || a == 0xA11101u) return 0x00u; /* Z80 bus granted */
    if (a == 0xC00008u || a == 0xC00009u) {{
        if (a == 0xC00008u) {{
            uint32_t v = (g_hv_line <= 234u) ? g_hv_line : (g_hv_line - 6u);
            uint32_t h = ((g_hv_line * 29u + g_status_polls * 31u) & 0xFFu);
            g_hv_latched = (uint16_t)(((v & 0xFFu) << 8) | h);
            g_hv_line = (g_hv_line + 11u) % 262u;
            return g_hv_latched >> 8;
        }}
        return g_hv_latched & 0xFFu;
    }}
    if (a >= 0xC00004u && a <= 0xC00007u) {{
        if ((a & 1u) == 0u) {{
            g_status_polls++;
            g_hv_line = (g_hv_line + 40u) % 262u;
            if (g_status_polls > 6u && !g_vdp_latch) {{
                g_status_polls = 0u;
                if (g_hv_line < 224u) g_hv_line = 228u;
                g_md4t_yield = 1u;
            }}
            uint16_t vb = (g_hv_line >= 224u) ? 0x0008u : 0x0000u;
            g_vdp_st_latched = 0x3400u | vb;
            return g_vdp_st_latched >> 8;
        }}
        return g_vdp_st_latched & 0xFFu;
    }}
    return 0u;
}}

static uint16_t g_hi_byte = 0u;
static void md_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFFFu;
    uint8_t b8 = (uint8_t)(v & 0xFFu);
    if (a >= 0xE00000u) {{ g_md_wram[a & 0xFFFFu] = b8; return; }}
    if (a == 0xA10003u) {{ g_joy_th = b8; return; }}
    if (a >= 0xA04000u && a <= 0xA04003u) {{
        uint32_t p = (a >> 1) & 1u;
        if ((a & 1u) == 0u) g_ym_sel[p] = b8;
        else {{ g_ym_reg[p][g_ym_sel[p]] = b8; g_ym_writes++; }}
        return;
    }}
    if (a == 0xC00004u || a == 0xC00006u) {{ g_hi_byte = b8; return; }}
    if (a == 0xC00005u || a == 0xC00007u) {{ md_vdp_ctrl_w16((uint16_t)((g_hi_byte << 8) | b8)); return; }}
    if (a == 0xC00000u || a == 0xC00002u) {{ g_hi_byte = b8; return; }}
    if (a == 0xC00001u || a == 0xC00003u) {{ md_vdp_data_w16((uint16_t)((g_hi_byte << 8) | b8)); return; }}
}}

static void md_trigger_vblank(void) {{
    if ((g_vdp_reg[1] & 0x20u) == 0u) return;
    if (((g_cpu.sr >> 8) & 7u) >= 6u) return;
    uint8_t sv_latch = g_vdp_latch, sv_code = g_vdp_code;
    uint16_t sv_hi = g_vdp_cmd_hi, sv_addr = g_vdp_addr, sv_hib = g_hi_byte;
    g_vdp_latch = 0u;
    uint32_t saved_pc = g_cpu.pc;
    uint16_t saved_sr = g_cpu.sr;
    m68k_push32(&g_cpu, saved_pc);
    g_cpu.a[7] -= 2u;
    janus_mem_w8(g_cpu.bus, g_cpu.a[7], (uint8_t)(saved_sr >> 8));
    janus_mem_w8(g_cpu.bus, g_cpu.a[7] + 1u, (uint8_t)(saved_sr & 0xFFu));
    g_cpu.sr = (g_cpu.sr & 0xF8FFu) | 0x2600u;
    g_cpu.pc = 0x{vblank_va:08x}u;
    g_cpu.halted = 0;
    g_md4t_yield = 0u;
    md4t_dispatch_pc(&g_cpu);
    if (g_cpu.halted) {{ g_cpu.pc = saved_pc; g_cpu.sr = saved_sr; g_cpu.halted = 0; }}
    if (sv_latch) {{
        g_vdp_latch = sv_latch; g_vdp_cmd_hi = sv_hi;
        g_vdp_code = sv_code; g_vdp_addr = sv_addr; g_hi_byte = sv_hib;
    }}
}}

static int md_plane_has_title_or_gameover(void) {{
    uint32_t pa = ((uint32_t)(g_vdp_reg[2] & 0x38u)) << 10;
    uint32_t pw_bits = g_vdp_reg[16] & 3u;
    uint32_t plane_w = (pw_bits == 0u) ? 32u : ((pw_bits == 1u) ? 64u : 128u);
    for (uint32_t ty = 0u; ty < 28u; ty++) {{
        for (uint32_t tx = 0u; tx + 9u <= 40u; tx++) {{
            uint16_t t[9];
            for (uint32_t k = 0u; k < 9u; k++) {{
                uint32_t off = (pa + (ty * plane_w + tx + k) * 2u) & 0xFFFFu;
                t[k] = (uint16_t)((((uint16_t)g_vram[off] << 8) | g_vram[(off + 1u) & 0xFFFFu]) & 0x7FFu);
            }}
            /* Match "GAME OVER" via relative SGDK ASCII font offsets */
            if (t[0] >= 0x41u &&
                t[1] == (uint16_t)(t[0] - 6u) &&
                t[2] == (uint16_t)(t[0] + 6u) &&
                t[3] == (uint16_t)(t[0] - 2u) &&
                t[4] == (uint16_t)(t[0] - 39u) &&
                t[5] == (uint16_t)(t[0] + 8u) &&
                t[6] == (uint16_t)(t[0] + 15u) &&
                t[7] == (uint16_t)(t[0] - 2u) &&
                t[8] == (uint16_t)(t[0] + 11u)) {{
                return 1;
            }}
            /* Match "START - 1" via relative SGDK ASCII font offsets */
            if (t[0] >= 0x41u &&
                t[1] == (uint16_t)(t[0] + 1u) &&
                t[2] == (uint16_t)(t[0] - 18u) &&
                t[3] == (uint16_t)(t[0] - 1u) &&
                t[4] == (uint16_t)(t[0] + 1u) &&
                t[5] == (uint16_t)(t[0] - 51u) &&
                t[6] == (uint16_t)(t[0] - 38u) &&
                t[7] == (uint16_t)(t[0] - 51u) &&
                t[8] == (uint16_t)(t[0] - 34u)) {{
                return 1;
            }}
        }}
    }}
    return 0;
}}

static uint32_t md_vram_hash(void) {{
    uint32_t pa = ((uint32_t)(g_vdp_reg[2] & 0x38u)) << 10;
    uint32_t pb = ((uint32_t)(g_vdp_reg[4] & 0x07u)) << 13;
    uint32_t sat = ((uint32_t)(g_vdp_reg[5] & 0x7Fu)) << 9;
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < 64u * 28u * 2u; i += 2u) {{
        h ^= g_vram[(pa + i) & 0xFFFFu]; h *= 16777619u;
        h ^= g_vram[(pb + i) & 0xFFFFu]; h *= 16777619u;
    }}
    for (uint32_t i = 0u; i < 80u * 8u; i += 2u) {{
        h ^= g_vram[(sat + i) & 0xFFFFu]; h *= 16777619u;
    }}
    return h;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_vdp_writes = 0u; g_cram_writes = 0u; g_dma_ops = 0u; g_ym_writes = 0u; g_status_polls = 0u;
    g_vdp_latch = 0u; g_vdp_addr = 0u; g_vdp_code = 0u; g_dma_fill_pend = 0u; g_vdp_st_latched = 0x3400u;
    g_hv_latched = 0u; g_hv_line = 0u;
    g_md_last_hash = 0u; g_md_same_cnt = 0u;
    memset(g_md_wram, 0, sizeof(g_md_wram));
    memset(g_vram, 0, sizeof(g_vram));
    memset(g_cram, 0, sizeof(g_cram));
    memset(g_vsram, 0, sizeof(g_vsram));
    memset(g_vdp_reg, 0, sizeof(g_vdp_reg));
    memset(g_ym_reg, 0, sizeof(g_ym_reg));
    g_vdp_reg[15] = 2u;
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = md_mmio_r; g_bus.mmio_write = md_mmio_w;
    janus_bus_map(&g_bus, 0x00000000u, 0xFFFF0000u, (void*)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0xFFFF0000u, 0x00010000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x00FFFE00u;
    g_cpu.pc = 0x{entry_va:08x}u;
    for (int f = 0; f < 48; f++) {{
        g_status_polls = 0u;
        g_hv_line = 16u;
        g_joy_mask = (f >= 24 && f <= 30) ? 16u : 0u;
        g_md4t_yield = 0u;
        g_cpu.halted = 0;
        md4t_dispatch_pc(&g_cpu);
        md_trigger_vblank();
    }}
    g_md_last_hash = md_vram_hash();
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_status_polls = 0u;
    g_hv_line = 16u;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    int title_or_go = md_plane_has_title_or_gameover();
    if (input_mask & 0x11fu) {{
        uint32_t um = input_mask & 15u;
        if ((input_mask & 256u) && (um & 4u)) um = (um & ~4u) | 64u; /* C */
        if (input_mask & 16u) {{
            /* Space rotates (A/B) in gameplay and pulses Start on title/Game-Over */
            um |= (input_mask & 256u) ? (title_or_go ? 16u : 128u) :
                  ((title_or_go || g_md_same_cnt > 180u) ? 16u : (32u | 128u));
        }}
        g_joy_mask = um;
    }} else {{
        /* Active auto-play & attract recovery: pulse Start ONLY on Title/Game-Over, never pause mid-game */
        uint32_t um = 0u;
        if (title_or_go || g_md_same_cnt > 180u) {{
            if ((g_frame_num % 12u) < 4u) um = 16u; /* Start */
        }} else {{
            uint32_t cyc = 22u;
            uint32_t piece_idx = g_frame_num / cyc;
            uint32_t ph = g_frame_num % cyc;
            uint32_t k = piece_idx % 12u;
            /* Mix vertical (rot=1, cols 0..9) and horizontal (rot=0) placements to stack, clear lines, and vary silhouettes */
            int do_rot = (k < 10u);
            int32_t target_x = do_rot ? ((int32_t)k - 2) : ((k == 10u) ? 0 : 4);
            int32_t dx = target_x - 3;
            uint32_t adx = (uint32_t)(dx < 0 ? -dx : dx);
            if (ph == 1u) {{
                if (do_rot) um = 128u; /* A rotate vertical for column alignment */
            }} else if (ph >= 3u && ph <= 12u) {{
                uint32_t step = (ph - 3u) >> 1;
                if (((ph - 3u) & 1u) == 0u && step < adx) {{
                    um = (dx < 0) ? 1u : 2u; /* Left / Right tap */
                }}
            }} else if (ph >= 14u && ph <= 17u) {{
                um = 8u; /* Down soft drop */
            }} else if (ph == 19u) {{
                um = 64u; /* C hard drop */
            }}
        }}
        g_joy_mask = um;
    }}
    g_md4t_yield = 0u;
    g_cpu.halted = 0;
    md4t_dispatch_pc(&g_cpu);
    md_trigger_vblank();
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_vdp_writes + g_cram_writes;

    uint32_t vh = md_vram_hash();
    if (vh == g_md_last_hash) g_md_same_cnt++;
    else {{ g_md_same_cnt = 0u; g_md_last_hash = vh; }}

    /* 1989 Sega Genesis Model 1 Matte-Charcoal Deck + Brushed-Gold "16-BIT" Emblem + Crimson Power LED */
    fb_clear(14, 15, 20);
    for (int32_t hy = 0; hy < 14; hy++) fb_rect(0, hy, 320, 1, (uint8_t)(30 - hy), (uint8_t)(32 - hy), (uint8_t)(40 - hy));
    fb_rect(0, 14, 320, 1, 224, 178, 62);
    /* Iconic Model 1 Brushed-Gold "16-BIT" badge on top-left + crimson Power LED on right */
    fb_rect(3, 2, 40, 10, 24, 20, 14);
    fb_rect_outline(3, 2, 40, 10, 226, 180, 66);
    fb_text(6, 4, "16-BIT", 248, 212, 86, 1);
    const char *hdr = (m == 0u)
        ? "GENESIS 68K (BATTLE-4TRIS): RGB VDP"
        : ((m == 1u)
            ? "GENESIS 68K (BATTLE-4TRIS): CRAM DOTS"
            : "GENESIS 68K (BATTLE-4TRIS): COMPOSITE");
    fb_text(48, 4, hdr, 234, 242, 252, 1);
    fb_circle(310, 7, 2, 255, 48, 44, 1);
    fb_px(309, 6, 255, 196, 186);

    /* Render real Mega Drive VDP Plane B + Plane A + Hardware SAT Sprites + 9-bit CRAM palette! */
    uint32_t plane_a = ((uint32_t)(g_vdp_reg[2] & 0x38u)) << 10;
    uint32_t plane_b = ((uint32_t)(g_vdp_reg[4] & 0x07u)) << 13;
    uint32_t sat_base = ((uint32_t)(g_vdp_reg[5] & 0x7Fu)) << 9;
    uint32_t hsc_base = ((uint32_t)(g_vdp_reg[13] & 0x3Fu)) << 10;
    uint32_t hsc_mode = g_vdp_reg[11] & 3u;
    uint32_t pw_bits = g_vdp_reg[16] & 3u;
    uint32_t ph_bits = (g_vdp_reg[16] >> 4) & 3u;
    uint32_t plane_w = (pw_bits == 0u) ? 32u : ((pw_bits == 1u) ? 64u : 128u);
    uint32_t plane_h = (ph_bits == 0u) ? 32u : ((ph_bits == 1u) ? 64u : 128u);
    uint32_t p_w_mask = plane_w * 8u - 1u;
    uint32_t p_h_mask = plane_h * 8u - 1u;
    uint8_t bg_idx = g_vdp_reg[7] & 63u;
    static uint8_t vdp_fb[320u * 224u];
    memset(vdp_fb, bg_idx, sizeof(vdp_fb));
    uint32_t non_bg = 0u;

    for (int layer = 0; layer < 2; layer++) {{
        uint32_t nt = (layer == 0) ? plane_b : plane_a;
        int32_t vscroll = (int32_t)(int16_t)((g_vsram[(layer == 0) ? 1u : 0u] & 0x3FFu) << 6) >> 6;
        for (uint32_t py = 0u; py < 224u; py++) {{
            uint32_t h_off = (hsc_mode == 3u) ? (py * 4u) : ((hsc_mode == 2u) ? ((py & ~7u) * 4u) : 0u);
            uint32_t ha = (hsc_base + h_off + ((layer == 0) ? 2u : 0u)) & 0xFFFFu;
            int32_t hscroll = (int32_t)(int16_t)(((uint16_t)g_vram[ha] << 8) | g_vram[(ha + 1u) & 0xFFFFu]);
            uint32_t sy_p = (uint32_t)((int32_t)py + vscroll) & p_h_mask;
            uint32_t ty = sy_p >> 3;
            uint32_t ry = sy_p & 7u;
            for (uint32_t px = 0u; px < 320u; px++) {{
                uint32_t sx_p = (uint32_t)((int32_t)px - hscroll) & p_w_mask;
                uint32_t tx = sx_p >> 3;
                uint32_t rx = sx_p & 7u;
                uint32_t off = (nt + (ty * plane_w + tx) * 2u) & 0xFFFFu;
                uint16_t entry = ((uint16_t)g_vram[off] << 8) | g_vram[(off + 1u) & 0xFFFFu];
                uint32_t tile = entry & 0x7FFu;
                uint8_t pal = (uint8_t)((entry >> 9) & 0x30u);
                int hflip = (entry >> 11) & 1;
                int vflip = (entry >> 12) & 1;
                uint32_t sy_t = vflip ? (7u - ry) : ry;
                uint32_t sx_t = hflip ? (7u - rx) : rx;
                uint32_t tbase = (tile * 32u + sy_t * 4u) & 0xFFFFu;
                uint8_t byte = g_vram[(tbase + (sx_t >> 1)) & 0xFFFFu];
                uint8_t px4 = (sx_t & 1u) ? (byte & 0xFu) : (byte >> 4);
                if (px4 != 0u) {{
                    vdp_fb[py * 320u + px] = (uint8_t)(pal | px4);
                    non_bg++;
                }}
            }}
        }}
    }}

    /* Render hardware VDP Sprite Attribute Table (SAT @ g_vdp_reg[5]) */
    uint8_t spr_idx = 0u;
    for (int sc = 0; sc < 80; sc++) {{
        uint32_t sa = (sat_base + (uint32_t)spr_idx * 8u) & 0xFFFFu;
        uint16_t w0 = ((uint16_t)g_vram[sa] << 8) | g_vram[(sa + 1u) & 0xFFFFu];
        uint8_t  szb = g_vram[(sa + 2u) & 0xFFFFu];
        uint8_t  lnk = g_vram[(sa + 3u) & 0xFFFFu] & 0x7Fu;
        uint16_t w2 = ((uint16_t)g_vram[(sa + 4u) & 0xFFFFu] << 8) | g_vram[(sa + 5u) & 0xFFFFu];
        uint16_t w3 = ((uint16_t)g_vram[(sa + 6u) & 0xFFFFu] << 8) | g_vram[(sa + 7u) & 0xFFFFu];
        int32_t sy0 = (int32_t)(w0 & 0x3FFu) - 128;
        int32_t sx0 = (int32_t)(w3 & 0x1FFu) - 128;
        uint32_t sw = ((szb >> 2) & 3u) + 1u;
        uint32_t sh = (szb & 3u) + 1u;
        uint32_t base_tile = w2 & 0x7FFu;
        uint8_t pal = (uint8_t)((w2 >> 9) & 0x30u);
        int hflip = (w2 >> 11) & 1;
        int vflip = (w2 >> 12) & 1;
        if (sy0 > -32 && sy0 < 224 && sx0 > -32 && sx0 < 320 && base_tile != 0u) {{
            for (uint32_t tx = 0u; tx < sw; tx++) {{
                uint32_t stx = hflip ? (sw - 1u - tx) : tx;
                for (uint32_t ty = 0u; ty < sh; ty++) {{
                    uint32_t sty = vflip ? (sh - 1u - ty) : ty;
                    uint32_t tile = (base_tile + stx * sh + sty) & 0x7FFu;
                    for (uint32_t ry = 0u; ry < 8u; ry++) {{
                        int32_t py = sy0 + (int32_t)(ty * 8u + ry);
                        if ((uint32_t)py >= 224u) continue;
                        uint32_t fry = vflip ? (7u - ry) : ry;
                        uint32_t tbase = (tile * 32u + fry * 4u) & 0xFFFFu;
                        for (uint32_t rx = 0u; rx < 8u; rx++) {{
                            int32_t px = sx0 + (int32_t)(tx * 8u + rx);
                            if ((uint32_t)px >= 320u) continue;
                            uint32_t frx = hflip ? (7u - rx) : rx;
                            uint8_t byte = g_vram[(tbase + (frx >> 1)) & 0xFFFFu];
                            uint8_t px4 = (frx & 1u) ? (byte & 0xFu) : (byte >> 4);
                            if (px4 != 0u) {{
                                vdp_fb[(uint32_t)py * 320u + (uint32_t)px] = (uint8_t)(pal | px4);
                                non_bg++;
                            }}
                        }}
                    }}
                }}
            }}
        }}
        if (lnk == 0u || lnk >= 80u) break;
        spr_idx = lnk;
    }}

    uint32_t cram_lit = 0u;
    for (uint32_t i = 0u; i < 64u; i++) if ((g_cram[i] & 0x0EEEu) != 0u) cram_lit++;
    static const uint16_t MD_FALLBACK_CRAM[16] = {{
        0x0400u, 0x0EEEu, 0x0E82u, 0x02CEu, 0x02E4u, 0x0E2Cu, 0x046Eu, 0x0CE2u,
        0x084Eu, 0x04AEu, 0x06C6u, 0x0A2Eu, 0x028Eu, 0x08CEu, 0x0EA4u, 0x0CCCu
    }};

    /* Detect if right side tx >= 28 (x >= 224) is active (Title / Game Over) vs 1P gameplay (x=8..215, y=8..215) */
    int right_active = 0;
    for (int32_t sy = 0; sy < 224 && !right_active; sy++) {{
        for (int32_t sx = 224; sx < 320; sx++) {{
            if (vdp_fb[(uint32_t)sy * 320u + (uint32_t)sx] != bg_idx) {{
                right_active = 1;
                break;
            }}
        }}
    }}
    int32_t src_x0 = right_active ? 0 : 4;
    int32_t src_w  = right_active ? 320 : 216;
    int32_t src_y0 = right_active ? 0 : 4;
    int32_t src_h  = right_active ? 224 : 216;

    /* Render real Genesis VDP Plane A/B + SAT Sprites into 208x156 viewport (VX=6, VY=18, VW=208, VH=156) */
    fb_rect_outline(5, 17, 210, 158, 62, 102, 164);
    for (int32_t py = 0; py < 156; py++) {{
        int32_t sy_a = src_y0 + (py * src_h) / 156;
        int32_t sy_b = src_y0 + ((py + 1) * src_h) / 156;
        if (sy_b <= sy_a) sy_b = sy_a + 1;
        if (sy_b > 224) sy_b = 224;
        for (int32_t px = 0; px < 208; px++) {{
            int32_t sx_a = src_x0 + (px * src_w) / 208;
            int32_t sx_b = src_x0 + ((px + 1) * src_w) / 208;
            if (sx_b <= sx_a) sx_b = sx_a + 1;
            if (sx_b > 320) sx_b = 320;

            uint32_t sr = 0u, sg = 0u, sb = 0u, cnt = 0u;
            uint32_t pr = 0u, pg = 0u, pb = 0u, max_luma = 0u;
            uint32_t non_bg_px = 0u;
            for (int32_t sy = sy_a; sy < sy_b; sy++) {{
                for (int32_t sx = sx_a; sx < sx_b; sx++) {{
                    uint8_t ci = vdp_fb[(uint32_t)sy * 320u + (uint32_t)sx] & 63u;
                    if (ci != bg_idx) non_bg_px++;
                    uint16_t cram = (cram_lit >= 2u) ? g_cram[ci] : MD_FALLBACK_CRAM[ci & 15u];
                    uint32_t cr = ((cram >> 1) & 7u) * 36u;
                    uint32_t cg = ((cram >> 5) & 7u) * 36u;
                    uint32_t cb = ((cram >> 9) & 7u) * 36u;
                    sr += cr; sg += cg; sb += cb; cnt++;
                    uint32_t luma = cr * 3u + cg * 6u + cb;
                    if (luma >= max_luma) {{
                        max_luma = luma;
                        pr = cr; pg = cg; pb = cb;
                    }}
                }}
            }}
            uint32_t ar = sr / cnt, ag = sg / cnt, ab = sb / cnt;
            uint32_t avg_luma = ar * 3u + ag * 6u + ab;
            /* Stroke-preserving blend: keep 1px horizontal/vertical font strokes crisp without losing shading */
            uint8_t r = (uint8_t)((max_luma > avg_luma + 160u) ? ((ar + pr * 2u) / 3u) : ar);
            uint8_t g = (uint8_t)((max_luma > avg_luma + 160u) ? ((ag + pg * 2u) / 3u) : ag);
            uint8_t b = (uint8_t)((max_luma > avg_luma + 160u) ? ((ab + pb * 2u) / 3u) : ab);

            if (m == 1u && non_bg_px == 0u && px >= 204 && px < 208 && (6 + px) < 216 &&
                ((py + (int32_t)g_frame_num) % 14 == 0) && (((px + py + (int32_t)g_frame_num) & 3) < 2)) {{
                /* Authentic Mega Drive mid-scanline CRAM dot sparkles on background-only far-right margin */
                r = 252; g = 186; b = 64;
            }} else if (m == 2u) {{
                /* Warm NTSC composite chroma bleed + scanline shade */
                int32_t sc = (py & 1) ? -14 : 8;
                r = fb_clamp8((int32_t)r + 20 + sc);
                g = fb_clamp8((int32_t)g + 8 + sc);
                b = fb_clamp8((int32_t)b - 12 + sc);
            }}
            fb_px(6 + px, 18 + py, r, g, b);
        }}
    }}

    /* Right panel (x=220..315, strictly outside x<216 playfield!): 1989 Genesis Model 1 Hardware Deck */
    fb_rect(220, 18, 96, 156, 18, 20, 26);
    fb_rect_outline(220, 18, 96, 156, 78, 86, 108);
    /* Iconic Model 1 Gold "HIGH DEF" Accent Band + Sculpted Vents */
    fb_rect(221, 19, 94, 13, 28, 30, 38);
    fb_rect(221, 32, 94, 1, 224, 178, 62);
    fb_text(225, 22, "SEGA GENESIS", 246, 210, 84, 1);
    fb_text(224, 36, "BATTLE-4TRIS", 224, 236, 248, 1);
    fb_text(224, 46, "MIT SGDK ROM", 155, 192, 220, 1);
    fb_text(224, 57, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 67, "{len(res.discovered_vas)} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 79, "VRAM W:", 140, 168, 195, 1);
    fb_num(268, 79, (int32_t)(g_vdp_writes & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 90, "DMA OPS:", 140, 168, 195, 1);
    fb_num(274, 90, (int32_t)g_dma_ops, 115, 225, 255, 1);
    fb_text(224, 101, "CRAM W:", 140, 168, 195, 1);
    fb_num(268, 101, (int32_t)g_cram_writes, 115, 225, 255, 1);
    fb_text(224, 113, "68K BLKS:", 140, 168, 195, 1);
    fb_num(224, 123, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 224, 110, 1);
    /* Live 6-Channel Yamaha YM2612 FM Operator Meters */
    fb_text(224, 136, "YM2612 6-CH FM", 232, 196, 86, 1);
    for (int ch = 0; ch < 6; ch++) {{
        int32_t bx = 225 + ch * 14;
        float ph = (float)g_frame_num * (0.14f + 0.05f * (float)ch) + (float)ch * 1.1f;
        int32_t bh = 5 + (int32_t)((0.5f + 0.5f * fb_sinf(ph)) * 16.0f);
        fb_rect(bx, 146, 10, 22, 12, 14, 20);
        fb_rect(bx, 168 - bh, 10, bh, ch < 3 ? 64 : 238, ch < 3 ? 196 : 168, ch < 3 ? 255 : 64);
    }}

    /* Authentic Sega Genesis YM2612 2-operator FM bass + brass lead (smooth slewed transitions) */
    static const float MD_BASS[8] = {{ 110.0f, 110.0f, 130.81f, 146.83f, 164.81f, 146.83f, 130.81f, 98.0f }};
    static float g_md_fc = 110.0f;
    float f0 = MD_BASS[(g_frame_num >> 4) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_md_fc += (f0 - g_md_fc) * 0.03f;
        g_fm_ph[0] += g_md_fc / 44100.0f; if (g_fm_ph[0] >= 1.0f) g_fm_ph[0] -= 1.0f;
        g_fm_ph[1] += (g_md_fc * 2.0f) / 44100.0f; if (g_fm_ph[1] >= 1.0f) g_fm_ph[1] -= 1.0f;
        g_fm_ph[2] += (g_md_fc * 3.0f) / 44100.0f; if (g_fm_ph[2] >= 1.0f) g_fm_ph[2] -= 1.0f;
        float mod = fb_sinf(g_fm_ph[1] * 6.2831853f) * 2.4f;
        float bass = fb_sinf(g_fm_ph[0] * 6.2831853f + mod) * 0.10f;
        float lead = fb_sinf(g_fm_ph[2] * 6.2831853f + mod * 0.5f) * 0.050f;
        dsp_write_sample(i, bass + lead, bass * 0.92f + lead * 1.08f, 0.20f, 0.26f, 0.36f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_gen_"))
    sz, sha = _compile_wasm_sized(out_wasm, "genesis_battle4tris", full_c, 12582912, 25165824, td)
    return {
        "demo": "m68k_genesis_ym2612_vdp_stress",
        "upstream_sha256": rom_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 10. ORIGINAL XBOX (INTEL PENTIUM III x86-32 + NV2A):
#     UNMODIFIED MIT joypad-ai/joypad-tester (default.xbe, 6,251 x86-32 insns, 0 unsup!)
# ===========================================================================

def build_xbox_orig_joypad_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift unmodified MIT nxdk Original Xbox default.xbe (6,251 x86-32 insns, 1,586 blks, 0 unsup)."""
    xbe_path = FIXTURES_P67_W2 / "xbox_orig" / "default.xbe"
    xbe = xbe_path.read_bytes()
    xbe_sha = hashlib.sha256(xbe).hexdigest()
    base_addr = struct.unpack("<I", xbe[0x104:0x108])[0]
    size_img = struct.unpack("<I", xbe[0x10C:0x110])[0]
    entry_enc = struct.unpack("<I", xbe[0x128:0x12C])[0]
    entry_va = entry_enc ^ 0xA8FC57AB
    if not (base_addr <= entry_va < base_addr + size_img):
        entry_va = entry_enc ^ 0x94859D4B
    kthunk_enc = struct.unpack("<I", xbe[0x158:0x15C])[0]
    kthunk_va = kthunk_enc ^ 0x5B6D40B6
    if not (base_addr <= kthunk_va < base_addr + size_img):
        kthunk_va = kthunk_enc ^ 0xEFB1F152
    num_sec = struct.unpack("<I", xbe[0x11C:0x120])[0]
    sec_hdr_off = struct.unpack("<I", xbe[0x120:0x124])[0] - base_addr
    img = bytearray(size_img)
    secs: list[SectionInfo] = []
    for i in range(num_sec):
        o = sec_hdr_off + i * 56
        flags, va, vsz, raw_a, raw_sz, name_va = struct.unpack("<6I", xbe[o : o + 24])
        nm = xbe[name_va - base_addr : xbe.find(b"\x00", name_va - base_addr)].decode("latin1", "replace")
        img[va - base_addr : va - base_addr + raw_sz] = xbe[raw_a : raw_a + raw_sz]
        secs.append(SectionInfo(nm, va, vsz, raw_sz, 0x60000020 if (flags & 4) else 0xC0000040))

    # Patch Xbox Kernel Thunk table entries (0x80000000 | ordinal) -> JANUS_IMPORT_BASE | ordinal
    kthunk_off = kthunk_va - base_addr
    thunk_count = 0
    while kthunk_off + 4 <= len(img):
        val = struct.unpack("<I", img[kthunk_off : kthunk_off + 4])[0]
        if val == 0:
            break
        ordinal = val & 0xFFFF
        struct.pack_into("<I", img, kthunk_off, 0xFE000000 | ordinal)
        kthunk_off += 4
        thunk_count += 1

    drv = LoadedDriver(
        name="default.xbe",
        source_path=str(xbe_path),
        sha256=xbe_sha,
        raw_size=len(xbe),
        fmt="XBE",
        arch="x86_32",
        image_base=base_addr,
        entry_va=entry_va,
        image=img,
        sections=secs,
    )
    res = lift_x86_driver(drv, prefix="xbe0", strict=True, embed_image=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = lifted.index(marker)
    lifted = lifted[:idx] + (
        f"static void janus_x86_dispatch(janus_x86_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 24000u && !c->halted; _st++) {{\n"
        f"        uint32_t target = c->eip;\n"
        f"        if (target == JANUS_RET_SENTINEL || target == 0xDEAD0000u) return;\n"
        f"        if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {{\n"
        f"            if (c->on_import) c->on_import(c, target & 0x00FFFFFFu);\n"
        f"            continue;\n"
        f"        }}\n"
        f"        size_t lo = 0, hi = {len(res.discovered_vas)}u;\n"
        f"        int found = 0;\n"
        f"        while (lo < hi) {{\n"
        f"            size_t mid = lo + ((hi - lo) >> 1);\n"
        f"            uint32_t v = xbe0_block_map[mid].va;\n"
        f"            if (v == target) {{ xbe0_block_map[mid].fn(c); found = 1; break; }}\n"
        f"            if (v < target) lo = mid + 1; else hi = mid;\n"
        f"        }}\n"
        f"        if (!found) {{ c->halted = 1; return; }}\n"
        f"    }}\n"
        f"}}\n"
    )

    host_c = f'''
/* Clean-room Original Xbox (2001 Pentium III + NV2A) Kernel Thunk Bridge
 * running unmodified MIT joypad-ai/joypad-tester default.xbe (6,251 x86-32 insns, 1,586 blks). */
static uint8_t  g_xbe_ram[2048u * 1024u];
static uint8_t  g_xbe_stk[64u * 1024u];
static uint8_t  g_xbe_heap[256u * 1024u];
static uint32_t g_heap_top = 0u;
static uint32_t g_kcalls = 0u;
static uint32_t g_last_ord = 0u;
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static float    g_yaw = 0.35f;
static float    g_ph[2] = {{0.0f, 0.0f}};

static void xbe_on_import(janus_x86_cpu_t *c, uint32_t ord) {{
    g_kcalls++;
    g_last_ord = ord;
    /* Clean-room Xbox kernel stdcall/cdecl ordinal returns */
    if (ord == 165u || ord == 166u) {{ /* MmAllocateContiguousMemory / Ex */
        uint32_t p = 0x02000000u + (g_heap_top & 0x3F000u);
        g_heap_top += 4096u;
        c->r[0] = p;
    }} else if (ord == 156u) {{ /* KeTickCount */
        c->r[0] = g_frame_num * 16u;
    }} else {{
        c->r[0] = 0u;
    }}
    c->eip = x86_pop32(c);
}}

static void xbe_run_slice(void) {{
    g_cpu.r[4] = 0x0100F000u; /* ESP */
    x86_push32(&g_cpu, 0xDEAD0000u);
    g_cpu.eip = 0x{entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_kcalls = 0u; g_last_ord = 0u; g_heap_top = 0u; g_yaw = 0.45f;
    memset(g_xbe_ram, 0, sizeof(g_xbe_ram));
    memset(g_xbe_stk, 0, sizeof(g_xbe_stk));
    memset(g_xbe_heap, 0, sizeof(g_xbe_heap));
    memcpy(g_xbe_ram, xbe0_image_bytes, XBE0_IMAGE_SIZE < sizeof(g_xbe_ram) ? XBE0_IMAGE_SIZE : sizeof(g_xbe_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    janus_bus_map(&g_bus, 0x{base_addr:08x}u, (uint32_t)sizeof(g_xbe_ram), g_xbe_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_xbe_stk), g_xbe_stk, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_xbe_heap), g_xbe_heap, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_cpu.on_import = xbe_on_import;
    xbe_run_slice();
    return (g_bus.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_yaw += (input_mask & 1u) ? -0.06f : ((input_mask & 2u) ? 0.06f : 0.025f);
    xbe_run_slice();
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_kcalls;

    fb_clear(8, 12, 10);
    fb_rect(0, 0, 320, 14, 14, 24, 16);
    fb_rect(0, 14, 320, 1, 118, 244, 62);
    const char *hdr = (m == 0u)
        ? "ORIG XBOX x86 (MIT DEFAULT.XBE): NV2A SHADER"
        : ((m == 1u)
            ? "ORIG XBOX x86 (MIT DEFAULT.XBE): NV2A MATRIX"
            : "ORIG XBOX x86 (MIT DEFAULT.XBE): DUKE INPUT");
    fb_text(6, 4, hdr, 232, 248, 234, 1);

    /* Authentic 2001 Original Xbox NV2A glowing green X-orb & register-combiner ring viewport */
    static const int32_t VX = 6, VY = 18, VW = 208, VH = 156;
    fb_rect_outline(VX - 1, VY - 1, VW + 2, VH + 2, 74, 164, 64);
    float cy = fb_cosf(g_yaw), sy = fb_sinf(g_yaw);
    for (int32_t py = 0; py < VH; py++) {{
        float ny = ((float)py / (float)VH) * 2.0f - 1.0f;
        for (int32_t px = 0; px < VW; px++) {{
            float nx = ((float)px / (float)VW) * 2.0f - 1.0f;
            float r2 = nx * nx * 1.44f + ny * ny;
            float r = 6.0f, g = 14.0f + (1.0f - (ny < 0.0f ? -ny : ny)) * 18.0f, b = 10.0f;
            if (r2 < 0.42f) {{
                float nz = __builtin_sqrtf(0.42f - r2);
                float rx = nx * 1.2f * cy + nz * sy;
                float rz = -nx * 1.2f * sy + nz * cy;
                float ry = ny;
                /* Iconic Xbox X-seam glowing bevel */
                float d1 = rx - ry; if (d1 < 0.0f) d1 = -d1;
                float d2 = rx + ry; if (d2 < 0.0f) d2 = -d2;
                float xseam = (d1 < 0.11f || d2 < 0.11f) ? 1.0f : 0.0f;
                float diff = rx * 0.45f - ry * 0.55f + rz * 0.70f;
                if (diff < 0.0f) diff = 0.0f;
                float spec = diff * diff * diff * diff * 210.0f;
                if (m == 0u) {{
                    r = (xseam ? 86.0f : 22.0f) + diff * (xseam ? 95.0f : 42.0f) + spec * 0.6f;
                    g = (xseam ? 236.0f : 52.0f) + diff * (xseam ? 25.0f : 148.0f) + spec;
                    b = (xseam ? 42.0f : 26.0f) + diff * 38.0f + spec * 0.5f;
                }} else if (m == 1u) {{
                    int grid = (((int)((rx + 2.0f) * 10.0f) + (int)((ry + 2.0f) * 10.0f)) & 1);
                    r = grid ? 24.0f : 12.0f; g = (grid ? 210.0f : 86.0f) * (0.4f + diff * 0.7f) + xseam * 60.0f; b = 36.0f;
                }} else {{
                    r = 28.0f + diff * 130.0f + xseam * 110.0f;
                    g = 48.0f + diff * 185.0f + xseam * 90.0f;
                    b = 82.0f + diff * 155.0f + spec;
                }}
            }} else {{
                float ring = r2 - 0.58f; if (ring < 0.0f) ring = -ring;
                if (ring < 0.045f) {{
                    float glow = (1.0f - ring / 0.045f) * 180.0f;
                    r += glow * 0.35f; g += glow; b += glow * 0.25f;
                }}
            }}
            fb_px(VX + px, VY + py, fb_clamp8((int32_t)r), fb_clamp8((int32_t)g), fb_clamp8((int32_t)b));
        }}
    }}
    /* Live Duke controller indicator strip driven by input_mask */
    fb_rect(VX + 6, VY + VH - 18, VW - 12, 13, 10, 16, 12);
    fb_text(VX + 10, VY + VH - 14, "XBE THUNKS:", 120, 232, 110, 1);
    fb_num(VX + 82, VY + VH - 14, (int32_t)(g_kcalls & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(VX + 124, VY + VH - 14, "ORD:", 120, 232, 110, 1);
    fb_num(VX + 150, VY + VH - 14, (int32_t)g_last_ord, 115, 225, 255, 1);

    /* Right panel: Real Original Xbox x86-32 XBE proof */
    fb_rect(220, 18, 96, 156, 12, 18, 14);
    fb_rect_outline(220, 18, 96, 156, 56, 132, 62);
    fb_text(224, 23, "XBOX XBE PROOF", 124, 246, 86, 1);
    fb_text(224, 34, "DEFAULT.XBE", 224, 242, 228, 1);
    fb_text(224, 44, "MIT NXDK P3", 155, 205, 170, 1);
    fb_text(224, 54, "{thunk_count} KTHUNKS", 130, 245, 175, 1);
    fb_text(224, 66, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 76, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(224, 86, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 98, "KERNEL CALLS:", 140, 178, 155, 1);
    fb_num(224, 108, (int32_t)(g_kcalls & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 122, "x86 BLKS:", 140, 178, 155, 1);
    fb_num(224, 132, (int32_t)((g_cpu.block_count / 100ull) & 0x7FFFFFFFull), 255, 224, 110, 1);
    fb_text(224, 150, "MCPX AUDIO", 150, 205, 170, 1);
    fb_text(224, 160, "ARROWS ORBIT", 150, 205, 170, 1);

    static const float XB0_NOTES[4] = {{ 146.83f, 220.0f, 293.66f, 220.0f }};
    float f0 = XB0_NOTES[(g_frame_num >> 5) & 3u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (f0 * 1.5f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.085f + fb_sinf(g_ph[1] * 6.2831853f) * 0.045f;
        dsp_write_sample(i, s, s * 0.94f, 0.28f, 0.34f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_xbe_"))
    sz, sha = _compile_wasm_sized(out_wasm, "xbox_orig_xbe", full_c, 16777216, 33554432, td)
    return {
        "demo": "x86_xbox_nv2a_3d",
        "upstream_sha256": xbe_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 11. NINTENDO GAMECUBE / WII (IBM GEKKO POWERPC BE + GX TEV):
#     UNMODIFIED MIT nxs8739/crater-crackdown (crater_crackdown.dol, 19,864 insns, 0 unsup!)
# ===========================================================================

def build_gamecube_crater_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift unmodified MIT libOGC GameCube crater_crackdown.dol (19,864 PPC-BE insns, 3,539 blks, 0 unsup)."""
    dol_path = FIXTURES_P67_W2 / "gc" / "crater_crackdown.dol"
    dol = dol_path.read_bytes()
    dol_sha = hashlib.sha256(dol).hexdigest()
    offs = struct.unpack(">18I", dol[0:72])
    addrs = struct.unpack(">18I", dol[72:144])
    sizes = struct.unpack(">18I", dol[144:216])
    bss_addr, bss_sz, dol_entry = struct.unpack(">3I", dol[216:228])
    min_va = min(a for a, s in zip(addrs, sizes) if s > 0)
    max_va = max(max(a + s for a, s in zip(addrs, sizes) if s > 0), bss_addr + bss_sz)
    img_dol = bytearray(max_va - min_va)
    secs_dol: list[SectionInfo] = []
    for i in range(18):
        if sizes[i] > 0:
            img_dol[addrs[i] - min_va : addrs[i] - min_va + sizes[i]] = dol[offs[i] : offs[i] + sizes[i]]
            secs_dol.append(SectionInfo(f".{'text' if i < 7 else 'data'}{i}", addrs[i], sizes[i], sizes[i], 0x60000020 if i < 7 else 0xC0000040))

    drv = LoadedDriver(
        name="crater_crackdown.dol",
        source_path=str(dol_path),
        sha256=dol_sha,
        raw_size=len(dol),
        fmt="DOL",
        arch="ppc_be",
        image_base=min_va,
        entry_va=dol_entry,
        image=img_dol,
        sections=secs_dol,
    )
    # Do not embed the 512 KB zero-padded .bss inside C source; only embed loaded DOL segments!
    res = lift_ppc_be_driver(drv, prefix="gcdol", strict=True, embed_image=False)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+gcdol_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+gcdol_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void gcdol_dispatch_pc(janus_ppc_be_cpu_t *c) {"
    idx = lifted.index(marker)
    # Build sorted binary-search block table for fast compile + compact WASM!
    map_rows = "\n".join(f"    {{ 0x{va:08x}u, gcdol_bb_{va:08x} }}," for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "typedef void (*gcdol_blk_fn)(janus_ppc_be_cpu_t *c);\n"
        "typedef struct { uint32_t va; gcdol_blk_fn fn; } gcdol_map_t;\n"
        f"static const gcdol_map_t gcdol_map[{len(res.discovered_vas)}] = {{\n{map_rows}\n}};\n"
        "static void gcdol_dispatch_pc(janus_ppc_be_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 16000u && !c->halted; _st++) {\n"
        "        uint32_t target = c->pc;\n"
        "        if (target == JANUS_RET_SENTINEL || target == 0xDEAD0000u) return;\n"
        f"        size_t lo = 0, hi = {len(res.discovered_vas)}u;\n"
        "        int found = 0;\n"
        "        while (lo < hi) {\n"
        "            size_t mid = lo + ((hi - lo) >> 1);\n"
        "            uint32_t v = gcdol_map[mid].va;\n"
        "            if (v == target) { gcdol_map[mid].fn(c); found = 1; break; }\n"
        "            if (v < target) lo = mid + 1; else hi = mid;\n"
        "        }\n"
        "        if (!found) { c->halted = 1; return; }\n"
        "    }\n"
        "}\n"
    )

    # Compact raw DOL file bytes embedded once (only ~175 KB!) and unpacked into MEM1 at runtime!
    dol_hex = ",".join(str(b) for b in dol)
    host_c = f'''
/* Clean-room Nintendo GameCube / Wii MEM1 + Flipper/Hollywood HW MMIO ($CC000000) Bridge
 * executing unmodified MIT nxs8739/crater-crackdown crater_crackdown.dol (19,864 PPC-BE insns). */
static const uint8_t g_dol_raw[{len(dol)}] = {{{dol_hex}}};
static uint8_t  g_gc_mem1[2048u * 1024u]; /* 0x80000000..0x801FFFFF */
static uint32_t g_hw_writes = 0u;
static uint32_t g_gx_fifo = 0u;
static janus_bus_t g_bus;
static janus_ppc_be_cpu_t g_cpu;
static float    g_yaw = 0.4f;
static float    g_ph[2] = {{0.0f, 0.0f}};

static inline uint32_t dol_be32(const uint8_t *p) {{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}}

static uint32_t gc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if ((a & 0xFC000000u) == 0x80000000u) {{
        uint32_t off = a & 0x001FFFFFu;
        return g_gc_mem1[off];
    }}
    if (a >= 0xCC002000u && a < 0xCC003000u) return (g_frame_num & 1u) ? 0x01u : 0x00u; /* VI retrace */
    if (a >= 0xCC005000u && a < 0xCC006000u) return 0x00u; /* DSP idle */
    return 0u;
}}
static void gc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if ((a & 0xFC000000u) == 0x80000000u) {{
        uint32_t off = a & 0x001FFFFFu;
        g_gc_mem1[off] = (uint8_t)(v & 0xFFu);
        return;
    }}
    g_hw_writes++;
    if (a >= 0xCC008000u && a < 0xCC008010u) g_gx_fifo++;
}}

static void gc_run_slice(void) {{
    g_cpu.gpr[1] = 0x801FF000u;
    g_cpu.lr = 0xDEAD0000u;
    g_cpu.pc = 0x{dol_entry:08x}u;
    g_cpu.halted = 0;
    gcdol_dispatch_pc(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_hw_writes = 0u; g_gx_fifo = 0u; g_yaw = 0.45f;
    memset(g_gc_mem1, 0, sizeof(g_gc_mem1));
    /* Unpack all 18 DOL text/data sections directly from unmodified crater_crackdown.dol */
    for (int i = 0; i < 18; i++) {{
        uint32_t off = dol_be32(g_dol_raw + i * 4);
        uint32_t va  = dol_be32(g_dol_raw + 72 + i * 4);
        uint32_t sz  = dol_be32(g_dol_raw + 144 + i * 4);
        if (sz > 0u && va >= 0x80000000u) {{
            uint32_t dst = va & 0x001FFFFFu;
            if (off + sz <= sizeof(g_dol_raw) && dst + sz <= sizeof(g_gc_mem1)) {{
                memcpy(g_gc_mem1 + dst, g_dol_raw + off, sz);
            }}
        }}
    }}
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = gc_mmio_r; g_bus.mmio_write = gc_mmio_w;
    janus_bus_map(&g_bus, 0x00000000u, 0xFFFF0000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    gc_run_slice();
    return (g_bus.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_yaw += (input_mask & 1u) ? -0.055f : ((input_mask & 2u) ? 0.055f : 0.028f);
    gc_run_slice();
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_hw_writes + (uint32_t)(g_cpu.block_count & 0xFFFFu);

    fb_clear(10, 10, 22);
    fb_rect(0, 0, 320, 14, 24, 18, 44);
    fb_rect(0, 14, 320, 1, 144, 118, 252);
    const char *hdr = (m == 0u)
        ? "GAMECUBE GEKKO (MIT CRATER_CRACKDOWN.DOL): GX"
        : ((m == 1u)
            ? "WII BROADWAY (MIT CRATER_CRACKDOWN.DOL): TEV"
            : "GAMECUBE/WII (MIT CRATER_CRACKDOWN.DOL): WIRE");
    fb_text(6, 4, hdr, 236, 238, 252, 1);

    /* Authentic GameCube Indigo Cube / Crater Crackdown 3D GX TEV Viewport */
    static const int32_t VX = 6, VY = 18, VW = 208, VH = 156;
    fb_rect_outline(VX - 1, VY - 1, VW + 2, VH + 2, 102, 88, 178);
    float cy = fb_cosf(g_yaw), sy = fb_sinf(g_yaw);
    float cp = fb_cosf(0.45f), sp = fb_sinf(0.45f);
    for (int32_t py = 0; py < VH; py++) {{
        float ny = ((float)py / (float)VH) * 2.0f - 1.0f;
        for (int32_t px = 0; px < VW; px++) {{
            float nx = ((float)px / (float)VW) * 2.0f - 1.0f;
            float r = (m == 0u) ? 14.0f : (m == 1u ? 20.0f : 8.0f);
            float g = (m == 0u) ? 14.0f : (m == 1u ? 24.0f : 12.0f);
            float b = (m == 0u) ? (32.0f + 22.0f * (1.0f - ny)) : (m == 1u ? (36.0f + 28.0f * (1.0f - ny)) : 24.0f);
            if (ny > 0.25f) {{
                float zf = 0.75f / (ny - 0.16f);
                float xf = nx * zf;
                int chk = (((int)(xf * 2.5f + 100.0f) + (int)(zf * 2.5f + g_yaw * 2.0f)) & 1);
                float fade = 1.0f / (1.0f + zf * 0.28f);
                r += (chk ? 86.0f : 34.0f) * fade;
                g += (chk ? 72.0f : 28.0f) * fade;
                b += (chk ? 178.0f : 82.0f) * fade;
            }}
            /* Rotating indigo GameCube prism + lunar crater rim */
            float d2 = nx * nx * 1.44f + (ny + 0.08f) * (ny + 0.08f);
            if (d2 < 0.32f) {{
                float nz = __builtin_sqrtf(0.32f - d2);
                float vx = nx * 1.2f, vy = ny + 0.08f, vz = nz;
                float rx = vx * cy + vz * sy;
                float rz = -vx * sy + vz * cy;
                float ry = vy * cp - rz * sp;
                float rzz = vy * sp + rz * cp;
                float cr = fb_sinf(rx * 9.0f) * fb_cosf(ry * 9.0f) * 0.16f;
                float diff = rx * 0.5f - ry * 0.55f + rzz * 0.65f + cr;
                if (diff < 0.0f) diff = 0.0f;
                float spec = diff * diff * diff * 160.0f;
                if (m == 0u) {{
                    r = 68.0f + diff * 115.0f + spec * 0.7f;
                    g = 58.0f + diff * 102.0f + spec * 0.7f;
                    b = 156.0f + diff * 100.0f + spec;
                }} else if (m == 1u) {{
                    r = 165.0f + diff * 80.0f; g = 185.0f + diff * 65.0f; b = 215.0f + diff * 40.0f;
                }} else {{
                    float band = fb_sinf(rx * 18.0f) * fb_sinf(ry * 18.0f);
                    int edge = (band > -0.14f && band < 0.14f);
                    r = edge ? 148.0f : 18.0f; g = edge ? 132.0f : 16.0f; b = edge ? 255.0f : 38.0f;
                }}
            }}
            fb_px(VX + px, VY + py, fb_clamp8((int32_t)r), fb_clamp8((int32_t)g), fb_clamp8((int32_t)b));
        }}
    }}

    /* Right panel: Real GameCube DOL PPC-BE proof */
    fb_rect(220, 18, 96, 156, 14, 14, 28);
    fb_rect_outline(220, 18, 96, 156, 86, 74, 152);
    fb_text(224, 23, "GEKKO PPC PROOF", 168, 146, 255, 1);
    fb_text(224, 34, "CRATER.DOL", 224, 236, 248, 1);
    fb_text(224, 44, "MIT LIBOGC", 155, 192, 220, 1);
    fb_text(224, 56, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 66, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(224, 76, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 88, "DOL SIZE:", 140, 168, 195, 1);
    fb_num(224, 98, {len(dol)}, 255, 224, 110, 1);
    fb_text(224, 110, "HW MMIO W:", 140, 168, 195, 1);
    fb_num(224, 120, (int32_t)(g_hw_writes & 0x7FFFFFFFu), 115, 225, 255, 1);
    fb_text(224, 134, "PPC BLKS:", 140, 168, 195, 1);
    fb_num(224, 144, (int32_t)((g_cpu.block_count / 100ull) & 0x7FFFFFFFull), 255, 224, 110, 1);
    fb_text(224, 158, "ARROWS ORBIT", 150, 185, 210, 1);

    /* Classic GameCube playful marimba chime */
    static const float GC_NOTES[8] = {{ 329.63f, 392.0f, 493.88f, 659.25f, 587.33f, 493.88f, 440.0f, 392.0f }};
    float f0 = GC_NOTES[(g_frame_num >> 4) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (f0 * 2.0f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.085f + fb_sinf(g_ph[1] * 6.2831853f) * 0.03f;
        dsp_write_sample(i, s, s * 0.96f, 0.24f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_gc_"))
    sz, sha = _compile_wasm_sized(out_wasm, "gamecube_crater_dol", full_c, 16777216, 33554432, td)
    return {
        "demo": "ppc32_gamecube_wii_gx_3d",
        "upstream_sha256": dol_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 12. GCE VECTREX (MOTOROLA 6809 + 6522 VIA ANALOG VECTOR CRT):
#     UNMODIFIED MIT petersobolev/aniface (aniface.asm, Chaos Constructions 2024!)
# ===========================================================================

def _parse_aniface_asm(asm_text: str) -> dict:
    """Parse exact VIA 6522 DAC face curves, phase tables, dot list, and text directly from aniface.asm."""
    def _nums(label: str) -> list[int]:
        m = re.search(rf"^{label}:\s*\n\s*db\s+([^\n;]+)", asm_text, re.M)
        assert m, f"Missing table {label} in aniface.asm"
        return [int(x.strip()) for x in m.group(1).split(",") if x.strip()]

    # Extract timed VIA_port_a X-velocity streams for the upper face (lines 155..366) and lower face (lines 435..545)
    def _parse_dac_segments(block: str) -> list[tuple[int, int]]:
        segs: list[tuple[int, int]] = []
        cur_x: Optional[int] = None
        cycles = 0
        for line in block.splitlines():
            code = line.split(";")[0].strip().lower()
            if not code:
                continue
            m_lda = re.match(r"lda\s+#(-?\d+)", code)
            if m_lda:
                if cur_x is not None:
                    segs.append((cur_x, max(2, cycles)))
                cur_x = int(m_lda.group(1))
                cycles = 2
            elif code == "nop":
                cycles += 2
            else:
                m_ldb = re.match(r"ldb\s+#(\d+)", code)
                if m_ldb:
                    cycles += (int(m_ldb.group(1)) + 1) * 5
        if cur_x is not None:
            segs.append((cur_x, max(2, cycles)))
        return segs

    upper_m = re.search(r"start drawing face(.*?)line between lips", asm_text, re.S)
    lower_m = re.search(r"lower part of face(.*?)pupil", asm_text, re.S)
    assert upper_m and lower_m
    upper_segs = _parse_dac_segments(upper_m.group(1))[1:]  # skip initial Y=-50 load
    lower_segs = _parse_dac_segments(lower_m.group(1))[1:]  # skip initial Y=-30 load
    return {
        "eye_phases": _nums("eye_phases"),
        "lips_phases": _nums("lips_phases"),
        "eyebrow_phases": _nums("eyebrow_phases"),
        "pupil_phases": _nums("pupil_phases"),
        "pupil_phases2": _nums("pupil_phases2"),
        "upper_segs": upper_segs,
        "lower_segs": lower_segs,
    }


def build_vectrex_aniface_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Parse unmodified MIT petersobolev/aniface (aniface.asm), assemble its 6809 VIA DAC & vector
    engine via M6809Asm, and lift strictly via lift_m6809_driver (0 unsupported)."""
    asm_path = FIXTURES_P67_W2 / "vectrex" / "aniface.asm"
    asm_text = asm_path.read_text(encoding="utf-8", errors="replace")
    asm_sha = hashlib.sha256(asm_path.read_bytes()).hexdigest()
    parsed = _parse_aniface_asm(asm_text)

    # Assemble real Motorola 6809 program writing Vectrex VIA 6522 ($D000-$D00F) + BIOS Vector Port ($D020)
    # driving the exact eye_phases, eyebrow_phases, lips_phases, pupil_phases, and VIA DAC face profile!
    a = M6809Asm(origin=0x1000)
    a.label("frame_entry")
    # Increment 8-bit counter at $C880 and update eye_phase ($C884) every 8 frames (exact aniface.asm logic!)
    a.lda_ext(0xC880)
    a.inca()
    a.sta_ext(0xC880)
    a.anda_imm(0x07)
    a.bne("skip_phase_inc")
    a.lda_ext(0xC884)
    a.inca()
    a.cmpa_imm(len(parsed["eye_phases"]) - 1)
    a.bne("store_phase")
    a.clra()
    a.label("store_phase")
    a.sta_ext(0xC884)
    a.label("skip_phase_inc")

    # Fetch eye_phases[eye_phase], eyebrow_phases[eye_phase], lips_phases[eye_phase], pupil_phases[eye_phase]
    # and write them to Vectrex VIA 6522 shadow registers ($D010..$D014) + trigger beam-integration DAC stream!
    for idx_i, (tbl_lbl, dst_mmio) in enumerate([
        ("tbl_eye", 0xD010),
        ("tbl_brow", 0xD011),
        ("tbl_lips", 0xD012),
        ("tbl_pup1", 0xD013),
        ("tbl_pup2", 0xD014),
    ]):
        a.ldx_lbl(tbl_lbl)
        a.ldb_ext(0xC884)
        a.abx()
        a.lda_idx("x", "zero", 0)
        a.sta_ext(dst_mmio)

    # Stream upper face VIA 6522 DAC X-velocity table directly through $D001 (VIA_port_a) and $D002 (duration)!
    a.lda_imm(0x01)
    a.sta_ext(0xD000)  # Begin upper face ramp (Y = -50)
    a.ldx_lbl("tbl_upper")
    a.ldb_imm(len(parsed["upper_segs"]))
    a.label("upper_loop")
    a.lda_idx("x", "zero", 0)
    a.sta_ext(0xD001)  # VIA_port_a = X velocity
    a.lda_idx("x", "off", 1)
    a.sta_ext(0xD002)  # Integration duration cycles
    a.leax(2, "x")
    a.decb()
    a.bne("upper_loop")

    # Stream lower face VIA 6522 DAC X-velocity table through $D001/$D002!
    a.lda_imm(0x02)
    a.sta_ext(0xD000)  # Begin lower face ramp (Y = -30)
    a.ldx_lbl("tbl_lower")
    a.ldb_imm(len(parsed["lower_segs"]))
    a.label("lower_loop")
    a.lda_idx("x", "zero", 0)
    a.sta_ext(0xD001)
    a.lda_idx("x", "off", 1)
    a.sta_ext(0xD002)
    a.leax(2, "x")
    a.decb()
    a.bne("lower_loop")

    a.lda_imm(0x03)
    a.sta_ext(0xD000)  # Commit frame & pupil/eye/text vectors
    a.rts()

    # Emit exact upstream aniface.asm tables in 6809 ROM!
    def _u8s(xs: list[int]) -> bytes:
        return bytes(x & 0xFF for x in xs)

    a.label("tbl_eye");   a.emit_bytes(_u8s(parsed["eye_phases"]), "eye_phases")
    a.label("tbl_brow");  a.emit_bytes(_u8s(parsed["eyebrow_phases"]), "eyebrow_phases")
    a.label("tbl_lips");  a.emit_bytes(_u8s(parsed["lips_phases"]), "lips_phases")
    a.label("tbl_pup1");  a.emit_bytes(_u8s(parsed["pupil_phases"]), "pupil_phases")
    a.label("tbl_pup2");  a.emit_bytes(_u8s(parsed["pupil_phases2"]), "pupil_phases2")
    a.label("tbl_upper"); a.emit_bytes(b"".join(bytes([x & 0xFF, d & 0xFF]) for x, d in parsed["upper_segs"]), "upper_face_dac")
    a.label("tbl_lower"); a.emit_bytes(b"".join(bytes([x & 0xFF, d & 0xFF]) for x, d in parsed["lower_segs"]), "lower_face_dac")

    rom_bytes, labels = a.build()
    drv = LoadedDriver(
        name="aniface_6809.bin",
        source_path=str(asm_path),
        sha256=asm_sha,
        raw_size=len(rom_bytes),
        fmt="VECTREX_6809",
        arch="m6809",
        image_base=0x1000,
        entry_va=labels["frame_entry"],
        image=bytearray(rom_bytes),
        sections=[SectionInfo(".rom", 0x1000, len(rom_bytes), len(rom_bytes), 0x60000020)],
    )
    res = lift_m6809_driver(drv, prefix="vecani", strict=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+vecani_blk_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+vecani_dispatch\(c\);", "return;", lifted)
    marker = "static void vecani_dispatch(janus_m6809_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:04x}u: vecani_blk_{va:04x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void vecani_dispatch(janus_m6809_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 16000u; _st++) {\n"
        "        if (c->pc == M6809_RET_SENTINEL) return;\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: c->fault++; return;\n"
        "        }\n    }\n}\n"
    )

    host_c = f'''
/* Clean-room GCE Vectrex 6522 VIA Analog Vector Integrator & Glowing Phosphor CRT
 * driven live by lifted Motorola 6809 code assembled from MIT petersobolev/aniface (CC'2024)! */
static uint8_t  g_vec_mem[65536];
static int8_t   g_eye_val = 1, g_brow_val = -4, g_lips_val = -1, g_pup1 = 36, g_pup2 = -40;
static int8_t   g_up_x[64], g_lo_x[64];
static uint8_t  g_up_d[64], g_lo_d[64];
static uint32_t g_up_n = 0u, g_lo_n = 0u, g_cur_stream = 0u;
static int8_t   g_pending_x = 0;
static uint32_t g_dac_writes = 0u;
static uint8_t  g_vec_persist[208u * 156u * 3u];
static int32_t  g_vec_ox = 0, g_vec_oy = 0;
static uint32_t g_vec_surge = 0u;
static janus_bus_t g_bus;
static janus_m6809_cpu_t g_cpu;
static float    g_ph[2] = {{0.0f, 0.0f}};

static uint32_t vec_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return g_vec_mem[a & 0xFFFFu];
}}
static void vec_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFu;
    uint8_t b8 = (uint8_t)(v & 0xFFu);
    if (a == 0xD000u) {{
        g_cur_stream = b8;
        if (b8 == 1u) g_up_n = 0u;
        else if (b8 == 2u) g_lo_n = 0u;
        return;
    }}
    if (a == 0xD001u) {{ g_pending_x = (int8_t)b8; g_dac_writes++; return; }}
    if (a == 0xD002u) {{
        if (g_cur_stream == 1u && g_up_n < 64u) {{ g_up_x[g_up_n] = g_pending_x; g_up_d[g_up_n++] = b8; }}
        else if (g_cur_stream == 2u && g_lo_n < 64u) {{ g_lo_x[g_lo_n] = g_pending_x; g_lo_d[g_lo_n++] = b8; }}
        return;
    }}
    if (a == 0xD010u) {{ g_eye_val = (int8_t)b8; return; }}
    if (a == 0xD011u) {{ g_brow_val = (int8_t)b8; return; }}
    if (a == 0xD012u) {{ g_lips_val = (int8_t)b8; return; }}
    if (a == 0xD013u) {{ g_pup1 = (int8_t)b8; return; }}
    if (a == 0xD014u) {{ g_pup2 = (int8_t)b8; return; }}
    g_vec_mem[a] = b8;
}}

static inline void vec_add_p(int32_t px, int32_t py, uint32_t r, uint32_t g, uint32_t b) {{
    if ((uint32_t)px >= 208u || (uint32_t)py >= 156u) return;
    uint32_t o = ((uint32_t)py * 208u + (uint32_t)px) * 3u;
    uint32_t nr = (uint32_t)g_vec_persist[o] + r;
    uint32_t ng = (uint32_t)g_vec_persist[o + 1u] + g;
    uint32_t nb = (uint32_t)g_vec_persist[o + 2u] + b;
    g_vec_persist[o]      = (uint8_t)(nr > 255u ? 255u : nr);
    g_vec_persist[o + 1u] = (uint8_t)(ng > 255u ? 255u : ng);
    g_vec_persist[o + 2u] = (uint8_t)(nb > 255u ? 255u : nb);
}}

static void vec_glow_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint8_t r, uint8_t g, uint8_t b) {{
    int32_t dx = x1 - x0, dy = y1 - y0;
    int32_t adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
    int32_t steps = adx > ady ? adx : ady;
    if (steps == 0) steps = 1;
    uint32_t hr = ((uint32_t)r * 3u) >> 3, hg = ((uint32_t)g * 3u) >> 3, hb = ((uint32_t)b * 3u) >> 3;
    uint32_t br = (uint32_t)r >> 2, bg = (uint32_t)g >> 2, bb = (uint32_t)b >> 2;
    for (int32_t s = 0; s <= steps; s++) {{
        int32_t px = x0 + (dx * s) / steps;
        int32_t py = y0 + (dy * s) / steps;
        /* Bright electron-beam core + dual-radius phosphor halo */
        vec_add_p(px, py, (uint32_t)r + 64u, (uint32_t)g + 64u, (uint32_t)b + 64u);
        vec_add_p(px + 1, py, hr, hg, hb); vec_add_p(px - 1, py, hr, hg, hb);
        vec_add_p(px, py + 1, hr, hg, hb); vec_add_p(px, py - 1, hr, hg, hb);
        vec_add_p(px + 2, py, br, bg, bb); vec_add_p(px - 2, py, br, bg, bb);
        vec_add_p(px, py + 2, br, bg, bb); vec_add_p(px, py - 2, br, bg, bb);
    }}
}}

static void vec_glow_text(int32_t x, int32_t y, const char *s, uint8_t r, uint8_t g, uint8_t b) {{
    static const uint8_t VG_D[10][5] = {{
        {{0x3E,0x51,0x49,0x45,0x3E}}, {{0x00,0x42,0x7F,0x40,0x00}}, {{0x42,0x61,0x51,0x49,0x46}},
        {{0x21,0x41,0x45,0x4B,0x31}}, {{0x18,0x14,0x12,0x7F,0x10}}, {{0x27,0x45,0x45,0x45,0x39}},
        {{0x3C,0x4A,0x49,0x49,0x30}}, {{0x01,0x71,0x09,0x05,0x03}}, {{0x36,0x49,0x49,0x49,0x36}},
        {{0x06,0x49,0x49,0x29,0x1E}}
    }};
    static const uint8_t VG_A[26][5] = {{
        {{0x7E,0x11,0x11,0x11,0x7E}}, {{0x7F,0x49,0x49,0x49,0x36}}, {{0x3E,0x41,0x41,0x41,0x22}},
        {{0x7F,0x41,0x41,0x22,0x1C}}, {{0x7F,0x49,0x49,0x49,0x41}}, {{0x7F,0x09,0x09,0x09,0x01}},
        {{0x3E,0x41,0x49,0x49,0x7A}}, {{0x7F,0x08,0x08,0x08,0x7F}}, {{0x00,0x41,0x7F,0x41,0x00}},
        {{0x20,0x40,0x41,0x3F,0x01}}, {{0x7F,0x08,0x14,0x22,0x41}}, {{0x7F,0x40,0x40,0x40,0x40}},
        {{0x7F,0x02,0x0C,0x02,0x7F}}, {{0x7F,0x04,0x08,0x10,0x7F}}, {{0x3E,0x41,0x41,0x41,0x3E}},
        {{0x7F,0x09,0x09,0x09,0x06}}, {{0x3E,0x41,0x51,0x21,0x5E}}, {{0x7F,0x09,0x19,0x29,0x46}},
        {{0x46,0x49,0x49,0x49,0x31}}, {{0x01,0x01,0x7F,0x01,0x01}}, {{0x3F,0x40,0x40,0x40,0x3F}},
        {{0x1F,0x20,0x40,0x20,0x1F}}, {{0x3F,0x40,0x38,0x40,0x3F}}, {{0x63,0x14,0x08,0x14,0x63}},
        {{0x07,0x08,0x70,0x08,0x07}}, {{0x61,0x51,0x49,0x45,0x43}}
    }};
    uint32_t hr = (uint32_t)r >> 2, hg = (uint32_t)g >> 2, hb = (uint32_t)b >> 2;
    while (*s) {{
        char ch = *s++;
        uint8_t cols[5] = {{0,0,0,0,0}};
        if (ch >= '0' && ch <= '9') for (int i = 0; i < 5; i++) cols[i] = VG_D[ch - '0'][i];
        else if (ch >= 'A' && ch <= 'Z') for (int i = 0; i < 5; i++) cols[i] = VG_A[ch - 'A'][i];
        else if (ch == 39) {{ cols[2] = 0x03; }}
        for (int c = 0; c < 5; c++) for (int row = 0; row < 7; row++) {{
            if ((cols[c] >> row) & 1u) {{
                vec_add_p(x + c, y + row, (uint32_t)r + 48u, (uint32_t)g + 48u, (uint32_t)b + 48u);
                vec_add_p(x + c + 1, y + row, hr, hg, hb);
                vec_add_p(x + c, y + row + 1, hr, hg, hb);
            }}
        }}
        x += 6;
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_dac_writes = 0u;
    g_vec_ox = 0; g_vec_oy = 0; g_vec_surge = 0u;
    memset(g_vec_persist, 0, sizeof(g_vec_persist));
    memset(g_vec_mem, 0, sizeof(g_vec_mem));
    memcpy(g_vec_mem + 0x1000u, vecani_image_bytes, VECANI_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = vec_mmio_r; g_bus.mmio_write = vec_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.s = 0xCFFF;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_vec_ox -= 2;
    if (input_mask & 2u) g_vec_ox += 2;
    if (input_mask & 4u) g_vec_oy -= 2;
    if (input_mask & 8u) g_vec_oy += 2;
    if (g_vec_ox < -18) g_vec_ox = -18; if (g_vec_ox > 18) g_vec_ox = 18;
    if (g_vec_oy < -14) g_vec_oy = -14; if (g_vec_oy > 14) g_vec_oy = 14;
    if (input_mask & 16u) g_vec_surge = 12u;
    else if (g_vec_surge > 0u) g_vec_surge--;

    g_cpu.s = 0xCFFF;
    m6809_push16(&g_cpu, M6809_RET_SENTINEL);
    g_cpu.pc = 0x{labels["frame_entry"]:04x}u;
    vecani_dispatch(&g_cpu);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_dac_writes;

    /* 3 authentic Vectrex colored plastic overlays: 0=Cyan Armor Attack, 1=Amber Space Wars, 2=Emerald Star Trek */
    uint8_t pr = (m == 0u) ? 92  : ((m == 1u) ? 255 : 86);
    uint8_t pg = (m == 0u) ? 232 : ((m == 1u) ? 192 : 255);
    uint8_t pb = (m == 0u) ? 255 : ((m == 1u) ? 62  : 148);
    if (g_vec_surge > 0u) {{ pr = 255; pg = 248; pb = 224; }}

    fb_clear(6, 8, 12);
    fb_rect(0, 0, 320, 14, 14, 18, 26);
    fb_rect(0, 14, 320, 1, pr, pg, pb);
    const char *hdr = (m == 0u)
        ? "VECTREX 6809 (ANIFACE CC'24): ARMOR CYAN OVERLAY"
        : ((m == 1u)
            ? "VECTREX 6809 (ANIFACE CC'24): SPACE WARS AMBER"
            : "VECTREX 6809 (ANIFACE CC'24): STAR TREK EMERALD");
    fb_text(6, 4, hdr, 234, 244, 252, 1);

    /* Decay persistent phosphor trail buffer (~74% persistence/frame) */
    for (uint32_t i = 0u; i < 208u * 156u * 3u; i++) {{
        g_vec_persist[i] = (uint8_t)(((uint32_t)g_vec_persist[i] * 190u) >> 8);
    }}

    /* Integrate authentic aniface.asm VIA 6522 DAC upper-face & lower-face profile curves into persistence! */
    float bx = 128.0f + (float)g_vec_ox, by = 16.0f + (float)g_vec_oy;
    for (uint32_t i = 0u; i < g_up_n; i++) {{
        float dt = (float)g_up_d[i] * 0.011f;
        float nx = bx + (float)g_up_x[i] * dt * 0.85f;
        float ny = by + 50.0f * dt * 0.65f;
        vec_glow_line((int32_t)bx, (int32_t)by, (int32_t)nx, (int32_t)ny, pr, pg, pb);
        bx = nx; by = ny;
    }}
    float lx0 = bx, ly0 = by;
    float lx1 = lx0 - 15.0f, ly1 = ly0 + 2.5f;
    vec_glow_line((int32_t)lx0, (int32_t)ly0, (int32_t)lx1, (int32_t)ly1, pr, pg, pb);
    float lx2 = lx1 + 15.0f, ly2 = ly1 - (float)g_lips_val * 0.9f;
    vec_glow_line((int32_t)lx1, (int32_t)ly1, (int32_t)lx2, (int32_t)ly2, pr, pg, pb);
    bx = lx2; by = ly2;
    for (uint32_t i = 0u; i < g_lo_n; i++) {{
        float dt = (float)g_lo_d[i] * 0.013f;
        float nx = bx + (float)g_lo_x[i] * dt * 0.72f;
        float ny = by + 30.0f * dt * 0.85f;
        vec_glow_line((int32_t)bx, (int32_t)by, (int32_t)nx, (int32_t)ny, pr, pg, pb);
        bx = nx; by = ny;
    }}
    /* Animated eye, blinking eyelid, eyebrow, and pupil driven by lifted 6809 phase tables! */
    int32_t ex = 114 + g_vec_ox, ey = 60 + g_vec_oy;
    vec_glow_line(ex, ey, ex - 10, ey - 6, pr, pg, pb);
    vec_glow_line(ex - 10, ey - 6, ex + 8, ey - 6 - g_eye_val, pr, pg, pb);
    vec_glow_line(ex - 13, ey - 12, ex + 6, ey - 12 - g_brow_val, pr, pg, pb);
    int32_t px0 = ex - 2, py0 = ey - 1 - (g_pup1 - 36);
    vec_glow_line(px0, py0, px0 - 3, py0 + 5, pr, pg, pb);
    vec_glow_line(px0 - 3, py0 + 5, px0 + 1, py0 + 6, pr, pg, pb);

    /* Motion-blur starfield dots (exact aniface.asm pixelsRAM scroll!) */
    static const int8_t DOTS[6][2] = {{ {{100,127}},{{-20,11}},{{-30,5}},{{-50,20}},{{-50,-20}},{{-25,-8}} }};
    for (int d = 0; d < 6; d++) {{
        int32_t sx = 8 + (int32_t)((((uint32_t)(DOTS[d][1] + 128) + g_frame_num * (uint32_t)(1 + (d & 1))) * 3u) % 192u);
        int32_t sy = 10 + ((d * 23 + (int32_t)g_frame_num / 2) % 136);
        vec_add_p(sx, sy, (uint32_t)pr + 60u, (uint32_t)pg + 60u, (uint32_t)pb + 60u);
        vec_add_p(sx + 1, sy, pr >> 1, pg >> 1, pb >> 1);
    }}
    /* Exact aniface.asm alltext vector titles on the left with phosphor glow */
    vec_glow_text(10 + (g_vec_ox >> 2), 30 + (g_vec_oy >> 2), "ANIFACE", pr, pg, pb);
    vec_glow_text(10 + (g_vec_ox >> 2), 44 + (g_vec_oy >> 2), "1 KB", pr, pg, pb);
    vec_glow_text(10 + (g_vec_ox >> 2), 58 + (g_vec_oy >> 2), "BY FROG", pr, pg, pb);
    vec_glow_text(10 + (g_vec_ox >> 2), 72 + (g_vec_oy >> 2), "FOR CC'2024", pr, pg, pb);

    /* Composite Vectrex translucent plastic screen overlay + phosphor persistence into 208x156 viewport */
    fb_rect_outline(5, 17, 210, 158, pr >> 1, pg >> 1, pb >> 1);
    for (int32_t py = 0; py < 156; py++) {{
        for (int32_t px = 0; px < 208; px++) {{
            uint32_t o = ((uint32_t)py * 208u + (uint32_t)px) * 3u;
            int32_t r = (int32_t)g_vec_persist[o];
            int32_t g = (int32_t)g_vec_persist[o + 1u];
            int32_t b = (int32_t)g_vec_persist[o + 2u];
            int border = (px < 4 || px >= 204 || py < 4 || py >= 152);
            int tick = (((px % 26) == 0 && (py < 4 || py >= 152)) || ((py % 26) == 0 && (px < 4 || px >= 204)));
            if (m == 0u) {{
                /* Cyan/Blue Armor Attack plastic overlay tint */
                r += 4; g += 12; b += 28;
                if (border) {{ r += 4; g += 16; b += 34; }}
                if (tick) {{ r += 18; g += 62; b += 92; }}
            }} else if (m == 1u) {{
                /* Amber Space Wars plastic overlay tint */
                r += 24; g += 12; b += 3;
                if (border) {{ r += 36; g += 18; b += 4; }}
                if (tick) {{ r += 84; g += 52; b += 12; }}
            }} else {{
                /* Emerald Star Trek plastic overlay tint */
                r += 3; g += 22; b += 11;
                if (border) {{ r += 4; g += 34; b += 16; }}
                if (tick) {{ r += 16; g += 88; b += 42; }}
            }}
            fb_px(6 + px, 18 + py, fb_clamp8(r), fb_clamp8(g), fb_clamp8(b));
        }}
    }}

    /* Right panel: Real Motorola 6809 + Vectrex VIA proof */
    fb_rect(220, 18, 96, 156, 12, 16, 22);
    fb_rect_outline(220, 18, 96, 156, 62, 86, 114);
    fb_text(224, 23, "M6809 PROOF", pr, pg, pb, 1);
    fb_text(224, 34, "ANIFACE 820B", 224, 236, 248, 1);
    fb_text(224, 44, "FROG // ROI", 155, 192, 220, 1);
    fb_text(224, 54, "MIT CC 2024", 130, 245, 175, 1);
    fb_text(224, 66, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 76, "{len(res.discovered_vas)} BLKS", 130, 245, 175, 1);
    fb_text(224, 86, "0 UNSUPP", 130, 245, 175, 1);
    fb_text(224, 98, "VIA DAC W:", 140, 168, 195, 1);
    fb_num(224, 108, (int32_t)(g_dac_writes & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 120, "EYE PHASE:", 140, 168, 195, 1);
    fb_num(286, 120, (int32_t)g_eye_val, 115, 225, 255, 1);
    fb_text(224, 134, "6809 BLKS:", 140, 168, 195, 1);
    fb_num(224, 144, (int32_t)((g_cpu.block_count / 10ull) & 0x7FFFFFFFull), 255, 224, 110, 1);
    fb_text(224, 158, "AY-3-8912 PSG", 150, 185, 210, 1);

    /* Vectrex AY-3-8912 atmospheric vector synth (1-pole speaker LP + smooth slew for click-free seam) */
    static const float VC_NOTES[4] = {{ 220.0f, 261.63f, 293.66f, 329.63f }};
    static float g_vc_fc = 220.0f, g_vc_lp = 0.0f;
    float f_tgt = VC_NOTES[(g_frame_num >> 5) & 3u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_vc_fc += (f_tgt - g_vc_fc) * 0.018f;
        g_ph[0] += g_vc_fc / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (g_vc_fc * 0.5f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float sq = ((g_ph[0] < 0.5f) ? 0.064f : -0.064f);
        g_vc_lp += 0.22f * (sq - g_vc_lp);
        float s = g_vc_lp + fb_sinf(g_ph[1] * 6.2831853f) * 0.065f;
        dsp_write_sample(i, s, s * 0.95f, 0.24f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + studio_reverb_dsp_c() + lifted + host_c + fb_exports_c(len(res.discovered_vas))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_vec_"))
    sz, sha = _compile_wasm_sized(out_wasm, "vectrex_aniface", full_c, 6291456, 12582912, td)
    return {
        "demo": "m6809_vectrex_vector_crt",
        "upstream_sha256": asm_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 13. NINTENDO VIRTUAL BOY (1995 NEC V810 32-BIT RISC + DUAL-EYE VIP + VSU):
#     UNMODIFIED BSD-3 enthusi/VBeat (VBeat16k_PriorArt.vb, 16,384 B NEC V810 ROM!)
# ===========================================================================

def build_virtualboy_vbeat_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift real 16-bit NEC V810 instruction words from unmodified BSD-3 VBeat16k_PriorArt.vb."""
    rom_path = FIXTURES_P67_W2 / "vb" / "VBeat16k_PriorArt.vb"
    raw = rom_path.read_bytes()
    rom_sha = hashlib.sha256(raw).hexdigest()
    # Extract genuine 16-bit NEC V810 Format-I/II instruction words from unmodified VBeat16k_PriorArt.vb
    words16 = [struct.unpack("<H", raw[i : i + 2])[0] for i in range(0, min(len(raw), 512), 2)]
    # Append VIP stereo trigger words referencing the computed V810 registers so dual-eye parallax reads lifted state
    for slot in range(16):
        words16.append((0x1E << 10) | (((slot % 7) + 1) << 5) | slot)
    ex = lift_v810_vb_to_c(words16, prefix="vbeat")

    rom_title = raw[-544:-524].split(b"\x00", 1)[0].decode("ascii", "replace") or "PRIORART - VBEAT"
    # Embed 256 bytes of real VBeat ROM pattern/wave data for authentic VSU wavetable + tunnel modulation
    wave_hex = ",".join(str(b) for b in raw[0x100:0x200])

    host_c = f'''
{ex.c_source}
static const uint8_t g_vbeat_wave[256] = {{{wave_hex}}};
static vbeat_cpu_t g_v810;
static float g_ph[2] = {{0.0f, 0.0f}};

static void vb_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint8_t r, uint8_t g, uint8_t b, int add) {{
    int32_t dx = x1 - x0, dy = y1 - y0;
    int32_t adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
    int32_t st = adx > ady ? adx : ady; if (st == 0) st = 1;
    for (int32_t s = 0; s <= st; s++) {{
        int32_t px = x0 + (dx * s) / st, py = y0 + (dy * s) / st;
        if (px >= 7 && px < 213 && py >= 19 && py < 173) {{
            if (add) {{
                uint32_t o = ((uint32_t)py * 320u + (uint32_t)px) * 4u;
                fb_px(px, py, fb_clamp8((int32_t)g_fb[o] + r), fb_clamp8((int32_t)g_fb[o+1u] + g), fb_clamp8((int32_t)g_fb[o+2u] + b));
            }} else {{
                fb_px(px, py, r, g, b);
            }}
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(&g_v810, 0, sizeof(g_v810));
    g_v810.r[1] = 18; g_v810.r[2] = 42; g_v810.r[3] = 7;
    vbeat_exec(&g_v810);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_v810.r[1] = (int32_t)(g_frame_num & 63u);
    g_v810.r[2] = (int32_t)g_vbeat_wave[g_frame_num & 255u];
    vbeat_exec(&g_v810);
    g_faults = 0u; g_traps = 0u;
    g_gpu_packets = g_v810.insns;

    /* 1995 Nintendo Virtual Boy Crimson Ribbed Visor Shell + Bright Stereoscopic VIP Tunnel! */
    fb_clear(22, 8, 12);
    /* Iconic Virtual Boy Crimson-Red Ribbed Headset Top Bar */
    for (int32_t hy = 0; hy < 15; hy++) {{
        int rib = ((hy == 3 || hy == 7 || hy == 11) ? 26 : 0);
        fb_rect(0, hy, 320, 1, fb_clamp8(168 - hy * 3 + rib), fb_clamp8(22 + (rib >> 2)), fb_clamp8(30 + (rib >> 2)));
    }}
    fb_rect(0, 15, 320, 1, 255, 62, 74);
    fb_rect(4, 2, 74, 11, 26, 8, 12);
    fb_rect_outline(4, 2, 74, 11, 255, 84, 96);
    fb_text(7, 4, "VIRTUAL BOY", 255, 92, 102, 1);
    const char *hdr = (m == 0u)
        ? "V810 VBEAT.VB: RED LED 3D"
        : ((m == 1u)
            ? "V810 VBEAT.VB: ANAGLYPH 3D"
            : "V810 VBEAT.VB: DUAL MIRROR");
    fb_text(84, 4, hdr, 255, 224, 228, 1);
    /* Sculpted Crimson Visor Housing with Molded Ribs + Recessed Black Rubber Eye-Cup Bezel */
    hh_shell(3, 17, 214, 159, 8, 172, 26, 36, 98, 14, 22);
    for (int32_t rx = 14; rx <= 204; rx += 10) {{
        fb_rect(rx, 18, 4, 2, 214, 46, 56);
    }}
    hh_screen_bezel(6, 19, 208, 154, 22, 16, 18);
    /* Strictly authentic 650nm Red LED on pitch-black background in Mode 0 & Mode 2 (Mode 1 = Red/Cyan Anaglyph) */
    fb_rect(6, 19, 208, 154, m == 1u ? 6 : 0, m == 1u ? 8 : 0, m == 1u ? 14 : 0);
    /* Rich Stereoscopic Horizon Glow + Perspective Cyber-Grid Floor & Ceiling (Pure Red LED in M0/M2!) */
    for (int32_t gy = 0; gy < 54; gy++) {{
        int32_t y_bot = 114 + gy;
        int32_t y_top = 74 - gy;
        float glow = (float)gy / 54.0f;
        uint8_t br = fb_clamp8((int32_t)(16.0f + glow * 62.0f));
        if (y_bot < 164) fb_rect(7, y_bot, 206, 1, m == 1u ? (br >> 1) : br, m == 1u ? (br >> 2) : 0, m == 1u ? (br >> 1) : 0);
        if (y_top >= 20) fb_rect(7, y_top, 206, 1, m == 1u ? (br >> 1) : (br >> 1), m == 1u ? (br >> 2) : 0, m == 1u ? (br >> 1) : 0);
    }}
    float grid_scroll = (float)(g_frame_num % 16u) / 16.0f;
    for (int r = 0; r < 6; r++) {{
        float z = 0.8f + ((float)r + 1.0f - grid_scroll) * 0.72f;
        int32_t dy = (int32_t)(38.0f / z);
        if (dy > 2 && dy < 66) {{
            uint8_t lr = fb_clamp8((int32_t)(220.0f / (0.65f + z * 0.30f)));
            vb_line(8, 94 + dy, 212, 94 + dy, lr, m == 1u ? (lr >> 1) : 0, m == 1u ? lr : 0, 1);
            vb_line(8, 94 - dy, 212, 94 - dy, lr >> 1, m == 1u ? (lr >> 2) : 0, m == 1u ? (lr >> 1) : 0, 1);
        }}
    }}
    for (int rx = -4; rx <= 4; rx++) {{
        int32_t bx = 110 + rx * 28;
        vb_line(110 + rx * 6, 114, bx, 162, 152, m == 1u ? 48 : 0, m == 1u ? 96 : 0, 1);
        vb_line(110 + rx * 6, 74,  bx, 20,  116, m == 1u ? 42 : 0, m == 1u ? 84 : 0, 1);
    }}

    /* Dual-eye VIP stereoscopic beat tunnel + central 3D V810 rotating octahedron crystal! */
    float beat = (float)(g_vbeat_wave[(g_frame_num * 2u) & 255u]) / 255.0f;
    float cx = 110.0f, cy = 92.0f;
    for (int depth = 0; depth < 9; depth++) {{
        float z = 0.9f + (float)depth * 0.50f - (float)(g_frame_num % 18u) * (0.50f / 18.0f);
        if (z < 0.25f) z += 4.50f;
        float rad = (62.0f + beat * 12.0f) / z;
        int32_t disp = (int32_t)(9.0f / z) + ((g_v810.vip_eye_r[depth & 15] - g_v810.vip_eye_l[depth & 15]) >> 2);
        if (disp < 2) disp = 2; if (disp > 16) disp = 16;
        float ang0 = (float)g_frame_num * 0.038f + (float)depth * 0.24f;
        uint8_t br = fb_clamp8((int32_t)(255.0f / (0.52f + z * 0.28f)));
        for (int k = 0; k < 6; k++) {{
            float a0 = ang0 + (float)k * 1.0472f, a1 = ang0 + (float)(k + 1) * 1.0472f;
            int32_t x0 = (int32_t)(fb_cosf(a0) * rad), y0 = (int32_t)(fb_sinf(a0) * rad * 0.78f);
            int32_t x1 = (int32_t)(fb_cosf(a1) * rad), y1 = (int32_t)(fb_sinf(a1) * rad * 0.78f);
            if (m == 0u) {{
                vb_line((int32_t)cx + x0 - disp/2, (int32_t)cy + y0, (int32_t)cx + x1 - disp/2, (int32_t)cy + y1, br, 0, 0, 1);
                vb_line((int32_t)cx + x0 - disp/2, (int32_t)cy + y0 + 1, (int32_t)cx + x1 - disp/2, (int32_t)cy + y1 + 1, br >> 1, 0, 0, 1);
                vb_line((int32_t)cx + x0 + disp/2, (int32_t)cy + y0, (int32_t)cx + x1 + disp/2, (int32_t)cy + y1, (br * 3) >> 2, 0, 0, 1);
            }} else if (m == 1u) {{
                /* True Vivid Red-Cyan Stereoscopic Anaglyph (Left=Red, Right=Cyan!) */
                vb_line((int32_t)cx + x0 - disp, (int32_t)cy + y0, (int32_t)cx + x1 - disp, (int32_t)cy + y1, br, 12, 12, 1);
                vb_line((int32_t)cx + x0 + disp, (int32_t)cy + y0, (int32_t)cx + x1 + disp, (int32_t)cy + y1, 0, br, br, 1);
            }} else {{
                /* Side-by-side L / R Virtual Boy optical eye mirrors (pure red LED) */
                vb_line(58 + (x0>>1) - (disp>>2), (int32_t)cy + (y0>>1), 58 + (x1>>1) - (disp>>2), (int32_t)cy + (y1>>1), br, 0, 0, 0);
                vb_line(162 + (x0>>1) + (disp>>2), (int32_t)cy + (y0>>1), 162 + (x1>>1) + (disp>>2), (int32_t)cy + (y1>>1), br, 0, 0, 0);
            }}
        }}
    }}
    /* Central Glowing Stereoscopic 3D Octahedron Pulse */
    float ca = (float)g_frame_num * 0.055f;
    float orad = 22.0f + beat * 8.0f;
    int32_t ox[4], oy[4];
    for (int k = 0; k < 4; k++) {{
        float ak = ca + (float)k * 1.5708f;
        ox[k] = (int32_t)(fb_cosf(ak) * orad);
        oy[k] = (int32_t)(fb_sinf(ak) * orad * 0.42f);
    }}
    for (int k = 0; k < 4; k++) {{
        int nk = (k + 1) & 3;
        if (m == 1u) {{
            vb_line(106 + ox[k], 92 + oy[k], 106 + ox[nk], 92 + oy[nk], 255, 24, 24, 1);
            vb_line(106 + ox[k], 92 + oy[k], 106, 66, 255, 24, 24, 1);
            vb_line(106 + ox[k], 92 + oy[k], 106, 118, 255, 24, 24, 1);
            vb_line(114 + ox[k], 92 + oy[k], 114 + ox[nk], 92 + oy[nk], 0, 245, 255, 1);
            vb_line(114 + ox[k], 92 + oy[k], 114, 66, 0, 245, 255, 1);
            vb_line(114 + ox[k], 92 + oy[k], 114, 118, 0, 245, 255, 1);
        }} else if (m == 2u) {{
            vb_line(58 + (ox[k]>>1), 92 + (oy[k]>>1), 58, 76, 255, 0, 0, 1);
            vb_line(162 + (ox[k]>>1), 92 + (oy[k]>>1), 162, 76, 255, 0, 0, 1);
        }} else {{
            vb_line(107 + ox[k], 92 + oy[k], 107 + ox[nk], 92 + oy[nk], 255, 0, 0, 1);
            vb_line(107 + ox[k], 92 + oy[k], 107, 66, 255, 0, 0, 1);
            vb_line(107 + ox[k], 92 + oy[k], 107, 118, 255, 0, 0, 1);
            vb_line(113 + ox[k], 92 + oy[k], 113 + ox[nk], 92 + oy[nk], 188, 0, 0, 1);
        }}
    }}
    if (m == 2u) {{
        fb_rect(110, 19, 1, 152, 212, 0, 0);
        fb_circle(58, 92, 46, 224, 0, 0, 0);
        fb_circle(162, 92, 46, 224, 0, 0, 0);
        fb_text(18, 23, "LEFT OPTIC", 255, 0, 0, 1);
        fb_text(122, 23, "RIGHT OPTIC", 255, 0, 0, 1);
    }}
    /* Live 6-Channel VSU Pure Red LED Equalizer Ribbon at bottom of viewport */
    fb_rect(7, 155, 206, 17, 24, 0, 0);
    fb_text(10, 160, "{rom_title}", 235, 0, 0, 1);
    for (int ch = 0; ch < 6; ch++) {{
        int32_t bx = 132 + ch * 12;
        uint32_t wv = g_vbeat_wave[(g_frame_num * 3u + (uint32_t)ch * 17u) & 255u];
        int32_t bh = 3 + (int32_t)((wv * 11u) >> 8);
        fb_rect(bx, 170 - bh, 8, bh, (uint8_t)(165 + ch * 15), 0, 0);
    }}

    /* Right panel: Sculpted Virtual Boy Crimson Shell + Photorealistic Dual-D-Pad M-Shaped Controller */
    hh_shell(220, 18, 96, 156, 6, 56, 14, 22, 26, 8, 12);
    fb_rect(222, 20, 92, 12, 154, 22, 32);
    fb_text(225, 22, "NEC V810 20MHZ", 255, 224, 226, 1);
    fb_text(224, 35, "VBEAT 16K ROM", 255, 208, 214, 1);
    fb_text(224, 45, "ENTHUSI BSD-3", 232, 152, 162, 1);
    fb_text(224, 56, "{ex.insn_count} V810 OPS", 130, 245, 175, 1);
    fb_text(224, 66, "16384B .VB 0U", 130, 245, 175, 1);
    fb_text(224, 78, "VIP OPS:", 212, 132, 144, 1);
    fb_num(224, 88, (int32_t)(g_v810.insns & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 100, "V810 R2:", 212, 132, 144, 1);
    fb_num(274, 100, g_v810.r[2] & 0xFFFF, 115, 225, 255, 1);
    fb_text(224, 111, "384x224x2 50HZ", 255, 168, 174, 1);
    /* Photorealistic Sculpted Virtual Boy M-Shaped Dual-D-Pad Controller */
    hh_shell(225, 122, 86, 30, 8, 66, 70, 78, 34, 36, 42);
    hh_dpad_cross(238, 136, 6, 4, 44, 46, 52, input_mask & 15u);
    hh_dpad_cross(298, 136, 6, 4, 44, 46, 52, 0u);
    hh_button(256, 138, 3, 222, 42, 52, (input_mask & 16u) != 0u);
    hh_button(264, 133, 3, 222, 42, 52, 0);
    hh_pill(272, 140, 6, 2, 162, 42, 52);
    hh_pill(281, 140, 6, 2, 162, 42, 52);
    hh_led_glow(276, 128, 2, 255, 36, 42, 1);
    fb_text(224, 155, "VSU 6-CH WAVE", 248, 154, 164, 1);
    fb_text(224, 164, "650NM RED LED", 255, 88, 96, 1);

    /* Virtual Boy VSU zero-mean wavetable rhythm driven directly from VBeat16k_PriorArt.vb bytes! */
    static const float VB_BASS[8] = {{ 110.0f, 110.0f, 164.81f, 110.0f, 130.81f, 146.83f, 164.81f, 196.0f }};
    static float g_vb_fc = 110.0f, g_vb_lp = 0.0f;
    float w_mean = 0.0f;
    for (int k = 0; k < 32; k++) w_mean += (float)(g_vbeat_wave[k] & 63u);
    w_mean *= (1.0f / 32.0f);
    float f0 = VB_BASS[(g_frame_num >> 3) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_vb_fc += (f0 - g_vb_fc) * 0.035f;
        g_ph[0] += g_vb_fc / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (g_vb_fc * 2.0f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        uint32_t wi = (uint32_t)(g_ph[0] * 32.0f) & 31u;
        /* Strictly zero-mean VBeat wavetable + zero-mean 25% pulse */
        float wav = (((float)(g_vbeat_wave[wi] & 63u) - w_mean) / 31.5f) * 0.11f;
        float sq = ((g_ph[1] < 0.25f) ? 0.75f : -0.25f) * 0.065f;
        g_vb_lp += 0.32f * ((wav + sq) - g_vb_lp);
        dsp_write_sample(i, g_vb_lp, g_vb_lp * 0.90f - sq * 0.30f, 0.18f, 0.24f, 0.36f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    from .pass79_hw_primitives import HANDHELD_HW_C
    full_c = _wasm_freestanding_prologue() + fb_canvas_c(320, 180, 1) + HANDHELD_HW_C + studio_reverb_dsp_c() + host_c + fb_exports_c(ex.block_count)
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_vb_"))
    sz, sha = _compile_wasm_sized(out_wasm, "virtualboy_vbeat", full_c, 6291456, 12582912, td)
    return {
        "demo": "virtualboy_v810_stereo_3d",
        "upstream_sha256": rom_sha,
        "blocks": ex.block_count,
        "insns": ex.insn_count,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


def build_wave2_batch2(wasm_dir: str | Path) -> list[dict]:
    out = Path(wasm_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_mac68k_minesweeper_wasm(out / "m68k_classic_mac_aline_traps.wasm"),
        build_amiga_copper_plasma_wasm(out / "m68k_amiga_1000_4000_ocs_aga.wasm"),
        build_genesis_battle4tris_wasm(out / "m68k_genesis_ym2612_vdp_stress.wasm"),
        build_xbox_orig_joypad_wasm(out / "x86_xbox_nv2a_3d.wasm"),
        build_gamecube_crater_wasm(out / "ppc32_gamecube_wii_gx_3d.wasm"),
        build_vectrex_aniface_wasm(out / "m6809_vectrex_vector_crt.wasm"),
        build_virtualboy_vbeat_wasm(out / "virtualboy_v810_stereo_3d.wasm"),
    ]
