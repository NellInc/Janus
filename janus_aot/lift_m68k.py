"""Clean-room Motorola 68000-68040 (`arch="m68k"`) Basic-Block-to-C Lifter &
Classic Mac OS System 1-7 `DRVR` Builder for JANUS-AOT.

Lifts Motorola 68000-68040 big-endian binaries (`MAC_DRVR`, Linux `ELF32`, raw
68k blobs) into portable, inspectable C with:
  - Fixed-point recursive descent basic-block discovery from entry + exports
  - One C function per basic block (`<pfx>_bb_<va>`) with 1-arg `JANUS_MUSTTAIL`
    dispatch (`<pfx>_dispatch_pc`, `<pfx>_dispatch`, `<pfx>_call`)
  - Original guest VA, raw big-endian hex bytes, and disassembly in comments
    beside every lifted instruction (`/* <va:08x>: <hex> | <disasm> */`)
  - First-class Classic Mac OS A-Line Toolbox/OS traps (`0xA000..0xAFFF`)
    dispatched to `c->on_trap(c, 0xAxxx)` BEFORE Capstone disassembly
  - Full 68000-68040 effective addressing modes (including `A7` byte +/-2 step,
    PC-relative `d16(PC)` / `d8(PC,Xn)`, brief & full extension words)
  - Exact CCR flag semantics (`X`, `N`, `Z`, `V`, `C`) across ALU, shifts,
    rotates, `MULU/MULS/DIVU/DIVS`, bit ops, and `DBcc`
  - Fail-closed lifting (`strict=True`) and fail-closed runtime dispatch
    (`trap_count++`, `halted = 1`)
  - Clean-room Classic Mac OS System 7 NuBus DP8390/NE2000 `DRVR` builder
    (`build_system7_68k_ne2000_drvr`)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    import capstone
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    capstone = None  # type: ignore[assignment]

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# Well-known Classic Mac OS System 1-7 A-Line Toolbox / OS trap names (for comments)
MAC_ALINE_TRAPS: Dict[int, str] = {
    0xA000: "_Open",
    0xA001: "_Close",
    0xA002: "_Read",
    0xA003: "_Write",
    0xA004: "_Control",
    0xA005: "_Status",
    0xA006: "_KillIO",
    0xA01E: "_NewPtr",
    0xA01F: "_DisposePtr",
    0xA022: "_NewHandle",
    0xA023: "_DisposeHandle",
    0xA029: "_HLock",
    0xA02A: "_HUnlock",
    0xA02E: "_BlockMove",
    0xA03B: "_Delay",
    0xA040: "_ResrvMem",
    0xA055: "_StripAddress",
    0xA075: "_SIntInstall",
    0xA076: "_SIntRemove",
    0xA077: "_CountADBs",
    0xA090: "_SysEnvirons",
    0xA11E: "_NewPtrSys",
    0xA122: "_NewHandleSys",
    0xA146: "_GetTrapAddress",
    0xA198: "_HWPriv",
    0xA89F: "_Unimplemented",
}

CC_NAMES = (
    "t", "f", "hi", "ls", "cc", "cs", "ne", "eq",
    "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le",
)

SIZE_SUFFIX = {8: "b", 16: "w", 32: "l"}


# Extra inline helpers emitted right after RUNTIME_HEADER (no collisions with runtime_h.py)
_M68K_LIFTER_HELPERS = r"""/* JANUS-AOT M68K Lifter Inline Helpers */
JANUS_INLINE void m68k_wr_d(janus_m68k_cpu_t *c, int reg, uint32_t val, int bits) {
    if (bits == 8) {
        c->d[reg] = (c->d[reg] & 0xFFFFFF00u) | (val & 0xFFu);
    } else if (bits == 16) {
        c->d[reg] = (c->d[reg] & 0xFFFF0000u) | (val & 0xFFFFu);
    } else {
        c->d[reg] = val;
    }
}
JANUS_INLINE uint32_t m68k_rd_d(const janus_m68k_cpu_t *c, int reg, int bits) {
    return c->d[reg] & m68k_mask(bits);
}
JANUS_INLINE uint32_t m68k_rd_mem(janus_bus_t *bus, uint32_t addr, int bits) {
    if (bits == 8) return (uint32_t)janus_mem_r8(bus, addr);
    if (bits == 16) return (uint32_t)janus_be_r16(bus, addr);
    return janus_be_r32(bus, addr);
}
JANUS_INLINE void m68k_wr_mem(janus_bus_t *bus, uint32_t addr, uint32_t val, int bits) {
    if (bits == 8) { janus_mem_w8(bus, addr, (uint8_t)val); return; }
    if (bits == 16) { janus_be_w16(bus, addr, (uint16_t)val); return; }
    janus_be_w32(bus, addr, val);
}
JANUS_INLINE uint32_t m68k_sext(uint32_t val, int bits) {
    if (bits == 8) return (uint32_t)(int32_t)(int8_t)(val & 0xFFu);
    if (bits == 16) return (uint32_t)(int32_t)(int16_t)(val & 0xFFFFu);
    return val;
}
/* kind: 0=AS, 1=LS, 2=ROX, 3=RO; left: 0=right, 1=left */
JANUS_INLINE uint32_t m68k_shift_op(janus_m68k_cpu_t *c, uint32_t val, uint32_t cnt,
                                    int bits, int kind, int left) {
    uint32_t mask = m68k_mask(bits);
    uint32_t sign = m68k_sign(bits);
    uint32_t v = val & mask;
    uint32_t x_in = (c->sr & M68K_CCR_X) ? 1u : 0u;
    uint32_t c_out = 0u;
    uint32_t x_out = x_in;
    uint32_t v_out = 0u;
    if (cnt == 0u) {
        c_out = (kind == 2) ? x_in : 0u;
    } else if (kind == 0) { /* ASL / ASR */
        uint32_t last = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            if (left) {
                last = (v & sign) ? 1u : 0u;
                uint32_t nv = (v << 1) & mask;
                if (((v ^ nv) & sign) != 0u) v_out = 1u;
                v = nv;
            } else {
                last = v & 1u;
                v = ((v >> 1) | (v & sign)) & mask;
            }
        }
        c_out = last;
        x_out = last;
    } else if (kind == 1) { /* LSL / LSR */
        uint32_t last = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            if (left) {
                last = (v & sign) ? 1u : 0u;
                v = (v << 1) & mask;
            } else {
                last = v & 1u;
                v = (v >> 1) & mask;
            }
        }
        c_out = last;
        x_out = last;
    } else if (kind == 2) { /* ROXL / ROXR */
        uint32_t cur_x = x_in;
        for (uint32_t i = 0u; i < cnt; ++i) {
            if (left) {
                uint32_t nx = (v & sign) ? 1u : 0u;
                v = ((v << 1) | cur_x) & mask;
                cur_x = nx;
            } else {
                uint32_t nx = v & 1u;
                v = ((v >> 1) | (cur_x ? sign : 0u)) & mask;
                cur_x = nx;
            }
        }
        c_out = cur_x;
        x_out = cur_x;
    } else { /* ROL / ROR (X unaffected) */
        uint32_t last = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            if (left) {
                last = (v & sign) ? 1u : 0u;
                v = ((v << 1) | last) & mask;
            } else {
                last = v & 1u;
                v = ((v >> 1) | (last ? sign : 0u)) & mask;
            }
        }
        c_out = last;
    }
    uint16_t f = 0u;
    if (x_out) f |= M68K_CCR_X;
    if (v & sign) f |= M68K_CCR_N;
    if (v == 0u) f |= M68K_CCR_Z;
    if (v_out) f |= M68K_CCR_V;
    if (c_out) f |= M68K_CCR_C;
    c->sr = (uint16_t)((c->sr & ~0x1Fu) | f);
    return v;
}
JANUS_INLINE void m68k_divu16(janus_m68k_cpu_t *c, int reg, uint16_t divisor) {
    if (divisor == 0u) {
        if (c->on_trap) c->on_trap(c, 0x0005u);
        c->halted = 1;
        return;
    }
    uint32_t num = c->d[reg];
    uint32_t q = num / (uint32_t)divisor;
    uint32_t r = num % (uint32_t)divisor;
    c->sr &= (uint16_t)~(M68K_CCR_V | M68K_CCR_C);
    if (q > 0xFFFFu) {
        c->sr |= M68K_CCR_V;
        return;
    }
    c->d[reg] = ((r & 0xFFFFu) << 16) | (q & 0xFFFFu);
    m68k_set_nz(c, q, 16);
}
JANUS_INLINE void m68k_divs16(janus_m68k_cpu_t *c, int reg, int16_t divisor) {
    if (divisor == 0) {
        if (c->on_trap) c->on_trap(c, 0x0005u);
        c->halted = 1;
        return;
    }
    int64_t num = (int64_t)(int32_t)c->d[reg];
    int64_t den = (int64_t)divisor;
    int64_t q = num / den;
    int64_t r = num % den;
    c->sr &= (uint16_t)~(M68K_CCR_V | M68K_CCR_C);
    if (q < -32768 || q > 32767) {
        c->sr |= M68K_CCR_V;
        return;
    }
    c->d[reg] = (((uint32_t)(uint16_t)(int16_t)r) << 16) | (uint32_t)(uint16_t)(int16_t)q;
    m68k_set_nz(c, (uint32_t)(uint16_t)(int16_t)q, 16);
}
JANUS_INLINE void m68k_bf_op(janus_m68k_cpu_t *c, int is_reg, uint32_t loc, int btype, int dreg, int32_t off, uint32_t width) {
    if (width == 0u || width > 32u) width = 32u;
    uint32_t val = 0u;
    if (is_reg) {
        uint32_t src = c->d[loc & 7u];
        uint32_t o = (uint32_t)off & 31u;
        for (uint32_t i = 0u; i < width; ++i) {
            uint32_t bpos = 31u - ((o + i) & 31u);
            val = (val << 1) | ((src >> bpos) & 1u);
        }
    } else {
        int32_t byte_off = (off >= 0) ? (off >> 3) : -(((-off) + 7) >> 3);
        uint32_t bit_in = (uint32_t)(off - byte_off * 8);
        uint32_t base = loc + (uint32_t)byte_off;
        for (uint32_t i = 0u; i < width; ++i) {
            uint32_t bi = bit_in + i;
            uint8_t byte = janus_mem_r8(c->bus, base + (bi >> 3));
            uint32_t bit = (byte >> (7u - (bi & 7u))) & 1u;
            val = (val << 1) | bit;
        }
    }
    uint32_t flag_val = val;
    if (btype == 1) { /* BFEXTU */
        c->d[dreg] = val;
    } else if (btype == 3) { /* BFEXTS */
        if (width < 32u && (val & (1u << (width - 1u)))) val |= (~0u << width);
        c->d[dreg] = val;
    } else if (btype == 5) { /* BFFFO */
        uint32_t k = 0u;
        while (k < width && !((val >> (width - 1u - k)) & 1u)) ++k;
        c->d[dreg] = (uint32_t)(off + (int32_t)k);
    } else if (btype == 2 || btype == 4 || btype == 6 || btype == 7) {
        uint32_t nval = (btype == 2) ? (~val) : (btype == 4 ? 0u : (btype == 6 ? 0xFFFFFFFFu : c->d[dreg]));
        if (btype == 7) flag_val = (width == 32u) ? nval : (nval & ((1u << width) - 1u));
        if (is_reg) {
            uint32_t dst = c->d[loc & 7u];
            uint32_t o = (uint32_t)off & 31u;
            for (uint32_t i = 0u; i < width; ++i) {
                uint32_t bpos = 31u - ((o + i) & 31u);
                uint32_t nb = (nval >> (width - 1u - i)) & 1u;
                dst = (dst & ~(1u << bpos)) | (nb << bpos);
            }
            c->d[loc & 7u] = dst;
        } else {
            int32_t byte_off = (off >= 0) ? (off >> 3) : -(((-off) + 7) >> 3);
            uint32_t bit_in = (uint32_t)(off - byte_off * 8);
            uint32_t base = loc + (uint32_t)byte_off;
            for (uint32_t i = 0u; i < width; ++i) {
                uint32_t bi = bit_in + i;
                uint32_t addr = base + (bi >> 3);
                uint8_t byte = janus_mem_r8(c->bus, addr);
                uint32_t nb = (nval >> (width - 1u - i)) & 1u;
                uint8_t mask = (uint8_t)(1u << (7u - (bi & 7u)));
                byte = nb ? (uint8_t)(byte | mask) : (uint8_t)(byte & ~mask);
                janus_mem_w8(c->bus, addr, byte);
            }
        }
    }
    uint16_t f = (c->sr & (uint16_t)~0x0Fu);
    if (flag_val & (1u << (width - 1u))) f |= M68K_CCR_N;
    if (flag_val == 0u) f |= M68K_CCR_Z;
    c->sr = f;
}
"""


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _read_be16(drv: LoadedDriver, va: int) -> Optional[int]:
    if not drv.va_in_image(va) or not drv.va_in_image(va + 1):
        return None
    off = va - drv.image_base
    return struct.unpack_from(">H", drv.image, off)[0]


def _read_be32(drv: LoadedDriver, va: int) -> Optional[int]:
    if not drv.va_in_image(va) or not drv.va_in_image(va + 3):
        return None
    off = va - drv.image_base
    return struct.unpack_from(">I", drv.image, off)[0]


def _make_cs_m68k() -> Any:
    if capstone is None:
        return None
    try:
        md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_040)
        md.detail = False
        return md
    except Exception:
        return None


@dataclass
class M68kEA:
    """Decoded Motorola 68000-68040 Effective Address operand."""
    mode: int            # 0..7
    reg: int             # 0..7
    bits: int            # 8, 16, 32 (or 0 for control/LEA/JMP)
    ext_bytes: int       # number of extension bytes consumed
    asm: str             # human-readable M68K syntax
    addr_expr: Optional[str] = None     # C expression computing effective address (for mem EAs)
    pre_stmt: str = ""                  # C statement executed before memory access (predec)
    post_stmt: str = ""                 # C statement executed after memory access (postinc)
    imm_val: Optional[int] = None       # immediate value (mode==7, reg==4)
    static_target: Optional[int] = None # statically known target VA (abs.w/abs.l/d16(PC))

    @property
    def is_dn(self) -> bool:
        return self.mode == 0

    @property
    def is_an(self) -> bool:
        return self.mode == 1

    @property
    def is_imm(self) -> bool:
        return self.mode == 7 and self.reg == 4

    @property
    def is_mem(self) -> bool:
        return not (self.is_dn or self.is_an or self.is_imm)


def _step_for_incdec(reg: int, bits: int) -> int:
    """Byte pre-decrement / post-increment on A7 (SP) always adjusts by 2."""
    if bits == 8:
        return 2 if reg == 7 else 1
    if bits == 16:
        return 2
    return 4


def _decode_ea(drv: LoadedDriver, ext_pc: int, mode: int, reg: int, bits: int) -> Optional[M68kEA]:
    """Decode one 68000-68040 effective address starting at extension word `ext_pc`."""
    if mode == 0:
        return M68kEA(mode, reg, bits, 0, f"d{reg}")
    if mode == 1:
        return M68kEA(mode, reg, bits, 0, f"a{reg}")
    if mode == 2:
        return M68kEA(mode, reg, bits, 0, f"(a{reg})", addr_expr=f"c->a[{reg}]")
    if mode == 3:
        step = _step_for_incdec(reg, bits)
        return M68kEA(
            mode, reg, bits, 0, f"(a{reg})+",
            addr_expr=f"c->a[{reg}]",
            post_stmt=f"c->a[{reg}] += {step}u;",
        )
    if mode == 4:
        step = _step_for_incdec(reg, bits)
        return M68kEA(
            mode, reg, bits, 0, f"-(a{reg})",
            addr_expr=f"c->a[{reg}]",
            pre_stmt=f"c->a[{reg}] -= {step}u;",
        )
    if mode == 5:
        w = _read_be16(drv, ext_pc)
        if w is None:
            return None
        d16 = _sext(w, 16)
        disp_str = f"-0x{-d16:x}" if d16 < 0 else f"0x{d16:x}"
        return M68kEA(
            mode, reg, bits, 2, f"{disp_str}(a{reg})",
            addr_expr=f"(uint32_t)(c->a[{reg}] + (uint32_t)(int32_t)({d16}))",
        )
    if mode == 6 or (mode == 7 and reg == 3):
        is_pc = (mode == 7)
        ext = _read_be16(drv, ext_pc)
        if ext is None:
            return None
        da = (ext >> 15) & 1
        xn = (ext >> 12) & 7
        wl = (ext >> 11) & 1
        scale = (ext >> 9) & 3
        full = (ext >> 8) & 1
        xname = f"{'a' if da else 'd'}{xn}.{'l' if wl else 'w'}"
        if scale:
            xname += f"*{1 << scale}"
        xval = f"c->a[{xn}]" if da else f"c->d[{xn}]"
        if wl == 0:
            xexpr = f"((uint32_t)(int32_t)(int16_t)({xval} & 0xFFFFu))"
        else:
            xexpr = xval
        if scale:
            xexpr = f"({xexpr} << {scale}u)"

        if full == 0:
            d8 = _sext(ext & 0xFF, 8)
            base_expr = f"0x{ext_pc:08x}u" if is_pc else f"c->a[{reg}]"
            base_asm = "pc" if is_pc else f"a{reg}"
            disp_str = f"-0x{-d8:x}" if d8 < 0 else f"0x{d8:x}"
            return M68kEA(
                mode, reg, bits, 2, f"{disp_str}({base_asm},{xname})",
                addr_expr=f"(uint32_t)({base_expr} + (uint32_t)(int32_t)({d8}) + {xexpr})",
            )
        # 68020+ Full extension word
        bs = (ext >> 7) & 1
        is_ = (ext >> 6) & 1
        bd_sz = (ext >> 4) & 3
        iis = ext & 7
        cur = ext_pc + 2
        bd = 0
        if bd_sz == 2:
            bw = _read_be16(drv, cur)
            if bw is None:
                return None
            bd = _sext(bw, 16)
            cur += 2
        elif bd_sz == 3:
            bl = _read_be32(drv, cur)
            if bl is None:
                return None
            bd = _sext(bl, 32)
            cur += 4
        od = 0
        od_sz = iis & 3
        if iis != 0 and od_sz == 2:
            ow = _read_be16(drv, cur)
            if ow is None:
                return None
            od = _sext(ow, 16)
            cur += 2
        elif iis != 0 and od_sz == 3:
            ol = _read_be32(drv, cur)
            if ol is None:
                return None
            od = _sext(ol, 32)
            cur += 4
        base_expr = "0u" if bs else (f"0x{ext_pc:08x}u" if is_pc else f"c->a[{reg}]")
        idx_expr = "0u" if is_ else xexpr
        if iis == 0:
            expr = f"(uint32_t)({base_expr} + (uint32_t)(int32_t)({bd}) + {idx_expr})"
        elif (iis & 4) == 0:
            # Pre-indexed memory indirect: ([bd, base, idx], od)
            inner = f"(uint32_t)({base_expr} + (uint32_t)(int32_t)({bd}) + {idx_expr})"
            expr = f"(uint32_t)(janus_be_r32(c->bus, {inner}) + (uint32_t)(int32_t)({od}))"
        else:
            # Post-indexed memory indirect: ([bd, base], idx, od)
            inner = f"(uint32_t)({base_expr} + (uint32_t)(int32_t)({bd}))"
            expr = f"(uint32_t)(janus_be_r32(c->bus, {inner}) + {idx_expr} + (uint32_t)(int32_t)({od}))"
        base_asm = "zpc" if (is_pc and bs) else ("pc" if is_pc else ("" if bs else f"a{reg}"))
        return M68kEA(mode, reg, bits, cur - ext_pc, f"({bd},{base_asm},{xname})", addr_expr=expr)

    if mode == 7:
        if reg == 0:  # xxx.w (sign-extended 16-bit absolute)
            w = _read_be16(drv, ext_pc)
            if w is None:
                return None
            addr = _sext(w, 16) & 0xFFFFFFFF
            return M68kEA(mode, reg, bits, 2, f"(0x{addr:x}).w", addr_expr=f"0x{addr:08x}u", static_target=addr)
        if reg == 1:  # xxx.l (32-bit absolute)
            l = _read_be32(drv, ext_pc)
            if l is None:
                return None
            return M68kEA(mode, reg, bits, 4, f"(0x{l:x}).l", addr_expr=f"0x{l:08x}u", static_target=l)
        if reg == 2:  # d16(PC)
            w = _read_be16(drv, ext_pc)
            if w is None:
                return None
            d16 = _sext(w, 16)
            target = (ext_pc + d16) & 0xFFFFFFFF
            return M68kEA(mode, reg, bits, 2, f"0x{target:x}(pc)", addr_expr=f"0x{target:08x}u", static_target=target)
        if reg == 4:  # #imm
            if bits in (8, 16):
                w = _read_be16(drv, ext_pc)
                if w is None:
                    return None
                val = (w & 0xFF) if bits == 8 else w
                return M68kEA(mode, reg, bits, 2, f"#0x{val:x}", imm_val=val)
            else:
                l = _read_be32(drv, ext_pc)
                if l is None:
                    return None
                return M68kEA(mode, reg, bits, 4, f"#0x{l:x}", imm_val=l)
    return None


@dataclass
class DecodedM68k:
    va: int
    size: int
    raw: bytes
    opcode: int
    disasm: str
    kind: str                  # internal instruction tag
    stmts: List[str]           # C statements (indented body lines without leading 4 spaces)
    terminates: bool = False   # ends basic block?
    branch_targets: Tuple[int, ...] = ()
    falls_through: bool = True
    is_unsupported: bool = False
    unsupported_reason: str = ""


def _tail_target(pfx: str, target: int, leader_set: Set[int]) -> str:
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:08x}(c);"
    return f"c->pc = 0x{target:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _ea_read_code(ea: M68kEA, var: str, bits: int) -> List[str]:
    """Emit C statements reading `ea` into `uint32_t <var>`."""
    if ea.is_dn:
        return [f"uint32_t {var} = m68k_rd_d(c, {ea.reg}, {bits});"]
    if ea.is_an:
        mask = {8: "0xFFu", 16: "0xFFFFu", 32: "0xFFFFFFFFu"}[bits]
        return [f"uint32_t {var} = c->a[{ea.reg}] & {mask};"]
    if ea.is_imm:
        assert ea.imm_val is not None
        return [f"uint32_t {var} = 0x{ea.imm_val:x}u;"]
    out: List[str] = []
    if ea.pre_stmt:
        out.append(ea.pre_stmt)
    out.append(f"uint32_t {var} = m68k_rd_mem(c->bus, {ea.addr_expr}, {bits});")
    if ea.post_stmt:
        out.append(ea.post_stmt)
    return out


def _ea_write_code(ea: M68kEA, expr: str, bits: int) -> List[str]:
    """Emit C statements writing `expr` to `ea`."""
    if ea.is_dn:
        return [f"m68k_wr_d(c, {ea.reg}, {expr}, {bits});"]
    if ea.is_an:
        if bits == 16:
            return [f"c->a[{ea.reg}] = m68k_sext({expr}, 16);"]
        return [f"c->a[{ea.reg}] = {expr};"]
    out: List[str] = []
    if ea.pre_stmt:
        out.append(ea.pre_stmt)
    out.append(f"m68k_wr_mem(c->bus, {ea.addr_expr}, {expr}, {bits});")
    if ea.post_stmt:
        out.append(ea.post_stmt)
    return out


def _ea_rmw_wrap(ea: M68kEA, bits: int, body_fn) -> List[str]:
    """Emit read-modify-write on `ea` evaluating address/inc/dec exactly once.

    `body_fn(old_expr)` returns `(setup_stmts, result_expr)` where `result_expr`
    is written back (or `None` for read-only ops like BTST).
    """
    if ea.is_dn:
        setup, res = body_fn(f"m68k_rd_d(c, {ea.reg}, {bits})")
        lines = list(setup)
        if res is not None:
            lines.append(f"m68k_wr_d(c, {ea.reg}, {res}, {bits});")
        return ["{ " + " ".join(lines) + " }"]
    if ea.is_an:
        setup, res = body_fn(f"c->a[{ea.reg}]")
        lines = list(setup)
        if res is not None:
            lines.append(f"c->a[{ea.reg}] = {res};")
        return ["{ " + " ".join(lines) + " }"]
    lines: List[str] = []
    if ea.pre_stmt:
        lines.append(ea.pre_stmt)
    lines.append(f"uint32_t _ea = {ea.addr_expr};")
    lines.append(f"uint32_t _old = m68k_rd_mem(c->bus, _ea, {bits});")
    setup, res = body_fn("_old")
    lines.extend(setup)
    if res is not None:
        lines.append(f"m68k_wr_mem(c->bus, _ea, {res}, {bits});")
    if ea.post_stmt:
        lines.append(ea.post_stmt)
    return ["{ " + " ".join(lines) + " }"]


def _format_disasm(md: Any, raw: bytes, va: int, fallback: str) -> str:
    """Use Capstone M68K disassembly for comments when it agrees on instruction size."""
    if md is not None:
        try:
            ins = next(md.disasm(raw, va, 1), None)
            if ins is not None and ins.size == len(raw) and ins.mnemonic != "dc.w":
                return f"{ins.mnemonic} {ins.op_str}".strip()
        except Exception:
            pass
    return fallback


def _decode_one_m68k(
    drv: LoadedDriver,
    va: int,
    pfx: str,
    leader_set: Set[int],
    md: Optional[capstone.Cs] = None,
) -> Optional[DecodedM68k]:
    """Decode one Motorola 68000-68040 instruction at `va` and generate its C statements."""
    if (va & 1) != 0 or not drv.is_code_va(va):
        return None
    op = _read_be16(drv, va)
    if op is None:
        return None

    hi = (op >> 12) & 0xF
    ea_mode = (op >> 3) & 7
    ea_reg = op & 7

    def mk(
        size: int,
        fallback_asm: str,
        kind: str,
        stmts: List[str],
        *,
        terminates: bool = False,
        branch_targets: Tuple[int, ...] = (),
        falls_through: bool = True,
        use_capstone: bool = True,
    ) -> DecodedM68k:
        raw = drv.read_bytes(va, size)
        dis = _format_disasm(md, raw, va, fallback_asm) if use_capstone else fallback_asm
        return DecodedM68k(
            va=va,
            size=size,
            raw=raw,
            opcode=op,
            disasm=dis,
            kind=kind,
            stmts=stmts,
            terminates=terminates,
            branch_targets=branch_targets,
            falls_through=falls_through,
        )

    def unsup(reason: str, size: int = 2) -> DecodedM68k:
        raw = drv.read_bytes(va, size)
        dis = _format_disasm(md, raw, va, f"dc.w 0x{op:04x}")
        return DecodedM68k(
            va=va,
            size=size,
            raw=raw,
            opcode=op,
            disasm=dis,
            kind="unsupported",
            stmts=[],
            terminates=True,
            falls_through=False,
            is_unsupported=True,
            unsupported_reason=f"Unsupported M68K instruction at 0x{va:08x}: {dis} (0x{op:04x}, {reason})",
        )

    # =========================================================================
    # 0. ALWAYS CHECK A-LINE TRAPS (0xA000..0xAFFF) FIRST BEFORE CAPSTONE!
    # =========================================================================
    if hi == 0xA:
        tname = MAC_ALINE_TRAPS.get(op)
        asm = f"aline 0x{op:04x} ({tname})" if tname else f"aline 0x{op:04x}"
        stmts = [
            f"if (c->on_trap) c->on_trap(c, 0x{op:04x}u);",
            "if (c->halted) return;",
        ]
        return mk(2, asm, "aline", stmts, use_capstone=False)

    # =========================================================================
    # 1. Group 0x1 / 0x2 / 0x3: MOVE.b/l/w & MOVEA.l/w
    # =========================================================================
    if hi in (0x1, 0x2, 0x3):
        bits = {0x1: 8, 0x3: 16, 0x2: 32}[hi]
        dst_reg = (op >> 9) & 7
        dst_mode = (op >> 6) & 7
        src_ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
        if src_ea is None:
            return unsup("bad MOVE src EA")
        dst_ea = _decode_ea(drv, va + 2 + src_ea.ext_bytes, dst_mode, dst_reg, bits)
        if dst_ea is None:
            return unsup("bad MOVE dst EA")
        total = 2 + src_ea.ext_bytes + dst_ea.ext_bytes
        if dst_mode == 1:  # MOVEA.w / MOVEA.l (flags unaffected)
            if bits == 8:
                return unsup("illegal MOVEA.b")
            stmts = ["{ " + " ".join(
                _ea_read_code(src_ea, "_v", bits)
                + [f"c->a[{dst_reg}] = {'m68k_sext(_v, 16)' if bits == 16 else '_v'};"]
            ) + " }"]
            return mk(total, f"movea.{SIZE_SUFFIX[bits]} {src_ea.asm}, a{dst_reg}", "movea", stmts)
        if dst_ea.is_imm:
            return unsup("illegal MOVE dst imm")
        stmts = ["{ " + " ".join(
            _ea_read_code(src_ea, "_v", bits)
            + _ea_write_code(dst_ea, "_v", bits)
            + [f"m68k_set_nz(c, _v, {bits});"]
        ) + " }"]
        return mk(total, f"move.{SIZE_SUFFIX[bits]} {src_ea.asm}, {dst_ea.asm}", "move", stmts)

    # =========================================================================
    # 2. Group 0x7: MOVEQ #d8, Dn
    # =========================================================================
    if hi == 0x7 and (op & 0x0100) == 0:
        reg = (op >> 9) & 7
        imm = _sext(op & 0xFF, 8)
        u32 = imm & 0xFFFFFFFF
        stmts = [f"c->d[{reg}] = 0x{u32:08x}u; m68k_set_nz(c, 0x{u32:08x}u, 32);"]
        return mk(2, f"moveq #{imm}, d{reg}", "moveq", stmts)

    # =========================================================================
    # 3. Group 0x6: BRA / BSR / Bcc
    # =========================================================================
    if hi == 0x6:
        cc = (op >> 8) & 0xF
        disp8 = op & 0xFF
        if disp8 == 0x00:
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup("truncated Bcc.w")
            disp = _sext(w, 16)
            size = 4
        elif disp8 == 0xFF:
            l = _read_be32(drv, va + 2)
            if l is None:
                return unsup("truncated Bcc.l")
            disp = _sext(l, 32)
            size = 6
        else:
            disp = _sext(disp8, 8)
            size = 2
        target = (va + 2 + disp) & 0xFFFFFFFF
        next_va = (va + size) & 0xFFFFFFFF
        if cc == 0:  # BRA
            return mk(
                size, f"bra 0x{target:08x}", "bra",
                [_tail_target(pfx, target, leader_set)],
                terminates=True, branch_targets=(target,), falls_through=False,
            )
        if cc == 1:  # BSR
            stmts = [
                f"m68k_push32(c, 0x{next_va:08x}u);",
                _tail_target(pfx, target, leader_set),
            ]
            return mk(
                size, f"bsr 0x{target:08x}", "bsr",
                stmts,
                terminates=True, branch_targets=(target, next_va), falls_through=False,
            )
        # Bcc (cc in 2..15)
        stmts = [
            f"if (m68k_cond(c, {cc})) {{ {_tail_target(pfx, target, leader_set)} }}",
            _tail_target(pfx, next_va, leader_set),
        ]
        return mk(
            size, f"b{CC_NAMES[cc]} 0x{target:08x}", "bcc",
            stmts,
            terminates=True, branch_targets=(target, next_va), falls_through=False,
        )

    # =========================================================================
    # 4. Group 0x5: ADDQ / SUBQ / Scc / DBcc
    # =========================================================================
    if hi == 0x5:
        sz_bits = (op >> 6) & 3
        if sz_bits == 3:
            cc = (op >> 8) & 0xF
            if ea_mode == 1:  # DBcc Dn, d16
                w = _read_be16(drv, va + 2)
                if w is None:
                    return unsup("truncated DBcc")
                d16 = _sext(w, 16)
                target = (va + 2 + d16) & 0xFFFFFFFF
                next_va = (va + 4) & 0xFFFFFFFF
                mn = "dbra" if cc == 1 else f"db{CC_NAMES[cc]}"
                if cc == 0:  # DBT: always true -> fall through without decrement
                    stmts = [_tail_target(pfx, next_va, leader_set)]
                    return mk(
                        4, f"dbt d{ea_reg}, 0x{target:08x}", "dbcc",
                        stmts, terminates=True, branch_targets=(next_va,), falls_through=False,
                    )
                if cc == 1:  # DBF / DBRA: always false -> decrement and branch if != -1
                    stmts = [
                        f"{{ uint16_t _cnt = (uint16_t)((c->d[{ea_reg}] & 0xFFFFu) - 1u); "
                        f"c->d[{ea_reg}] = (c->d[{ea_reg}] & 0xFFFF0000u) | _cnt; "
                        f"if (_cnt != 0xFFFFu) {{ {_tail_target(pfx, target, leader_set)} }} }}",
                        _tail_target(pfx, next_va, leader_set),
                    ]
                else:
                    stmts = [
                        f"if (!m68k_cond(c, {cc})) {{ "
                        f"uint16_t _cnt = (uint16_t)((c->d[{ea_reg}] & 0xFFFFu) - 1u); "
                        f"c->d[{ea_reg}] = (c->d[{ea_reg}] & 0xFFFF0000u) | _cnt; "
                        f"if (_cnt != 0xFFFFu) {{ {_tail_target(pfx, target, leader_set)} }} }}",
                        _tail_target(pfx, next_va, leader_set),
                    ]
                return mk(
                    4, f"{mn} d{ea_reg}, 0x{target:08x}", "dbcc",
                    stmts, terminates=True, branch_targets=(target, next_va), falls_through=False,
                )
            # Scc <ea> (byte)
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 8)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad Scc EA")
            stmts = ["{ " + " ".join(
                [f"uint32_t _sv = m68k_cond(c, {cc}) ? 0xFFu : 0x00u;"]
                + _ea_write_code(ea, "_sv", 8)
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"s{CC_NAMES[cc]} {ea.asm}", "scc", stmts)

        # ADDQ / SUBQ
        bits = (8, 16, 32)[sz_bits]
        imm = (op >> 9) & 7
        if imm == 0:
            imm = 8
        is_sub = bool((op >> 8) & 1)
        mn = "subq" if is_sub else "addq"
        if ea_mode == 1:  # Address register destination: always 32-bit, no flags
            op_ch = "-" if is_sub else "+"
            return mk(2, f"{mn}.{SIZE_SUFFIX[bits]} #{imm}, a{ea_reg}", mn,
                      [f"c->a[{ea_reg}] = (uint32_t)(c->a[{ea_reg}] {op_ch} {imm}u);"])
        ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
        if ea is None or ea.is_imm:
            return unsup(f"bad {mn} EA")
        if is_sub:
            stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_sub(c, {o}, {imm}u, {bits}, 0, 1)"))
        else:
            stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_add(c, {o}, {imm}u, {bits}, 0)"))
        return mk(2 + ea.ext_bytes, f"{mn}.{SIZE_SUFFIX[bits]} #{imm}, {ea.asm}", mn, stmts)

    # =========================================================================
    # 5. Group 0x0: Immediate ALU, Dynamic/Static Bit Ops, MOVEP
    # =========================================================================
    if hi == 0x0:
        # MOVEP: (op & 0x0138) == 0x0108
        if (op & 0x0138) == 0x0108:
            dreg = (op >> 9) & 7
            opm = (op >> 6) & 7  # 4=mem->reg.w, 5=mem->reg.l, 6=reg->mem.w, 7=reg->mem.l
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup("truncated MOVEP")
            d16 = _sext(w, 16)
            base = f"(uint32_t)(c->a[{ea_reg}] + (uint32_t)(int32_t)({d16}))"
            if opm == 4:
                stmts = [
                    f"{{ uint32_t _ea = {base}; "
                    f"uint32_t _v = ((uint32_t)janus_mem_r8(c->bus, _ea) << 8) | janus_mem_r8(c->bus, _ea + 2u); "
                    f"m68k_wr_d(c, {dreg}, _v, 16); }}"
                ]
                return mk(4, f"movep.w {d16}(a{ea_reg}), d{dreg}", "movep", stmts)
            if opm == 5:
                stmts = [
                    f"{{ uint32_t _ea = {base}; "
                    f"uint32_t _v = ((uint32_t)janus_mem_r8(c->bus, _ea) << 24) "
                    f"| ((uint32_t)janus_mem_r8(c->bus, _ea + 2u) << 16) "
                    f"| ((uint32_t)janus_mem_r8(c->bus, _ea + 4u) << 8) "
                    f"| (uint32_t)janus_mem_r8(c->bus, _ea + 6u); "
                    f"c->d[{dreg}] = _v; }}"
                ]
                return mk(4, f"movep.l {d16}(a{ea_reg}), d{dreg}", "movep", stmts)
            if opm == 6:
                stmts = [
                    f"{{ uint32_t _ea = {base}; uint32_t _v = c->d[{dreg}]; "
                    f"janus_mem_w8(c->bus, _ea, (uint8_t)(_v >> 8)); "
                    f"janus_mem_w8(c->bus, _ea + 2u, (uint8_t)_v); }}"
                ]
                return mk(4, f"movep.w d{dreg}, {d16}(a{ea_reg})", "movep", stmts)
            if opm == 7:
                stmts = [
                    f"{{ uint32_t _ea = {base}; uint32_t _v = c->d[{dreg}]; "
                    f"janus_mem_w8(c->bus, _ea, (uint8_t)(_v >> 24)); "
                    f"janus_mem_w8(c->bus, _ea + 2u, (uint8_t)(_v >> 16)); "
                    f"janus_mem_w8(c->bus, _ea + 4u, (uint8_t)(_v >> 8)); "
                    f"janus_mem_w8(c->bus, _ea + 6u, (uint8_t)_v); }}"
                ]
                return mk(4, f"movep.l d{dreg}, {d16}(a{ea_reg})", "movep", stmts)

        # Dynamic bit ops: BTST/BCHG/BCLR/BSET Dn, <ea>
        if (op & 0x0100) != 0:
            bit_reg = (op >> 9) & 7
            bop = (op >> 6) & 3
            bname = ("btst", "bchg", "bclr", "bset")[bop]
            bits = 32 if ea_mode == 0 else 8
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an or (ea.is_imm and bop != 0):
                return unsup(f"bad dynamic {bname} EA")
            bmask = "31u" if bits == 32 else "7u"
            if bop == 0:  # BTST (read-only)
                stmts = ["{ " + " ".join(
                    _ea_read_code(ea, "_v", bits)
                    + [f"uint32_t _bm = 1u << (c->d[{bit_reg}] & {bmask}); "
                       f"if (_v & _bm) c->sr &= (uint16_t)~M68K_CCR_Z; else c->sr |= M68K_CCR_Z;"]
                ) + " }"]
            else:
                def _bit_body(old: str) -> Tuple[List[str], Optional[str]]:
                    setup = [
                        f"uint32_t _bm = 1u << (c->d[{bit_reg}] & {bmask});",
                        f"if ({old} & _bm) c->sr &= (uint16_t)~M68K_CCR_Z; else c->sr |= M68K_CCR_Z;",
                    ]
                    if bop == 1:
                        return setup, f"({old} ^ _bm)"
                    if bop == 2:
                        return setup, f"({old} & ~_bm)"
                    return setup, f"({old} | _bm)"
                stmts = _ea_rmw_wrap(ea, bits, _bit_body)
            return mk(2 + ea.ext_bytes, f"{bname} d{bit_reg}, {ea.asm}", bname, stmts)

        # Static bit ops: 0x0800..0x08FF
        if (op & 0xFF00) == 0x0800:
            bop = (op >> 6) & 3
            bname = ("btst", "bchg", "bclr", "bset")[bop]
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup(f"truncated static {bname}")
            bits = 32 if ea_mode == 0 else 8
            ea = _decode_ea(drv, va + 4, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an or (ea.is_imm and bop != 0):
                return unsup(f"bad static {bname} EA")
            bit_idx = w & (31 if bits == 32 else 7)
            bit_val = 1 << bit_idx
            if bop == 0:
                stmts = ["{ " + " ".join(
                    _ea_read_code(ea, "_v", bits)
                    + [f"if (_v & 0x{bit_val:x}u) c->sr &= (uint16_t)~M68K_CCR_Z; else c->sr |= M68K_CCR_Z;"]
                ) + " }"]
            else:
                def _sbit_body(old: str) -> Tuple[List[str], Optional[str]]:
                    setup = [f"if ({old} & 0x{bit_val:x}u) c->sr &= (uint16_t)~M68K_CCR_Z; else c->sr |= M68K_CCR_Z;"]
                    if bop == 1:
                        return setup, f"({old} ^ 0x{bit_val:x}u)"
                    if bop == 2:
                        return setup, f"({old} & ~0x{bit_val:x}u)"
                    return setup, f"({old} | 0x{bit_val:x}u)"
                stmts = _ea_rmw_wrap(ea, bits, _sbit_body)
            return mk(4 + ea.ext_bytes, f"{bname} #{bit_idx}, {ea.asm}", bname, stmts)

        # CCR / SR immediate ops
        if op in (0x003C, 0x023C, 0x0A3C, 0x007C, 0x027C, 0x0A7C):
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup("truncated CCR/SR imm")
            is_sr = bool(op & 0x0040)
            mask = 0xFFFF if is_sr else 0x001F
            v = w & mask
            if (op & 0xFF00) == 0x0000:
                return mk(4, f"ori #0x{v:x}, {'sr' if is_sr else 'ccr'}", "ori_sr",
                          [f"c->sr |= 0x{v:04x}u;"])
            if (op & 0xFF00) == 0x0200:
                keep = v if is_sr else (0xFFE0 | v)
                return mk(4, f"andi #0x{v:x}, {'sr' if is_sr else 'ccr'}", "andi_sr",
                          [f"c->sr &= 0x{keep:04x}u;"])
            return mk(4, f"eori #0x{v:x}, {'sr' if is_sr else 'ccr'}", "eori_sr",
                      [f"c->sr ^= 0x{v:04x}u;"])

        # Immediate ALU: ORI(0), ANDI(1), SUBI(2), ADDI(3), EORI(5), CMPI(6)
        imm_op = (op >> 9) & 7
        sz_bits = (op >> 6) & 3
        if imm_op in (0, 1, 2, 3, 5, 6) and sz_bits in (0, 1, 2):
            bits = (8, 16, 32)[sz_bits]
            if bits in (8, 16):
                iw = _read_be16(drv, va + 2)
                if iw is None:
                    return unsup("truncated imm16")
                imm = (iw & 0xFF) if bits == 8 else iw
                imm_bytes = 2
            else:
                il = _read_be32(drv, va + 2)
                if il is None:
                    return unsup("truncated imm32")
                imm = il
                imm_bytes = 4
            ea = _decode_ea(drv, va + 2 + imm_bytes, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad imm ALU EA")
            total = 2 + imm_bytes + ea.ext_bytes
            mn = {0: "ori", 1: "andi", 2: "subi", 3: "addi", 5: "eori", 6: "cmpi"}[imm_op]
            if imm_op == 6:  # CMPI (read-only)
                stmts = ["{ " + " ".join(
                    _ea_read_code(ea, "_d", bits)
                    + [f"(void)m68k_sub(c, _d, 0x{imm:x}u, {bits}, 0, 0);"]
                ) + " }"]
            elif imm_op == 2:  # SUBI
                stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_sub(c, {o}, 0x{imm:x}u, {bits}, 0, 1)"))
            elif imm_op == 3:  # ADDI
                stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_add(c, {o}, 0x{imm:x}u, {bits}, 0)"))
            else:
                cop = {0: "|", 1: "&", 5: "^"}[imm_op]
                stmts = _ea_rmw_wrap(
                    ea, bits,
                    lambda o: ([f"uint32_t _r = ({o} {cop} 0x{imm:x}u);", f"m68k_set_nz(c, _r, {bits});"], "_r"),
                )
            return mk(total, f"{mn}.{SIZE_SUFFIX[bits]} #0x{imm:x}, {ea.asm}", mn, stmts)

        return unsup("group 0x0")

    # =========================================================================
    # 6. Group 0x4: Miscellaneous (LEA, PEA, MOVEM, JMP, JSR, RTS, LINK, UNLK,
    #               CLR, NEG, NEGX, NOT, TST, SWAP, EXT, EXTB, NOP, TRAP, ...)
    # =========================================================================
    if hi == 0x4:
        if op == 0x4E71:  # NOP
            return mk(2, "nop", "nop", ["/* nop */"])
        if op == 0x4E75:  # RTS
            return mk(
                2, "rts", "rts",
                [f"c->pc = m68k_pop32(c); JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"],
                terminates=True, falls_through=False,
            )
        if op == 0x4E77:  # RTR
            stmts = [
                "{ uint16_t _ccr = janus_be_r16(c->bus, c->a[7]); c->a[7] += 2u; "
                "c->sr = (uint16_t)((c->sr & ~0x1Fu) | (_ccr & 0x1Fu)); }",
                f"c->pc = m68k_pop32(c); JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
            return mk(2, "rtr", "rtr", stmts, terminates=True, falls_through=False)
        if op == 0x4E73:  # RTE
            stmts = [
                "{ c->sr = janus_be_r16(c->bus, c->a[7]); c->a[7] += 2u; }",
                f"c->pc = m68k_pop32(c); JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
            return mk(2, "rte", "rte", stmts, terminates=True, falls_through=False)
        if op == 0x4E72:  # STOP #imm16
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup("truncated STOP")
            return mk(4, f"stop #0x{w:04x}", "stop",
                      [f"c->sr = 0x{w:04x}u; c->halted = 1; return;"],
                      terminates=True, falls_through=False)
        if op == 0x4E76:  # TRAPV
            return mk(2, "trapv", "trapv",
                      ["if (c->sr & M68K_CCR_V) { if (c->on_trap) c->on_trap(c, 0x4e76u); if (c->halted) return; }"])
        if op == 0x4AFC:  # ILLEGAL
            return mk(2, "illegal", "illegal",
                      ["if (c->on_trap) c->on_trap(c, 0x4afcu); c->halted = 1; return;"],
                      terminates=True, falls_through=False)
        if 0x4E40 <= op <= 0x4E4F:  # TRAP #vector
            vec = op & 0xF
            return mk(2, f"trap #{vec}", "trap",
                      [f"if (c->on_trap) c->on_trap(c, 0x{op:04x}u);", "if (c->halted) return;"])
        if 0x4E50 <= op <= 0x4E57:  # LINK.W An, #d16
            w = _read_be16(drv, va + 2)
            if w is None:
                return unsup("truncated LINK")
            d16 = _sext(w, 16)
            return mk(
                4, f"link a{ea_reg}, #{d16}", "link",
                [f"m68k_push32(c, c->a[{ea_reg}]); c->a[{ea_reg}] = c->a[7]; "
                 f"c->a[7] = (uint32_t)(c->a[7] + (uint32_t)(int32_t)({d16}));"],
            )
        if 0x4808 <= op <= 0x480F:  # LINK.L An, #d32 (68020+)
            l = _read_be32(drv, va + 2)
            if l is None:
                return unsup("truncated LINK.L")
            d32 = _sext(l, 32)
            return mk(
                6, f"link.l a{ea_reg}, #{d32}", "link",
                [f"m68k_push32(c, c->a[{ea_reg}]); c->a[{ea_reg}] = c->a[7]; "
                 f"c->a[7] = (uint32_t)(c->a[7] + (uint32_t)(int32_t)({d32}));"],
            )
        if 0x4E58 <= op <= 0x4E5F:  # UNLK An
            return mk(
                2, f"unlk a{ea_reg}", "unlk",
                [f"c->a[7] = c->a[{ea_reg}]; c->a[{ea_reg}] = m68k_pop32(c);"],
            )
        if 0x4E60 <= op <= 0x4E67:  # MOVE An, USP
            return mk(2, f"move a{ea_reg}, usp", "move_usp", ["(void)0;"])
        if 0x4E68 <= op <= 0x4E6F:  # MOVE USP, An
            return mk(2, f"move usp, a{ea_reg}", "move_usp", [f"c->a[{ea_reg}] = c->a[7];"])
        if 0x4840 <= op <= 0x4847:  # SWAP Dn
            return mk(
                2, f"swap d{ea_reg}", "swap",
                [f"c->d[{ea_reg}] = ((c->d[{ea_reg}] & 0xFFFFu) << 16) | (c->d[{ea_reg}] >> 16); "
                 f"m68k_set_nz(c, c->d[{ea_reg}], 32);"],
            )
        if 0x4880 <= op <= 0x4887:  # EXT.W Dn
            return mk(
                2, f"ext.w d{ea_reg}", "ext",
                [f"{{ uint32_t _v = m68k_sext(c->d[{ea_reg}], 8); "
                 f"m68k_wr_d(c, {ea_reg}, _v, 16); m68k_set_nz(c, _v, 16); }}"],
            )
        if 0x48C0 <= op <= 0x48C7:  # EXT.L Dn
            return mk(
                2, f"ext.l d{ea_reg}", "ext",
                [f"{{ uint32_t _v = m68k_sext(c->d[{ea_reg}], 16); "
                 f"c->d[{ea_reg}] = _v; m68k_set_nz(c, _v, 32); }}"],
            )
        if 0x49C0 <= op <= 0x49C7:  # EXTB.L Dn (68020+)
            return mk(
                2, f"extb.l d{ea_reg}", "extb",
                [f"{{ uint32_t _v = m68k_sext(c->d[{ea_reg}], 8); "
                 f"c->d[{ea_reg}] = _v; m68k_set_nz(c, _v, 32); }}"],
            )
        if 0x4E80 <= op <= 0x4EBF:  # JSR <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 32)
            if ea is None or not ea.is_mem:
                return unsup("bad JSR EA")
            total = 2 + ea.ext_bytes
            next_va = (va + total) & 0xFFFFFFFF
            if ea.static_target is not None:
                tgt = ea.static_target
                stmts = [
                    f"m68k_push32(c, 0x{next_va:08x}u);",
                    _tail_target(pfx, tgt, leader_set),
                ]
                return mk(
                    total, f"jsr {ea.asm}", "jsr", stmts,
                    terminates=True, branch_targets=(tgt, next_va), falls_through=False,
                )
            stmts = [
                f"{{ uint32_t _tgt = {ea.addr_expr}; m68k_push32(c, 0x{next_va:08x}u); "
                f"c->pc = _tgt; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c); }}",
            ]
            return mk(
                total, f"jsr {ea.asm}", "jsr", stmts,
                terminates=True, branch_targets=(next_va,), falls_through=False,
            )
        if 0x4EC0 <= op <= 0x4EFF:  # JMP <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 32)
            if ea is None or not ea.is_mem:
                return unsup("bad JMP EA")
            total = 2 + ea.ext_bytes
            if ea.static_target is not None:
                tgt = ea.static_target
                return mk(
                    total, f"jmp {ea.asm}", "jmp",
                    [_tail_target(pfx, tgt, leader_set)],
                    terminates=True, branch_targets=(tgt,), falls_through=False,
                )
            return mk(
                total, f"jmp {ea.asm}", "jmp",
                [f"c->pc = {ea.addr_expr}; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"],
                terminates=True, falls_through=False,
            )
        if (op & 0x01C0) == 0x01C0:  # LEA <ea>, An
            areg = (op >> 9) & 7
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 32)
            if ea is None or not ea.is_mem:
                return unsup("bad LEA EA")
            return mk(2 + ea.ext_bytes, f"lea {ea.asm}, a{areg}", "lea",
                      [f"c->a[{areg}] = {ea.addr_expr};"])
        if 0x4840 <= op <= 0x487F and ea_mode >= 2:  # PEA <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 32)
            if ea is None or not ea.is_mem:
                return unsup("bad PEA EA")
            return mk(2 + ea.ext_bytes, f"pea {ea.asm}", "pea",
                      [f"m68k_push32(c, {ea.addr_expr});"])

        # MOVEM.W / MOVEM.L: 0x4880..0x48FF (reg->mem) or 0x4C80..0x4CFF (mem->reg)
        if (op & 0xFB80) == 0x4880 and ea_mode >= 2:
            dr = (op >> 10) & 1   # 0 = reg->mem, 1 = mem->reg
            is_long = bool((op >> 6) & 1)
            bits = 32 if is_long else 16
            step = 4 if is_long else 2
            mask_w = _read_be16(drv, va + 2)
            if mask_w is None:
                return unsup("truncated MOVEM mask")
            ea = _decode_ea(drv, va + 4, ea_mode, ea_reg, bits)
            if ea is None or not ea.is_mem:
                return unsup("bad MOVEM EA")
            total = 4 + ea.ext_bytes
            ops_c: List[str] = []
            if dr == 0:  # Register to memory
                if ea_mode == 4:  # Predecrement -(An): reversed bit order (bit 0=A7 .. bit 15=D0)
                    ops_c.append(f"uint32_t _ea = c->a[{ea_reg}];")
                    for bit in range(16):
                        if mask_w & (1 << bit):
                            idx = 15 - bit
                            reg_expr = f"c->d[{idx}]" if idx < 8 else f"c->a[{idx - 8}]"
                            ops_c.append(f"_ea -= {step}u; m68k_wr_mem(c->bus, _ea, {reg_expr}, {bits});")
                    ops_c.append(f"c->a[{ea_reg}] = _ea;")
                else:  # Control alterable: normal bit order (bit 0=D0 .. bit 15=A7)
                    ops_c.append(f"uint32_t _ea = {ea.addr_expr};")
                    for bit in range(16):
                        if mask_w & (1 << bit):
                            reg_expr = f"c->d[{bit}]" if bit < 8 else f"c->a[{bit - 8}]"
                            ops_c.append(f"m68k_wr_mem(c->bus, _ea, {reg_expr}, {bits}); _ea += {step}u;")
                asm = f"movem.{SIZE_SUFFIX[bits]} #0x{mask_w:04x}, {ea.asm}"
            else:  # Memory to register (normal bit order; .w sign-extends to 32 bits!)
                ops_c.append(f"uint32_t _ea = {ea.addr_expr};")
                for bit in range(16):
                    if mask_w & (1 << bit):
                        rd = f"m68k_rd_mem(c->bus, _ea, {bits})"
                        val = rd if is_long else f"m68k_sext({rd}, 16)"
                        if bit < 8:
                            ops_c.append(f"c->d[{bit}] = {val}; _ea += {step}u;")
                        else:
                            ops_c.append(f"c->a[{bit - 8}] = {val}; _ea += {step}u;")
                if ea_mode == 3:  # Postincrement (An)+
                    ops_c.append(f"c->a[{ea_reg}] = _ea;")
                asm = f"movem.{SIZE_SUFFIX[bits]} {ea.asm}, #0x{mask_w:04x}"
            return mk(total, asm, "movem", ["{ " + " ".join(ops_c) + " }"])

        # 68020+ MULU.L / MULS.L (0x4C00..0x4C3F) & DIVU.L / DIVS.L (0x4C40..0x4C7F)
        if 0x4C00 <= op <= 0x4C3F:
            ext = _read_be16(drv, va + 2)
            if ext is None:
                return unsup("truncated MUL.L")
            ea = _decode_ea(drv, va + 4, ea_mode, ea_reg, 32)
            if ea is None or ea.is_an:
                return unsup("bad MUL.L EA")
            dl = (ext >> 12) & 7
            signed = bool((ext >> 11) & 1)
            sz64 = bool((ext >> 10) & 1)
            dh = ext & 7
            lines = _ea_read_code(ea, "_s", 32)
            if signed:
                lines.append(f"int64_t _p = (int64_t)(int32_t)c->d[{dl}] * (int64_t)(int32_t)_s;")
                if sz64:
                    lines.append(f"c->d[{dh}] = (uint32_t)((uint64_t)_p >> 32); c->d[{dl}] = (uint32_t)_p;")
                    lines.append(
                        "c->sr &= (uint16_t)~(M68K_CCR_N | M68K_CCR_Z | M68K_CCR_V | M68K_CCR_C); "
                        "if (_p < 0) c->sr |= M68K_CCR_N; if (_p == 0) c->sr |= M68K_CCR_Z;"
                    )
                else:
                    lines.append(f"c->d[{dl}] = (uint32_t)_p; m68k_set_nz(c, (uint32_t)_p, 32);")
                    lines.append("if (_p < -2147483648LL || _p > 2147483647LL) c->sr |= M68K_CCR_V;")
            else:
                lines.append(f"uint64_t _p = (uint64_t)c->d[{dl}] * (uint64_t)_s;")
                if sz64:
                    lines.append(f"c->d[{dh}] = (uint32_t)(_p >> 32); c->d[{dl}] = (uint32_t)_p;")
                    lines.append(
                        "c->sr &= (uint16_t)~(M68K_CCR_N | M68K_CCR_Z | M68K_CCR_V | M68K_CCR_C); "
                        "if (_p & 0x8000000000000000ull) c->sr |= M68K_CCR_N; if (_p == 0ull) c->sr |= M68K_CCR_Z;"
                    )
                else:
                    lines.append(f"c->d[{dl}] = (uint32_t)_p; m68k_set_nz(c, (uint32_t)_p, 32);")
                    lines.append("if ((_p >> 32) != 0ull) c->sr |= M68K_CCR_V;")
            return mk(4 + ea.ext_bytes, f"{'muls' if signed else 'mulu'}.l {ea.asm}, d{dl}", "mul_l",
                      ["{ " + " ".join(lines) + " }"])

        if 0x4C40 <= op <= 0x4C7F:
            ext = _read_be16(drv, va + 2)
            if ext is None:
                return unsup("truncated DIV.L")
            ea = _decode_ea(drv, va + 4, ea_mode, ea_reg, 32)
            if ea is None or ea.is_an:
                return unsup("bad DIV.L EA")
            dq = (ext >> 12) & 7
            signed = bool((ext >> 11) & 1)
            sz64 = bool((ext >> 10) & 1)
            dr = ext & 7
            lines = _ea_read_code(ea, "_s", 32)
            lines.append("if (_s == 0u) { if (c->on_trap) c->on_trap(c, 0x0005u); c->halted = 1; return; }")
            if signed:
                num_expr = (
                    f"((int64_t)(((uint64_t)c->d[{dr}] << 32) | (uint64_t)c->d[{dq}]))"
                    if sz64 else f"(int64_t)(int32_t)c->d[{dq}]"
                )
                lines.append(f"int64_t _num = {num_expr}; int64_t _den = (int64_t)(int32_t)_s;")
                lines.append("int64_t _q = _num / _den; int64_t _r = _num % _den;")
                lines.append("c->sr &= (uint16_t)~(M68K_CCR_V | M68K_CCR_C);")
                lines.append(
                    f"if (_q < -2147483648LL || _q > 2147483647LL) {{ c->sr |= M68K_CCR_V; }} "
                    f"else {{ c->d[{dr}] = (uint32_t)(int32_t)_r; c->d[{dq}] = (uint32_t)(int32_t)_q; "
                    f"m68k_set_nz(c, (uint32_t)(int32_t)_q, 32); }}"
                )
            else:
                num_expr = (
                    f"(((uint64_t)c->d[{dr}] << 32) | (uint64_t)c->d[{dq}])"
                    if sz64 else f"(uint64_t)c->d[{dq}]"
                )
                lines.append(f"uint64_t _num = {num_expr}; uint64_t _q = _num / (uint64_t)_s; uint64_t _r = _num % (uint64_t)_s;")
                lines.append("c->sr &= (uint16_t)~(M68K_CCR_V | M68K_CCR_C);")
                lines.append(
                    f"if (_q > 0xFFFFFFFFull) {{ c->sr |= M68K_CCR_V; }} "
                    f"else {{ c->d[{dr}] = (uint32_t)_r; c->d[{dq}] = (uint32_t)_q; "
                    f"m68k_set_nz(c, (uint32_t)_q, 32); }}"
                )
            return mk(4 + ea.ext_bytes, f"{'divs' if signed else 'divu'}.l {ea.asm}, d{dq}", "div_l",
                      ["{ " + " ".join(lines) + " }"])

        # MOVE SR/CCR <-> <ea>
        if 0x40C0 <= op <= 0x40FF:  # MOVE SR, <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad MOVE SR,<ea>")
            return mk(2 + ea.ext_bytes, f"move sr, {ea.asm}", "move_sr",
                      ["{ " + " ".join(_ea_write_code(ea, "c->sr", 16)) + " }"])
        if 0x42C0 <= op <= 0x42FF:  # MOVE CCR, <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad MOVE CCR,<ea>")
            return mk(2 + ea.ext_bytes, f"move ccr, {ea.asm}", "move_ccr",
                      ["{ " + " ".join(_ea_write_code(ea, "(c->sr & 0x1Fu)", 16)) + " }"])
        if 0x44C0 <= op <= 0x44FF:  # MOVE <ea>, CCR
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad MOVE <ea>,CCR")
            return mk(2 + ea.ext_bytes, f"move {ea.asm}, ccr", "move_to_ccr",
                      ["{ " + " ".join(_ea_read_code(ea, "_v", 16)
                                       + ["c->sr = (uint16_t)((c->sr & ~0x1Fu) | (_v & 0x1Fu));"]) + " }"])
        if 0x46C0 <= op <= 0x46FF:  # MOVE <ea>, SR
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad MOVE <ea>,SR")
            return mk(2 + ea.ext_bytes, f"move {ea.asm}, sr", "move_to_sr",
                      ["{ " + " ".join(_ea_read_code(ea, "_v", 16) + ["c->sr = (uint16_t)_v;"]) + " }"])

        # Unary ALU: NEGX (0x40), CLR (0x42), NEG (0x44), NOT (0x46), TST (0x4A)
        sub = (op >> 8) & 0xF
        sz_bits = (op >> 6) & 3
        if sub in (0x0, 0x2, 0x4, 0x6, 0xA) and sz_bits in (0, 1, 2):
            bits = (8, 16, 32)[sz_bits]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or (ea.is_an and sub != 0xA) or (ea.is_imm and sub != 0xA):
                return unsup("bad unary ALU EA")
            total = 2 + ea.ext_bytes
            if sub == 0x0:  # NEGX
                stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_sub(c, 0u, {o}, {bits}, 1, 1)"))
                return mk(total, f"negx.{SIZE_SUFFIX[bits]} {ea.asm}", "negx", stmts)
            if sub == 0x2:  # CLR
                stmts = ["{ " + " ".join(_ea_write_code(ea, "0u", bits) + [f"m68k_set_nz(c, 0u, {bits});"]) + " }"]
                return mk(total, f"clr.{SIZE_SUFFIX[bits]} {ea.asm}", "clr", stmts)
            if sub == 0x4:  # NEG
                stmts = _ea_rmw_wrap(ea, bits, lambda o: ([], f"m68k_sub(c, 0u, {o}, {bits}, 0, 1)"))
                return mk(total, f"neg.{SIZE_SUFFIX[bits]} {ea.asm}", "neg", stmts)
            if sub == 0x6:  # NOT
                stmts = _ea_rmw_wrap(
                    ea, bits,
                    lambda o: ([f"uint32_t _r = (~{o}) & m68k_mask({bits});", f"m68k_set_nz(c, _r, {bits});"], "_r"),
                )
                return mk(total, f"not.{SIZE_SUFFIX[bits]} {ea.asm}", "not", stmts)
            # TST (0xA)
            stmts = ["{ " + " ".join(_ea_read_code(ea, "_v", bits) + [f"m68k_set_nz(c, _v, {bits});"]) + " }"]
            return mk(total, f"tst.{SIZE_SUFFIX[bits]} {ea.asm}", "tst", stmts)

        if 0x4AC0 <= op <= 0x4AFF:  # TAS <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 8)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad TAS EA")
            stmts = _ea_rmw_wrap(ea, 8, lambda o: ([f"m68k_set_nz(c, {o}, 8);"], f"({o} | 0x80u)"))
            return mk(2 + ea.ext_bytes, f"tas {ea.asm}", "tas", stmts)

        return unsup("group 0x4")

    # =========================================================================
    # 7. Group 0x8: OR, DIVU.W, DIVS.W
    # =========================================================================
    if hi == 0x8:
        reg = (op >> 9) & 7
        opm = (op >> 6) & 7
        if opm == 3:  # DIVU.W <ea>, Dn
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad DIVU.W EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", 16)
                + [f"m68k_divu16(c, {reg}, (uint16_t)_s);", "if (c->halted) return;"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"divu.w {ea.asm}, d{reg}", "divu", stmts)
        if opm == 7:  # DIVS.W <ea>, Dn
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad DIVS.W EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", 16)
                + [f"m68k_divs16(c, {reg}, (int16_t)_s);", "if (c->halted) return;"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"divs.w {ea.asm}, d{reg}", "divs", stmts)
        if opm in (0, 1, 2):  # OR.<sz> <ea>, Dn
            bits = (8, 16, 32)[opm]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an:
                return unsup("bad OR src EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits)
                + [f"uint32_t _r = m68k_rd_d(c, {reg}, {bits}) | _s;",
                   f"m68k_wr_d(c, {reg}, _r, {bits}); m68k_set_nz(c, _r, {bits});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"or.{SIZE_SUFFIX[bits]} {ea.asm}, d{reg}", "or", stmts)
        if opm in (4, 5, 6) and ea_mode >= 2:  # OR.<sz> Dn, <ea>
            bits = (8, 16, 32)[opm - 4]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_imm:
                return unsup("bad OR dst EA")
            stmts = _ea_rmw_wrap(
                ea, bits,
                lambda o: ([f"uint32_t _r = {o} | m68k_rd_d(c, {reg}, {bits});",
                            f"m68k_set_nz(c, _r, {bits});"], "_r"),
            )
            return mk(2 + ea.ext_bytes, f"or.{SIZE_SUFFIX[bits]} d{reg}, {ea.asm}", "or", stmts)
        return unsup("group 0x8")

    # =========================================================================
    # 8. Group 0x9: SUB, SUBA, SUBX
    # =========================================================================
    if hi == 0x9:
        reg = (op >> 9) & 7
        opm = (op >> 6) & 7
        if opm in (3, 7):  # SUBA.W / SUBA.L
            bits = 16 if opm == 3 else 32
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None:
                return unsup("bad SUBA EA")
            s_expr = "m68k_sext(_s, 16)" if bits == 16 else "_s"
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits) + [f"c->a[{reg}] = (uint32_t)(c->a[{reg}] - {s_expr});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"suba.{SIZE_SUFFIX[bits]} {ea.asm}, a{reg}", "suba", stmts)
        if opm in (0, 1, 2):  # SUB.<sz> <ea>, Dn
            bits = (8, 16, 32)[opm]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or (ea.is_an and bits == 8):
                return unsup("bad SUB src EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits)
                + [f"uint32_t _r = m68k_sub(c, m68k_rd_d(c, {reg}, {bits}), _s, {bits}, 0, 1);",
                   f"m68k_wr_d(c, {reg}, _r, {bits});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"sub.{SIZE_SUFFIX[bits]} {ea.asm}, d{reg}", "sub", stmts)
        if opm in (4, 5, 6):
            bits = (8, 16, 32)[opm - 4]
            if (op & 0x0030) == 0x0000:  # SUBX
                if (op & 0x0008) == 0:  # Dy, Dx
                    stmts = [
                        f"{{ uint32_t _r = m68k_sub(c, m68k_rd_d(c, {reg}, {bits}), "
                        f"m68k_rd_d(c, {ea_reg}, {bits}), {bits}, 1, 1); m68k_wr_d(c, {reg}, _r, {bits}); }}"
                    ]
                    return mk(2, f"subx.{SIZE_SUFFIX[bits]} d{ea_reg}, d{reg}", "subx", stmts)
                # -(Ay), -(Ax)
                st_y = _step_for_incdec(ea_reg, bits)
                st_x = _step_for_incdec(reg, bits)
                stmts = [
                    f"{{ c->a[{ea_reg}] -= {st_y}u; uint32_t _s = m68k_rd_mem(c->bus, c->a[{ea_reg}], {bits}); "
                    f"c->a[{reg}] -= {st_x}u; uint32_t _d = m68k_rd_mem(c->bus, c->a[{reg}], {bits}); "
                    f"uint32_t _r = m68k_sub(c, _d, _s, {bits}, 1, 1); "
                    f"m68k_wr_mem(c->bus, c->a[{reg}], _r, {bits}); }}"
                ]
                return mk(2, f"subx.{SIZE_SUFFIX[bits]} -(a{ea_reg}), -(a{reg})", "subx", stmts)
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_imm or ea.is_an or ea.is_dn:
                return unsup("bad SUB dst EA")
            stmts = _ea_rmw_wrap(
                ea, bits,
                lambda o: ([], f"m68k_sub(c, {o}, m68k_rd_d(c, {reg}, {bits}), {bits}, 0, 1)"),
            )
            return mk(2 + ea.ext_bytes, f"sub.{SIZE_SUFFIX[bits]} d{reg}, {ea.asm}", "sub", stmts)

    # =========================================================================
    # 9. Group 0xB: CMP, CMPA, CMPM, EOR
    # =========================================================================
    if hi == 0xB:
        reg = (op >> 9) & 7
        opm = (op >> 6) & 7
        if opm in (3, 7):  # CMPA.W / CMPA.L (always 32-bit compare, X unaffected)
            bits = 16 if opm == 3 else 32
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None:
                return unsup("bad CMPA EA")
            s_expr = "m68k_sext(_s, 16)" if bits == 16 else "_s"
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits) + [f"(void)m68k_sub(c, c->a[{reg}], {s_expr}, 32, 0, 0);"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"cmpa.{SIZE_SUFFIX[bits]} {ea.asm}, a{reg}", "cmpa", stmts)
        if opm in (0, 1, 2):  # CMP.<sz> <ea>, Dn
            bits = (8, 16, 32)[opm]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or (ea.is_an and bits == 8):
                return unsup("bad CMP EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits)
                + [f"(void)m68k_sub(c, m68k_rd_d(c, {reg}, {bits}), _s, {bits}, 0, 0);"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"cmp.{SIZE_SUFFIX[bits]} {ea.asm}, d{reg}", "cmp", stmts)
        if opm in (4, 5, 6):
            bits = (8, 16, 32)[opm - 4]
            if ea_mode == 1:  # CMPM.<sz> (Ay)+, (Ax)+
                st_y = _step_for_incdec(ea_reg, bits)
                st_x = _step_for_incdec(reg, bits)
                stmts = [
                    f"{{ uint32_t _s = m68k_rd_mem(c->bus, c->a[{ea_reg}], {bits}); c->a[{ea_reg}] += {st_y}u; "
                    f"uint32_t _d = m68k_rd_mem(c->bus, c->a[{reg}], {bits}); c->a[{reg}] += {st_x}u; "
                    f"(void)m68k_sub(c, _d, _s, {bits}, 0, 0); }}"
                ]
                return mk(2, f"cmpm.{SIZE_SUFFIX[bits]} (a{ea_reg})+, (a{reg})+", "cmpm", stmts)
            # EOR.<sz> Dn, <ea>
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad EOR EA")
            stmts = _ea_rmw_wrap(
                ea, bits,
                lambda o: ([f"uint32_t _r = {o} ^ m68k_rd_d(c, {reg}, {bits});",
                            f"m68k_set_nz(c, _r, {bits});"], "_r"),
            )
            return mk(2 + ea.ext_bytes, f"eor.{SIZE_SUFFIX[bits]} d{reg}, {ea.asm}", "eor", stmts)

    # =========================================================================
    # 10. Group 0xC: AND, MULU.W, MULS.W, EXG
    # =========================================================================
    if hi == 0xC:
        reg = (op >> 9) & 7
        opm = (op >> 6) & 7
        if opm == 3:  # MULU.W <ea>, Dn
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad MULU.W EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", 16)
                + [f"uint32_t _r = (c->d[{reg}] & 0xFFFFu) * (_s & 0xFFFFu);",
                   f"c->d[{reg}] = _r; m68k_set_nz(c, _r, 32);"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"mulu.w {ea.asm}, d{reg}", "mulu", stmts)
        if opm == 7:  # MULS.W <ea>, Dn
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
            if ea is None or ea.is_an:
                return unsup("bad MULS.W EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", 16)
                + [f"uint32_t _r = (uint32_t)((int32_t)(int16_t)(c->d[{reg}] & 0xFFFFu) * (int32_t)(int16_t)(_s & 0xFFFFu));",
                   f"c->d[{reg}] = _r; m68k_set_nz(c, _r, 32);"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"muls.w {ea.asm}, d{reg}", "muls", stmts)
        # EXG
        if (op & 0x01F8) == 0x0140:  # EXG Dx, Dy
            return mk(2, f"exg d{reg}, d{ea_reg}", "exg",
                      [f"{{ uint32_t _t = c->d[{reg}]; c->d[{reg}] = c->d[{ea_reg}]; c->d[{ea_reg}] = _t; }}"])
        if (op & 0x01F8) == 0x0148:  # EXG Ax, Ay
            return mk(2, f"exg a{reg}, a{ea_reg}", "exg",
                      [f"{{ uint32_t _t = c->a[{reg}]; c->a[{reg}] = c->a[{ea_reg}]; c->a[{ea_reg}] = _t; }}"])
        if (op & 0x01F8) == 0x0188:  # EXG Dx, Ay
            return mk(2, f"exg d{reg}, a{ea_reg}", "exg",
                      [f"{{ uint32_t _t = c->d[{reg}]; c->d[{reg}] = c->a[{ea_reg}]; c->a[{ea_reg}] = _t; }}"])
        if opm in (0, 1, 2):  # AND.<sz> <ea>, Dn
            bits = (8, 16, 32)[opm]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_an:
                return unsup("bad AND src EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits)
                + [f"uint32_t _r = m68k_rd_d(c, {reg}, {bits}) & _s;",
                   f"m68k_wr_d(c, {reg}, _r, {bits}); m68k_set_nz(c, _r, {bits});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"and.{SIZE_SUFFIX[bits]} {ea.asm}, d{reg}", "and", stmts)
        if opm in (4, 5, 6) and ea_mode >= 2:  # AND.<sz> Dn, <ea>
            bits = (8, 16, 32)[opm - 4]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_imm:
                return unsup("bad AND dst EA")
            stmts = _ea_rmw_wrap(
                ea, bits,
                lambda o: ([f"uint32_t _r = {o} & m68k_rd_d(c, {reg}, {bits});",
                            f"m68k_set_nz(c, _r, {bits});"], "_r"),
            )
            return mk(2 + ea.ext_bytes, f"and.{SIZE_SUFFIX[bits]} d{reg}, {ea.asm}", "and", stmts)
        return unsup("group 0xC")

    # =========================================================================
    # 11. Group 0xD: ADD, ADDA, ADDX
    # =========================================================================
    if hi == 0xD:
        reg = (op >> 9) & 7
        opm = (op >> 6) & 7
        if opm in (3, 7):  # ADDA.W / ADDA.L (no flags)
            bits = 16 if opm == 3 else 32
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None:
                return unsup("bad ADDA EA")
            s_expr = "m68k_sext(_s, 16)" if bits == 16 else "_s"
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits) + [f"c->a[{reg}] = (uint32_t)(c->a[{reg}] + {s_expr});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"adda.{SIZE_SUFFIX[bits]} {ea.asm}, a{reg}", "adda", stmts)
        if opm in (0, 1, 2):  # ADD.<sz> <ea>, Dn
            bits = (8, 16, 32)[opm]
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or (ea.is_an and bits == 8):
                return unsup("bad ADD src EA")
            stmts = ["{ " + " ".join(
                _ea_read_code(ea, "_s", bits)
                + [f"uint32_t _r = m68k_add(c, m68k_rd_d(c, {reg}, {bits}), _s, {bits}, 0);",
                   f"m68k_wr_d(c, {reg}, _r, {bits});"]
            ) + " }"]
            return mk(2 + ea.ext_bytes, f"add.{SIZE_SUFFIX[bits]} {ea.asm}, d{reg}", "add", stmts)
        if opm in (4, 5, 6):
            bits = (8, 16, 32)[opm - 4]
            if (op & 0x0030) == 0x0000:  # ADDX
                if (op & 0x0008) == 0:  # Dy, Dx
                    stmts = [
                        f"{{ uint32_t _r = m68k_add(c, m68k_rd_d(c, {reg}, {bits}), "
                        f"m68k_rd_d(c, {ea_reg}, {bits}), {bits}, 1); m68k_wr_d(c, {reg}, _r, {bits}); }}"
                    ]
                    return mk(2, f"addx.{SIZE_SUFFIX[bits]} d{ea_reg}, d{reg}", "addx", stmts)
                # -(Ay), -(Ax)
                st_y = _step_for_incdec(ea_reg, bits)
                st_x = _step_for_incdec(reg, bits)
                stmts = [
                    f"{{ c->a[{ea_reg}] -= {st_y}u; uint32_t _s = m68k_rd_mem(c->bus, c->a[{ea_reg}], {bits}); "
                    f"c->a[{reg}] -= {st_x}u; uint32_t _d = m68k_rd_mem(c->bus, c->a[{reg}], {bits}); "
                    f"uint32_t _r = m68k_add(c, _d, _s, {bits}, 1); "
                    f"m68k_wr_mem(c->bus, c->a[{reg}], _r, {bits}); }}"
                ]
                return mk(2, f"addx.{SIZE_SUFFIX[bits]} -(a{ea_reg}), -(a{reg})", "addx", stmts)
            ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, bits)
            if ea is None or ea.is_imm or ea.is_an or ea.is_dn:
                return unsup("bad ADD dst EA")
            stmts = _ea_rmw_wrap(
                ea, bits,
                lambda o: ([], f"m68k_add(c, {o}, m68k_rd_d(c, {reg}, {bits}), {bits}, 0)"),
            )
            return mk(2 + ea.ext_bytes, f"add.{SIZE_SUFFIX[bits]} d{reg}, {ea.asm}", "add", stmts)

    # =========================================================================
    # 12. Group 0xE: Shifts & Rotates (ASL/ASR/LSL/LSR/ROXL/ROXR/ROL/ROR)
    # =========================================================================
    if hi == 0xE:
        sz_bits = (op >> 6) & 3
        dr = (op >> 8) & 1  # 0=right, 1=left
        if sz_bits == 3:
            if (op & 0x0800) == 0:  # Memory shift/rotate by 1 (16-bit word)
                skind = (op >> 9) & 3
                ea = _decode_ea(drv, va + 2, ea_mode, ea_reg, 16)
                if ea is None or not ea.is_mem:
                    return unsup("bad mem shift EA")
                mn = (("asr", "asl"), ("lsr", "lsl"), ("roxr", "roxl"), ("ror", "rol"))[skind][dr]
                stmts = _ea_rmw_wrap(ea, 16, lambda o: ([], f"m68k_shift_op(c, {o}, 1u, 16, {skind}, {dr})"))
                return mk(2 + ea.ext_bytes, f"{mn}.w {ea.asm}", mn, stmts)
            # 68020+ Bitfield instructions: BFTST(0), BFEXTU(1), BFCHG(2), BFEXTS(3), BFCLR(4), BFFFO(5), BFSET(6), BFINS(7)
            btype = (op >> 8) & 7
            ext = _read_be16(drv, va + 2)
            if ext is None:
                return unsup("truncated 68020 bitfield ext")
            dreg = (ext >> 12) & 7
            do_reg = (ext >> 11) & 1
            off_f = (ext >> 6) & 31
            dw_reg = (ext >> 5) & 1
            wid_f = ext & 31
            ea = _decode_ea(drv, va + 4, ea_mode, ea_reg, 32)
            if ea is None or ea.is_an or ea.is_imm:
                return unsup("bad 68020 bitfield EA")
            off_e = f"(int32_t)c->d[{off_f & 7}]" if do_reg else f"{off_f}"
            wid_e = f"(c->d[{wid_f & 7}] & 31u)" if dw_reg else f"{32 if wid_f == 0 else wid_f}u"
            bname = ("bftst", "bfextu", "bfchg", "bfexts", "bfclr", "bfffo", "bfset", "bfins")[btype]
            if ea.is_dn:
                stmt = f"m68k_bf_op(c, 1, {ea_reg}u, {btype}, {dreg}, {off_e}, {wid_e});"
            else:
                stmt = f"m68k_bf_op(c, 0, {ea.addr_expr}, {btype}, {dreg}, {off_e}, {wid_e});"
            return mk(4 + ea.ext_bytes, f"{bname} {ea.asm}{{{off_f}:{wid_f}}}", bname, [stmt])
        # Register shift/rotate
        bits = (8, 16, 32)[sz_bits]
        ir = (op >> 5) & 1
        skind = (op >> 3) & 3
        cnt_field = (op >> 9) & 7
        mn = (("asr", "asl"), ("lsr", "lsl"), ("roxr", "roxl"), ("ror", "rol"))[skind][dr]
        if ir == 0:
            cnt = 8 if cnt_field == 0 else cnt_field
            cnt_expr = f"{cnt}u"
            cnt_asm = f"#{cnt}"
        else:
            cnt_expr = f"(c->d[{cnt_field}] & 63u)"
            cnt_asm = f"d{cnt_field}"
        stmts = [
            f"{{ uint32_t _r = m68k_shift_op(c, m68k_rd_d(c, {ea_reg}, {bits}), "
            f"{cnt_expr}, {bits}, {skind}, {dr}); m68k_wr_d(c, {ea_reg}, _r, {bits}); }}"
        ]
        return mk(2, f"{mn}.{SIZE_SUFFIX[bits]} {cnt_asm}, d{ea_reg}", mn, stmts)

    return unsup(f"opcode group 0x{hi:x}")


def discover_m68k_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Iterable[int]] = None,
) -> Tuple[Dict[int, DecodedM68k], List[int]]:
    """Fixed-point recursive descent basic-block discovery for Motorola 68000-68040."""
    md = _make_cs_m68k()
    insns: Dict[int, DecodedM68k] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        if (va & 1) == 0 and drv.is_code_va(va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    def _discover_pc_switch_tables() -> Tuple[Set[int], List[Tuple[int, int]]]:
        """Find GCC m68k PC-relative 16-bit switch tables right after `jmp d8(pc, dN.w)`."""
        found_targets: Set[int] = set()
        jt_ranges: List[Tuple[int, int]] = []
        for va, ins in list(insns.items()):
            # Match `jmp d8(pc, dN.w)` (opcode 0x4EFB, brief ext word: bit8=0, wl=0, d8 == 2 -> table at va+4)
            if ins.opcode == 0x4EFB and ins.size == 4:
                ext = _read_be16(drv, va + 2)
                if ext is not None and (ext & 0x0900) == 0 and _sext(ext & 0xFF, 8) == 2:
                    tbase = va + 4
                    # Scan preceding instructions in this block for a switch bound `cmpi.{b,w,l} #N, dX` or `cmp`
                    max_entries = 256
                    for back in range(2, 24, 2):
                        pva = va - back
                        pins = insns.get(pva)
                        if pins is not None and pins.kind == "cmpi" and pins.size >= 4:
                            # cmpi.b/w/l #imm, dX -> bound is imm + 1
                            pop = pins.opcode
                            szb = (pop >> 6) & 3
                            if szb == 0:
                                imm_v = (_read_be16(drv, pva + 2) or 0) & 0xFF
                            elif szb == 1:
                                imm_v = _read_be16(drv, pva + 2) or 0
                            else:
                                imm_v = _read_be32(drv, pva + 2) or 0
                            if 1 <= imm_v < 256:
                                max_entries = imm_v + 1
                            break
                    # Collect signed 16-bit entries starting at tbase; stop at earliest positive case target
                    min_pos_tgt = 0xFFFFFFFF
                    entries: List[int] = []
                    for idx in range(max_entries):
                        eva = tbase + idx * 2
                        if eva >= min_pos_tgt or (idx > 0 and eva in leaders):
                            break
                        w = _read_be16(drv, eva)
                        if w is None:
                            break
                        off = _sext(w, 16)
                        tgt = (tbase + off) & 0xFFFFFFFF
                        if (tgt & 1) != 0 or not drv.is_code_va(tgt) or tgt == tbase:
                            break
                        if tgt > tbase and tgt < min_pos_tgt:
                            min_pos_tgt = tgt
                        entries.append(tgt)
                    if len(entries) >= 2:
                        tend = tbase + len(entries) * 2
                        jt_ranges.append((tbase, tend))
                        for t in entries:
                            if not (tbase <= t < tend):
                                found_targets.add(t)
        return found_targets, jt_ranges

    # Pass 1: discover from entry + exports + extra_roots FIRST (before reloc_targets which can point to switch tables)
    add_seed(drv.entry_va)
    for exp_va in drv.exports.values():
        add_seed(exp_va)
    if extra_roots:
        for r in extra_roots:
            add_seed(int(r))

    dummy_leaders: Set[int] = set()
    jt_ranges_all: List[Tuple[int, int]] = []

    def _in_jt(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in jt_ranges_all)

    def _drain() -> None:
        while queue:
            va = queue.pop()
            if _in_jt(va):
                continue
            while va not in insns and (va & 1) == 0 and drv.is_code_va(va) and not _in_jt(va):
                ins = _decode_one_m68k(drv, va, "_tmp", dummy_leaders, md=md)
                if ins is None:
                    break
                insns[va] = ins
                for tgt in ins.branch_targets:
                    if not _in_jt(tgt):
                        add_seed(tgt)
                if ins.terminates:
                    break
                va = (va + ins.size) & 0xFFFFFFFF

    _drain()
    # Discover PC-relative switch tables & exclude their table bytes before seeding reloc_targets
    for _round in range(6):
        st_tgts, jt_ranges = _discover_pc_switch_tables()
        changed = False
        for lo, hi in jt_ranges:
            if (lo, hi) not in jt_ranges_all:
                jt_ranges_all.append((lo, hi))
                changed = True
        for t in st_tgts:
            if not _in_jt(t) and t not in leaders:
                add_seed(t)
                changed = True
        if _round == 0:
            for rt in drv.reloc_targets:
                if not _in_jt(rt) and rt not in leaders:
                    add_seed(rt)
                    changed = True
        if not changed:
            break
        _drain()

    # Purge any accidentally decoded bytes inside discovered switch-table ranges
    if jt_ranges_all:
        for va in [v for v in insns if _in_jt(v)]:
            del insns[va]
        leaders = {v for v in leaders if not _in_jt(v)}

    sorted_leaders = sorted(v for v in leaders if v in insns)
    return insns, sorted_leaders


def lift_m68k_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a Motorola 68000-68040 (`arch="m68k"`) driver into portable C."""
    if drv.arch != "m68k":
        raise ValueError(f"lift_m68k_driver requires arch='m68k', got {drv.arch!r}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "m68k_" + pfx

    discovered, sorted_leaders = discover_m68k_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)
    md = _make_cs_m68k()

    # Re-decode each basic block with final `pfx` and `leader_set` so direct tail-calls bind cleanly
    blocks: Dict[int, List[DecodedM68k]] = {}
    total_insns = 0
    unsupported: List[str] = []

    for l_va in sorted_leaders:
        blk: List[DecodedM68k] = []
        va = l_va
        while va in discovered:
            if va != l_va and va in leader_set:
                break
            ins = _decode_one_m68k(drv, va, pfx, leader_set, md=md)
            if ins is None:
                break
            if ins.is_unsupported:
                if strict:
                    raise UnsupportedInstructionError(ins.unsupported_reason)
                unsupported.append(ins.unsupported_reason)
            blk.append(ins)
            total_insns += 1
            if ins.terminates:
                break
            va = (va + ins.size) & 0xFFFFFFFF
        blocks[l_va] = blk

    up = pfx.upper()
    out: List[str] = []
    out.append("#define JANUS_NEED_M68K_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append(_M68K_LIFTER_HELPERS)
    out.append("")
    out.append(f"/* JANUS-AOT Lifted Motorola 68000-68040 Driver: {drv.name} */")
    out.append(
        f"/* Format: {drv.fmt} | Arch: {drv.arch} | DRVR: {drv.ddb_name or '-'} "
        f"| Input SHA-256: {drv.sha256} */"
    )
    out.append(
        f"/* ImageBase: 0x{drv.image_base:08x} | EntryVA: 0x{drv.entry_va:08x} "
        f"| Blocks: {len(sorted_leaders)} | Insns: {total_insns} */"
    )
    out.append("")
    out.append(f"#define {up}_IMAGE_BASE   0x{drv.image_base:08x}u")
    out.append(f"#define {up}_IMAGE_SIZE   0x{len(drv.image):08x}u")
    out.append(f"#define {up}_ENTRY_VA     0x{drv.entry_va:08x}u")
    out.append(f"#define {up}_IMPORT_COUNT {len(drv.imports)}u")
    out.append(f"#define {up}_BLOCK_COUNT  {len(sorted_leaders)}u")
    for ename, eva in sorted(drv.exports.items()):
        san = "".join(ch if ch.isalnum() else "_" for ch in ename).upper()
        if san and not san[0].isdigit():
            out.append(f"#define {up}_EXPORT_{san} 0x{eva:08x}u")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{")
        if drv.image:
            for i in range(0, len(drv.image), 16):
                chunk = drv.image[i : i + 16]
                out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        else:
            out.append("    0x00,")
        out.append("};")
        out.append("")

    out.append(f"static const char *const {pfx}_imports[{len(drv.imports) + 1}] = {{")
    for ie in drv.imports:
        esc = ie.full_name.replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'    "{esc}",')
    out.append("    (const char *)0,")
    out.append("};")
    out.append("")

    # Forward declarations
    out.append(f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_m68k_cpu_t *c, uint32_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_m68k_cpu_t *c);")
    out.append("")

    # Basic block functions
    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_m68k_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            hb = ins.raw.hex(" ")
            out.append(f"    /* {ins.va:08x}: {hb} | {ins.disasm} */")
            if ins.is_unsupported:
                out.append(f"    /* UNSUPPORTED: {ins.unsupported_reason} */")
                out.append(f"    c->pc = 0x{ins.va:08x}u; c->halted = 1; return;")
                terminated = True
                break
            for st in ins.stmts:
                out.append(f"    {st}")
            if ins.terminates:
                terminated = True
                break
        if not terminated and blk:
            last = blk[-1]
            fall_va = (last.va + last.size) & 0xFFFFFFFF
            out.append(f"    {_tail_target(pfx, fall_va, leader_set)}")
        out.append("}")
        out.append("")

    # 1-arg MUSTTAIL PC dispatcher (fail-closed on unknown target)
    out.append(f"static void {pfx}_dispatch_pc(janus_m68k_cpu_t *c) {{")
    out.append("    if (c->halted) return;")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) return;")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        uint32_t idx = target & 0x00FFFFFFu;")
    if drv.imports:
        out.append(f"        const char *iname = (idx < {up}_IMPORT_COUNT) ? {pfx}_imports[idx] : (const char *)0;")
    else:
        out.append(f"        const char *iname = {pfx}_imports[0];")
    out.append("        if (c->on_import) c->on_import(c, idx, iname);")
    out.append("        c->pc = m68k_pop32(c);")
    out.append(f"        JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for l_va in sorted_leaders:
        out.append(f"        case 0x{l_va:08x}u: JANUS_MUSTTAIL return {pfx}_bb_{l_va:08x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_dispatch(janus_m68k_cpu_t *c, uint32_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_m68k_cpu_t *c, uint32_t entry_va) {{")
    out.append("    m68k_push32(c, JANUS_RET_SENTINEL);")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="m68k",
        entry_va=drv.entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    res.fmt = drv.fmt  # type: ignore[attr-defined]
    res.blocks_lifted = len(sorted_leaders)  # type: ignore[attr-defined]
    res.insns_lifted = total_insns  # type: ignore[attr-defined]
    res.unsupported_insns = list(unsupported)  # type: ignore[attr-defined]
    res.unsupported_count = len(unsupported)  # type: ignore[attr-defined]
    res.image_base = drv.image_base  # type: ignore[attr-defined]
    res.image_size = len(drv.image)  # type: ignore[attr-defined]
    return res


# ============================================================================
# Clean-Room Classic Mac OS System 7 Motorola 68k NuBus DP8390 `DRVR` Builder
# ============================================================================

class _Asm68k:
    """Minimal deterministic pure-Python Motorola 68000 big-endian assembler."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, int, str, str]] = []  # (patch_off, pc_base_off, label, kind)

    def pos(self) -> int:
        return len(self.buf)

    def align2(self) -> None:
        if len(self.buf) & 1:
            self.buf.append(0)

    def label(self, name: str) -> None:
        self.align2()
        self.labels[name] = len(self.buf)

    def w16(self, val: int) -> int:
        off = len(self.buf)
        self.buf.extend(struct.pack(">H", val & 0xFFFF))
        return off

    def emit_bytes(self, data: bytes) -> int:
        off = len(self.buf)
        self.buf.extend(data)
        return off

    def move_b_imm_a0_disp(self, imm8: int, disp16: int) -> None:
        """Emit `move.b #imm8, (a0)` (if disp16==0) or `move.b #imm8, disp16(a0)`."""
        if disp16 == 0:
            # MOVE.B #imm, (a0): 0001 000 010 111 100 = 0x10BC, imm16
            self.w16(0x10BC)
            self.w16(imm8 & 0xFF)
        else:
            # MOVE.B #imm, d16(a0): 0001 000 101 111 100 = 0x117C, imm16, d16
            self.w16(0x117C)
            self.w16(imm8 & 0xFF)
            self.w16(disp16 & 0xFFFF)

    def moveq(self, imm8: int, dreg: int) -> None:
        self.w16(0x7000 | ((dreg & 7) << 9) | (imm8 & 0xFF))

    def move_w_imm_d(self, imm16: int, dreg: int) -> None:
        # MOVE.W #imm16, Dn: 0011 rrr 000 111 100
        self.w16(0x303C | ((dreg & 7) << 9))
        self.w16(imm16 & 0xFFFF)

    def lea_pc(self, target: str, areg: int) -> None:
        # LEA d16(PC), An: 0100 rrr 111 111 010
        self.w16(0x41FA | ((areg & 7) << 9))
        patch_off = len(self.buf)
        self.w16(0)
        self.fixups.append((patch_off, patch_off, target, "rel16"))

    def lea_disp_an(self, disp16: int, src_a: int, dst_a: int) -> None:
        # LEA d16(Am), An: 0100 nnn 111 101 mmm
        self.w16(0x41E8 | ((dst_a & 7) << 9) | (src_a & 7))
        self.w16(disp16 & 0xFFFF)

    def bcc_s(self, cc: int, target: str) -> None:
        # Bcc.S target: 0110 cccc disp8 (relative to opcode_off + 2)
        op_off = len(self.buf)
        self.w16(0x6000 | ((cc & 0xF) << 8))
        self.fixups.append((op_off + 1, op_off + 2, target, "rel8"))

    def dbra(self, dreg: int, target: str) -> None:
        # DBRA Dn, target: 0101 0001 1100 1rrr, d16 (relative to disp_off)
        self.w16(0x51C8 | (dreg & 7))
        patch_off = len(self.buf)
        self.w16(0)
        self.fixups.append((patch_off, patch_off, target, "rel16"))

    def finalize(self) -> bytes:
        for patch_off, pc_base, target, kind in self.fixups:
            delta = self.labels[target] - pc_base
            if kind == "rel8":
                if not (-128 <= delta <= 127) or delta == 0:
                    raise ValueError(f"rel8 displacement invalid for {target}: {delta}")
                self.buf[patch_off] = delta & 0xFF
            elif kind == "rel16":
                if not (-32768 <= delta <= 32767):
                    raise ValueError(f"rel16 displacement out of range for {target}: {delta}")
                struct.pack_into(">h", self.buf, patch_off, delta)
        return bytes(self.buf)


def build_system7_68k_ne2000_drvr() -> bytes:
    """Build a deterministic Classic Mac OS System 7 Motorola 68k NuBus DP8390 `DRVR`.

    Layout:
      - 18-byte `DRVR` header (`drvrFlags=0x4F00`, `drvrOpen`, `drvrPrime`,
        `drvrControl`, `drvrStatus`, `drvrClose`)
      - Pascal driver name `".ENetDP8390"` (len=11) padded to even boundary (`0x20`)
      - Real big-endian Motorola 68000 machine code:
          * `drvrOpen`: programs NuBus DP8390 MMIO registers at `(A0)`
            (`CR=0x21`, `DCR=0x48`, `PSTART=0x46`, `PSTOP=0x80`, `BNRY=0x46`,
            `ISR=0xFF`, `CR=0x22`, `TCR=0x00`, `RCR=0x04`), invokes Classic Mac OS
            A-Line trap `0xA029` (`_HLock`), and returns `D0 = 0` (`noErr`).
          * `drvrPrime`: loads the embedded 60-byte Ethernet/ARP frame
            (containing `JANUS-SYS7-68K-DRVR!!`) via PC-relative `lea`, streams
            all 60 bytes to DP8390 Remote DMA port `base+0x10` via a real 68k
            `dbra` loop, triggers TX (`TPSR=0x40`, `TBCR0=60`, `CR=0x26`), polls
            `ISR` for `PTX` (`0x02`), and returns `D0 = 60`.
          * `drvrControl` / `drvrStatus` / `drvrClose`: clean System 7 stubs.
      - Embedded 60-byte Ethernet/ARP frame in the `DRVR` data tail.
    """
    a = _Asm68k()

    # Reserve 18-byte DRVR header + Pascal name ".ENetDP8390" + alignment to 0x20
    pname = b".ENetDP8390"
    a.emit_bytes(b"\x00" * 18)
    a.emit_bytes(bytes([len(pname)]) + pname)
    a.align2()
    while a.pos() < 0x20:
        a.w16(0)

    # ------------------------------------------------------------------
    # drvrOpen(A0 = NuBus DP8390 MMIO base) -> D0 = 0 (noErr)
    # ------------------------------------------------------------------
    a.label("drvrOpen")
    a.move_b_imm_a0_disp(0x21, 0x00)   # CR     = 0x21 (Page 0, Abort DMA, STOP)
    a.move_b_imm_a0_disp(0x48, 0x0E)   # DCR    = 0x48 (8-bit DMA, normal, 8B FIFO)
    a.move_b_imm_a0_disp(0x00, 0x0A)   # RBCR0  = 0x00
    a.move_b_imm_a0_disp(0x00, 0x0B)   # RBCR1  = 0x00
    a.move_b_imm_a0_disp(0x46, 0x01)   # PSTART = 0x46
    a.move_b_imm_a0_disp(0x80, 0x02)   # PSTOP  = 0x80
    a.move_b_imm_a0_disp(0x46, 0x03)   # BNRY   = 0x46
    a.move_b_imm_a0_disp(0xFF, 0x07)   # ISR    = 0xFF (Clear all interrupts)
    a.move_b_imm_a0_disp(0x00, 0x0F)   # IMR    = 0x00 (Polled mode)
    a.move_b_imm_a0_disp(0x22, 0x00)   # CR     = 0x22 (Page 0, Abort DMA, START)
    a.move_b_imm_a0_disp(0x00, 0x0D)   # TCR    = 0x00 (Normal TX)
    a.move_b_imm_a0_disp(0x04, 0x0C)   # RCR    = 0x04 (Accept broadcast)
    a.moveq(0, 0)                      # moveq #0, d0 (noErr)
    a.w16(0xA029)                      # _HLock (Classic Mac OS A-Line OS trap)
    a.w16(0x4E75)                      # rts

    # ------------------------------------------------------------------
    # drvrPrime(A0 = NuBus DP8390 MMIO base) -> D0 = 60 (bytes transmitted)
    # ------------------------------------------------------------------
    a.label("drvrPrime")
    # Save D1, D2, A1, A2 via MOVEM.L d1-d2/a1-a2, -(a7)
    # Predecrement mask: bit5=A2, bit6=A1, bit13=D2, bit14=D1 -> 0x6060
    a.w16(0x48E7)
    a.w16(0x6060)

    a.lea_pc("arp_frame", 1)           # lea arp_frame(pc), a1
    a.lea_disp_an(0x10, 0, 2)          # lea $10(a0), a2 (DP8390 Remote DMA Data Port)

    # Program Remote DMA Write of 60 bytes to SRAM 0x4000
    a.move_b_imm_a0_disp(0x40, 0x07)   # ISR    = 0x40 (Clear RDC)
    a.move_b_imm_a0_disp(60, 0x0A)     # RBCR0  = 60
    a.move_b_imm_a0_disp(0x00, 0x0B)   # RBCR1  = 0
    a.move_b_imm_a0_disp(0x00, 0x08)   # RSAR0  = 0x00
    a.move_b_imm_a0_disp(0x40, 0x09)   # RSAR1  = 0x40
    a.move_b_imm_a0_disp(0x12, 0x00)   # CR     = 0x12 (Page 0, Remote Write, START)

    # Stream all 60 bytes from (a1)+ into (a2) via real 68k DBRA loop
    a.moveq(59, 1)                     # moveq #59, d1 (60 iterations)
    a.label("dma_loop")
    a.w16(0x1499)                      # move.b (a1)+, (a2)
    a.dbra(1, "dma_loop")              # dbra d1, dma_loop

    # Trigger DP8390 Transmit from page 0x40
    a.move_b_imm_a0_disp(0x40, 0x04)   # TPSR   = 0x40
    a.move_b_imm_a0_disp(60, 0x05)     # TBCR0  = 60
    a.move_b_imm_a0_disp(0x00, 0x06)   # TBCR1  = 0
    a.move_b_imm_a0_disp(0x26, 0x00)   # CR     = 0x26 (Page 0, Abort DMA, TXP, START)

    # Poll ISR ($07(a0)) for PTX (bit 1 = 0x02), rejecting 0xFF floating bus
    a.move_w_imm_d(0x0100, 2)          # move.w #$100, d2 (bounded poll count)
    a.label("poll_ptx")
    a.w16(0x1028)                      # move.b $07(a0), d0
    a.w16(0x0007)
    a.w16(0x0C00)                      # cmpi.b #$ff, d0
    a.w16(0x00FF)
    a.bcc_s(7, "tx_fail")              # beq.s tx_fail (absent NuBus NIC)
    a.w16(0x0800)                      # btst #1, d0 (ISR.PTX = 0x02)
    a.w16(0x0001)
    a.bcc_s(6, "tx_ok")                # bne.s tx_ok
    a.dbra(2, "poll_ptx")              # dbra d2, poll_ptx

    a.label("tx_fail")
    a.moveq(0, 0)                      # moveq #0, d0
    # Restore D1, D2, A1, A2 via MOVEM.L (a7)+, d1-d2/a1-a2 (normal mask 0x0606)
    a.w16(0x4CDF)
    a.w16(0x0606)
    a.w16(0x4E75)                      # rts

    a.label("tx_ok")
    a.move_b_imm_a0_disp(0x02, 0x07)   # ISR    = 0x02 (ACK PTX)
    a.moveq(60, 0)                     # moveq #60, d0
    a.w16(0x4CDF)                      # movem.l (a7)+, d1-d2/a1-a2
    a.w16(0x0606)
    a.w16(0x4E75)                      # rts

    # ------------------------------------------------------------------
    # drvrControl / drvrStatus / drvrClose
    # ------------------------------------------------------------------
    a.label("drvrControl")
    a.moveq(0, 0)
    a.w16(0x4E75)

    a.label("drvrStatus")
    a.moveq(0, 0)
    a.w16(0x4E75)

    a.label("drvrClose")
    a.move_b_imm_a0_disp(0x21, 0x00)   # CR = 0x21 (STOP NIC)
    a.moveq(0, 0)
    a.w16(0x4E75)

    # ------------------------------------------------------------------
    # Embedded 60-byte Ethernet/ARP frame in DRVR data tail
    # ------------------------------------------------------------------
    a.label("arp_frame")
    mac = bytes([0x08, 0x00, 0x07, 0x68, 0x00, 0x07])  # Apple NuBus OUI 08:00:07
    arp_frame = bytearray()
    arp_frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # Dest MAC: broadcast
    arp_frame.extend(mac)                                          # Src MAC
    arp_frame.extend(struct.pack(">H", 0x0806))                    # EtherType: ARP
    arp_frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # Eth/IPv4/6/4/Request
    arp_frame.extend(mac)                                          # Sender MAC
    arp_frame.extend(bytes([10, 0, 2, 15]))                        # Sender IP: 10.0.2.15
    arp_frame.extend(b"\x00" * 6)                                  # Target MAC
    arp_frame.extend(b"JANUS-SYS7-68K-DRVR!!\x00")                 # 22-byte sentinel -> 60 bytes total
    assert len(arp_frame) == 60
    a.emit_bytes(bytes(arp_frame))
    a.align2()

    # Patch the 18-byte Classic Mac OS DRVR header
    raw = bytearray(a.finalize())
    struct.pack_into(
        ">HHHH5H",
        raw,
        0,
        0x4F00,                        # drvrFlags (dNeedLock|dStat|dCtl|dWrit|dRead)
        0x0000,                        # drvrDelay
        0x0000,                        # drvrEMask
        0x0000,                        # drvrMenu
        a.labels["drvrOpen"],          # drvrOpen
        a.labels["drvrPrime"],         # drvrPrime
        a.labels["drvrControl"],       # drvrControl
        a.labels["drvrStatus"],        # drvrStatus
        a.labels["drvrClose"],         # drvrClose
    )
    return bytes(raw)
