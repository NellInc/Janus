"""Clean-room x86-32 Ring-0 Basic-Block-to-C Lifter for JANUS-AOT.

Lifts PE32 (i386) NT kernel drivers and Win95/98 LE VxD / IOS .PDR binaries
into portable, inspectable C with:
  - Fixed-point recursive descent + PE .reloc / LE fixup + switch-table discovery
  - One C function per basic block with JANUS_MUSTTAIL tail calls
  - Original guest address, bytes, and disassembly in comments beside every lifted op
  - Exact x86-32 EFLAGS (CF, PF, AF, ZF, SF, OF, DF)
  - Ring-0 port I/O (in/out/ins*/outs*), cli/sti, lock, and INT 20h VMM dispatch
  - Fail-closed lifting (unsupported opcodes error explicitly with address + bytes)
  - Fail-closed runtime indirect dispatch (unknown targets trap safely)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
import struct

try:
    import capstone
    from capstone import x86_const as X
except ImportError:  # pragma: no cover - pure-Python / Pyodide mode before capstone-js loads
    capstone = None  # type: ignore[assignment]
    X = None  # type: ignore[assignment]

from .formats import LoadedDriver, VmmCallSite
from .runtime_h import RUNTIME_HEADER


REG32_MAP: Dict[int, int] = {}
REG16_MAP: Dict[int, int] = {}
REG8L_MAP: Dict[int, int] = {}
REG8H_MAP: Dict[int, int] = {}
SEG_REGS: Set[int] = set()
XMM32_REG_MAP: Dict[int, int] = {}


def _ensure_x86_capstone() -> None:
    """Bind capstone / x86_const and populate register maps (supports lazy Pyodide capstone-js shim)."""
    global capstone, X
    if capstone is None or X is None:
        import capstone as _cs
        from capstone import x86_const as _xc
        capstone = _cs
        X = _xc
    if not REG32_MAP:
        REG32_MAP.update({
            X.X86_REG_EAX: 0, X.X86_REG_ECX: 1, X.X86_REG_EDX: 2, X.X86_REG_EBX: 3,
            X.X86_REG_ESP: 4, X.X86_REG_EBP: 5, X.X86_REG_ESI: 6, X.X86_REG_EDI: 7,
        })
        REG16_MAP.update({
            X.X86_REG_AX: 0, X.X86_REG_CX: 1, X.X86_REG_DX: 2, X.X86_REG_BX: 3,
            X.X86_REG_SP: 4, X.X86_REG_BP: 5, X.X86_REG_SI: 6, X.X86_REG_DI: 7,
        })
        REG8L_MAP.update({
            X.X86_REG_AL: 0, X.X86_REG_CL: 1, X.X86_REG_DL: 2, X.X86_REG_BL: 3,
        })
        REG8H_MAP.update({
            X.X86_REG_AH: 0, X.X86_REG_CH: 1, X.X86_REG_DH: 2, X.X86_REG_BH: 3,
        })
        SEG_REGS.update({
            X.X86_REG_CS, X.X86_REG_DS, X.X86_REG_ES, X.X86_REG_FS, X.X86_REG_GS, X.X86_REG_SS,
        })
        XMM32_REG_MAP.update({
            getattr(X, f"X86_REG_XMM{i}"): i for i in range(8) if hasattr(X, f"X86_REG_XMM{i}")
        })


if capstone is not None:
    _ensure_x86_capstone()

_X86_SSE_HELPERS = r'''#ifndef JANUS_X86_SSE_HELPERS_DEFINED
#define JANUS_X86_SSE_HELPERS_DEFINED 1
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_X86_UNUSED __attribute__((unused))
#else
#define JANUS_X86_UNUSED
#endif
#define janus_x86_xmm_lo (c->fp_xmm_lo)
#define janus_x86_xmm_hi (c->fp_xmm_hi)
#define janus_x86_fpu_st (c->fp_fpu_st)
#define janus_x86_fpu_top (c->fp_fpu_top)
#define janus_x86_fpu_cw (c->fp_fpu_cw)
#define janus_x86_fpu_sw (c->fp_fpu_sw)

/* CVT uses default nearest-even; CVTT truncates. No out-of-range C casts. */
static JANUS_X86_UNUSED uint64_t x86_cvt_int(janus_x86_cpu_t *c, double v, int bits, int truncate) {
    const double bound = bits == 64 ? 0x1p63 : 0x1p31;
    if (v >= -0x1p63 && v < 0x1p63) {
        int64_t n = (int64_t)v;
        double rem = v - (double)n;
        if (!truncate && (rem > 0.5 || (rem == 0.5 && (n & 1)))) ++n;
        if (!truncate && (rem < -0.5 || (rem == -0.5 && (n & 1)))) --n;
        if ((double)n >= -bound && (double)n < bound) {
            if (rem != 0.0) c->mxcsr_flags |= 32u;
            return (uint64_t)n;
        }
    }
    c->mxcsr_flags |= 1u;
    return 1ull << (bits - 1);
}
#define x86_fpu_push(...) x86_fpu_push_ctx(c, __VA_ARGS__)
static JANUS_X86_UNUSED void x86_fpu_push_ctx(janus_x86_cpu_t *c, double v) {
    janus_x86_fpu_top = (janus_x86_fpu_top - 1) & 7;
    janus_x86_fpu_st[janus_x86_fpu_top] = v;
}
#define x86_fpu_pop() x86_fpu_pop_ctx(c)
static JANUS_X86_UNUSED double x86_fpu_pop_ctx(janus_x86_cpu_t *c) {
    double v = janus_x86_fpu_st[janus_x86_fpu_top];
    janus_x86_fpu_top = (janus_x86_fpu_top + 1) & 7;
    return v;
}
#define x86_fpu_reg(...) x86_fpu_reg_ctx(c, __VA_ARGS__)
static JANUS_X86_UNUSED double *x86_fpu_reg_ctx(janus_x86_cpu_t *c, int i) {
    return &janus_x86_fpu_st[(janus_x86_fpu_top + (i & 7)) & 7];
}
static JANUS_X86_UNUSED double x86_read_f80(janus_bus_t *bus, uint32_t ea) {
    uint64_t mant = (uint64_t)janus_mem_r32(bus, ea) | ((uint64_t)janus_mem_r32(bus, ea + 4u) << 32);
    uint16_t se = janus_mem_r16(bus, ea + 8u);
    int sign = (se >> 15) & 1;
    int exp = (int)(se & 0x7FFFu);
    if (exp == 0 && mant == 0ull) return sign ? -0.0 : 0.0;
    if (exp == 0x7FFF) return sign ? -1e308 : 1e308;
    double val = (double)mant / 9223372036854775808.0;
    int e2 = exp - 16383;
    while (e2 > 0) { val *= 2.0; e2--; }
    while (e2 < 0) { val *= 0.5; e2++; }
    return sign ? -val : val;
}
static JANUS_X86_UNUSED void x86_write_f80(janus_bus_t *bus, uint32_t ea, double v) {
    int sign = (v < 0.0);
    double av = sign ? -v : v;
    if (av == 0.0) {
        janus_mem_w32(bus, ea, 0u);
        janus_mem_w32(bus, ea + 4u, 0u);
        janus_mem_w16(bus, ea + 8u, (uint16_t)(sign << 15));
        return;
    }
    int exp = 16383;
    while (av >= 2.0) { av *= 0.5; exp++; }
    while (av < 1.0 && exp > 0) { av *= 2.0; exp--; }
    uint64_t mant = (uint64_t)(av * 9223372036854775808.0);
    janus_mem_w32(bus, ea, (uint32_t)mant);
    janus_mem_w32(bus, ea + 4u, (uint32_t)(mant >> 32));
    janus_mem_w16(bus, ea + 8u, (uint16_t)((sign << 15) | (exp & 0x7FFF)));
}
static JANUS_X86_UNUSED float x86_u32_f32(uint32_t u) { union { float f; uint32_t u; } _v; _v.u = u; return _v.f; }
static JANUS_X86_UNUSED uint32_t x86_f32_u32(float f) { union { float f; uint32_t u; } _v; _v.f = f; return _v.u; }
static JANUS_X86_UNUSED double x86_u64_f64(uint64_t u) { union { double d; uint64_t u; } _v; _v.u = u; return _v.d; }
static JANUS_X86_UNUSED uint64_t x86_f64_u64(double d) { union { double d; uint64_t u; } _v; _v.d = d; return _v.u; }
static JANUS_X86_UNUSED uint64_t x86_mem_r64(janus_bus_t *bus, uint32_t ea) {
    return (uint64_t)janus_mem_r32(bus, ea) | ((uint64_t)janus_mem_r32(bus, ea + 4u) << 32);
}
static JANUS_X86_UNUSED void x86_mem_w64(janus_bus_t *bus, uint32_t ea, uint64_t v) {
    janus_mem_w32(bus, ea, (uint32_t)v);
    janus_mem_w32(bus, ea + 4u, (uint32_t)(v >> 32));
}
static JANUS_X86_UNUSED float x86_sqrt_f32(float x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrtf(x);
#else
    if (x <= 0.0f) return 0.0f; float g = x; for (int i = 0; i < 16; ++i) g = 0.5f * (g + x / g); return g;
#endif
}
static JANUS_X86_UNUSED double x86_sqrt_f64(double x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrt(x);
#else
    if (x <= 0.0) return 0.0; double g = x; for (int i = 0; i < 24; ++i) g = 0.5 * (g + x / g); return g;
#endif
}
static JANUS_X86_UNUSED void x86_ucomi_flags(janus_x86_cpu_t *c, double a, double b) {
    c->eflags &= ~(uint32_t)(X86_ZF | X86_PF | X86_CF | X86_OF | X86_SF | X86_AF);
    if (a != a || b != b) {
        c->eflags |= (X86_ZF | X86_PF | X86_CF);
    } else if (a == b) {
        c->eflags |= X86_ZF;
    } else if (a < b) {
        c->eflags |= X86_CF;
    }
}
#define x86_xmm_r32(...) x86_xmm_r32_ctx(c, __VA_ARGS__)
static JANUS_X86_UNUSED uint32_t x86_xmm_r32_ctx(janus_x86_cpu_t *c, unsigned i, unsigned lane) {
    uint64_t w = (lane < 2u) ? janus_x86_xmm_lo[i & 7u] : janus_x86_xmm_hi[i & 7u];
    return (uint32_t)(w >> ((lane & 1u) * 32u));
}
#define x86_xmm_w32(...) x86_xmm_w32_ctx(c, __VA_ARGS__)
static JANUS_X86_UNUSED void x86_xmm_w32_ctx(janus_x86_cpu_t *c, unsigned i, unsigned lane, uint32_t v) {
    uint64_t *p = (lane < 2u) ? &janus_x86_xmm_lo[i & 7u] : &janus_x86_xmm_hi[i & 7u];
    unsigned sh = (lane & 1u) * 32u;
    *p = (*p & ~(0xFFFFFFFFull << sh)) | ((uint64_t)v << sh);
}
#endif /* JANUS_X86_SSE_HELPERS_DEFINED */
'''

JCC_MAP = {
    "jo":  "x86_cc_o(c)",
    "jno": "!x86_cc_o(c)",
    "jb":  "x86_cc_b(c)", "jc": "x86_cc_b(c)", "jnae": "x86_cc_b(c)",
    "jae": "!x86_cc_b(c)", "jnb": "!x86_cc_b(c)", "jnc": "!x86_cc_b(c)",
    "je":  "x86_cc_e(c)", "jz": "x86_cc_e(c)",
    "jne": "!x86_cc_e(c)", "jnz": "!x86_cc_e(c)",
    "jbe": "x86_cc_be(c)", "jna": "x86_cc_be(c)",
    "ja":  "!x86_cc_be(c)", "jnbe": "!x86_cc_be(c)",
    "js":  "x86_cc_s(c)",
    "jns": "!x86_cc_s(c)",
    "jp":  "x86_cc_p(c)", "jpe": "x86_cc_p(c)",
    "jnp": "!x86_cc_p(c)", "jpo": "!x86_cc_p(c)",
    "jl":  "x86_cc_l(c)", "jnge": "x86_cc_l(c)",
    "jge": "!x86_cc_l(c)", "jnl": "!x86_cc_l(c)",
    "jle": "x86_cc_le(c)", "jng": "x86_cc_le(c)",
    "jg":  "!x86_cc_le(c)", "jnle": "!x86_cc_le(c)",
}

SETCC_MAP = {("set" + k[1:]): v for k, v in JCC_MAP.items()}
CMOVCC_MAP = {("cmov" + k[1:]): v for k, v in JCC_MAP.items()}


class UnsupportedInstructionError(ValueError):
    """Raised fail-closed when an x86 instruction is not supported by the lifter."""


@dataclass
class DecodedInsn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs_insn: Optional[capstone.CsInsn] = None
    vmm_site: Optional[VmmCallSite] = None


@dataclass
class LiftResult:
    c_source: str
    prefix: str
    driver_name: str
    input_sha256: str
    arch: str
    entry_va: int
    block_count: int
    insn_count: int
    discovered_vas: List[int]
    import_names: List[str]
    vmm_services: List[int]
    unsupported: List[str] = field(default_factory=list)


def _strip_prefix_mn(mn: str) -> Tuple[str, str]:
    """Split rep/repe/repne/lock/bnd prefixes from mnemonic."""
    for p in ("lock ", "rep ", "repe ", "repz ", "repne ", "repnz ", "bnd "):
        if mn.startswith(p):
            return p.strip(), mn[len(p):]
    return "", mn


def _make_cs() -> capstone.Cs:
    _ensure_x86_capstone()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return md


def _disasm_one(md: capstone.Cs, driver: LoadedDriver, va: int) -> Optional[DecodedInsn]:
    if va in driver.vmm_calls:
        site = driver.vmm_calls[va]
        raw = driver.read_bytes(va, 6)
        kind = "VMMJmp" if site.is_jmp else "VMMCall"
        return DecodedInsn(
            address=va,
            size=6,
            raw=raw,
            mnemonic="int20_vmm",
            op_str=f"{kind}(0x{site.service_id:08x})",
            cs_insn=None,
            vmm_site=site,
        )
    if not driver.is_code_va(va):
        return None
    off = va - driver.image_base
    chunk = bytes(driver.image[off : min(off + 15, len(driver.image))])
    ins = next(md.disasm(chunk, va, 1), None)
    if ins is None:
        return None
    return DecodedInsn(
        address=ins.address,
        size=ins.size,
        raw=bytes(ins.bytes),
        mnemonic=ins.mnemonic,
        op_str=ins.op_str,
        cs_insn=ins,
    )


def _extract_jump_table(driver: LoadedDriver, ins: DecodedInsn) -> List[int]:
    """Recover switch jump table entries from `jmp dword ptr [reg*4 + disp]`."""
    cs = ins.cs_insn
    if cs is None or len(cs.operands) != 1:
        return []
    op = cs.operands[0]
    if op.type != X.X86_OP_MEM or op.size != 4:
        return []
    if op.mem.scale != 4 or op.mem.disp == 0:
        return []
    table_va = op.mem.disp & 0xFFFFFFFF
    if not driver.va_in_image(table_va):
        return []
    targets: List[int] = []
    for i in range(256):
        ent_va = table_va + i * 4
        if not driver.va_in_image(ent_va + 3):
            break
        val = driver.read_u32(ent_va)
        if not driver.is_code_va(val):
            break
        targets.append(val)
    return targets


def _candidate_decodes_cleanly(md: capstone.Cs, driver: LoadedDriver, start_va: int,
                               known_insns: Dict[int, DecodedInsn]) -> bool:
    """Validate a relocation-derived code start before admitting it to discovery."""
    if not driver.is_code_va(start_va):
        return False
    # Reject if it lands inside an already-decoded instruction
    for k_va, k_ins in known_insns.items():
        if k_va < start_va < k_va + k_ins.size:
            return False
    # Reject embedded UTF-16LE or printable ASCII strings in .text
    probe = driver.read_bytes(start_va, min(12, driver.image_base + len(driver.image) - start_va))
    if len(probe) >= 6:
        if probe[1] == 0 and probe[3] == 0 and probe[5] == 0 and all(0x20 <= probe[i] <= 0x7E for i in (0, 2, 4)):
            return False
        if all(0x20 <= b <= 0x7E for b in probe[:6]) and probe[:3] != b"\x55\x8b\xec":
            # Printable ASCII data/format string (e.g. "DMADetectionLevel", "%s STOR_PERF...")
            if all((0x20 <= b <= 0x7E or b == 0) for b in probe[:8]) and (
                probe[0] >= 0x41 or probe[0] in (0x20, 0x25, 0x28, 0x2D, 0x2F, 0x3C, 0x5B)
            ):
                return False
    va = start_va
    for _ in range(48):
        if va in known_insns:
            return True
        ins = _disasm_one(md, driver, va)
        if ins is None:
            return False
        pfx, base_mn = _strip_prefix_mn(ins.mnemonic)
        if base_mn in ("int3", "ud2", "hlt", "arpl", "aaa", "aas", "daa", "das",
                       "aam", "aad", "bound", "into", "salc", "lldt", "ltr",
                       "enter", "lds", "les", "ljmp", "lcall", "retf", "iretd",
                       "fild", "fist", "fistp", "fld", "fst", "fstp", "fadd", "fmul",
                       "fdiv", "fsub", "fidiv", "fimul", "fiadd", "fisub",
                       "in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd") or base_mn.startswith("f"):
            return False
        if base_mn in ("ret", "jmp") or (ins.vmm_site and ins.vmm_site.is_jmp):
            return True
        if base_mn in JCC_MAP or base_mn == "call":
            if ins.cs_insn and ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                tgt = ins.cs_insn.operands[0].imm & 0xFFFFFFFF
                if not driver.is_code_va(tgt):
                    return False
                if base_mn in JCC_MAP and tgt == va + ins.size:
                    return False  # UTF-16LE zero-offset jcc artifact
        va += ins.size
    return True


def discover_x86_blocks(
    driver: LoadedDriver,
    extra_seeds: Optional[List[int]] = None,
) -> Tuple[Dict[int, DecodedInsn], List[int]]:
    """Fixed-point recursive descent + reloc + jump-table basic-block discovery."""
    md = _make_cs()
    insns: Dict[int, DecodedInsn] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        if driver.is_code_va(va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    add_seed(driver.entry_va)
    if driver.control_proc_va is not None:
        add_seed(driver.control_proc_va)
    for exp_va in driver.exports.values():
        add_seed(exp_va)
    if extra_seeds:
        for s in extra_seeds:
            add_seed(s)

    def drain_queue() -> None:
        while queue:
            va = queue.pop()
            while va not in insns and driver.is_code_va(va):
                ins = _disasm_one(md, driver, va)
                if ins is None:
                    break
                insns[va] = ins
                next_va = va + ins.size
                pfx, base_mn = _strip_prefix_mn(ins.mnemonic)

                if ins.vmm_site is not None:
                    if ins.vmm_site.is_jmp:
                        break
                    va = next_va
                    continue

                if base_mn in ("ret", "retf", "int3", "ud2", "hlt"):
                    break
                if base_mn == "jmp":
                    if ins.cs_insn and ins.cs_insn.operands:
                        op0 = ins.cs_insn.operands[0]
                        if op0.type == X.X86_OP_IMM:
                            add_seed(op0.imm & 0xFFFFFFFF)
                        elif op0.type == X.X86_OP_MEM:
                            for jt in _extract_jump_table(driver, ins):
                                add_seed(jt)
                    break
                if base_mn in JCC_MAP or base_mn in ("loop", "loope", "loopne", "jecxz"):
                    if ins.cs_insn and ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        add_seed(ins.cs_insn.operands[0].imm & 0xFFFFFFFF)
                    add_seed(next_va)
                    break
                if base_mn == "call":
                    if ins.cs_insn and ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        add_seed(ins.cs_insn.operands[0].imm & 0xFFFFFFFF)
                    add_seed(next_va)
                    break
                va = next_va

    drain_queue()

    # Resolve ELF32 PIC GOT base (.got.plt or .got) for 32-bit switch-table recovery
    got_va: Optional[int] = None
    for sec in driver.sections:
        if sec.name == ".got.plt":
            got_va = sec.vaddr
            break
    if got_va is None:
        for sec in driver.sections:
            if sec.name == ".got":
                got_va = sec.vaddr
                break

    # Fixed-point admission of relocation targets + ELF32 PIC switch jump tables
    changed = True
    while changed:
        changed = False
        for rt in sorted(driver.reloc_targets):
            if rt not in insns and rt not in leaders:
                if _candidate_decodes_cleanly(md, driver, rt, insns):
                    add_seed(rt)
                    changed = True
        if got_va is not None:
            for va, ins in list(insns.items()):
                if ins.mnemonic == "mov" and ins.cs_insn and len(ins.cs_insn.operands) == 2:
                    op0, op1 = ins.cs_insn.operands
                    if (
                        op0.type == X.X86_OP_REG
                        and op1.type == X.X86_OP_MEM
                        and op1.size == 4
                        and op1.mem.scale == 4
                        and op1.mem.base != 0
                        and op1.mem.index != 0
                    ):
                        # Confirm `add dst, base` + `jmp dst` follows within 4 instructions
                        dst_r = op0.reg
                        base_r = op1.mem.base
                        saw_add = False
                        saw_jmp = False
                        sv = va + ins.size
                        for _ in range(5):
                            ni = insns.get(sv)
                            if ni is None or ni.cs_insn is None:
                                break
                            if ni.mnemonic == "add" and len(ni.cs_insn.operands) == 2:
                                a0, a1 = ni.cs_insn.operands
                                if a0.type == X.X86_OP_REG and a0.reg == dst_r and a1.type == X.X86_OP_REG and a1.reg == base_r:
                                    saw_add = True
                            elif ni.mnemonic == "jmp" and len(ni.cs_insn.operands) == 1:
                                j0 = ni.cs_insn.operands[0]
                                if j0.type == X.X86_OP_REG and j0.reg == dst_r:
                                    saw_jmp = True
                                    break
                            sv += ni.size
                        if saw_add and saw_jmp:
                            tbl_va = (got_va + op1.mem.disp) & 0xFFFFFFFF
                            if driver.va_in_image(tbl_va):
                                # Check preceding `cmp idx, IMM` for exact bound
                                max_ents = 128
                                for pv in range(max(driver.image_base, va - 24), va):
                                    pi = insns.get(pv)
                                    if pi and pi.mnemonic == "cmp" and pi.cs_insn and len(pi.cs_insn.operands) == 2:
                                        c0, c1 = pi.cs_insn.operands
                                        if c1.type == X.X86_OP_IMM and 1 <= c1.imm <= 255:
                                            max_ents = int(c1.imm) + 1
                                for i in range(max_ents):
                                    ev = tbl_va + i * 4
                                    if not driver.va_in_image(ev + 3):
                                        break
                                    raw_d = driver.read_u32(ev)
                                    sd = raw_d - 0x100000000 if raw_d >= 0x80000000 else raw_d
                                    tgt = (got_va + sd) & 0xFFFFFFFF
                                    if (
                                        driver.is_code_va(tgt)
                                        and abs(tgt - va) < 0x40000
                                        and not any(k < tgt < k + ki.size for k, ki in insns.items())
                                        and _disasm_one(md, driver, tgt) is not None
                                    ):
                                        if tgt not in leaders:
                                            add_seed(tgt)
                                            changed = True
                                    else:
                                        break
        if changed:
            drain_queue()

    # Keep only leaders that actually decoded to an instruction
    valid_leaders = sorted(v for v in leaders if v in insns)
    return insns, valid_leaders


# ============================================================================
# Operand & Expression Emission Helpers
# ============================================================================

def _reg_read_expr(reg: int) -> Tuple[str, int]:
    if reg in REG32_MAP:
        return f"x86_r32(c, {REG32_MAP[reg]})", 32
    if reg in REG16_MAP:
        return f"x86_r16(c, {REG16_MAP[reg]})", 16
    if reg in REG8L_MAP:
        return f"x86_r8l(c, {REG8L_MAP[reg]})", 8
    if reg in REG8H_MAP:
        return f"x86_r8h(c, {REG8H_MAP[reg]})", 8
    if reg in SEG_REGS:
        return "0u", 16
    raise UnsupportedInstructionError(f"Unsupported x86 register id {reg}")


def _reg_write_stmt(reg: int, val_expr: str) -> str:
    if reg in REG32_MAP:
        return f"x86_w32(c, {REG32_MAP[reg]}, (uint32_t)({val_expr}));"
    if reg in REG16_MAP:
        return f"x86_w16(c, {REG16_MAP[reg]}, (uint16_t)({val_expr}));"
    if reg in REG8L_MAP:
        return f"x86_w8l(c, {REG8L_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in REG8H_MAP:
        return f"x86_w8h(c, {REG8H_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in SEG_REGS:
        return f"(void)({val_expr});"
    raise UnsupportedInstructionError(f"Unsupported x86 write register id {reg}")


def _ea_expr(op) -> str:
    """Emit C expression computing a 32-bit effective address for an x86 memory operand."""
    parts: List[str] = []
    if op.mem.segment == X.X86_REG_FS:
        parts.append("c->fs_base")
    elif op.mem.segment == X.X86_REG_GS:
        parts.append("c->gs_base")
    if op.mem.base != X.X86_REG_INVALID:
        b_expr, _ = _reg_read_expr(op.mem.base)
        parts.append(f"(uint32_t)({b_expr})")
    if op.mem.index != X.X86_REG_INVALID:
        i_expr, _ = _reg_read_expr(op.mem.index)
        if op.mem.scale == 1:
            parts.append(f"(uint32_t)({i_expr})")
        else:
            parts.append(f"((uint32_t)({i_expr}) * {op.mem.scale}u)")
    if op.mem.disp != 0 or not parts:
        parts.append(f"0x{op.mem.disp & 0xFFFFFFFF:x}u")
    return f"(uint32_t)({' + '.join(parts)})"


def _op_bits(op) -> int:
    return op.size * 8


def _mem_read_expr(addr_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_mem_r8(c->bus, {addr_expr})"
    if bits == 16:
        return f"janus_mem_r16(c->bus, {addr_expr})"
    if bits == 32:
        return f"janus_mem_r32(c->bus, {addr_expr})"
    raise UnsupportedInstructionError(f"Unsupported memory read width {bits}")


def _mem_write_stmt(addr_expr: str, val_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_mem_w8(c->bus, {addr_expr}, (uint8_t)({val_expr}));"
    if bits == 16:
        return f"janus_mem_w16(c->bus, {addr_expr}, (uint16_t)({val_expr}));"
    if bits == 32:
        return f"janus_mem_w32(c->bus, {addr_expr}, (uint32_t)({val_expr}));"
    raise UnsupportedInstructionError(f"Unsupported memory write width {bits}")


def _op_read(op, force_bits: Optional[int] = None) -> Tuple[str, int]:
    bits = force_bits or _op_bits(op)
    if op.type == X.X86_OP_REG:
        return _reg_read_expr(op.reg)
    if op.type == X.X86_OP_IMM:
        mask = (1 << bits) - 1
        return f"0x{op.imm & mask:x}u", bits
    if op.type == X.X86_OP_MEM:
        return _mem_read_expr(_ea_expr(op), bits), bits
    raise UnsupportedInstructionError(f"Unsupported operand type {op.type}")


def _op_write(op, val_expr: str, ea_var: Optional[str] = None, force_bits: Optional[int] = None) -> str:
    bits = force_bits or _op_bits(op)
    if op.type == X.X86_OP_REG:
        return _reg_write_stmt(op.reg, val_expr)
    if op.type == X.X86_OP_MEM:
        addr = ea_var if ea_var is not None else _ea_expr(op)
        return _mem_write_stmt(addr, val_expr, bits)
    raise UnsupportedInstructionError(f"Cannot write to operand type {op.type}")


def _sext_expr(expr: str, src_bits: int, dst_bits: int = 32) -> str:
    cast = {8: "(int8_t)", 16: "(int16_t)", 32: "(int32_t)"}[src_bits]
    if dst_bits == 64:
        return f"(int64_t){cast}({expr})"
    return f"(uint32_t)(int32_t){cast}({expr})"


def _emit_insn_x86(
    ins: DecodedInsn,
    driver: LoadedDriver,
    leader_set: Set[int],
    is_block_end: bool,
) -> Tuple[List[str], bool]:
    """Emit C statements for one decoded x86-32 instruction.

    Returns (lines, terminated_block).
    """
    lines: List[str] = []
    hex_bytes = " ".join(f"{b:02x}" for b in ins.raw)
    lines.append(f"    /* {ins.address:08x}: {hex_bytes:<24s} | {ins.mnemonic} {ins.op_str} */")
    next_va = ins.address + ins.size

    # Win9x LE INT 20h VMM call
    if ins.vmm_site is not None:
        site = ins.vmm_site
        lines.append(f"    c->eip = 0x{next_va:08x}u;")
        lines.append(f"    if (c->on_vmm) c->on_vmm(c, 0x{site.service_id:08x}u);")
        if site.is_jmp:
            lines.append("    { c->eip = x86_pop32(c); JANUS_MUSTTAIL return janus_x86_dispatch(c); }")
            return lines, True
        return lines, False

    cs = ins.cs_insn
    assert cs is not None
    pfx, mn = _strip_prefix_mn(ins.mnemonic)
    ops = cs.operands

    # Nops & synchronization hints
    if mn in ("nop", "fnop", "endbr32", "pause", "wait", "fwait", "sfence", "lfence", "mfence"):
        return lines, False

    # Software interrupt (Linux i386 `int 0x80`, DOS `int 0x21`, NT `int 0x2e`)
    if mn == "int" and ops and ops[0].type == X.X86_OP_IMM:
        vec = int(ops[0].imm) & 0xFF
        lines.append(f"    c->eip = 0x{next_va:08x}u;")
        lines.append(f"    if (c->on_import) {{ c->on_import(c, 0xFFFF00{vec:02x}u); if (c->halted) return; }}")
        return lines, False

    # Flag manipulation
    if mn == "clc":
        lines.append("    c->eflags &= ~X86_CF;")
        return lines, False
    if mn == "stc":
        lines.append("    c->eflags |= X86_CF;")
        return lines, False
    if mn == "cmc":
        lines.append("    c->eflags ^= X86_CF;")
        return lines, False
    if mn == "cld":
        lines.append("    c->eflags &= ~X86_DF;")
        return lines, False
    if mn == "std":
        lines.append("    c->eflags |= X86_DF;")
        return lines, False
    if mn == "cli":
        lines.append("    c->eflags &= ~X86_IF;")
        return lines, False
    if mn == "sti":
        lines.append("    c->eflags |= X86_IF;")
        return lines, False
    if mn == "sahf":
        lines.append("    c->eflags = (c->eflags & ~0xD5u) | (x86_r8h(c, X86_EAX) & 0xD5u) | 2u;")
        return lines, False
    if mn == "lahf":
        lines.append("    x86_w8h(c, X86_EAX, (uint8_t)((c->eflags & 0xD5u) | 2u));")
        return lines, False

    # Data movement
    if mn == "mov":
        src_e, sb = _op_read(ops[1])
        lines.append(f"    {_op_write(ops[0], src_e)}")
        return lines, False
    if mn == "movzx":
        src_e, sb = _op_read(ops[1])
        mask = (1 << sb) - 1
        lines.append(f"    {_op_write(ops[0], f'((uint32_t)({src_e}) & 0x{mask:x}u)')}")
        return lines, False
    if mn == "movsx":
        src_e, sb = _op_read(ops[1])
        lines.append(f"    {_op_write(ops[0], _sext_expr(src_e, sb, 32))}")
        return lines, False
    if mn == "lea":
        ea = _ea_expr(ops[1])
        lines.append(f"    {_op_write(ops[0], ea)}")
        return lines, False
    if mn == "xchg":
        if ops[0].type == X.X86_OP_MEM or ops[1].type == X.X86_OP_MEM:
            m_i, r_i = (0, 1) if ops[0].type == X.X86_OP_MEM else (1, 0)
            bits = _op_bits(ops[0])
            r_e, _ = _op_read(ops[r_i])
            lines.append(f"    {{ uint32_t _ea = {_ea_expr(ops[m_i])}; uint32_t _mv = {_mem_read_expr('_ea', bits)}; "
                         f"{_mem_write_stmt('_ea', r_e, bits)} {_op_write(ops[r_i], '_mv')} }}")
        else:
            a_e, _ = _op_read(ops[0])
            b_e, _ = _op_read(ops[1])
            lines.append(f"    {{ uint32_t _t = {a_e}; {_op_write(ops[0], b_e)} {_op_write(ops[1], '_t')} }}")
        return lines, False
    if mn == "bswap":
        v, _ = _op_read(ops[0])
        lines.append(f"    {{ uint32_t _v = {v}; uint32_t _r = ((_v & 0xFFu) << 24) | ((_v & 0xFF00u) << 8) | ((_v >> 8) & 0xFF00u) | ((_v >> 24) & 0xFFu); {_op_write(ops[0], '_r')} }}")
        return lines, False
    if mn == "cdq":
        lines.append("    x86_w32(c, X86_EDX, ((int32_t)x86_r32(c, X86_EAX) < 0) ? 0xFFFFFFFFu : 0u);")
        return lines, False
    if mn == "cwde":
        lines.append("    x86_w32(c, X86_EAX, (uint32_t)(int32_t)(int16_t)x86_r16(c, X86_EAX));")
        return lines, False
    if mn == "cbw":
        lines.append("    x86_w16(c, X86_EAX, (uint16_t)(int16_t)(int8_t)x86_r8l(c, X86_EAX));")
        return lines, False
    if mn == "cwd":
        lines.append("    x86_w16(c, X86_EDX, ((int16_t)x86_r16(c, X86_EAX) < 0) ? 0xFFFFu : 0u);")
        return lines, False

    # Conditional moves and sets
    if mn in SETCC_MAP:
        cond = SETCC_MAP[mn]
        lines.append(f"    {_op_write(ops[0], f'(({cond}) ? 1u : 0u)')}")
        return lines, False
    if mn in CMOVCC_MAP:
        cond = CMOVCC_MAP[mn]
        src_e, _ = _op_read(ops[1])
        lines.append(f"    if ({cond}) {{ {_op_write(ops[0], src_e)} }}")
        return lines, False

    # Stack ops
    if mn == "push":
        if ops[0].type == X.X86_OP_IMM:
            # 32-bit push imm8/imm32 pushes 32 bits unless 16-bit operand-size override (0x66)
            bits = 16 if (0x66 in cs.prefix) else 32
            v = f"0x{ops[0].imm & ((1 << bits) - 1):x}u"
        elif ops[0].type == X.X86_OP_REG and ops[0].reg in SEG_REGS:
            bits = 16 if (0x66 in cs.prefix) else 32
            v = "0u"
        else:
            v, bits = _op_read(ops[0])
        if bits == 16:
            lines.append(f"    x86_push16(c, (uint16_t)({v}));")
        else:
            lines.append(f"    x86_push32(c, (uint32_t)({v}));")
        return lines, False
    if mn == "pop":
        if ops[0].type == X.X86_OP_REG and ops[0].reg in SEG_REGS:
            bits = 16 if (0x66 in cs.prefix) else 32
            if bits == 16:
                lines.append("    (void)x86_pop16(c);")
            else:
                lines.append("    (void)x86_pop32(c);")
            return lines, False
        bits = _op_bits(ops[0])
        if bits == 16:
            lines.append(f"    {{ uint16_t _v = x86_pop16(c); {_op_write(ops[0], '_v')} }}")
        else:
            lines.append(f"    {{ uint32_t _v = x86_pop32(c); {_op_write(ops[0], '_v')} }}")
        return lines, False
    if mn in ("pushal", "pushad"):
        lines.append("    { uint32_t _sp = c->r[X86_ESP]; "
                     "x86_push32(c, c->r[0]); x86_push32(c, c->r[1]); x86_push32(c, c->r[2]); x86_push32(c, c->r[3]); "
                     "x86_push32(c, _sp); x86_push32(c, c->r[5]); x86_push32(c, c->r[6]); x86_push32(c, c->r[7]); }")
        return lines, False
    if mn in ("popal", "popad"):
        lines.append("    { c->r[7] = x86_pop32(c); c->r[6] = x86_pop32(c); c->r[5] = x86_pop32(c); (void)x86_pop32(c); "
                     "c->r[3] = x86_pop32(c); c->r[2] = x86_pop32(c); c->r[1] = x86_pop32(c); c->r[0] = x86_pop32(c); }")
        return lines, False
    if mn in ("pushfd", "pushf"):
        lines.append("    x86_push32(c, (c->eflags & 0x00257FD5u) | 0x2u);")
        return lines, False
    if mn in ("popfd", "popf"):
        lines.append("    c->eflags = (x86_pop32(c) & 0x00257FD5u) | 0x2u;")
        return lines, False
    if mn == "enter":
        alloc_sz = ops[0].imm & 0xFFFF
        nest = (ops[1].imm & 0x1F) if len(ops) > 1 else 0
        if nest == 0:
            lines.append(f"    {{ x86_push32(c, c->r[X86_EBP]); c->r[X86_EBP] = c->r[X86_ESP]; c->r[X86_ESP] -= {alloc_sz}u; }}")
        else:
            lines.append(
                f"    {{ x86_push32(c, c->r[X86_EBP]); uint32_t _ft = c->r[X86_ESP]; "
                f"uint32_t _bp = c->r[X86_EBP]; "
                f"for (uint32_t _i = 1u; _i < {nest}u; ++_i) {{ _bp -= 4u; x86_push32(c, janus_mem_r32(c->bus, _bp)); }} "
                f"x86_push32(c, _ft); c->r[X86_EBP] = _ft; c->r[X86_ESP] -= {alloc_sz}u; }}"
            )
        return lines, False
    if mn == "leave":
        lines.append("    c->r[X86_ESP] = c->r[X86_EBP]; c->r[X86_EBP] = x86_pop32(c);")
        return lines, False
    if mn == "aam":
        base = (ops[0].imm & 0xFF) if ops else 10
        lines.append(
            f"    {{ uint8_t _al = x86_r8l(c, X86_EAX); uint8_t _b = {base}u; "
            f"if (_b) {{ uint8_t _q = (uint8_t)(_al / _b); uint8_t _r = (uint8_t)(_al % _b); "
            f"x86_w8h(c, X86_EAX, _q); x86_w8l(c, X86_EAX, _r); (void)x86_logic_flags(c, _r, 8); }} }}"
        )
        return lines, False
    if mn == "aad":
        base = (ops[0].imm & 0xFF) if ops else 10
        lines.append(
            f"    {{ uint8_t _al = x86_r8l(c, X86_EAX); uint8_t _ah = x86_r8h(c, X86_EAX); "
            f"uint8_t _r = (uint8_t)(_al + _ah * {base}u); "
            f"x86_w8l(c, X86_EAX, _r); x86_w8h(c, X86_EAX, 0u); (void)x86_logic_flags(c, _r, 8); }}"
        )
        return lines, False
    if mn in ("xlatb", "xlat"):
        lines.append("    x86_w8l(c, X86_EAX, janus_mem_r8(c->bus, c->r[X86_EBX] + (uint32_t)x86_r8l(c, X86_EAX)));")
        return lines, False
    if mn == "cpuid":
        lines.append(
            "    { uint32_t _leaf = c->r[X86_EAX]; "
            "if (_leaf == 0u) { c->r[X86_EAX] = 1u; c->r[X86_EBX] = 0x756E6547u; c->r[X86_EDX] = 0x49656E69u; c->r[X86_ECX] = 0x6C65746Eu; } "
            "else if (_leaf == 1u) { c->r[X86_EAX] = 0x00000683u; c->r[X86_EBX] = 0u; c->r[X86_ECX] = 0u; c->r[X86_EDX] = 0x0383F9FFu; } "
            "else { c->r[X86_EAX] = 0u; c->r[X86_EBX] = 0u; c->r[X86_ECX] = 0u; c->r[X86_EDX] = 0u; } }"
        )
        return lines, False
    if mn == "rdtsc":
        lines.append("    { uint64_t _t = c->block_count * 64ull; c->r[X86_EAX] = (uint32_t)_t; c->r[X86_EDX] = (uint32_t)(_t >> 32); }")
        return lines, False
    if mn == "sldt":
        lines.append(f"    {_op_write(ops[0], '0u')}")
        return lines, False

    # Binary ALU ops: add, adc, sub, sbb, cmp, and, or, xor, test
    if mn in ("add", "adc", "sub", "sbb", "cmp", "and", "or", "xor", "test"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        src_e, _ = _op_read(ops[1], force_bits=bits)
        if is_mem_dst:
            ea = _ea_expr(ops[0])
            dst_read = _mem_read_expr("_ea", bits)
        else:
            ea = None
            dst_read, _ = _op_read(ops[0], force_bits=bits)

        if mn == "add":
            calc = f"x86_add_flags(c, _a, _b, 0u, {bits})"
        elif mn == "adc":
            calc = f"x86_add_flags(c, _a, _b, (c->eflags & X86_CF) ? 1u : 0u, {bits})"
        elif mn == "sub":
            calc = f"x86_sub_flags(c, _a, _b, 0u, {bits})"
        elif mn == "sbb":
            calc = f"x86_sub_flags(c, _a, _b, (c->eflags & X86_CF) ? 1u : 0u, {bits})"
        elif mn == "cmp":
            calc = f"x86_sub_flags(c, _a, _b, 0u, {bits})"
        elif mn == "and":
            calc = f"x86_logic_flags(c, _a & _b, {bits})"
        elif mn == "or":
            calc = f"x86_logic_flags(c, _a | _b, {bits})"
        elif mn == "xor":
            calc = f"x86_logic_flags(c, _a ^ _b, {bits})"
        else:  # test
            calc = f"x86_logic_flags(c, _a & _b, {bits})"

        write_back = "" if mn in ("cmp", "test") else _op_write(ops[0], "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _a = {dst_read}; uint32_t _b = {src_e}; uint32_t _r = {calc}; (void)_r; {write_back} }}")
        else:
            lines.append(f"    {{ uint32_t _a = {dst_read}; uint32_t _b = {src_e}; uint32_t _r = {calc}; (void)_r; {write_back} }}")
        return lines, False

    # Unary ALU ops: inc, dec, neg, not
    if mn in ("inc", "dec", "neg", "not"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr(ops[0]) if is_mem_dst else None
        dst_read = _mem_read_expr("_ea", bits) if is_mem_dst else _op_read(ops[0], force_bits=bits)[0]
        if mn == "inc":
            calc = f"x86_inc_flags(c, _a, {bits})"
        elif mn == "dec":
            calc = f"x86_dec_flags(c, _a, {bits})"
        elif mn == "neg":
            calc = f"x86_sub_flags(c, 0u, _a, 0u, {bits})"
        else:  # not (does NOT modify flags)
            calc = f"(~_a & 0x{(1 << bits) - 1:x}u)"
        wb = _op_write(ops[0], "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _a = {dst_read}; uint32_t _r = {calc}; {wb} }}")
        else:
            lines.append(f"    {{ uint32_t _a = {dst_read}; uint32_t _r = {calc}; {wb} }}")
        return lines, False

    # Shifts and rotates
    if mn in ("shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr(ops[0]) if is_mem_dst else None
        dst_read = _mem_read_expr("_ea", bits) if is_mem_dst else _op_read(ops[0], force_bits=bits)[0]
        cnt_e = "1u" if len(ops) == 1 else _op_read(ops[1])[0]
        fn = {
            "shl": "x86_shl_flags", "sal": "x86_shl_flags",
            "shr": "x86_shr_flags", "sar": "x86_sar_flags",
            "rol": "x86_rol_flags", "ror": "x86_ror_flags",
            "rcl": "x86_rcl_flags", "rcr": "x86_rcr_flags",
        }[mn]
        wb = _op_write(ops[0], "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _a = {dst_read}; uint32_t _r = {fn}(c, _a, {cnt_e}, {bits}); {wb} }}")
        else:
            lines.append(f"    {{ uint32_t _a = {dst_read}; uint32_t _r = {fn}(c, _a, {cnt_e}, {bits}); {wb} }}")
        return lines, False

    if mn in ("shld", "shrd"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr(ops[0]) if is_mem_dst else None
        dst_read = _mem_read_expr("_ea", bits) if is_mem_dst else _op_read(ops[0], force_bits=bits)[0]
        src_e, _ = _op_read(ops[1], force_bits=bits)
        cnt_e, _ = _op_read(ops[2])
        fn = "x86_shld_flags" if mn == "shld" else "x86_shrd_flags"
        wb = _op_write(ops[0], "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _r = {fn}(c, {dst_read}, {src_e}, {cnt_e}, {bits}); {wb} }}")
        else:
            lines.append(f"    {{ uint32_t _r = {fn}(c, {dst_read}, {src_e}, {cnt_e}, {bits}); {wb} }}")
        return lines, False

    # Multiply / Divide
    if mn == "mul":
        src_e, bits = _op_read(ops[0])
        if bits == 8:
            lines.append(f"    {{ uint16_t _p = (uint16_t)x86_r8l(c, X86_EAX) * (uint16_t)(uint8_t)({src_e}); "
                         f"x86_w16(c, X86_EAX, _p); "
                         f"if (_p >> 8) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
        elif bits == 16:
            lines.append(f"    {{ uint32_t _p = (uint32_t)x86_r16(c, X86_EAX) * (uint32_t)(uint16_t)({src_e}); "
                         f"x86_w16(c, X86_EAX, (uint16_t)_p); x86_w16(c, X86_EDX, (uint16_t)(_p >> 16)); "
                         f"if (_p >> 16) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
        else:
            lines.append(f"    {{ uint64_t _p = (uint64_t)x86_r32(c, X86_EAX) * (uint64_t)(uint32_t)({src_e}); "
                         f"x86_w32(c, X86_EAX, (uint32_t)_p); x86_w32(c, X86_EDX, (uint32_t)(_p >> 32)); "
                         f"if (_p >> 32) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
        return lines, False

    if mn == "imul":
        if len(ops) == 1:
            src_e, bits = _op_read(ops[0])
            if bits == 8:
                lines.append(f"    {{ int16_t _p = (int16_t)(int8_t)x86_r8l(c, X86_EAX) * (int16_t)(int8_t)({src_e}); "
                             f"x86_w16(c, X86_EAX, (uint16_t)_p); "
                             f"if (_p != (int16_t)(int8_t)_p) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
            elif bits == 16:
                lines.append(f"    {{ int32_t _p = (int32_t)(int16_t)x86_r16(c, X86_EAX) * (int32_t)(int16_t)({src_e}); "
                             f"x86_w16(c, X86_EAX, (uint16_t)_p); x86_w16(c, X86_EDX, (uint16_t)((uint32_t)_p >> 16)); "
                             f"if (_p != (int32_t)(int16_t)_p) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
            else:
                lines.append(f"    {{ int64_t _p = (int64_t)(int32_t)x86_r32(c, X86_EAX) * (int64_t)(int32_t)({src_e}); "
                             f"x86_w32(c, X86_EAX, (uint32_t)_p); x86_w32(c, X86_EDX, (uint32_t)((uint64_t)_p >> 32)); "
                             f"if (_p != (int64_t)(int32_t)_p) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
        else:
            bits = _op_bits(ops[0])
            if len(ops) == 2:
                a_e, _ = _op_read(ops[0], force_bits=bits)
                b_e, _ = _op_read(ops[1], force_bits=bits)
            else:
                a_e, _ = _op_read(ops[1], force_bits=bits)
                b_e, _ = _op_read(ops[2], force_bits=bits)
            if bits == 16:
                lines.append(f"    {{ int32_t _p = (int32_t)(int16_t)({a_e}) * (int32_t)(int16_t)({b_e}); "
                             f"{_op_write(ops[0], '(uint16_t)_p')} "
                             f"if (_p != (int32_t)(int16_t)_p) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
            else:
                lines.append(f"    {{ int64_t _p = (int64_t)(int32_t)({a_e}) * (int64_t)(int32_t)({b_e}); "
                             f"{_op_write(ops[0], '(uint32_t)_p')} "
                             f"if (_p != (int64_t)(int32_t)_p) c->eflags |= (X86_CF | X86_OF); else c->eflags &= ~(X86_CF | X86_OF); }}")
        return lines, False

    if mn in ("div", "idiv"):
        src_e, bits = _op_read(ops[0])
        # Divide unsigned magnitudes so even MIN / -1 cannot overflow host C.
        wide = "uint64_t"
        n = ("x86_r16(c, X86_EAX)" if bits == 8 else
             f"((({wide})x86_r{bits}(c, X86_EDX) << {bits}) | x86_r{bits}(c, X86_EAX))")
        sign = int(mn == "idiv")
        lines.append(
            f"    {{ {wide} _n = {n}, _d = (uint{bits}_t)({src_e}); "
            f"int _ns = {sign} && (_n >> {bits*2-1}), _ds = {sign} && (_d >> {bits-1}); "
            f"if (_ns) _n = ({wide})(0 - _n) & (((~({wide})0) >> (sizeof({wide})*8 - {2*bits}))); "
            f"if (_ds) _d = (uint{bits}_t)(0 - _d); "
            f"{wide} _limit = (({wide})1 << {bits-sign}) - 1 + (_ns != _ds); "
            f"if (!_d || _n / _d > _limit) {{ c->eip = 0x{ins.address:x}ull; c->halted = 1; "
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->eip; }} return; }} "
            f"uint{bits}_t _q = (uint{bits}_t)(_n / _d), _rem = (uint{bits}_t)(_n % _d); "
            f"if (_ns != _ds) _q = -_q; if (_ns) _rem = -_rem; "
        )
        if bits == 8:
            lines.append("    x86_w8l(c, X86_EAX, _q); x86_w8h(c, X86_EAX, _rem); }")
        else:
            lines.append(f"    x86_w{bits}(c, X86_EAX, _q); x86_w{bits}(c, X86_EDX, _rem); }}")
        return lines, False

    # Bit test / scan / atomic ops
    if mn in ("bt", "bts", "btr", "btc"):
        bits = _op_bits(ops[0])
        idx_e, _ = _op_read(ops[1])
        is_mem = ops[0].type == X.X86_OP_MEM
        if is_mem:
            ea = _ea_expr(ops[0])
            # For reg bit index on memory operand, x86 adds signed byte offset!
            if ops[1].type == X.X86_OP_REG:
                lines.append(f"    {{ int32_t _bi = (int32_t){_sext_expr(idx_e, _op_bits(ops[1]))}; "
                             f"int32_t _boff = (_bi >= 0) ? (_bi / {bits}) : ((_bi - {bits - 1}) / {bits}); "
                             f"uint32_t _b = (uint32_t)(_bi - _boff * {bits}); "
                             f"uint32_t _ea = (uint32_t)({ea} + (uint32_t)(_boff * {bits // 8})); "
                             f"uint32_t _v = {_mem_read_expr('_ea', bits)}; "
                             f"if ((_v >> _b) & 1u) c->eflags |= X86_CF; else c->eflags &= ~X86_CF; "
                             + (f"_v |= (1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "bts" else
                                f"_v &= ~(1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "btr" else
                                f"_v ^= (1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "btc" else "")
                             + " }")
            else:
                lines.append(f"    {{ uint32_t _b = ({idx_e}) & {bits - 1}u; uint32_t _ea = {ea}; "
                             f"uint32_t _v = {_mem_read_expr('_ea', bits)}; "
                             f"if ((_v >> _b) & 1u) c->eflags |= X86_CF; else c->eflags &= ~X86_CF; "
                             + (f"_v |= (1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "bts" else
                                f"_v &= ~(1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "btr" else
                                f"_v ^= (1u << _b); {_mem_write_stmt('_ea', '_v', bits)}" if mn == "btc" else "")
                             + " }")
        else:
            v_e, _ = _op_read(ops[0])
            lines.append(f"    {{ uint32_t _b = ({idx_e}) & {bits - 1}u; uint32_t _v = {v_e}; "
                         f"if ((_v >> _b) & 1u) c->eflags |= X86_CF; else c->eflags &= ~X86_CF; "
                         + (f"{_op_write(ops[0], '_v | (1u << _b)')}" if mn == "bts" else
                            f"{_op_write(ops[0], '_v & ~(1u << _b)')}" if mn == "btr" else
                            f"{_op_write(ops[0], '_v ^ (1u << _b)')}" if mn == "btc" else "")
                         + " }")
        return lines, False

    if mn in ("bsf", "bsr"):
        bits = _op_bits(ops[0])
        src_e, _ = _op_read(ops[1], force_bits=bits)
        mask = (1 << bits) - 1
        if mn == "bsf":
            lines.append(f"    {{ uint32_t _v = ({src_e}) & 0x{mask:x}u; "
                         f"if (_v == 0u) {{ c->eflags |= X86_ZF; }} else {{ c->eflags &= ~X86_ZF; "
                         f"uint32_t _i = 0u; while (((_v >> _i) & 1u) == 0u) _i++; {_op_write(ops[0], '_i')} }} }}")
        else:
            lines.append(f"    {{ uint32_t _v = ({src_e}) & 0x{mask:x}u; "
                         f"if (_v == 0u) {{ c->eflags |= X86_ZF; }} else {{ c->eflags &= ~X86_ZF; "
                         f"uint32_t _i = {bits - 1}u; while (((_v >> _i) & 1u) == 0u) _i--; {_op_write(ops[0], '_i')} }} }}")
        return lines, False

    if mn == "xadd":
        bits = _op_bits(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr(ops[0]) if is_mem else None
        dst_read = _mem_read_expr("_ea", bits) if is_mem else _op_read(ops[0], force_bits=bits)[0]
        src_e, _ = _op_read(ops[1], force_bits=bits)
        wb0 = _op_write(ops[0], "_sum", ea_var="_ea" if is_mem else None, force_bits=bits)
        wb1 = _op_write(ops[1], "_old", force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _old = {dst_read}; uint32_t _sum = x86_add_flags(c, _old, {src_e}, 0u, {bits}); {wb0} {wb1} }}")
        else:
            lines.append(f"    {{ uint32_t _old = {dst_read}; uint32_t _sum = x86_add_flags(c, _old, {src_e}, 0u, {bits}); {wb0} {wb1} }}")
        return lines, False

    if mn == "cmpxchg":
        bits = _op_bits(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr(ops[0]) if is_mem else None
        dst_read = _mem_read_expr("_ea", bits) if is_mem else _op_read(ops[0], force_bits=bits)[0]
        src_e, _ = _op_read(ops[1], force_bits=bits)
        acc_r = {8: "x86_r8l(c, X86_EAX)", 16: "x86_r16(c, X86_EAX)", 32: "x86_r32(c, X86_EAX)"}[bits]
        acc_w = {8: "x86_w8l(c, X86_EAX, (uint8_t)_d)", 16: "x86_w16(c, X86_EAX, (uint16_t)_d)", 32: "x86_w32(c, X86_EAX, _d)"}[bits]
        wb0 = _op_write(ops[0], src_e, ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint32_t _a = {acc_r}; uint32_t _d = {dst_read}; "
                         f"(void)x86_sub_flags(c, _a, _d, 0u, {bits}); "
                         f"if (_a == _d) {{ {wb0} }} else {{ {acc_w}; }} }}")
        else:
            lines.append(f"    {{ uint32_t _a = {acc_r}; uint32_t _d = {dst_read}; "
                         f"(void)x86_sub_flags(c, _a, _d, 0u, {bits}); "
                         f"if (_a == _d) {{ {wb0} }} else {{ {acc_w}; }} }}")
        return lines, False

    # Ring-0 Port I/O: in / out
    if mn == "in":
        bits = _op_bits(ops[0])
        port_e, _ = _op_read(ops[1])
        lines.append(f"    {{ uint32_t _pv = x86_port_in(c, (uint16_t)({port_e}), {bits // 8}); {_op_write(ops[0], '_pv')} }}")
        return lines, False
    if mn == "out":
        bits = _op_bits(ops[1])
        port_e, _ = _op_read(ops[0])
        val_e, _ = _op_read(ops[1])
        lines.append(f"    x86_port_out(c, (uint16_t)({port_e}), (uint32_t)({val_e}), {bits // 8});")
        return lines, False

    # String & Ring-0 String Port I/O ops (string `movsd`/`cmpsd` have no XMM register operand, unlike SSE2 `movsd`/`cmpsd`)
    if (mn in ("movsb", "movsw", "stosb", "stosw", "stosd",
               "lodsb", "lodsw", "lodsd", "cmpsb", "cmpsw",
               "scasb", "scasw", "scasd", "insb", "insw", "insd",
               "outsb", "outsw", "outsd")) or (
        mn in ("movsd", "cmpsd") and not any(op.type == X.X86_OP_REG and op.reg in XMM32_REG_MAP for op in ops)
    ):
        sz_char = mn[-1]
        step = {"b": 1, "w": 2, "d": 4}[sz_char]
        bits = step * 8
        kind = mn[:-1]
        rep = pfx in ("rep", "repe", "repz", "repne", "repnz")
        acc = {8: "x86_r8l(c, X86_EAX)", 16: "x86_r16(c, X86_EAX)", 32: "x86_r32(c, X86_EAX)"}[bits]
        acc_w = {8: "x86_w8l(c, X86_EAX, (uint8_t)_v)", 16: "x86_w16(c, X86_EAX, (uint16_t)_v)", 32: "x86_w32(c, X86_EAX, _v)"}[bits]
        mr_si = _mem_read_expr("c->r[X86_ESI]", bits)
        mr_di = _mem_read_expr("c->r[X86_EDI]", bits)
        mw_di = _mem_write_stmt("c->r[X86_EDI]", "_v", bits)
        step_expr = f"((c->eflags & X86_DF) ? (uint32_t)(-{step}) : {step}u)"
        if kind == "movs":
            body = f"uint32_t _v = {mr_si}; {mw_di} c->r[X86_ESI] += _st; c->r[X86_EDI] += _st;"
        elif kind == "stos":
            body = f"uint32_t _v = {acc}; {mw_di} c->r[X86_EDI] += _st;"
        elif kind == "lods":
            body = f"uint32_t _v = {mr_si}; {acc_w}; c->r[X86_ESI] += _st;"
        elif kind == "ins":
            body = f"uint32_t _v = x86_port_in(c, x86_r16(c, X86_EDX), {step}); {mw_di} c->r[X86_EDI] += _st;"
        elif kind == "outs":
            body = f"uint32_t _v = {mr_si}; x86_port_out(c, x86_r16(c, X86_EDX), _v, {step}); c->r[X86_ESI] += _st;"
        elif kind == "cmps":
            body = f"(void)x86_sub_flags(c, {mr_si}, {mr_di}, 0u, {bits}); c->r[X86_ESI] += _st; c->r[X86_EDI] += _st;"
        else:  # scas
            body = f"(void)x86_sub_flags(c, {acc}, {mr_di}, 0u, {bits}); c->r[X86_EDI] += _st;"

        if rep:
            stop = ""
            if kind in ("cmps", "scas"):
                if pfx in ("repe", "repz", "rep"):
                    stop = " if (!(c->eflags & X86_ZF)) break;"
                elif pfx in ("repne", "repnz"):
                    stop = " if (c->eflags & X86_ZF) break;"
            lines.append(f"    {{ uint32_t _st = {step_expr}; while (c->r[X86_ECX] != 0u) {{ {body} c->r[X86_ECX]--;{stop} }} }}")
        else:
            lines.append(f"    {{ uint32_t _st = {step_expr}; {body} }}")
        return lines, False

    # Control flow: jcc, loop*, jecxz, jmp, call, ret
    if mn in JCC_MAP:
        cond = JCC_MAP[mn]
        tgt = ops[0].imm & 0xFFFFFFFF
        t_stmt = f"JANUS_MUSTTAIL return B_{tgt:08x}(c);" if tgt in leader_set else f"c->eip = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        f_stmt = f"JANUS_MUSTTAIL return B_{next_va:08x}(c);" if next_va in leader_set else f"c->eip = 0x{next_va:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        lines.append(f"    if ({cond}) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn in ("loop", "loope", "loopne"):
        tgt = ops[0].imm & 0xFFFFFFFF
        t_stmt = f"JANUS_MUSTTAIL return B_{tgt:08x}(c);" if tgt in leader_set else f"c->eip = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        f_stmt = f"JANUS_MUSTTAIL return B_{next_va:08x}(c);" if next_va in leader_set else f"c->eip = 0x{next_va:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        extra = "" if mn == "loop" else (" && (c->eflags & X86_ZF)" if mn == "loope" else " && !(c->eflags & X86_ZF)")
        lines.append(f"    c->r[X86_ECX]--; if (c->r[X86_ECX] != 0u{extra}) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn == "jecxz":
        tgt = ops[0].imm & 0xFFFFFFFF
        t_stmt = f"JANUS_MUSTTAIL return B_{tgt:08x}(c);" if tgt in leader_set else f"c->eip = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        f_stmt = f"JANUS_MUSTTAIL return B_{next_va:08x}(c);" if next_va in leader_set else f"c->eip = 0x{next_va:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);"
        lines.append(f"    if (c->r[X86_ECX] == 0u) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn == "jmp":
        if ops[0].type == X.X86_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFF
            if tgt in leader_set:
                lines.append(f"    JANUS_MUSTTAIL return B_{tgt:08x}(c);")
            else:
                lines.append(f"    c->eip = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);")
        else:
            # Check direct IAT tail-jump: jmp dword ptr [iat_va]
            if (ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_INVALID
                    and ops[0].mem.index == X.X86_REG_INVALID
                    and (ops[0].mem.disp & 0xFFFFFFFF) in driver.iat_by_va):
                ie = driver.iat_by_va[ops[0].mem.disp & 0xFFFFFFFF]
                lines.append(f"    /* tail-call import {ie.full_name} */")
                lines.append(f"    if (c->on_import) c->on_import(c, {ie.index}u);")
                lines.append("    JANUS_MUSTTAIL return janus_x86_dispatch(c);")
            else:
                tgt_e, _ = _op_read(ops[0])
                lines.append(f"    c->eip = (uint32_t)({tgt_e}); JANUS_MUSTTAIL return janus_x86_dispatch(c);")
        return lines, True

    if mn == "call":
        if ops[0].type == X.X86_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFF
            lines.append(f"    x86_push32(c, 0x{next_va:08x}u);")
            if tgt in leader_set:
                lines.append(f"    JANUS_MUSTTAIL return B_{tgt:08x}(c);")
            else:
                lines.append(f"    c->eip = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);")
        else:
            if (ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_INVALID
                    and ops[0].mem.index == X.X86_REG_INVALID
                    and (ops[0].mem.disp & 0xFFFFFFFF) in driver.iat_by_va):
                ie = driver.iat_by_va[ops[0].mem.disp & 0xFFFFFFFF]
                lines.append(f"    /* call import {ie.full_name} */")
                lines.append(f"    x86_push32(c, 0x{next_va:08x}u);")
                lines.append(f"    if (c->on_import) c->on_import(c, {ie.index}u);")
                lines.append("    JANUS_MUSTTAIL return janus_x86_dispatch(c);")
            else:
                tgt_e, _ = _op_read(ops[0])
                lines.append(f"    {{ uint32_t _tgt = (uint32_t)({tgt_e}); x86_push32(c, 0x{next_va:08x}u); c->eip = _tgt; JANUS_MUSTTAIL return janus_x86_dispatch(c); }}")
        return lines, True

    if mn == "ret":
        pop_imm = (ops[0].imm & 0xFFFF) if ops else 0
        lines.append(f"    {{ uint32_t _ra = x86_pop32(c); c->r[X86_ESP] += {pop_imm}u; c->eip = _ra; JANUS_MUSTTAIL return janus_x86_dispatch(c); }}")
        return lines, True
    if mn == "retf":
        pop_imm = (ops[0].imm & 0xFFFF) if ops else 0
        lines.append(f"    {{ uint32_t _ra = x86_pop32(c); (void)x86_pop32(c); c->r[X86_ESP] += {pop_imm}u; c->eip = _ra; JANUS_MUSTTAIL return janus_x86_dispatch(c); }}")
        return lines, True

    # SSE / SSE2 Scalar & Packed FP + 128-bit SIMD on x86-32
    def _x32_xmm_idx(op) -> int:
        if op.type == X.X86_OP_REG and op.reg in XMM32_REG_MAP:
            return XMM32_REG_MAP[op.reg]
        raise UnsupportedInstructionError(f"Expected x86-32 XMM register at 0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}")

    def _x32_read_xmm128(op) -> Tuple[str, str]:
        if op.type == X.X86_OP_REG and op.reg in XMM32_REG_MAP:
            i = XMM32_REG_MAP[op.reg]
            return f"janus_x86_xmm_lo[{i}]", f"janus_x86_xmm_hi[{i}]"
        if op.type == X.X86_OP_MEM:
            ea = _ea_expr(op)
            return f"x86_mem_r64(c->bus, {ea})", f"x86_mem_r64(c->bus, (uint32_t)(({ea}) + 8u))"
        raise UnsupportedInstructionError(f"Unsupported 128-bit SSE operand at 0x{ins.address:08x}")

    def _x32_read_sse32(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM32_REG_MAP:
            return f"(uint32_t)janus_x86_xmm_lo[{XMM32_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"janus_mem_r32(c->bus, {_ea_expr(op)})"
        raise UnsupportedInstructionError(f"Unsupported 32-bit SSE operand at 0x{ins.address:08x}")

    def _x32_read_sse64(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM32_REG_MAP:
            return f"janus_x86_xmm_lo[{XMM32_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"x86_mem_r64(c->bus, {_ea_expr(op)})"
        raise UnsupportedInstructionError(f"Unsupported 64-bit SSE operand at 0x{ins.address:08x}")

    if mn == "movss" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM32_REG_MAP:
            d = XMM32_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x86_xmm_lo[{d}] = (uint64_t)janus_mem_r32(c->bus, {_ea_expr(ops[1])}); janus_x86_xmm_hi[{d}] = 0ull;")
            else:
                s = _x32_xmm_idx(ops[1])
                lines.append(f"    janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (janus_x86_xmm_lo[{s}] & 0xFFFFFFFFull);")
        else:
            s = _x32_xmm_idx(ops[1])
            lines.append(f"    janus_mem_w32(c->bus, {_ea_expr(ops[0])}, (uint32_t)janus_x86_xmm_lo[{s}]);")
        return lines, False

    if mn == "movsd" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM32_REG_MAP:
            d = XMM32_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x86_xmm_lo[{d}] = x86_mem_r64(c->bus, {_ea_expr(ops[1])}); janus_x86_xmm_hi[{d}] = 0ull;")
            else:
                s = _x32_xmm_idx(ops[1])
                lines.append(f"    janus_x86_xmm_lo[{d}] = janus_x86_xmm_lo[{s}];")
        else:
            s = _x32_xmm_idx(ops[1])
            lines.append(f"    x86_mem_w64(c->bus, {_ea_expr(ops[0])}, janus_x86_xmm_lo[{s}]);")
        return lines, False

    if mn in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu") and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM32_REG_MAP:
            d = XMM32_REG_MAP[ops[0].reg]
            lo_e, hi_e = _x32_read_xmm128(ops[1])
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x86_xmm_lo[{d}] = _lo; janus_x86_xmm_hi[{d}] = _hi; }}")
        else:
            s = _x32_xmm_idx(ops[1])
            ea = _ea_expr(ops[0])
            lines.append(f"    {{ uint32_t _ea = {ea}; x86_mem_w64(c->bus, _ea, janus_x86_xmm_lo[{s}]); x86_mem_w64(c->bus, _ea + 8u, janus_x86_xmm_hi[{s}]); }}")
        return lines, False

    if mn in ("movd", "movq") and len(ops) == 2:
        is_q = (mn == "movq")
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM32_REG_MAP:
            d = XMM32_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM32_REG_MAP:
                s = XMM32_REG_MAP[ops[1].reg]
                val_e = f"janus_x86_xmm_lo[{s}]" if is_q else f"(janus_x86_xmm_lo[{s}] & 0xFFFFFFFFull)"
            elif is_q and ops[1].type == X.X86_OP_MEM:
                val_e = f"x86_mem_r64(c->bus, {_ea_expr(ops[1])})"
            else:
                val_e, _ = _op_read(ops[1], force_bits=32)
            lines.append(f"    janus_x86_xmm_lo[{d}] = (uint64_t)({val_e}); janus_x86_xmm_hi[{d}] = 0ull;")
        else:
            s = _x32_xmm_idx(ops[1])
            if is_q and ops[0].type == X.X86_OP_MEM:
                lines.append(f"    x86_mem_w64(c->bus, {_ea_expr(ops[0])}, janus_x86_xmm_lo[{s}]);")
            else:
                lines.append("    " + _op_write(ops[0], f"(uint32_t)janus_x86_xmm_lo[{s}]", force_bits=32))
        return lines, False

    if mn in ("xorps", "xorpd", "pxor", "andps", "andpd", "pand", "orps", "orpd", "por", "andnps", "andnpd", "pandn") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn in ("xorps", "xorpd", "pxor"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x86_xmm_lo[{d}] ^= _lo; janus_x86_xmm_hi[{d}] ^= _hi; }}")
        elif mn in ("andps", "andpd", "pand"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x86_xmm_lo[{d}] &= _lo; janus_x86_xmm_hi[{d}] &= _hi; }}")
        elif mn in ("orps", "orpd", "por"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x86_xmm_lo[{d}] |= _lo; janus_x86_xmm_hi[{d}] |= _hi; }}")
        else:
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x86_xmm_lo[{d}] = (~janus_x86_xmm_lo[{d}]) & _lo; janus_x86_xmm_hi[{d}] = (~janus_x86_xmm_hi[{d}]) & _hi; }}")
        return lines, False

    if mn in ("pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtd") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn in ("pcmpeqd", "pcmpgtd"):
            cmp_op = "==" if mn == "pcmpeqd" else ">"
            cast_t = "uint32_t" if mn == "pcmpeqd" else "int32_t"
            lines.append(
                f"    {{ uint64_t _dlo = janus_x86_xmm_lo[{d}], _dhi = janus_x86_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"uint32_t _a0 = (uint32_t)_dlo, _a1 = (uint32_t)(_dlo >> 32), _a2 = (uint32_t)_dhi, _a3 = (uint32_t)(_dhi >> 32); "
                f"uint32_t _b0 = (uint32_t)_slo, _b1 = (uint32_t)(_slo >> 32), _b2 = (uint32_t)_shi, _b3 = (uint32_t)(_shi >> 32); "
                f"uint32_t _r0 = (({cast_t})_a0 {cmp_op} ({cast_t})_b0) ? 0xFFFFFFFFu : 0u; "
                f"uint32_t _r1 = (({cast_t})_a1 {cmp_op} ({cast_t})_b1) ? 0xFFFFFFFFu : 0u; "
                f"uint32_t _r2 = (({cast_t})_a2 {cmp_op} ({cast_t})_b2) ? 0xFFFFFFFFu : 0u; "
                f"uint32_t _r3 = (({cast_t})_a3 {cmp_op} ({cast_t})_b3) ? 0xFFFFFFFFu : 0u; "
                f"janus_x86_xmm_lo[{d}] = (uint64_t)_r0 | ((uint64_t)_r1 << 32); "
                f"janus_x86_xmm_hi[{d}] = (uint64_t)_r2 | ((uint64_t)_r3 << 32); }}"
            )
        elif mn == "pcmpeqw":
            lines.append(
                f"    {{ uint64_t _dlo = janus_x86_xmm_lo[{d}], _dhi = janus_x86_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"if (((_dlo >> (_i * 16u)) & 0xFFFFull) == ((_slo >> (_i * 16u)) & 0xFFFFull)) _rlo |= 0xFFFFull << (_i * 16u); "
                f"if (((_dhi >> (_i * 16u)) & 0xFFFFull) == ((_shi >> (_i * 16u)) & 0xFFFFull)) _rhi |= 0xFFFFull << (_i * 16u); }} "
                f"janus_x86_xmm_lo[{d}] = _rlo; janus_x86_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x86_xmm_lo[{d}], _dhi = janus_x86_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
                f"if (((_dlo >> (_i * 8u)) & 0xFFull) == ((_slo >> (_i * 8u)) & 0xFFull)) _rlo |= 0xFFull << (_i * 8u); "
                f"if (((_dhi >> (_i * 8u)) & 0xFFull) == ((_shi >> (_i * 8u)) & 0xFFull)) _rhi |= 0xFFull << (_i * 8u); }} "
                f"janus_x86_xmm_lo[{d}] = _rlo; janus_x86_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        sb = _x32_read_sse32(ops[1])
        if mn == "sqrtss":
            expr = "x86_sqrt_f32(_b)"
        elif mn in ("minss", "maxss"):
            sym = "<" if mn == "minss" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ float _a = x86_u32_f32((uint32_t)janus_x86_xmm_lo[{d}]), _b = x86_u32_f32({sb}); "
            f"uint32_t _ru = x86_f32_u32({expr}); "
            f"janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_ru; }}"
        )
        return lines, False

    if mn in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "sqrtsd") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        sb = _x32_read_sse64(ops[1])
        if mn == "sqrtsd":
            expr = "x86_sqrt_f64(_b)"
        elif mn in ("minsd", "maxsd"):
            sym = "<" if mn == "minsd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ double _a = x86_u64_f64(janus_x86_xmm_lo[{d}]), _b = x86_u64_f64({sb}); "
            f"janus_x86_xmm_lo[{d}] = x86_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn == "sqrtps":
            expr = "x86_sqrt_f32(_b)"
        elif mn in ("minps", "maxps"):
            sym = "<" if mn == "minps" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
            f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
            f"float _a = x86_u32_f32(x86_xmm_r32({d}u, _l)), _b = x86_u32_f32(_bu); "
            f"x86_xmm_w32({d}u, _l, x86_f32_u32({expr})); }} }}"
        )
        return lines, False

    if mn in ("addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn == "sqrtpd":
            expr = "x86_sqrt_f64(_b)"
        elif mn in ("minpd", "maxpd"):
            sym = "<" if mn == "minpd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addpd": "+", "subpd": "-", "mulpd": "*", "divpd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"double _a = x86_u64_f64(janus_x86_xmm_lo[{d}]), _b = x86_u64_f64(_slo); janus_x86_xmm_lo[{d}] = x86_f64_u64({expr}); "
            f"_a = x86_u64_f64(janus_x86_xmm_hi[{d}]); _b = x86_u64_f64(_shi); janus_x86_xmm_hi[{d}] = x86_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("ucomiss", "comiss") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        sb = _x32_read_sse32(ops[1])
        lines.append(f"    x86_ucomi_flags(c, (double)x86_u32_f32((uint32_t)janus_x86_xmm_lo[{d}]), (double)x86_u32_f32({sb}));")
        return lines, False

    if mn in ("ucomisd", "comisd") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        sb = _x32_read_sse64(ops[1])
        lines.append(f"    x86_ucomi_flags(c, x86_u64_f64(janus_x86_xmm_lo[{d}]), x86_u64_f64({sb}));")
        return lines, False

    _cmp_preds = {
        "eq": "(_a == _b)", "lt": "(_a < _b)", "le": "(_a <= _b)",
        "unord": "((_a != _a) || (_b != _b))", "neq": "(_a != _b)",
        "nlt": "(!(_a < _b))", "nle": "(!(_a <= _b))", "ord": "((_a == _a) && (_b == _b))",
    }
    _cmp_imm_map = ("eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord")
    if (mn.startswith("cmp") and (mn.endswith("ss") or mn.endswith("sd"))):
        is_d = mn.endswith("sd")
        pred_key = mn[3:-2]
        if pred_key == "" and len(ops) == 3:
            pred_key = _cmp_imm_map[ops[2].imm & 7]
        if pred_key in _cmp_preds and len(ops) >= 2:
            d = _x32_xmm_idx(ops[0])
            cond = _cmp_preds[pred_key]
            if is_d:
                sb = _x32_read_sse64(ops[1])
                lines.append(
                    f"    {{ double _a = x86_u64_f64(janus_x86_xmm_lo[{d}]), _b = x86_u64_f64({sb}); "
                    f"janus_x86_xmm_lo[{d}] = {cond} ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
                )
            else:
                sb = _x32_read_sse32(ops[1])
                lines.append(
                    f"    {{ float _a = x86_u32_f32((uint32_t)janus_x86_xmm_lo[{d}]), _b = x86_u32_f32({sb}); "
                    f"uint32_t _m = {cond} ? 0xFFFFFFFFu : 0u; "
                    f"janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_m; }}"
                )
            return lines, False

    if mn in ("cvtsi2ss", "cvtsi2sd") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        src_e, _ = _op_read(ops[1], force_bits=32)
        if mn == "cvtsi2ss":
            lines.append(
                f"    {{ uint32_t _u = x86_f32_u32((float)(int32_t)({src_e})); "
                f"janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
            )
        else:
            lines.append(f"    janus_x86_xmm_lo[{d}] = x86_f64_u64((double)(int32_t)({src_e}));")
        return lines, False

    if mn in ("cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si") and len(ops) == 2:
        is_d = mn in ("cvttsd2si", "cvtsd2si")
        src_f = f"x86_u64_f64({_x32_read_sse64(ops[1])})" if is_d else f"(double)x86_u32_f32({_x32_read_sse32(ops[1])})"
        lines.append("    " + _op_write(ops[0], f"(uint32_t)x86_cvt_int(c, ({src_f}), 32, {int('cvtt' in mn)})", force_bits=32))
        return lines, False

    if mn == "cvtss2sd" and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lines.append(f"    janus_x86_xmm_lo[{d}] = x86_f64_u64((double)x86_u32_f32({_x32_read_sse32(ops[1])}));")
        return lines, False

    if mn == "cvtsd2ss" and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lines.append(
            f"    {{ uint32_t _u = x86_f32_u32((float)x86_u64_f64({_x32_read_sse64(ops[1])})); "
            f"janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
        )
        return lines, False

    if mn in ("shufps", "pshufd") and len(ops) == 3:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "pshufd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; uint32_t _s[4] = {{ "
                f"(uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x86_xmm_lo[{d}] = (uint64_t)_s[{imm & 3}] | ((uint64_t)_s[{(imm >> 2) & 3}] << 32); "
                f"janus_x86_xmm_hi[{d}] = (uint64_t)_s[{(imm >> 4) & 3}] | ((uint64_t)_s[{(imm >> 6) & 3}] << 32); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x86_xmm_lo[{d}], _dhi = janus_x86_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"uint32_t _a[4] = {{ (uint32_t)_dlo, (uint32_t)(_dlo >> 32), (uint32_t)_dhi, (uint32_t)(_dhi >> 32) }}; "
                f"uint32_t _b[4] = {{ (uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x86_xmm_lo[{d}] = (uint64_t)_a[{imm & 3}] | ((uint64_t)_a[{(imm >> 2) & 3}] << 32); "
                f"janus_x86_xmm_hi[{d}] = (uint64_t)_b[{(imm >> 4) & 3}] | ((uint64_t)_b[{(imm >> 6) & 3}] << 32); }}"
            )
        return lines, False

    if mn in ("unpcklps", "unpckhps", "punpckldq", "punpckhdq", "unpcklpd", "unpckhpd", "punpcklqdq", "punpckhqdq") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn in ("unpcklpd", "punpcklqdq"):
            lines.append(f"    janus_x86_xmm_hi[{d}] = {lo_e};")
        elif mn in ("unpckhpd", "punpckhqdq"):
            lines.append(f"    {{ uint64_t _shi = {hi_e}; janus_x86_xmm_lo[{d}] = janus_x86_xmm_hi[{d}]; janus_x86_xmm_hi[{d}] = _shi; }}")
        elif mn in ("unpcklps", "punpckldq"):
            lines.append(
                f"    {{ uint64_t _dlo = janus_x86_xmm_lo[{d}], _slo = {lo_e}; "
                f"janus_x86_xmm_lo[{d}] = (_dlo & 0xFFFFFFFFull) | ((_slo & 0xFFFFFFFFull) << 32); "
                f"janus_x86_xmm_hi[{d}] = (_dlo >> 32) | ((_slo >> 32) << 32); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dhi = janus_x86_xmm_hi[{d}], _shi = {hi_e}; "
                f"janus_x86_xmm_lo[{d}] = (_dhi & 0xFFFFFFFFull) | ((_shi & 0xFFFFFFFFull) << 32); "
                f"janus_x86_xmm_hi[{d}] = (_dhi >> 32) | ((_shi >> 32) << 32); }}"
            )
        return lines, False

    if mn in ("pslld", "psrld", "psrad", "psllq", "psrlq", "pslldq", "psrldq") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        if ops[1].type == X.X86_OP_IMM:
            sh = ops[1].imm & 0xFF
            if mn == "pslldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x86_xmm_lo[{d}] = 0ull; janus_x86_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x86_xmm_hi[{d}] = janus_x86_xmm_lo[{d}] << {(bsh - 8) * 8}u; janus_x86_xmm_lo[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x86_xmm_hi[{d}] = (janus_x86_xmm_hi[{d}] << {bsh * 8}u) | (janus_x86_xmm_lo[{d}] >> {(8 - bsh) * 8}u); janus_x86_xmm_lo[{d}] <<= {bsh * 8}u;")
            elif mn == "psrldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x86_xmm_lo[{d}] = 0ull; janus_x86_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x86_xmm_lo[{d}] = janus_x86_xmm_hi[{d}] >> {(bsh - 8) * 8}u; janus_x86_xmm_hi[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x86_xmm_lo[{d}] = (janus_x86_xmm_lo[{d}] >> {bsh * 8}u) | (janus_x86_xmm_hi[{d}] << {(8 - bsh) * 8}u); janus_x86_xmm_hi[{d}] >>= {bsh * 8}u;")
            elif mn in ("psllq", "psrlq"):
                if sh >= 64:
                    lines.append(f"    janus_x86_xmm_lo[{d}] = 0ull; janus_x86_xmm_hi[{d}] = 0ull;")
                else:
                    op_s = "<<" if mn == "psllq" else ">>"
                    lines.append(f"    janus_x86_xmm_lo[{d}] {op_s}= {sh}u; janus_x86_xmm_hi[{d}] {op_s}= {sh}u;")
            else:
                if sh >= 32:
                    if mn == "psrad":
                        lines.append(
                            f"    for (unsigned _l = 0u; _l < 4u; ++_l) x86_xmm_w32({d}u, _l, ((int32_t)x86_xmm_r32({d}u, _l) < 0) ? 0xFFFFFFFFu : 0u);"
                        )
                    else:
                        lines.append(f"    janus_x86_xmm_lo[{d}] = 0ull; janus_x86_xmm_hi[{d}] = 0ull;")
                elif mn == "pslld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x86_xmm_w32({d}u, _l, x86_xmm_r32({d}u, _l) << {sh}u);")
                elif mn == "psrld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x86_xmm_w32({d}u, _l, x86_xmm_r32({d}u, _l) >> {sh}u);")
                else:
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x86_xmm_w32({d}u, _l, (uint32_t)((int32_t)x86_xmm_r32({d}u, _l) >> {sh}u));")
            return lines, False

    if mn in ("cvtdq2ps", "cvttps2dq", "cvtps2dq", "cvtps2pd", "cvtpd2ps", "cvtdq2pd", "cvttpd2dq", "cvtpd2dq") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        if mn == "cvtdq2ps":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"int32_t _iv = (int32_t)(uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x86_xmm_w32({d}u, _l, x86_f32_u32((float)_iv)); }} }}"
            )
        elif mn in ("cvttps2dq", "cvtps2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _fu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x86_xmm_w32({d}u, _l, (uint32_t)(int32_t)x86_u32_f32(_fu)); }} }}"
            )
        elif mn == "cvtdq2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x86_xmm_lo[{d}] = x86_f64_u64((double)(int32_t)(uint32_t)_slo); "
                f"janus_x86_xmm_hi[{d}] = x86_f64_u64((double)(int32_t)(uint32_t)(_slo >> 32)); }}"
            )
        elif mn in ("cvttpd2dq", "cvtpd2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x86_xmm_lo[{d}] = (uint64_t)(uint32_t)(int32_t)x86_u64_f64(_slo) | ((uint64_t)(uint32_t)(int32_t)x86_u64_f64(_shi) << 32); "
                f"janus_x86_xmm_hi[{d}] = 0ull; }}"
            )
        elif mn == "cvtps2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x86_xmm_lo[{d}] = x86_f64_u64((double)x86_u32_f32((uint32_t)_slo)); "
                f"janus_x86_xmm_hi[{d}] = x86_f64_u64((double)x86_u32_f32((uint32_t)(_slo >> 32))); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x86_xmm_lo[{d}] = (uint64_t)x86_f32_u32((float)x86_u64_f64(_slo)) | ((uint64_t)x86_f32_u32((float)x86_u64_f64(_shi)) << 32); "
                f"janus_x86_xmm_hi[{d}] = 0ull; }}"
            )
        return lines, False

    if mn in ("paddd", "psubd", "pmulld") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        sym = {"paddd": "+", "psubd": "-", "pmulld": "*"}[mn]
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
            f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
            f"x86_xmm_w32({d}u, _l, (uint32_t)(x86_xmm_r32({d}u, _l) {sym} _bu)); }} }}"
        )
        return lines, False

    if mn in ("paddq", "psubq") and len(ops) == 2:
        d = _x32_xmm_idx(ops[0])
        lo_e, hi_e = _x32_read_xmm128(ops[1])
        sym = "+" if mn == "paddq" else "-"
        lines.append(f"    janus_x86_xmm_lo[{d}] {sym}= ({lo_e}); janus_x86_xmm_hi[{d}] {sym}= ({hi_e});")
        return lines, False

    if mn in ("movhps", "movlps", "movhpd", "movlpd") and len(ops) == 2:
        is_hi = mn in ("movhps", "movhpd")
        if ops[0].type == X.X86_OP_REG:
            d = _x32_xmm_idx(ops[0])
            ea = _ea_expr(ops[1])
            arr = "janus_x86_xmm_hi" if is_hi else "janus_x86_xmm_lo"
            lines.append(f"    {arr}[{d}] = x86_mem_r64(c->bus, {ea});")
        else:
            s = _x32_xmm_idx(ops[1])
            ea = _ea_expr(ops[0])
            arr = "janus_x86_xmm_hi" if is_hi else "janus_x86_xmm_lo"
            lines.append(f"    x86_mem_w64(c->bus, {ea}, {arr}[{s}]);")
        return lines, False

    # x87 FPU stack instructions (32-bit Linux i386 / Win32 PE32 userland & CRT)
    def _x87_st_idx(op) -> int:
        if op.type == X.X86_OP_REG:
            rn = ins.cs_insn.reg_name(op.reg)
            if rn.startswith("st(") and rn.endswith(")"):
                return int(rn[3:-1])
            if rn == "st":
                return 0
        return 0

    def _x87_read_mem_f(op) -> str:
        ea = _ea_expr(op)
        if op.size == 4:
            return f"(double)x86_u32_f32(janus_mem_r32(c->bus, {ea}))"
        if op.size == 10:
            return f"x86_read_f80(c->bus, {ea})"
        return f"x86_u64_f64(x86_mem_r64(c->bus, {ea}))"

    def _x87_read_mem_i(op) -> str:
        ea = _ea_expr(op)
        if op.size == 2:
            return f"(double)(int16_t)janus_mem_r16(c->bus, {ea})"
        if op.size == 8:
            return f"(double)(int64_t)x86_mem_r64(c->bus, {ea})"
        return f"(double)(int32_t)janus_mem_r32(c->bus, {ea})"

    if mn in ("fwait", "wait", "fnop", "fnclex", "fclex", "fninit", "finit", "emms"):
        if mn in ("fninit", "finit"):
            lines.append("    janus_x86_fpu_top = 0; c->fp_cw_set = 1; janus_x86_fpu_cw = 0x037Fu; janus_x86_fpu_sw = 0u;")
        return lines, False
    if mn == "fldz":
        lines.append("    x86_fpu_push(0.0);")
        return lines, False
    if mn == "fld1":
        lines.append("    x86_fpu_push(1.0);")
        return lines, False
    if mn == "fld" and len(ops) == 1:
        if ops[0].type == X.X86_OP_MEM:
            lines.append(f"    x86_fpu_push({_x87_read_mem_f(ops[0])});")
        else:
            lines.append(f"    x86_fpu_push(*x86_fpu_reg({_x87_st_idx(ops[0])}));")
        return lines, False
    if mn == "fild" and len(ops) == 1:
        lines.append(f"    x86_fpu_push({_x87_read_mem_i(ops[0])});")
        return lines, False
    if mn in ("fst", "fstp") and len(ops) == 1:
        pop = (mn == "fstp")
        if ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr(ops[0])
            val_e = "x86_fpu_pop()" if pop else "*x86_fpu_reg(0)"
            if ops[0].size == 4:
                lines.append(f"    janus_mem_w32(c->bus, {ea}, x86_f32_u32((float)({val_e})));")
            elif ops[0].size == 10:
                lines.append(f"    x86_write_f80(c->bus, {ea}, {val_e});")
            else:
                lines.append(f"    x86_mem_w64(c->bus, {ea}, x86_f64_u64({val_e}));")
        else:
            idx = _x87_st_idx(ops[0])
            if pop:
                lines.append(f"    {{ double _v = *x86_fpu_reg(0); *x86_fpu_reg({idx}) = _v; (void)x86_fpu_pop(); }}")
            else:
                lines.append(f"    *x86_fpu_reg({idx}) = *x86_fpu_reg(0);")
        return lines, False
    if mn in ("fist", "fistp", "fisttp") and len(ops) == 1:
        ea = _ea_expr(ops[0])
        val_e = "x86_fpu_pop()" if mn != "fist" else "*x86_fpu_reg(0)"
        if ops[0].size == 2:
            lines.append(f"    janus_mem_w16(c->bus, {ea}, (uint16_t)(int16_t)({val_e}));")
        elif ops[0].size == 8:
            lines.append(f"    x86_mem_w64(c->bus, {ea}, (uint64_t)(int64_t)({val_e}));")
        else:
            lines.append(f"    janus_mem_w32(c->bus, {ea}, (uint32_t)(int32_t)({val_e}));")
        return lines, False
    if mn == "fxch":
        idx = _x87_st_idx(ops[0]) if ops else 1
        lines.append(f"    {{ double _t = *x86_fpu_reg(0); *x86_fpu_reg(0) = *x86_fpu_reg({idx}); *x86_fpu_reg({idx}) = _t; }}")
        return lines, False
    if mn == "fchs":
        lines.append("    *x86_fpu_reg(0) = -(*x86_fpu_reg(0));")
        return lines, False
    if mn == "fabs":
        lines.append("    if (*x86_fpu_reg(0) < 0.0) *x86_fpu_reg(0) = -(*x86_fpu_reg(0));")
        return lines, False
    if mn == "fsqrt":
        lines.append("    *x86_fpu_reg(0) = x86_sqrt_f64(*x86_fpu_reg(0));")
        return lines, False
    if mn in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp",
              "fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
        pop = mn.endswith("p")
        is_int = mn.startswith("fi")
        base_op = mn[2:] if is_int else (mn[1:-1] if pop else mn[1:])
        rev = base_op.endswith("r")
        op_s = {"add": "+", "sub": "-", "subr": "-", "mul": "*", "div": "/", "divr": "/"}[base_op]
        if len(ops) == 0:
            if rev:
                lines.append(f"    {{ double _a = *x86_fpu_reg(0), _b = *x86_fpu_reg(1); *x86_fpu_reg(1) = _a {op_s} _b; (void)x86_fpu_pop(); }}")
            else:
                lines.append(f"    {{ double _a = *x86_fpu_reg(0), _b = *x86_fpu_reg(1); *x86_fpu_reg(1) = _b {op_s} _a; (void)x86_fpu_pop(); }}")
        elif len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
            rhs = _x87_read_mem_i(ops[0]) if is_int else _x87_read_mem_f(ops[0])
            if rev:
                lines.append(f"    *x86_fpu_reg(0) = ({rhs}) {op_s} (*x86_fpu_reg(0));")
            else:
                lines.append(f"    *x86_fpu_reg(0) = (*x86_fpu_reg(0)) {op_s} ({rhs});")
        else:
            d_idx = _x87_st_idx(ops[0])
            s_idx = _x87_st_idx(ops[1]) if len(ops) == 2 else 0
            if rev:
                lines.append(f"    *x86_fpu_reg({d_idx}) = (*x86_fpu_reg({s_idx})) {op_s} (*x86_fpu_reg({d_idx}));")
            else:
                lines.append(f"    *x86_fpu_reg({d_idx}) = (*x86_fpu_reg({d_idx})) {op_s} (*x86_fpu_reg({s_idx}));")
            if pop:
                lines.append("    (void)x86_fpu_pop();")
        return lines, False
    if mn in ("fucomi", "fucomip", "fcomi", "fcomip"):
        idx = _x87_st_idx(ops[1]) if len(ops) == 2 else (_x87_st_idx(ops[0]) if len(ops) == 1 else 1)
        lines.append(f"    x86_ucomi_flags(c, *x86_fpu_reg(0), *x86_fpu_reg({idx}));")
        if mn.endswith("p"):
            lines.append("    (void)x86_fpu_pop();")
        return lines, False
    if mn in ("fnstcw", "fstcw") and len(ops) == 1:
        lines.append(f"    janus_mem_w16(c->bus, {_ea_expr(ops[0])}, (c->fp_cw_set ? janus_x86_fpu_cw : 0x037Fu));")
        return lines, False
    if mn == "fldcw" and len(ops) == 1:
        lines.append(f"    c->fp_cw_set = 1; janus_x86_fpu_cw = janus_mem_r16(c->bus, {_ea_expr(ops[0])});")
        return lines, False
    if mn in ("fnstsw", "fstsw") and len(ops) == 1:
        if ops[0].type == X.X86_OP_REG:
            lines.append("    c->r[X86_EAX] = (c->r[X86_EAX] & 0xFFFF0000u) | (uint32_t)janus_x86_fpu_sw;")
        else:
            lines.append(f"    janus_mem_w16(c->bus, {_ea_expr(ops[0])}, janus_x86_fpu_sw);")
        return lines, False

    if mn in ("int3", "ud2", "hlt"):
        lines.append(f"    c->halted = 1; c->eip = 0x{ins.address:08x}u; return;")
        return lines, True

    raise UnsupportedInstructionError(
        f"Unsupported x86-32 instruction at 0x{ins.address:08x}: {ins.mnemonic} {ins.op_str} [{hex_bytes}]"
    )


def lift_x86_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    extra_seeds: Optional[List[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift an x86-32 PE32 or LE driver into a self-contained portable C translation unit."""
    if driver.arch != "x86_32":
        raise ValueError(f"lift_x86_driver requires x86_32 driver, got {driver.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in driver.name.lower())
    insns, leaders = discover_x86_blocks(driver, extra_seeds=extra_seeds)
    leader_set = set(leaders)

    # Group instructions into basic blocks
    blocks: Dict[int, List[DecodedInsn]] = {}
    for l_va in leaders:
        blk: List[DecodedInsn] = []
        va = l_va
        while va in insns:
            if va != l_va and va in leader_set:
                break
            ins = insns[va]
            blk.append(ins)
            _, base_mn = _strip_prefix_mn(ins.mnemonic)
            if (base_mn in ("ret", "retf", "jmp", "call", "int3", "ud2", "hlt", "loop", "loope", "loopne", "jecxz")
                    or base_mn in JCC_MAP
                    or (ins.vmm_site and ins.vmm_site.is_jmp)):
                break
            va += ins.size
        blocks[l_va] = blk

    out: List[str] = []
    out.append(f"/* JANUS-AOT Lifted x86-32 Driver: {driver.name} */")
    out.append(f"/* Format: {driver.fmt} | Arch: {driver.arch} | Input SHA-256: {driver.sha256} */")
    out.append(f"/* ImageBase: 0x{driver.image_base:08x} | EntryVA: 0x{driver.entry_va:08x} | Blocks: {len(leaders)} | Insns: {len(insns)} */")
    out.append("")
    out.append(RUNTIME_HEADER)
    out.append(_X86_SSE_HELPERS)
    out.append("")

    # Metadata & Import table constants
    out.append(f"#define {pfx.upper()}_IMAGE_BASE  0x{driver.image_base:08x}u")
    out.append(f"#define {pfx.upper()}_IMAGE_SIZE  0x{len(driver.image):08x}u")
    out.append(f"#define {pfx.upper()}_ENTRY_VA    0x{driver.entry_va:08x}u")
    out.append(f"#define {pfx.upper()}_IMPORT_COUNT {len(driver.imports)}u")
    out.append(f"#define {pfx.upper()}_BLOCK_COUNT  {len(leaders)}u")
    out.append("")

    if driver.imports:
        out.append(f"static const char *const {pfx}_import_names[{len(driver.imports)}] = {{")
        for ie in driver.imports:
            out.append(f'    /* {ie.index:3d} @ 0x{ie.iat_va:08x} */ "{ie.full_name}",')
        out.append("};")
        out.append("")

    if embed_image:
        # Pre-populate PE IAT slots with synthetic import thunk VAs (JANUS_IMPORT_BASE | index)
        # so hoisted indirect import calls (`mov reg, [IAT]; call reg`) dispatch through on_import.
        img_buf = bytearray(driver.image)
        for ie in driver.imports:
            rva = ie.iat_va - driver.image_base
            if 0 <= rva <= len(img_buf) - 4:
                struct.pack_into("<I", img_buf, rva, 0xFF000000 | (ie.index & 0x00FFFFFF))
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(img_buf)}] = {{")
        for i in range(0, len(img_buf), 16):
            chunk = img_buf[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Forward declarations
    out.append("static void janus_x86_dispatch(janus_x86_cpu_t *c);")
    for l_va in leaders:
        out.append(f"static JANUS_NOINLINE void B_{l_va:08x}(janus_x86_cpu_t *c);")
    out.append("")

    # Emit each basic block
    unsupported: List[str] = []
    for l_va in leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void B_{l_va:08x}(janus_x86_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for idx, ins in enumerate(blk):
            try:
                stmt_lines, term = _emit_insn_x86(ins, driver, leader_set, idx == len(blk) - 1)
                out.extend(stmt_lines)
                terminated = term
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(f"    c->halted = -1; c->eip = 0x{ins.address:08x}u; return;")
                terminated = True
                break
        if not terminated and blk:
            fall_va = blk[-1].address + blk[-1].size
            if fall_va in leader_set:
                out.append(f"    JANUS_MUSTTAIL return B_{fall_va:08x}(c);")
            else:
                out.append(f"    c->eip = 0x{fall_va:08x}u; JANUS_MUSTTAIL return janus_x86_dispatch(c);")
        out.append("}")
        out.append("")

    # Sorted dispatch table + binary search dispatcher
    out.append("typedef void (*janus_x86_blk_fn)(janus_x86_cpu_t *c);")
    out.append("typedef struct { uint32_t va; janus_x86_blk_fn fn; } janus_x86_map_entry_t;")
    out.append(f"static const janus_x86_map_entry_t {pfx}_block_map[{max(1, len(leaders))}] = {{")
    for l_va in leaders:
        out.append(f"    {{ 0x{l_va:08x}u, B_{l_va:08x} }},")
    if not leaders:
        out.append("    { 0u, (janus_x86_blk_fn)0 },")
    out.append("};")
    out.append("")
    out.append("static void janus_x86_dispatch(janus_x86_cpu_t *c) {")
    out.append("    if (c->halted) { return; }")
    out.append("    uint32_t target = c->eip;")
    out.append("    if (target == JANUS_RET_SENTINEL) { return; }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        if (c->on_import) c->on_import(c, target & 0x00FFFFFFu);")
    out.append("        if (c->halted) { return; }")
    out.append("        JANUS_MUSTTAIL return janus_x86_dispatch(c);")
    out.append("    }")
    out.append(f"    size_t lo = 0, hi = {len(leaders)}u;")
    out.append("    while (lo < hi) {")
    out.append("        size_t mid = lo + ((hi - lo) >> 1);")
    out.append(f"        uint32_t v = {pfx}_block_map[mid].va;")
    out.append(f"        if (v == target) {{ JANUS_MUSTTAIL return {pfx}_block_map[mid].fn(c); }}")
    out.append("        if (v < target) lo = mid + 1; else hi = mid;")
    out.append("    }")
    out.append("    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("    c->halted = -2;")
    out.append("}")
    out.append("")
    out.append(f"static void {pfx}_call(janus_x86_cpu_t *c, uint32_t fn_va) {{")
    out.append("    x86_push32(c, JANUS_RET_SENTINEL);")
    out.append("    c->eip = fn_va;")
    out.append("    janus_x86_dispatch(c);")
    out.append("}")
    out.append("")

    vmm_list = sorted({s.service_id for s in driver.vmm_calls.values()})
    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(leaders),
        insn_count=len(insns),
        discovered_vas=leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=vmm_list,
        unsupported=unsupported,
    )
