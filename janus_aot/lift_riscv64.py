"""Clean-room Linux RISC-V 64-bit (RV64IMAC + Zba/Zbb/Zbs/Zicond) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts 64-bit little-endian RISC-V ELF binaries (arch="riscv64") into readable,
deterministic, freestanding portable C with:
  - Exact architectural bitfield decoding for both 32-bit RV64IMA (+ Zba/Zbb/Zbs/Zicond/Zicsr/Zifencei)
    and 16-bit compressed RV64C (RVC) instructions, paired with Capstone
    disassembly comments (`/* <va:016x>: <hex> | <disasm> */`)
  - Fixed-point recursive descent CFG discovery across mixed 16-bit/32-bit
    instruction boundaries, seeded from entry_va, executable exports,
    relocation targets, AUIPC+ADDI/JALR code pointers, and extra_roots
  - One JANUS_NOINLINE C function per basic block (`<pfx>_bb_<va:016x>`) with
    1-arg JANUS_MUSTTAIL tail calls to direct target blocks and the central
    fail-closed dispatcher (`<pfx>_dispatch_pc`)
  - Synthetic kernel import dispatch (`JANUS_RV64_IMPORT_BASE` -> `c->on_import`,
    returning to `c->x[1]` (`ra`))
  - Fail-closed strict lifting (`strict=True`) and fail-closed runtime dispatch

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


_ABI_REGS = (
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
)


_RV64_EXTRA_HELPERS = r'''#ifndef JANUS_RV64_EXTRA_HELPERS
#define JANUS_RV64_EXTRA_HELPERS
JANUS_INLINE uint64_t rv64_divw(uint32_t a, uint32_t b) {
    if (b == 0u) return ~0ull;
    if ((int32_t)a == INT32_MIN && (int32_t)b == -1) return (uint64_t)(int64_t)INT32_MIN;
    return (uint64_t)(int64_t)((int32_t)a / (int32_t)b);
}
JANUS_INLINE uint64_t rv64_divuw(uint32_t a, uint32_t b) {
    if (b == 0u) return ~0ull;
    return (uint64_t)(int64_t)(int32_t)(a / b);
}
JANUS_INLINE uint64_t rv64_remw(uint32_t a, uint32_t b) {
    if (b == 0u) return (uint64_t)(int64_t)(int32_t)a;
    if ((int32_t)a == INT32_MIN && (int32_t)b == -1) return 0ull;
    return (uint64_t)(int64_t)((int32_t)a % (int32_t)b);
}
JANUS_INLINE uint64_t rv64_remuw(uint32_t a, uint32_t b) {
    if (b == 0u) return (uint64_t)(int64_t)(int32_t)a;
    return (uint64_t)(int64_t)(int32_t)(a % b);
}
JANUS_INLINE uint64_t rv64_rol64(uint64_t v, uint32_t sh) {
    sh &= 63u;
    return sh ? ((v << sh) | (v >> (64u - sh))) : v;
}
JANUS_INLINE uint64_t rv64_ror64(uint64_t v, uint32_t sh) {
    sh &= 63u;
    return sh ? ((v >> sh) | (v << (64u - sh))) : v;
}
JANUS_INLINE uint64_t rv64_rol32(uint32_t v, uint32_t sh) {
    sh &= 31u;
    uint32_t r = sh ? ((v << sh) | (v >> (32u - sh))) : v;
    return (uint64_t)(int64_t)(int32_t)r;
}
JANUS_INLINE uint64_t rv64_ror32(uint32_t v, uint32_t sh) {
    sh &= 31u;
    uint32_t r = sh ? ((v >> sh) | (v << (32u - sh))) : v;
    return (uint64_t)(int64_t)(int32_t)r;
}
JANUS_INLINE uint64_t rv64_clz64(uint64_t v) {
    if (!v) return 64ull;
    uint64_t n = 0ull;
    while ((v & (1ull << 63)) == 0ull) { v <<= 1; n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_ctz64(uint64_t v) {
    if (!v) return 64ull;
    uint64_t n = 0ull;
    while ((v & 1ull) == 0ull) { v >>= 1; n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_cpop64(uint64_t v) {
    uint64_t n = 0ull;
    while (v) { v &= (v - 1ull); n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_clz32(uint32_t v) {
    if (!v) return 32ull;
    uint64_t n = 0ull;
    while ((v & 0x80000000u) == 0u) { v <<= 1; n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_ctz32(uint32_t v) {
    if (!v) return 32ull;
    uint64_t n = 0ull;
    while ((v & 1u) == 0u) { v >>= 1; n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_cpop32(uint32_t v) {
    uint64_t n = 0ull;
    while (v) { v &= (v - 1u); n++; }
    return n;
}
JANUS_INLINE uint64_t rv64_rev8(uint64_t v) {
    return ((v & 0x00000000000000FFull) << 56) |
           ((v & 0x000000000000FF00ull) << 40) |
           ((v & 0x0000000000FF0000ull) << 24) |
           ((v & 0x00000000FF000000ull) << 8)  |
           ((v & 0x000000FF00000000ull) >> 8)  |
           ((v & 0x0000FF0000000000ull) >> 24) |
           ((v & 0x00FF000000000000ull) >> 40) |
           ((v & 0xFF00000000000000ull) >> 56);
}
JANUS_INLINE uint64_t rv64_orcb(uint64_t v) {
    uint64_t r = 0ull;
    for (unsigned i = 0u; i < 64u; i += 8u) {
        if ((v >> i) & 0xFFull) r |= (0xFFull << i);
    }
    return r;
}
#endif /* JANUS_RV64_EXTRA_HELPERS */'''


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _u64(val: int) -> str:
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}ull"


def _u32(val: int) -> str:
    return f"0x{val & 0xFFFFFFFF:x}u"


def _bname(pfx: str, va: int) -> str:
    return f"{pfx}_bb_{va & 0xFFFFFFFFFFFFFFFF:016x}"


def _r(idx: int) -> str:
    return "0ull" if (idx & 31) == 0 else f"rv64_r(c, {idx & 31})"


def _w(idx: int, expr: str) -> str:
    idx &= 31
    if idx == 0:
        return f"(void)({expr});"
    return f"rv64_w(c, {idx}, {expr});"


def _ea(rs1: int, imm: int) -> str:
    base = _r(rs1)
    if imm == 0:
        return base
    if base == "0ull":
        return _u64(imm)
    return f"({base} + {_u64(imm)})"


def _jump_direct(
    pfx: str,
    target: int,
    leader_set: Set[int],
    dispatch_pc_fn: str,
    avoid_self_va: Optional[int] = None,
) -> str:
    t = target & 0xFFFFFFFFFFFFFFFF
    if t in leader_set and t != avoid_self_va:
        return f"JANUS_MUSTTAIL return {_bname(pfx, t)}(c);"
    return f"c->pc = {_u64(t)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"


@dataclass
class DecodedRv64:
    va: int
    size: int  # 2 (RVC) or 4 (RV64IMA)
    raw_word: int  # 16-bit or 32-bit LE word
    disasm: str
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0
    is_term: bool = False
    has_fallthrough: bool = True
    branch_target: Optional[int] = None
    is_call: bool = False
    is_indirect: bool = False
    is_mem_base: bool = False
    unsupported_reason: Optional[str] = None

    @property
    def hex_str(self) -> str:
        return f"{self.raw_word:04x}" if self.size == 2 else f"{self.raw_word:08x}"


def _disasm_bytes(md: Any, raw: bytes, va: int) -> str:
    if md is not None:
        for ins in md.disasm(raw, va):
            if ins.op_str:
                return f"{ins.mnemonic} {ins.op_str}"
            return ins.mnemonic
    return ""


def _fallback_disasm(op: str, rd: int, rs1: int, rs2: int, imm: int) -> str:
    if not op:
        return "<unknown>"
    return f"{op} {_ABI_REGS[rd & 31]}, {_ABI_REGS[rs1 & 31]}, {_ABI_REGS[rs2 & 31]} ({imm})"


def _decode_rvc(va: int, half: int, cs_disasm: str) -> DecodedRv64:
    """Decode a 16-bit RV64C compressed instruction into a canonical DecodedRv64."""
    def mk(
        op: str,
        *,
        rd: int = 0,
        rs1: int = 0,
        rs2: int = 0,
        imm: int = 0,
        is_term: bool = False,
        has_fallthrough: bool = True,
        branch_target: Optional[int] = None,
        is_call: bool = False,
        is_indirect: bool = False,
        is_mem_base: bool = False,
    ) -> DecodedRv64:
        dis = cs_disasm or _fallback_disasm(op, rd, rs1, rs2, imm)
        return DecodedRv64(
            va=va, size=2, raw_word=half, disasm=dis, op=op,
            rd=rd, rs1=rs1, rs2=rs2, imm=imm,
            is_term=is_term, has_fallthrough=has_fallthrough,
            branch_target=branch_target, is_call=is_call,
            is_indirect=is_indirect, is_mem_base=is_mem_base,
        )

    def unsup(reason: str) -> DecodedRv64:
        dis = cs_disasm or f".half 0x{half:04x}"
        return DecodedRv64(
            va=va, size=2, raw_word=half, disasm=dis, op="",
            is_term=True, has_fallthrough=False,
            unsupported_reason=f"Unsupported RVC instruction at 0x{va:016x}: 0x{half:04x} ({dis}) [{reason}]",
        )

    if half == 0:
        return unsup("illegal zero halfword")

    op2 = half & 0x3
    funct3 = (half >> 13) & 0x7

    # Quadrant 0 (op2 == 00)
    if op2 == 0:
        rdp = 8 + ((half >> 2) & 0x7)
        rs1p = 8 + ((half >> 7) & 0x7)
        if funct3 == 0:  # c.addi4spn
            nzuimm = (
                (((half >> 11) & 0x3) << 4)
                | (((half >> 7) & 0xF) << 6)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 5) & 0x1) << 3)
            )
            if nzuimm == 0:
                return unsup("c.addi4spn nzuimm=0")
            return mk("addi", rd=rdp, rs1=2, imm=nzuimm)
        if funct3 == 2:  # c.lw
            uimm = (
                (((half >> 10) & 0x7) << 3)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 5) & 0x1) << 6)
            )
            return mk("lw", rd=rdp, rs1=rs1p, imm=uimm, is_mem_base=True)
        if funct3 == 3:  # c.ld (RV64C)
            uimm = (((half >> 10) & 0x7) << 3) | (((half >> 5) & 0x3) << 6)
            return mk("ld", rd=rdp, rs1=rs1p, imm=uimm, is_mem_base=True)
        if funct3 == 6:  # c.sw
            uimm = (
                (((half >> 10) & 0x7) << 3)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 5) & 0x1) << 6)
            )
            return mk("sw", rs1=rs1p, rs2=rdp, imm=uimm, is_mem_base=True)
        if funct3 == 7:  # c.sd (RV64C)
            uimm = (((half >> 10) & 0x7) << 3) | (((half >> 5) & 0x3) << 6)
            return mk("sd", rs1=rs1p, rs2=rdp, imm=uimm, is_mem_base=True)
        return unsup(f"q0 funct3={funct3}")

    # Quadrant 1 (op2 == 01)
    if op2 == 1:
        rd = (half >> 7) & 0x1F
        imm6_raw = (((half >> 12) & 0x1) << 5) | ((half >> 2) & 0x1F)
        imm6 = _sext(imm6_raw, 6)
        if funct3 == 0:  # c.nop / c.addi
            if rd == 0:
                return mk("nop")
            return mk("addi", rd=rd, rs1=rd, imm=imm6)
        if funct3 == 1:  # c.addiw (RV64C)
            if rd == 0:
                return unsup("c.addiw rd=0")
            return mk("addiw", rd=rd, rs1=rd, imm=imm6)
        if funct3 == 2:  # c.li
            if rd == 0:
                return mk("nop")
            return mk("addi", rd=rd, rs1=0, imm=imm6)
        if funct3 == 3:
            if rd == 2:  # c.addi16sp
                nzimm = _sext(
                    (((half >> 12) & 0x1) << 9)
                    | (((half >> 6) & 0x1) << 4)
                    | (((half >> 5) & 0x1) << 6)
                    | (((half >> 3) & 0x3) << 7)
                    | (((half >> 2) & 0x1) << 5),
                    10,
                )
                if nzimm == 0:
                    return unsup("c.addi16sp nzimm=0")
                return mk("addi", rd=2, rs1=2, imm=nzimm)
            if imm6_raw == 0:
                return unsup("c.lui nzimm=0")
            if rd == 0:
                return mk("nop")  # HINT
            return mk("lui", rd=rd, imm=imm6 << 12)
        if funct3 == 4:
            sub = (half >> 10) & 0x3
            rdp = 8 + ((half >> 7) & 0x7)
            if sub == 0:  # c.srli
                if imm6_raw == 0:
                    return mk("nop")
                return mk("srli", rd=rdp, rs1=rdp, imm=imm6_raw)
            if sub == 1:  # c.srai
                if imm6_raw == 0:
                    return mk("nop")
                return mk("srai", rd=rdp, rs1=rdp, imm=imm6_raw)
            if sub == 2:  # c.andi
                return mk("andi", rd=rdp, rs1=rdp, imm=imm6)
            # sub == 3: register-register ALU
            bit12 = (half >> 12) & 0x1
            f2 = (half >> 5) & 0x3
            rs2p = 8 + ((half >> 2) & 0x7)
            if bit12 == 0:
                alu_op = ("sub", "xor", "or", "and")[f2]
                return mk(alu_op, rd=rdp, rs1=rdp, rs2=rs2p)
            if f2 == 0:
                return mk("subw", rd=rdp, rs1=rdp, rs2=rs2p)
            if f2 == 1:
                return mk("addw", rd=rdp, rs1=rdp, rs2=rs2p)
            return unsup(f"q1 alu bit12=1 f2={f2}")
        if funct3 == 5:  # c.j
            off = _sext(
                (((half >> 12) & 0x1) << 11)
                | (((half >> 11) & 0x1) << 4)
                | (((half >> 9) & 0x3) << 8)
                | (((half >> 8) & 0x1) << 10)
                | (((half >> 7) & 0x1) << 6)
                | (((half >> 6) & 0x1) << 7)
                | (((half >> 3) & 0x7) << 1)
                | (((half >> 2) & 0x1) << 5),
                12,
            )
            tgt = (va + off) & 0xFFFFFFFFFFFFFFFF
            return mk("jal", rd=0, imm=off, is_term=True, has_fallthrough=False, branch_target=tgt)
        if funct3 in (6, 7):  # c.beqz / c.bnez
            rs1p = 8 + ((half >> 7) & 0x7)
            off = _sext(
                (((half >> 12) & 0x1) << 8)
                | (((half >> 10) & 0x3) << 3)
                | (((half >> 5) & 0x3) << 6)
                | (((half >> 3) & 0x3) << 1)
                | (((half >> 2) & 0x1) << 5),
                9,
            )
            tgt = (va + off) & 0xFFFFFFFFFFFFFFFF
            bop = "beq" if funct3 == 6 else "bne"
            return mk(bop, rs1=rs1p, rs2=0, imm=off, is_term=True, has_fallthrough=True, branch_target=tgt)
        return unsup(f"q1 funct3={funct3}")

    # Quadrant 2 (op2 == 10)
    if op2 == 2:
        rd = (half >> 7) & 0x1F
        rs2 = (half >> 2) & 0x1F
        if funct3 == 0:  # c.slli
            sh = (((half >> 12) & 0x1) << 5) | rs2
            if rd == 0 or sh == 0:
                return mk("nop")
            return mk("slli", rd=rd, rs1=rd, imm=sh)
        if funct3 == 2:  # c.lwsp
            if rd == 0:
                return unsup("c.lwsp rd=0")
            uimm = (
                (((half >> 12) & 0x1) << 5)
                | (((half >> 4) & 0x7) << 2)
                | (((half >> 2) & 0x3) << 6)
            )
            return mk("lw", rd=rd, rs1=2, imm=uimm, is_mem_base=True)
        if funct3 == 3:  # c.ldsp (RV64C)
            if rd == 0:
                return unsup("c.ldsp rd=0")
            uimm = (
                (((half >> 12) & 0x1) << 5)
                | (((half >> 5) & 0x3) << 3)
                | (((half >> 2) & 0x7) << 6)
            )
            return mk("ld", rd=rd, rs1=2, imm=uimm, is_mem_base=True)
        if funct3 == 4:
            bit12 = (half >> 12) & 0x1
            if bit12 == 0:
                if rs2 == 0:  # c.jr
                    if rd == 0:
                        return unsup("c.jr rs1=0")
                    return mk("jalr", rd=0, rs1=rd, imm=0, is_term=True, has_fallthrough=False, is_indirect=True)
                # c.mv
                if rd == 0:
                    return mk("nop")
                return mk("add", rd=rd, rs1=0, rs2=rs2)
            # bit12 == 1
            if rs2 == 0:
                if rd == 0:  # c.ebreak
                    return mk("ebreak", is_term=True, has_fallthrough=True)
                # c.jalr
                return mk("jalr", rd=1, rs1=rd, imm=0, is_term=True, has_fallthrough=True, is_call=True, is_indirect=True)
            # c.add
            if rd == 0:
                return mk("nop")
            return mk("add", rd=rd, rs1=rd, rs2=rs2)
        if funct3 == 6:  # c.swsp
            uimm = (((half >> 9) & 0xF) << 2) | (((half >> 7) & 0x3) << 6)
            return mk("sw", rs1=2, rs2=rs2, imm=uimm, is_mem_base=True)
        if funct3 == 7:  # c.sdsp (RV64C)
            uimm = (((half >> 10) & 0x7) << 3) | (((half >> 7) & 0x7) << 6)
            return mk("sd", rs1=2, rs2=rs2, imm=uimm, is_mem_base=True)
        return unsup(f"q2 funct3={funct3}")

    return unsup(f"op2={op2}")


def _decode_rv32word(va: int, word: int, cs_disasm: str) -> DecodedRv64:
    """Decode a 32-bit RV64IMA (+ Zba/Zbb/Zbs/Zicond/Zicsr/Zifencei) instruction."""
    def mk(
        op: str,
        *,
        rd: int = 0,
        rs1: int = 0,
        rs2: int = 0,
        imm: int = 0,
        is_term: bool = False,
        has_fallthrough: bool = True,
        branch_target: Optional[int] = None,
        is_call: bool = False,
        is_indirect: bool = False,
        is_mem_base: bool = False,
    ) -> DecodedRv64:
        dis = cs_disasm or _fallback_disasm(op, rd, rs1, rs2, imm)
        return DecodedRv64(
            va=va, size=4, raw_word=word, disasm=dis, op=op,
            rd=rd, rs1=rs1, rs2=rs2, imm=imm,
            is_term=is_term, has_fallthrough=has_fallthrough,
            branch_target=branch_target, is_call=is_call,
            is_indirect=is_indirect, is_mem_base=is_mem_base,
        )

    def unsup(reason: str) -> DecodedRv64:
        dis = cs_disasm or f".word 0x{word:08x}"
        return DecodedRv64(
            va=va, size=4, raw_word=word, disasm=dis, op="",
            is_term=True, has_fallthrough=False,
            unsupported_reason=f"Unsupported RV64 instruction at 0x{va:016x}: 0x{word:08x} ({dis}) [{reason}]",
        )

    opcode = word & 0x7F
    rd = (word >> 7) & 0x1F
    funct3 = (word >> 12) & 0x7
    rs1 = (word >> 15) & 0x1F
    rs2 = (word >> 20) & 0x1F
    funct7 = (word >> 25) & 0x7F
    imm_u12 = (word >> 20) & 0xFFF
    imm_i = _sext(imm_u12, 12)
    imm_s = _sext((funct7 << 5) | rd, 12)
    imm_u = _sext(word & 0xFFFFF000, 32)

    if opcode == 0x37:  # LUI
        return mk("lui", rd=rd, imm=imm_u)

    if opcode == 0x17:  # AUIPC
        return mk("auipc", rd=rd, imm=imm_u)

    if opcode == 0x6F:  # JAL
        imm_j = _sext(
            (((word >> 31) & 0x1) << 20)
            | (((word >> 12) & 0xFF) << 12)
            | (((word >> 20) & 0x1) << 11)
            | (((word >> 21) & 0x3FF) << 1),
            21,
        )
        tgt = (va + imm_j) & 0xFFFFFFFFFFFFFFFF
        is_call = (rd != 0)
        return mk(
            "jal", rd=rd, imm=imm_j,
            is_term=True, has_fallthrough=is_call, branch_target=tgt, is_call=is_call,
        )

    if opcode == 0x67:  # JALR
        if funct3 != 0:
            return unsup(f"jalr funct3={funct3}")
        is_call = (rd != 0)
        return mk(
            "jalr", rd=rd, rs1=rs1, imm=imm_i,
            is_term=True, has_fallthrough=is_call, is_call=is_call, is_indirect=True,
        )

    if opcode == 0x63:  # BRANCH
        b_map = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
        bop = b_map.get(funct3)
        if bop is None:
            return unsup(f"branch funct3={funct3}")
        imm_b = _sext(
            (((word >> 31) & 0x1) << 12)
            | (((word >> 7) & 0x1) << 11)
            | (((word >> 25) & 0x3F) << 5)
            | (((word >> 8) & 0xF) << 1),
            13,
        )
        tgt = (va + imm_b) & 0xFFFFFFFFFFFFFFFF
        return mk(
            bop, rs1=rs1, rs2=rs2, imm=imm_b,
            is_term=True, has_fallthrough=True, branch_target=tgt,
        )

    if opcode == 0x03:  # LOAD
        l_map = {0: "lb", 1: "lh", 2: "lw", 3: "ld", 4: "lbu", 5: "lhu", 6: "lwu"}
        lop = l_map.get(funct3)
        if lop is None:
            return unsup(f"load funct3={funct3}")
        return mk(lop, rd=rd, rs1=rs1, imm=imm_i, is_mem_base=True)

    if opcode == 0x23:  # STORE
        s_map = {0: "sb", 1: "sh", 2: "sw", 3: "sd"}
        sop = s_map.get(funct3)
        if sop is None:
            return unsup(f"store funct3={funct3}")
        return mk(sop, rs1=rs1, rs2=rs2, imm=imm_s, is_mem_base=True)

    if opcode == 0x13:  # OP-IMM (+ Zbb + Zbs)
        if funct3 == 0:
            if rd == 0 and rs1 == 0 and imm_i == 0:
                return mk("nop")
            return mk("addi", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 2:
            return mk("slti", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 3:
            return mk("sltiu", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 4:
            return mk("xori", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 6:
            return mk("ori", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 7:
            return mk("andi", rd=rd, rs1=rs1, imm=imm_i)
        hi6 = (word >> 26) & 0x3F
        sh6 = (word >> 20) & 0x3F
        if funct3 == 1:
            if hi6 == 0x00:
                return mk("slli", rd=rd, rs1=rs1, imm=sh6)
            if imm_u12 == 0x600:
                return mk("clz", rd=rd, rs1=rs1)
            if imm_u12 == 0x601:
                return mk("ctz", rd=rd, rs1=rs1)
            if imm_u12 == 0x602:
                return mk("cpop", rd=rd, rs1=rs1)
            if imm_u12 == 0x604:
                return mk("sext.b", rd=rd, rs1=rs1)
            if imm_u12 == 0x605:
                return mk("sext.h", rd=rd, rs1=rs1)
            if hi6 == 0x0A:
                return mk("bseti", rd=rd, rs1=rs1, imm=sh6)
            if hi6 == 0x12:
                return mk("bclri", rd=rd, rs1=rs1, imm=sh6)
            if hi6 == 0x1A:
                return mk("binvi", rd=rd, rs1=rs1, imm=sh6)
            return unsup(f"op-imm funct3=1 imm12=0x{imm_u12:03x}")
        if funct3 == 5:
            if hi6 == 0x00:
                return mk("srli", rd=rd, rs1=rs1, imm=sh6)
            if hi6 == 0x10:
                return mk("srai", rd=rd, rs1=rs1, imm=sh6)
            if hi6 == 0x18:
                return mk("rori", rd=rd, rs1=rs1, imm=sh6)
            if imm_u12 == 0x287:
                return mk("orc.b", rd=rd, rs1=rs1)
            if imm_u12 == 0x6B8:
                return mk("rev8", rd=rd, rs1=rs1)
            if hi6 == 0x12:
                return mk("bexti", rd=rd, rs1=rs1, imm=sh6)
            return unsup(f"op-imm funct3=5 imm12=0x{imm_u12:03x}")

    if opcode == 0x1B:  # OP-IMM-32 (+ Zba slli.uw + Zbb clzw/ctzw/cpopw/roriw)
        sh5 = (word >> 20) & 0x1F
        sh6 = (word >> 20) & 0x3F
        hi6 = (word >> 26) & 0x3F
        if funct3 == 0:
            return mk("addiw", rd=rd, rs1=rs1, imm=imm_i)
        if funct3 == 1:
            if funct7 == 0x00:
                return mk("slliw", rd=rd, rs1=rs1, imm=sh5)
            if hi6 == 0x02:
                return mk("slli.uw", rd=rd, rs1=rs1, imm=sh6)
            if imm_u12 == 0x600:
                return mk("clzw", rd=rd, rs1=rs1)
            if imm_u12 == 0x601:
                return mk("ctzw", rd=rd, rs1=rs1)
            if imm_u12 == 0x602:
                return mk("cpopw", rd=rd, rs1=rs1)
            return unsup(f"op-imm-32 funct3=1 imm12=0x{imm_u12:03x}")
        if funct3 == 5:
            if funct7 == 0x00:
                return mk("srliw", rd=rd, rs1=rs1, imm=sh5)
            if funct7 == 0x20:
                return mk("sraiw", rd=rd, rs1=rs1, imm=sh5)
            if funct7 == 0x30:
                return mk("roriw", rd=rd, rs1=rs1, imm=sh5)
            return unsup(f"op-imm-32 funct3=5 funct7=0x{funct7:02x}")
        return unsup(f"op-imm-32 funct3={funct3}")

    if opcode == 0x33:  # OP (+ M + Zba + Zbb + Zbs + Zicond)
        if funct7 == 0x00:
            op_map = {0: "add", 1: "sll", 2: "slt", 3: "sltu", 4: "xor", 5: "srl", 6: "or", 7: "and"}
            return mk(op_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x20:
            op_map = {0: "sub", 4: "xnor", 5: "sra", 6: "orn", 7: "andn"}
            if funct3 in op_map:
                return mk(op_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x01:  # M extension 64-bit
            m_map = {0: "mul", 1: "mulh", 2: "mulhsu", 3: "mulhu", 4: "div", 5: "divu", 6: "rem", 7: "remu"}
            return mk(m_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x10:  # Zba
            zba_map = {2: "sh1add", 4: "sh2add", 6: "sh3add"}
            if funct3 in zba_map:
                return mk(zba_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x05:  # Zbb min/max
            mm_map = {4: "min", 5: "minu", 6: "max", 7: "maxu"}
            if funct3 in mm_map:
                return mk(mm_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x30:  # Zbb rol/ror
            if funct3 == 1:
                return mk("rol", rd=rd, rs1=rs1, rs2=rs2)
            if funct3 == 5:
                return mk("ror", rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x07:  # Zicond
            if funct3 == 5:
                return mk("czero.eqz", rd=rd, rs1=rs1, rs2=rs2)
            if funct3 == 7:
                return mk("czero.nez", rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x14 and funct3 == 1:  # Zbs bset
            return mk("bset", rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x24 and funct3 == 1:  # Zbs bclr
            return mk("bclr", rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x24 and funct3 == 5:  # Zbs bext
            return mk("bext", rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x34 and funct3 == 1:  # Zbs binv
            return mk("binv", rd=rd, rs1=rs1, rs2=rs2)
        return unsup(f"op funct7=0x{funct7:02x} funct3={funct3}")

    if opcode == 0x3B:  # OP-32 (+ M32 + Zba + Zbb)
        if funct7 == 0x00:
            op_map = {0: "addw", 1: "sllw", 5: "srlw"}
            if funct3 in op_map:
                return mk(op_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x20:
            op_map = {0: "subw", 5: "sraw"}
            if funct3 in op_map:
                return mk(op_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x01:  # M extension 32-bit
            m_map = {0: "mulw", 4: "divw", 5: "divuw", 6: "remw", 7: "remuw"}
            if funct3 in m_map:
                return mk(m_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x04:
            if funct3 == 0:
                return mk("add.uw", rd=rd, rs1=rs1, rs2=rs2)
            if funct3 == 4 and rs2 == 0:
                return mk("zext.h", rd=rd, rs1=rs1)
        if funct7 == 0x10:
            zba_map = {2: "sh1add.uw", 4: "sh2add.uw", 6: "sh3add.uw"}
            if funct3 in zba_map:
                return mk(zba_map[funct3], rd=rd, rs1=rs1, rs2=rs2)
        if funct7 == 0x30:
            if funct3 == 1:
                return mk("rolw", rd=rd, rs1=rs1, rs2=rs2)
            if funct3 == 5:
                return mk("rorw", rd=rd, rs1=rs1, rs2=rs2)
        return unsup(f"op-32 funct7=0x{funct7:02x} funct3={funct3}")

    if opcode == 0x0F:  # MISC-MEM (fence, fence.i, pause)
        if funct3 == 0:
            return mk("fence")
        if funct3 == 1:
            return mk("fence.i")
        return unsup(f"misc-mem funct3={funct3}")

    if opcode == 0x2F:  # AMO (A extension: lr/sc/amo* .w/.d)
        if funct3 not in (2, 3):
            return unsup(f"amo funct3={funct3}")
        suf = "w" if funct3 == 2 else "d"
        funct5 = (word >> 27) & 0x1F
        amo_map = {
            0x00: "amoadd",
            0x01: "amoswap",
            0x02: "lr",
            0x03: "sc",
            0x04: "amoxor",
            0x08: "amoor",
            0x0C: "amoand",
            0x10: "amomin",
            0x14: "amomax",
            0x18: "amominu",
            0x1C: "amomaxu",
        }
        aop = amo_map.get(funct5)
        if aop is None:
            return unsup(f"amo funct5=0x{funct5:02x}")
        return mk(f"{aop}.{suf}", rd=rd, rs1=rs1, rs2=rs2, is_mem_base=True)

    if opcode == 0x73:  # SYSTEM (ecall, ebreak, wfi, *ret, sfence.vma, csr*)
        if funct3 == 0:
            if imm_u12 == 0x000 and rs1 == 0 and rd == 0:
                return mk("ecall")
            if imm_u12 == 0x001 and rs1 == 0 and rd == 0:
                return mk("ebreak", is_term=True, has_fallthrough=True)
            if imm_u12 == 0x105 and rs1 == 0 and rd == 0:
                return mk("wfi")
            if imm_u12 in (0x002, 0x102, 0x302) and rs1 == 0 and rd == 0:
                return mk("sret", is_term=True, has_fallthrough=False)
            if funct7 == 0x09 and rd == 0:
                return mk("sfence.vma")
            return unsup(f"system funct3=0 imm12=0x{imm_u12:03x}")
        if funct3 in (1, 2, 3, 5, 6, 7):
            csr_map = {1: "csrrw", 2: "csrrs", 3: "csrrc", 5: "csrrwi", 6: "csrrsi", 7: "csrrci"}
            return mk(csr_map[funct3], rd=rd, rs1=rs1, imm=imm_u12)
        return unsup(f"system funct3={funct3}")

    return unsup(f"opcode=0x{opcode:02x}")


def _decode_at(drv: LoadedDriver, md: Any, va: int) -> Optional[DecodedRv64]:
    if not (drv.is_code_va(va) and drv.va_in_image(va + 1)):
        return None
    half = drv.read_u16(va)
    if (half & 0x3) != 0x3:
        raw = drv.read_bytes(va, 2)
        cs_dis = _disasm_bytes(md, raw, va)
        return _decode_rvc(va, half, cs_dis)
    if not (drv.is_code_va(va + 2) and drv.va_in_image(va + 3)):
        return None
    raw = drv.read_bytes(va, 4)
    word = struct.unpack_from("<I", raw, 0)[0]
    cs_dis = _disasm_bytes(md, raw, va)
    return _decode_rv32word(va, word, cs_dis)


def _discover_cfg(
    drv: LoadedDriver,
    md: Any,
    extra_roots: Optional[Iterable[int]] = None,
) -> Tuple[Dict[int, DecodedRv64], Set[int]]:
    """Fixed-point recursive descent CFG discovery for mixed 16/32-bit RV64IMAC."""
    insns: Dict[int, DecodedRv64] = {}
    leaders: Set[int] = set()
    queued_or_visited: Set[int] = set()
    queue: List[int] = []
    used_as_mem_base: Set[int] = set()
    pending_code_ptrs: List[int] = []
    global_reg_consts: Dict[int, List[Tuple[int, int]]] = {}
    unresolved_jt_sites: List[Tuple[int, int]] = []  # (jr_va, base_reg)

    def is_valid_code(va: int) -> bool:
        return (va & 1) == 0 and drv.is_code_va(va) and drv.va_in_image(va + 1)

    def enqueue(va: int) -> None:
        va &= 0xFFFFFFFFFFFFFFFF
        if is_valid_code(va):
            leaders.add(va)
            if va not in queued_or_visited:
                queued_or_visited.add(va)
                queue.append(va)

    def _enqueue_rv64_jt(jr_va: int, tbl_va: int) -> bool:
        added = False
        if not drv.va_in_image(tbl_va + 3):
            return False
        for idx_j in range(256):
            e_va = tbl_va + idx_j * 4
            if not drv.va_in_image(e_va + 3):
                break
            delta = struct.unpack_from("<i", drv.read_bytes(e_va, 4), 0)[0]
            tgt_j = (tbl_va + delta) & 0xFFFFFFFFFFFFFFFF
            if not is_valid_code(tgt_j) or abs(tgt_j - jr_va) > 0x20000:
                break
            if tgt_j not in queued_or_visited:
                added = True
            enqueue(tgt_j)
        return added

    enqueue(drv.entry_va)
    for exp_va in drv.exports.values():
        enqueue(exp_va)
    for pf in drv.pdata_funcs:
        enqueue(pf.begin_va)
    for rt in drv.reloc_targets:
        enqueue(rt)
    if extra_roots:
        for r in extra_roots:
            enqueue(r)

    while True:
        while queue:
            va = queue.pop()
            reg_consts: Dict[int, int] = {}
            auipc_regs: Set[int] = set()
            lw_regs: Set[int] = set()
            jt_targets: Dict[int, Tuple[int, Optional[int]]] = {}

            while is_valid_code(va):
                half = drv.read_u16(va)
                if half == 0:
                    break
                d = insns.get(va)
                if d is None:
                    d = _decode_at(drv, md, va)
                    if d is None:
                        break
                    insns[va] = d

                # Track PIC jump-table computation: lw r_off, 0(r_addr); add rd, r_off, r_base; jr rd
                if d.op == "add" and d.rd != 0 and d.rs1 != 0 and d.rs2 != 0:
                    if d.rs1 in lw_regs and d.rs2 not in lw_regs:
                        jt_targets[d.rd] = (d.rs2, reg_consts.get(d.rs2))
                    elif d.rs2 in lw_regs and d.rs1 not in lw_regs:
                        jt_targets[d.rd] = (d.rs1, reg_consts.get(d.rs1))
                    else:
                        jt_targets.pop(d.rd, None)
                elif d.rd != 0 and d.op not in ("", "sb", "sh", "sw", "sd", "beq", "bne", "blt", "bge", "bltu", "bgeu", "jalr"):
                    jt_targets.pop(d.rd, None)

                if d.op == "lw" and d.rd != 0:
                    lw_regs.add(d.rd)
                elif d.rd != 0 and d.op not in ("", "sb", "sh", "sw", "sd", "beq", "bne", "blt", "bge", "bltu", "bgeu", "jalr"):
                    lw_regs.discard(d.rd)

                # Track PC-relative AUIPC + ADDI / JALR constant propagation
                if d.op == "auipc" and d.rd != 0:
                    val = (va + d.imm) & 0xFFFFFFFFFFFFFFFF
                    reg_consts[d.rd] = val
                    auipc_regs.add(d.rd)
                elif d.op == "lui" and d.rd != 0:
                    reg_consts[d.rd] = d.imm & 0xFFFFFFFFFFFFFFFF
                    auipc_regs.discard(d.rd)
                elif d.op == "addi" and d.rd != 0:
                    if d.rs1 == 0:
                        reg_consts[d.rd] = d.imm & 0xFFFFFFFFFFFFFFFF
                        auipc_regs.discard(d.rd)
                    elif d.rs1 in reg_consts:
                        cand = (reg_consts[d.rs1] + d.imm) & 0xFFFFFFFFFFFFFFFF
                        was_auipc = d.rs1 in auipc_regs
                        reg_consts[d.rd] = cand
                        if was_auipc:
                            auipc_regs.add(d.rd)
                            if drv.va_in_image(cand):
                                global_reg_consts.setdefault(d.rd, []).append((va, cand))
                            if is_valid_code(cand):
                                pending_code_ptrs.append(cand)
                    else:
                        reg_consts.pop(d.rd, None)
                        auipc_regs.discard(d.rd)
                elif d.op == "add" and d.rd != 0 and d.rs1 == 0:  # c.mv
                    if d.rs2 in reg_consts:
                        reg_consts[d.rd] = reg_consts[d.rs2]
                        if d.rs2 in auipc_regs:
                            auipc_regs.add(d.rd)
                    else:
                        reg_consts.pop(d.rd, None)
                        auipc_regs.discard(d.rd)
                elif d.rd != 0 and d.op not in ("", "sb", "sh", "sw", "sd", "beq", "bne", "blt", "bge", "bltu", "bgeu", "jalr"):
                    reg_consts.pop(d.rd, None)
                    auipc_regs.discard(d.rd)

                # Track memory base addresses so data tables in .text aren't decoded as code
                if d.is_mem_base and d.rs1 in reg_consts:
                    used_as_mem_base.add((reg_consts[d.rs1] + d.imm) & 0xFFFFFFFFFFFFFFFF)
                    used_as_mem_base.add(reg_consts[d.rs1])

                # Resolve AUIPC + JALR direct call/tail-call targets (R_RISCV_CALL / CALL_PLT)
                if d.op == "jalr" and d.rs1 in reg_consts:
                    tgt = (reg_consts[d.rs1] + d.imm) & ~1 & 0xFFFFFFFFFFFFFFFF
                    if is_valid_code(tgt):
                        enqueue(tgt)
                elif d.op == "jalr" and d.rd == 0 and d.rs1 in jt_targets:
                    base_reg, known_tbl = jt_targets[d.rs1]
                    if known_tbl is not None:
                        _enqueue_rv64_jt(va, known_tbl)
                    else:
                        unresolved_jt_sites.append((va, base_reg))

                if d.branch_target is not None:
                    enqueue(d.branch_target)

                if d.is_term:
                    if d.has_fallthrough:
                        enqueue((va + d.size) & 0xFFFFFFFFFFFFFFFF)
                    break

                va = (va + d.size) & 0xFFFFFFFFFFFFFFFF

        added_new = False
        for jr_va, base_reg in list(unresolved_jt_sites):
            cands = global_reg_consts.get(base_reg, [])
            best_tbl = None
            best_dist = 0x4000
            for def_va, tva in cands:
                if def_va < jr_va and (jr_va - def_va) < best_dist and drv.va_in_image(tva):
                    best_dist = jr_va - def_va
                    best_tbl = tva
            if best_tbl is not None and _enqueue_rv64_jt(jr_va, best_tbl):
                added_new = True
        while pending_code_ptrs:
            cand = pending_code_ptrs.pop()
            if cand in used_as_mem_base:
                continue
            if cand not in queued_or_visited and is_valid_code(cand):
                if drv.read_u16(cand) != 0:
                    enqueue(cand)
                    added_new = True
        if not added_new:
            break

    return insns, leaders


def _emit_rv64_insn(
    d: DecodedRv64,
    pfx: str,
    leader_set: Set[int],
    dispatch_pc_fn: str,
    block_va: Optional[int] = None,
) -> Tuple[List[str], bool]:
    """Emit C statements for a single DecodedRv64 instruction. Returns (lines, terminated)."""
    if d.unsupported_reason is not None or not d.op:
        raise UnsupportedInstructionError(
            d.unsupported_reason or f"Unsupported RV64 instruction at 0x{d.va:016x}: 0x{d.hex_str}"
        )

    lines = [f"    /* {d.va:016x}: {d.hex_str} | {d.disasm} */"]
    op = d.op
    rd, rs1, rs2, imm = d.rd, d.rs1, d.rs2, d.imm
    fall = (d.va + d.size) & 0xFFFFFFFFFFFFFFFF

    def ok(stmt: str, term: bool = False) -> Tuple[List[str], bool]:
        lines.append(f"    {stmt}")
        return lines, term

    # --- NOP / barriers / hints ---
    if op in ("nop", "fence", "fence.i", "wfi", "sfence.vma"):
        return ok(f"/* {op} */")

    # --- U-type ---
    if op == "lui":
        return ok(_w(rd, _u64(imm)))
    if op == "auipc":
        return ok(_w(rd, _u64((d.va + imm) & 0xFFFFFFFFFFFFFFFF)))

    # --- Jumps ---
    if op == "jal":
        tgt = (d.va + imm) & 0xFFFFFFFFFFFFFFFF
        if rd != 0:
            lines.append(f"    {_w(rd, _u64(fall))}")
        lines.append(f"    {_jump_direct(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self_va=block_va)}")
        return lines, True

    if op == "jalr":
        raw_t = _ea(rs1, imm)
        mask_s = "if ((_t & JANUS_RV64_IMPORT_MASK) != JANUS_RV64_IMPORT_BASE) { _t &= ~1ull; }"
        if rd != 0:
            return ok(
                f"{{ uint64_t _t = {raw_t}; {mask_s} {_w(rd, _u64(fall))} c->pc = _t; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}",
                term=True,
            )
        return ok(
            f"{{ uint64_t _t = {raw_t}; {mask_s} c->pc = _t; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}",
            term=True,
        )

    # --- Conditional branches ---
    if op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
        a, b = _r(rs1), _r(rs2)
        cond_map = {
            "beq":  f"({a} == {b})",
            "bne":  f"({a} != {b})",
            "blt":  f"((int64_t){a} < (int64_t){b})",
            "bge":  f"((int64_t){a} >= (int64_t){b})",
            "bltu": f"({a} < {b})",
            "bgeu": f"({a} >= {b})",
        }
        tgt = (d.va + imm) & 0xFFFFFFFFFFFFFFFF
        lines.append(f"    if ({cond_map[op]}) {{ {_jump_direct(pfx, tgt, leader_set, dispatch_pc_fn)} }}")
        lines.append(f"    {_jump_direct(pfx, fall, leader_set, dispatch_pc_fn)}")
        return lines, True

    # --- Loads ---
    if op in ("lb", "lh", "lw", "ld", "lbu", "lhu", "lwu"):
        ea = _ea(rs1, imm)
        load_map = {
            "lb":  f"(uint64_t)(int64_t)(int8_t)janus_rv64_mem_r8(c->bus, {ea})",
            "lh":  f"(uint64_t)(int64_t)(int16_t)janus_rv64_mem_r16(c->bus, {ea})",
            "lw":  f"(uint64_t)(int64_t)(int32_t)janus_rv64_mem_r32(c->bus, {ea})",
            "ld":  f"janus_rv64_mem_r64(c->bus, {ea})",
            "lbu": f"(uint64_t)janus_rv64_mem_r8(c->bus, {ea})",
            "lhu": f"(uint64_t)janus_rv64_mem_r16(c->bus, {ea})",
            "lwu": f"(uint64_t)janus_rv64_mem_r32(c->bus, {ea})",
        }
        return ok(_w(rd, load_map[op]))

    # --- Stores ---
    if op in ("sb", "sh", "sw", "sd"):
        ea = _ea(rs1, imm)
        v = _r(rs2)
        store_map = {
            "sb": f"janus_rv64_mem_w8(c->bus, {ea}, (uint8_t){v});",
            "sh": f"janus_rv64_mem_w16(c->bus, {ea}, (uint16_t){v});",
            "sw": f"janus_rv64_mem_w32(c->bus, {ea}, (uint32_t){v});",
            "sd": f"janus_rv64_mem_w64(c->bus, {ea}, {v});",
        }
        return ok(store_map[op])

    # --- 64-bit OP-IMM ---
    if op == "addi":
        if rs1 == 0:
            return ok(_w(rd, _u64(imm)))
        if imm == 0:
            return ok(_w(rd, _r(rs1)))
        return ok(_w(rd, f"({_r(rs1)} + {_u64(imm)})"))
    if op == "slti":
        return ok(_w(rd, f"(((int64_t){_r(rs1)} < (int64_t){_u64(imm)}) ? 1ull : 0ull)"))
    if op == "sltiu":
        return ok(_w(rd, f"(({_r(rs1)} < {_u64(imm)}) ? 1ull : 0ull)"))
    if op == "xori":
        return ok(_w(rd, f"({_r(rs1)} ^ {_u64(imm)})"))
    if op == "ori":
        return ok(_w(rd, f"({_r(rs1)} | {_u64(imm)})"))
    if op == "andi":
        return ok(_w(rd, f"({_r(rs1)} & {_u64(imm)})"))
    if op == "slli":
        return ok(_w(rd, f"({_r(rs1)} << {imm & 63}u)"))
    if op == "srli":
        return ok(_w(rd, f"({_r(rs1)} >> {imm & 63}u)"))
    if op == "srai":
        return ok(_w(rd, f"rv64_sra64({_r(rs1)}, {imm & 63}u)"))

    # --- 32-bit OP-IMM-32 ---
    if op == "addiw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} + {_u32(imm)})"))
    if op == "slliw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} << {imm & 31}u)"))
    if op == "srliw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} >> {imm & 31}u)"))
    if op == "sraiw":
        return ok(_w(rd, f"rv64_sra32((uint32_t){_r(rs1)}, {imm & 31}u)"))

    # --- 64-bit OP ---
    if op == "add":
        if rs1 == 0:
            return ok(_w(rd, _r(rs2)))
        return ok(_w(rd, f"({_r(rs1)} + {_r(rs2)})"))
    if op == "sub":
        return ok(_w(rd, f"({_r(rs1)} - {_r(rs2)})"))
    if op == "sll":
        return ok(_w(rd, f"({_r(rs1)} << ((uint32_t){_r(rs2)} & 63u))"))
    if op == "slt":
        return ok(_w(rd, f"(((int64_t){_r(rs1)} < (int64_t){_r(rs2)}) ? 1ull : 0ull)"))
    if op == "sltu":
        return ok(_w(rd, f"(({_r(rs1)} < {_r(rs2)}) ? 1ull : 0ull)"))
    if op == "xor":
        return ok(_w(rd, f"({_r(rs1)} ^ {_r(rs2)})"))
    if op == "srl":
        return ok(_w(rd, f"({_r(rs1)} >> ((uint32_t){_r(rs2)} & 63u))"))
    if op == "sra":
        return ok(_w(rd, f"rv64_sra64({_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "or":
        return ok(_w(rd, f"({_r(rs1)} | {_r(rs2)})"))
    if op == "and":
        return ok(_w(rd, f"({_r(rs1)} & {_r(rs2)})"))

    # --- 32-bit OP-32 ---
    if op == "addw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} + (uint32_t){_r(rs2)})"))
    if op == "subw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} - (uint32_t){_r(rs2)})"))
    if op == "sllw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} << ((uint32_t){_r(rs2)} & 31u))"))
    if op == "srlw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} >> ((uint32_t){_r(rs2)} & 31u))"))
    if op == "sraw":
        return ok(_w(rd, f"rv64_sra32((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))

    # --- M extension (64-bit and 32-bit) ---
    if op == "mul":
        return ok(_w(rd, f"({_r(rs1)} * {_r(rs2)})"))
    if op == "mulh":
        return ok(_w(rd, f"rv64_mulh({_r(rs1)}, {_r(rs2)})"))
    if op == "mulhsu":
        return ok(_w(rd, f"rv64_mulhsu({_r(rs1)}, {_r(rs2)})"))
    if op == "mulhu":
        return ok(_w(rd, f"rv64_mulhu({_r(rs1)}, {_r(rs2)})"))
    if op == "div":
        return ok(_w(rd, f"rv64_div({_r(rs1)}, {_r(rs2)})"))
    if op == "divu":
        return ok(_w(rd, f"rv64_divu({_r(rs1)}, {_r(rs2)})"))
    if op == "rem":
        return ok(_w(rd, f"rv64_rem({_r(rs1)}, {_r(rs2)})"))
    if op == "remu":
        return ok(_w(rd, f"rv64_remu({_r(rs1)}, {_r(rs2)})"))
    if op == "mulw":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)((uint32_t){_r(rs1)} * (uint32_t){_r(rs2)})"))
    if op == "divw":
        return ok(_w(rd, f"rv64_divw((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "divuw":
        return ok(_w(rd, f"rv64_divuw((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "remw":
        return ok(_w(rd, f"rv64_remw((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "remuw":
        return ok(_w(rd, f"rv64_remuw((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))

    # --- A extension (LR / SC / AMO .w and .d) ---
    if op == "lr.w":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int32_t)janus_rv64_mem_r32(c->bus, {_r(rs1)})"))
    if op == "lr.d":
        return ok(_w(rd, f"janus_rv64_mem_r64(c->bus, {_r(rs1)})"))
    if op == "sc.w":
        return ok(f"{{ janus_rv64_mem_w32(c->bus, {_r(rs1)}, (uint32_t){_r(rs2)}); {_w(rd, '0ull')} }}")
    if op == "sc.d":
        return ok(f"{{ janus_rv64_mem_w64(c->bus, {_r(rs1)}, {_r(rs2)}); {_w(rd, '0ull')} }}")
    if op.startswith("amo") and op.endswith((".w", ".d")):
        base_op, suf = op.rsplit(".", 1)
        if suf == "w":
            calc_map = {
                "amoswap": "_s",
                "amoadd":  "(_o + _s)",
                "amoxor":  "(_o ^ _s)",
                "amoand":  "(_o & _s)",
                "amoor":   "(_o | _s)",
                "amomin":  "(((int32_t)_o < (int32_t)_s) ? _o : _s)",
                "amomax":  "(((int32_t)_o > (int32_t)_s) ? _o : _s)",
                "amominu": "((_o < _s) ? _o : _s)",
                "amomaxu": "((_o > _s) ? _o : _s)",
            }
            return ok(
                f"{{ uint64_t _a = {_r(rs1)}; uint32_t _s = (uint32_t){_r(rs2)}; "
                f"uint32_t _o = janus_rv64_mem_r32(c->bus, _a); "
                f"janus_rv64_mem_w32(c->bus, _a, (uint32_t){calc_map[base_op]}); "
                f"{_w(rd, '(uint64_t)(int64_t)(int32_t)_o')} }}"
            )
        calc_map = {
            "amoswap": "_s",
            "amoadd":  "(_o + _s)",
            "amoxor":  "(_o ^ _s)",
            "amoand":  "(_o & _s)",
            "amoor":   "(_o | _s)",
            "amomin":  "(((int64_t)_o < (int64_t)_s) ? _o : _s)",
            "amomax":  "(((int64_t)_o > (int64_t)_s) ? _o : _s)",
            "amominu": "((_o < _s) ? _o : _s)",
            "amomaxu": "((_o > _s) ? _o : _s)",
        }
        return ok(
            f"{{ uint64_t _a = {_r(rs1)}; uint64_t _s = {_r(rs2)}; "
            f"uint64_t _o = janus_rv64_mem_r64(c->bus, _a); "
            f"janus_rv64_mem_w64(c->bus, _a, {calc_map[base_op]}); "
            f"{_w(rd, '_o')} }}"
        )

    # --- Zba (Address Generation) ---
    if op == "add.uw":
        return ok(_w(rd, f"((uint64_t)(uint32_t){_r(rs1)} + {_r(rs2)})"))
    if op == "sh1add":
        return ok(_w(rd, f"(({_r(rs1)} << 1) + {_r(rs2)})"))
    if op == "sh2add":
        return ok(_w(rd, f"(({_r(rs1)} << 2) + {_r(rs2)})"))
    if op == "sh3add":
        return ok(_w(rd, f"(({_r(rs1)} << 3) + {_r(rs2)})"))
    if op == "sh1add.uw":
        return ok(_w(rd, f"(((uint64_t)(uint32_t){_r(rs1)} << 1) + {_r(rs2)})"))
    if op == "sh2add.uw":
        return ok(_w(rd, f"(((uint64_t)(uint32_t){_r(rs1)} << 2) + {_r(rs2)})"))
    if op == "sh3add.uw":
        return ok(_w(rd, f"(((uint64_t)(uint32_t){_r(rs1)} << 3) + {_r(rs2)})"))
    if op == "slli.uw":
        return ok(_w(rd, f"((uint64_t)(uint32_t){_r(rs1)} << {imm & 63}u)"))

    # --- Zbb (Basic Bit Manipulation) ---
    if op == "andn":
        return ok(_w(rd, f"({_r(rs1)} & ~{_r(rs2)})"))
    if op == "orn":
        return ok(_w(rd, f"({_r(rs1)} | ~{_r(rs2)})"))
    if op == "xnor":
        return ok(_w(rd, f"(~({_r(rs1)} ^ {_r(rs2)}))"))
    if op == "sext.b":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int8_t){_r(rs1)}"))
    if op == "sext.h":
        return ok(_w(rd, f"(uint64_t)(int64_t)(int16_t){_r(rs1)}"))
    if op == "zext.h":
        return ok(_w(rd, f"(uint64_t)(uint16_t){_r(rs1)}"))
    if op == "min":
        return ok(f"{{ uint64_t _a = {_r(rs1)}, _b = {_r(rs2)}; {_w(rd, '(((int64_t)_a < (int64_t)_b) ? _a : _b)')} }}")
    if op == "minu":
        return ok(f"{{ uint64_t _a = {_r(rs1)}, _b = {_r(rs2)}; {_w(rd, '((_a < _b) ? _a : _b)')} }}")
    if op == "max":
        return ok(f"{{ uint64_t _a = {_r(rs1)}, _b = {_r(rs2)}; {_w(rd, '(((int64_t)_a > (int64_t)_b) ? _a : _b)')} }}")
    if op == "maxu":
        return ok(f"{{ uint64_t _a = {_r(rs1)}, _b = {_r(rs2)}; {_w(rd, '((_a > _b) ? _a : _b)')} }}")
    if op == "rol":
        return ok(_w(rd, f"rv64_rol64({_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "ror":
        return ok(_w(rd, f"rv64_ror64({_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "rori":
        return ok(_w(rd, f"rv64_ror64({_r(rs1)}, {imm & 63}u)"))
    if op == "rolw":
        return ok(_w(rd, f"rv64_rol32((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "rorw":
        return ok(_w(rd, f"rv64_ror32((uint32_t){_r(rs1)}, (uint32_t){_r(rs2)})"))
    if op == "roriw":
        return ok(_w(rd, f"rv64_ror32((uint32_t){_r(rs1)}, {imm & 31}u)"))
    if op == "clz":
        return ok(_w(rd, f"rv64_clz64({_r(rs1)})"))
    if op == "ctz":
        return ok(_w(rd, f"rv64_ctz64({_r(rs1)})"))
    if op == "cpop":
        return ok(_w(rd, f"rv64_cpop64({_r(rs1)})"))
    if op == "clzw":
        return ok(_w(rd, f"rv64_clz32((uint32_t){_r(rs1)})"))
    if op == "ctzw":
        return ok(_w(rd, f"rv64_ctz32((uint32_t){_r(rs1)})"))
    if op == "cpopw":
        return ok(_w(rd, f"rv64_cpop32((uint32_t){_r(rs1)})"))
    if op == "rev8":
        return ok(_w(rd, f"rv64_rev8({_r(rs1)})"))
    if op == "orc.b":
        return ok(_w(rd, f"rv64_orcb({_r(rs1)})"))

    # --- Zbs (Single-Bit Manipulation) ---
    if op == "bset":
        return ok(_w(rd, f"({_r(rs1)} | (1ull << ((uint32_t){_r(rs2)} & 63u)))"))
    if op == "bclr":
        return ok(_w(rd, f"({_r(rs1)} & ~(1ull << ((uint32_t){_r(rs2)} & 63u)))"))
    if op == "binv":
        return ok(_w(rd, f"({_r(rs1)} ^ (1ull << ((uint32_t){_r(rs2)} & 63u)))"))
    if op == "bext":
        return ok(_w(rd, f"(({_r(rs1)} >> ((uint32_t){_r(rs2)} & 63u)) & 1ull)"))
    if op == "bseti":
        return ok(_w(rd, f"({_r(rs1)} | (1ull << {imm & 63}u))"))
    if op == "bclri":
        return ok(_w(rd, f"({_r(rs1)} & ~(1ull << {imm & 63}u))"))
    if op == "binvi":
        return ok(_w(rd, f"({_r(rs1)} ^ (1ull << {imm & 63}u))"))
    if op == "bexti":
        return ok(_w(rd, f"(({_r(rs1)} >> {imm & 63}u) & 1ull)"))

    # --- Zicond ---
    if op == "czero.eqz":
        return ok(_w(rd, f"(({_r(rs2)} == 0ull) ? 0ull : {_r(rs1)})"))
    if op == "czero.nez":
        return ok(_w(rd, f"(({_r(rs2)} != 0ull) ? 0ull : {_r(rs1)})"))

    # --- SYSTEM / CSR ---
    if op == "ecall":
        return ok(
            f"c->pc = {_u64(d.va + 4)}; "
            f"if (c->on_import) {{ c->on_import(c, 0xFFFF0000u, \"__janus_syscall\"); if (c->halted) return; }} "
            f"else {{ if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(d.va)}; }} "
            f"c->pc = {_u64(d.va)}; c->halted = 1; return; }}"
        )
    if op in ("ebreak", "sret"):
        return ok(
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(d.va)}; }} "
            f"c->pc = {_u64(d.va)}; c->halted = 1; return;",
            term=True,
        )
    if op in ("csrrw", "csrrs", "csrrc", "csrrwi", "csrrsi", "csrrci"):
        # Safe CSR stub: expose monotonic block_count for cycle/time/instret, 0 for others.
        if rd == 0:
            return ok(f"/* {op} csr=0x{imm:03x} (stub) */")
        csr_val = "c->block_count" if imm in (0xC00, 0xC01, 0xC02) else "0ull"
        return ok(_w(rd, csr_val))

    raise UnsupportedInstructionError(
        f"Unsupported RV64 instruction at 0x{d.va:016x}: 0x{d.hex_str} ({d.disasm}) [op={op}]"
    )


def lift_riscv64_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a Linux RISC-V 64-bit (RV64IMAC) ELF binary into a standalone C translation unit."""
    if drv.arch != "riscv64":
        raise ValueError(f"lift_riscv64_driver requires riscv64 driver, got {drv.arch}")

    pfx = (prefix or drv.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx
    if not pfx:
        pfx = "rv64_drv"
    upfx = pfx.upper()
    dispatch_pc_fn = f"{pfx}_dispatch_pc"
    dispatch_fn = f"{pfx}_dispatch"

    md = capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC) if capstone is not None else None

    insns, leaders = _discover_cfg(drv, md, extra_roots)

    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)

    # Partition decoded instructions into basic blocks
    blocks: Dict[int, List[DecodedRv64]] = {}
    for lva in sorted_leaders:
        blk: List[DecodedRv64] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            d = insns[va]
            blk.append(d)
            if d.is_term:
                break
            va = (va + d.size) & 0xFFFFFFFFFFFFFFFF
        blocks[lva] = blk

    out: List[str] = []
    out.append("#define JANUS_NEED_RISCV64_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("/* Auto-generated by JANUS-AOT (clean-room Apache-2.0) */")
    out.append(f"/* Source: {drv.name} ({drv.fmt}/{drv.arch}, sha256={drv.sha256}) */")
    out.append(
        f"/* ImageBase=0x{drv.image_base:016x}, EntryVA=0x{drv.entry_va:016x}, "
        f"Size=0x{len(drv.image):x}, Blocks={len(sorted_leaders)} */"
    )
    out.append(_RV64_EXTRA_HELPERS)
    out.append("")
    out.append(f"#define {upfx}_IMAGE_BASE   0x{drv.image_base:016x}ull")
    out.append(f"#define {upfx}_IMAGE_SIZE   0x{len(drv.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA     0x{drv.entry_va:016x}ull")
    out.append(f"#define {upfx}_IMPORT_COUNT {len(drv.imports)}u")
    out.append(f"#define {upfx}_BLOCK_COUNT  {len(sorted_leaders)}u")
    out.append("")

    out.append(f"static const char *const {pfx}_imports[{max(1, len(drv.imports))}] = {{")
    if drv.imports:
        for ie in drv.imports:
            out.append(f'    "{ie.dll}!{ie.name}",')
    else:
        out.append('    "",')
    out.append("};")
    out.append(f"#define {pfx}_import_names {pfx}_imports")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{")
        img = bytes(drv.image)
        for i in range(0, len(img), 16):
            chunk = img[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Forward declarations (1-arg signature required by Clang JANUS_MUSTTAIL)
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_rv64_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_rv64_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    total_insns = 0
    for lva in sorted_leaders:
        blk = blocks[lva]
        total_insns += len(blk)
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_rv64_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for d in blk:
            try:
                stmt_lines, term = _emit_rv64_insn(d, pfx, leader_set, dispatch_pc_fn, block_va=lva)
                out.extend(stmt_lines)
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* {d.va:016x}: {d.hex_str} | {d.disasm} */")
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(
                    f"    if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(d.va)}; }}"
                )
                out.append(f"    c->pc = {_u64(d.va)}; c->halted = 1; return;")
                terminated = True
                break
        if not terminated and blk:
            fall = (blk[-1].va + blk[-1].size) & 0xFFFFFFFFFFFFFFFF
            out.append(f"    {_jump_direct(pfx, fall, leader_set, dispatch_pc_fn)}")
        out.append("}")
        out.append("")

    # Central fail-closed 1-arg tail-call dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_rv64_cpu_t *c) {{")
    out.append("    uint64_t target = c->pc;")
    out.append("    if (target == JANUS_RV64_RET_SENTINEL) {")
    out.append("        return;")
    out.append("    }")
    out.append("    if ((target & JANUS_RV64_IMPORT_MASK) == JANUS_RV64_IMPORT_BASE) {")
    out.append("        uint32_t idx = (uint32_t)(target & 0xFFFFFFFFull);")
    out.append(
        f'        const char *name = (idx < {upfx}_IMPORT_COUNT) ? {pfx}_imports[idx] : "";'
    )
    out.append("        if (c->on_import) { c->on_import(c, idx, name); }")
    out.append("        if (c->halted) { return; }")
    out.append("        c->pc = c->x[1];")
    out.append("        if (c->pc == JANUS_RV64_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname(pfx, lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {dispatch_fn}(janus_rv64_cpu_t *c, uint64_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {dispatch_pc_fn}(c);")
    out.append("}")
    out.append("")

    # Host entry helper
    out.append(f"static void {pfx}_call(janus_rv64_cpu_t *c, uint64_t entry_va) {{")
    out.append("    c->x[0] = 0ull;")
    out.append("    c->x[1] = JANUS_RV64_RET_SENTINEL;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c, entry_va);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch=drv.arch,
        entry_va=drv.entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
