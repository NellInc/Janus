"""Clean-room Big-Endian PowerPC 32-bit Basic-Block-to-C Lifter & Classic Mac OS 9 PEF Builder.

Lifts Big-Endian PowerPC 32-bit (`arch="ppc_be"`) kernel drivers from:
  - Classic Mac OS 7.5-9 CFM / PEF (`Joy!peff`, `pwpc`) `ndrv` drivers
  - Mac OS X 10.0-10.5 PowerPC Mach-O KEXTs (thin or Universal Fat)
  - Linux PowerPC ELF32 `.ko` / `.o` modules

into portable, inspectable C with:
  - Direct bitfield 32-bit big-endian PPC ISA decoding + Capstone disassembly comments
  - One C function per basic block (`<pfx>_bb_<va>`) with 1-arg `JANUS_MUSTTAIL` tail calls
  - Exact PowerPC 32-bit big-endian memory (`janus_be_r16/32`, `janus_be_w16/32`) and
    byte-reversed PCI/MMIO loads/stores (`lhbrx`/`lwbrx`/`sthbrx`/`stwbrx`)
  - Exact `CR`, `XER` (`SO`/`OV`/`CA`), `LR`, `CTR`, rotates/masks, shifts, and branches
  - Clean-room Classic Mac OS 9 `Joy!peff` (`pwpc`) PEF container builder and
    deterministic DP8390/NE2000 `ndrv` compiler (`build_macos9_pef_ne2000_ndrv`)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    import capstone
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    capstone = None  # type: ignore[assignment]

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


CLANG_BIN = "/opt/homebrew/opt/llvm/bin/clang"

_CR_LOGIC_OPS: Dict[int, Tuple[str, str]] = {
    33:  ("crnor",  "({a} | {b}) ^ 1u"),
    129: ("crandc", "{a} & ({b} ^ 1u)"),
    193: ("crxor",  "{a} ^ {b}"),
    225: ("crnand", "({a} & {b}) ^ 1u"),
    257: ("crand",  "{a} & {b}"),
    289: ("creqv",  "({a} ^ {b}) ^ 1u"),
    417: ("crorc",  "{a} | ({b} ^ 1u)"),
    449: ("cror",   "{a} | {b}"),
}


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _c_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _make_cs_ppc_be() -> Any:
    if capstone is None:
        return None
    return capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN)


def _disasm_word(md: Any, va: int, word: int, fallback: str) -> str:
    if md is not None:
        raw = struct.pack(">I", word)
        for ins in md.disasm(raw, va, count=1):
            return f"{ins.mnemonic} {ins.op_str}".strip()
    return fallback


def _read_be32(drv: LoadedDriver, va: int) -> int:
    off = va - drv.image_base
    return struct.unpack_from(">I", drv.image, off)[0]


def _jump_stmt(target: int, leader_set: Set[int], pfx: str) -> str:
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:08x}(c);"
    return f"c->pc = 0x{target:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _bo_cond_stmts(bo: int, bi: int, allow_ctr: bool) -> Tuple[List[str], Optional[str], bool]:
    """Decode PowerPC 5-bit BO + 5-bit BI into C pre-statements, condition expr, and is_uncond."""
    dec_ctr = allow_ctr and ((bo & 0x04) == 0)
    test_cr = (bo & 0x10) == 0
    stmts: List[str] = []
    conds: List[str] = []

    if dec_ctr:
        stmts.append("c->ctr -= 1u;")
        if bo & 0x02:
            conds.append("(c->ctr == 0u)")
        else:
            conds.append("(c->ctr != 0u)")

    if test_cr:
        want = 1 if (bo & 0x08) else 0
        if want:
            conds.append(f"(ppc_be_cr_bit(c, {bi}) != 0)")
        else:
            conds.append(f"(ppc_be_cr_bit(c, {bi}) == 0)")

    if not conds:
        return stmts, None, True
    return stmts, " && ".join(conds), False


def _set_ca_stmt(cond_expr: str) -> str:
    return f"if ({cond_expr}) {{ c->xer |= 0x20000000u; }} else {{ c->xer &= ~0x20000000u; }}"


def _set_ov_stmt(ov_expr: str) -> str:
    return f"if ({ov_expr}) {{ c->xer |= 0xC0000000u; }} else {{ c->xer &= ~0x40000000u; }}"


def _trap_cond_expr(to: int, a_expr: str, b_expr: str) -> Optional[str]:
    if to == 0:
        return None
    if to == 31:
        return "1"
    parts: List[str] = []
    if to & 0x10:
        parts.append(f"((int32_t)({a_expr}) < (int32_t)({b_expr}))")
    if to & 0x08:
        parts.append(f"((int32_t)({a_expr}) > (int32_t)({b_expr}))")
    if to & 0x04:
        parts.append(f"(({a_expr}) == ({b_expr}))")
    if to & 0x02:
        parts.append(f"(({a_expr}) < ({b_expr}))")
    if to & 0x01:
        parts.append(f"(({a_expr}) > ({b_expr}))")
    return " || ".join(parts) if parts else None


def _is_valid_code_va(drv: LoadedDriver, va: int) -> bool:
    return (
        (va & 3) == 0
        and drv.is_code_va(va)
        and drv.va_in_image(va)
        and drv.va_in_image(va + 3)
    )


def _discover_cfg(
    drv: LoadedDriver,
    extra_roots: Optional[Iterable[int]] = None,
) -> Tuple[List[int], Dict[int, List[int]], Dict[int, int]]:
    """Fixed-point recursive-descent CFG discovery for Big-Endian PowerPC 32-bit."""
    seeds: List[int] = []
    if _is_valid_code_va(drv, drv.entry_va):
        seeds.append(drv.entry_va)
    for eva in sorted(drv.exports.values()):
        if _is_valid_code_va(drv, eva):
            seeds.append(eva)
    for pf in drv.pdata_funcs:
        if _is_valid_code_va(drv, pf.begin_va):
            seeds.append(pf.begin_va)
    for rva in sorted(drv.reloc_targets):
        if _is_valid_code_va(drv, rva):
            seeds.append(rva)
        elif drv.fmt == "ELF32" and (rva & 3) == 0 and drv.va_in_image(rva):
            # GCC PowerPC32 PIC switch tables in .rodata: int32_t offsets relative to table_base
            cand_tgts: List[int] = []
            for ti in range(256):
                eva = (rva + ti * 4) & 0xFFFFFFFF
                if not (drv.va_in_image(eva) and drv.va_in_image(eva + 3)):
                    break
                off = _sext(_read_be32(drv, eva), 32)
                tgt = (rva + off) & 0xFFFFFFFF
                if off != 0 and abs(off) < 0x100000 and _is_valid_code_va(drv, tgt):
                    cand_tgts.append(tgt)
                else:
                    break
            if len(cand_tgts) >= 3:
                seeds.extend(cand_tgts)
    if extra_roots:
        for xva in extra_roots:
            if _is_valid_code_va(drv, xva):
                seeds.append(xva)

    leaders: Set[int] = set()
    insns: Dict[int, int] = {}
    work: deque[int] = deque()

    def _enqueue(va: int) -> None:
        if _is_valid_code_va(drv, va) and va not in leaders:
            leaders.add(va)
            work.append(va)

    for s in seeds:
        _enqueue(s)

    while work:
        va = work.popleft()
        while _is_valid_code_va(drv, va):
            if va in insns:
                break
            w = _read_be32(drv, va)
            insns[va] = w
            op = (w >> 26) & 0x3F
            next_va = (va + 4) & 0xFFFFFFFF

            if op == 18:  # b / bl / ba / bla
                li = _sext(w & 0x03FFFFFC, 26)
                aa = bool(w & 2)
                lk = bool(w & 1)
                tgt = (li if aa else (va + li)) & 0xFFFFFFFF
                _enqueue(tgt)
                if lk:
                    _enqueue(next_va)
                elif drv.fmt == "ELF32":
                    skip = next_va
                    while _is_valid_code_va(drv, skip) and _read_be32(drv, skip) == 0x60000000:
                        skip = (skip + 4) & 0xFFFFFFFF
                    if _is_valid_code_va(drv, skip) and _read_be32(drv, skip) != 0:
                        _enqueue(skip)
                break

            if op == 16:  # bc / bcl / bca / bcla
                bo = (w >> 21) & 0x1F
                bd = _sext(w & 0x0000FFFC, 16)
                aa = bool(w & 2)
                lk = bool(w & 1)
                tgt = (bd if aa else (va + bd)) & 0xFFFFFFFF
                _enqueue(tgt)
                uncond = (bo & 0x14) == 0x14
                if (not uncond) or lk:
                    _enqueue(next_va)
                break

            if op == 19:
                xo = (w >> 1) & 0x3FF
                if xo in (16, 528):  # bclr / bcctr
                    bo = (w >> 21) & 0x1F
                    lk = bool(w & 1)
                    allow_ctr = (xo == 16)
                    uncond = ((bo & 0x10) != 0) and ((not allow_ctr) or ((bo & 0x04) != 0))
                    if (not uncond) or lk:
                        _enqueue(next_va)
                    elif drv.fmt == "ELF32":
                        skip = next_va
                        while _is_valid_code_va(drv, skip) and _read_be32(drv, skip) == 0x60000000:
                            skip = (skip + 4) & 0xFFFFFFFF
                        if _is_valid_code_va(drv, skip) and _read_be32(drv, skip) != 0:
                            _enqueue(skip)
                    break

            if op == 17:  # sc
                break
            if op == 3 and ((w >> 21) & 0x1F) == 31:  # unconditional twi
                break
            if op == 31 and (((w >> 1) & 0x3FF) == 4) and ((w >> 21) & 0x1F) == 31:  # unconditional tw
                break

            va = next_va

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[int]] = {}

    for lva in sorted_leaders:
        vas: List[int] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            vas.append(va)
            w = insns[va]
            op = (w >> 26) & 0x3F
            if op in (16, 17, 18):
                break
            if op == 19 and (((w >> 1) & 0x3FF) in (16, 528)):
                break
            if op == 3 and ((w >> 21) & 0x1F) == 31:
                break
            if op == 31 and (((w >> 1) & 0x3FF) == 4) and ((w >> 21) & 0x1F) == 31:
                break
            va = (va + 4) & 0xFFFFFFFF
        blocks[lva] = vas

    return sorted_leaders, blocks, insns


def _emit_insn_ppc_be(
    va: int,
    word: int,
    leader_set: Set[int],
    pfx: str,
) -> Tuple[str, List[str], bool]:
    """Decode one 32-bit Big-Endian PowerPC instruction and emit C statements.

    Returns (fallback_mnemonic, c_statements, is_block_terminator).
    """
    op = (word >> 26) & 0x3F
    rd = (word >> 21) & 0x1F  # rD / rS / BO / TO / crfD<<2
    ra = (word >> 16) & 0x1F  # rA / BI / crfS<<2
    rb = (word >> 11) & 0x1F  # rB / SH
    simm = _sext(word & 0xFFFF, 16)
    uimm = word & 0xFFFF
    rc = bool(word & 1)
    next_va = (va + 4) & 0xFFFFFFFF
    base_a = "0u" if ra == 0 else f"c->gpr[{ra}]"

    # ------------------------------------------------------------------
    # Immediate Arithmetic & Compares
    # ------------------------------------------------------------------
    if op == 14:  # addi / li
        mn = f"li r{rd}, {simm}" if ra == 0 else f"addi r{rd}, r{ra}, {simm}"
        return mn, [f"c->gpr[{rd}] = (uint32_t)({base_a} + (uint32_t)(int32_t)({simm}));"], False

    if op == 15:  # addis / lis
        mn = f"lis r{rd}, 0x{uimm:x}" if ra == 0 else f"addis r{rd}, r{ra}, 0x{uimm:x}"
        return mn, [f"c->gpr[{rd}] = (uint32_t)({base_a} + ((uint32_t)0x{uimm:x}u << 16));"], False

    if op in (12, 13):  # addic / addic.
        mn = f"{'addic.' if op == 13 else 'addic'} r{rd}, r{ra}, {simm}"
        lines = [
            f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _b = (uint32_t)(int32_t)({simm});",
            "  uint64_t _sum = (uint64_t)_a + (uint64_t)_b; uint32_t _r = (uint32_t)_sum;",
            f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_sum >> 32) != 0ull')}",
        ]
        if op == 13:
            lines.append("  ppc_be_set_cr_s(c, 0, (int32_t)_r, 0);")
        lines.append("}")
        return mn, lines, False

    if op == 8:  # subfic
        mn = f"subfic r{rd}, r{ra}, {simm}"
        lines = [
            f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _b = (uint32_t)(int32_t)({simm});",
            "  uint64_t _sum = (uint64_t)(~_a) + (uint64_t)_b + 1ull; uint32_t _r = (uint32_t)_sum;",
            f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_sum >> 32) != 0ull')} }}",
        ]
        return mn, lines, False

    if op == 7:  # mulli
        mn = f"mulli r{rd}, r{ra}, {simm}"
        return mn, [f"c->gpr[{rd}] = (uint32_t)((int64_t)(int32_t)c->gpr[{ra}] * (int64_t)({simm}));"], False

    if op == 11:  # cmpi
        crfd = (word >> 23) & 0x7
        mn = f"cmpwi cr{crfd}, r{ra}, {simm}"
        return mn, [f"ppc_be_set_cr_s(c, {crfd}, (int32_t)c->gpr[{ra}], (int32_t)({simm}));"], False

    if op == 10:  # cmpli
        crfd = (word >> 23) & 0x7
        mn = f"cmplwi cr{crfd}, r{ra}, 0x{uimm:x}"
        return mn, [f"ppc_be_set_cr_u(c, {crfd}, c->gpr[{ra}], 0x{uimm:x}u);"], False

    # ------------------------------------------------------------------
    # Immediate Logical
    # ------------------------------------------------------------------
    if op == 24:  # ori
        if rd == 0 and ra == 0 and uimm == 0:
            return "nop", ["(void)0;"], False
        return f"ori r{ra}, r{rd}, 0x{uimm:x}", [f"c->gpr[{ra}] = c->gpr[{rd}] | 0x{uimm:x}u;"], False

    if op == 25:  # oris
        return f"oris r{ra}, r{rd}, 0x{uimm:x}", [f"c->gpr[{ra}] = c->gpr[{rd}] | ((uint32_t)0x{uimm:x}u << 16);"], False

    if op == 26:  # xori
        return f"xori r{ra}, r{rd}, 0x{uimm:x}", [f"c->gpr[{ra}] = c->gpr[{rd}] ^ 0x{uimm:x}u;"], False

    if op == 27:  # xoris
        return f"xoris r{ra}, r{rd}, 0x{uimm:x}", [f"c->gpr[{ra}] = c->gpr[{rd}] ^ ((uint32_t)0x{uimm:x}u << 16);"], False

    if op == 28:  # andi.
        return f"andi. r{ra}, r{rd}, 0x{uimm:x}", [
            f"{{ uint32_t _r = c->gpr[{rd}] & 0x{uimm:x}u; c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"
        ], False

    if op == 29:  # andis.
        return f"andis. r{ra}, r{rd}, 0x{uimm:x}", [
            f"{{ uint32_t _r = c->gpr[{rd}] & ((uint32_t)0x{uimm:x}u << 16); c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"
        ], False

    # ------------------------------------------------------------------
    # Rotate & Mask (rlwimi, rlwinm, rlwnm)
    # ------------------------------------------------------------------
    if op == 20:  # rlwimi / rlwimi.
        sh = rb
        mb = (word >> 6) & 0x1F
        me = (word >> 1) & 0x1F
        mn = f"rlwimi{'.' if rc else ''} r{ra}, r{rd}, {sh}, {mb}, {me}"
        cr_s = " ppc_be_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return mn, [
            f"{{ uint32_t _m = ppc_be_mask32({mb}u, {me}u); "
            f"uint32_t _r = (ppc_be_rotl32(c->gpr[{rd}], {sh}u) & _m) | (c->gpr[{ra}] & ~_m); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ], False

    if op == 21:  # rlwinm / rlwinm.
        sh = rb
        mb = (word >> 6) & 0x1F
        me = (word >> 1) & 0x1F
        mn = f"rlwinm{'.' if rc else ''} r{ra}, r{rd}, {sh}, {mb}, {me}"
        cr_s = " ppc_be_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return mn, [
            f"{{ uint32_t _r = ppc_be_rotl32(c->gpr[{rd}], {sh}u) & ppc_be_mask32({mb}u, {me}u); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ], False

    if op == 23:  # rlwnm / rlwnm.
        mb = (word >> 6) & 0x1F
        me = (word >> 1) & 0x1F
        mn = f"rlwnm{'.' if rc else ''} r{ra}, r{rd}, r{rb}, {mb}, {me}"
        cr_s = " ppc_be_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return mn, [
            f"{{ uint32_t _r = ppc_be_rotl32(c->gpr[{rd}], c->gpr[{rb}] & 31u) & ppc_be_mask32({mb}u, {me}u); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ], False

    # ------------------------------------------------------------------
    # Branches & CR Operations (op 18, op 16, op 19)
    # ------------------------------------------------------------------
    if op == 18:  # b / bl / ba / bla
        li = _sext(word & 0x03FFFFFC, 26)
        aa = bool(word & 2)
        lk = bool(word & 1)
        tgt = (li if aa else (va + li)) & 0xFFFFFFFF
        mn = f"b{'l' if lk else ''}{'a' if aa else ''} 0x{tgt:08x}"
        lines: List[str] = []
        if lk:
            lines.append(f"c->lr = 0x{next_va:08x}u;")
        lines.append(_jump_stmt(tgt, leader_set, pfx))
        return mn, lines, True

    if op == 16:  # bc / bcl / bca / bcla
        bo = rd
        bi = ra
        bd = _sext(word & 0x0000FFFC, 16)
        aa = bool(word & 2)
        lk = bool(word & 1)
        tgt = (bd if aa else (va + bd)) & 0xFFFFFFFF
        mn = f"bc{'l' if lk else ''}{'a' if aa else ''} {bo}, {bi}, 0x{tgt:08x}"
        pre, cond, uncond = _bo_cond_stmts(bo, bi, allow_ctr=True)
        lines = list(pre)
        if lk:
            lines.append(f"c->lr = 0x{next_va:08x}u;")
        if uncond:
            lines.append(_jump_stmt(tgt, leader_set, pfx))
        else:
            lines.append(f"if ({cond}) {{ {_jump_stmt(tgt, leader_set, pfx)} }}")
            lines.append(_jump_stmt(next_va, leader_set, pfx))
        return mn, lines, True

    if op == 19:
        xo = (word >> 1) & 0x3FF
        if xo == 16:  # bclr / bclrl
            bo = rd
            bi = ra
            lk = bool(word & 1)
            mn = "blr" if (bo == 20 and bi == 0 and not lk) else f"bclr{'l' if lk else ''} {bo}, {bi}"
            pre, cond, uncond = _bo_cond_stmts(bo, bi, allow_ctr=True)
            lines = list(pre)
            if lk:
                lines.append("uint32_t _tgt = c->lr;")
                lines.append(f"c->lr = 0x{next_va:08x}u;")
                tgt_expr = "_tgt"
            else:
                tgt_expr = "c->lr"
            if uncond:
                lines.append(f"c->pc = {tgt_expr}; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            else:
                lines.append(f"if ({cond}) {{ c->pc = {tgt_expr}; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c); }}")
                lines.append(_jump_stmt(next_va, leader_set, pfx))
            return mn, lines, True

        if xo == 528:  # bcctr / bcctrl
            bo = rd
            bi = ra
            lk = bool(word & 1)
            mn = ("bctrl" if lk else "bctr") if (bo == 20 and bi == 0) else f"bcctr{'l' if lk else ''} {bo}, {bi}"
            pre, cond, uncond = _bo_cond_stmts(bo, bi, allow_ctr=False)
            lines = list(pre)
            if lk:
                lines.append(f"c->lr = 0x{next_va:08x}u;")
            if uncond:
                lines.append(f"c->pc = c->ctr; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            else:
                lines.append(f"if ({cond}) {{ c->pc = c->ctr; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c); }}")
                lines.append(_jump_stmt(next_va, leader_set, pfx))
            return mn, lines, True

        if xo in _CR_LOGIC_OPS:
            op_name, expr_tpl = _CR_LOGIC_OPS[xo]
            bt, ba, bb = rd, ra, rb
            sh = 31 - bt
            expr = expr_tpl.format(a="_a", b="_b")
            return f"{op_name} {bt}, {ba}, {bb}", [
                f"{{ uint32_t _a = (uint32_t)ppc_be_cr_bit(c, {ba}); "
                f"uint32_t _b = (uint32_t)ppc_be_cr_bit(c, {bb}); "
                f"uint32_t _bit = ({expr}) & 1u; "
                f"c->cr = (c->cr & ~(1u << {sh}u)) | (_bit << {sh}u); }}"
            ], False

        if xo == 0:  # mcrf
            crfd = (word >> 23) & 0x7
            crfs = (word >> 18) & 0x7
            s_sh = (7 - crfs) * 4
            d_sh = (7 - crfd) * 4
            return f"mcrf cr{crfd}, cr{crfs}", [
                f"{{ uint32_t _f = (c->cr >> {s_sh}u) & 0xFu; "
                f"c->cr = (c->cr & ~(0xFu << {d_sh}u)) | (_f << {d_sh}u); }}"
            ], False

        if xo == 150:  # isync
            return "isync", ["(void)0;"], False

        if xo == 50:  # rfi (return from interrupt)
            return "rfi", [f"c->pc = c->lr; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"], True

    # ------------------------------------------------------------------
    # Traps & System Calls (op 3 twi, op 17 sc)
    # ------------------------------------------------------------------
    if op == 3:  # twi
        to = rd
        mn = f"twi {to}, r{ra}, {simm}"
        cond = _trap_cond_expr(to, f"c->gpr[{ra}]", f"(uint32_t)(int32_t)({simm})")
        if cond is None:
            return mn, ["(void)0;"], False
        if cond == "1":
            return mn, [
                f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }}",
                f"c->pc = 0x{va:08x}u; c->halted = -3; return;",
            ], True
        return mn, [
            f"if ({cond}) {{ if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }} "
            f"c->pc = 0x{va:08x}u; c->halted = -3; return; }}"
        ], False

    if op == 4:  # GameCube/Wii Gekko Paired-Singles (ps_*)
        xo10 = (word >> 1) & 0x3FF
        if xo10 == 72:  # ps_mr frD, frB
            return f"ps_mr f{rd}, f{rb}", [f"{pfx}_fpr[{rd}] = {pfx}_fpr[{rb}];"], False
        return f"ps_op{xo10} f{rd}", ["(void)0;"], False

    if op == 17:  # sc
        return "sc", [
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }}",
            f"c->pc = 0x{next_va:08x}u; c->halted = -4; return;",
        ], True

    # ------------------------------------------------------------------
    # D-Form Memory Loads & Stores (ops 32..47, Big-Endian)
    # ------------------------------------------------------------------
    if op == 32:  # lwz
        return f"lwz r{rd}, {simm}(r{ra})", [
            f"c->gpr[{rd}] = janus_be_r32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));"
        ], False
    if op == 33:  # lwzu
        return f"lwzu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"c->gpr[{rd}] = janus_be_r32(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 34:  # lbz
        return f"lbz r{rd}, {simm}(r{ra})", [
            f"c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));"
        ], False
    if op == 35:  # lbzu
        return f"lbzu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 40:  # lhz
        return f"lhz r{rd}, {simm}(r{ra})", [
            f"c->gpr[{rd}] = (uint32_t)janus_be_r16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));"
        ], False
    if op == 41:  # lhzu
        return f"lhzu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"c->gpr[{rd}] = (uint32_t)janus_be_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 42:  # lha
        return f"lha r{rd}, {simm}(r{ra})", [
            f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_be_r16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));"
        ], False
    if op == 43:  # lhau
        return f"lhau r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_be_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 46:  # lmw
        lines = [f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm});"]
        for reg_i in range(rd, 32):
            off_b = (reg_i - rd) * 4
            lines.append(f"  c->gpr[{reg_i}] = janus_be_r32(c->bus, _ea + {off_b}u);")
        lines.append("}")
        return f"lmw r{rd}, {simm}(r{ra})", lines, False

    if op == 36:  # stw
        return f"stw r{rd}, {simm}(r{ra})", [
            f"janus_be_w32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), c->gpr[{rd}]);"
        ], False
    if op == 37:  # stwu
        return f"stwu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"janus_be_w32(c->bus, _ea, c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 38:  # stb
        return f"stb r{rd}, {simm}(r{ra})", [
            f"janus_mem_w8(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), (uint8_t)c->gpr[{rd}]);"
        ], False
    if op == 39:  # stbu
        return f"stbu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"janus_mem_w8(c->bus, _ea, (uint8_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 44:  # sth
        return f"sth r{rd}, {simm}(r{ra})", [
            f"janus_be_w16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), (uint16_t)c->gpr[{rd}]);"
        ], False
    if op == 45:  # sthu
        return f"sthu r{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"janus_be_w16(c->bus, _ea, (uint16_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 47:  # stmw
        lines = [f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm});"]
        for reg_i in range(rd, 32):
            off_b = (reg_i - rd) * 4
            lines.append(f"  janus_be_w32(c->bus, _ea + {off_b}u, c->gpr[{reg_i}]);")
        lines.append("}")
        return f"stmw r{rd}, {simm}(r{ra})", lines, False

    # ------------------------------------------------------------------
    # Extended Opcode 31 (X-form & XO-form)
    # ------------------------------------------------------------------
    if op == 31:
        xo10 = (word >> 1) & 0x3FF
        xo9 = xo10 & 0x1FF
        oe = bool((xo10 >> 9) & 1)
        sfx = f"{'o' if oe else ''}{'.' if rc else ''}"
        cr0_stmt = "  ppc_be_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""

        # Compares & Trap
        if xo10 == 0:  # cmp
            crfd = (word >> 23) & 0x7
            return f"cmpw cr{crfd}, r{ra}, r{rb}", [
                f"ppc_be_set_cr_s(c, {crfd}, (int32_t)c->gpr[{ra}], (int32_t)c->gpr[{rb}]);"
            ], False
        if xo10 == 32:  # cmpl
            crfd = (word >> 23) & 0x7
            return f"cmplw cr{crfd}, r{ra}, r{rb}", [
                f"ppc_be_set_cr_u(c, {crfd}, c->gpr[{ra}], c->gpr[{rb}]);"
            ], False
        if xo10 == 4:  # tw
            to = rd
            mn = f"tw {to}, r{ra}, r{rb}"
            cond = _trap_cond_expr(to, f"c->gpr[{ra}]", f"c->gpr[{rb}]")
            if cond is None:
                return mn, ["(void)0;"], False
            if cond == "1":
                return mn, [
                    f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }}",
                    f"c->pc = 0x{va:08x}u; c->halted = -3; return;",
                ], True
            return mn, [
                f"if ({cond}) {{ if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }} "
                f"c->pc = 0x{va:08x}u; c->halted = -3; return; }}"
            ], False

        # XO-Form Integer Arithmetic (OE=0 and OE=1)
        if xo9 == 266:  # add / addo
            lines = [f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}]; uint32_t _r = _a + _b; c->gpr[{rd}] = _r;"]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_a + (int64_t)(int32_t)_b;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"add{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 10:  # addc / addco
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}];",
                "  uint64_t _u = (uint64_t)_a + (uint64_t)_b; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_a + (int64_t)(int32_t)_b;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"addc{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 138:  # adde / addeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)_a + (uint64_t)_b + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_a + (int64_t)(int32_t)_b + (int64_t)_ca;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"adde{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 234:  # addme / addmeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)_a + 0xFFFFFFFFull + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_a - 1LL + (int64_t)_ca;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"addme{sfx} r{rd}, r{ra}", lines, False

        if xo9 == 202:  # addze / addzeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)_a + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_a + (int64_t)_ca;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"addze{sfx} r{rd}, r{ra}", lines, False

        if xo9 == 40:  # subf / subfo
            lines = [f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}]; uint32_t _r = _b - _a; c->gpr[{rd}] = _r;"]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_b - (int64_t)(int32_t)_a;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"subf{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 8:  # subfc / subfco
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}];",
                "  uint64_t _u = (uint64_t)(~_a) + (uint64_t)_b + 1ull; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_b - (int64_t)(int32_t)_a;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"subfc{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 136:  # subfe / subfeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)(~_a) + (uint64_t)_b + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = (int64_t)(int32_t)_b - (int64_t)(int32_t)_a - (1LL - (int64_t)_ca);")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"subfe{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 232:  # subfme / subfmeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)(~_a) + 0xFFFFFFFFull + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = -(int64_t)(int32_t)_a - 2LL + (int64_t)_ca;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"subfme{sfx} r{rd}, r{ra}", lines, False

        if xo9 == 200:  # subfze / subfzeo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _ca = (c->xer >> 29) & 1u;",
                "  uint64_t _u = (uint64_t)(~_a) + (uint64_t)_ca; uint32_t _r = (uint32_t)_u;",
                f"  c->gpr[{rd}] = _r; {_set_ca_stmt('(_u >> 32) != 0ull')}",
            ]
            if oe:
                lines.append("  int64_t _s = -(int64_t)(int32_t)_a - 1LL + (int64_t)_ca;")
                lines.append(f"  {_set_ov_stmt('_s < (-2147483647LL - 1LL) || _s > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"subfze{sfx} r{rd}, r{ra}", lines, False

        if xo9 == 104:  # neg / nego
            lines = [f"{{ uint32_t _a = c->gpr[{ra}]; uint32_t _r = 0u - _a; c->gpr[{rd}] = _r;"]
            if oe:
                lines.append(f"  {_set_ov_stmt('_a == 0x80000000u')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"neg{sfx} r{rd}, r{ra}", lines, False

        if xo9 == 235:  # mullw / mullwo
            lines = [
                f"{{ int64_t _p = (int64_t)(int32_t)c->gpr[{ra}] * (int64_t)(int32_t)c->gpr[{rb}];",
                f"  uint32_t _r = (uint32_t)_p; c->gpr[{rd}] = _r;",
            ]
            if oe:
                lines.append(f"  {_set_ov_stmt('_p < (-2147483647LL - 1LL) || _p > 2147483647LL')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"mullw{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 491:  # divw / divwo
            lines = [
                f"{{ int32_t _a = (int32_t)c->gpr[{ra}], _b = (int32_t)c->gpr[{rb}];",
                "  int _ov = (_b == 0 || (_a == (-2147483647 - 1) && _b == -1));",
                f"  uint32_t _r = _ov ? 0u : (uint32_t)(_a / _b); c->gpr[{rd}] = _r;",
            ]
            if oe:
                lines.append(f"  {_set_ov_stmt('_ov')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"divw{sfx} r{rd}, r{ra}, r{rb}", lines, False

        if xo9 == 459:  # divwu / divwuo
            lines = [
                f"{{ uint32_t _a = c->gpr[{ra}], _b = c->gpr[{rb}];",
                "  int _ov = (_b == 0u);",
                f"  uint32_t _r = _ov ? 0u : (_a / _b); c->gpr[{rd}] = _r;",
            ]
            if oe:
                lines.append(f"  {_set_ov_stmt('_ov')}")
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"divwu{sfx} r{rd}, r{ra}, r{rb}", lines, False

        # Multiply High (X-form)
        if xo10 == 75:  # mulhw / mulhw.
            lines = [
                f"{{ int64_t _p = (int64_t)(int32_t)c->gpr[{ra}] * (int64_t)(int32_t)c->gpr[{rb}];",
                f"  uint32_t _r = (uint32_t)((uint64_t)_p >> 32); c->gpr[{rd}] = _r;",
            ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"mulhw{'.' if rc else ''} r{rd}, r{ra}, r{rb}", lines, False

        if xo10 == 11:  # mulhwu / mulhwu.
            lines = [
                f"{{ uint64_t _p = (uint64_t)c->gpr[{ra}] * (uint64_t)c->gpr[{rb}];",
                f"  uint32_t _r = (uint32_t)(_p >> 32); c->gpr[{rd}] = _r;",
            ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return f"mulhwu{'.' if rc else ''} r{rd}, r{ra}, r{rb}", lines, False

        # Logical, Sign-Extend, Bit Count (rS = rd, dest = ra)
        _BIN_LOGIC: Dict[int, Tuple[str, str]] = {
            28:  ("and",  "c->gpr[{rs}] & c->gpr[{rb}]"),
            60:  ("andc", "c->gpr[{rs}] & ~c->gpr[{rb}]"),
            444: ("or",   "c->gpr[{rs}] | c->gpr[{rb}]"),
            412: ("orc",  "c->gpr[{rs}] | ~c->gpr[{rb}]"),
            316: ("xor",  "c->gpr[{rs}] ^ c->gpr[{rb}]"),
            124: ("nor",  "~(c->gpr[{rs}] | c->gpr[{rb}])"),
            476: ("nand", "~(c->gpr[{rs}] & c->gpr[{rb}])"),
            284: ("eqv",  "~(c->gpr[{rs}] ^ c->gpr[{rb}])"),
        }
        if xo10 in _BIN_LOGIC:
            op_name, expr_tpl = _BIN_LOGIC[xo10]
            expr = expr_tpl.format(rs=rd, rb=rb)
            mn = f"{op_name}{'.' if rc else ''} r{ra}, r{rd}, r{rb}"
            if rc:
                return mn, [f"{{ uint32_t _r = {expr}; c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"], False
            return mn, [f"c->gpr[{ra}] = {expr};"], False

        if xo10 == 954:  # extsb
            mn = f"extsb{'.' if rc else ''} r{ra}, r{rd}"
            expr = f"(uint32_t)(int32_t)(int8_t)(c->gpr[{rd}] & 0xFFu)"
            if rc:
                return mn, [f"{{ uint32_t _r = {expr}; c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"], False
            return mn, [f"c->gpr[{ra}] = {expr};"], False

        if xo10 == 922:  # extsh
            mn = f"extsh{'.' if rc else ''} r{ra}, r{rd}"
            expr = f"(uint32_t)(int32_t)(int16_t)(c->gpr[{rd}] & 0xFFFFu)"
            if rc:
                return mn, [f"{{ uint32_t _r = {expr}; c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"], False
            return mn, [f"c->gpr[{ra}] = {expr};"], False

        if xo10 == 26:  # cntlzw
            mn = f"cntlzw{'.' if rc else ''} r{ra}, r{rd}"
            expr = f"ppc_be_clz32(c->gpr[{rd}])"
            if rc:
                return mn, [f"{{ uint32_t _r = {expr}; c->gpr[{ra}] = _r; ppc_be_set_cr_s(c, 0, (int32_t)_r, 0); }}"], False
            return mn, [f"c->gpr[{ra}] = {expr};"], False

        # Shifts (6-bit shift counts!)
        if xo10 == 24:  # slw
            mn = f"slw{'.' if rc else ''} r{ra}, r{rd}, r{rb}"
            lines = [
                f"{{ uint32_t _n = c->gpr[{rb}] & 0x3Fu;",
                f"  uint32_t _r = (_n >= 32u) ? 0u : (c->gpr[{rd}] << (_n & 31u)); c->gpr[{ra}] = _r;",
            ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return mn, lines, False

        if xo10 == 536:  # srw
            mn = f"srw{'.' if rc else ''} r{ra}, r{rd}, r{rb}"
            lines = [
                f"{{ uint32_t _n = c->gpr[{rb}] & 0x3Fu;",
                f"  uint32_t _r = (_n >= 32u) ? 0u : (c->gpr[{rd}] >> (_n & 31u)); c->gpr[{ra}] = _r;",
            ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return mn, lines, False

        if xo10 == 792:  # sraw
            mn = f"sraw{'.' if rc else ''} r{ra}, r{rd}, r{rb}"
            lines = [
                f"{{ uint32_t _v = c->gpr[{rd}], _n = c->gpr[{rb}] & 0x3Fu; uint32_t _r; int _ca;",
                "  if (_n == 0u) { _r = _v; _ca = 0; }",
                "  else if (_n >= 32u) { int _neg = ((_v & 0x80000000u) != 0u); _r = _neg ? 0xFFFFFFFFu : 0u; _ca = _neg; }",
                "  else { int _neg = ((_v & 0x80000000u) != 0u); "
                "_r = (_v >> _n) | (_neg ? (~0u << (32u - _n)) : 0u); "
                "_ca = _neg && ((_v & ((1u << _n) - 1u)) != 0u); }",
                f"  c->gpr[{ra}] = _r; {_set_ca_stmt('_ca')}",
            ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return mn, lines, False

        if xo10 == 824:  # srawi
            sh = rb
            mn = f"srawi{'.' if rc else ''} r{ra}, r{rd}, {sh}"
            if sh == 0:
                lines = [f"{{ uint32_t _r = c->gpr[{rd}]; c->gpr[{ra}] = _r; c->xer &= ~0x20000000u;"]
            else:
                mask_lo = (1 << sh) - 1
                sign_fill = ((~0) << (32 - sh)) & 0xFFFFFFFF
                lines = [
                    f"{{ uint32_t _v = c->gpr[{rd}]; int _neg = ((_v & 0x80000000u) != 0u);",
                    f"  uint32_t _r = (_v >> {sh}u) | (_neg ? 0x{sign_fill:08x}u : 0u);",
                    f"  c->gpr[{ra}] = _r; {_set_ca_stmt(f'_neg && ((_v & 0x{mask_lo:x}u) != 0u)')}",
                ]
            if cr0_stmt:
                lines.append(cr0_stmt)
            lines.append("}")
            return mn, lines, False

        # CR & SPR moves
        if xo10 == 19:  # mfcr / mfocrf
            return f"mfcr r{rd}", [f"c->gpr[{rd}] = c->cr;"], False

        if xo10 == 144:  # mtcrf / mtocrf
            crm = (word >> 12) & 0xFF
            mask = 0
            for fi in range(8):
                if crm & (0x80 >> fi):
                    mask |= 0xF << ((7 - fi) * 4)
            return f"mtcrf 0x{crm:02x}, r{rd}", [
                f"c->cr = (c->cr & ~0x{mask:08x}u) | (c->gpr[{rd}] & 0x{mask:08x}u);"
            ], False

        if xo10 == 512:  # mcrxr
            crfd = (word >> 23) & 0x7
            d_sh = (7 - crfd) * 4
            return f"mcrxr cr{crfd}", [
                f"{{ uint32_t _f = (c->xer >> 28) & 0xFu; c->xer &= 0x0FFFFFFFu; "
                f"c->cr = (c->cr & ~(0xFu << {d_sh}u)) | (_f << {d_sh}u); }}"
            ], False

        if xo10 == 339:  # mfspr
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if spr == 1:
                return f"mfxer r{rd}", [f"c->gpr[{rd}] = c->xer;"], False
            if spr == 8:
                return f"mflr r{rd}", [f"c->gpr[{rd}] = c->lr;"], False
            if spr == 9:
                return f"mfctr r{rd}", [f"c->gpr[{rd}] = c->ctr;"], False
            if spr in (256, 268, 269, 22, 26, 27, 272, 273, 274, 275, 284, 285, 912, 913, 914, 915, 916, 917, 918, 919, 920, 921, 922, 936, 937, 938, 939, 952, 953, 954, 955, 1008, 1009, 1010, 1017, 1019):
                return f"mfspr r{rd}, {spr}", [f"c->gpr[{rd}] = 0u;"], False

        if xo10 == 371:  # mftb
            tbr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if tbr == 268:
                return f"mftb r{rd}", [f"c->gpr[{rd}] = (uint32_t)c->block_count;"], False
            if tbr == 269:
                return f"mftbu r{rd}", [f"c->gpr[{rd}] = (uint32_t)(c->block_count >> 32);"], False

        if xo10 == 467:  # mtspr
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if spr == 1:
                return f"mtxer r{rd}", [f"c->xer = c->gpr[{rd}];"], False
            if spr == 8:
                return f"mtlr r{rd}", [f"c->lr = c->gpr[{rd}];"], False
            if spr == 9:
                return f"mtctr r{rd}", [f"c->ctr = c->gpr[{rd}];"], False
            if spr in (256, 22, 26, 27, 272, 273, 274, 275, 284, 285, 912, 913, 914, 915, 916, 917, 918, 919, 920, 921, 922, 936, 937, 938, 939, 952, 953, 954, 955, 1008, 1009, 1010, 1017, 1019):
                return f"mtspr {spr}, r{rd}", ["(void)0;"], False

        # Indexed Loads & Stores (Big-Endian)
        if xo10 == 23:  # lwzx
            return f"lwzx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = janus_be_r32(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 55:  # lwzux
            return f"lwzux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = janus_be_r32(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 87:  # lbzx
            return f"lbzx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 119:  # lbzux
            return f"lbzux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 279:  # lhzx
            return f"lhzx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = (uint32_t)janus_be_r16(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 311:  # lhzux
            return f"lhzux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = (uint32_t)janus_be_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 343:  # lhax
            return f"lhax r{rd}, r{ra}, r{rb}", [
                f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_be_r16(c->bus, {base_a} + c->gpr[{rb}]);"
            ], False
        if xo10 == 375:  # lhaux
            return f"lhaux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; "
                f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_be_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}"
            ], False

        if xo10 == 151:  # stwx
            return f"stwx r{rd}, r{ra}, r{rb}", [f"janus_be_w32(c->bus, {base_a} + c->gpr[{rb}], c->gpr[{rd}]);"], False
        if xo10 == 183:  # stwux
            return f"stwux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_be_w32(c->bus, _ea, c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 215:  # stbx
            return f"stbx r{rd}, r{ra}, r{rb}", [f"janus_mem_w8(c->bus, {base_a} + c->gpr[{rb}], (uint8_t)c->gpr[{rd}]);"], False
        if xo10 == 247:  # stbux
            return f"stbux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_mem_w8(c->bus, _ea, (uint8_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 407:  # sthx
            return f"sthx r{rd}, r{ra}, r{rb}", [f"janus_be_w16(c->bus, {base_a} + c->gpr[{rb}], (uint16_t)c->gpr[{rd}]);"], False
        if xo10 == 439:  # sthux
            return f"sthux r{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_be_w16(c->bus, _ea, (uint16_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
            ], False

        # Byte-Reversed Indexed Loads & Stores (little-endian bus access!)
        if xo10 == 790:  # lhbrx
            return f"lhbrx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = (uint32_t)janus_mem_r16(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 534:  # lwbrx
            return f"lwbrx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = janus_mem_r32(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 918:  # sthbrx
            return f"sthbrx r{rd}, r{ra}, r{rb}", [f"janus_mem_w16(c->bus, {base_a} + c->gpr[{rb}], (uint16_t)c->gpr[{rd}]);"], False
        if xo10 == 662:  # stwbrx
            return f"stwbrx r{rd}, r{ra}, r{rb}", [f"janus_mem_w32(c->bus, {base_a} + c->gpr[{rb}], c->gpr[{rd}]);"], False

        # Atomic Load/Store Reserve
        if xo10 == 20:  # lwarx
            return f"lwarx r{rd}, r{ra}, r{rb}", [f"c->gpr[{rd}] = janus_be_r32(c->bus, {base_a} + c->gpr[{rb}]);"], False
        if xo10 == 150 and rc:  # stwcx.
            return f"stwcx. r{rd}, r{ra}, r{rb}", [
                f"{{ janus_be_w32(c->bus, {base_a} + c->gpr[{rb}], c->gpr[{rd}]); "
                f"uint32_t _cr0 = 2u | ((c->xer >> 31) & 1u); "
                f"c->cr = (c->cr & 0x0FFFFFFFu) | (_cr0 << 28); }}"
            ], False

        # Memory Barriers & Cache Ops
        if xo10 in (598, 854, 278, 246, 86, 54, 470, 982):
            names = {598: "sync", 854: "eieio", 278: "dcbt", 246: "dcbtst", 86: "dcbf", 54: "dcbst", 470: "dcbi", 982: "icbi"}
            return names[xo10], ["(void)0;"], False

        if xo10 == 1014:  # dcbz
            return f"dcbz r{ra}, r{rb}", [
                f"{{ uint32_t _ea = ({base_a} + c->gpr[{rb}]) & ~31u; "
                f"for (uint32_t _i = 0u; _i < 32u; _i += 4u) janus_be_w32(c->bus, _ea + _i, 0u); }}"
            ], False

        # Machine State Register & Indexed Floating-Point Load/Store
        if xo10 == 83:  # mfmsr
            return f"mfmsr r{rd}", [f"c->gpr[{rd}] = {pfx}_msr;"], False
        if xo10 == 146:  # mtmsr
            return f"mtmsr r{rd}", [f"{pfx}_msr = c->gpr[{rd}];"], False
        if xo10 == 535:  # lfsx
            return f"lfsx f{rd}, r{ra}, r{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_u32_to_f32(janus_be_r32(c->bus, {base_a} + c->gpr[{rb}])));"
            ], False
        if xo10 == 567:  # lfsux
            return f"lfsux f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; "
                f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_u32_to_f32(janus_be_r32(c->bus, _ea))); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 599:  # lfdx
            return f"lfdx f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = {base_a} + c->gpr[{rb}]; "
                f"uint64_t _b = ((uint64_t)janus_be_r32(c->bus, _ea) << 32) | (uint64_t)janus_be_r32(c->bus, _ea + 4u); "
                f"{pfx}_fpr[{rd}] = _b; }}"
            ], False
        if xo10 == 631:  # lfdux
            return f"lfdux f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; "
                f"uint64_t _b = ((uint64_t)janus_be_r32(c->bus, _ea) << 32) | (uint64_t)janus_be_r32(c->bus, _ea + 4u); "
                f"{pfx}_fpr[{rd}] = _b; c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 663:  # stfsx
            return f"stfsx f{rd}, r{ra}, r{rb}", [
                f"janus_be_w32(c->bus, {base_a} + c->gpr[{rb}], janus_ppc_f32_to_u32((float){pfx}_fpr_get_f64({rd})));"
            ], False
        if xo10 == 695:  # stfsux
            return f"stfsux f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; "
                f"janus_be_w32(c->bus, _ea, janus_ppc_f32_to_u32((float){pfx}_fpr_get_f64({rd}))); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 727:  # stfdx
            return f"stfdx f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = {base_a} + c->gpr[{rb}]; uint64_t _b = {pfx}_fpr[{rd}]; "
                f"janus_be_w32(c->bus, _ea, (uint32_t)(_b >> 32)); janus_be_w32(c->bus, _ea + 4u, (uint32_t)_b); }}"
            ], False
        if xo10 == 759:  # stfdux
            return f"stfdux f{rd}, r{ra}, r{rb}", [
                f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; uint64_t _b = {pfx}_fpr[{rd}]; "
                f"janus_be_w32(c->bus, _ea, (uint32_t)(_b >> 32)); janus_be_w32(c->bus, _ea + 4u, (uint32_t)_b); c->gpr[{ra}] = _ea; }}"
            ], False
        if xo10 == 983:  # stfiwx
            return f"stfiwx f{rd}, r{ra}, r{rb}", [
                f"janus_be_w32(c->bus, {base_a} + c->gpr[{rb}], (uint32_t){pfx}_fpr[{rd}]);"
            ], False

        # Integer Select (isel: A-form with xo5 = 15, bit 31 = 0)
        if (word & 1) == 0 and (xo10 & 0x1F) == 15:
            bc = (word >> 6) & 0x1F
            return f"isel r{rd}, r{ra}, r{rb}, {bc}", [
                f"c->gpr[{rd}] = ppc_be_cr_bit(c, {bc}) ? {base_a} : c->gpr[{rb}];"
            ], False

    # ------------------------------------------------------------------
    # PowerPC 32-bit Floating-Point Loads, Stores, and IEEE-754 FPU
    # ------------------------------------------------------------------
    if op == 48:  # lfs
        return f"lfs f{rd}, {simm}(r{ra})", [
            f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_u32_to_f32(janus_be_r32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}))));"
        ], False
    if op == 49:  # lfsu
        return f"lfsu f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_u32_to_f32(janus_be_r32(c->bus, _ea))); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 50:  # lfd
        return f"lfd f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm}); "
            f"{pfx}_fpr[{rd}] = ((uint64_t)janus_be_r32(c->bus, _ea) << 32) | (uint64_t)janus_be_r32(c->bus, _ea + 4u); }}"
        ], False
    if op == 51:  # lfdu
        return f"lfdu f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"{pfx}_fpr[{rd}] = ((uint64_t)janus_be_r32(c->bus, _ea) << 32) | (uint64_t)janus_be_r32(c->bus, _ea + 4u); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 52:  # stfs
        return f"stfs f{rd}, {simm}(r{ra})", [
            f"janus_be_w32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), janus_ppc_f32_to_u32((float){pfx}_fpr_get_f64({rd})));"
        ], False
    if op == 53:  # stfsu
        return f"stfsu f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"janus_be_w32(c->bus, _ea, janus_ppc_f32_to_u32((float){pfx}_fpr_get_f64({rd}))); c->gpr[{ra}] = _ea; }}"
        ], False
    if op == 54:  # stfd
        return f"stfd f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm}); uint64_t _b = {pfx}_fpr[{rd}]; "
            f"janus_be_w32(c->bus, _ea, (uint32_t)(_b >> 32)); janus_be_w32(c->bus, _ea + 4u, (uint32_t)_b); }}"
        ], False
    if op == 55:  # stfdu
        return f"stfdu f{rd}, {simm}(r{ra})", [
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); uint64_t _b = {pfx}_fpr[{rd}]; "
            f"janus_be_w32(c->bus, _ea, (uint32_t)(_b >> 32)); janus_be_w32(c->bus, _ea + 4u, (uint32_t)_b); c->gpr[{ra}] = _ea; }}"
        ], False

    # GameCube/Wii Gekko Paired-Singles load/store (psq_l / psq_st)
    if op == 56:  # psq_l frD, d(rA), W, I
        d12 = _sext(word & 0x0FFF, 12)
        return f"psq_l f{rd}, {d12}(r{ra})", [
            f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_u32_to_f32(janus_be_r32(c->bus, {base_a} + (uint32_t)(int32_t)({d12}))));"
        ], False
    if op == 60:  # psq_st frS, d(rA), W, I
        d12 = _sext(word & 0x0FFF, 12)
        return f"psq_st f{rd}, {d12}(r{ra})", [
            f"janus_be_w32(c->bus, {base_a} + (uint32_t)(int32_t)({d12}), janus_ppc_f32_to_u32((float){pfx}_fpr_get_f64({rd})));"
        ], False

    if op == 59:  # Single-precision floating-point arithmetic (A-form)
        xo5 = (word >> 1) & 0x1F
        frc = (word >> 6) & 0x1F
        if xo5 == 21:  # fadds
            return f"fadds f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float){pfx}_fpr_get_f64({ra}) + (float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 20:  # fsubs
            return f"fsubs f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float){pfx}_fpr_get_f64({ra}) - (float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 25:  # fmuls
            return f"fmuls f{rd}, f{ra}, f{frc}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float){pfx}_fpr_get_f64({ra}) * (float){pfx}_fpr_get_f64({frc})));"
            ], False
        if xo5 == 18:  # fdivs
            return f"fdivs f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float){pfx}_fpr_get_f64({ra}) / (float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 22:  # fsqrts
            return f"fsqrts f{rd}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)janus_ppc_sqrt_f32((float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 29:  # fmadds
            return f"fmadds f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float)((float){pfx}_fpr_get_f64({ra}) * (float){pfx}_fpr_get_f64({frc})) + (float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 28:  # fmsubs
            return f"fmsubs f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)((float)((float){pfx}_fpr_get_f64({ra}) * (float){pfx}_fpr_get_f64({frc})) - (float){pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 31:  # fnmadds
            return f"fnmadds f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)(-((float)((float){pfx}_fpr_get_f64({ra}) * (float){pfx}_fpr_get_f64({frc})) + (float){pfx}_fpr_get_f64({rb}))));"
            ], False
        if xo5 == 30:  # fnmsubs
            return f"fnmsubs f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)(-((float)((float){pfx}_fpr_get_f64({ra}) * (float){pfx}_fpr_get_f64({frc})) - (float){pfx}_fpr_get_f64({rb}))));"
            ], False

    if op == 63:  # Double-precision floating-point arithmetic, compares, and moves
        xo10 = (word >> 1) & 0x3FF
        xo5 = xo10 & 0x1F
        frc = (word >> 6) & 0x1F
        if xo10 in (0, 32):  # fcmpu / fcmpo
            crfd = (word >> 23) & 0x7
            sh = (7 - crfd) * 4
            mn = "fcmpu" if xo10 == 0 else "fcmpo"
            return f"{mn} cr{crfd}, f{ra}, f{rb}", [
                f"{{ double _a = {pfx}_fpr_get_f64({ra}), _b = {pfx}_fpr_get_f64({rb}); "
                f"uint32_t _c = (_a < _b) ? 8u : ((_a > _b) ? 4u : ((_a == _b) ? 2u : 1u)); "
                f"c->cr = (c->cr & ~(0xFu << {sh}u)) | (_c << {sh}u); }}"
            ], False
        if xo10 in (38, 70):  # mtfsb1 / mtfsb0
            return ("mtfsb1" if xo10 == 38 else "mtfsb0") + f" {rd}", ["(void)0;"], False
        if xo10 == 12:  # frsp
            return f"frsp f{rd}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, (double)(float){pfx}_fpr_get_f64({rb}));"
            ], False
        if xo10 in (14, 15):  # fctiw / fctiwz
            mn = "fctiwz" if xo10 == 15 else "fctiw"
            return f"{mn} f{rd}, f{rb}", [
                f"{{ double _v = {pfx}_fpr_get_f64({rb}); int32_t _iv = (_v >= 2147483647.0) ? 2147483647 : ((_v <= -2147483648.0) ? (-2147483647 - 1) : (int32_t)_v); "
                f"{pfx}_fpr[{rd}] = (uint64_t)(uint32_t)_iv; }}"
            ], False
        if xo10 == 40:  # fneg
            return f"fneg f{rd}, f{rb}", [f"{pfx}_fpr[{rd}] = {pfx}_fpr[{rb}] ^ 0x8000000000000000ull;"], False
        if xo10 == 72:  # fmr
            return f"fmr f{rd}, f{rb}", [f"{pfx}_fpr[{rd}] = {pfx}_fpr[{rb}];"], False
        if xo10 == 136:  # fnabs
            return f"fnabs f{rd}, f{rb}", [f"{pfx}_fpr[{rd}] = {pfx}_fpr[{rb}] | 0x8000000000000000ull;"], False
        if xo10 == 264:  # fabs
            return f"fabs f{rd}, f{rb}", [f"{pfx}_fpr[{rd}] = {pfx}_fpr[{rb}] & 0x7FFFFFFFFFFFFFFFull;"], False
        if xo10 == 583:  # mffs
            return f"mffs f{rd}", [f"{pfx}_fpr[{rd}] = (uint64_t){pfx}_fpscr;"], False
        if xo10 == 711:  # mtfsf
            return f"mtfsf f{rb}", [f"{pfx}_fpscr = (uint32_t){pfx}_fpr[{rb}];"], False
        if xo5 == 21:  # fadd
            return f"fadd f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, {pfx}_fpr_get_f64({ra}) + {pfx}_fpr_get_f64({rb}));"
            ], False
        if xo5 == 20:  # fsub
            return f"fsub f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, {pfx}_fpr_get_f64({ra}) - {pfx}_fpr_get_f64({rb}));"
            ], False
        if xo5 == 25:  # fmul
            return f"fmul f{rd}, f{ra}, f{frc}", [
                f"{pfx}_fpr_set_f64({rd}, {pfx}_fpr_get_f64({ra}) * {pfx}_fpr_get_f64({frc}));"
            ], False
        if xo5 == 18:  # fdiv
            return f"fdiv f{rd}, f{ra}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, {pfx}_fpr_get_f64({ra}) / {pfx}_fpr_get_f64({rb}));"
            ], False
        if xo5 == 22:  # fsqrt
            return f"fsqrt f{rd}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, janus_ppc_sqrt_f64({pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 23:  # fsel
            return f"fsel f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr[{rd}] = ({pfx}_fpr_get_f64({ra}) >= 0.0) ? {pfx}_fpr[{frc}] : {pfx}_fpr[{rb}];"
            ], False
        if xo5 == 29:  # fmadd
            return f"fmadd f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, ({pfx}_fpr_get_f64({ra}) * {pfx}_fpr_get_f64({frc})) + {pfx}_fpr_get_f64({rb}));"
            ], False
        if xo5 == 28:  # fmsub
            return f"fmsub f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, ({pfx}_fpr_get_f64({ra}) * {pfx}_fpr_get_f64({frc})) - {pfx}_fpr_get_f64({rb}));"
            ], False
        if xo5 == 31:  # fnmadd
            return f"fnmadd f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, -(({pfx}_fpr_get_f64({ra}) * {pfx}_fpr_get_f64({frc})) + {pfx}_fpr_get_f64({rb})));"
            ], False
        if xo5 == 30:  # fnmsub
            return f"fnmsub f{rd}, f{ra}, f{frc}, f{rb}", [
                f"{pfx}_fpr_set_f64({rd}, -(({pfx}_fpr_get_f64({ra}) * {pfx}_fpr_get_f64({frc})) - {pfx}_fpr_get_f64({rb})));"
            ], False

    raise UnsupportedInstructionError(
        f"Unsupported PowerPC BE instruction at 0x{va:08x}: op={op} word=0x{word:08x}"
    )


def lift_ppc_be_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a Big-Endian PowerPC 32-bit driver (PEF, Mach-O, or ELF32) into portable C."""
    if drv.arch != "ppc_be":
        raise ValueError(f"lift_ppc_be_driver requires ppc_be driver, got {drv.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "drv_" + pfx
    PFX = pfx.upper()

    md = _make_cs_ppc_be()
    sorted_leaders, blocks, insns = _discover_cfg(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)
    total_insns = sum(len(blocks[lva]) for lva in sorted_leaders)

    out: List[str] = []
    out.append("#define JANUS_NEED_PPC_BE_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("#ifndef JANUS_PPC_FP_HELPERS_DEFINED")
    out.append("#define JANUS_PPC_FP_HELPERS_DEFINED 1")
    out.append("#if defined(__GNUC__) || defined(__clang__)")
    out.append("#define JANUS_PPC_UNUSED __attribute__((unused))")
    out.append("#else")
    out.append("#define JANUS_PPC_UNUSED")
    out.append("#endif")
    out.append("static JANUS_PPC_UNUSED float janus_ppc_u32_to_f32(uint32_t u) { union { float f; uint32_t u; } _v; _v.u = u; return _v.f; }")
    out.append("static JANUS_PPC_UNUSED uint32_t janus_ppc_f32_to_u32(float f) { union { float f; uint32_t u; } _v; _v.f = f; return _v.u; }")
    out.append("static JANUS_PPC_UNUSED double janus_ppc_u64_to_f64(uint64_t u) { union { double d; uint64_t u; } _v; _v.u = u; return _v.d; }")
    out.append("static JANUS_PPC_UNUSED uint64_t janus_ppc_f64_to_u64(double d) { union { double d; uint64_t u; } _v; _v.d = d; return _v.u; }")
    out.append("static JANUS_PPC_UNUSED float janus_ppc_sqrt_f32(float x) {")
    out.append("#if defined(__clang__) || defined(__GNUC__)")
    out.append("    return __builtin_sqrtf(x);")
    out.append("#else")
    out.append("    if (x <= 0.0f) return 0.0f; float g = x; for (int i = 0; i < 16; ++i) g = 0.5f * (g + x / g); return g;")
    out.append("#endif")
    out.append("}")
    out.append("static JANUS_PPC_UNUSED double janus_ppc_sqrt_f64(double x) {")
    out.append("#if defined(__clang__) || defined(__GNUC__)")
    out.append("    return __builtin_sqrt(x);")
    out.append("#else")
    out.append("    if (x <= 0.0) return 0.0; double g = x; for (int i = 0; i < 24; ++i) g = 0.5 * (g + x / g); return g;")
    out.append("#endif")
    out.append("}")
    out.append("#endif /* JANUS_PPC_FP_HELPERS_DEFINED */")
    out.append(f"static JANUS_PPC_UNUSED uint64_t {pfx}_fpr[32] = {{0}};")
    out.append(f"static JANUS_PPC_UNUSED uint32_t {pfx}_fpscr = 0u;")
    out.append(f"static JANUS_PPC_UNUSED uint32_t {pfx}_msr = 0u;")
    out.append(f"static JANUS_PPC_UNUSED double {pfx}_fpr_get_f64(unsigned idx) {{ return janus_ppc_u64_to_f64({pfx}_fpr[idx & 31u]); }}")
    out.append(f"static JANUS_PPC_UNUSED void {pfx}_fpr_set_f64(unsigned idx, double v) {{ {pfx}_fpr[idx & 31u] = janus_ppc_f64_to_u64(v); }}")
    out.append("")
    out.append(f"/* JANUS-AOT Lifted PowerPC 32-bit Big-Endian Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: 0x{drv.image_base:08x} | EntryVA: 0x{drv.entry_va:08x} | "
        f"Blocks: {len(sorted_leaders)} | Insns: {total_insns} */"
    )
    out.append("")
    out.append(f"#define {PFX}_IMAGE_BASE   0x{drv.image_base:08x}u")
    out.append(f"#define {PFX}_IMAGE_SIZE   0x{len(drv.image):08x}u")
    out.append(f"#define {PFX}_ENTRY_VA     0x{drv.entry_va:08x}u")
    out.append(f"#define {PFX}_IMPORT_COUNT {len(drv.imports)}u")
    out.append(f"#define {PFX}_BLOCK_COUNT  {len(sorted_leaders)}u")
    for ename, eva in sorted(drv.exports.items()):
        san = "".join(ch if ch.isalnum() else "_" for ch in ename).upper()
        if san and not san[0].isdigit():
            out.append(f"#define {PFX}_EXPORT_{san} 0x{eva:08x}u")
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

    out.append(f"static const char *const {pfx}_imports[{max(1, len(drv.imports))}] = {{")
    if drv.imports:
        for ie in drv.imports:
            out.append(f'    "{_c_escape(ie.full_name)}",')
    else:
        out.append("    (const char *)0,")
    out.append("};")
    out.append("")

    # Forward declarations
    out.append(f"static JANUS_NOINLINE void {pfx}_dispatch_pc(janus_ppc_be_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_ppc_be_cpu_t *c, uint32_t target);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{lva:08x}(janus_ppc_be_cpu_t *c);")
    out.append("")

    # Basic block functions
    unsupported: List[str] = []
    for lva in sorted_leaders:
        vas = blocks[lva]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{lva:08x}(janus_ppc_be_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for va in vas:
            w = insns[va]
            try:
                fallback_mn, stmt_lines, term = _emit_insn_ppc_be(va, w, leader_set, pfx)
                disasm = _disasm_word(md, va, w, fallback_mn)
                out.append(f"    /* {va:08x}: {w:08x} | {disasm} */")
                for line in stmt_lines:
                    out.append(f"    {line}")
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                disasm = _disasm_word(md, va, w, f"word 0x{w:08x}")
                if strict:
                    raise UnsupportedInstructionError(f"{exc} ({disasm})") from exc
                unsupported.append(f"{exc} ({disasm})")
                out.append(f"    /* {va:08x}: {w:08x} | UNSUPPORTED: {disasm} */")
                out.append(f"    c->pc = 0x{va:08x}u; c->halted = -1; return;")
                terminated = True
                break
        if not terminated and vas:
            fall_va = (vas[-1] + 4) & 0xFFFFFFFF
            out.append(f"    {_jump_stmt(fall_va, leader_set, pfx)}")
        out.append("}")
        out.append("")

    # 1-arg MUSTTAIL internal dispatcher
    out.append(f"static JANUS_NOINLINE void {pfx}_dispatch_pc(janus_ppc_be_cpu_t *c) {{")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) {")
    out.append("        return;")
    out.append("    }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        uint32_t idx = target & 0x00FFFFFFu;")
    if drv.imports:
        out.append(f'        const char *name = (idx < {PFX}_IMPORT_COUNT) ? {pfx}_imports[idx] : "";')
    else:
        out.append(f"        (void){pfx}_imports;")
        out.append('        const char *name = "";')
    out.append("        if (c->on_import) { c->on_import(c, idx, name); }")
    out.append("        if (c->halted) { return; }")
    out.append("        c->pc = c->lr;")
    out.append(f"        JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:08x}u: JANUS_MUSTTAIL return {pfx}_bb_{lva:08x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->halted = -2;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_dispatch(janus_ppc_be_cpu_t *c, uint32_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_ppc_be_cpu_t *c, uint32_t entry_va) {{")
    if embed_image:
        out.append(f"    (void){pfx}_image_bytes;")
    out.append("    c->lr = JANUS_RET_SENTINEL;")
    out.append("    c->pc = entry_va;")
    out.append("    c->halted = 0;")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="ppc_be",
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
# Clean-Room Classic Mac OS 7.5-9 PEF (`Joy!peff`, `pwpc`) Container Builder
# ============================================================================

def _pef_hash_word(name: bytes) -> int:
    """Compute Apple PEF export hash key: (len << 16) | hash16."""
    h = 0
    for b in name:
        # Signed 32-bit pseudo-rotate: (h << 1) - (h >> 16)
        h_s = h - 0x100000000 if (h & 0x80000000) else h
        h = (((h_s << 1) - (h_s >> 16)) ^ b) & 0xFFFFFFFF
    h16 = (h ^ (h >> 16)) & 0xFFFF
    return ((len(name) & 0xFFFF) << 16) | h16


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def package_ppc_code_as_pef(
    code: bytes,
    data: bytes = b"",
    entry_offset: int = 0,
    export_name: str = "DoDriverIO",
) -> bytes:
    """Package big-endian PowerPC code and data into a Classic Mac OS 7.5-9 PEF container.

    Produces a deterministic (zero-timestamp) `Joy!peff` / `pwpc` binary containing:
      - 40-byte PEFContainerHeader
      - 3 PEFSectionHeaders (section 0 = Code, section 1 = Data, section 2 = Loader)
      - Code section payload, Data section payload
      - Loader section (`mainSection=0`, `mainOffset=entry_offset`, exporting `export_name`)
    """
    exp_bytes = export_name.encode("latin-1")
    exp_key = _pef_hash_word(exp_bytes)

    # Build Loader section (56-byte header + 1 hash slot + 1 key + 1 10-byte export symbol + string table)
    export_hash_off = 56
    hash_slots_bytes = struct.pack(">I", (1 << 18) | 0)  # chainCount=1, firstExport=0
    export_key_bytes = struct.pack(">I", exp_key)
    export_sym_bytes = struct.pack(">IIh", 0x00000000, entry_offset & 0xFFFFFFFF, 0)  # kPEFCodeSymbol, name_idx=0, sec=0
    str_tbl_off = export_hash_off + len(hash_slots_bytes) + len(export_key_bytes) + len(export_sym_bytes)
    str_tbl_bytes = exp_bytes + b"\x00"
    if len(str_tbl_bytes) % 4:
        str_tbl_bytes += b"\x00" * (4 - (len(str_tbl_bytes) % 4))

    loader_hdr = struct.pack(
        ">iIiIiIIIIIIIII",
        0,                  # mainSection = 0 (Code)
        entry_offset,       # mainOffset
        -1,                 # initSection = none
        0,                  # initOffset
        -1,                 # termSection = none
        0,                  # termOffset
        0,                  # importedLibraryCount
        0,                  # totalImportedSymbolCount
        0,                  # relocSectionCount
        export_hash_off,    # relocInstrOffset
        str_tbl_off,        # loaderStringsOffset
        export_hash_off,    # exportHashOffset
        0,                  # exportHashTablePower (1 << 0 = 1 slot)
        1,                  # exportedSymbolCount
    )
    loader_blob = loader_hdr + hash_slots_bytes + export_key_bytes + export_sym_bytes + str_tbl_bytes

    # File layout: 40-byte container header + 3 * 28-byte section headers = 124 bytes, padded to 128
    hdr_end = 40 + 3 * 28
    code_off = _align_up(hdr_end, 16)
    data_off = _align_up(code_off + len(code), 16)
    loader_off = _align_up(data_off + len(data), 16)

    container_hdr = struct.pack(
        ">4s4s4sIIIIIHHI",
        b"Joy!",            # tag1
        b"peff",            # tag2
        b"pwpc",            # architecture (PowerPC)
        1,                  # formatVersion
        0,                  # dateTimeStamp (deterministic: 0)
        0,                  # oldDefVersion
        0,                  # oldImpVersion
        0,                  # currentVersion
        3,                  # sectionCount (Code, Data, Loader)
        2,                  # instSectionCount (Code, Data)
        0,                  # reservedA
    )
    assert len(container_hdr) == 40

    sec0_hdr = struct.pack(
        ">iIIIIIBBBB",
        -1,                 # nameOffset (unnamed)
        0,                  # defaultAddress
        len(code),          # totalSize
        len(code),          # unpackedSize
        len(code),          # packedSize (containerSize)
        code_off,           # containerOffset
        0,                  # sectionKind = 0 (Code)
        4,                  # shareKind = 4 (globalShare)
        4,                  # alignment = 2^4 = 16 bytes
        0,                  # reservedA
    )
    sec1_hdr = struct.pack(
        ">iIIIIIBBBB",
        -1,                 # nameOffset
        0,                  # defaultAddress
        len(data),          # totalSize
        len(data),          # unpackedSize
        len(data),          # packedSize
        data_off,           # containerOffset
        1,                  # sectionKind = 1 (Unpacked Data)
        1,                  # shareKind = 1 (processShare)
        4,                  # alignment = 2^4 = 16 bytes
        0,                  # reservedA
    )
    sec2_hdr = struct.pack(
        ">iIIIIIBBBB",
        -1,                 # nameOffset
        0,                  # defaultAddress
        len(loader_blob),   # totalSize
        len(loader_blob),   # unpackedSize
        len(loader_blob),   # packedSize
        loader_off,         # containerOffset
        4,                  # sectionKind = 4 (Loader)
        4,                  # shareKind = 4 (globalShare)
        2,                  # alignment = 2^2 = 4 bytes
        0,                  # reservedA
    )

    buf = bytearray(loader_off + len(loader_blob))
    buf[0:40] = container_hdr
    buf[40:68] = sec0_hdr
    buf[68:96] = sec1_hdr
    buf[96:124] = sec2_hdr
    buf[code_off : code_off + len(code)] = code
    buf[data_off : data_off + len(data)] = data
    buf[loader_off : loader_off + len(loader_blob)] = loader_blob
    return bytes(buf)


# ============================================================================
# Deterministic Classic Mac OS 9 PEF DP8390/NE2000 `ndrv` Driver Builder
# ============================================================================

_MACOS9_NE2000_C_SOURCE = r'''
#include <stdint.h>

/* Classic Mac OS 9 PowerPC PCI/NuBus DP8390/NE2000 Ethernet ndrv (Apache-2.0) */

static const uint8_t g_mac[6] = {
    0x52u, 0x54u, 0x00u, 0x09u, 0x00u, 0x99u
};

/* 60-byte Ethernet/ARP broadcast request frame (MAC 52:54:00:09:00:99, IP 10.0.2.15 -> 10.0.2.2) */
static const uint8_t g_arp_frame[60] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, /* Dest MAC: broadcast */
    0x52u, 0x54u, 0x00u, 0x09u, 0x00u, 0x99u, /* Src MAC: Classic Mac OS 9 NE2000 */
    0x08u, 0x06u,                             /* EtherType: ARP (0x0806) */
    0x00u, 0x01u, 0x08u, 0x00u, 0x06u, 0x04u, /* HTYPE=1, PTYPE=0x0800, HLEN=6, PLEN=4 */
    0x00u, 0x01u,                             /* OPER=1 (ARP Request) */
    0x52u, 0x54u, 0x00u, 0x09u, 0x00u, 0x99u, /* SHA */
    10u, 0u, 2u, 15u,                         /* SPA: 10.0.2.15 */
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, /* THA */
    10u, 0u, 2u, 2u,                          /* TPA: 10.0.2.2 */
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,   /* Ethernet padding to 60 bytes */
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
};

static inline void reg_wr(volatile uint8_t *base, uint32_t off, uint8_t val) {
    base[off] = val;
    __asm__ volatile("eieio" ::: "memory");
}

static inline uint8_t reg_rd(volatile uint8_t *base, uint32_t off) {
    uint8_t v = base[off];
    __asm__ volatile("eieio" ::: "memory");
    return v;
}

/*
 * Classic Mac OS 9 ndrv entrypoint: DoDriverIO
 *   r3 = mmio_base     (guest VA of DP8390/NE2000 MMIO register window)
 *   r4 = frame_buf_va  (optional guest VA of frame; 0 -> built-in 60B ARP frame)
 *   r5 = frame_len     (optional frame length; 0 -> 60)
 * Returns:
 *   frame_len (60) on successful PTX completion, or 0 on absent NIC / timeout.
 */
int32_t DoDriverIO(uint32_t mmio_base, uint32_t frame_buf_va, uint32_t frame_len) {
    if (mmio_base == 0u) {
        return 0;
    }
    volatile uint8_t *nic = (volatile uint8_t *)(uintptr_t)mmio_base;
    const uint8_t *frame = (frame_buf_va != 0u)
        ? (const uint8_t *)(uintptr_t)frame_buf_va
        : g_arp_frame;
    uint32_t len = (frame_len != 0u) ? frame_len : 60u;

    /* 1. DP8390 Page 0 stop & reset configuration */
    reg_wr(nic, 0x00u, 0x21u); /* CR     = Page 0, Abort DMA, STOP */
    reg_wr(nic, 0x0Eu, 0x48u); /* DCR    = 8-bit DMA, FIFO 8B, normal mode */
    reg_wr(nic, 0x0Au, 0x00u); /* RBCR0  = 0 */
    reg_wr(nic, 0x0Bu, 0x00u); /* RBCR1  = 0 */
    reg_wr(nic, 0x0Cu, 0x20u); /* RCR    = Monitor mode */
    reg_wr(nic, 0x0Du, 0x02u); /* TCR    = Internal loopback */
    reg_wr(nic, 0x01u, 0x46u); /* PSTART = 0x46 */
    reg_wr(nic, 0x02u, 0x80u); /* PSTOP  = 0x80 */
    reg_wr(nic, 0x03u, 0x46u); /* BNRY   = 0x46 */
    reg_wr(nic, 0x07u, 0xFFu); /* ISR    = Clear all pending interrupts */
    reg_wr(nic, 0x0Fu, 0x00u); /* IMR    = Polled mode */

    /* 2. Page 1 station MAC (PAR0..PAR5) and CURR */
    reg_wr(nic, 0x00u, 0x61u); /* CR     = Page 1, Abort DMA, STOP */
    for (uint32_t i = 0u; i < 6u; ++i) {
        reg_wr(nic, 0x01u + i, g_mac[i]);
    }
    reg_wr(nic, 0x07u, 0x47u); /* CURR   = 0x47 */

    /* 3. Back to Page 0, START normal mode */
    reg_wr(nic, 0x00u, 0x22u); /* CR     = Page 0, Abort DMA, START */
    reg_wr(nic, 0x0Du, 0x00u); /* TCR    = Normal TX */
    reg_wr(nic, 0x0Cu, 0x04u); /* RCR    = Accept broadcast */

    /* 4. Remote DMA Write of frame into NIC SRAM 0x4000 */
    reg_wr(nic, 0x07u, 0x40u); /* ISR    = Clear RDC */
    reg_wr(nic, 0x0Au, (uint8_t)(len & 0xFFu));
    reg_wr(nic, 0x0Bu, (uint8_t)((len >> 8) & 0xFFu));
    reg_wr(nic, 0x08u, 0x00u); /* RSAR0  = 0x00 */
    reg_wr(nic, 0x09u, 0x40u); /* RSAR1  = 0x40 (SRAM 0x4000) */
    reg_wr(nic, 0x00u, 0x12u); /* CR     = Page 0, Remote Write, START */

    for (uint32_t i = 0u; i < len; ++i) {
        reg_wr(nic, 0x10u, frame[i]);
    }

    /* 5. Trigger DP8390 Transmit from page 0x40 */
    reg_wr(nic, 0x04u, 0x40u); /* TPSR   = 0x40 */
    reg_wr(nic, 0x05u, (uint8_t)(len & 0xFFu));
    reg_wr(nic, 0x06u, (uint8_t)((len >> 8) & 0xFFu));
    reg_wr(nic, 0x00u, 0x26u); /* CR     = Page 0, Abort DMA, TXP, START */

    /* 6. Poll ISR (+0x07) for PTX (0x02), rejecting 0xFF floating bus */
    for (uint32_t poll = 0u; poll < 256u; ++poll) {
        uint8_t isr = reg_rd(nic, 0x07u);
        if (isr == 0xFFu) {
            return 0;
        }
        if ((isr & 0x02u) != 0u) {
            reg_wr(nic, 0x07u, 0x02u); /* ACK PTX */
            return (int32_t)len;
        }
    }
    return 0;
}
'''


def _extract_and_relocate_elf32_ppc(obj_bytes: bytes, entry_symbol: str) -> Tuple[bytes, bytes, int]:
    """Extract .text and .rodata/.data from a Big-Endian ELF32 PPC object and relocate for PEF VAs.

    PEF loader (`formats._load_pef`) maps:
      - Section 0 (Code) at 0x00100000
      - Section 1 (Data) at 0x00100000 + align_up(max(len(code), 16), 0x1000)
    """
    if len(obj_bytes) < 52 or obj_bytes[:4] != b"\x7fELF" or obj_bytes[4] != 1 or obj_bytes[5] != 2:
        raise ValueError("Expected Big-Endian ELF32 PowerPC object")

    _e_type, e_machine, _ver, _e_entry, _phoff, e_shoff, _fl, _ehsz, _phesz, _phnum, e_shentsz, e_shnum, e_shstrndx = (
        struct.unpack_from(">HHIIIIIHHHHHH", obj_bytes, 16)
    )
    if e_machine != 20:
        raise ValueError(f"Expected EM_PPC (20), got {e_machine}")

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        sh = struct.unpack_from(">10I", obj_bytes, e_shoff + i * e_shentsz)
        shdrs.append({
            "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": max(1, sh[8]), "entsize": sh[9],
        })

    # Pack SHF_ALLOC executable sections into code_buf, non-executable SHF_ALLOC into data_buf
    code_buf = bytearray()
    data_buf = bytearray()
    sec_loc: Dict[int, Tuple[str, int]] = {}  # shndx -> ("code"|"data", offset_within_buf)

    for i, sh in enumerate(shdrs):
        if not (sh["flags"] & 0x2) or sh["size"] == 0:  # SHF_ALLOC
            continue
        is_exec = bool(sh["flags"] & 0x4)  # SHF_EXECINSTR
        al = max(4, sh["align"])
        raw_sec = b"\x00" * sh["size"] if sh["type"] == 8 else obj_bytes[sh["offset"] : sh["offset"] + sh["size"]]
        if is_exec:
            off = _align_up(len(code_buf), al)
            if off > len(code_buf):
                code_buf.extend(b"\x00" * (off - len(code_buf)))
            sec_loc[i] = ("code", off)
            code_buf.extend(raw_sec)
        else:
            off = _align_up(len(data_buf), al)
            if off > len(data_buf):
                data_buf.extend(b"\x00" * (off - len(data_buf)))
            sec_loc[i] = ("data", off)
            data_buf.extend(raw_sec)

    # Exact PEF VAs matching formats._load_pef
    pef_code_va = 0x00100000
    code_vsz = max(len(code_buf), 16)
    pef_data_va = pef_code_va + ((code_vsz + 0xFFF) & ~0xFFF)

    def _sec_va(shndx: int) -> Optional[int]:
        if shndx not in sec_loc:
            return None
        kind, off = sec_loc[shndx]
        return (pef_code_va if kind == "code" else pef_data_va) + off

    # Parse SHT_SYMTAB -> symbol VAs and entry_offset
    sym_vas: Dict[int, int] = {}
    entry_offset = 0
    found_entry = False
    for sh in shdrs:
        if sh["type"] != 2:  # SHT_SYMTAB
            continue
        str_sh = shdrs[sh["link"]]
        strtab = obj_bytes[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or 16
        for si in range(sh["size"] // entsz):
            st_name, st_value, _st_size, _st_info, _st_other, st_shndx = struct.unpack_from(
                ">IIIBBH", obj_bytes, sh["offset"] + si * entsz
            )
            base_va = _sec_va(st_shndx)
            if base_va is not None:
                va = base_va + st_value
                sym_vas[si] = va
                if st_name < len(strtab):
                    ei = strtab.find(b"\x00", st_name)
                    sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
                    if sname == entry_symbol:
                        entry_offset = va - pef_code_va
                        found_entry = True

    if not found_entry:
        raise RuntimeError(f"Entry symbol {entry_symbol!r} not found in compiled PowerPC object")

    # Apply SHT_RELA relocations directly into code_buf / data_buf
    for sh in shdrs:
        if sh["type"] != 4 or sh["info"] not in sec_loc:  # SHT_RELA
            continue
        tgt_kind, tgt_base_off = sec_loc[sh["info"]]
        tgt_buf = code_buf if tgt_kind == "code" else data_buf
        tgt_sec_va = (pef_code_va if tgt_kind == "code" else pef_data_va) + tgt_base_off
        entsz = sh["entsize"] or 12
        for ri in range(sh["size"] // entsz):
            r_offset, r_info, r_addend = struct.unpack_from(">IIi", obj_bytes, sh["offset"] + ri * entsz)
            r_sym = r_info >> 8
            r_type = r_info & 0xFF
            if r_sym not in sym_vas:
                raise RuntimeError(f"Unresolved external relocation symbol index {r_sym} (type {r_type})")
            S = sym_vas[r_sym]
            P = tgt_sec_va + r_offset
            A = r_addend
            buf_off = tgt_base_off + r_offset
            if r_type == 1:  # R_PPC_ADDR32
                struct.pack_into(">I", tgt_buf, buf_off, (S + A) & 0xFFFFFFFF)
            elif r_type == 4:  # R_PPC_ADDR16_LO
                struct.pack_into(">H", tgt_buf, buf_off, (S + A) & 0xFFFF)
            elif r_type == 5:  # R_PPC_ADDR16_HI
                struct.pack_into(">H", tgt_buf, buf_off, ((S + A) >> 16) & 0xFFFF)
            elif r_type == 6:  # R_PPC_ADDR16_HA
                struct.pack_into(">H", tgt_buf, buf_off, (((S + A) + 0x8000) >> 16) & 0xFFFF)
            elif r_type == 10:  # R_PPC_REL24
                disp = (S + A - P) & 0x03FFFFFC
                w = struct.unpack_from(">I", tgt_buf, buf_off)[0]
                struct.pack_into(">I", tgt_buf, buf_off, (w & 0xFC000003) | disp)
            elif r_type == 26:  # R_PPC_REL32
                struct.pack_into(">I", tgt_buf, buf_off, (S + A - P) & 0xFFFFFFFF)
            else:
                raise RuntimeError(f"Unsupported PowerPC ELF relocation type {r_type}")

    return bytes(code_buf), bytes(data_buf), entry_offset


def build_macos9_pef_ne2000_ndrv() -> bytes:
    """Compile a freestanding C DP8390/NE2000 driver for PowerPC BE and package as Classic Mac OS 9 PEF.

    Deterministic output (zero timestamps, compiles from stdin).
    """
    with tempfile.TemporaryDirectory(prefix="janus_ppc_pef_") as td:
        obj_path = Path(td) / "ne2000_macos9.o"
        cmd = [
            CLANG_BIN,
            "-target", "powerpc-unknown-linux-gnu",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-O2",
            "-c",
            "-x", "c", "-",
            "-o", str(obj_path),
        ]
        res = subprocess.run(
            cmd,
            input=_MACOS9_NE2000_C_SOURCE.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"PowerPC clang compilation failed ({res.returncode}):\n"
                f"{res.stderr.decode('utf-8', errors='replace')}"
            )
        obj_bytes = obj_path.read_bytes()

    code_bytes, data_bytes, entry_off = _extract_and_relocate_elf32_ppc(obj_bytes, entry_symbol="DoDriverIO")
    return package_ppc_code_as_pef(
        code=code_bytes,
        data=data_bytes,
        entry_offset=entry_off,
        export_name="DoDriverIO",
    )
