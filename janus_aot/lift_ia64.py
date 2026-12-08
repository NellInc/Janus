"""Clean-room Intel Itanium (IA-64 EPIC) 128-bit bundle-to-C lifter for JANUS-AOT.

Lifts 64-bit Windows Server 2003 / XP-64 Intel Itanium kernel drivers
(PE32+ Machine 0x0200: e.g., `pciide.sys`, `ne2000.sys`, `vga.sys`) into
readable, deterministic, freestanding portable C with:
  - 128-bit EPIC bundle unpacking (5-bit template, 3 x 41-bit slots, stop bits `;;`)
  - Instruction-group WAR-hazard snapshotting (preserving EPIC parallel read-before-write
    semantics while allowing same-group `cmp` -> `br` predicate forwarding)
  - Full Register Stack Engine (RSE: `alloc`, `br.call`, `br.ret` frame rotation)
  - Predicated execution (`p0..p63`, `p0 == 1`), `A`/`I`/`M`/`B`/`F`/`X` units
  - `JANUS_NOINLINE` per-block functions + `JANUS_MUSTTAIL` fail-closed dispatch
  - Fail-closed strict lifting (`strict=True`) on any unsupported slot encoding

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Dict, List, Optional, Set, Tuple

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# 5-bit template -> (unit0, unit1, unit2, stop_mask)
# stop_mask bits: bit0=stop after slot0, bit1=stop after slot1, bit2=stop after slot2
TMPL_TABLE: Dict[int, Tuple[str, str, str, int]] = {
    0x00: ("M", "I", "I", 0),
    0x01: ("M", "I", "I", 4),
    0x02: ("M", "I", "I", 2),
    0x03: ("M", "I", "I", 6),
    0x04: ("M", "L", "X", 0),
    0x05: ("M", "L", "X", 4),
    0x08: ("M", "M", "I", 0),
    0x09: ("M", "M", "I", 4),
    0x0A: ("M", "M", "I", 1),
    0x0B: ("M", "M", "I", 5),
    0x0C: ("M", "F", "I", 0),
    0x0D: ("M", "F", "I", 4),
    0x0E: ("M", "M", "F", 0),
    0x0F: ("M", "M", "F", 4),
    0x10: ("M", "I", "B", 0),
    0x11: ("M", "I", "B", 4),
    0x12: ("M", "B", "B", 0),
    0x13: ("M", "B", "B", 4),
    0x16: ("B", "B", "B", 0),
    0x17: ("B", "B", "B", 4),
    0x18: ("M", "M", "B", 0),
    0x19: ("M", "M", "B", 4),
    0x1C: ("M", "F", "B", 0),
    0x1D: ("M", "F", "B", 4),
}


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _u64(val: int) -> str:
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}ull"


def _mask_u64(bits: int) -> int:
    return 0xFFFFFFFFFFFFFFFF if bits >= 64 else ((1 << bits) - 1)


@dataclass
class DecodedSlot:
    bundle_va: int
    slot_idx: int
    unit: str
    raw_slot: int
    raw_slot1: int  # For MLX X-unit (slot 2), carries slot 1's 41-bit imm41
    stop_after: bool
    qp: int
    asm: str
    reads_gr: Set[int]
    writes_gr: Set[int]
    reads_pr: Set[int]
    writes_pr: Set[int]
    reads_br: Set[int]
    writes_br: Set[int]
    reads_ar: Set[int]
    writes_ar: Set[int]
    reads_fr: Set[int]
    writes_fr: Set[int]
    is_branch: bool
    is_uncond_term: bool
    branch_target: Optional[int]
    emit_fn: object  # Callable[[Dict[str, Set[int]], Set[int], str], str]


def _gr_r(idx: int, snap: Dict[str, Set[int]]) -> str:
    if idx == 0:
        return "0ull"
    if idx in snap["gr"]:
        return f"_sg_r{idx}"
    return f"ia64_r(c, {idx})"


def _pr_r(idx: int, snap: Dict[str, Set[int]], is_branch: bool = False) -> str:
    if idx == 0:
        return "1"
    if not is_branch and idx in snap["pr"]:
        return f"_sg_p{idx}"
    return f"ia64_p(c, {idx})"


def _br_r(idx: int, snap: Dict[str, Set[int]]) -> str:
    if idx in snap["br"]:
        return f"_sg_b{idx}"
    return f"c->b[{idx}]"


def _ar_r(idx: int, snap: Dict[str, Set[int]]) -> str:
    if idx in snap["ar"]:
        return f"_sg_ar{idx}"
    return f"c->ar[{idx}]"


def _fd_r(idx: int, snap: Dict[str, Set[int]]) -> str:
    if idx == 0:
        return "0.0"
    if idx == 1:
        return "1.0"
    if idx in snap["fr"]:
        return f"_sg_fd{idx}"
    return f"ia64_fd(c, {idx})"


def _fi_r(idx: int, snap: Dict[str, Set[int]]) -> str:
    if idx == 0:
        return "0ull"
    if idx == 1:
        return "1ull"
    if idx in snap["fr"]:
        return f"_sg_fi{idx}"
    return f"ia64_fi(c, {idx})"


def _bname(va: int) -> str:
    return f"IA_{va:016x}"


def _jump_to(tgt: int, leaders: Set[int], dispatch_fn: str) -> str:
    if tgt in leaders:
        return f"JANUS_MUSTTAIL return {_bname(tgt)}(c);"
    return f"c->ip = 0x{tgt:x}ull; JANUS_MUSTTAIL return {dispatch_fn}(c);"


def _wrap_qp(qp: int, body: str, snap: Dict[str, Set[int]], is_branch: bool = False) -> str:
    if qp == 0:
        return body
    return f"if ({_pr_r(qp, snap, is_branch=is_branch)}) {{ {body} }}"


def _emit_cmp_update(qp: int, p1: int, p2: int, cond_expr: str, ctype: str, snap: Dict[str, Set[int]]) -> str:
    qp_e = _pr_r(qp, snap)
    w1_t = f"ia64_pw(c, {p1}, _cc);" if p1 else ""
    w2_t = f"ia64_pw(c, {p2}, !_cc);" if p2 else ""
    if ctype == "norm":
        return _wrap_qp(qp, f"int _cc = ({cond_expr}); {w1_t} {w2_t}", snap) if qp else f"{{ int _cc = ({cond_expr}); {w1_t} {w2_t} }}"
    if ctype == "unc":
        if qp == 0:
            return f"{{ int _cc = ({cond_expr}); {w1_t} {w2_t} }}"
        z1 = f"ia64_pw(c, {p1}, 0);" if p1 else ""
        z2 = f"ia64_pw(c, {p2}, 0);" if p2 else ""
        return f"if ({qp_e}) {{ int _cc = ({cond_expr}); {w1_t} {w2_t} }} else {{ {z1} {z2} }}"
    if ctype == "and":
        z1 = f"ia64_pw(c, {p1}, 0);" if p1 else ""
        z2 = f"ia64_pw(c, {p2}, 0);" if p2 else ""
        return _wrap_qp(qp, f"if (!({cond_expr})) {{ {z1} {z2} }}", snap)
    if ctype == "or":
        o1 = f"ia64_pw(c, {p1}, 1);" if p1 else ""
        o2 = f"ia64_pw(c, {p2}, 1);" if p2 else ""
        return _wrap_qp(qp, f"if ({cond_expr}) {{ {o1} {o2} }}", snap)
    if ctype == "or.andcm":
        o1 = f"ia64_pw(c, {p1}, 1);" if p1 else ""
        z2 = f"ia64_pw(c, {p2}, 0);" if p2 else ""
        return _wrap_qp(qp, f"if ({cond_expr}) {{ {o1} {z2} }}", snap)
    raise ValueError(f"Unknown compare type {ctype}")


def _decode_slot(va: int, sidx: int, unit: str, sv: int, s1_for_x: int, stop_after: bool) -> DecodedSlot:
    qp = sv & 0x3F
    op = (sv >> 37) & 0xF
    r1 = (sv >> 6) & 0x7F
    r2 = (sv >> 13) & 0x7F
    r3 = (sv >> 20) & 0x7F
    p1 = (sv >> 6) & 0x3F
    p2 = (sv >> 27) & 0x3F
    qp_str = f"(p{qp}) " if qp else ""

    def mk(
        asm: str,
        emit_fn,
        r_gr=(), w_gr=(), r_pr=(), w_pr=(), r_br=(), w_br=(),
        r_ar=(), w_ar=(), r_fr=(), w_fr=(),
        is_branch: bool = False, is_uncond_term: bool = False, branch_target: Optional[int] = None,
    ) -> DecodedSlot:
        rp = set(r_pr)
        if qp:
            rp.add(qp)
        return DecodedSlot(
            bundle_va=va, slot_idx=sidx, unit=unit, raw_slot=sv, raw_slot1=s1_for_x,
            stop_after=stop_after, qp=qp, asm=f"{qp_str}{asm}",
            reads_gr=set(r_gr) - {0}, writes_gr=set(w_gr) - {0},
            reads_pr=rp - {0}, writes_pr=set(w_pr) - {0},
            reads_br=set(r_br), writes_br=set(w_br),
            reads_ar=set(r_ar), writes_ar=set(w_ar),
            reads_fr=set(r_fr) - {0, 1}, writes_fr=set(w_fr) - {0, 1},
            is_branch=is_branch, is_uncond_term=is_uncond_term, branch_target=branch_target,
            emit_fn=emit_fn,
        )

    # ---- L slot (part of MLX; low bits are imm41 data, not a predicate!) ----
    if unit == "L":
        return DecodedSlot(
            bundle_va=va, slot_idx=sidx, unit=unit, raw_slot=sv, raw_slot1=0,
            stop_after=stop_after, qp=0, asm="",
            reads_gr=set(), writes_gr=set(), reads_pr=set(), writes_pr=set(),
            reads_br=set(), writes_br=set(), reads_ar=set(), writes_ar=set(),
            reads_fr=set(), writes_fr=set(), is_branch=False, is_uncond_term=False,
            branch_target=None, emit_fn=lambda snap, ldrs, dfn: "",
        )

    # ---- X-unit (MLX slot 2) ----
    if unit == "X":
        if op == 6:  # movl r1 = imm64
            i = (sv >> 36) & 1
            ic = (sv >> 21) & 1
            imm5c = (sv >> 22) & 0x1F
            imm9d = (sv >> 27) & 0x1FF
            imm7b = (sv >> 13) & 0x7F
            imm64 = (i << 63) | (s1_for_x << 22) | (ic << 21) | (imm5c << 16) | (imm9d << 7) | imm7b
            return mk(
                f"movl r{r1} = 0x{imm64:x}",
                lambda snap, ldrs, dfn, _r1=r1, _imm=imm64: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_u64(_imm)});", snap),
                w_gr=(r1,),
            )
        if op == 0 and ((sv >> 27) & 0x3F) == 1:
            return mk("nop.x", lambda snap, ldrs, dfn: "")
        raise UnsupportedInstructionError(f"Unsupported IA-64 X-slot at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")

    # ---- A-unit (shared on M and I units: op in 8, 9, 12, 13, 14) ----
    if unit in ("M", "I") and op == 8:
        x2a = (sv >> 34) & 3
        if x2a == 2:  # A4: adds r1 = imm14, r3
            imm14 = _sext((((sv >> 36) & 1) << 13) | (((sv >> 27) & 0x3F) << 7) | ((sv >> 13) & 0x7F), 14)
            return mk(
                f"adds r{r1} = {imm14}, r{r3}",
                lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _im=imm14: _wrap_qp(
                    qp, f"ia64_w(c, {_r1}, {_gr_r(_r3, snap)} + {_u64(_im)});", snap
                ),
                r_gr=(r3,), w_gr=(r1,),
            )
        if x2a == 3:  # A4: addp4 r1 = imm14, r3
            imm14 = _sext((((sv >> 36) & 1) << 13) | (((sv >> 27) & 0x3F) << 7) | ((sv >> 13) & 0x7F), 14)
            return mk(
                f"addp4 r{r1} = {imm14}, r{r3}",
                lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _im=imm14: _wrap_qp(
                    qp, f"{{ uint64_t _b = {_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (_b & 0x6000000000000000ull) | ((_b + {_u64(_im)}) & 0xFFFFFFFFull)); }}", snap
                ),
                r_gr=(r3,), w_gr=(r1,),
            )
        if x2a == 0:  # A1 / A2 / A3
            x4 = (sv >> 29) & 0xF
            x2b = (sv >> 27) & 3
            if x4 == 0 and x2b in (0, 1):  # add / add +1
                c1 = " + 1ull" if x2b == 1 else ""
                return mk(
                    f"add r{r1} = r{r2}, r{r3}{', 1' if x2b else ''}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _c1=c1: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, {_gr_r(_r2, snap)} + {_gr_r(_r3, snap)}{_c1});", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x4 == 1 and x2b in (0, 1):  # sub -1 / sub
                c1 = " - 1ull" if x2b == 0 else ""
                return mk(
                    f"sub r{r1} = r{r2}, r{r3}{', 1' if x2b == 0 else ''}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _c1=c1: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, {_gr_r(_r2, snap)} - {_gr_r(_r3, snap)}{_c1});", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x4 == 2 and x2b == 0:  # addp4 reg
                return mk(
                    f"addp4 r{r1} = r{r2}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3: _wrap_qp(
                        qp, f"{{ uint64_t _b = {_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (_b & 0x6000000000000000ull) | (({_gr_r(_r2, snap)} + _b) & 0xFFFFFFFFull)); }}", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x4 == 3:  # and / andcm / or / xor (reg)
                ops_m = {0: ("and", "&"), 1: ("andcm", "& ~"), 2: ("or", "|"), 3: ("xor", "^")}
                mn, cop = ops_m[x2b]
                return mk(
                    f"{mn} r{r1} = r{r2}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _cop=cop: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, {_gr_r(_r2, snap)} {_cop} {_gr_r(_r3, snap)});", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x4 == 4:  # shladd r1 = r2, count2, r3
                cnt = x2b + 1
                return mk(
                    f"shladd r{r1} = r{r2}, {cnt}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _cnt=cnt: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, ({_gr_r(_r2, snap)} << {_cnt}u) + {_gr_r(_r3, snap)});", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x4 == 9 and x2b == 1:  # A3: sub r1 = imm8, r3
                imm8 = _sext((((sv >> 36) & 1) << 7) | ((sv >> 13) & 0x7F), 8)
                return mk(
                    f"sub r{r1} = {imm8}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _im=imm8: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, {_u64(_im)} - {_gr_r(_r3, snap)});", snap
                    ),
                    r_gr=(r3,), w_gr=(r1,),
                )
            if x4 == 0xB:  # A3: and / andcm / or / xor (imm8, r3)
                imm8 = _sext((((sv >> 36) & 1) << 7) | ((sv >> 13) & 0x7F), 8)
                ops_m = {0: ("and", "&"), 1: ("andcm", "& ~"), 2: ("or", "|"), 3: ("xor", "^")}
                mn, cop = ops_m[x2b]
                return mk(
                    f"{mn} r{r1} = {imm8}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _im=imm8, _cop=cop: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, {_u64(_im)} {_cop} {_gr_r(_r3, snap)});", snap
                    ),
                    r_gr=(r3,), w_gr=(r1,),
                )
        raise UnsupportedInstructionError(f"Unsupported IA-64 A-op8 at 0x{va:x}[{sidx}]: sv=0x{sv:011x}")

    if unit in ("M", "I") and op == 9:  # A5: addl r1 = imm22, r3 (2-bit r3)
        imm22 = _sext(
            (((sv >> 36) & 1) << 21) | (((sv >> 22) & 0x1F) << 16)
            | (((sv >> 27) & 0x1FF) << 7) | ((sv >> 13) & 0x7F),
            22,
        )
        r3_2 = (sv >> 20) & 3
        return mk(
            f"addl r{r1} = {imm22}, r{r3_2}",
            lambda snap, ldrs, dfn, _r1=r1, _r3=r3_2, _im=imm22: _wrap_qp(
                qp, f"ia64_w(c, {_r1}, {_gr_r(_r3, snap)} + {_u64(_im)});", snap
            ),
            r_gr=(r3_2,), w_gr=(r1,),
        )

    if unit in ("M", "I") and op in (12, 13, 14):  # A6/A7/A8: cmp / cmp4
        tb = (sv >> 36) & 1
        x2 = (sv >> 34) & 3
        ta = (sv >> 33) & 1
        cbit = (sv >> 12) & 1
        is_cmp4 = bool(x2 & 1)
        is_imm8 = bool(x2 & 2)
        imm8 = _sext((tb << 7) | ((sv >> 13) & 0x7F), 8) if is_imm8 else 0
        cmp_sfx = "cmp4" if is_cmp4 else "cmp"

        if not is_imm8 and tb == 1:
            # A7 parallel compare against 0 (r0 vs r3)
            rel_map = {
                (12, 0, 0): ("gt", "and"), (12, 0, 1): ("le", "and"),
                (12, 1, 0): ("ge", "and"), (12, 1, 1): ("lt", "and"),
                (13, 0, 0): ("gt", "or"),  (13, 0, 1): ("le", "or"),
                (13, 1, 0): ("ge", "or"),  (13, 1, 1): ("lt", "or"),
                (14, 0, 0): ("gt", "or.andcm"), (14, 0, 1): ("le", "or.andcm"),
                (14, 1, 0): ("ge", "or.andcm"), (14, 1, 1): ("lt", "or.andcm"),
            }
            rel, ctype = rel_map[(op, ta, cbit)]
            def _emit_a7(snap, ldrs, dfn, _r3=r3, _rel=rel, _ct=ctype, _c4=is_cmp4, _p1=p1, _p2=p2):
                b = f"(int32_t){_gr_r(_r3, snap)}" if _c4 else f"(int64_t){_gr_r(_r3, snap)}"
                ce = {"gt": f"({b} > 0)", "le": f"({b} <= 0)", "ge": f"({b} >= 0)", "lt": f"({b} < 0)"}[_rel]
                return _emit_cmp_update(qp, _p1, _p2, ce, _ct, snap)
            return mk(f"{cmp_sfx}.{rel}.{ctype} p{p1}, p{p2} = r0, r{r3}", _emit_a7, r_gr=(r3,), w_pr=(p1, p2))

        table_a68 = {
            (12, 0, 0): ("lt", "norm"),  (12, 0, 1): ("lt", "unc"),
            (12, 1, 0): ("eq", "and"),   (12, 1, 1): ("ne", "and"),
            (13, 0, 0): ("ltu", "norm"), (13, 0, 1): ("ltu", "unc"),
            (13, 1, 0): ("eq", "or"),    (13, 1, 1): ("ne", "or"),
            (14, 0, 0): ("eq", "norm"),  (14, 0, 1): ("eq", "unc"),
            (14, 1, 0): ("eq", "or.andcm"), (14, 1, 1): ("ne", "or.andcm"),
        }
        rel, ctype = table_a68[(op, ta, cbit)]
        a_desc = f"{imm8}" if is_imm8 else f"r{r2}"

        def _emit_a68(snap, ldrs, dfn, _r2=r2, _r3=r3, _imm=imm8, _is_im=is_imm8, _rel=rel, _ct=ctype, _c4=is_cmp4, _p1=p1, _p2=p2):
            a_raw = _u64(_imm) if _is_im else _gr_r(_r2, snap)
            b_raw = _gr_r(_r3, snap)
            if _rel == "lt":
                ce = f"((int32_t){a_raw} < (int32_t){b_raw})" if _c4 else f"((int64_t){a_raw} < (int64_t){b_raw})"
            elif _rel == "ltu":
                ce = f"((uint32_t){a_raw} < (uint32_t){b_raw})" if _c4 else f"((uint64_t){a_raw} < (uint64_t){b_raw})"
            elif _rel == "eq":
                ce = f"((uint32_t){a_raw} == (uint32_t){b_raw})" if _c4 else f"({a_raw} == {b_raw})"
            else:
                ce = f"((uint32_t){a_raw} != (uint32_t){b_raw})" if _c4 else f"({a_raw} != {b_raw})"
            return _emit_cmp_update(qp, _p1, _p2, ce, _ct, snap)

        return mk(
            f"{cmp_sfx}.{rel}{'' if ctype == 'norm' else '.' + ctype} p{p1}, p{p2} = {a_desc}, r{r3}",
            _emit_a68,
            r_gr=(r3,) if is_imm8 else (r2, r3),
            w_pr=(p1, p2),
        )

    # ---- B-unit (op in 0, 1, 2, 4, 5) ----
    if unit == "B":
        if op == 2 and ((sv >> 27) & 0x3F) == 0:
            return mk("nop.b", lambda snap, ldrs, dfn: "")
        if op == 0:
            x6 = (sv >> 27) & 0x3F
            btype = (sv >> 6) & 7
            b2 = (sv >> 13) & 7
            if x6 == 0x00:
                return mk("break.b", lambda snap, ldrs, dfn, _va=va: _wrap_qp(qp, f"c->ip = 0x{_va:x}ull; c->halted = 1; return;", snap, is_branch=True), is_branch=True, is_uncond_term=(qp == 0))
            if x6 == 0x20 and btype == 0:  # br.cond b2 (indirect jump, no RSE pop)
                return mk(
                    f"br.cond b{b2}",
                    lambda snap, ldrs, dfn, _b2=b2: _wrap_qp(qp, f"c->ip = {_br_r(_b2, snap)}; JANUS_MUSTTAIL return {dfn}(c);", snap, is_branch=True),
                    r_br=(b2,), is_branch=True, is_uncond_term=(qp == 0),
                )
            if x6 == 0x21 and btype == 4:  # br.ret b2 (with RSE pop!)
                return mk(
                    f"br.ret b{b2}",
                    lambda snap, ldrs, dfn, _b2=b2: _wrap_qp(qp, f"ia64_ret_pop(c, {_b2}); JANUS_MUSTTAIL return {dfn}(c);", snap, is_branch=True),
                    r_br=(b2,), r_ar=(64,), is_branch=True, is_uncond_term=(qp == 0),
                )
        if op == 1:  # br.call b1 = b2 (indirect call with RSE push!)
            b1 = (sv >> 6) & 7
            b2 = (sv >> 13) & 7
            next_va = va + 16
            return mk(
                f"br.call b{b1} = b{b2}",
                lambda snap, ldrs, dfn, _b1=b1, _b2=b2, _nva=next_va: _wrap_qp(
                    qp, f"{{ uint64_t _tgt = {_br_r(_b2, snap)}; ia64_call_push(c, {_b1}, 0x{_nva:x}ull); c->ip = _tgt; JANUS_MUSTTAIL return {dfn}(c); }}", snap, is_branch=True
                ),
                r_br=(b2,), w_br=(b1,), w_ar=(64,), is_branch=True, is_uncond_term=(qp == 0),
            )
        if op == 4:  # br.cond / br.cloop target25
            btype = (sv >> 6) & 7
            imm21 = _sext((((sv >> 36) & 1) << 20) | ((sv >> 13) & 0xFFFFF), 21)
            tgt = (va + (imm21 << 4)) & 0xFFFFFFFFFFFFFFFF
            if btype == 0:
                return mk(
                    f"br.cond 0x{tgt:x}",
                    lambda snap, ldrs, dfn, _t=tgt: _wrap_qp(qp, _jump_to(_t, ldrs, dfn), snap, is_branch=True),
                    is_branch=True, is_uncond_term=(qp == 0), branch_target=tgt,
                )
            if btype == 5:  # br.cloop target25 (ignores qp, decrements ar.lc if > 0)
                return mk(
                    f"br.cloop 0x{tgt:x}",
                    lambda snap, ldrs, dfn, _t=tgt: f"if (c->ar[65] != 0ull) {{ c->ar[65]--; {_jump_to(_t, ldrs, dfn)} }}",
                    r_ar=(65,), w_ar=(65,), is_branch=True, is_uncond_term=False, branch_target=tgt,
                )
        if op == 5:  # br.call b1 = target25
            b1 = (sv >> 6) & 7
            imm21 = _sext((((sv >> 36) & 1) << 20) | ((sv >> 13) & 0xFFFFF), 21)
            tgt = (va + (imm21 << 4)) & 0xFFFFFFFFFFFFFFFF
            next_va = va + 16
            return mk(
                f"br.call b{b1} = 0x{tgt:x}",
                lambda snap, ldrs, dfn, _b1=b1, _t=tgt, _nva=next_va: _wrap_qp(
                    qp, f"ia64_call_push(c, {_b1}, 0x{_nva:x}ull); {_jump_to(_t, ldrs, dfn)}", snap, is_branch=True
                ),
                w_br=(b1,), w_ar=(64,), is_branch=True, is_uncond_term=(qp == 0), branch_target=tgt,
            )
        raise UnsupportedInstructionError(f"Unsupported IA-64 B-slot at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")

    # ---- I-unit (op in 0, 4, 5, 7) ----
    if unit == "I":
        if op == 0:
            x3 = (sv >> 33) & 7
            if x3 == 0:
                x6 = (sv >> 27) & 0x3F
                if x6 == 0x00:  # break.i
                    return mk("break.i", lambda snap, ldrs, dfn, _va=va: _wrap_qp(qp, f"c->ip = 0x{_va:x}ull; c->halted = 1; return;", snap))
                if x6 == 0x01:
                    return mk("nop.i", lambda snap, ldrs, dfn: "")
                if x6 == 0x0A:  # mov.i ar3 = imm8
                    ar3 = (sv >> 20) & 0x7F
                    imm8 = _sext((((sv >> 36) & 1) << 7) | ((sv >> 13) & 0x7F), 8)
                    return mk(
                        f"mov.i ar{ar3} = {imm8}",
                        lambda snap, ldrs, dfn, _a=ar3, _im=imm8: _wrap_qp(qp, f"c->ar[{_a}] = {_u64(_im)};", snap),
                        w_ar=(ar3,),
                    )
                if x6 in (0x10, 0x11, 0x12):  # zxt1/2/4
                    m_map = {0x10: ("zxt1", "0xFFull"), 0x11: ("zxt2", "0xFFFFull"), 0x12: ("zxt4", "0xFFFFFFFFull")}
                    mn, msk = m_map[x6]
                    return mk(
                        f"{mn} r{r1} = r{r3}",
                        lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _m=msk: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_gr_r(_r3, snap)} & {_m});", snap),
                        r_gr=(r3,), w_gr=(r1,),
                    )
                if x6 in (0x14, 0x15, 0x16):  # sxt1/2/4
                    c_map = {0x14: ("sxt1", "(uint64_t)(int64_t)(int8_t)"), 0x15: ("sxt2", "(uint64_t)(int64_t)(int16_t)"), 0x16: ("sxt4", "(uint64_t)(int64_t)(int32_t)")}
                    mn, cast = c_map[x6]
                    return mk(
                        f"{mn} r{r1} = r{r3}",
                        lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _ct=cast: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_ct}({_gr_r(_r3, snap)}));", snap),
                        r_gr=(r3,), w_gr=(r1,),
                    )
                if x6 == 0x2A:  # mov.i ar3 = r2
                    ar3 = (sv >> 20) & 0x7F
                    return mk(
                        f"mov.i ar{ar3} = r{r2}",
                        lambda snap, ldrs, dfn, _a=ar3, _r2=r2: _wrap_qp(qp, f"c->ar[{_a}] = {_gr_r(_r2, snap)};", snap),
                        r_gr=(r2,), w_ar=(ar3,),
                    )
                if x6 == 0x30:  # mov r1 = ip
                    return mk(
                        f"mov r{r1} = ip",
                        lambda snap, ldrs, dfn, _r1=r1, _va=va: _wrap_qp(qp, f"ia64_w(c, {_r1}, 0x{_va:x}ull);", snap),
                        w_gr=(r1,),
                    )
                if x6 == 0x31:  # mov r1 = b2
                    b2 = (sv >> 13) & 7
                    return mk(
                        f"mov r{r1} = b{b2}",
                        lambda snap, ldrs, dfn, _r1=r1, _b2=b2: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_br_r(_b2, snap)});", snap),
                        r_br=(b2,), w_gr=(r1,),
                    )
                if x6 == 0x32:  # mov.i r1 = ar3
                    ar3 = (sv >> 20) & 0x7F
                    return mk(
                        f"mov.i r{r1} = ar{ar3}",
                        lambda snap, ldrs, dfn, _r1=r1, _a=ar3: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_ar_r(_a, snap)});", snap),
                        r_ar=(ar3,), w_gr=(r1,),
                    )
                if x6 == 0x33:  # mov r1 = pr
                    return mk(
                        f"mov r{r1} = pr",
                        lambda snap, ldrs, dfn, _r1=r1: _wrap_qp(qp, f"ia64_w(c, {_r1}, c->pr | 1ull);", snap),
                        w_gr=(r1,),
                    )
            if x3 == 1:  # I20: chk.s.i (no-op in sequential AOT since NaT == 0)
                return mk(f"chk.s.i r{r2}", lambda snap, ldrs, dfn: "")
            if x3 == 3:  # I23: mov pr = r2, mask17
                m17 = _sext((((sv >> 36) & 1) << 16) | (((sv >> 24) & 0xFF) << 8) | (((sv >> 6) & 0x7F) << 1), 17)
                mask64 = m17 & 0xFFFFFFFFFFFFFFFE
                return mk(
                    f"mov pr = r{r2}, 0x{mask64:x}",
                    lambda snap, ldrs, dfn, _r2=r2, _m=mask64: _wrap_qp(
                        qp, f"c->pr = ((c->pr & ~{_u64(_m)}) | ({_gr_r(_r2, snap)} & {_u64(_m)})) | 1ull;", snap
                    ),
                    r_gr=(r2,), w_pr=tuple(range(1, 64)),
                )
            if x3 == 7:  # I21: mov b1 = r2
                b1 = (sv >> 6) & 7
                return mk(
                    f"mov b{b1} = r{r2}",
                    lambda snap, ldrs, dfn, _b1=b1, _r2=r2: _wrap_qp(qp, f"c->b[{_b1}] = {_gr_r(_r2, snap)};", snap),
                    r_gr=(r2,), w_br=(b1,),
                )
            raise UnsupportedInstructionError(f"Unsupported IA-64 I-op0 at 0x{va:x}[{sidx}]: x3={x3} sv=0x{sv:011x}")

        if op == 4:  # I15: dep r1 = r2, r3, pos6, len4
            pos = 63 - ((sv >> 31) & 0x3F)
            length = ((sv >> 27) & 0xF) + 1
            msk = _mask_u64(length)
            clrm = (~(msk << pos)) & 0xFFFFFFFFFFFFFFFF
            return mk(
                f"dep r{r1} = r{r2}, r{r3}, {pos}, {length}",
                lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _p=pos, _m=msk, _cm=clrm: _wrap_qp(
                    qp, f"ia64_w(c, {_r1}, ({_gr_r(_r3, snap)} & {_u64(_cm)}) | (({_gr_r(_r2, snap)} & {_u64(_m)}) << {_p}u));", snap
                ),
                r_gr=(r2, r3), w_gr=(r1,),
            )

        if op == 5:  # I10/I11/I12/I13/I14/I16
            x2 = (sv >> 34) & 3
            x = (sv >> 33) & 1
            if x2 == 0:  # I16: tbit
                tb = (sv >> 36) & 1
                ta = x
                pos = (sv >> 14) & 0x3F
                y = (sv >> 13) & 1
                cbit = (sv >> 12) & 1
                if y == 1:  # tnat (NaT always 0 -> tnat.z is true)
                    return mk(
                        f"tnat.z p{p1}, p{p2} = r{r3}",
                        lambda snap, ldrs, dfn, _p1=p1, _p2=p2, _c=cbit: _emit_cmp_update(qp, _p1, _p2, "1", "unc" if _c else "norm", snap),
                        w_pr=(p1, p2),
                    )
                tmap = {
                    (0, 0, 0): ("z", "norm"), (0, 0, 1): ("z", "unc"),
                    (0, 1, 0): ("z", "and"),  (0, 1, 1): ("nz", "and"),
                    (1, 0, 0): ("z", "or"),   (1, 0, 1): ("nz", "or"),
                    (1, 1, 0): ("z", "or.andcm"), (1, 1, 1): ("nz", "or.andcm"),
                }
                rel, ctype = tmap[(tb, ta, cbit)]
                return mk(
                    f"tbit.{rel}{'' if ctype == 'norm' else '.' + ctype} p{p1}, p{p2} = r{r3}, {pos}",
                    lambda snap, ldrs, dfn, _r3=r3, _pos=pos, _rel=rel, _ct=ctype, _p1=p1, _p2=p2: _emit_cmp_update(
                        qp, _p1, _p2,
                        f"((({_gr_r(_r3, snap)} >> {_pos}u) & 1ull) {'== 0ull' if _rel == 'z' else '!= 0ull'})",
                        _ct, snap,
                    ),
                    r_gr=(r3,), w_pr=(p1, p2),
                )
            if x2 == 1 and x == 0:  # I11: extr.u / extr
                y = (sv >> 13) & 1
                length = ((sv >> 27) & 0x3F) + 1
                pos = (sv >> 14) & 0x3F
                msk = _mask_u64(length)
                if y == 0:  # extr.u
                    return mk(
                        f"extr.u r{r1} = r{r3}, {pos}, {length}",
                        lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _p=pos, _m=msk: _wrap_qp(
                            qp, f"ia64_w(c, {_r1}, ({_gr_r(_r3, snap)} >> {_p}u) & {_u64(_m)});", snap
                        ),
                        r_gr=(r3,), w_gr=(r1,),
                    )
                # extr (signed)
                sh_l = 64 - length
                return mk(
                    f"extr r{r1} = r{r3}, {pos}, {length}",
                    lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _p=pos, _sl=sh_l: _wrap_qp(
                        qp, f"{{ uint64_t _v = ({_gr_r(_r3, snap)} >> {_p}u) << {_sl}u; ia64_w(c, {_r1}, (uint64_t)((int64_t)_v >> {_sl})); }}", snap
                    ),
                    r_gr=(r3,), w_gr=(r1,),
                )
            if x2 == 1 and x == 1:  # I12 (dep.z reg) / I13 (dep.z imm8)
                y26 = (sv >> 26) & 1
                length = ((sv >> 27) & 0x3F) + 1
                pos = 63 - ((sv >> 20) & 0x3F)
                msk = _mask_u64(length)
                if y26 == 0:  # I12: dep.z r1 = r2, pos, len
                    return mk(
                        f"dep.z r{r1} = r{r2}, {pos}, {length}",
                        lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _p=pos, _m=msk: _wrap_qp(
                            qp, f"ia64_w(c, {_r1}, ({_gr_r(_r2, snap)} & {_u64(_m)}) << {_p}u);", snap
                        ),
                        r_gr=(r2,), w_gr=(r1,),
                    )
                # I13: dep.z r1 = imm8, pos, len
                imm8 = _sext((((sv >> 36) & 1) << 7) | ((sv >> 13) & 0x7F), 8)
                val = (imm8 & msk) << pos
                return mk(
                    f"dep.z r{r1} = {imm8}, {pos}, {length}",
                    lambda snap, ldrs, dfn, _r1=r1, _v=val: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_u64(_v)});", snap),
                    w_gr=(r1,),
                )
            if x2 == 3 and x == 0:  # I10: shrp r1 = r2, r3, count6
                cnt = (sv >> 27) & 0x3F
                if cnt == 0:
                    return mk(
                        f"shrp r{r1} = r{r2}, r{r3}, 0",
                        lambda snap, ldrs, dfn, _r1=r1, _r3=r3: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_gr_r(_r3, snap)});", snap),
                        r_gr=(r3,), w_gr=(r1,),
                    )
                return mk(
                    f"shrp r{r1} = r{r2}, r{r3}, {cnt}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _c=cnt: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, ({_gr_r(_r2, snap)} << {64 - _c}u) | ({_gr_r(_r3, snap)} >> {_c}u));", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if x2 == 3 and x == 1:  # I14: dep r1 = imm1, r3, pos, len
                s1 = (sv >> 36) & 1
                length = ((sv >> 27) & 0x3F) + 1
                pos = 63 - ((sv >> 14) & 0x3F)
                msk = _mask_u64(length)
                fill = (msk << pos) if s1 else 0
                clrm = (~(msk << pos)) & 0xFFFFFFFFFFFFFFFF
                return mk(
                    f"dep r{r1} = {-1 if s1 else 0}, r{r3}, {pos}, {length}",
                    lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _f=fill, _cm=clrm: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, ({_gr_r(_r3, snap)} & {_u64(_cm)}) | {_u64(_f)});", snap
                    ),
                    r_gr=(r3,), w_gr=(r1,),
                )
            raise UnsupportedInstructionError(f"Unsupported IA-64 I-op5 at 0x{va:x}[{sidx}]: sv=0x{sv:011x}")

        if op == 7:  # I5/I7: variable shifts, pmpyshr2.u, pmpy2.r, mux1/mux2
            za = (sv >> 36) & 1
            x2a = (sv >> 34) & 3
            zb = (sv >> 33) & 1
            x2c = (sv >> 30) & 3
            x2b = (sv >> 28) & 3
            if za == 1 and x2a == 0 and zb == 1 and x2b == 0 and x2c == 1:  # shl r1 = r2, r3
                return mk(
                    f"shl r{r1} = r{r2}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3: _wrap_qp(
                        qp, f"{{ uint64_t _sh = {_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (_sh >= 64ull) ? 0ull : ({_gr_r(_r2, snap)} << _sh)); }}", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if za == 0 and x2a == 0 and zb == 1 and x2b == 0 and x2c in (0, 2):  # shr.u / shr
                if x2c == 0:
                    return mk(
                        f"shr.u r{r1} = r{r3}, r{r2}",
                        lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3: _wrap_qp(
                            qp, f"{{ uint64_t _sh = {_gr_r(_r2, snap)}; ia64_w(c, {_r1}, (_sh >= 64ull) ? 0ull : ({_gr_r(_r3, snap)} >> _sh)); }}", snap
                        ),
                        r_gr=(r2, r3), w_gr=(r1,),
                    )
                return mk(
                    f"shr r{r1} = r{r3}, r{r2}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3: _wrap_qp(
                        qp, f"{{ uint64_t _sh = {_gr_r(_r2, snap)}; int64_t _v = (int64_t){_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (_sh >= 64ull) ? (_v < 0 ? ~0ull : 0ull) : (uint64_t)(_v >> _sh)); }}", snap
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if za == 0 and x2a == 0 and zb == 1 and x2b == 1 and x2c in (0, 1, 2, 3):  # pmpyshr2.u
                cnt = {0: 0, 1: 7, 2: 15, 3: 16}[x2c]
                return mk(
                    f"pmpyshr2.u r{r1} = r{r2}, r{r3}, {cnt}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _c=cnt: _wrap_qp(
                        qp,
                        f"{{ uint64_t _a = {_gr_r(_r2, snap)}, _b = {_gr_r(_r3, snap)}, _o = 0; "
                        f"for (int _k = 0; _k < 4; ++_k) {{ uint32_t _p = ((uint32_t)((_a >> (_k*16)) & 0xFFFFu) * (uint32_t)((_b >> (_k*16)) & 0xFFFFu)) >> {_c}u; _o |= ((uint64_t)(_p & 0xFFFFu) << (_k*16)); }} "
                        f"ia64_w(c, {_r1}, _o); }}",
                        snap,
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if za == 0 and x2a == 2 and zb == 1 and x2b == 1 and x2c == 3:  # pmpy2.r
                return mk(
                    f"pmpy2.r r{r1} = r{r2}, r{r3}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3: _wrap_qp(
                        qp,
                        f"{{ uint64_t _a = {_gr_r(_r2, snap)}, _b = {_gr_r(_r3, snap)}; "
                        f"uint32_t _lo = (uint32_t)((int32_t)(int16_t)(_a & 0xFFFFu) * (int32_t)(int16_t)(_b & 0xFFFFu)); "
                        f"uint32_t _hi = (uint32_t)((int32_t)(int16_t)((_a >> 32) & 0xFFFFu) * (int32_t)(int16_t)((_b >> 32) & 0xFFFFu)); "
                        f"ia64_w(c, {_r1}, (uint64_t)_lo | ((uint64_t)_hi << 32)); }}",
                        snap,
                    ),
                    r_gr=(r2, r3), w_gr=(r1,),
                )
            if za == 0 and x2a == 3 and zb == 1 and x2b == 2 and x2c == 0:  # mux1
                mb = (sv >> 20) & 0xF
                return mk(
                    f"mux1 r{r1} = r{r2}, 0x{mb:x}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _mb=mb: _wrap_qp(qp, f"ia64_w(c, {_r1}, ia64_mux1({_gr_r(_r2, snap)}, {_mb}u));", snap),
                    r_gr=(r2,), w_gr=(r1,),
                )
            if za == 0 and x2a == 3 and zb == 1 and x2b == 2 and x2c == 2:  # mux2
                mh = (sv >> 20) & 0xFF
                return mk(
                    f"mux2 r{r1} = r{r2}, 0x{mh:x}",
                    lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _mh=mh: _wrap_qp(qp, f"ia64_w(c, {_r1}, ia64_mux2({_gr_r(_r2, snap)}, 0x{_mh:x}u));", snap),
                    r_gr=(r2,), w_gr=(r1,),
                )
            raise UnsupportedInstructionError(f"Unsupported IA-64 I-op7 at 0x{va:x}[{sidx}]: za={za} x2a={x2a} zb={zb} x2c={x2c} x2b={x2b} sv=0x{sv:011x}")

        raise UnsupportedInstructionError(f"Unsupported IA-64 I-slot at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")

    # ---- M-unit (op in 0, 1, 4, 5, 6, 7) ----
    if unit == "M":
        if op == 0:
            x3 = (sv >> 33) & 7
            x6 = (sv >> 27) & 0x3F
            if x3 == 0 and x6 == 0x00:
                return mk("break.m", lambda snap, ldrs, dfn, _va=va: _wrap_qp(qp, f"c->ip = 0x{_va:x}ull; c->halted = 1; return;", snap))
            if x3 == 0 and x6 in (0x01, 0x22, 0x23, 0x24, 0x25):  # nop.m / mf / mf.a / srlz
                return mk("nop.m", lambda snap, ldrs, dfn: "")
            raise UnsupportedInstructionError(f"Unsupported IA-64 M-op0 at 0x{va:x}[{sidx}]: x3={x3} x6={x6:02x}")

        if op == 1:
            x3 = (sv >> 33) & 7
            if x3 == 1:  # M20: chk.s.m (no-op since NaT == 0)
                return mk(f"chk.s.m r{r2}", lambda snap, ldrs, dfn: "")
            if x3 == 6:  # M34: alloc r1 = ar.pfs, i, l, o, r
                sof = (sv >> 13) & 0x7F
                sol = (sv >> 20) & 0x7F
                sor = (sv >> 27) & 0xF
                return mk(
                    f"alloc r{r1} = ar.pfs, {sol}, {sof - sol}, {sor << 3}",
                    lambda snap, ldrs, dfn, _r1=r1, _sf=sof, _sl=sol, _sr=sor: f"ia64_alloc(c, {_r1}, {_sf}u, {_sl}u, {_sr}u);",
                    r_ar=(64,), w_gr=(r1,),
                )
            if x3 == 0:
                x6 = (sv >> 27) & 0x3F
                if x6 == 0x2A:  # mov.m ar3 = r2
                    ar3 = (sv >> 20) & 0x7F
                    return mk(f"mov.m ar{ar3} = r{r2}", lambda snap, ldrs, dfn, _a=ar3, _r2=r2: _wrap_qp(qp, f"c->ar[{_a}] = {_gr_r(_r2, snap)};", snap), r_gr=(r2,), w_ar=(ar3,))
                if x6 == 0x22:  # mov.m r1 = ar3
                    ar3 = (sv >> 20) & 0x7F
                    return mk(f"mov.m r{r1} = ar{ar3}", lambda snap, ldrs, dfn, _r1=r1, _a=ar3: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_ar_r(_a, snap)});", snap), r_ar=(ar3,), w_gr=(r1,))
            raise UnsupportedInstructionError(f"Unsupported IA-64 M-op1 at 0x{va:x}[{sidx}]: x3={x3} sv=0x{sv:011x}")

        if op in (4, 5):  # Integer loads, stores, getf.sig, cmpxchg/xchg
            m = (sv >> 36) & 1
            x6 = (sv >> 30) & 0x3F
            x = (sv >> 27) & 1
            if op == 4 and x == 1:
                if x6 == 0x1C:  # M19: getf.sig r1 = f2
                    f2 = (sv >> 13) & 0x7F
                    return mk(
                        f"getf.sig r{r1} = f{f2}",
                        lambda snap, ldrs, dfn, _r1=r1, _f2=f2: _wrap_qp(qp, f"ia64_w(c, {_r1}, {_fi_r(_f2, snap)});", snap),
                        r_fr=(f2,), w_gr=(r1,),
                    )
                if x6 in (0x08, 0x09, 0x0A, 0x0B):  # xchg1/2/4/8
                    w = 1 << (x6 & 3)
                    rd = {1: "janus_ia64_mem_r8", 2: "janus_ia64_mem_r16", 4: "janus_ia64_mem_r32", 8: "janus_ia64_mem_r64"}[w]
                    wr = {1: "janus_ia64_mem_w8", 2: "janus_ia64_mem_w16", 4: "janus_ia64_mem_w32", 8: "janus_ia64_mem_w64"}[w]
                    ct = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    return mk(
                        f"xchg{w} r{r1} = [r{r3}], r{r2}",
                        lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _rd=rd, _wr=wr, _ct=ct: _wrap_qp(
                            qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; uint64_t _old = {_rd}(c->bus, _ea); {_wr}(c->bus, _ea, ({_ct}){_gr_r(_r2, snap)}); ia64_w(c, {_r1}, _old); }}", snap
                        ),
                        r_gr=(r2, r3), w_gr=(r1,),
                    )
                if x6 in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07):  # cmpxchg.acq / .rel
                    w = 1 << (x6 & 3)
                    rd = {1: "janus_ia64_mem_r8", 2: "janus_ia64_mem_r16", 4: "janus_ia64_mem_r32", 8: "janus_ia64_mem_r64"}[w]
                    wr = {1: "janus_ia64_mem_w8", 2: "janus_ia64_mem_w16", 4: "janus_ia64_mem_w32", 8: "janus_ia64_mem_w64"}[w]
                    ct = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    return mk(
                        f"cmpxchg{w} r{r1} = [r{r3}], r{r2}, ar.ccv",
                        lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _rd=rd, _wr=wr, _ct=ct: _wrap_qp(
                            qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; uint64_t _old = {_rd}(c->bus, _ea); if (_old == ({_ct}){_ar_r(32, snap)}) {_wr}(c->bus, _ea, ({_ct}){_gr_r(_r2, snap)}); ia64_w(c, {_r1}, _old); }}", snap
                        ),
                        r_gr=(r2, r3), r_ar=(32,), w_gr=(r1,),
                    )
                raise UnsupportedInstructionError(f"Unsupported IA-64 M-op4(x=1) at 0x{va:x}[{sidx}]: x6=0x{x6:02x}")

            # Regular integer loads (x6 < 0x30) and stores (x6 >= 0x30)
            is_store = (x6 >= 0x30)
            is_spec = (not is_store) and (x6 in (0x04, 0x05, 0x06, 0x07, 0x0C, 0x0D, 0x0E, 0x0F))
            if x6 in (0x1B, 0x3B):
                w = 8
            else:
                w = 1 << (x6 & 3)
            sfx = "_s" if is_spec else ""
            rd = {1: f"janus_ia64_mem_r8{sfx}", 2: f"janus_ia64_mem_r16{sfx}", 4: f"janus_ia64_mem_r32{sfx}", 8: f"janus_ia64_mem_r64{sfx}"}[w]
            wr = {1: "janus_ia64_mem_w8", 2: "janus_ia64_mem_w16", 4: "janus_ia64_mem_w32", 8: "janus_ia64_mem_w64"}[w]
            ct = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]

            if not is_store:
                if op == 5:  # post-inc imm9
                    imm9 = _sext((m << 8) | (x << 7) | ((sv >> 13) & 0x7F), 9)
                    return mk(
                        f"ld{w} r{r1} = [r{r3}], {imm9}",
                        lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _rd=rd, _im=imm9: _wrap_qp(
                            qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (uint64_t){_rd}(c->bus, _ea)); ia64_w(c, {_r3}, _ea + {_u64(_im)}); }}", snap
                        ),
                        r_gr=(r3,), w_gr=(r1, r3),
                    )
                if m == 1:  # op==4, post-inc reg r2
                    return mk(
                        f"ld{w} r{r1} = [r{r3}], r{r2}",
                        lambda snap, ldrs, dfn, _r1=r1, _r2=r2, _r3=r3, _rd=rd: _wrap_qp(
                            qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; ia64_w(c, {_r1}, (uint64_t){_rd}(c->bus, _ea)); ia64_w(c, {_r3}, _ea + {_gr_r(_r2, snap)}); }}", snap
                        ),
                        r_gr=(r2, r3), w_gr=(r1, r3),
                    )
                return mk(
                    f"ld{w} r{r1} = [r{r3}]",
                    lambda snap, ldrs, dfn, _r1=r1, _r3=r3, _rd=rd: _wrap_qp(
                        qp, f"ia64_w(c, {_r1}, (uint64_t){_rd}(c->bus, {_gr_r(_r3, snap)}));", snap
                    ),
                    r_gr=(r3,), w_gr=(r1,),
                )
            else:
                if op == 5:  # store post-inc imm9
                    imm9 = _sext((m << 8) | (x << 7) | ((sv >> 6) & 0x7F), 9)
                    return mk(
                        f"st{w} [r{r3}] = r{r2}, {imm9}",
                        lambda snap, ldrs, dfn, _r2=r2, _r3=r3, _wr=wr, _ct=ct, _im=imm9: _wrap_qp(
                            qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; {_wr}(c->bus, _ea, ({_ct}){_gr_r(_r2, snap)}); ia64_w(c, {_r3}, _ea + {_u64(_im)}); }}", snap
                        ),
                        r_gr=(r2, r3), w_gr=(r3,),
                    )
                return mk(
                    f"st{w} [r{r3}] = r{r2}",
                    lambda snap, ldrs, dfn, _r2=r2, _r3=r3, _wr=wr, _ct=ct: _wrap_qp(
                        qp, f"{_wr}(c->bus, {_gr_r(_r3, snap)}, ({_ct}){_gr_r(_r2, snap)});", snap
                    ),
                    r_gr=(r2, r3),
                )

        if op in (6, 7):  # FP loads/stores, setf.*, lfetch
            m = (sv >> 36) & 1
            x6 = (sv >> 30) & 0x3F
            x = (sv >> 27) & 1
            if op == 6 and x == 1:
                f1 = (sv >> 6) & 0x7F
                if x6 == 0x1C:  # setf.sig f1 = r2
                    return mk(
                        f"setf.sig f{f1} = r{r2}",
                        lambda snap, ldrs, dfn, _f1=f1, _r2=r2: _wrap_qp(qp, f"ia64_fw(c, {_f1}, 0.0, {_gr_r(_r2, snap)});", snap),
                        r_gr=(r2,), w_fr=(f1,),
                    )
                if x6 == 0x1D:  # setf.exp f1 = r2 (exp+sign, e.g. 0x1003E -> 2^63)
                    return mk(
                        f"setf.exp f{f1} = r{r2}",
                        lambda snap, ldrs, dfn, _f1=f1, _r2=r2: _wrap_qp(
                            qp,
                            f"{{ uint64_t _e = {_gr_r(_r2, snap)}; int _neg = (int)((_e >> 17) & 1ull); int _exp = (int)(_e & 0x1FFFFull) - 65535; "
                            f"uint64_t _de = (uint64_t)(_exp + 1023) & 0x7FFull; uint64_t _bits = ((uint64_t)_neg << 63) | (_de << 52); "
                            f"double _dv; __builtin_memcpy(&_dv, &_bits, 8); ia64_fw(c, {_f1}, _dv, 0x8000000000000000ull); }}",
                            snap,
                        ),
                        r_gr=(r2,), w_fr=(f1,),
                    )
                if x6 == 0x1E:  # setf.s f1 = r2 (IEEE float32 -> double)
                    return mk(
                        f"setf.s f{f1} = r{r2}",
                        lambda snap, ldrs, dfn, _f1=f1, _r2=r2: _wrap_qp(
                            qp, f"{{ uint32_t _u = (uint32_t){_gr_r(_r2, snap)}; float _fv; __builtin_memcpy(&_fv, &_u, 4); ia64_fw(c, {_f1}, (double)_fv, (uint64_t)_u); }}", snap
                        ),
                        r_gr=(r2,), w_fr=(f1,),
                    )
                if x6 == 0x1F:  # setf.d f1 = r2 (IEEE float64)
                    return mk(
                        f"setf.d f{f1} = r{r2}",
                        lambda snap, ldrs, dfn, _f1=f1, _r2=r2: _wrap_qp(
                            qp, f"{{ uint64_t _u = {_gr_r(_r2, snap)}; double _dv; __builtin_memcpy(&_dv, &_u, 8); ia64_fw(c, {_f1}, _dv, _u); }}", snap
                        ),
                        r_gr=(r2,), w_fr=(f1,),
                    )
            if x6 in (0x2C, 0x2D, 0x2E, 0x2F):  # lfetch (prefetch hint -> no-op)
                return mk(f"lfetch [r{r3}]", lambda snap, ldrs, dfn: "")
            if x6 == 0x1B:  # ldf.fill f1 = [r3] (, imm9)
                f1 = (sv >> 6) & 0x7F
                imm9 = _sext((m << 8) | (x << 7) | ((sv >> 13) & 0x7F), 9) if op == 7 else 0
                inc_s = f" ia64_w(c, {r3}, _ea + {_u64(imm9)});" if op == 7 else ""
                return mk(
                    f"ldf.fill f{f1} = [r{r3}]{f', {imm9}' if op == 7 else ''}",
                    lambda snap, ldrs, dfn, _f1=f1, _r3=r3, _inc=inc_s: _wrap_qp(
                        qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; uint64_t _b0 = janus_ia64_mem_r64(c->bus, _ea); uint64_t _b1 = janus_ia64_mem_r64(c->bus, _ea + 8ull); double _dv; __builtin_memcpy(&_dv, &_b0, 8); ia64_fw(c, {_f1}, _dv, _b1);{_inc} }}", snap
                    ),
                    r_gr=(r3,), w_gr=(r3,) if op == 7 else (), w_fr=(f1,),
                )
            if x6 == 0x3B:  # stf.spill [r3] = f2 (, imm9)
                f2 = (sv >> 13) & 0x7F
                imm9 = _sext((m << 8) | (x << 7) | ((sv >> 6) & 0x7F), 9) if op == 7 else 0
                inc_s = f" ia64_w(c, {r3}, _ea + {_u64(imm9)});" if op == 7 else ""
                return mk(
                    f"stf.spill [r{r3}] = f{f2}{f', {imm9}' if op == 7 else ''}",
                    lambda snap, ldrs, dfn, _f2=f2, _r3=r3, _inc=inc_s: _wrap_qp(
                        qp, f"{{ uint64_t _ea = {_gr_r(_r3, snap)}; double _dv = {_fd_r(_f2, snap)}; uint64_t _b0; __builtin_memcpy(&_b0, &_dv, 8); janus_ia64_mem_w64(c->bus, _ea, _b0); janus_ia64_mem_w64(c->bus, _ea + 8ull, {_fi_r(_f2, snap)});{_inc} }}", snap
                    ),
                    r_gr=(r3,), r_fr=(f2,), w_gr=(r3,) if op == 7 else (),
                )
            raise UnsupportedInstructionError(f"Unsupported IA-64 M-op{op} at 0x{va:x}[{sidx}]: x6=0x{x6:02x} x={x}")

        raise UnsupportedInstructionError(f"Unsupported IA-64 M-slot at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")

    # ---- F-unit (op in 0, 8, 12, 14) ----
    if unit == "F":
        f1 = (sv >> 6) & 0x7F
        f2 = (sv >> 13) & 0x7F
        f3 = (sv >> 20) & 0x7F
        f4 = (sv >> 27) & 0x7F
        if op == 0:
            x = (sv >> 33) & 1
            if x == 1:  # F14: frcpa f1, p2 = f2, f3 (Newton-Raphson reciprocal approx)
                fp2 = (sv >> 27) & 0x3F
                return mk(
                    f"frcpa f{f1}, p{fp2} = f{f2}, f{f3}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _p2=fp2: _wrap_qp(
                        qp, f"{{ double _d = {_fd_r(_f3, snap)}; if (_d != 0.0) {{ ia64_fw(c, {_f1}, 1.0 / _d, 0ull); ia64_pw(c, {_p2}, 1); }} else {{ ia64_fw(c, {_f1}, 0.0, 0ull); ia64_pw(c, {_p2}, 0); }} }}", snap
                    ),
                    r_fr=(f2, f3), w_fr=(f1,), w_pr=(fp2,),
                )
            x6 = (sv >> 27) & 0x3F
            if x6 == 0x01:
                return mk("nop.f", lambda snap, ldrs, dfn: "")
            if x6 == 0x1C:  # fcvt.xf f1 = f2 (int64 sig -> double)
                return mk(
                    f"fcvt.xf f{f1} = f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2: _wrap_qp(qp, f"ia64_fw(c, {_f1}, (double)(int64_t){_fi_r(_f2, snap)}, {_fi_r(_f2, snap)});", snap),
                    r_fr=(f2,), w_fr=(f1,),
                )
            if x6 in (0x18, 0x1A):  # fcvt.fx / fcvt.fx.trunc (double -> int64 sig)
                return mk(
                    f"fcvt.fx.trunc f{f1} = f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2: _wrap_qp(qp, f"ia64_fw(c, {_f1}, {_fd_r(_f2, snap)}, (uint64_t)(int64_t){_fd_r(_f2, snap)});", snap),
                    r_fr=(f2,), w_fr=(f1,),
                )
            if x6 in (0x19, 0x1B):  # fcvt.fxu / fcvt.fxu.trunc (double -> uint64 sig)
                return mk(
                    f"fcvt.fxu.trunc f{f1} = f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2: _wrap_qp(qp, f"ia64_fw(c, {_f1}, {_fd_r(_f2, snap)}, (uint64_t){_fd_r(_f2, snap)});", snap),
                    r_fr=(f2,), w_fr=(f1,),
                )
        if op == 8:  # F1: fma f1 = f3, f4, f2
            return mk(
                f"fma f{f1} = f{f3}, f{f4}, f{f2}",
                lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                    qp, f"ia64_fw(c, {_f1}, ({_fd_r(_f3, snap)} * {_fd_r(_f4, snap)}) + {_fd_r(_f2, snap)}, 0ull);", snap
                ),
                r_fr=(f2, f3, f4), w_fr=(f1,),
            )
        if op == 10:  # F1: fms f1 = f3, f4, f2
            return mk(
                f"fms f{f1} = f{f3}, f{f4}, f{f2}",
                lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                    qp, f"ia64_fw(c, {_f1}, ({_fd_r(_f3, snap)} * {_fd_r(_f4, snap)}) - {_fd_r(_f2, snap)}, 0ull);", snap
                ),
                r_fr=(f2, f3, f4), w_fr=(f1,),
            )
        if op == 12:  # F1: fnma f1 = f3, f4, f2
            return mk(
                f"fnma f{f1} = f{f3}, f{f4}, f{f2}",
                lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                    qp, f"ia64_fw(c, {_f1}, -({_fd_r(_f3, snap)} * {_fd_r(_f4, snap)}) + {_fd_r(_f2, snap)}, 0ull);", snap
                ),
                r_fr=(f2, f3, f4), w_fr=(f1,),
            )
        if op == 14 and ((sv >> 33) & 1) == 1:  # F2: xma.l / xma.h / xma.hu
            x2 = (sv >> 34) & 3
            if x2 == 0:  # xma.l
                return mk(
                    f"xma.l f{f1} = f{f3}, f{f4}, f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                        qp, f"ia64_fw(c, {_f1}, 0.0, ({_fi_r(_f3, snap)} * {_fi_r(_f4, snap)}) + {_fi_r(_f2, snap)});", snap
                    ),
                    r_fr=(f2, f3, f4), w_fr=(f1,),
                )
            if x2 == 2:  # xma.hu
                return mk(
                    f"xma.hu f{f1} = f{f3}, f{f4}, f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                        qp, f"ia64_fw(c, {_f1}, 0.0, (uint64_t)(((unsigned __int128){_fi_r(_f3, snap)} * (unsigned __int128){_fi_r(_f4, snap)} + (unsigned __int128){_fi_r(_f2, snap)}) >> 64));", snap
                    ),
                    r_fr=(f2, f3, f4), w_fr=(f1,),
                )
            if x2 == 3:  # xma.h
                return mk(
                    f"xma.h f{f1} = f{f3}, f{f4}, f{f2}",
                    lambda snap, ldrs, dfn, _f1=f1, _f2=f2, _f3=f3, _f4=f4: _wrap_qp(
                        qp, f"ia64_fw(c, {_f1}, 0.0, (uint64_t)(((__int128)(int64_t){_fi_r(_f3, snap)} * (__int128)(int64_t){_fi_r(_f4, snap)} + (__int128)(int64_t){_fi_r(_f2, snap)}) >> 64));", snap
                    ),
                    r_fr=(f2, f3, f4), w_fr=(f1,),
                )
        raise UnsupportedInstructionError(f"Unsupported IA-64 F-slot at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")

    raise UnsupportedInstructionError(f"Unsupported IA-64 unit {unit} at 0x{va:x}[{sidx}]: op={op} sv=0x{sv:011x}")


def _decode_bundle(driver: LoadedDriver, va: int) -> Tuple[str, List[DecodedSlot]]:
    raw = driver.read_bytes(va, 16)
    lo, hi = struct.unpack("<QQ", raw)
    tmpl = lo & 0x1F
    if tmpl not in TMPL_TABLE:
        raise UnsupportedInstructionError(f"Unsupported IA-64 bundle template 0x{tmpl:02x} at 0x{va:x}")
    u0, u1, u2, stops = TMPL_TABLE[tmpl]
    s0 = (lo >> 5) & ((1 << 41) - 1)
    s1 = ((lo >> 46) | ((hi & ((1 << 23) - 1)) << 18)) & ((1 << 41) - 1)
    s2 = (hi >> 23) & ((1 << 41) - 1)
    slots = [
        _decode_slot(va, 0, u0, s0, 0, bool(stops & 1)),
        _decode_slot(va, 1, u1, s1, 0, bool(stops & 2)),
        _decode_slot(va, 2, u2, s2, s1 if u2 == "X" else 0, bool(stops & 4)),
    ]
    return f"{u0}{u1}{u2}", slots


def lift_ia64_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    extra_seeds: Optional[List[int]] = None,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a PE32+ Intel Itanium IA-64 Windows driver into a standalone C translation unit."""
    if driver.arch != "ia64":
        raise ValueError(f"lift_ia64_driver requires ia64 driver, got {driver.arch}")

    pfx = (prefix or driver.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    upfx = pfx.upper()
    dispatch_fn = f"{pfx}_dispatch"

    # Discover all bundle addresses from .pdata functions, entry_va, reloc_targets, and extra_seeds
    bundles: Dict[int, Tuple[str, List[DecodedSlot]]] = {}
    leaders: Set[int] = set()
    unsupported: List[str] = []

    ranges: List[Tuple[int, int]] = [(pf.begin_va, pf.end_va) for pf in driver.pdata_funcs]
    if not ranges:
        for sec in driver.sections:
            if sec.executable and sec.vaddr <= driver.entry_va < sec.vaddr + sec.vsize:
                ranges.append((driver.entry_va, (sec.vaddr + sec.vsize) & ~15))
                break

    def decode_va(bva: int) -> None:
        if bva in bundles or (bva & 15) != 0 or not driver.va_in_image(bva) or not driver.va_in_image(bva + 15):
            return
        try:
            bundles[bva] = _decode_bundle(driver, bva)
        except UnsupportedInstructionError as exc:
            if strict:
                raise
            unsupported.append(str(exc))

    for bva, eva in ranges:
        leaders.add(bva)
        for va in range(bva, eva, 16):
            decode_va(va)

    # Seed from entry_va, exports, extra_seeds, and 16-byte IA-64 function descriptors
    # `{code_va, gp_va}` referenced by .reloc (skipping arbitrary ASCII/UTF-16 data tables in .text!)
    seed_vas: List[int] = [driver.entry_va] + list(driver.exports.values()) + list(extra_seeds or [])
    if driver.gp_va:
        for site in driver.reloc_sites:
            if driver.va_in_image(site) and driver.va_in_image(site + 15):
                cva, gva = struct.unpack_from("<QQ", driver.image, site - driver.image_base)
                if gva == driver.gp_va and (cva & 15) == 0 and driver.is_code_va(cva):
                    seed_vas.append(cva)

    queue: List[int] = list(seed_vas)
    # Seed queue with all branch targets already seen in .pdata
    for bva, (_tname, slots) in list(bundles.items()):
        for sl in slots:
            if sl.branch_target is not None:
                queue.append(sl.branch_target)
            if sl.is_branch:
                leaders.add(bva + 16)

    visited_linear: Set[int] = set()
    while queue:
        cur = queue.pop()
        if (cur & 15) != 0 or not driver.is_code_va(cur):
            continue
        leaders.add(cur)
        if cur in bundles:
            continue
        # Linearly decode small thunks/blocks outside .pdata until an unconditional terminator or zero bundle
        va = cur
        while va not in visited_linear and driver.is_code_va(va) and driver.va_in_image(va + 15):
            visited_linear.add(va)
            raw16 = driver.read_bytes(va, 16)
            if raw16 == b"\x00" * 16:
                break
            decode_va(va)
            if va not in bundles:
                break
            _tn, sls = bundles[va]
            term = False
            for sl in sls:
                if sl.branch_target is not None:
                    leaders.add(sl.branch_target)
                    if sl.branch_target not in bundles:
                        queue.append(sl.branch_target)
                if sl.is_branch:
                    leaders.add(va + 16)
                if sl.is_uncond_term:
                    term = True
            if term:
                break
            va += 16

    # Mark all branch targets & post-branch fallthroughs as block leaders
    for bva, (_tname, sls) in bundles.items():
        for sl in sls:
            if sl.branch_target is not None and sl.branch_target in bundles:
                leaders.add(sl.branch_target)
            if sl.is_branch and (bva + 16) in bundles:
                leaders.add(bva + 16)

    sorted_leaders = sorted(v for v in leaders if v in bundles)
    leader_set = set(sorted_leaders)

    # Group bundles into basic blocks
    blocks: Dict[int, List[int]] = {}
    for lva in sorted_leaders:
        blk: List[int] = []
        va = lva
        while va in bundles:
            if va != lva and va in leader_set:
                break
            blk.append(va)
            _tn, sls = bundles[va]
            if any(sl.is_branch for sl in sls):
                break
            va += 16
        blocks[lva] = blk

    out: List[str] = []
    out.append("/* Auto-generated by JANUS-AOT (clean-room Apache-2.0) */")
    out.append(f"/* Source: {driver.name} ({driver.fmt}/{driver.arch}, sha256={driver.sha256}) */")
    out.append(f"/* ImageBase=0x{driver.image_base:016x}, EntryVA=0x{driver.entry_va:016x}, GP=0x{driver.gp_va:016x}, Size=0x{len(driver.image):x} */")
    out.append("#define JANUS_NEED_IA64_RUNTIME 1")
    out.append(RUNTIME_HEADER)
    out.append(f"#define {upfx}_IMAGE_BASE  0x{driver.image_base:016x}ull")
    out.append(f"#define {upfx}_IMAGE_SIZE  0x{len(driver.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA    0x{driver.entry_va:016x}ull")
    out.append(f"#define {upfx}_GP_VA       0x{driver.gp_va:016x}ull")
    out.append(f"#define {upfx}_IMPORT_COUNT {len(driver.imports)}u")
    out.append("")

    out.append(f"static const char *const {pfx}_import_names[{max(1, len(driver.imports))}] = {{")
    if driver.imports:
        for ie in driver.imports:
            out.append(f'    "{ie.dll}!{ie.name}",')
    else:
        out.append('    "",')
    out.append("};")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
        img = bytes(driver.image)
        for i in range(0, len(img), 16):
            chunk = img[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_ia64_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(lva)}(janus_ia64_cpu_t *c);")
    out.append("")

    total_slots = 0
    for lva in sorted_leaders:
        blk = blocks[lva]
        out.append(f"static JANUS_NOINLINE void {_bname(lva)}(janus_ia64_cpu_t *c) {{")
        out.append("    c->block_count++;")

        # Partition block's slots into EPIC instruction groups separated by stop bits `;;`
        all_slots: List[DecodedSlot] = []
        for bva in blk:
            _tn, sls = bundles[bva]
            all_slots.extend(sls)
        total_slots += len(all_slots)

        groups: List[List[DecodedSlot]] = []
        cur_grp: List[DecodedSlot] = []
        for sl in all_slots:
            cur_grp.append(sl)
            if sl.stop_after:
                groups.append(cur_grp)
                cur_grp = []
        if cur_grp:
            groups.append(cur_grp)

        terminated = False
        last_bva = -1
        for grp in groups:
            # Detect any WAR hazards within this EPIC instruction group:
            # if slot j > i reads a register written by slot i, snapshot it at group entry!
            snap: Dict[str, Set[int]] = {"gr": set(), "pr": set(), "br": set(), "ar": set(), "fr": set()}
            written_gr: Set[int] = set()
            written_pr: Set[int] = set()
            written_br: Set[int] = set()
            written_ar: Set[int] = set()
            written_fr: Set[int] = set()
            for sl in grp:
                snap["gr"] |= (sl.reads_gr & written_gr)
                if not sl.is_branch:
                    snap["pr"] |= (sl.reads_pr & written_pr)
                    snap["br"] |= (sl.reads_br & written_br)
                    snap["ar"] |= (sl.reads_ar & written_ar)
                snap["fr"] |= (sl.reads_fr & written_fr)
                written_gr |= sl.writes_gr
                written_pr |= sl.writes_pr
                written_br |= sl.writes_br
                written_ar |= sl.writes_ar
                written_fr |= sl.writes_fr

            has_snap = any(snap.values())
            if has_snap:
                decls: List[str] = []
                for idx in sorted(snap["gr"]):
                    decls.append(f"uint64_t _sg_r{idx} = ia64_r(c, {idx});")
                for idx in sorted(snap["pr"]):
                    decls.append(f"int _sg_p{idx} = ia64_p(c, {idx});")
                for idx in sorted(snap["br"]):
                    decls.append(f"uint64_t _sg_b{idx} = c->b[{idx}];")
                for idx in sorted(snap["ar"]):
                    decls.append(f"uint64_t _sg_ar{idx} = c->ar[{idx}];")
                for idx in sorted(snap["fr"]):
                    decls.append(f"double _sg_fd{idx} = ia64_fd(c, {idx}); uint64_t _sg_fi{idx} = ia64_fi(c, {idx});")
                out.append("    { " + " ".join(decls))

            indent = "      " if has_snap else "    "
            for sl in grp:
                if sl.bundle_va != last_bva:
                    last_bva = sl.bundle_va
                    tn_lbl = bundles[sl.bundle_va][0]
                    braw = driver.read_bytes(sl.bundle_va, 16)
                    bhex = braw.hex() if braw is not None else "00" * 16
                    out.append(f"{indent}/* bundle {sl.bundle_va:08x}: {bhex} ({tn_lbl}) */")
                stmt = sl.emit_fn(snap, leader_set, dispatch_fn)
                if sl.asm and not sl.asm.startswith("/*"):
                    raw_hex = f"{sl.raw_slot1:011x}_{sl.raw_slot:011x}" if sl.unit == "X" else f"{sl.raw_slot:011x}"
                    out.append(f"{indent}/* {sl.bundle_va:08x}[{sl.slot_idx}]: {raw_hex} | {sl.unit}: {sl.asm}{' ;;' if sl.stop_after else ''} */")
                if stmt:
                    out.append(f"{indent}{stmt}")
                if sl.is_uncond_term:
                    terminated = True
                    break
            if has_snap:
                out.append("    }")
            if terminated:
                break

        if not terminated and blk:
            fall = blk[-1] + 16
            out.append(f"    {_jump_to(fall, leader_set, dispatch_fn)}")
        out.append("}")
        out.append("")

    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_ia64_cpu_t *c) {{")
    out.append("    uint64_t tgt = c->ip;")
    out.append("    if (tgt == JANUS_IA64_RET_SENTINEL) { return; }")
    out.append("    if ((tgt & JANUS_IA64_IMPORT_MASK) == JANUS_IA64_IMPORT_BASE) {")
    out.append("        uint32_t idx = (uint32_t)(tgt & 0xFFFFFFFFull);")
    out.append("        if (c->on_import) { c->on_import(c, idx); }")
    out.append("        if (c->halted || c->ip == JANUS_IA64_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_fn}(c);")
    out.append("    }")
    out.append("    switch (tgt) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname(lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_ia64_cpu_t *c, uint64_t fn_va) {{")
    out.append("    c->b[0] = JANUS_IA64_RET_SENTINEL;")
    out.append("    c->pr |= 1ull;")
    out.append("    c->ip = fn_va;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_slots,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
