"""Clean-room PowerPC 32-bit LE Basic-Block-to-C Lifter for JANUS-AOT.

Lifts Windows NT PowerPC (Machine 0x01F0) PE32 drivers and PReP / Linux
PowerPC 32-bit Little-Endian ELF32 binaries into portable C with guest
addresses, raw 32-bit LE instruction bytes, and PowerPC assembly beside
every statement.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from collections import deque
import struct
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


_PPC_LE_HELPERS_C = r'''#ifndef JANUS_PPC_LE_HELPERS_DEFINED
#define JANUS_PPC_LE_HELPERS_DEFINED
JANUS_INLINE uint32_t ppc_le_rotl32(uint32_t v, uint32_t sh) {
    sh &= 31u; return sh ? ((v << sh) | (v >> (32u - sh))) : v;
}
JANUS_INLINE uint32_t ppc_le_mask32(uint32_t mb, uint32_t me) {
    uint32_t m_start = 0xFFFFFFFFu >> (mb & 31u);
    uint32_t m_end = 0xFFFFFFFFu << (31u - (me & 31u));
    return (mb <= me) ? (m_start & m_end) : (m_start | m_end);
}
JANUS_INLINE void ppc_le_set_cr_s(janus_ppc_cpu_t *c, int crf, int32_t a, int32_t b) {
    uint32_t bits = (a < b) ? 8u : ((a > b) ? 4u : 2u);
    if (c->xer & 0x80000000u) bits |= 1u;
    uint32_t sh = (uint32_t)((7 - (crf & 7)) * 4);
    c->cr = (c->cr & ~(0xFu << sh)) | (bits << sh);
}
JANUS_INLINE void ppc_le_set_cr_u(janus_ppc_cpu_t *c, int crf, uint32_t a, uint32_t b) {
    uint32_t bits = (a < b) ? 8u : ((a > b) ? 4u : 2u);
    if (c->xer & 0x80000000u) bits |= 1u;
    uint32_t sh = (uint32_t)((7 - (crf & 7)) * 4);
    c->cr = (c->cr & ~(0xFu << sh)) | (bits << sh);
}
JANUS_INLINE int ppc_le_cr_bit(const janus_ppc_cpu_t *c, int bi) {
    return (int)((c->cr >> (31 - (bi & 31))) & 1u);
}
JANUS_INLINE uint32_t ppc_le_clz32(uint32_t v) {
    if (v == 0u) return 32u;
    uint32_t n = 0u;
    while ((v & 0x80000000u) == 0u) { v <<= 1; n++; }
    return n;
}
JANUS_INLINE uint32_t ppc_le_bswap32(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}
JANUS_INLINE uint16_t ppc_le_bswap16(uint16_t v) {
    return (uint16_t)(((v & 0xFFu) << 8) | ((v >> 8) & 0xFFu));
}
#endif
'''

_CR_LOGIC_OPS_LE: Dict[int, Tuple[str, str]] = {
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


def _ppc_le_bo_cond(bo: int, bi: int, allow_ctr: bool) -> Tuple[str, Optional[str], bool]:
    dec_ctr = allow_ctr and ((bo & 0x04) == 0)
    test_cr = (bo & 0x10) == 0
    pre = "c->ctr -= 1u; " if dec_ctr else ""
    conds: List[str] = []
    if dec_ctr:
        conds.append("(c->ctr == 0u)" if (bo & 0x02) else "(c->ctr != 0u)")
    if test_cr:
        want = 1 if (bo & 0x08) else 0
        conds.append(f"(ppc_le_cr_bit(c, {bi}) {'!=' if want else '=='} 0)")
    if not conds:
        return pre, None, True
    return pre, " && ".join(conds), False


def _ppc_le_set_ca(expr: str) -> str:
    return f"if ({expr}) {{ c->xer |= 0x20000000u; }} else {{ c->xer &= ~0x20000000u; }}"


def _ppc_le_jump(tgt: int, leader_set: Set[int]) -> str:
    if tgt in leader_set:
        return f"JANUS_MUSTTAIL return P_{tgt:08x}(c);"
    return f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_ppc_dispatch(c);"


def _decode_and_emit_ppc(va: int, word: int, leader_set: Set[int]) -> Tuple[str, str, bool]:
    op = (word >> 26) & 0x3F
    rd = (word >> 21) & 0x1F
    ra = (word >> 16) & 0x1F
    rb = (word >> 11) & 0x1F
    simm = _sext(word & 0xFFFF, 16)
    uimm = word & 0xFFFF
    rc = bool(word & 1)
    next_va = (va + 4) & 0xFFFFFFFF
    base_a = "0u" if ra == 0 else f"c->gpr[{ra}]"

    # Immediate arithmetic & compares
    if op == 14:  # addi / li
        asm = f"li r{rd}, {simm}" if ra == 0 else f"addi r{rd}, r{ra}, {simm}"
        return asm, f"c->gpr[{rd}] = (uint32_t)({base_a} + (uint32_t)(int32_t)({simm}));", False
    if op == 15:  # addis / lis
        asm = f"lis r{rd}, 0x{uimm:x}" if ra == 0 else f"addis r{rd}, r{ra}, 0x{uimm:x}"
        return asm, f"c->gpr[{rd}] = (uint32_t)({base_a} + ((uint32_t)0x{uimm:x}u << 16));", False
    if op in (12, 13):  # addic / addic.
        cr_s = " ppc_le_set_cr_s(c, 0, (int32_t)_r, 0);" if op == 13 else ""
        return (
            f"{'addic.' if op == 13 else 'addic'} r{rd}, r{ra}, {simm}",
            f"{{ uint64_t _s = (uint64_t)c->gpr[{ra}] + (uint64_t)(uint32_t)(int32_t)({simm}); "
            f"uint32_t _r = (uint32_t)_s; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_s >> 32) != 0ull')}{cr_s} }}",
            False,
        )
    if op == 8:  # subfic
        return (
            f"subfic r{rd}, r{ra}, {simm}",
            f"{{ uint64_t _s = (uint64_t)(~c->gpr[{ra}]) + (uint64_t)(uint32_t)(int32_t)({simm}) + 1ull; "
            f"c->gpr[{rd}] = (uint32_t)_s; {_ppc_le_set_ca('(_s >> 32) != 0ull')} }}",
            False,
        )
    if op == 7:  # mulli
        return f"mulli r{rd}, r{ra}, {simm}", f"c->gpr[{rd}] = (uint32_t)((int64_t)(int32_t)c->gpr[{ra}] * (int64_t)({simm}));", False
    if op == 11:  # cmpi
        crfd = (word >> 23) & 0x7
        return f"cmpwi cr{crfd}, r{ra}, {simm}", f"ppc_le_set_cr_s(c, {crfd}, (int32_t)c->gpr[{ra}], (int32_t)({simm}));", False
    if op == 10:  # cmpli
        crfd = (word >> 23) & 0x7
        return f"cmplwi cr{crfd}, r{ra}, 0x{uimm:x}", f"ppc_le_set_cr_u(c, {crfd}, c->gpr[{ra}], 0x{uimm:x}u);", False

    # Immediate logical
    if op == 24:  # ori
        asm = "nop" if (rd == 0 and ra == 0 and uimm == 0) else f"ori r{ra}, r{rd}, 0x{uimm:x}"
        return asm, f"c->gpr[{ra}] = c->gpr[{rd}] | 0x{uimm:x}u;", False
    if op == 25:  # oris
        return f"oris r{ra}, r{rd}, 0x{uimm:x}", f"c->gpr[{ra}] = c->gpr[{rd}] | (0x{uimm:x}u << 16);", False
    if op == 26:  # xori
        return f"xori r{ra}, r{rd}, 0x{uimm:x}", f"c->gpr[{ra}] = c->gpr[{rd}] ^ 0x{uimm:x}u;", False
    if op == 27:  # xoris
        return f"xoris r{ra}, r{rd}, 0x{uimm:x}", f"c->gpr[{ra}] = c->gpr[{rd}] ^ (0x{uimm:x}u << 16);", False
    if op == 28:  # andi.
        return f"andi. r{ra}, r{rd}, 0x{uimm:x}", (
            f"{{ uint32_t _r = c->gpr[{rd}] & 0x{uimm:x}u; c->gpr[{ra}] = _r; ppc_le_set_cr_s(c, 0, (int32_t)_r, 0); }}"
        ), False
    if op == 29:  # andis.
        return f"andis. r{ra}, r{rd}, 0x{uimm:x}", (
            f"{{ uint32_t _r = c->gpr[{rd}] & (0x{uimm:x}u << 16); c->gpr[{ra}] = _r; ppc_le_set_cr_s(c, 0, (int32_t)_r, 0); }}"
        ), False

    # Rotate & mask
    if op == 20:  # rlwimi
        sh, mb, me = rb, (word >> 6) & 0x1F, (word >> 1) & 0x1F
        cr_s = " ppc_le_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return f"rlwimi{'.' if rc else ''} r{ra}, r{rd}, {sh}, {mb}, {me}", (
            f"{{ uint32_t _m = ppc_le_mask32({mb}u, {me}u); "
            f"uint32_t _r = (ppc_le_rotl32(c->gpr[{rd}], {sh}u) & _m) | (c->gpr[{ra}] & ~_m); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ), False
    if op == 21:  # rlwinm
        sh, mb, me = rb, (word >> 6) & 0x1F, (word >> 1) & 0x1F
        cr_s = " ppc_le_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return f"rlwinm{'.' if rc else ''} r{ra}, r{rd}, {sh}, {mb}, {me}", (
            f"{{ uint32_t _r = ppc_le_rotl32(c->gpr[{rd}], {sh}u) & ppc_le_mask32({mb}u, {me}u); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ), False
    if op == 23:  # rlwnm
        mb, me = (word >> 6) & 0x1F, (word >> 1) & 0x1F
        cr_s = " ppc_le_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""
        return f"rlwnm{'.' if rc else ''} r{ra}, r{rd}, r{rb}, {mb}, {me}", (
            f"{{ uint32_t _r = ppc_le_rotl32(c->gpr[{rd}], c->gpr[{rb}] & 31u) & ppc_le_mask32({mb}u, {me}u); "
            f"c->gpr[{ra}] = _r;{cr_s} }}"
        ), False

    # D-Form loads & stores (Little-Endian)
    if op == 32:  # lwz
        return f"lwz r{rd}, {simm}(r{ra})", f"c->gpr[{rd}] = janus_mem_r32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));", False
    if op == 33:  # lwzu
        return f"lwzu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); c->gpr[{rd}] = janus_mem_r32(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
    if op == 34:  # lbz
        return f"lbz r{rd}, {simm}(r{ra})", f"c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));", False
    if op == 35:  # lbzu
        return f"lbzu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
    if op == 40:  # lhz
        return f"lhz r{rd}, {simm}(r{ra})", f"c->gpr[{rd}] = (uint32_t)janus_mem_r16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));", False
    if op == 41:  # lhzu
        return f"lhzu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); c->gpr[{rd}] = (uint32_t)janus_mem_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
    if op == 42:  # lha
        return f"lha r{rd}, {simm}(r{ra})", f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_mem_r16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}));", False
    if op == 43:  # lhau
        return f"lhau r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_mem_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
    if op == 46:  # lmw
        stmts = [f"c->gpr[{ri}] = janus_mem_r32(c->bus, _ea + {(ri - rd) * 4}u);" for ri in range(rd, 32)]
        return f"lmw r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm}); " + " ".join(stmts) + " }", False
    if op == 36:  # stw
        return f"stw r{rd}, {simm}(r{ra})", f"janus_mem_w32(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), c->gpr[{rd}]);", False
    if op == 37:  # stwu
        return f"stwu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); janus_mem_w32(c->bus, _ea, c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
    if op == 38:  # stb
        return f"stb r{rd}, {simm}(r{ra})", f"janus_mem_w8(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), (uint8_t)c->gpr[{rd}]);", False
    if op == 39:  # stbu
        return f"stbu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); janus_mem_w8(c->bus, _ea, (uint8_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
    if op == 44:  # sth
        return f"sth r{rd}, {simm}(r{ra})", f"janus_mem_w16(c->bus, {base_a} + (uint32_t)(int32_t)({simm}), (uint16_t)c->gpr[{rd}]);", False
    if op == 45:  # sthu
        return f"sthu r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); janus_mem_w16(c->bus, _ea, (uint16_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
    if op == 47:  # stmw
        stmts = [f"janus_mem_w32(c->bus, _ea + {(ri - rd) * 4}u, c->gpr[{ri}]);" for ri in range(rd, 32)]
        return f"stmw r{rd}, {simm}(r{ra})", f"{{ uint32_t _ea = {base_a} + (uint32_t)(int32_t)({simm}); " + " ".join(stmts) + " }", False

    # Branches
    if op == 18:  # b / bl / ba / bla
        li = _sext(word & 0x03FFFFFC, 26)
        aa, lk = bool(word & 2), bool(word & 1)
        tgt = (li if aa else (va + li)) & 0xFFFFFFFF
        mn = f"b{'l' if lk else ''}{'a' if aa else ''}"
        link = f"c->lr = 0x{next_va:08x}u; " if lk else ""
        return f"{mn} 0x{tgt:08x}", f"{link}{_ppc_le_jump(tgt, leader_set)}", True

    if op == 16:  # bc / bcl / bca / bcla
        bo, bi = rd, ra
        bd = _sext(word & 0x0000FFFC, 16)
        aa, lk = bool(word & 2), bool(word & 1)
        tgt = (bd if aa else (va + bd)) & 0xFFFFFFFF
        pre, cond, uncond = _ppc_le_bo_cond(bo, bi, allow_ctr=True)
        link = f"c->lr = 0x{next_va:08x}u; " if lk else ""
        if uncond:
            stmt = f"{pre}{link}{_ppc_le_jump(tgt, leader_set)}"
        else:
            stmt = f"{pre}{link}if ({cond}) {{ {_ppc_le_jump(tgt, leader_set)} }} {_ppc_le_jump(next_va, leader_set)}"
        return f"bc{'l' if lk else ''} {bo}, {bi}, 0x{tgt:08x}", stmt, True

    if op == 19:
        xo = (word >> 1) & 0x3FF
        if xo == 16:  # bclr / blr
            bo, bi, lk = rd, ra, bool(word & 1)
            pre, cond, uncond = _ppc_le_bo_cond(bo, bi, allow_ctr=True)
            if lk:
                t_go = f"{{ uint32_t _t = c->lr; c->lr = 0x{next_va:08x}u; c->pc = _t; JANUS_MUSTTAIL return janus_ppc_dispatch(c); }}"
            else:
                t_go = "c->pc = c->lr; JANUS_MUSTTAIL return janus_ppc_dispatch(c);"
            if uncond:
                return ("blr" if (bo == 20 and bi == 0 and not lk) else f"bclr {bo}, {bi}"), f"{pre}{t_go}", True
            return f"bclr{'l' if lk else ''} {bo}, {bi}", f"{pre}if ({cond}) {{ {t_go} }} {_ppc_le_jump(next_va, leader_set)}", True
        if xo == 528:  # bcctr / bctr / bctrl
            bo, bi, lk = rd, ra, bool(word & 1)
            pre, cond, uncond = _ppc_le_bo_cond(bo, bi, allow_ctr=False)
            link = f"c->lr = 0x{next_va:08x}u; " if lk else ""
            t_go = f"{link}c->pc = c->ctr; JANUS_MUSTTAIL return janus_ppc_dispatch(c);"
            if uncond:
                return ("bctrl" if lk else "bctr"), f"{pre}{t_go}", True
            return f"bcctr{'l' if lk else ''} {bo}, {bi}", f"{pre}if ({cond}) {{ {t_go} }} {_ppc_le_jump(next_va, leader_set)}", True
        if xo in _CR_LOGIC_OPS_LE:
            op_name, expr_tpl = _CR_LOGIC_OPS_LE[xo]
            sh = 31 - rd
            expr = expr_tpl.format(a="_a", b="_b")
            return f"{op_name} {rd}, {ra}, {rb}", (
                f"{{ uint32_t _a = (uint32_t)ppc_le_cr_bit(c, {ra}), _b = (uint32_t)ppc_le_cr_bit(c, {rb}); "
                f"uint32_t _bit = ({expr}) & 1u; c->cr = (c->cr & ~(1u << {sh}u)) | (_bit << {sh}u); }}"
            ), False
        if xo == 0:  # mcrf
            crfd, crfs = (word >> 23) & 0x7, (word >> 18) & 0x7
            s_sh, d_sh = (7 - crfs) * 4, (7 - crfd) * 4
            return f"mcrf cr{crfd}, cr{crfs}", f"c->cr = (c->cr & ~(0xFu << {d_sh}u)) | (((c->cr >> {s_sh}u) & 0xFu) << {d_sh}u);", False
        if xo == 150:  # isync
            return "isync", "(void)0;", False

    if op == 31:
        xo = (word >> 1) & 0x3FF
        xo9 = xo & 0x1FF
        cr0_s = " ppc_le_set_cr_s(c, 0, (int32_t)_r, 0);" if rc else ""

        if xo == 0:  # cmp
            crfd = (word >> 23) & 0x7
            return f"cmpw cr{crfd}, r{ra}, r{rb}", f"ppc_le_set_cr_s(c, {crfd}, (int32_t)c->gpr[{ra}], (int32_t)c->gpr[{rb}]);", False
        if xo == 32:  # cmpl
            crfd = (word >> 23) & 0x7
            return f"cmplw cr{crfd}, r{ra}, r{rb}", f"ppc_le_set_cr_u(c, {crfd}, c->gpr[{ra}], c->gpr[{rb}]);", False
        if xo == 19:  # mfcr
            return f"mfcr r{rd}", f"c->gpr[{rd}] = c->cr;", False
        if xo == 144:  # mtcrf
            crm = (word >> 12) & 0xFF
            m = 0
            for bit in range(8):
                if crm & (1 << (7 - bit)):
                    m |= 0xF << ((7 - bit) * 4)
            return f"mtcrf 0x{crm:x}, r{rd}", f"c->cr = (c->cr & ~0x{m:08x}u) | (c->gpr[{rd}] & 0x{m:08x}u);", False

        # Arithmetic XO-form
        if xo9 == 266:  # add
            return f"add{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _r = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo9 == 10:  # addc
            return f"addc{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint64_t _u = (uint64_t)c->gpr[{ra}] + (uint64_t)c->gpr[{rb}]; uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 138:  # adde
            return f"adde{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint64_t _u = (uint64_t)c->gpr[{ra}] + (uint64_t)c->gpr[{rb}] + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 202:  # addze
            return f"addze{'.' if rc else ''} r{rd}, r{ra}", f"{{ uint64_t _u = (uint64_t)c->gpr[{ra}] + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 234:  # addme
            return f"addme{'.' if rc else ''} r{rd}, r{ra}", f"{{ uint64_t _u = (uint64_t)c->gpr[{ra}] + 0xFFFFFFFFull + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 40:  # subf
            return f"subf{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _r = c->gpr[{rb}] - c->gpr[{ra}]; c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo9 == 8:  # subfc
            return f"subfc{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint64_t _u = (uint64_t)(~c->gpr[{ra}]) + (uint64_t)c->gpr[{rb}] + 1ull; uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 136:  # subfe
            return f"subfe{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint64_t _u = (uint64_t)(~c->gpr[{ra}]) + (uint64_t)c->gpr[{rb}] + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 200:  # subfze
            return f"subfze{'.' if rc else ''} r{rd}, r{ra}", f"{{ uint64_t _u = (uint64_t)(~c->gpr[{ra}]) + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 232:  # subfme
            return f"subfme{'.' if rc else ''} r{rd}, r{ra}", f"{{ uint64_t _u = (uint64_t)(~c->gpr[{ra}]) + 0xFFFFFFFFull + (uint64_t)((c->xer >> 29) & 1u); uint32_t _r = (uint32_t)_u; c->gpr[{rd}] = _r; {_ppc_le_set_ca('(_u >> 32) != 0ull')}{cr0_s} }}", False
        if xo9 == 104:  # neg
            return f"neg{'.' if rc else ''} r{rd}, r{ra}", f"{{ uint32_t _r = 0u - c->gpr[{ra}]; c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo9 == 235:  # mullw
            return f"mullw{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _r = (uint32_t)((int64_t)(int32_t)c->gpr[{ra}] * (int64_t)(int32_t)c->gpr[{rb}]); c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo == 75:  # mulhw
            return f"mulhw{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _r = (uint32_t)((uint64_t)((int64_t)(int32_t)c->gpr[{ra}] * (int64_t)(int32_t)c->gpr[{rb}]) >> 32); c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo == 11:  # mulhwu
            return f"mulhwu{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _r = (uint32_t)(((uint64_t)c->gpr[{ra}] * (uint64_t)c->gpr[{rb}]) >> 32); c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo9 == 491:  # divw
            return f"divw{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ int32_t _a = (int32_t)c->gpr[{ra}], _b = (int32_t)c->gpr[{rb}]; uint32_t _r = (_b == 0 || (_a == (-2147483647 - 1) && _b == -1)) ? 0u : (uint32_t)(_a / _b); c->gpr[{rd}] = _r;{cr0_s} }}", False
        if xo9 == 459:  # divwu
            return f"divwu{'.' if rc else ''} r{rd}, r{ra}, r{rb}", f"{{ uint32_t _b = c->gpr[{rb}]; uint32_t _r = (_b == 0u) ? 0u : (c->gpr[{ra}] / _b); c->gpr[{rd}] = _r;{cr0_s} }}", False

        # Logical / sign-extend / clz
        _bin_l = {
            28:  ("and",  f"c->gpr[{rd}] & c->gpr[{rb}]"),
            60:  ("andc", f"c->gpr[{rd}] & ~c->gpr[{rb}]"),
            444: ("or",   f"c->gpr[{rd}] | c->gpr[{rb}]"),
            412: ("orc",  f"c->gpr[{rd}] | ~c->gpr[{rb}]"),
            316: ("xor",  f"c->gpr[{rd}] ^ c->gpr[{rb}]"),
            124: ("nor",  f"~(c->gpr[{rd}] | c->gpr[{rb}])"),
            476: ("nand", f"~(c->gpr[{rd}] & c->gpr[{rb}])"),
            284: ("eqv",  f"~(c->gpr[{rd}] ^ c->gpr[{rb}])"),
        }
        if xo in _bin_l:
            nm, ex = _bin_l[xo]
            return f"{nm}{'.' if rc else ''} r{ra}, r{rd}, r{rb}", (f"{{ uint32_t _r = {ex}; c->gpr[{ra}] = _r;{cr0_s} }}" if rc else f"c->gpr[{ra}] = {ex};"), False
        if xo == 954:  # extsb
            ex = f"(uint32_t)(int32_t)(int8_t)(c->gpr[{rd}] & 0xFFu)"
            return f"extsb{'.' if rc else ''} r{ra}, r{rd}", (f"{{ uint32_t _r = {ex}; c->gpr[{ra}] = _r;{cr0_s} }}" if rc else f"c->gpr[{ra}] = {ex};"), False
        if xo == 922:  # extsh
            ex = f"(uint32_t)(int32_t)(int16_t)(c->gpr[{rd}] & 0xFFFFu)"
            return f"extsh{'.' if rc else ''} r{ra}, r{rd}", (f"{{ uint32_t _r = {ex}; c->gpr[{ra}] = _r;{cr0_s} }}" if rc else f"c->gpr[{ra}] = {ex};"), False
        if xo == 26:  # cntlzw
            ex = f"ppc_le_clz32(c->gpr[{rd}])"
            return f"cntlzw{'.' if rc else ''} r{ra}, r{rd}", (f"{{ uint32_t _r = {ex}; c->gpr[{ra}] = _r;{cr0_s} }}" if rc else f"c->gpr[{ra}] = {ex};"), False

        # Shifts
        if xo == 24:  # slw
            return f"slw{'.' if rc else ''} r{ra}, r{rd}, r{rb}", f"{{ uint32_t _n = c->gpr[{rb}] & 0x3Fu; uint32_t _r = (_n >= 32u) ? 0u : (c->gpr[{rd}] << (_n & 31u)); c->gpr[{ra}] = _r;{cr0_s} }}", False
        if xo == 536:  # srw
            return f"srw{'.' if rc else ''} r{ra}, r{rd}, r{rb}", f"{{ uint32_t _n = c->gpr[{rb}] & 0x3Fu; uint32_t _r = (_n >= 32u) ? 0u : (c->gpr[{rd}] >> (_n & 31u)); c->gpr[{ra}] = _r;{cr0_s} }}", False
        if xo == 792:  # sraw
            return f"sraw{'.' if rc else ''} r{ra}, r{rd}, r{rb}", (
                f"{{ uint32_t _v = c->gpr[{rd}], _n = c->gpr[{rb}] & 0x3Fu; uint32_t _r; int _ca; "
                f"if (_n == 0u) {{ _r = _v; _ca = 0; }} "
                f"else if (_n >= 32u) {{ int _ng = ((_v & 0x80000000u) != 0u); _r = _ng ? 0xFFFFFFFFu : 0u; _ca = _ng; }} "
                f"else {{ int _ng = ((_v & 0x80000000u) != 0u); _r = (_v >> _n) | (_ng ? (~0u << (32u - _n)) : 0u); _ca = _ng && ((_v & ((1u << _n) - 1u)) != 0u); }} "
                f"c->gpr[{ra}] = _r; {_ppc_le_set_ca('_ca')}{cr0_s} }}"
            ), False
        if xo == 824:  # srawi
            sh = rb
            if sh == 0:
                return f"srawi{'.' if rc else ''} r{ra}, r{rd}, 0", f"{{ uint32_t _r = c->gpr[{rd}]; c->gpr[{ra}] = _r; c->xer &= ~0x20000000u;{cr0_s} }}", False
            mask_lo = (1 << sh) - 1
            sign_fill = ((~0) << (32 - sh)) & 0xFFFFFFFF
            return f"srawi{'.' if rc else ''} r{ra}, r{rd}, {sh}", (
                f"{{ uint32_t _v = c->gpr[{rd}]; int _ng = ((_v & 0x80000000u) != 0u); "
                f"uint32_t _r = (_v >> {sh}u) | (_ng ? 0x{sign_fill:08x}u : 0u); "
                f"c->gpr[{ra}] = _r; {_ppc_le_set_ca(f'_ng && ((_v & 0x{mask_lo:x}u) != 0u)')}{cr0_s} }}"
            ), False

        # Indexed loads & stores + byte-reversed MMIO (lwbrx/stwbrx/lhbrx/sthbrx)
        ea_x = f"({base_a} + c->gpr[{rb}])"
        if xo == 23:  # lwzx
            return f"lwzx r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = janus_mem_r32(c->bus, {ea_x});", False
        if xo == 55:  # lwzux
            return f"lwzux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = janus_mem_r32(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
        if xo == 87:  # lbzx
            return f"lbzx r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, {ea_x});", False
        if xo == 119:  # lbzux
            return f"lbzux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = (uint32_t)janus_mem_r8(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
        if xo == 279:  # lhzx
            return f"lhzx r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = (uint32_t)janus_mem_r16(c->bus, {ea_x});", False
        if xo == 311:  # lhzux
            return f"lhzux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = (uint32_t)janus_mem_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
        if xo == 343:  # lhax
            return f"lhax r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_mem_r16(c->bus, {ea_x});", False
        if xo == 375:  # lhaux
            return f"lhaux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; c->gpr[{rd}] = (uint32_t)(int32_t)(int16_t)janus_mem_r16(c->bus, _ea); c->gpr[{ra}] = _ea; }}", False
        if xo == 151:  # stwx
            return f"stwx r{rd}, r{ra}, r{rb}", f"janus_mem_w32(c->bus, {ea_x}, c->gpr[{rd}]);", False
        if xo == 183:  # stwux
            return f"stwux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_mem_w32(c->bus, _ea, c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
        if xo == 215:  # stbx
            return f"stbx r{rd}, r{ra}, r{rb}", f"janus_mem_w8(c->bus, {ea_x}, (uint8_t)c->gpr[{rd}]);", False
        if xo == 247:  # stbux
            return f"stbux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_mem_w8(c->bus, _ea, (uint8_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
        if xo == 407:  # sthx
            return f"sthx r{rd}, r{ra}, r{rb}", f"janus_mem_w16(c->bus, {ea_x}, (uint16_t)c->gpr[{rd}]);", False
        if xo == 439:  # sthux
            return f"sthux r{rd}, r{ra}, r{rb}", f"{{ uint32_t _ea = c->gpr[{ra}] + c->gpr[{rb}]; janus_mem_w16(c->bus, _ea, (uint16_t)c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}", False
        if xo == 534:  # lwbrx
            return f"lwbrx r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = ppc_le_bswap32(janus_mem_r32(c->bus, {ea_x}));", False
        if xo == 662:  # stwbrx
            return f"stwbrx r{rd}, r{ra}, r{rb}", f"janus_mem_w32(c->bus, {ea_x}, ppc_le_bswap32(c->gpr[{rd}]));", False
        if xo == 790:  # lhbrx
            return f"lhbrx r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = (uint32_t)ppc_le_bswap16(janus_mem_r16(c->bus, {ea_x}));", False
        if xo == 918:  # sthbrx
            return f"sthbrx r{rd}, r{ra}, r{rb}", f"janus_mem_w16(c->bus, {ea_x}, ppc_le_bswap16((uint16_t)c->gpr[{rd}]));", False
        if xo in (598, 854):  # sync / eieio
            return ("sync" if xo == 598 else "eieio"), "(void)0;", False

        # SPRs (XER=1, LR=8, CTR=9)
        if xo == 339:  # mfspr
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if spr == 1:
                return f"mfxer r{rd}", f"c->gpr[{rd}] = c->xer;", False
            if spr == 8:
                return f"mflr r{rd}", f"c->gpr[{rd}] = c->lr;", False
            if spr == 9:
                return f"mfctr r{rd}", f"c->gpr[{rd}] = c->ctr;", False
        if xo == 467:  # mtspr
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if spr == 1:
                return f"mtxer r{rd}", f"c->xer = c->gpr[{rd}];", False
            if spr == 8:
                return f"mtlr r{rd}", f"c->lr = c->gpr[{rd}];", False
            if spr == 9:
                return f"mtctr r{rd}", f"c->ctr = c->gpr[{rd}];", False

    b = struct.pack("<I", word)
    raise UnsupportedInstructionError(
        f"Unsupported PowerPC instruction at 0x{va:08x}: op={op} word=0x{word:08x} [{b.hex(' ')}]"
    )


def lift_ppc_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    embed_image: bool = True,
    strict: bool = True,
    extra_roots: Optional[Iterable[int]] = None,
) -> LiftResult:
    """Lift a PowerPC 32-bit LE PE32 or ELF32 binary into portable C."""
    if driver.arch != "ppc_le":
        raise ValueError(f"lift_ppc_driver requires ppc_le driver, got {driver.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in driver.name.lower())
    insns: Dict[int, int] = {}
    leaders: Set[int] = {driver.entry_va}

    ranges: List[Tuple[int, int]] = [(pf.begin_va, pf.end_va) for pf in driver.pdata_funcs]
    if ranges:
        for bva, eva in ranges:
            leaders.add(bva)
            for va in range(bva, eva, 4):
                if driver.va_in_image(va) and driver.va_in_image(va + 3):
                    insns[va] = driver.read_u32(va)
        for va in sorted(insns):
            w = insns[va]
            op = (w >> 26) & 0x3F
            if op == 18:
                li = _sext(w & 0x03FFFFFC, 26)
                tgt = (li if (w & 2) else (va + li)) & 0xFFFFFFFF
                if tgt in insns:
                    leaders.add(tgt)
                if ((va + 4) & 0xFFFFFFFF) in insns:
                    leaders.add((va + 4) & 0xFFFFFFFF)
            elif op == 16:
                bd = _sext(w & 0x0000FFFC, 16)
                tgt = (bd if (w & 2) else (va + bd)) & 0xFFFFFFFF
                if tgt in insns:
                    leaders.add(tgt)
                if ((va + 4) & 0xFFFFFFFF) in insns:
                    leaders.add((va + 4) & 0xFFFFFFFF)
            elif op == 19 and (((w >> 1) & 0x3FF) in (16, 528)):
                if ((va + 4) & 0xFFFFFFFF) in insns:
                    leaders.add((va + 4) & 0xFFFFFFFF)
    else:
        # Recursive-descent CFG discovery for ELF32 / raw code images
        def _valid(va: int) -> bool:
            return (va & 3) == 0 and driver.is_code_va(va) and driver.va_in_image(va) and driver.va_in_image(va + 3)

        seeds: List[int] = [driver.entry_va]
        for eva in sorted(driver.exports.values()):
            seeds.append(eva)
        if extra_roots:
            seeds.extend(extra_roots)
        work: deque[int] = deque()
        leaders.clear()

        def _enq(va: int) -> None:
            if _valid(va) and va not in leaders:
                leaders.add(va)
                work.append(va)

        for s in seeds:
            _enq(s)

        while work:
            va = work.popleft()
            while _valid(va):
                if va in insns:
                    break
                w = driver.read_u32(va)
                insns[va] = w
                op = (w >> 26) & 0x3F
                nxt = (va + 4) & 0xFFFFFFFF
                if op == 18:
                    li = _sext(w & 0x03FFFFFC, 26)
                    tgt = (li if (w & 2) else (va + li)) & 0xFFFFFFFF
                    _enq(tgt)
                    if w & 1:
                        _enq(nxt)
                    break
                if op == 16:
                    bo = (w >> 21) & 0x1F
                    bd = _sext(w & 0x0000FFFC, 16)
                    tgt = (bd if (w & 2) else (va + bd)) & 0xFFFFFFFF
                    _enq(tgt)
                    if ((bo & 0x14) != 0x14) or (w & 1):
                        _enq(nxt)
                    break
                if op == 19 and (((w >> 1) & 0x3FF) in (16, 528)):
                    bo = (w >> 21) & 0x1F
                    allow_ctr = (((w >> 1) & 0x3FF) == 16)
                    uncond = ((bo & 0x10) != 0) and ((not allow_ctr) or ((bo & 0x04) != 0))
                    if (not uncond) or (w & 1):
                        _enq(nxt)
                    break
                va = nxt

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append(f"/* JANUS-AOT Lifted PowerPC 32-bit LE Driver: {driver.name} */")
    out.append(f"/* Format: {driver.fmt} | Arch: {driver.arch} | Input SHA-256: {driver.sha256} */")
    out.append(f"/* ImageBase: 0x{driver.image_base:08x} | EntryVA: 0x{driver.entry_va:08x} | Blocks: {len(sorted_leaders)} | Insns: {len(insns)} */")
    out.append("")
    out.append(RUNTIME_HEADER)
    out.append("")
    out.append(_PPC_LE_HELPERS_C)
    out.append("")
    out.append(f"#define {pfx.upper()}_IMAGE_BASE  0x{driver.image_base:08x}u")
    out.append(f"#define {pfx.upper()}_IMAGE_SIZE  0x{len(driver.image):08x}u")
    out.append(f"#define {pfx.upper()}_ENTRY_VA    0x{driver.entry_va:08x}u")
    out.append(f"#define {pfx.upper()}_IMPORT_COUNT {len(driver.imports)}u")
    out.append(f"#define {pfx.upper()}_BLOCK_COUNT  {len(sorted_leaders)}u")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
        for i in range(0, len(driver.image), 16):
            chunk = driver.image[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    out.append("static void janus_ppc_dispatch(janus_ppc_cpu_t *c);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void P_{l_va:08x}(janus_ppc_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void P_{l_va:08x}(janus_ppc_cpu_t *c) {{")
        out.append("    c->block_count++;")
        va = l_va
        terminated = False
        while va in insns:
            if va != l_va and va in leader_set:
                break
            w = insns[va]
            hb = struct.pack("<I", w).hex(" ")
            try:
                asm, stmt, term = _decode_and_emit_ppc(va, w, leader_set)
                out.append(f"    /* {va:08x}: {hb} | {asm} */")
                out.append(f"    {stmt}")
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* {va:08x}: {hb} | UNSUPPORTED: {exc} */")
                out.append(f"    c->halted = -1; c->pc = 0x{va:08x}u; return;")
                terminated = True
                break
            va = (va + 4) & 0xFFFFFFFF

        if not terminated:
            if va in leader_set:
                out.append(f"    JANUS_MUSTTAIL return P_{va:08x}(c);")
            else:
                out.append(f"    c->pc = 0x{va:08x}u; JANUS_MUSTTAIL return janus_ppc_dispatch(c);")
        out.append("}")
        out.append("")

    out.append("typedef void (*janus_ppc_blk_fn)(janus_ppc_cpu_t *c);")
    out.append("typedef struct { uint32_t va; janus_ppc_blk_fn fn; } janus_ppc_map_entry_t;")
    out.append(f"static const janus_ppc_map_entry_t {pfx}_block_map[{max(1, len(sorted_leaders))}] = {{")
    for l_va in sorted_leaders:
        out.append(f"    {{ 0x{l_va:08x}u, P_{l_va:08x} }},")
    if not sorted_leaders:
        out.append("    { 0u, (janus_ppc_blk_fn)0 },")
    out.append("};")
    out.append("")
    out.append("static void janus_ppc_dispatch(janus_ppc_cpu_t *c) {")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) { return; }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        if (c->on_import) c->on_import(c, target & 0x00FFFFFFu);")
    out.append("        c->pc = c->lr;")
    out.append("        JANUS_MUSTTAIL return janus_ppc_dispatch(c);")
    out.append("    }")
    out.append(f"    size_t lo = 0, hi = {len(sorted_leaders)}u;")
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
    out.append(f"static void {pfx}_call(janus_ppc_cpu_t *c, uint32_t fn_va) {{")
    out.append("    c->lr = JANUS_RET_SENTINEL;")
    out.append("    c->pc = fn_va;")
    out.append("    janus_ppc_dispatch(c);")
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
        insn_count=len(insns),
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
