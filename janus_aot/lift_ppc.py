"""Clean-room PowerPC 32-bit LE Basic-Block-to-C Lifter for JANUS-AOT.

Lifts Windows NT PowerPC (Machine 0x01F0) kernel drivers (e.g. `joyport.sys`)
into portable C with guest addresses, raw 32-bit LE instruction bytes, and
PowerPC assembly beside every statement.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Set, Tuple

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _decode_and_emit_ppc(va: int, word: int, leader_set: Set[int]) -> Tuple[str, str, bool]:
    op = (word >> 26) & 0x3F
    rd = (word >> 21) & 0x1F
    ra = (word >> 16) & 0x1F
    rb = (word >> 11) & 0x1F
    simm = _sext(word & 0xFFFF, 16)
    uimm = word & 0xFFFF
    next_va = (va + 4) & 0xFFFFFFFF

    if op == 14:  # addi / li
        src = "0u" if ra == 0 else f"c->gpr[{ra}]"
        asm = f"li r{rd}, {simm}" if ra == 0 else f"addi r{rd}, r{ra}, {simm}"
        return asm, f"c->gpr[{rd}] = (uint32_t)({src} + (uint32_t)(int32_t)({simm}));", False
    if op == 15:  # addis / lis
        src = "0u" if ra == 0 else f"c->gpr[{ra}]"
        asm = f"lis r{rd}, 0x{uimm:x}" if ra == 0 else f"addis r{rd}, r{ra}, 0x{uimm:x}"
        return asm, f"c->gpr[{rd}] = (uint32_t)({src} + ((uint32_t)0x{uimm:x}u << 16));", False
    if op == 24:  # ori
        asm = "nop" if (rd == 0 and ra == 0 and uimm == 0) else f"ori r{ra}, r{rd}, 0x{uimm:x}"
        return asm, f"c->gpr[{ra}] = c->gpr[{rd}] | 0x{uimm:x}u;", False
    if op == 25:  # oris
        return f"oris r{ra}, r{rd}, 0x{uimm:x}", f"c->gpr[{ra}] = c->gpr[{rd}] | (0x{uimm:x}u << 16);", False
    if op == 26:  # xori
        return f"xori r{ra}, r{rd}, 0x{uimm:x}", f"c->gpr[{ra}] = c->gpr[{rd}] ^ 0x{uimm:x}u;", False
    if op == 28:  # andi. (always updates CR0)
        return f"andi. r{ra}, r{rd}, 0x{uimm:x}", (
            f"{{ uint32_t _r = c->gpr[{rd}] & 0x{uimm:x}u; c->gpr[{ra}] = _r; "
            f"uint32_t _cr0 = ((int32_t)_r < 0) ? 8u : (((int32_t)_r > 0) ? 4u : 2u); "
            f"c->cr = (c->cr & 0x0FFFFFFFu) | (_cr0 << 28); }}"
        ), False
    if op == 32:  # lwz
        base = "0u" if ra == 0 else f"c->gpr[{ra}]"
        return f"lwz r{rd}, {simm}(r{ra})", f"c->gpr[{rd}] = janus_mem_r32(c->bus, {base} + (uint32_t)(int32_t)({simm}));", False
    if op == 36:  # stw
        base = "0u" if ra == 0 else f"c->gpr[{ra}]"
        return f"stw r{rd}, {simm}(r{ra})", f"janus_mem_w32(c->bus, {base} + (uint32_t)(int32_t)({simm}), c->gpr[{rd}]);", False
    if op == 37:  # stwu
        return f"stwu r{rd}, {simm}(r{ra})", (
            f"{{ uint32_t _ea = c->gpr[{ra}] + (uint32_t)(int32_t)({simm}); "
            f"janus_mem_w32(c->bus, _ea, c->gpr[{rd}]); c->gpr[{ra}] = _ea; }}"
        ), False
    if op == 18:  # b / bl
        li = _sext(word & 0x03FFFFFC, 26)
        aa = bool(word & 2)
        lk = bool(word & 1)
        tgt = (li if aa else (va + li)) & 0xFFFFFFFF
        mn = "bl" if lk else "b"
        link = f"c->lr = 0x{next_va:08x}u; " if lk else ""
        t_stmt = f"JANUS_MUSTTAIL return P_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_ppc_dispatch(c);"
        return f"{mn} 0x{tgt:08x}", f"{link}{t_stmt}", True
    if op == 19:
        xo = (word >> 1) & 0x3FF
        if xo == 16 and rd == 20:  # blr (bclr 20, 0)
            return "blr", "c->pc = c->lr; JANUS_MUSTTAIL return janus_ppc_dispatch(c);", True
        if xo == 528 and rd == 20:  # bctr / bctrl
            lk = bool(word & 1)
            link = f"c->lr = 0x{next_va:08x}u; " if lk else ""
            return ("bctrl" if lk else "bctr"), f"{link}c->pc = c->ctr; JANUS_MUSTTAIL return janus_ppc_dispatch(c);", True
    if op == 31:
        xo = (word >> 1) & 0x3FF
        if xo == 444:  # or / mr
            return f"or r{ra}, r{rd}, r{rb}", f"c->gpr[{ra}] = c->gpr[{rd}] | c->gpr[{rb}];", False
        if xo == 266:  # add
            return f"add r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = c->gpr[{ra}] + c->gpr[{rb}];", False
        if xo == 40:  # subf
            return f"subf r{rd}, r{ra}, r{rb}", f"c->gpr[{rd}] = c->gpr[{rb}] - c->gpr[{ra}];", False
        if xo == 339:  # mfspr (lr=8, ctr=9)
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            if spr == 8:
                return f"mflr r{rd}", f"c->gpr[{rd}] = c->lr;", False
            if spr == 9:
                return f"mfctr r{rd}", f"c->gpr[{rd}] = c->ctr;", False
        if xo == 467:  # mtspr (lr=8, ctr=9)
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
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
) -> LiftResult:
    """Lift a PowerPC 32-bit LE PE32 Windows NT kernel driver into portable C."""
    if driver.arch != "ppc_le":
        raise ValueError(f"lift_ppc_driver requires ppc_le driver, got {driver.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in driver.name.lower())
    insns: Dict[int, int] = {}
    leaders: Set[int] = {driver.entry_va}

    ranges: List[Tuple[int, int]] = [(pf.begin_va, pf.end_va) for pf in driver.pdata_funcs]
    if not ranges:
        # Linear scan from entry_va up to section end
        for sec in driver.sections:
            if sec.executable and sec.vaddr <= driver.entry_va < sec.vaddr + sec.vsize:
                ranges.append((driver.entry_va, sec.vaddr + sec.vsize))
                break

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
        elif op == 19 and (((w >> 1) & 0x3FF) == 528) and (w & 1):
            # bctrl saves LR = va + 4; the return address must be a block leader
            if ((va + 4) & 0xFFFFFFFF) in insns:
                leaders.add((va + 4) & 0xFFFFFFFF)

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append(f"/* JANUS-AOT Lifted PowerPC 32-bit LE Driver: {driver.name} */")
    out.append(f"/* Format: {driver.fmt} | Arch: {driver.arch} | Input SHA-256: {driver.sha256} */")
    out.append(f"/* ImageBase: 0x{driver.image_base:08x} | EntryVA: 0x{driver.entry_va:08x} | Blocks: {len(sorted_leaders)} | Insns: {len(insns)} */")
    out.append("")
    out.append(RUNTIME_HEADER)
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
