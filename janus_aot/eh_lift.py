"""Portable C++ Exception & SEH Unwind Table Lifter for ELF, Mach-O, and Win64 PE (T041).

Clean-room Apache-2.0 implementation; zero external dependencies; zero em/en dashes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Dict, List, Optional, Sequence, Tuple

JANUS_CFI_CFA_SP_OFFSET = 1
JANUS_CFI_CFA_REG_OFFSET = 2
JANUS_CFI_RESTORE_REG_CFA = 3
JANUS_CFI_WIN64_ADD_SP = 4
JANUS_CFI_WIN64_POP_REG = 5
JANUS_CFI_WIN64_RESTORE_REG = 6

JANUS_RTTI_CLASS = 0
JANUS_RTTI_SI_CLASS = 1
JANUS_RTTI_VMI_CLASS = 2

DW_EH_PE_OMIT = 0xFF
DW_EH_PE_ULEB128 = 0x01
DW_EH_PE_UDATA2 = 0x02
DW_EH_PE_UDATA4 = 0x03
DW_EH_PE_UDATA8 = 0x04
DW_EH_PE_SLEB128 = 0x09
DW_EH_PE_SDATA2 = 0x0A
DW_EH_PE_SDATA4 = 0x0B
DW_EH_PE_SDATA8 = 0x0C
DW_EH_PE_PCREL = 0x10
DW_EH_PE_DATAREL = 0x30


@dataclass(frozen=True)
class EhCfiOp:
    op: int
    reg: int
    offset: int


@dataclass(frozen=True)
class EhActionRecord:
    type_filter: int
    next_action: int


@dataclass(frozen=True)
class EhCallSiteRecord:
    cs_start: int
    cs_len: int
    landing_pad: int
    action_head: int


@dataclass(frozen=True)
class EhFdeRecord:
    pc_begin: int
    pc_end: int
    callsite_start: int
    callsite_count: int
    cfi_start: int
    cfi_count: int
    personality_kind: int = 0


@dataclass(frozen=True)
class EhRttiBaseEdge:
    base_type_id: int
    offset_bytes: int
    is_public: bool = True


@dataclass(frozen=True)
class EhRttiType:
    type_id: int
    type_va: int
    name: str
    kind: int = JANUS_RTTI_CLASS
    bases: Tuple[EhRttiBaseEdge, ...] = ()


@dataclass
class UnifiedEhTables:
    fdes: List[EhFdeRecord] = field(default_factory=list)
    callsites: List[EhCallSiteRecord] = field(default_factory=list)
    actions: List[EhActionRecord] = field(default_factory=list)
    cfi_ops: List[EhCfiOp] = field(default_factory=list)
    rtti_types: List[EhRttiType] = field(default_factory=list)


def read_uleb128(buf: bytes, off: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if off >= len(buf):
            raise ValueError("Truncated ULEB128 in EH section")
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, off
        shift += 7


def read_sleb128(buf: bytes, off: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    b = 0
    while True:
        if off >= len(buf):
            raise ValueError("Truncated SLEB128 in EH section")
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            break
    if shift < 64 and (b & 0x40):
        val |= -(1 << shift)
    return val, off


def read_encoded_eh_ptr(
    buf: bytes,
    off: int,
    enc: int,
    section_va: int,
    datarel_base: int = 0,
    abs_slide: int = 0,
) -> Tuple[int, int]:
    if enc == DW_EH_PE_OMIT:
        return 0, off
    fmt = enc & 0x0F
    rel = enc & 0x70
    field_va = section_va + off

    if fmt == 0x00:
        raw, off = struct.unpack_from("<Q", buf, off)[0], off + 8
    elif fmt == DW_EH_PE_ULEB128:
        raw, off = read_uleb128(buf, off)
    elif fmt == DW_EH_PE_SLEB128:
        raw, off = read_sleb128(buf, off)
    elif fmt == DW_EH_PE_UDATA2:
        raw, off = struct.unpack_from("<H", buf, off)[0], off + 2
    elif fmt == DW_EH_PE_SDATA2:
        raw, off = struct.unpack_from("<h", buf, off)[0], off + 2
    elif fmt == DW_EH_PE_UDATA4:
        raw, off = struct.unpack_from("<I", buf, off)[0], off + 4
    elif fmt == DW_EH_PE_SDATA4:
        raw, off = struct.unpack_from("<i", buf, off)[0], off + 4
    elif fmt == DW_EH_PE_UDATA8:
        raw, off = struct.unpack_from("<Q", buf, off)[0], off + 8
    elif fmt == DW_EH_PE_SDATA8:
        raw, off = struct.unpack_from("<q", buf, off)[0], off + 8
    else:
        raise ValueError(f"Unsupported DWARF EH pointer format 0x{enc:02X}")

    if raw == 0:
        return 0, off
    if rel == DW_EH_PE_PCREL:
        val = (field_va + raw) & 0xFFFFFFFFFFFFFFFF
    elif rel == DW_EH_PE_DATAREL:
        val = (datarel_base + raw) & 0xFFFFFFFFFFFFFFFF
    else:
        val = (raw + abs_slide) & 0xFFFFFFFFFFFFFFFF
    return val, off


def _decode_dwarf_cfi_bytecode(program: bytes, code_align: int, data_align: int) -> List[EhCfiOp]:
    del code_align
    ops: List[EhCfiOp] = []
    cfa_reg = 7
    cfa_off = 8
    reg_saves: Dict[int, int] = {}
    state_stack: List[Tuple[int, int, Dict[int, int]]] = []
    off = 0
    while off < len(program):
        op = program[off]
        off += 1
        hi = op & 0xC0
        lo = op & 0x3F
        if hi == 0x40:
            continue
        if hi == 0x80:
            uval, off = read_uleb128(program, off)
            reg_saves[lo] = uval * data_align
            continue
        if hi == 0xC0:
            reg_saves.pop(lo, None)
            continue
        if op == 0x00:
            continue
        if op == 0x01:
            off += 8
        elif op == 0x02:
            off += 1
        elif op == 0x03:
            off += 2
        elif op == 0x04:
            off += 4
        elif op == 0x0A:
            state_stack.append((cfa_reg, cfa_off, dict(reg_saves)))
        elif op == 0x0B:
            if state_stack:
                cfa_reg, cfa_off, reg_saves = state_stack.pop()
        elif op == 0x0C:
            cfa_reg, off = read_uleb128(program, off)
            cfa_off, off = read_uleb128(program, off)
        elif op == 0x0D:
            cfa_reg, off = read_uleb128(program, off)
        elif op == 0x0E:
            cfa_off, off = read_uleb128(program, off)
        elif op == 0x05:
            r, off = read_uleb128(program, off)
            uval, off = read_uleb128(program, off)
            reg_saves[r] = uval * data_align
        elif op == 0x09:
            _, off = read_uleb128(program, off)
            _, off = read_uleb128(program, off)
        elif op == 0x11:
            r, off = read_uleb128(program, off)
            sval, off = read_sleb128(program, off)
            reg_saves[r] = sval * data_align
        elif op == 0x2E:
            _, off = read_uleb128(program, off)
        else:
            break
    ops.append(EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, cfa_reg, cfa_off))
    for reg_id in sorted(reg_saves):
        ops.append(EhCfiOp(JANUS_CFI_RESTORE_REG_CFA, reg_id, reg_saves[reg_id]))
    return ops


def parse_itanium_lsda(
    lsda_buf: bytes,
    lsda_off: int,
    lsda_section_va: int,
    func_start_va: int,
    rtti_va_to_type_id: Dict[int, int],
    *,
    read_ptr_fn=None,
    abs_slide: int = 0,
) -> Tuple[List[EhCallSiteRecord], List[EhActionRecord]]:
    off = lsda_off
    lpstart_enc = lsda_buf[off]
    off += 1
    if lpstart_enc != DW_EH_PE_OMIT:
        lp_base, off = read_encoded_eh_ptr(lsda_buf, off, lpstart_enc, lsda_section_va, abs_slide=abs_slide)
    else:
        lp_base = func_start_va

    ttype_enc = lsda_buf[off]
    off += 1
    ttype_base_off: Optional[int] = None
    if ttype_enc != DW_EH_PE_OMIT:
        tt_disp, off = read_uleb128(lsda_buf, off)
        ttype_base_off = off + tt_disp

    cs_enc = lsda_buf[off]
    off += 1
    cs_table_len, off = read_uleb128(lsda_buf, off)
    cs_end = off + cs_table_len
    action_table_base = cs_end

    raw_cs: List[Tuple[int, int, int, int]] = []
    while off < cs_end:
        cs_start_rel, off = read_encoded_eh_ptr(lsda_buf, off, cs_enc & 0x0F, lsda_section_va)
        cs_len, off = read_encoded_eh_ptr(lsda_buf, off, cs_enc & 0x0F, lsda_section_va)
        lp_rel, off = read_encoded_eh_ptr(lsda_buf, off, cs_enc & 0x0F, lsda_section_va)
        act_bias, off = read_uleb128(lsda_buf, off)
        raw_cs.append((func_start_va + cs_start_rel, cs_len, (lp_base + lp_rel) if lp_rel else 0, act_bias))

    def read_ttype_id(filter_idx: int) -> int:
        if ttype_base_off is None or filter_idx <= 0:
            return 0
        width = {DW_EH_PE_UDATA4: 4, DW_EH_PE_SDATA4: 4, DW_EH_PE_UDATA8: 8, DW_EH_PE_SDATA8: 8, 0x00: 8}.get(
            ttype_enc & 0x0F, 4
        )
        entry_off = ttype_base_off - filter_idx * width
        tva, _ = read_encoded_eh_ptr(lsda_buf, entry_off, ttype_enc & 0x7F, lsda_section_va, abs_slide=abs_slide)
        if tva == 0:
            return -1
        if (ttype_enc & 0x80) and read_ptr_fn is not None:
            deref = read_ptr_fn(tva)
            if deref and deref in rtti_va_to_type_id:
                return rtti_va_to_type_id[deref]
        return rtti_va_to_type_id.get(tva, filter_idx)

    actions: List[EhActionRecord] = []
    byte_off_to_idx: Dict[int, int] = {}

    def materialize_action_chain(rel_byte_off: int) -> int:
        if rel_byte_off in byte_off_to_idx:
            return byte_off_to_idx[rel_byte_off]
        cur_pos = action_table_base + rel_byte_off
        tfilter, after_tf = read_sleb128(lsda_buf, cur_pos)
        next_disp, _ = read_sleb128(lsda_buf, after_tf)
        my_idx = len(actions)
        byte_off_to_idx[rel_byte_off] = my_idx
        actions.append(EhActionRecord(0, -1))
        next_idx = -1
        if next_disp != 0:
            next_rel = (after_tf - action_table_base) + next_disp
            next_idx = materialize_action_chain(next_rel)
        mapped_tf = read_ttype_id(tfilter) if tfilter > 0 else 0
        actions[my_idx] = EhActionRecord(type_filter=mapped_tf, next_action=next_idx)
        return my_idx

    callsites: List[EhCallSiteRecord] = []
    for c_start, c_len, lpad, act_bias in raw_cs:
        act_head = materialize_action_chain(act_bias - 1) if act_bias > 0 else -1
        callsites.append(EhCallSiteRecord(c_start, c_len, lpad, act_head))
    return callsites, actions


def parse_elf_macho_eh(
    eh_frame: bytes,
    eh_frame_va: int,
    gcc_except_table: bytes = b"",
    gcc_except_va: int = 0,
    rtti_types: Sequence[EhRttiType] = (),
    tables: Optional[UnifiedEhTables] = None,
    *,
    read_ptr_fn=None,
    abs_slide: int = 0,
) -> UnifiedEhTables:
    out = tables if tables is not None else UnifiedEhTables()
    existing_ids = {t.type_id for t in out.rtti_types}
    for rt in rtti_types:
        if rt.type_id not in existing_ids:
            out.rtti_types.append(rt)
            existing_ids.add(rt.type_id)
    rtti_map = {t.type_va: t.type_id for t in out.rtti_types if t.type_va != 0}

    cies: Dict[int, Dict[str, object]] = {}
    pos = 0
    while pos + 4 <= len(eh_frame):
        rec_start = pos
        length = struct.unpack_from("<I", eh_frame, pos)[0]
        pos += 4
        if length == 0:
            break
        rec_end = pos + length
        if rec_end > len(eh_frame):
            raise ValueError("Truncated .eh_frame record")
        cie_id = struct.unpack_from("<I", eh_frame, pos)[0]
        cur = pos + 4

        if cie_id == 0:
            cur += 1
            nul = eh_frame.index(b"\x00", cur, rec_end)
            aug = eh_frame[cur:nul].decode("ascii", errors="replace")
            cur = nul + 1
            code_align, cur = read_uleb128(eh_frame, cur)
            data_align, cur = read_sleb128(eh_frame, cur)
            _, cur = read_uleb128(eh_frame, cur)
            fde_enc = 0x00
            lsda_enc = DW_EH_PE_OMIT
            if aug.startswith("z"):
                aug_len, cur = read_uleb128(eh_frame, cur)
                aug_end = cur + aug_len
                for ch in aug[1:]:
                    if ch == "L":
                        lsda_enc = eh_frame[cur]
                        cur += 1
                    elif ch == "P":
                        p_enc = eh_frame[cur]
                        cur += 1
                        _, cur = read_encoded_eh_ptr(eh_frame, cur, p_enc & 0x7F, eh_frame_va)
                    elif ch == "R":
                        fde_enc = eh_frame[cur]
                        cur += 1
                cur = aug_end
            cies[rec_start] = {
                "aug": aug,
                "code_align": code_align,
                "data_align": data_align,
                "fde_enc": fde_enc,
                "lsda_enc": lsda_enc,
                "init_cfi": eh_frame[cur:rec_end],
            }
        else:
            cie_off = pos - cie_id
            cie = cies.get(cie_off)
            if cie is None:
                raise ValueError(f"FDE at 0x{rec_start:X} references unknown CIE 0x{cie_off:X}")
            fde_enc = int(cie["fde_enc"])  # type: ignore[arg-type]
            lsda_enc = int(cie["lsda_enc"])  # type: ignore[arg-type]
            pc_begin, cur = read_encoded_eh_ptr(eh_frame, cur, fde_enc, eh_frame_va, abs_slide=abs_slide)
            pc_range, cur = read_encoded_eh_ptr(eh_frame, cur, fde_enc & 0x0F, eh_frame_va)
            lsda_ptr = 0
            if str(cie["aug"]).startswith("z"):
                aug_len, cur = read_uleb128(eh_frame, cur)
                aug_end = cur + aug_len
                if lsda_enc != DW_EH_PE_OMIT and cur < aug_end:
                    lsda_ptr, cur = read_encoded_eh_ptr(eh_frame, cur, lsda_enc & 0x7F, eh_frame_va, abs_slide=abs_slide)
                cur = aug_end

            cfi_prog = bytes(cie["init_cfi"]) + eh_frame[cur:rec_end]  # type: ignore[arg-type]
            cfi_ops = _decode_dwarf_cfi_bytecode(cfi_prog, int(cie["code_align"]), int(cie["data_align"]))  # type: ignore[arg-type]
            cfi_start = len(out.cfi_ops)
            out.cfi_ops.extend(cfi_ops)

            cs_start_idx = len(out.callsites)
            cs_count = 0
            if lsda_ptr and gcc_except_table and gcc_except_va <= lsda_ptr < gcc_except_va + len(gcc_except_table):
                cs_list, act_list = parse_itanium_lsda(
                    gcc_except_table, lsda_ptr - gcc_except_va, gcc_except_va, pc_begin, rtti_map,
                    read_ptr_fn=read_ptr_fn,
                    abs_slide=abs_slide,
                )
                act_base = len(out.actions)
                for act in act_list:
                    out.actions.append(
                        EhActionRecord(act.type_filter, (act_base + act.next_action) if act.next_action >= 0 else -1)
                    )
                for cs in cs_list:
                    out.callsites.append(
                        EhCallSiteRecord(
                            cs.cs_start, cs.cs_len, cs.landing_pad,
                            (act_base + cs.action_head) if cs.action_head >= 0 else -1,
                        )
                    )
                cs_count = len(cs_list)

            out.fdes.append(
                EhFdeRecord(pc_begin, pc_begin + pc_range, cs_start_idx, cs_count, cfi_start, len(cfi_ops), 0)
            )
        pos = rec_end
    return out


def parse_win64_pdata_xdata(
    pdata: bytes,
    xdata: bytes,
    image_base: int,
    xdata_rva: int,
    rtti_rva_to_type_id: Optional[Dict[int, int]] = None,
    tables: Optional[UnifiedEhTables] = None,
) -> UnifiedEhTables:
    out = tables if tables is not None else UnifiedEhTables()
    rmap = rtti_rva_to_type_id or {}
    if len(pdata) % 12 != 0:
        raise ValueError(".pdata section length must be a multiple of 12 bytes")

    for i in range(0, len(pdata), 12):
        begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", pdata, i)
        if begin_rva == 0 and end_rva == 0:
            continue
        u_off = unwind_rva - xdata_rva
        if u_off < 0 or u_off + 4 > len(xdata):
            raise ValueError(f"Win64 UNWIND_INFO RVA 0x{unwind_rva:X} outside .xdata")

        ver_flags, _prolog_sz, code_cnt, _frame_reg = struct.unpack_from("<BBBB", xdata, u_off)
        flags = (ver_flags >> 3) & 0x1F
        cur = u_off + 4

        cfi_ops: List[EhCfiOp] = []
        idx = 0
        while idx < code_cnt:
            _c_off, op_info = struct.unpack_from("<BB", xdata, cur + idx * 2)
            uwop = op_info & 0x0F
            uinfo = (op_info >> 4) & 0x0F
            idx += 1
            if uwop == 0:
                cfi_ops.append(EhCfiOp(JANUS_CFI_WIN64_POP_REG, uinfo, 8))
            elif uwop == 1:
                if uinfo == 0:
                    alloc = struct.unpack_from("<H", xdata, cur + idx * 2)[0] * 8
                    idx += 1
                else:
                    alloc = struct.unpack_from("<I", xdata, cur + idx * 2)[0]
                    idx += 2
                cfi_ops.append(EhCfiOp(JANUS_CFI_WIN64_ADD_SP, 0, alloc))
            elif uwop == 2:
                cfi_ops.append(EhCfiOp(JANUS_CFI_WIN64_ADD_SP, 0, uinfo * 8 + 8))
            elif uwop == 4:
                scaled = struct.unpack_from("<H", xdata, cur + idx * 2)[0] * 8
                idx += 1
                cfi_ops.append(EhCfiOp(JANUS_CFI_WIN64_RESTORE_REG, uinfo, scaled))
            elif uwop == 5:
                raw_off = struct.unpack_from("<I", xdata, cur + idx * 2)[0]
                idx += 2
                cfi_ops.append(EhCfiOp(JANUS_CFI_WIN64_RESTORE_REG, uinfo, raw_off))

        aligned_codes = (code_cnt + 1) & ~1
        tail = cur + aligned_codes * 2

        cs_start_idx = len(out.callsites)
        cs_count = 0
        personality = 1
        if (flags & 0x03) and tail + 8 <= len(xdata):
            _handler_rva, func_info_rva = struct.unpack_from("<II", xdata, tail)
            fi_off = func_info_rva - xdata_rva
            if 0 <= fi_off and fi_off + 28 <= len(xdata):
                magic = struct.unpack_from("<I", xdata, fi_off)[0]
                if 0x19930520 <= magic <= 0x19930522:
                    _max_state, _uw_map_rva, n_try, try_map_rva = struct.unpack_from("<IIII", xdata, fi_off + 4)
                    tm_off = try_map_rva - xdata_rva
                    for t_i in range(n_try):
                        e_off = tm_off + t_i * 20
                        if e_off + 20 > len(xdata):
                            break
                        try_lo_rva, try_hi_rva, _catch_hi, n_catches, handler_arr_rva = struct.unpack_from(
                            "<IIIII", xdata, e_off
                        )
                        ha_off = handler_arr_rva - xdata_rva
                        chain_indices: List[int] = []
                        first_handler_va = 0
                        for c_i in range(n_catches):
                            h_off = ha_off + c_i * 16
                            if h_off + 16 > len(xdata):
                                break
                            _adjectives, type_rva, _disp_obj, catch_fn_rva = struct.unpack_from("<IIII", xdata, h_off)
                            if first_handler_va == 0:
                                first_handler_va = image_base + catch_fn_rva
                            tf = -1 if type_rva == 0 else rmap.get(type_rva, type_rva)
                            chain_indices.append(len(out.actions))
                            out.actions.append(EhActionRecord(tf, -1))
                        for k in range(len(chain_indices) - 1):
                            prev = out.actions[chain_indices[k]]
                            out.actions[chain_indices[k]] = EhActionRecord(prev.type_filter, chain_indices[k + 1])
                        act_head = chain_indices[0] if chain_indices else -1
                        out.callsites.append(
                            EhCallSiteRecord(
                                image_base + try_lo_rva,
                                max(1, try_hi_rva - try_lo_rva),
                                first_handler_va,
                                act_head,
                            )
                        )
                        cs_count += 1
                elif (magic & 0xFF) == 0x40:
                    personality = 2

        cfi_start = len(out.cfi_ops)
        out.cfi_ops.extend(cfi_ops)
        out.fdes.append(
            EhFdeRecord(
                image_base + begin_rva, image_base + end_rva,
                cs_start_idx, cs_count, cfi_start, len(cfi_ops), personality,
            )
        )
    return out


def serialize_eh_tables_c(tables: UnifiedEhTables, symbol_prefix: str = "janus_eh") -> str:
    sorted_fdes = sorted(tables.fdes, key=lambda f: f.pc_begin)
    fde_rows = ",\n    ".join(
        f"{{ 0x{f.pc_begin:016X}ULL, 0x{f.pc_end:016X}ULL, {f.callsite_start}u, {f.callsite_count}u, "
        f"{f.cfi_start}u, {f.cfi_count}u, {f.personality_kind}u }}"
        for f in sorted_fdes
    ) or "{ 0ULL, 0ULL, 0u, 0u, 0u, 0u, 0u }"

    cs_rows = ",\n    ".join(
        f"{{ 0x{c.cs_start:016X}ULL, 0x{c.cs_len:08X}u, 0x{c.landing_pad:016X}ULL, {c.action_head} }}"
        for c in tables.callsites
    ) or "{ 0ULL, 0u, 0ULL, -1 }"

    act_rows = ",\n    ".join(
        f"{{ {a.type_filter}, {a.next_action} }}"
        for a in tables.actions
    ) or "{ 0, -1 }"

    cfi_rows = ",\n    ".join(
        f"{{ {o.op}u, {o.reg}u, {o.offset} }}"
        for o in tables.cfi_ops
    ) or "{ 0u, 0u, 0 }"

    base_edges: List[EhRttiBaseEdge] = []
    rtti_rows_list: List[str] = []
    for rt in sorted(tables.rtti_types, key=lambda t: t.type_id):
        b_start = len(base_edges)
        base_edges.extend(rt.bases)
        rtti_rows_list.append(
            f"{{ {rt.type_id}, 0x{rt.type_va:016X}ULL, {rt.kind}u, {b_start}u, {len(rt.bases)}u }}"
        )
    rtti_rows = ",\n    ".join(rtti_rows_list) or "{ 0, 0ULL, 0u, 0u, 0u }"
    edge_rows = ",\n    ".join(
        f"{{ {e.base_type_id}, {e.offset_bytes}, {1 if e.is_public else 0}u }}"
        for e in base_edges
    ) or "{ 0, 0, 0u }"

    return f"""/* Auto-generated read-only JANUS C++ EH & Win64 SEH tables (T041) */
#include "runtime_eh.h"

const janus_eh_fde_t {symbol_prefix}_fdes[{max(1, len(sorted_fdes))}] = {{
    {fde_rows}
}};
const uint32_t {symbol_prefix}_fde_count = {len(sorted_fdes)}u;

const janus_eh_callsite_t {symbol_prefix}_callsites[{max(1, len(tables.callsites))}] = {{
    {cs_rows}
}};
const uint32_t {symbol_prefix}_callsite_count = {len(tables.callsites)}u;

const janus_eh_action_t {symbol_prefix}_actions[{max(1, len(tables.actions))}] = {{
    {act_rows}
}};
const uint32_t {symbol_prefix}_action_count = {len(tables.actions)}u;

const janus_eh_cfi_op_t {symbol_prefix}_cfi_ops[{max(1, len(tables.cfi_ops))}] = {{
    {cfi_rows}
}};
const uint32_t {symbol_prefix}_cfi_op_count = {len(tables.cfi_ops)}u;

const janus_eh_rtti_base_t {symbol_prefix}_rtti_bases[{max(1, len(base_edges))}] = {{
    {edge_rows}
}};

const janus_eh_rtti_type_t {symbol_prefix}_rtti_types[{max(1, len(tables.rtti_types))}] = {{
    {rtti_rows}
}};
const uint32_t {symbol_prefix}_rtti_type_count = {len(tables.rtti_types)}u;
"""
