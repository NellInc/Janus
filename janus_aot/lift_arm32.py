"""Clean-room Windows RT ARM32 Thumb-2 (PE32, Machine=0x01C4) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts Windows RT ARM32 (Thumb / Thumb-2) kernel drivers into portable, freestanding C with:
  - Fixed-point recursive descent CFG discovery seeded from EntryPoint, exports, .pdata,
    reloc_targets, extra_roots, and PC-relative TBB/TBH switch jump tables
  - Full Thumb-16 and Thumb-32 (Thumb-2) instruction coverage including IT predication blocks
  - Exact ARMv7 APSR NZCV flag semantics (carry/borrow, overflow, shift/ThumbExpandImm carry)
  - Exact Thumb PC-read semantics (va + 4, and Align(va + 4, 4) for ADR / literal LDR)
  - One C function per basic block with JANUS_MUSTTAIL tail-call chaining (zero stack growth)
  - Guest address, raw hex bytes, and disassembly in comments beside every lifted instruction
  - Fail-closed lifting (`strict=True`) and fail-closed runtime indirect dispatch

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Dict, Iterable, List, Optional, Set, Tuple

import capstone
from capstone import arm as A

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


REG_MAP: Dict[int, int] = {
    A.ARM_REG_R0: 0,
    A.ARM_REG_R1: 1,
    A.ARM_REG_R2: 2,
    A.ARM_REG_R3: 3,
    A.ARM_REG_R4: 4,
    A.ARM_REG_R5: 5,
    A.ARM_REG_R6: 6,
    A.ARM_REG_R7: 7,
    A.ARM_REG_R8: 8,
    A.ARM_REG_R9: 9,
    A.ARM_REG_R10: 10,
    A.ARM_REG_R11: 11,
    A.ARM_REG_R12: 12,
    A.ARM_REG_SP: 13,
    A.ARM_REG_LR: 14,
    A.ARM_REG_PC: 15,
    # Architectural aliases (same numeric IDs in Capstone, mapped defensively)
    A.ARM_REG_SB: 9,
    A.ARM_REG_SL: 10,
    A.ARM_REG_FP: 11,
    A.ARM_REG_IP: 12,
}

# Capstone ARM_CC_* values are offset by +1 relative to architectural 4-bit condition codes
# consumed by runtime_h.py's a32_cond(c, cc) (0=EQ .. 13=LE, 14=AL).
_CS_CC_TO_ARCH: Dict[int, int] = {
    A.ARM_CC_EQ: 0,
    A.ARM_CC_NE: 1,
    A.ARM_CC_HS: 2,
    A.ARM_CC_LO: 3,
    A.ARM_CC_MI: 4,
    A.ARM_CC_PL: 5,
    A.ARM_CC_VS: 6,
    A.ARM_CC_VC: 7,
    A.ARM_CC_HI: 8,
    A.ARM_CC_LS: 9,
    A.ARM_CC_GE: 10,
    A.ARM_CC_LT: 11,
    A.ARM_CC_GT: 12,
    A.ARM_CC_LE: 13,
    A.ARM_CC_AL: 14,
}

_STR_CC_TO_ARCH: Dict[str, int] = {
    "eq": 0,
    "ne": 1,
    "cs": 2,
    "hs": 2,
    "cc": 3,
    "lo": 3,
    "mi": 4,
    "pl": 5,
    "vs": 6,
    "vc": 7,
    "hi": 8,
    "ls": 9,
    "ge": 10,
    "lt": 11,
    "gt": 12,
    "le": 13,
    "al": 14,
}

_ALWAYS_SET_FLAGS_IDS: Set[int] = {
    A.ARM_INS_CMP,
    A.ARM_INS_CMN,
    A.ARM_INS_TST,
    A.ARM_INS_TEQ,
}

_HINT_NOOP_IDS: Set[int] = {
    A.ARM_INS_NOP,
    A.ARM_INS_YIELD,
    A.ARM_INS_WFE,
    A.ARM_INS_WFI,
    A.ARM_INS_SEV,
    A.ARM_INS_HINT,
    A.ARM_INS_PLD,
    A.ARM_INS_PLI,
}

_SINGLE_LOAD_INFO: Dict[int, Tuple[str, Optional[str]]] = {
    A.ARM_INS_LDR: ("janus_mem_r32", None),
    A.ARM_INS_LDRT: ("janus_mem_r32", None),
    A.ARM_INS_LDREX: ("janus_mem_r32", None),
    A.ARM_INS_LDRB: ("janus_mem_r8", None),
    A.ARM_INS_LDRBT: ("janus_mem_r8", None),
    A.ARM_INS_LDREXB: ("janus_mem_r8", None),
    A.ARM_INS_LDRH: ("janus_mem_r16", None),
    A.ARM_INS_LDRHT: ("janus_mem_r16", None),
    A.ARM_INS_LDREXH: ("janus_mem_r16", None),
    A.ARM_INS_LDRSB: ("janus_mem_r8", "(uint32_t)(int32_t)(int8_t)"),
    A.ARM_INS_LDRSBT: ("janus_mem_r8", "(uint32_t)(int32_t)(int8_t)"),
    A.ARM_INS_LDRSH: ("janus_mem_r16", "(uint32_t)(int32_t)(int16_t)"),
    A.ARM_INS_LDRSHT: ("janus_mem_r16", "(uint32_t)(int32_t)(int16_t)"),
}

_SINGLE_STORE_INFO: Dict[int, Tuple[str, str]] = {
    A.ARM_INS_STR: ("janus_mem_w32", ""),
    A.ARM_INS_STRT: ("janus_mem_w32", ""),
    A.ARM_INS_STRB: ("janus_mem_w8", "(uint8_t)"),
    A.ARM_INS_STRBT: ("janus_mem_w8", "(uint8_t)"),
    A.ARM_INS_STRH: ("janus_mem_w16", "(uint16_t)"),
    A.ARM_INS_STRHT: ("janus_mem_w16", "(uint16_t)"),
}

_STREX_INFO: Dict[int, Tuple[str, str]] = {
    A.ARM_INS_STREX: ("janus_mem_w32", ""),
    A.ARM_INS_STREXB: ("janus_mem_w8", "(uint8_t)"),
    A.ARM_INS_STREXH: ("janus_mem_w16", "(uint16_t)"),
}

_LDM_IDS: Set[int] = {
    A.ARM_INS_LDM,
    A.ARM_INS_LDMIA if hasattr(A, "ARM_INS_LDMIA") else A.ARM_INS_LDM,
    A.ARM_INS_LDMDB,
    A.ARM_INS_LDMDA,
    A.ARM_INS_LDMIB,
}

_STM_IDS: Set[int] = {
    A.ARM_INS_STM,
    A.ARM_INS_STMIA if hasattr(A, "ARM_INS_STMIA") else A.ARM_INS_STM,
    A.ARM_INS_STMDB,
    A.ARM_INS_STMDA,
    A.ARM_INS_STMIB,
}

_TRAP_IDS: Set[int] = {
    A.ARM_INS_UDF,
    A.ARM_INS_BKPT,
    A.ARM_INS_SVC,
    *(({A.ARM_INS_TRAP} if hasattr(A, "ARM_INS_TRAP") else set())),
}

_BX_IDS: Set[int] = {
    A.ARM_INS_BX,
    *(({A.ARM_INS_BXNS} if hasattr(A, "ARM_INS_BXNS") else set())),
}

_NEON_VLD_IDS: Dict[int, int] = {
    k: v
    for name, v in (("ARM_INS_VLD1", 1), ("ARM_INS_VLD2", 2), ("ARM_INS_VLD3", 3), ("ARM_INS_VLD4", 4))
    if (k := getattr(A, name, None)) is not None
}

_NEON_VST_IDS: Dict[int, int] = {
    k: v
    for name, v in (("ARM_INS_VST1", 1), ("ARM_INS_VST2", 2), ("ARM_INS_VST3", 3), ("ARM_INS_VST4", 4))
    if (k := getattr(A, name, None)) is not None
}

_DREG_MAP: Dict[int, int] = {
    getattr(A, f"ARM_REG_D{i}"): i for i in range(32) if hasattr(A, f"ARM_REG_D{i}")
}
_SREG_MAP: Dict[int, int] = {
    getattr(A, f"ARM_REG_S{i}"): i for i in range(32) if hasattr(A, f"ARM_REG_S{i}")
}
_VLDR_ID: Optional[int] = getattr(A, "ARM_INS_VLDR", None)
_VSTR_ID: Optional[int] = getattr(A, "ARM_INS_VSTR", None)


def _match_arm_elf_plt_veneer(drv: LoadedDriver, va: int) -> Optional[int]:
    """Match a standard 12-byte ARM-mode ELF32 .plt veneer (add ip,pc,#i0; add ip,ip,#i1; ldr pc,[ip,#i2]!) -> GOT VA."""
    if (va & 3) != 0 or not drv.va_in_image(va) or not drv.va_in_image(va + 11):
        return None
    w0, w1, w2 = struct.unpack_from("<III", drv.image, va - drv.image_base)
    if (w0 & 0xFFFFF000) == 0xE28FC000 and (w1 & 0xFFFFF000) == 0xE28CC000 and (w2 & 0xFFFFF000) == 0xE5BCF000:
        r0 = ((w0 >> 8) & 0xF) * 2
        i0 = (((w0 & 0xFF) >> r0) | ((w0 & 0xFF) << ((32 - r0) & 31))) & 0xFFFFFFFF if r0 else (w0 & 0xFF)
        r1 = ((w1 >> 8) & 0xF) * 2
        i1 = (((w1 & 0xFF) >> r1) | ((w1 & 0xFF) << ((32 - r1) & 31))) & 0xFFFFFFFF if r1 else (w1 & 0xFF)
        i2 = w2 & 0xFFF
        return (va + 8 + i0 + i1 + i2) & 0xFFFFFFFF
    return None


@dataclass
class DecodedArm32Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs_insn: capstone.CsInsn
    pred_cc: Optional[int] = None
    in_it: bool = False


def _make_cs_thumb() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    return md


def _reg_idx(reg_id: int) -> int:
    idx = REG_MAP.get(reg_id)
    if idx is None:
        raise UnsupportedInstructionError(f"Unsupported ARM32 register id={reg_id}")
    return idx


def _pc_raw(va: int) -> int:
    return (va + 4) & 0xFFFFFFFF


def _pc_align4(va: int) -> int:
    return ((va + 4) & ~3) & 0xFFFFFFFF


def _read_reg_expr(reg_idx: int, va: int, align4_pc: bool = False) -> str:
    if reg_idx == 15:
        val = _pc_align4(va) if align4_pc else _pc_raw(va)
        return f"0x{val:08x}u"
    return f"c->r[{reg_idx}]"


def _u32(val: int) -> int:
    return val & 0xFFFFFFFF


def _parse_it_queue(cs_ins: capstone.CsInsn) -> List[Tuple[int, bool]]:
    """Expand an IT/ITT/ITE/... instruction into a queue of (arch_cc, is_else)."""
    mn = cs_ins.mnemonic.lower()
    cond_str = cs_ins.op_str.strip().lower()
    if cs_ins.cc in _CS_CC_TO_ARCH and cs_ins.cc != A.ARM_CC_AL:
        base_cc = _CS_CC_TO_ARCH[cs_ins.cc]
    elif cond_str in _STR_CC_TO_ARCH:
        base_cc = _STR_CC_TO_ARCH[cond_str]
    else:
        raise UnsupportedInstructionError(
            f"Cannot parse IT condition at 0x{cs_ins.address:08x}: {cs_ins.mnemonic} {cs_ins.op_str}"
        )
    pattern = mn[1:]  # e.g. "t", "te", "tt", "tete"
    queue: List[Tuple[int, bool]] = []
    for ch in pattern:
        if ch == "t":
            queue.append((base_cc, False))
        elif ch == "e":
            queue.append((base_cc ^ 1, True))
        else:
            raise UnsupportedInstructionError(
                f"Malformed IT mnemonic '{cs_ins.mnemonic}' at 0x{cs_ins.address:08x}"
            )
    return queue


def _thumb32_imm_carry(raw: bytes, imm: int) -> Optional[int]:
    """Return ThumbExpandImm_C carry bit for rotated 32-bit modified immediates, else None."""
    if len(raw) != 4:
        return None
    hw1, hw2 = struct.unpack("<HH", raw)
    # Thumb-2 data-processing (modified immediate): hw1[15:11] == 0b11110, hw2[15] == 0
    if (hw1 >> 11) == 0x1E and (hw2 & 0x8000) == 0:
        i_bit = (hw1 >> 10) & 1
        imm3 = (hw2 >> 12) & 7
        a_bit = (hw2 >> 7) & 1
        ctrl = (i_bit << 4) | (imm3 << 1) | a_bit
        if ctrl >= 0x08:
            return (imm >> 31) & 1
    return None


def _should_update_flags(ins: DecodedArm32Insn) -> bool:
    """Determine whether an instruction updates APSR NZCV flags under Thumb-2 IT rules."""
    if ins.cs_insn is None:
        return False
    cs = ins.cs_insn
    if cs.id in _ALWAYS_SET_FLAGS_IDS:
        return True
    if ins.in_it:
        # Inside an IT block, 16-bit ALU instructions do NOT update flags (except cmp/cmn/tst).
        # 32-bit Thumb-2 encodings have an explicit S bit tracked by Capstone's update_flags.
        if ins.size == 2:
            return False
        return bool(cs.update_flags)
    return bool(cs.update_flags)


def _writes_pc(cs: capstone.CsInsn) -> bool:
    """Return True if this instruction writes to r15 (PC), causing an indirect branch."""
    iid = cs.id
    ops = cs.operands
    if iid == A.ARM_INS_POP:
        return any(o.type == A.ARM_OP_REG and REG_MAP.get(o.reg) == 15 for o in ops)
    if iid in _LDM_IDS:
        return any(o.type == A.ARM_OP_REG and REG_MAP.get(o.reg) == 15 for o in ops[1:])
    if iid in (
        A.ARM_INS_LDR, A.ARM_INS_LDRT, A.ARM_INS_LDREX,
        A.ARM_INS_MOV, A.ARM_INS_MOVS, A.ARM_INS_MOVW, A.ARM_INS_MVN,
        A.ARM_INS_ADD, A.ARM_INS_ADC, A.ARM_INS_SUB, A.ARM_INS_SBC, A.ARM_INS_RSB,
        A.ARM_INS_AND, A.ARM_INS_ORR, A.ARM_INS_ORN, A.ARM_INS_EOR, A.ARM_INS_BIC,
        A.ARM_INS_LSL, A.ARM_INS_LSR, A.ARM_INS_ASR, A.ARM_INS_ROR, A.ARM_INS_RRX,
    ):
        if ops and ops[0].type == A.ARM_OP_REG and REG_MAP.get(ops[0].reg) == 15:
            return True
    return False


def _is_terminator(ins: DecodedArm32Insn) -> bool:
    if ins.cs_insn is None:
        return True
    iid = ins.cs_insn.id
    if iid in (
        A.ARM_INS_B,
        A.ARM_INS_BL,
        A.ARM_INS_BLX,
        A.ARM_INS_CBZ,
        A.ARM_INS_CBNZ,
        A.ARM_INS_TBB,
        A.ARM_INS_TBH,
    ) or iid in _BX_IDS or iid in _TRAP_IDS:
        return True
    return _writes_pc(ins.cs_insn)


def _extract_tb_targets(drv: LoadedDriver, cs_ins: capstone.CsInsn) -> List[int]:
    """Recover PC-relative TBB/TBH switch table branch targets directly from drv.image."""
    if not cs_ins.operands:
        return []
    op = cs_ins.operands[0]
    if op.type != A.ARM_OP_MEM or REG_MAP.get(op.mem.base) != 15:
        return []

    table_va = (cs_ins.address + 4) & 0xFFFFFFFF
    is_half = cs_ins.id == A.ARM_INS_TBH
    stride = 2 if is_half else 1

    targets: List[int] = []
    min_target: Optional[int] = None
    for k in range(512):
        entry_va = table_va + k * stride
        if min_target is not None and entry_va >= min_target:
            break
        if not drv.va_in_image(entry_va) or not drv.va_in_image(entry_va + stride - 1):
            break
        val = drv.read_u16(entry_va) if is_half else drv.read_u8(entry_va)
        if val == 0:
            # Zero offset would jump to table_va itself (inside table) or marks 1-byte odd padding.
            break
        tgt = (table_va + val * 2) & 0xFFFFFFFF
        if tgt <= entry_va or not drv.is_code_va(tgt):
            break
        targets.append(tgt)
        if min_target is None or tgt < min_target:
            min_target = tgt
    return targets


def _section_end_for_va(drv: LoadedDriver, va: int) -> Optional[int]:
    for sec in drv.sections:
        if sec.executable and sec.vaddr <= va < sec.vaddr + sec.vsize:
            return min(sec.vaddr + sec.vsize, drv.image_base + len(drv.image))
    return None


def _discover_cfg(
    drv: LoadedDriver,
    md: capstone.Cs,
    extra_roots: Optional[Iterable[int]] = None,
) -> Tuple[List[int], Dict[int, List[DecodedArm32Insn]]]:
    """Fixed-point recursive descent CFG discovery and basic-block partitioning."""
    raw_seeds: List[int] = [drv.entry_va & ~1]
    raw_seeds.extend(v & ~1 for v in drv.exports.values())
    raw_seeds.extend(f.begin_va & ~1 for f in drv.pdata_funcs)
    raw_seeds.extend(v & ~1 for v in drv.reloc_targets if drv.is_code_va(v & ~1))
    if extra_roots is not None:
        raw_seeds.extend(int(v) & ~1 for v in extra_roots)

    leaders: Set[int] = set()
    worklist: List[int] = []
    queued: Set[int] = set()

    def _add_leader(va: int) -> None:
        va = va & ~1
        if (va & 1) == 0 and drv.is_code_va(va):
            leaders.add(va)
            if va not in queued:
                queued.add(va)
                worklist.append(va)

    for s in raw_seeds:
        _add_leader(s)

    decoded: Dict[int, DecodedArm32Insn] = {}

    while worklist:
        start_va = worklist.pop(0)
        if start_va in decoded:
            continue
        sec_end = _section_end_for_va(drv, start_va)
        if sec_end is None or start_va >= sec_end:
            continue

        # Standard 12-byte ARM-mode ELF32 .plt veneer reached via blx or bx pc
        plt_got = _match_arm_elf_plt_veneer(drv, start_va)
        if plt_got is not None:
            decoded[start_va] = DecodedArm32Insn(
                address=start_va,
                size=12,
                raw=drv.read_bytes(start_va, 12),
                mnemonic="janus_arm_plt",
                op_str=f"[0x{plt_got:08x}]",
                cs_insn=None,  # type: ignore[arg-type]
                pred_cc=plt_got,
                in_it=False,
            )
            continue

        # Disassemble sequentially from start_va so Capstone tracks IT blocks natively too.
        # Bound slice size per trace to keep memory modest; continue if trace runs longer.
        cur_va = start_va
        it_queue: List[Tuple[int, bool]] = []
        pc_lit_regs: Dict[int, int] = {}
        done_trace = False

        while not done_trace and cur_va < sec_end:
            chunk_end = min(sec_end, cur_va + 4096)
            chunk = drv.read_bytes(cur_va, chunk_end - cur_va)
            if not chunk:
                break
            progressed = False
            for cs_ins in md.disasm(chunk, cur_va):
                progressed = True
                va = cs_ins.address
                if va in decoded and not it_queue:
                    done_trace = True
                    break

                # Track Thumb-2 PIC `ldr rD, [pc, #imm]` + `add rD, pc` indirect Thumb function pointers
                if cs_ins.id == A.ARM_INS_LDR and len(cs_ins.operands) == 2 and cs_ins.operands[0].type == A.ARM_OP_REG and cs_ins.operands[1].type == A.ARM_OP_MEM:
                    rd_t = REG_MAP.get(cs_ins.operands[0].reg)
                    if rd_t is not None and REG_MAP.get(cs_ins.operands[1].mem.base) == 15:
                        lit_va = (_pc_align4(va) + cs_ins.operands[1].mem.disp) & 0xFFFFFFFF
                        if drv.va_in_image(lit_va) and drv.va_in_image(lit_va + 3):
                            pc_lit_regs[rd_t] = drv.read_u32(lit_va)
                elif cs_ins.id == A.ARM_INS_ADD and len(cs_ins.operands) >= 2 and cs_ins.operands[0].type == A.ARM_OP_REG:
                    rd_t = REG_MAP.get(cs_ins.operands[0].reg)
                    src_pc = any(o.type == A.ARM_OP_REG and REG_MAP.get(o.reg) == 15 for o in cs_ins.operands[1:])
                    if src_pc and rd_t in pc_lit_regs:
                        cand = (pc_lit_regs.pop(rd_t) + _pc_raw(va)) & 0xFFFFFFFF
                        if (cand & 1) == 1 and drv.is_code_va(cand & ~1):
                            _add_leader(cand & ~1)
                elif cs_ins.operands and cs_ins.operands[0].type == A.ARM_OP_REG:
                    rd_t = REG_MAP.get(cs_ins.operands[0].reg)
                    if rd_t in pc_lit_regs and cs_ins.id not in (A.ARM_INS_CMP, A.ARM_INS_TST, A.ARM_INS_STR):
                        pc_lit_regs.pop(rd_t, None)

                pred_cc: Optional[int] = None
                in_it = False
                if it_queue:
                    pred_cc, _ = it_queue.pop(0)
                    in_it = True

                if cs_ins.id == A.ARM_INS_IT:
                    try:
                        it_queue = _parse_it_queue(cs_ins)
                    except UnsupportedInstructionError:
                        it_queue = []

                d_ins = DecodedArm32Insn(
                    address=va,
                    size=cs_ins.size,
                    raw=bytes(cs_ins.bytes),
                    mnemonic=cs_ins.mnemonic,
                    op_str=cs_ins.op_str,
                    cs_insn=cs_ins,
                    pred_cc=pred_cc,
                    in_it=in_it,
                )
                decoded[va] = d_ins
                fall_va = (va + cs_ins.size) & 0xFFFFFFFF
                cur_va = fall_va

                iid = cs_ins.id
                if iid == A.ARM_INS_B:
                    if cs_ins.operands and cs_ins.operands[0].type == A.ARM_OP_IMM:
                        _add_leader(cs_ins.operands[0].imm)
                    is_cond = in_it or (cs_ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID))
                    if is_cond:
                        _add_leader(fall_va)
                    done_trace = True
                    break
                if iid in (A.ARM_INS_CBZ, A.ARM_INS_CBNZ):
                    if len(cs_ins.operands) >= 2 and cs_ins.operands[1].type == A.ARM_OP_IMM:
                        _add_leader(cs_ins.operands[1].imm)
                    _add_leader(fall_va)
                    done_trace = True
                    break
                if iid == A.ARM_INS_BL:
                    if cs_ins.operands and cs_ins.operands[0].type == A.ARM_OP_IMM:
                        _add_leader(cs_ins.operands[0].imm)
                    _add_leader(fall_va)
                    done_trace = True
                    break
                if iid == A.ARM_INS_BLX:
                    if cs_ins.operands and cs_ins.operands[0].type == A.ARM_OP_IMM:
                        _add_leader(cs_ins.operands[0].imm)
                    _add_leader(fall_va)
                    done_trace = True
                    break
                if iid in _BX_IDS:
                    if cs_ins.operands and cs_ins.operands[0].type == A.ARM_OP_REG and REG_MAP.get(cs_ins.operands[0].reg) == 15:
                        _add_leader(_pc_align4(va))
                    if in_it:
                        _add_leader(fall_va)
                    done_trace = True
                    break
                if iid in (A.ARM_INS_TBB, A.ARM_INS_TBH):
                    for tgt in _extract_tb_targets(drv, cs_ins):
                        _add_leader(tgt)
                    if in_it:
                        _add_leader(fall_va)
                    done_trace = True
                    break
                if iid in _TRAP_IDS or _writes_pc(cs_ins):
                    if in_it:
                        _add_leader(fall_va)
                    done_trace = True
                    break

                # Stop before hitting zero-padding if we somehow entered empty space
                if cs_ins.bytes == b"\x00\x00" and fall_va not in leaders:
                    # Two consecutive 0x0000 halfwords usually means alignment/zero fill
                    if drv.va_in_image(fall_va + 1) and drv.read_u16(fall_va) == 0:
                        done_trace = True
                        break

            if not progressed:
                break

    sorted_leaders = sorted(v for v in leaders if v in decoded)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[DecodedArm32Insn]] = {}

    for lva in sorted_leaders:
        blk: List[DecodedArm32Insn] = []
        va = lva
        while va in decoded:
            ins = decoded[va]
            if va != lva and va in leader_set and not ins.in_it:
                break
            blk.append(ins)
            if _is_terminator(ins):
                break
            va = (va + ins.size) & 0xFFFFFFFF
        blocks[lva] = blk

    return sorted_leaders, blocks


def _jump_expr(target_va: int, leader_set: Set[int], pfx: str) -> str:
    tgt = target_va & ~1
    if tgt in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{tgt:08x}(c);"
    return f"c->r[15] = 0x{tgt:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _eval_shifted_operand(
    op,
    va: int,
    raw: bytes,
    want_carry: bool,
    align4_pc: bool = False,
) -> Tuple[List[str], str, bool]:
    """Evaluate a register/immediate operand with optional ARM shift.

    Returns (setup_stmts, value_expr, sets_carry) where `_co` is populated when sets_carry is True.
    """
    stmts: List[str] = []
    if op.type == A.ARM_OP_IMM:
        imm = _u32(op.imm)
        if want_carry:
            c_bit = _thumb32_imm_carry(raw, imm)
            if c_bit is not None:
                stmts.append(f"uint32_t _co = {c_bit}u;")
                return stmts, f"0x{imm:08x}u", True
        return stmts, f"0x{imm:08x}u", False

    if op.type == A.ARM_OP_REG:
        r_idx = _reg_idx(op.reg)
        base_expr = _read_reg_expr(r_idx, va, align4_pc=align4_pc)
        st = op.shift.type
        sv = op.shift.value
        if st == A.ARM_SFT_INVALID:
            return stmts, base_expr, False

        if want_carry:
            stmts.append("uint32_t _co = (c->nzcv & A32_FLAG_C) ? 1u : 0u;")
            co_arg = "&_co"
        else:
            co_arg = "(uint32_t *)0"

        if st == A.ARM_SFT_LSL:
            stmts.append(f"uint32_t _op2 = a32_lsl({base_expr}, {sv}u, {co_arg});")
            return stmts, "_op2", want_carry
        if st == A.ARM_SFT_LSR:
            stmts.append(f"uint32_t _op2 = a32_lsr({base_expr}, {sv}u, {co_arg});")
            return stmts, "_op2", want_carry
        if st == A.ARM_SFT_ASR:
            stmts.append(f"uint32_t _op2 = a32_asr({base_expr}, {sv}u, {co_arg});")
            return stmts, "_op2", want_carry
        if st == A.ARM_SFT_ROR:
            stmts.append(f"uint32_t _op2 = a32_ror({base_expr}, {sv}u, {co_arg});")
            return stmts, "_op2", want_carry
        if st == A.ARM_SFT_RRX:
            stmts.append(f"uint32_t _rrx_v = {base_expr};")
            if want_carry:
                stmts.append("_co = _rrx_v & 1u;")
            stmts.append("uint32_t _op2 = ((c->nzcv & A32_FLAG_C) ? 0x80000000u : 0u) | (_rrx_v >> 1);")
            return stmts, "_op2", want_carry
        if st in (A.ARM_SFT_LSL_REG, A.ARM_SFT_LSR_REG, A.ARM_SFT_ASR_REG, A.ARM_SFT_ROR_REG):
            sr = _reg_idx(sv)
            sh_expr = f"({_read_reg_expr(sr, va)} & 0xFFu)"
            fn = {
                A.ARM_SFT_LSL_REG: "a32_lsl",
                A.ARM_SFT_LSR_REG: "a32_lsr",
                A.ARM_SFT_ASR_REG: "a32_asr",
                A.ARM_SFT_ROR_REG: "a32_ror",
            }[st]
            stmts.append(f"uint32_t _op2 = {fn}({base_expr}, {sh_expr}, {co_arg});")
            return stmts, "_op2", want_carry

        raise UnsupportedInstructionError(f"Unsupported ARM32 shift type {st} at 0x{va:08x}")

    raise UnsupportedInstructionError(f"Unsupported ARM32 operand type {op.type} at 0x{va:08x}")


def _mem_ea_and_wb(
    cs: capstone.CsInsn,
    mem_op_idx: int,
    va: int,
) -> Tuple[List[str], str, Optional[str]]:
    """Compute effective address setup, EA expression, and optional writeback statement.

    Handles offset, pre-index (`[Rn, #imm]!`), post-index (`[Rn], #imm` / `[Rn], Rm`),
    negative displacement, shifted register index, and PC-relative literal pool addressing.
    """
    ops = cs.operands
    mop = ops[mem_op_idx]
    if mop.type != A.ARM_OP_MEM:
        raise UnsupportedInstructionError(f"Expected MEM operand at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")

    base_r = _reg_idx(mop.mem.base)
    base_expr = _read_reg_expr(base_r, va, align4_pc=True)
    wb = bool(cs.writeback)
    has_post = wb and (len(ops) > mem_op_idx + 1)

    stmts: List[str] = []
    wb_stmt: Optional[str] = None

    def _offset_expr() -> str:
        parts: List[str] = []
        if mop.mem.index:
            ir = _reg_idx(mop.mem.index)
            idx_e = _read_reg_expr(ir, va)
            lsh = mop.mem.lshift
            if mop.shift.type == A.ARM_SFT_LSL and mop.shift.value:
                idx_e = f"({idx_e} << {mop.shift.value}u)"
            elif mop.shift.type == A.ARM_SFT_LSR and mop.shift.value:
                idx_e = f"({idx_e} >> {mop.shift.value}u)"
            elif mop.shift.type == A.ARM_SFT_ASR and mop.shift.value:
                idx_e = f"a32_asr({idx_e}, {mop.shift.value}u, (uint32_t *)0)"
            elif mop.shift.type == A.ARM_SFT_ROR and mop.shift.value:
                idx_e = f"a32_ror({idx_e}, {mop.shift.value}u, (uint32_t *)0)"
            elif lsh:
                idx_e = f"({idx_e} << {lsh}u)"
            if mop.mem.scale < 0 or mop.subtracted:
                parts.append(f"(0u - {idx_e})")
            else:
                parts.append(idx_e)
        if mop.mem.disp != 0:
            disp_u = _u32(mop.mem.disp)
            parts.append(f"0x{disp_u:08x}u")
        if not parts:
            return base_expr
        return "(" + " + ".join([base_expr] + parts) + ")"

    if has_post:
        post_op = ops[mem_op_idx + 1]
        stmts.append(f"uint32_t _ea = {base_expr};")
        if post_op.type == A.ARM_OP_IMM:
            p_u = _u32(-post_op.imm if post_op.subtracted else post_op.imm)
            wb_stmt = f"c->r[{base_r}] = _ea + 0x{p_u:08x}u;"
        elif post_op.type == A.ARM_OP_REG:
            p_stmts, p_val, _ = _eval_shifted_operand(post_op, va, bytes(cs.bytes), want_carry=False)
            stmts.extend(p_stmts)
            if post_op.subtracted:
                wb_stmt = f"c->r[{base_r}] = _ea - {p_val};"
            else:
                wb_stmt = f"c->r[{base_r}] = _ea + {p_val};"
        else:
            raise UnsupportedInstructionError(
                f"Unsupported post-index operand at 0x{va:08x}: {cs.mnemonic} {cs.op_str}"
            )
        return stmts, "_ea", wb_stmt

    ea_expr = _offset_expr()
    stmts.append(f"uint32_t _ea = {ea_expr};")
    if wb:
        wb_stmt = f"c->r[{base_r}] = _ea;"
    return stmts, "_ea", wb_stmt


def _emit_store_rd_or_branch(rd: int, val_expr: str, pfx: str) -> Tuple[List[str], bool]:
    if rd == 15:
        return [f"c->r[15] = {val_expr}; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"], True
    return [f"c->r[{rd}] = {val_expr};"], False


def _emit_insn_arm32(
    ins: DecodedArm32Insn,
    leader_set: Set[int],
    pfx: str,
) -> Tuple[List[str], bool]:
    """Emit C statements for one Thumb-16/Thumb-32 instruction.

    Returns (lines_without_comment, terminated_block).
    """
    if ins.mnemonic == "janus_arm_plt" and ins.pred_cc is not None:
        got_va = ins.pred_cc
        return [
            f"c->r[12] = 0x{got_va:08x}u; c->r[15] = janus_mem_r32(c->bus, 0x{got_va:08x}u); "
            f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"
        ], True

    cs = ins.cs_insn
    va = ins.address
    fall_va = (va + ins.size) & 0xFFFFFFFF
    iid = cs.id
    ops = cs.operands
    mn = ins.mnemonic.lower()
    set_flags = _should_update_flags(ins)

    # IT instruction itself only establishes predication for following instructions (tracked in CFG/block).
    if iid == A.ARM_INS_IT:
        return ["(void)0;"], False

    # Hints, barriers, NOPs
    if iid == A.ARM_INS_CPS:
        raise UnsupportedInstructionError(f"CPS requires a privileged interrupt model at 0x{va:x}")
    if iid in _HINT_NOOP_IDS:
        return ["(void)0;"], False

    body: List[str] = []
    is_branch = False

    # ------------------------------------------------------------------
    # Branches & Control Flow
    # ------------------------------------------------------------------
    if iid == A.ARM_INS_B:
        if not ops or ops[0].type != A.ARM_OP_IMM:
            raise UnsupportedInstructionError(f"Unsupported B operand at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        tgt = ops[0].imm & ~1
        j_taken = _jump_expr(tgt, leader_set, pfx)
        j_fall = _jump_expr(fall_va, leader_set, pfx)
        if ins.in_it:
            # Predicated B inside IT (last instruction of IT block)
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {j_taken} }}",
                j_fall,
            ], True
        if cs.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID):
            arch_cc = _CS_CC_TO_ARCH[cs.cc]
            return [
                f"if (a32_cond(c, {arch_cc})) {{ {j_taken} }}",
                j_fall,
            ], True
        return [j_taken], True

    if iid in (A.ARM_INS_CBZ, A.ARM_INS_CBNZ):
        rn = _reg_idx(ops[0].reg)
        tgt = ops[1].imm & ~1
        cmp_op = "==" if iid == A.ARM_INS_CBZ else "!="
        j_taken = _jump_expr(tgt, leader_set, pfx)
        j_fall = _jump_expr(fall_va, leader_set, pfx)
        return [
            f"if ({_read_reg_expr(rn, va)} {cmp_op} 0u) {{ {j_taken} }}",
            j_fall,
        ], True

    if iid == A.ARM_INS_BL:
        tgt = ops[0].imm & ~1
        ret_lr = (fall_va | 1) & 0xFFFFFFFF
        j_taken = _jump_expr(tgt, leader_set, pfx)
        call_stmts = [f"c->r[14] = 0x{ret_lr:08x}u; {j_taken}"]
        if ins.in_it:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {call_stmts[0]} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return call_stmts, True

    if iid == A.ARM_INS_BLX:
        ret_lr = (fall_va | 1) & 0xFFFFFFFF
        if ops[0].type == A.ARM_OP_IMM:
            tgt = ops[0].imm & ~1
            call_code = f"c->r[14] = 0x{ret_lr:08x}u; {_jump_expr(tgt, leader_set, pfx)}"
        elif ops[0].type == A.ARM_OP_REG:
            rm = _reg_idx(ops[0].reg)
            call_code = (
                f"uint32_t _tgt = {_read_reg_expr(rm, va)}; "
                f"c->r[14] = 0x{ret_lr:08x}u; "
                f"c->r[15] = _tgt; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"
            )
        else:
            raise UnsupportedInstructionError(f"Unsupported BLX at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        if ins.in_it:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {call_code} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return [f"{{ {call_code} }}"], True

    if iid in _BX_IDS:
        rm = _reg_idx(ops[0].reg)
        bx_code = f"c->r[15] = {_read_reg_expr(rm, va, align4_pc=(rm == 15))}; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"
        if ins.in_it:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {bx_code} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return [bx_code], True

    if iid in (A.ARM_INS_TBB, A.ARM_INS_TBH):
        mop = ops[0]
        if mop.type != A.ARM_OP_MEM:
            raise UnsupportedInstructionError(f"Unsupported TBB/TBH at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        base_r = _reg_idx(mop.mem.base)
        idx_r = _reg_idx(mop.mem.index)
        base_e = _read_reg_expr(base_r, va, align4_pc=False)
        idx_e = _read_reg_expr(idx_r, va)
        pc_base = _pc_raw(va)
        if iid == A.ARM_INS_TBB:
            tb_code = (
                f"uint32_t _off = janus_mem_r8(c->bus, {base_e} + {idx_e}); "
                f"c->r[15] = 0x{pc_base:08x}u + (_off << 1); "
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"
            )
        else:
            tb_code = (
                f"uint32_t _off = janus_mem_r16(c->bus, {base_e} + ({idx_e} << 1)); "
                f"c->r[15] = 0x{pc_base:08x}u + (_off << 1); "
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"
            )
        if ins.in_it:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {tb_code} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return [f"{{ {tb_code} }}"], True

    if iid in _TRAP_IDS:
        trap_code = (
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{va:08x}u; }} "
            f"c->r[15] = 0x{va:08x}u; c->halted = 1; return;"
        )
        if ins.in_it:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {trap_code} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return [trap_code], True

    # ------------------------------------------------------------------
    # Data Processing: Moves, ADR, Arithmetic, Logical, Shifts
    # ------------------------------------------------------------------
    if iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS, A.ARM_INS_MOVW):
        rd = _reg_idx(ops[0].reg)
        if mn.startswith("movw") or iid == A.ARM_INS_MOVW:
            imm = _u32(ops[1].imm) & 0xFFFF
            w_stmts, is_branch = _emit_store_rd_or_branch(rd, f"0x{imm:08x}u", pfx)
            body.extend(w_stmts)
        else:
            s_stmts, val_e, has_c = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=set_flags)
            body.extend(s_stmts)
            if set_flags and rd != 15:
                sc = "1" if has_c else "0"
                co = "_co" if has_c else "0u"
                body.append(f"c->r[{rd}] = a32_logic_flags(c, {val_e}, {sc}, {co});")
            else:
                w_stmts, is_branch = _emit_store_rd_or_branch(rd, val_e, pfx)
                body.extend(w_stmts)

    elif iid == A.ARM_INS_MOVT:
        rd = _reg_idx(ops[0].reg)
        imm = _u32(ops[1].imm) & 0xFFFF
        body.append(f"c->r[{rd}] = (c->r[{rd}] & 0x0000FFFFu) | (0x{imm:04x}u << 16);")

    elif iid == A.ARM_INS_MVN:
        rd = _reg_idx(ops[0].reg)
        s_stmts, val_e, has_c = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=set_flags)
        body.extend(s_stmts)
        res_e = f"(~({val_e}))"
        if set_flags and rd != 15:
            sc = "1" if has_c else "0"
            co = "_co" if has_c else "0u"
            body.append(f"c->r[{rd}] = a32_logic_flags(c, {res_e}, {sc}, {co});")
        else:
            w_stmts, is_branch = _emit_store_rd_or_branch(rd, res_e, pfx)
            body.extend(w_stmts)

    elif iid == A.ARM_INS_ADR:
        rd = _reg_idx(ops[0].reg)
        target_addr = _u32(_pc_align4(va) + ops[1].imm)
        body.append(f"c->r[{rd}] = 0x{target_addr:08x}u;")

    elif iid in (A.ARM_INS_ADD, A.ARM_INS_ADC, A.ARM_INS_SUB, A.ARM_INS_SBC, A.ARM_INS_RSB):
        rd = _reg_idx(ops[0].reg)
        if len(ops) == 2:
            rn = rd
            op2 = ops[1]
        else:
            rn = _reg_idx(ops[1].reg)
            op2 = ops[2]
        # Thumb-2 ADR T2/T3 decode in Capstone as `addw Rd, pc, #imm` / `subw Rd, pc, #imm`
        align4_pc = (rn == 15) and (mn.startswith("addw") or mn.startswith("subw"))
        a_e = _read_reg_expr(rn, va, align4_pc=align4_pc)
        s_stmts, b_e, _ = _eval_shifted_operand(op2, va, ins.raw, want_carry=False)
        body.extend(s_stmts)

        if iid == A.ARM_INS_ADD:
            res_e = f"a32_add_flags(c, {a_e}, {b_e}, 0u)" if (set_flags and rd != 15) else f"({a_e} + {b_e})"
        elif iid == A.ARM_INS_ADC:
            cin = "((c->nzcv & A32_FLAG_C) ? 1u : 0u)"
            res_e = f"a32_add_flags(c, {a_e}, {b_e}, {cin})" if (set_flags and rd != 15) else f"({a_e} + {b_e} + {cin})"
        elif iid == A.ARM_INS_SUB:
            res_e = f"a32_sub_flags(c, {a_e}, {b_e})" if (set_flags and rd != 15) else f"({a_e} - {b_e})"
        elif iid == A.ARM_INS_SBC:
            res_e = (
                f"a32_sbc_flags(c, {a_e}, {b_e})"
                if (set_flags and rd != 15)
                else f"({a_e} - {b_e} - ((c->nzcv & A32_FLAG_C) ? 0u : 1u))"
            )
        else:  # RSB
            res_e = f"a32_sub_flags(c, {b_e}, {a_e})" if (set_flags and rd != 15) else f"({b_e} - {a_e})"

        w_stmts, is_branch = _emit_store_rd_or_branch(rd, res_e, pfx)
        body.extend(w_stmts)

    elif iid == A.ARM_INS_CMP:
        rn = _reg_idx(ops[0].reg)
        a_e = _read_reg_expr(rn, va)
        s_stmts, b_e, _ = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        body.append(f"(void)a32_sub_flags(c, {a_e}, {b_e});")

    elif iid == A.ARM_INS_CMN:
        rn = _reg_idx(ops[0].reg)
        a_e = _read_reg_expr(rn, va)
        s_stmts, b_e, _ = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        body.append(f"(void)a32_add_flags(c, {a_e}, {b_e}, 0u);")

    elif iid in (A.ARM_INS_AND, A.ARM_INS_ORR, A.ARM_INS_ORN, A.ARM_INS_EOR, A.ARM_INS_BIC):
        rd = _reg_idx(ops[0].reg)
        if len(ops) == 2:
            rn = rd
            op2 = ops[1]
        else:
            rn = _reg_idx(ops[1].reg)
            op2 = ops[2]
        a_e = _read_reg_expr(rn, va)
        s_stmts, b_e, has_c = _eval_shifted_operand(op2, va, ins.raw, want_carry=set_flags)
        body.extend(s_stmts)

        if iid == A.ARM_INS_AND:
            expr = f"({a_e} & {b_e})"
        elif iid == A.ARM_INS_ORR:
            expr = f"({a_e} | {b_e})"
        elif iid == A.ARM_INS_ORN:
            expr = f"({a_e} | ~({b_e}))"
        elif iid == A.ARM_INS_EOR:
            expr = f"({a_e} ^ {b_e})"
        else:  # BIC
            expr = f"({a_e} & ~({b_e}))"

        if set_flags and rd != 15:
            sc = "1" if has_c else "0"
            co = "_co" if has_c else "0u"
            body.append(f"c->r[{rd}] = a32_logic_flags(c, {expr}, {sc}, {co});")
        else:
            w_stmts, is_branch = _emit_store_rd_or_branch(rd, expr, pfx)
            body.extend(w_stmts)

    elif iid in (A.ARM_INS_TST, A.ARM_INS_TEQ):
        rn = _reg_idx(ops[0].reg)
        a_e = _read_reg_expr(rn, va)
        s_stmts, b_e, has_c = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=True)
        body.extend(s_stmts)
        expr = f"({a_e} & {b_e})" if iid == A.ARM_INS_TST else f"({a_e} ^ {b_e})"
        sc = "1" if has_c else "0"
        co = "_co" if has_c else "0u"
        body.append(f"(void)a32_logic_flags(c, {expr}, {sc}, {co});")

    elif iid in (A.ARM_INS_LSL, A.ARM_INS_LSR, A.ARM_INS_ASR, A.ARM_INS_ROR):
        rd = _reg_idx(ops[0].reg)
        if len(ops) == 2:
            rn = rd
            sh_op = ops[1]
        else:
            rn = _reg_idx(ops[1].reg)
            sh_op = ops[2]
        a_e = _read_reg_expr(rn, va)
        if sh_op.type == A.ARM_OP_IMM:
            sh_e = f"{sh_op.imm & 0xFF}u"
        elif sh_op.type == A.ARM_OP_REG:
            sh_e = f"({_read_reg_expr(_reg_idx(sh_op.reg), va)} & 0xFFu)"
        else:
            raise UnsupportedInstructionError(f"Unsupported shift op at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        fn = {
            A.ARM_INS_LSL: "a32_lsl",
            A.ARM_INS_LSR: "a32_lsr",
            A.ARM_INS_ASR: "a32_asr",
            A.ARM_INS_ROR: "a32_ror",
        }[iid]
        if set_flags and rd != 15:
            body.append("uint32_t _co = (c->nzcv & A32_FLAG_C) ? 1u : 0u;")
            body.append(f"uint32_t _res = {fn}({a_e}, {sh_e}, &_co);")
            body.append(f"c->r[{rd}] = a32_logic_flags(c, _res, 1, _co);")
        else:
            w_stmts, is_branch = _emit_store_rd_or_branch(rd, f"{fn}({a_e}, {sh_e}, (uint32_t *)0)", pfx)
            body.extend(w_stmts)

    elif iid == A.ARM_INS_RRX:
        rd = _reg_idx(ops[0].reg)
        rm = _reg_idx(ops[1].reg)
        body.append(f"uint32_t _v = {_read_reg_expr(rm, va)};")
        body.append("uint32_t _res = ((c->nzcv & A32_FLAG_C) ? 0x80000000u : 0u) | (_v >> 1);")
        if set_flags and rd != 15:
            body.append(f"c->r[{rd}] = a32_logic_flags(c, _res, 1, _v & 1u);")
        else:
            w_stmts, is_branch = _emit_store_rd_or_branch(rd, "_res", pfx)
            body.extend(w_stmts)

    # ------------------------------------------------------------------
    # Multiply & Divide
    # ------------------------------------------------------------------
    elif iid == A.ARM_INS_MUL:
        rd = _reg_idx(ops[0].reg)
        if len(ops) == 2:
            rn, rm = rd, _reg_idx(ops[1].reg)
        else:
            rn, rm = _reg_idx(ops[1].reg), _reg_idx(ops[2].reg)
        expr = f"(uint32_t)({_read_reg_expr(rn, va)} * {_read_reg_expr(rm, va)})"
        if set_flags:
            body.append(f"c->r[{rd}] = a32_logic_flags(c, {expr}, 0, 0u);")
        else:
            body.append(f"c->r[{rd}] = {expr};")

    elif iid == A.ARM_INS_MLA:
        rd, rn, rm, ra = (_reg_idx(ops[i].reg) for i in range(4))
        body.append(
            f"c->r[{rd}] = (uint32_t)({_read_reg_expr(rn, va)} * {_read_reg_expr(rm, va)} + {_read_reg_expr(ra, va)});"
        )

    elif iid == A.ARM_INS_MLS:
        rd, rn, rm, ra = (_reg_idx(ops[i].reg) for i in range(4))
        body.append(
            f"c->r[{rd}] = (uint32_t)({_read_reg_expr(ra, va)} - {_read_reg_expr(rn, va)} * {_read_reg_expr(rm, va)});"
        )

    elif iid in (A.ARM_INS_UMULL, A.ARM_INS_SMULL, A.ARM_INS_UMLAL, A.ARM_INS_SMLAL):
        rd_lo, rd_hi, rn, rm = (_reg_idx(ops[i].reg) for i in range(4))
        a_e = _read_reg_expr(rn, va)
        b_e = _read_reg_expr(rm, va)
        if iid == A.ARM_INS_UMULL:
            body.append(f"uint64_t _p = (uint64_t){a_e} * (uint64_t){b_e};")
        elif iid == A.ARM_INS_SMULL:
            body.append(f"uint64_t _p = (uint64_t)((int64_t)(int32_t){a_e} * (int64_t)(int32_t){b_e});")
        elif iid == A.ARM_INS_UMLAL:
            body.append(
                f"uint64_t _p = (((uint64_t)c->r[{rd_hi}] << 32) | (uint64_t)c->r[{rd_lo}]) "
                f"+ (uint64_t){a_e} * (uint64_t){b_e};"
            )
        else:  # SMLAL
            body.append(
                f"uint64_t _p = (((uint64_t)c->r[{rd_hi}] << 32) | (uint64_t)c->r[{rd_lo}]) "
                f"+ (uint64_t)((int64_t)(int32_t){a_e} * (int64_t)(int32_t){b_e});"
            )
        body.append(f"c->r[{rd_lo}] = (uint32_t)_p; c->r[{rd_hi}] = (uint32_t)(_p >> 32);")

    elif iid == A.ARM_INS_UDIV:
        rd, rn, rm = (_reg_idx(ops[i].reg) for i in range(3))
        body.append(f"c->r[{rd}] = a32_udiv({_read_reg_expr(rn, va)}, {_read_reg_expr(rm, va)});")

    elif iid == A.ARM_INS_SDIV:
        rd, rn, rm = (_reg_idx(ops[i].reg) for i in range(3))
        body.append(f"c->r[{rd}] = a32_sdiv({_read_reg_expr(rn, va)}, {_read_reg_expr(rm, va)});")

    # ------------------------------------------------------------------
    # Sign/Zero Extension, Bitfields, Bit Manipulation
    # ------------------------------------------------------------------
    elif iid in (A.ARM_INS_UXTB, A.ARM_INS_UXTH, A.ARM_INS_SXTB, A.ARM_INS_SXTH):
        rd = _reg_idx(ops[0].reg)
        s_stmts, v_e, _ = _eval_shifted_operand(ops[1], va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        if iid == A.ARM_INS_UXTB:
            body.append(f"c->r[{rd}] = ({v_e}) & 0xFFu;")
        elif iid == A.ARM_INS_UXTH:
            body.append(f"c->r[{rd}] = ({v_e}) & 0xFFFFu;")
        elif iid == A.ARM_INS_SXTB:
            body.append(f"c->r[{rd}] = (uint32_t)(int32_t)(int8_t)(({v_e}) & 0xFFu);")
        else:
            body.append(f"c->r[{rd}] = (uint32_t)(int32_t)(int16_t)(({v_e}) & 0xFFFFu);")

    elif iid in (A.ARM_INS_UXTAB, A.ARM_INS_UXTAH, A.ARM_INS_SXTAB, A.ARM_INS_SXTAH):
        rd = _reg_idx(ops[0].reg)
        rn = _reg_idx(ops[1].reg)
        s_stmts, v_e, _ = _eval_shifted_operand(ops[2], va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        if iid == A.ARM_INS_UXTAB:
            ext = f"(({v_e}) & 0xFFu)"
        elif iid == A.ARM_INS_UXTAH:
            ext = f"(({v_e}) & 0xFFFFu)"
        elif iid == A.ARM_INS_SXTAB:
            ext = f"(uint32_t)(int32_t)(int8_t)(({v_e}) & 0xFFu)"
        else:
            ext = f"(uint32_t)(int32_t)(int16_t)(({v_e}) & 0xFFFFu)"
        body.append(f"c->r[{rd}] = {_read_reg_expr(rn, va)} + {ext};")

    elif iid in (A.ARM_INS_UXTB16, A.ARM_INS_SXTB16, A.ARM_INS_UXTAB16, A.ARM_INS_SXTAB16):
        rd = _reg_idx(ops[0].reg)
        is_add = iid in (A.ARM_INS_UXTAB16, A.ARM_INS_SXTAB16)
        is_signed = iid in (A.ARM_INS_SXTB16, A.ARM_INS_SXTAB16)
        src_op = ops[2] if is_add else ops[1]
        s_stmts, v_e, _ = _eval_shifted_operand(src_op, va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        body.append(f"uint32_t _v = {v_e};")
        if is_signed:
            body.append("uint32_t _lo = (uint32_t)(uint16_t)(int16_t)(int8_t)(_v & 0xFFu);")
            body.append("uint32_t _hi = (uint32_t)(uint16_t)(int16_t)(int8_t)((_v >> 16) & 0xFFu);")
        else:
            body.append("uint32_t _lo = _v & 0xFFu; uint32_t _hi = (_v >> 16) & 0xFFu;")
        if is_add:
            rn = _reg_idx(ops[1].reg)
            body.append(
                f"uint32_t _rn = {_read_reg_expr(rn, va)}; "
                f"c->r[{rd}] = ((_rn + _lo) & 0xFFFFu) | ((((_rn >> 16) + _hi) & 0xFFFFu) << 16);"
            )
        else:
            body.append(f"c->r[{rd}] = _lo | (_hi << 16);")

    elif iid == A.ARM_INS_UBFX:
        rd = _reg_idx(ops[0].reg)
        rn = _reg_idx(ops[1].reg)
        lsb = ops[2].imm & 31
        width = ops[3].imm
        mask = 0xFFFFFFFF if width >= 32 else ((1 << width) - 1)
        body.append(f"c->r[{rd}] = ({_read_reg_expr(rn, va)} >> {lsb}u) & 0x{mask:08x}u;")

    elif iid == A.ARM_INS_SBFX:
        rd = _reg_idx(ops[0].reg)
        rn = _reg_idx(ops[1].reg)
        lsb = ops[2].imm & 31
        width = ops[3].imm
        lsh = 32 - lsb - width
        rsh = 32 - width
        body.append(
            f"c->r[{rd}] = a32_asr({_read_reg_expr(rn, va)} << {lsh}u, {rsh}u, (uint32_t *)0);"
        )

    elif iid == A.ARM_INS_BFI:
        rd = _reg_idx(ops[0].reg)
        rn = _reg_idx(ops[1].reg)
        lsb = ops[2].imm & 31
        width = ops[3].imm
        mask = 0xFFFFFFFF if width >= 32 else ((1 << width) - 1)
        clr = _u32(~(mask << lsb))
        body.append(
            f"c->r[{rd}] = (c->r[{rd}] & 0x{clr:08x}u) | (({_read_reg_expr(rn, va)} & 0x{mask:08x}u) << {lsb}u);"
        )

    elif iid == A.ARM_INS_BFC:
        rd = _reg_idx(ops[0].reg)
        lsb = ops[1].imm & 31
        width = ops[2].imm
        mask = 0xFFFFFFFF if width >= 32 else ((1 << width) - 1)
        clr = _u32(~(mask << lsb))
        body.append(f"c->r[{rd}] &= 0x{clr:08x}u;")

    elif iid == A.ARM_INS_CLZ:
        rd, rm = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        body.append(f"c->r[{rd}] = a32_clz({_read_reg_expr(rm, va)});")

    elif iid == A.ARM_INS_RBIT:
        rd, rm = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        body.append(f"c->r[{rd}] = a32_rbit({_read_reg_expr(rm, va)});")

    elif iid == A.ARM_INS_REV:
        rd, rm = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        body.append(f"c->r[{rd}] = a32_rev({_read_reg_expr(rm, va)});")

    elif iid == A.ARM_INS_REV16:
        rd, rm = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        body.append(f"c->r[{rd}] = a32_rev16({_read_reg_expr(rm, va)});")

    elif iid == A.ARM_INS_REVSH:
        rd, rm = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        body.append(
            f"uint32_t _v = {_read_reg_expr(rm, va)}; "
            f"uint32_t _sw = ((_v & 0xFFu) << 8) | ((_v >> 8) & 0xFFu); "
            f"c->r[{rd}] = (uint32_t)(int32_t)(int16_t)_sw;"
        )

    elif iid in (A.ARM_INS_PKHBT, A.ARM_INS_PKHTB):
        rd, rn = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        s_stmts, v_e, _ = _eval_shifted_operand(ops[2], va, ins.raw, want_carry=False)
        body.extend(s_stmts)
        if iid == A.ARM_INS_PKHBT:
            body.append(f"c->r[{rd}] = ({_read_reg_expr(rn, va)} & 0x0000FFFFu) | (({v_e}) & 0xFFFF0000u);")
        else:
            body.append(f"c->r[{rd}] = ({_read_reg_expr(rn, va)} & 0xFFFF0000u) | (({v_e}) & 0x0000FFFFu);")

    # ------------------------------------------------------------------
    # Memory Loads & Stores
    # ------------------------------------------------------------------
    elif iid in (A.ARM_INS_DMB, A.ARM_INS_DSB, A.ARM_INS_ISB):
        body.append("__atomic_thread_fence(__ATOMIC_SEQ_CST);")
    elif iid == A.ARM_INS_CLREX:
        body.append("c->reservation = 0;")
    elif iid in _SINGLE_LOAD_INFO:
        rt = _reg_idx(ops[0].reg)
        fn, cast = _SINGLE_LOAD_INFO[iid]
        ea_stmts, ea_e, wb_stmt = _mem_ea_and_wb(cs, 1, va)
        body.extend(ea_stmts)
        read_e = f"{cast}{fn}(c->bus, {ea_e})" if cast else f"{fn}(c->bus, {ea_e})"
        if iid in (A.ARM_INS_LDREX, A.ARM_INS_LDREXB, A.ARM_INS_LDREXH):
            width = {A.ARM_INS_LDREX: 4, A.ARM_INS_LDREXB: 1, A.ARM_INS_LDREXH: 2}[iid]
            read_e = f"(uint32_t)janus_arm32_exclusive(c, {ea_e}, {width}, 0, 0)"
            body.append(f"uint32_t _val = {read_e}; if (c->halted) return;")
        else:
            body.append(f"uint32_t _val = {read_e};")
        if wb_stmt:
            body.append(wb_stmt)
        w_stmts, is_branch = _emit_store_rd_or_branch(rt, "_val", pfx)
        body.extend(w_stmts)

    elif iid in _SINGLE_STORE_INFO:
        rt = _reg_idx(ops[0].reg)
        fn, cast = _SINGLE_STORE_INFO[iid]
        ea_stmts, ea_e, wb_stmt = _mem_ea_and_wb(cs, 1, va)
        body.extend(ea_stmts)
        val_e = _read_reg_expr(rt, va)
        body.append(f"{fn}(c->bus, {ea_e}, {cast}{val_e});")
        if wb_stmt:
            body.append(wb_stmt)

    elif iid in _STREX_INFO:
        rd, rt = _reg_idx(ops[0].reg), _reg_idx(ops[1].reg)
        width = {A.ARM_INS_STREX: 4, A.ARM_INS_STREXB: 1, A.ARM_INS_STREXH: 2}[iid]
        ea_stmts, ea_e, _ = _mem_ea_and_wb(cs, 2, va)
        body.extend(ea_stmts)
        body.append(f"uint32_t _sc = (uint32_t)janus_arm32_exclusive(c, {ea_e}, {width}, 1, "
                    f"{_read_reg_expr(rt, va)}); if (c->halted) return; c->r[{rd}] = _sc;")

    elif iid == A.ARM_INS_LDRD:
        rt = _reg_idx(ops[0].reg)
        rt2 = _reg_idx(ops[1].reg)
        ea_stmts, ea_e, wb_stmt = _mem_ea_and_wb(cs, 2, va)
        body.extend(ea_stmts)
        body.append(f"uint32_t _v0 = janus_mem_r32(c->bus, {ea_e});")
        body.append(f"uint32_t _v1 = janus_mem_r32(c->bus, {ea_e} + 4u);")
        if wb_stmt:
            body.append(wb_stmt)
        body.append(f"c->r[{rt}] = _v0; c->r[{rt2}] = _v1;")

    elif iid == A.ARM_INS_STRD:
        rt = _reg_idx(ops[0].reg)
        rt2 = _reg_idx(ops[1].reg)
        ea_stmts, ea_e, wb_stmt = _mem_ea_and_wb(cs, 2, va)
        body.extend(ea_stmts)
        body.append(f"janus_mem_w32(c->bus, {ea_e}, {_read_reg_expr(rt, va)});")
        body.append(f"janus_mem_w32(c->bus, {ea_e} + 4u, {_read_reg_expr(rt2, va)});")
        if wb_stmt:
            body.append(wb_stmt)

    elif iid == A.ARM_INS_PUSH:
        regs = [_reg_idx(o.reg) for o in ops]
        n = len(regs)
        body.append(f"uint32_t _sp = c->r[13] - {4 * n}u;")
        for i, r in enumerate(regs):
            body.append(f"janus_mem_w32(c->bus, _sp + {4 * i}u, {_read_reg_expr(r, va)});")
        body.append("c->r[13] = _sp;")

    elif iid == A.ARM_INS_POP:
        regs = [_reg_idx(o.reg) for o in ops]
        n = len(regs)
        has_pc = 15 in regs
        has_sp = 13 in regs
        body.append("uint32_t _sp = c->r[13];")
        if has_pc:
            body.append("uint32_t _pc = 0u;")
        for i, r in enumerate(regs):
            if r == 15:
                body.append(f"_pc = janus_mem_r32(c->bus, _sp + {4 * i}u);")
            else:
                body.append(f"c->r[{r}] = janus_mem_r32(c->bus, _sp + {4 * i}u);")
        if not has_sp:
            body.append(f"c->r[13] = _sp + {4 * n}u;")
        if has_pc:
            body.append(f"c->r[15] = _pc; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            is_branch = True

    elif iid in _LDM_IDS:
        base_r = _reg_idx(ops[0].reg)
        regs = [_reg_idx(o.reg) for o in ops[1:]]
        n = len(regs)
        has_pc = 15 in regs
        body.append(f"uint32_t _base = c->r[{base_r}];")
        if iid == A.ARM_INS_LDMDB:
            start_e = f"_base - {4 * n}u"
            wb_e = f"_base - {4 * n}u"
        elif iid == A.ARM_INS_LDMDA:
            start_e = f"_base - {4 * n - 4}u"
            wb_e = f"_base - {4 * n}u"
        elif iid == A.ARM_INS_LDMIB:
            start_e = "_base + 4u"
            wb_e = f"_base + {4 * n}u"
        else:  # LDM / LDMIA
            start_e = "_base"
            wb_e = f"_base + {4 * n}u"
        body.append(f"uint32_t _ea = {start_e};")
        if has_pc:
            body.append("uint32_t _pc = 0u;")
        for i, r in enumerate(regs):
            if r == 15:
                body.append(f"_pc = janus_mem_r32(c->bus, _ea + {4 * i}u);")
            else:
                body.append(f"c->r[{r}] = janus_mem_r32(c->bus, _ea + {4 * i}u);")
        if cs.writeback and base_r not in regs:
            body.append(f"c->r[{base_r}] = {wb_e};")
        if has_pc:
            body.append(f"c->r[15] = _pc; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            is_branch = True

    elif iid in _STM_IDS:
        base_r = _reg_idx(ops[0].reg)
        regs = [_reg_idx(o.reg) for o in ops[1:]]
        n = len(regs)
        body.append(f"uint32_t _base = c->r[{base_r}];")
        if iid == A.ARM_INS_STMDB:
            start_e = f"_base - {4 * n}u"
            wb_e = f"_base - {4 * n}u"
        elif iid == A.ARM_INS_STMDA:
            start_e = f"_base - {4 * n - 4}u"
            wb_e = f"_base - {4 * n}u"
        elif iid == A.ARM_INS_STMIB:
            start_e = "_base + 4u"
            wb_e = f"_base + {4 * n}u"
        else:  # STM / STMIA
            start_e = "_base"
            wb_e = f"_base + {4 * n}u"
        body.append(f"uint32_t _ea = {start_e};")
        for i, r in enumerate(regs):
            body.append(f"janus_mem_w32(c->bus, _ea + {4 * i}u, {_read_reg_expr(r, va)});")
        if cs.writeback:
            body.append(f"c->r[{base_r}] = {wb_e};")

    # ------------------------------------------------------------------
    # NEON Vector Structure Loads & Stores (vld1/2/3/4, vst1/2/3/4)
    # ------------------------------------------------------------------
    elif iid in _NEON_VLD_IDS or iid in _NEON_VST_IDS:
        is_load = iid in _NEON_VLD_IDS
        n_struct = _NEON_VLD_IDS[iid] if is_load else _NEON_VST_IDS[iid]
        # Parse element width from mnemonic suffix (.8/.16/.32/.64)
        elem_bits = 8
        for sfx, bits in ((".64", 64), (".32", 32), (".16", 16), (".8", 8)):
            if sfx in mn:
                elem_bits = bits
                break
        elem_bytes = elem_bits // 8
        r_fn = {1: "janus_mem_r8", 2: "janus_mem_r16", 4: "janus_mem_r32", 8: "janus_mem_r64"}[elem_bytes]
        w_fn = {1: "janus_mem_w8", 2: "janus_mem_w16", 4: "janus_mem_w32", 8: "janus_mem_w64"}[elem_bytes]
        e_mask = (1 << elem_bits) - 1 if elem_bits < 64 else 0xFFFFFFFFFFFFFFFF
        e_cast = {1: "(uint8_t)", 2: "(uint16_t)", 4: "(uint32_t)", 8: "(uint64_t)"}[elem_bytes]

        mem_idx = next((i for i, o in enumerate(ops) if o.type == A.ARM_OP_MEM), None)
        if mem_idx is None:
            raise UnsupportedInstructionError(f"NEON load/store missing MEM op at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        d_regs = [_DREG_MAP[o.reg] for o in ops[:mem_idx] if o.type == A.ARM_OP_REG and o.reg in _DREG_MAP]
        if not d_regs:
            raise UnsupportedInstructionError(f"NEON load/store missing D regs at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")
        base_r = _reg_idx(ops[mem_idx].mem.base)
        body.append(f"uint32_t _ea = c->r[{base_r}];")

        # Detect single-lane syntax `{d0[k], d1[k], ...}` vs whole-register `{d0, d1, ...}`
        lane_m = re.search(r"d\d+\[(\d+)\]", cs.op_str)
        if lane_m is not None:
            lane = int(lane_m.group(1))
            sh = lane * elem_bits
            clr = (~(e_mask << sh)) & 0xFFFFFFFFFFFFFFFF
            for idx_d, dreg in enumerate(d_regs):
                off = idx_d * elem_bytes
                if is_load:
                    body.append(
                        f"c->d[{dreg}] = (c->d[{dreg}] & 0x{clr:016x}ull) | "
                        f"(((uint64_t){r_fn}(c->bus, _ea + {off}u) & 0x{e_mask:x}ull) << {sh}u);"
                    )
                else:
                    body.append(
                        f"{w_fn}(c->bus, _ea + {off}u, {e_cast}((c->d[{dreg}] >> {sh}u) & 0x{e_mask:x}ull));"
                    )
            total_bytes = len(d_regs) * elem_bytes
        elif n_struct == 1:
            for idx_d, dreg in enumerate(d_regs):
                off = idx_d * 8
                if is_load:
                    body.append(f"c->d[{dreg}] = janus_mem_r64(c->bus, _ea + {off}u);")
                else:
                    body.append(f"janus_mem_w64(c->bus, _ea + {off}u, c->d[{dreg}]);")
            total_bytes = len(d_regs) * 8
        else:
            # Whole-register interleaved structure load/store (vld2/3/4, vst2/3/4)
            lanes_per_d = 64 // elem_bits
            off = 0
            for lane in range(lanes_per_d):
                sh = lane * elem_bits
                clr = (~(e_mask << sh)) & 0xFFFFFFFFFFFFFFFF
                for dreg in d_regs:
                    if is_load:
                        body.append(
                            f"c->d[{dreg}] = (c->d[{dreg}] & 0x{clr:016x}ull) | "
                            f"(((uint64_t){r_fn}(c->bus, _ea + {off}u) & 0x{e_mask:x}ull) << {sh}u);"
                        )
                    else:
                        body.append(
                            f"{w_fn}(c->bus, _ea + {off}u, {e_cast}((c->d[{dreg}] >> {sh}u) & 0x{e_mask:x}ull));"
                        )
                    off += elem_bytes
            total_bytes = len(d_regs) * 8

        if len(ops) > mem_idx + 1 and ops[mem_idx + 1].type == A.ARM_OP_REG:
            rm = _reg_idx(ops[mem_idx + 1].reg)
            body.append(f"c->r[{base_r}] = _ea + c->r[{rm}];")
        elif cs.writeback or "!" in cs.op_str:
            body.append(f"c->r[{base_r}] = _ea + {total_bytes}u;")

    # ------------------------------------------------------------------
    # VFP Single / Double Loads & Stores (vldr / vstr)
    # ------------------------------------------------------------------
    elif iid in (_VLDR_ID, _VSTR_ID) and len(ops) == 2 and ops[1].type == A.ARM_OP_MEM:
        is_load = iid == _VLDR_ID
        reg_id = ops[0].reg
        mem = ops[1].mem
        base_r = _reg_idx(mem.base)
        base_e = _read_reg_expr(base_r, va, align4_pc=(base_r == 15))
        disp = mem.disp
        ea_e = f"(uint32_t)({base_e} + (uint32_t)(int32_t)({disp}))" if disp else base_e
        if reg_id in _DREG_MAP:
            dreg = _DREG_MAP[reg_id]
            if is_load:
                body.append(f"c->d[{dreg}] = janus_mem_r64(c->bus, {ea_e});")
            else:
                body.append(f"janus_mem_w64(c->bus, {ea_e}, c->d[{dreg}]);")
        elif reg_id in _SREG_MAP:
            sreg = _SREG_MAP[reg_id]
            dreg = sreg >> 1
            hi = (sreg & 1) * 32
            if is_load:
                clr = 0x00000000FFFFFFFF if hi else 0xFFFFFFFF00000000
                body.append(f"c->d[{dreg}] = (c->d[{dreg}] & 0x{clr:016x}ull) | ((uint64_t)janus_mem_r32(c->bus, {ea_e}) << {hi}u);")
            else:
                body.append(f"janus_mem_w32(c->bus, {ea_e}, (uint32_t)(c->d[{dreg}] >> {hi}u));")
        else:
            raise UnsupportedInstructionError(f"Unsupported VLDR/VSTR reg at 0x{va:08x}: {cs.mnemonic} {cs.op_str}")

    # ------------------------------------------------------------------
    # Coprocessor & System Registers (CP15 Thread ID / KPCR / Cycle Counter)
    # ------------------------------------------------------------------
    elif iid == A.ARM_INS_MRC:
        # Decode CP15 architectural register target from Thumb-2 MRC encoding or op_str
        rt = None
        for o in ops:
            if o.type == A.ARM_OP_REG and o.reg in REG_MAP:
                rt = REG_MAP[o.reg]
                break
        if rt is not None and rt != 15:
            op_s = cs.op_str.lower().replace(" ", "")
            if "p15" in op_s and "c13,c0,#2" in op_s:
                body.append(f"c->r[{rt}] = c->tpidrurw;")
            elif "p15" in op_s and "c13,c0,#3" in op_s:
                body.append(f"c->r[{rt}] = c->tpidruro;")
            elif "p15" in op_s and "c13,c0,#4" in op_s:
                body.append(f"c->r[{rt}] = c->tpidrprw;")
            elif "p15" in op_s and "c9,c13,#0" in op_s:
                body.append(f"c->r[{rt}] = (uint32_t)c->block_count;")
            else:
                body.append(f"c->r[{rt}] = c->cp15_misc;")
        else:
            body.append("(void)0;")

    elif iid == A.ARM_INS_MCR:
        rt = None
        for o in ops:
            if o.type == A.ARM_OP_REG and o.reg in REG_MAP:
                rt = REG_MAP[o.reg]
                break
        if rt is not None and rt != 15:
            op_s = cs.op_str.lower().replace(" ", "")
            if "p15" in op_s and "c13,c0,#2" in op_s:
                body.append(f"c->tpidrurw = c->r[{rt}];")
            elif "p15" in op_s and "c13,c0,#3" in op_s:
                body.append(f"c->tpidruro = c->r[{rt}];")
            elif "p15" in op_s and "c13,c0,#4" in op_s:
                body.append(f"c->tpidrprw = c->r[{rt}];")
            else:
                body.append(f"c->cp15_misc = c->r[{rt}];")
        else:
            body.append("(void)0;")

    elif iid == A.ARM_INS_MRS:
        rd = _reg_idx(ops[0].reg)
        body.append(f"c->r[{rd}] = c->nzcv;")

    elif iid == A.ARM_INS_MSR:
        src_r = None
        for o in ops:
            if o.type == A.ARM_OP_REG and o.reg in REG_MAP:
                src_r = REG_MAP[o.reg]
                break
        if src_r is not None:
            body.append(f"c->nzcv = c->r[{src_r}] & 0xF0000000u;")
        else:
            body.append("(void)0;")

    else:
        raise UnsupportedInstructionError(
            f"Unsupported ARM32 Thumb-2 instruction at 0x{va:08x}: "
            f"{cs.mnemonic} {cs.op_str} [{ins.raw.hex(' ')}] (id={iid})"
        )

    # Wrap in IT predicate when inside an IT block
    inner = " ".join(body)
    if ins.in_it:
        if is_branch:
            return [
                f"if (a32_cond(c, {ins.pred_cc})) {{ {inner} }}",
                _jump_expr(fall_va, leader_set, pfx),
            ], True
        return [f"if (a32_cond(c, {ins.pred_cc})) {{ {inner} }}"], False

    if len(body) > 1 or any(s.startswith("uint") for s in body):
        return [f"{{ {inner} }}"], is_branch
    return body, is_branch


def _c_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def lift_arm32_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
) -> LiftResult:
    """Lift a Windows RT ARM32 Thumb-2 (PE32, Machine=0x01C4) driver into portable C."""
    if drv.arch != "arm32":
        raise ValueError(f"lift_arm32_driver requires arm32 driver, got {drv.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "drv_" + pfx
    PFX = pfx.upper()

    md = _make_cs_thumb()
    sorted_leaders, blocks = _discover_cfg(drv, md, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)
    entry_va = drv.entry_va & ~1
    total_insns = sum(len(blocks[lva]) for lva in sorted_leaders)

    out: List[str] = []
    out.append("#define JANUS_NEED_ARM32_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("")
    out.append(f"/* JANUS-AOT Lifted Windows RT ARM32 Thumb-2 Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: 0x{drv.image_base:08x} | EntryVA: 0x{entry_va:08x} | "
        f"Blocks: {len(sorted_leaders)} | Insns: {total_insns} */"
    )
    out.append("")
    out.append(f"#define {PFX}_IMAGE_BASE   0x{drv.image_base:08x}u")
    out.append(f"#define {PFX}_IMAGE_SIZE   0x{len(drv.image):08x}u")
    out.append(f"#define {PFX}_ENTRY_VA     0x{entry_va:08x}u")
    out.append(f"#define {PFX}_IMPORT_COUNT {len(drv.imports)}u")
    out.append(f"#define {PFX}_BLOCK_COUNT  {len(sorted_leaders)}u")
    out.append("")

    # Embedded guest image bytes
    out.append(f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{")
    if drv.image:
        for i in range(0, len(drv.image), 16):
            chunk = drv.image[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    else:
        out.append("    0x00,")
    out.append("};")
    out.append("")

    # Import name table
    out.append(f"static const char *const {pfx}_imports[{max(1, len(drv.imports))}] = {{")
    if drv.imports:
        for ie in drv.imports:
            out.append(f'    "{_c_escape(ie.full_name)}",')
    else:
        out.append("    (const char *)0,")
    out.append("};")
    out.append("")

    # Forward declarations
    out.append(f"static JANUS_NOINLINE void {pfx}_dispatch_pc(janus_arm32_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_arm32_cpu_t *c, uint32_t target);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{lva:08x}(janus_arm32_cpu_t *c);")
    out.append("")

    # Basic block definitions
    unsupported: List[str] = []
    for lva in sorted_leaders:
        blk = blocks[lva]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{lva:08x}(janus_arm32_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            disasm = f"{ins.mnemonic} {ins.op_str}".strip()
            hb = ins.raw.hex(" ")
            out.append(f"    /* {ins.address:08x}: {hb} | {disasm} */")
            try:
                stmt_lines, term = _emit_insn_arm32(ins, leader_set, pfx)
                for line in stmt_lines:
                    out.append(f"    {line}")
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(f"    c->r[15] = 0x{ins.address:08x}u; c->halted = -1; return;")
                terminated = True
                break
        if not terminated and blk:
            fall_va = (blk[-1].address + blk[-1].size) & 0xFFFFFFFF
            out.append(f"    {_jump_expr(fall_va, leader_set, pfx)}")
        out.append("}")
        out.append("")

    # Fail-closed indirect / return / import dispatcher (1-arg for JANUS_MUSTTAIL compatibility)
    out.append(f"static JANUS_NOINLINE void {pfx}_dispatch_pc(janus_arm32_cpu_t *c) {{")
    out.append("    uint32_t target = c->r[15];")
    out.append("    if (target == JANUS_RET_SENTINEL || (target & ~1u) == JANUS_RET_SENTINEL) {")
    out.append("        c->r[15] = target;")
    out.append("        return;")
    out.append("    }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        uint32_t idx = target & 0x00FFFFFFu;")
    out.append(f'        const char *name = (idx < {PFX}_IMPORT_COUNT) ? {pfx}_imports[idx] : "";')
    out.append("        if (c->on_import) { c->on_import(c, idx, name); }")
    out.append("        if (c->halted) { return; }")
    out.append("        c->r[15] = c->r[14];")
    out.append(f"        JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
    out.append("    }")
    out.append("    uint32_t t = target & ~1u;")
    out.append("    switch (t) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:08x}u: JANUS_MUSTTAIL return {pfx}_bb_{lva:08x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->r[15] = target;")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_dispatch(janus_arm32_cpu_t *c, uint32_t target) {{")
    out.append("    c->r[15] = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_arm32_cpu_t *c, uint32_t entry_va) {{")
    out.append("    c->r[14] = JANUS_RET_SENTINEL;")
    out.append("    c->r[15] = entry_va & ~1u;")
    out.append("    c->halted = 0;")
    out.append(f"    {pfx}_dispatch(c, entry_va & ~1u);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="arm32",
        entry_va=entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    # Convenience aliases matching extended inspection expectations without altering LiftResult fields
    res.fmt = drv.fmt  # type: ignore[attr-defined]
    res.blocks_lifted = len(sorted_leaders)  # type: ignore[attr-defined]
    res.insns_lifted = total_insns  # type: ignore[attr-defined]
    res.unsupported_insns = unsupported  # type: ignore[attr-defined]
    res.unsupported_count = len(unsupported)  # type: ignore[attr-defined]
    res.image_base = drv.image_base  # type: ignore[attr-defined]
    res.image_size = len(drv.image)  # type: ignore[attr-defined]
    return res
