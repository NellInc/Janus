"""Clean-room Python Capstone Compatibility Shim for Pyodide + capstone-js (WASM).

Allows all 7 Capstone-backed JANUS-AOT lifters (`lift_x64.py`, `lift_x86.py`,
`lift_x86_16.py`, `lift_arm32.py`, `lift_mips.py`, `lift_mips_be.py`,
`lift_s390x.py`) to execute unmodified inside Pyodide WebAssembly using
`@alexaltea/capstone-js@5.0.9` for exact instruction byte decoding and a
deterministic canonical operand parser for `cs_insn.operands` / `detail`.

Together with the 25 pure-Python ISA lifters, this unlocks all 32 CPU ISAs live
in the browser with zero server dependency.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import re
import sys
import types
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Capstone Top-Level Architecture & Mode Constants (Capstone 5.x ABI)
# ---------------------------------------------------------------------------
CS_ARCH_ARM = 0
CS_ARCH_ARM64 = 1
CS_ARCH_MIPS = 2
CS_ARCH_X86 = 3
CS_ARCH_PPC = 4
CS_ARCH_SPARC = 5
CS_ARCH_SYSZ = 6

CS_MODE_LITTLE_ENDIAN = 0
CS_MODE_ARM = 0
CS_MODE_16 = 2
CS_MODE_32 = 4
CS_MODE_64 = 8
CS_MODE_THUMB = 16
CS_MODE_MIPS32 = 4
CS_MODE_MIPS64 = 8
CS_MODE_BIG_ENDIAN = 1 << 31

# ---------------------------------------------------------------------------
# x86 / x86-64 Constants
# ---------------------------------------------------------------------------
X86_CONSTS: Dict[str, int] = {
    "X86_OP_INVALID": 0, "X86_OP_REG": 1, "X86_OP_IMM": 2, "X86_OP_MEM": 3,
    "X86_REG_INVALID": 0,
    "X86_REG_AH": 1, "X86_REG_AL": 2, "X86_REG_AX": 3, "X86_REG_BH": 4,
    "X86_REG_BL": 5, "X86_REG_BP": 6, "X86_REG_BPL": 7, "X86_REG_BX": 8,
    "X86_REG_CH": 9, "X86_REG_CL": 10, "X86_REG_CS": 11, "X86_REG_CX": 12,
    "X86_REG_DH": 13, "X86_REG_DI": 14, "X86_REG_DIL": 15, "X86_REG_DL": 16,
    "X86_REG_DS": 17, "X86_REG_DX": 18, "X86_REG_EAX": 19, "X86_REG_EBP": 20,
    "X86_REG_EBX": 21, "X86_REG_ECX": 22, "X86_REG_EDI": 23, "X86_REG_EDX": 24,
    "X86_REG_ES": 28, "X86_REG_ESI": 29, "X86_REG_ESP": 30, "X86_REG_FS": 32,
    "X86_REG_GS": 33, "X86_REG_RAX": 35, "X86_REG_RBP": 36, "X86_REG_RBX": 37,
    "X86_REG_RCX": 38, "X86_REG_RDI": 39, "X86_REG_RDX": 40, "X86_REG_RIP": 41,
    "X86_REG_RSI": 43, "X86_REG_RSP": 44, "X86_REG_SI": 45, "X86_REG_SIL": 46,
    "X86_REG_SP": 47, "X86_REG_SPL": 48, "X86_REG_SS": 49,
    "X86_REG_CR0": 50, "X86_REG_CR2": 52, "X86_REG_CR3": 53, "X86_REG_CR4": 54,
    "X86_REG_R8": 106, "X86_REG_R9": 107, "X86_REG_R10": 108, "X86_REG_R11": 109,
    "X86_REG_R12": 110, "X86_REG_R13": 111, "X86_REG_R14": 112, "X86_REG_R15": 113,
    "X86_REG_R8B": 218, "X86_REG_R9B": 219, "X86_REG_R10B": 220, "X86_REG_R11B": 221,
    "X86_REG_R12B": 222, "X86_REG_R13B": 223, "X86_REG_R14B": 224, "X86_REG_R15B": 225,
    "X86_REG_R8D": 226, "X86_REG_R9D": 227, "X86_REG_R10D": 228, "X86_REG_R11D": 229,
    "X86_REG_R12D": 230, "X86_REG_R13D": 231, "X86_REG_R14D": 232, "X86_REG_R15D": 233,
    "X86_REG_R8W": 234, "X86_REG_R9W": 235, "X86_REG_R10W": 236, "X86_REG_R11W": 237,
    "X86_REG_R12W": 238, "X86_REG_R13W": 239, "X86_REG_R14W": 240, "X86_REG_R15W": 241,
}
# Add ST0..ST7 and XMM0..XMM15 / YMM0..YMM15 (exact Capstone 5.x IDs)
for _i in range(8):
    X86_CONSTS[f"X86_REG_ST{_i}"] = 114 + _i
for _i in range(16):
    X86_CONSTS[f"X86_REG_XMM{_i}"] = 122 + _i
    X86_CONSTS[f"X86_REG_YMM{_i}"] = 154 + _i

_X86_REG_BY_NAME: Dict[str, Tuple[int, int]] = {}
for _k, _v in X86_CONSTS.items():
    if _k.startswith("X86_REG_") and _k != "X86_REG_INVALID":
        _rn = _k[len("X86_REG_"):].lower()
        if _rn in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
                   "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                   "cr0", "cr2", "cr3", "cr4"):
            _sz = 8
        elif _rn.startswith("e") and len(_rn) == 3 and _rn != "es":
            _sz = 4
        elif _rn.endswith("d") and _rn.startswith("r") and len(_rn) >= 3:
            _sz = 4
        elif _rn in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "cs", "ds", "es", "fs", "gs", "ss"):
            _sz = 2
        elif _rn.endswith("w") and _rn.startswith("r"):
            _sz = 2
        elif _rn.startswith("xmm"):
            _sz = 16
        elif _rn.startswith("ymm"):
            _sz = 32
        elif _rn.startswith("st"):
            _sz = 10
        else:
            _sz = 1
        _X86_REG_BY_NAME[_rn] = (_v, _sz)
for _i in range(8):
    _X86_REG_BY_NAME[f"st({_i})"] = (X86_CONSTS[f"X86_REG_ST{_i}"], 10)
_X86_REG_BY_NAME["st"] = (X86_CONSTS["X86_REG_ST0"], 10)

# ---------------------------------------------------------------------------
# ARM32 / Thumb Constants
# ---------------------------------------------------------------------------
ARM_CONSTS: Dict[str, int] = {
    "ARM_OP_INVALID": 0, "ARM_OP_REG": 1, "ARM_OP_IMM": 2, "ARM_OP_MEM": 3,
    "ARM_CC_INVALID": 0, "ARM_CC_EQ": 1, "ARM_CC_NE": 2, "ARM_CC_HS": 3,
    "ARM_CC_LO": 4, "ARM_CC_MI": 5, "ARM_CC_PL": 6, "ARM_CC_VS": 7,
    "ARM_CC_VC": 8, "ARM_CC_HI": 9, "ARM_CC_LS": 10, "ARM_CC_GE": 11,
    "ARM_CC_LT": 12, "ARM_CC_GT": 13, "ARM_CC_LE": 14, "ARM_CC_AL": 15,
    "ARM_SFT_INVALID": 0, "ARM_SFT_ASR": 1, "ARM_SFT_LSL": 2, "ARM_SFT_LSR": 3,
    "ARM_SFT_ROR": 4, "ARM_SFT_RRX": 5, "ARM_SFT_ASR_REG": 6, "ARM_SFT_LSL_REG": 7,
    "ARM_SFT_LSR_REG": 8, "ARM_SFT_ROR_REG": 9,
    "ARM_REG_INVALID": 0, "ARM_REG_LR": 10, "ARM_REG_PC": 11, "ARM_REG_SP": 12,
    "ARM_REG_R0": 66, "ARM_REG_R1": 67, "ARM_REG_R2": 68, "ARM_REG_R3": 69,
    "ARM_REG_R4": 70, "ARM_REG_R5": 71, "ARM_REG_R6": 72, "ARM_REG_R7": 73,
    "ARM_REG_R8": 74, "ARM_REG_R9": 75, "ARM_REG_R10": 76, "ARM_REG_R11": 77,
    "ARM_REG_R12": 78, "ARM_REG_SB": 75, "ARM_REG_SL": 76, "ARM_REG_FP": 77,
    "ARM_REG_IP": 78,
    "ARM_INS_ADC": 1, "ARM_INS_ADD": 2, "ARM_INS_ADR": 4, "ARM_INS_AND": 9,
    "ARM_INS_ASR": 10, "ARM_INS_B": 11, "ARM_INS_BFC": 12, "ARM_INS_BFI": 13,
    "ARM_INS_BIC": 14, "ARM_INS_BKPT": 15, "ARM_INS_BL": 16, "ARM_INS_BLX": 17,
    "ARM_INS_BX": 19, "ARM_INS_CBNZ": 22, "ARM_INS_CBZ": 23, "ARM_INS_CLZ": 27,
    "ARM_INS_CMN": 28, "ARM_INS_CMP": 29, "ARM_INS_CPS": 30, "ARM_INS_DMB": 43,
    "ARM_INS_DSB": 44, "ARM_INS_EOR": 45, "ARM_INS_HINT": 63, "ARM_INS_ISB": 66,
    "ARM_INS_IT": 67, "ARM_INS_LDM": 79, "ARM_INS_LDMDA": 80, "ARM_INS_LDMDB": 81,
    "ARM_INS_LDMIB": 82, "ARM_INS_LDR": 83, "ARM_INS_LDRB": 84, "ARM_INS_LDRBT": 85,
    "ARM_INS_LDRD": 86, "ARM_INS_LDREX": 87, "ARM_INS_LDREXB": 88, "ARM_INS_LDREXH": 90,
    "ARM_INS_LDRH": 91, "ARM_INS_LDRHT": 92, "ARM_INS_LDRSB": 93, "ARM_INS_LDRSBT": 94,
    "ARM_INS_LDRSH": 95, "ARM_INS_LDRSHT": 96, "ARM_INS_LDRT": 97, "ARM_INS_LSL": 98,
    "ARM_INS_LSR": 99, "ARM_INS_MCR": 100, "ARM_INS_MLA": 104, "ARM_INS_MLS": 105,
    "ARM_INS_MOV": 106, "ARM_INS_MOVS": 107, "ARM_INS_MOVT": 108, "ARM_INS_MOVW": 109,
    "ARM_INS_MRC": 110, "ARM_INS_MRS": 114, "ARM_INS_MSR": 115, "ARM_INS_MUL": 116,
    "ARM_INS_MVN": 117, "ARM_INS_NOP": 119, "ARM_INS_ORN": 120, "ARM_INS_ORR": 121,
    "ARM_INS_PKHBT": 122, "ARM_INS_PKHTB": 123, "ARM_INS_PLD": 124, "ARM_INS_PLI": 126,
    "ARM_INS_POP": 127, "ARM_INS_PUSH": 128, "ARM_INS_RBIT": 139, "ARM_INS_REV": 140,
    "ARM_INS_REV16": 141, "ARM_INS_REVSH": 142, "ARM_INS_ROR": 147, "ARM_INS_RRX": 148,
    "ARM_INS_RSB": 149, "ARM_INS_SBC": 154, "ARM_INS_SBFX": 155, "ARM_INS_SDIV": 156,
    "ARM_INS_SEV": 160, "ARM_INS_SMLAL": 184, "ARM_INS_SMULL": 209, "ARM_INS_STM": 236,
    "ARM_INS_STMDA": 237, "ARM_INS_STMDB": 238, "ARM_INS_STMIB": 239, "ARM_INS_STR": 240,
    "ARM_INS_STRB": 241, "ARM_INS_STRBT": 242, "ARM_INS_STRD": 243, "ARM_INS_STREX": 244,
    "ARM_INS_STREXB": 245, "ARM_INS_STREXH": 247, "ARM_INS_STRH": 248, "ARM_INS_STRHT": 249,
    "ARM_INS_STRT": 250, "ARM_INS_SUB": 251, "ARM_INS_SVC": 254, "ARM_INS_SXTAB": 257,
    "ARM_INS_SXTAB16": 258, "ARM_INS_SXTAH": 259, "ARM_INS_SXTB": 260, "ARM_INS_SXTB16": 261,
    "ARM_INS_SXTH": 262, "ARM_INS_TBB": 263, "ARM_INS_TBH": 264, "ARM_INS_TEQ": 265,
    "ARM_INS_TST": 268, "ARM_INS_UBFX": 276, "ARM_INS_UDF": 277, "ARM_INS_UDIV": 278,
    "ARM_INS_UMLAL": 286, "ARM_INS_UMULL": 287, "ARM_INS_UXTAB": 301, "ARM_INS_UXTAB16": 302,
    "ARM_INS_UXTAH": 303, "ARM_INS_UXTB": 304, "ARM_INS_UXTB16": 305, "ARM_INS_UXTH": 306,
    "ARM_INS_WFE": 469, "ARM_INS_WFI": 470, "ARM_INS_YIELD": 471,
}
_ARM_REG_BY_NAME: Dict[str, int] = {
    "r0": 66, "r1": 67, "r2": 68, "r3": 69, "r4": 70, "r5": 71, "r6": 72, "r7": 73,
    "r8": 74, "r9": 75, "r10": 76, "r11": 77, "r12": 78, "r13": 12, "r14": 10, "r15": 11,
    "sb": 75, "sl": 76, "fp": 77, "ip": 78, "sp": 12, "lr": 10, "pc": 11,
}
_ARM_CC_BY_SUFFIX: Dict[str, int] = {
    "eq": 1, "ne": 2, "hs": 3, "cs": 3, "lo": 4, "cc": 4, "mi": 5, "pl": 6,
    "vs": 7, "vc": 8, "hi": 9, "ls": 10, "ge": 11, "lt": 12, "gt": 13, "le": 14, "al": 15,
}
_ARM_INS_BY_BASE: Dict[str, int] = {
    k[len("ARM_INS_"):].lower(): v for k, v in ARM_CONSTS.items() if k.startswith("ARM_INS_")
}

# ---------------------------------------------------------------------------
# MIPS Constants
# ---------------------------------------------------------------------------
MIPS_CONSTS: Dict[str, int] = {
    "MIPS_OP_INVALID": 0, "MIPS_OP_REG": 1, "MIPS_OP_IMM": 2, "MIPS_OP_MEM": 3,
    "MIPS_REG_INVALID": 0,
    "MIPS_REG_ZERO": 2, "MIPS_REG_AT": 3, "MIPS_REG_V0": 4, "MIPS_REG_V1": 5,
    "MIPS_REG_A0": 6, "MIPS_REG_A1": 7, "MIPS_REG_A2": 8, "MIPS_REG_A3": 9,
    "MIPS_REG_T0": 10, "MIPS_REG_T1": 11, "MIPS_REG_T2": 12, "MIPS_REG_T3": 13,
    "MIPS_REG_T4": 14, "MIPS_REG_T5": 15, "MIPS_REG_T6": 16, "MIPS_REG_T7": 17,
    "MIPS_REG_S0": 18, "MIPS_REG_S1": 19, "MIPS_REG_S2": 20, "MIPS_REG_S3": 21,
    "MIPS_REG_S4": 22, "MIPS_REG_S5": 23, "MIPS_REG_S6": 24, "MIPS_REG_S7": 25,
    "MIPS_REG_T8": 26, "MIPS_REG_T9": 27, "MIPS_REG_K0": 28, "MIPS_REG_K1": 29,
    "MIPS_REG_GP": 30, "MIPS_REG_SP": 31, "MIPS_REG_FP": 32, "MIPS_REG_RA": 33,
}
_MIPS_REG_BY_NAME: Dict[str, int] = {
    k[len("MIPS_REG_"):].lower(): v
    for k, v in MIPS_CONSTS.items()
    if k.startswith("MIPS_REG_") and k != "MIPS_REG_INVALID"
}
for _i in range(32):
    _MIPS_REG_BY_NAME[str(_i)] = 2 + _i
_MIPS_REG_BY_NAME["s8"] = MIPS_CONSTS["MIPS_REG_FP"]

# ---------------------------------------------------------------------------
# s390x (SystemZ) Constants
# ---------------------------------------------------------------------------
SYSZ_CONSTS: Dict[str, int] = {
    "SYSZ_OP_INVALID": 0, "SYSZ_OP_REG": 1, "SYSZ_OP_IMM": 2, "SYSZ_OP_MEM": 3,
    "SYSZ_REG_INVALID": 0,
    "SYSZ_REG_A0": 35, "SYSZ_REG_C0": 51,
}
for _i in range(16):
    SYSZ_CONSTS[f"SYSZ_REG_{_i}"] = 1 + _i
    SYSZ_CONSTS[f"SYSZ_REG_F{_i}"] = 19 + _i
    SYSZ_CONSTS[f"SYSZ_REG_A{_i}"] = 35 + _i
    SYSZ_CONSTS[f"SYSZ_REG_C{_i}"] = 51 + _i

_SYSZ_REG_BY_NAME: Dict[str, int] = {}
for _i in range(16):
    _SYSZ_REG_BY_NAME[f"r{_i}"] = 1 + _i
    _SYSZ_REG_BY_NAME[f"f{_i}"] = 19 + _i
    _SYSZ_REG_BY_NAME[f"a{_i}"] = 35 + _i
    _SYSZ_REG_BY_NAME[f"c{_i}"] = 51 + _i


# ---------------------------------------------------------------------------
# Lightweight Operand / Mem / Shift / Insn Data Objects
# ---------------------------------------------------------------------------
class _MemOp:
    __slots__ = ("segment", "base", "index", "scale", "disp", "lshift")

    def __init__(self, segment: int = 0, base: int = 0, index: int = 0,
                 scale: int = 1, disp: int = 0, lshift: int = 0):
        self.segment = segment
        self.base = base
        self.index = index
        self.scale = scale
        self.disp = disp
        self.lshift = lshift


class _ShiftOp:
    __slots__ = ("type", "value")

    def __init__(self, stype: int = 0, value: int = 0):
        self.type = stype
        self.value = value


class _Operand:
    __slots__ = ("type", "reg", "imm", "mem", "size", "shift", "subtracted")

    def __init__(self, otype: int = 0, reg: int = 0, imm: int = 0,
                 mem: Optional[_MemOp] = None, size: int = 0,
                 shift: Optional[_ShiftOp] = None, subtracted: bool = False):
        self.type = otype
        self.reg = reg
        self.imm = imm
        self.mem = mem if mem is not None else _MemOp()
        self.size = size
        self.shift = shift if shift is not None else _ShiftOp()
        self.subtracted = subtracted


class _CsInsn:
    __slots__ = (
        "id", "address", "size", "bytes", "mnemonic", "op_str",
        "operands", "prefix", "cc", "update_flags", "writeback",
    )

    def __init__(self, ins_id: int, address: int, size: int, raw: bytes,
                 mnemonic: str, op_str: str, operands: List[_Operand],
                 prefix: Tuple[int, int, int, int] = (0, 0, 0, 0),
                 cc: int = 15, update_flags: bool = False, writeback: bool = False):
        self.id = ins_id
        self.address = address
        self.size = size
        self.bytes = bytearray(raw)
        self.mnemonic = mnemonic
        self.op_str = op_str
        self.operands = operands
        self.prefix = list(prefix)
        self.cc = cc
        self.update_flags = update_flags
        self.writeback = writeback


# ---------------------------------------------------------------------------
# Canonical Capstone Operand Parsers
# ---------------------------------------------------------------------------
def _split_top_level(s: str) -> List[str]:
    out: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in s:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                out.append(tok)
            cur = []
        else:
            cur.append(ch)
    tok = "".join(cur).strip()
    if tok:
        out.append(tok)
    return out


def _parse_int(tok: str) -> Optional[int]:
    t = tok.strip()
    if t.startswith("#"):
        t = t[1:].strip()
    if not t:
        return None
    try:
        return int(t, 0)
    except ValueError:
        return None


_X86_SIZE_MAP = {
    "byte": 1, "word": 2, "dword": 4, "qword": 8,
    "tbyte": 10, "xword": 10, "xmmword": 16, "ymmword": 32, "fword": 6,
}


def _parse_x86_operands(op_str: str, default_size: int) -> List[_Operand]:
    if not op_str.strip():
        return []
    ops: List[_Operand] = []
    for raw_tok in _split_top_level(op_str):
        tok = raw_tok.strip().lower()
        # Register?
        if tok in _X86_REG_BY_NAME:
            rid, rsz = _X86_REG_BY_NAME[tok]
            ops.append(_Operand(otype=1, reg=rid, size=rsz))
            continue
        # Memory operand (`[size ptr] [seg:] [expr]`)?
        if "[" in tok and "]" in tok:
            sz = default_size
            seg = 0
            before, rest = tok.split("[", 1)
            inside = rest.rsplit("]", 1)[0].strip()
            before = before.strip()
            # Extract size prefix (`byte ptr`, `qword ptr`, ...)
            m_sz = re.match(r"^([a-z]+)\s+ptr\s*(.*)$", before)
            if m_sz:
                sz = _X86_SIZE_MAP.get(m_sz.group(1), sz)
                before = m_sz.group(2).strip()
            # Extract segment override (`fs:`, `gs:`, `cs:`, ...)
            if before.endswith(":"):
                seg_name = before[:-1].strip()
                if seg_name in _X86_REG_BY_NAME:
                    seg = _X86_REG_BY_NAME[seg_name][0]
            # Parse additive/subtractive terms inside [...]
            base = 0
            index = 0
            scale = 1
            disp = 0
            expr = inside.replace(" ", "")
            # Split into signed terms
            terms = re.findall(r"[+-]?[^+-]+", expr)
            for term in terms:
                sign = 1
                if term.startswith("-"):
                    sign = -1
                    term = term[1:]
                elif term.startswith("+"):
                    term = term[1:]
                if "*" in term:
                    a, b = term.split("*", 1)
                    if a in _X86_REG_BY_NAME:
                        index = _X86_REG_BY_NAME[a][0]
                        scale = int(b, 0)
                    elif b in _X86_REG_BY_NAME:
                        index = _X86_REG_BY_NAME[b][0]
                        scale = int(a, 0)
                elif term in _X86_REG_BY_NAME:
                    rid = _X86_REG_BY_NAME[term][0]
                    if base == 0:
                        base = rid
                    else:
                        index = rid
                        scale = 1
                else:
                    v = _parse_int(term)
                    if v is not None:
                        disp += sign * v
            ops.append(_Operand(otype=3, mem=_MemOp(segment=seg, base=base, index=index, scale=scale, disp=disp), size=sz))
            continue
        # Far pointer `seg:off` (x86-16)
        if ":" in tok:
            p0, p1 = tok.split(":", 1)
            v0, v1 = _parse_int(p0), _parse_int(p1)
            if v0 is not None and v1 is not None:
                ops.append(_Operand(otype=2, imm=v0, size=2))
                ops.append(_Operand(otype=2, imm=v1, size=2))
                continue
        # Immediate (sign-extend 64-bit hex like 0xfffffffffffffff0 to match Capstone signed int64)
        iv = _parse_int(tok)
        if iv is not None:
            if iv >= (1 << 63):
                iv -= (1 << 64)
            ops.append(_Operand(otype=2, imm=iv, size=default_size))
            continue
        ops.append(_Operand(otype=0))
    return ops


def _extract_x86_prefixes(raw: bytes) -> Tuple[int, int, int, int]:
    p0 = p1 = p2 = p3 = 0
    for b in raw[:4]:
        if b in (0xF0, 0xF2, 0xF3):
            p0 = b
        elif b in (0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
            p1 = b
        elif b == 0x66:
            p2 = b
        elif b == 0x67:
            p3 = b
        else:
            break
    return (p0, p1, p2, p3)


def _parse_arm_insn(mnemonic: str, op_str: str) -> Tuple[int, int, bool, bool, List[_Operand]]:
    mn = mnemonic.lower()
    if "." in mn:
        mn = mn.split(".", 1)[0]
    cc = ARM_CONSTS["ARM_CC_AL"]
    update_flags = False
    base_mn = mn
    # Check condition code suffix (skip mnemonics that inherently end in 2-letter cc)
    if base_mn not in _ARM_INS_BY_BASE and len(base_mn) > 2:
        suf = base_mn[-2:]
        if suf in _ARM_CC_BY_SUFFIX:
            cand = base_mn[:-2]
            if cand in _ARM_INS_BY_BASE or (cand.endswith("s") and cand[:-1] in _ARM_INS_BY_BASE):
                cc = _ARM_CC_BY_SUFFIX[suf]
                base_mn = cand
    _arm_aliases = {
        "subw": "sub", "addw": "add", "ldmia": "ldm", "ldmfd": "ldm",
        "stmia": "stm", "stmea": "stm", "stmfd": "stmdb", "ldmfa": "ldmda",
        "stmfa": "stmib", "ldmea": "ldmdb", "stmed": "stmda", "ldmed": "ldmib",
        "adr": "adr", "movw": "movw", "movt": "movt",
    }
    base_mn = _arm_aliases.get(base_mn, base_mn)
    if base_mn not in _ARM_INS_BY_BASE and base_mn.endswith("s") and base_mn[:-1] in _ARM_INS_BY_BASE:
        update_flags = True
        base_mn = base_mn[:-1]
    elif base_mn == "movs":
        update_flags = True
        base_mn = "mov"
    if re.match(r"^it[te]{0,3}$", base_mn):
        ins_id = ARM_CONSTS["ARM_INS_IT"]
    else:
        ins_id = _ARM_INS_BY_BASE.get(base_mn, 0)

    writeback = "!" in op_str
    ops: List[_Operand] = []
    shift_map = {
        "asr": 1, "lsl": 2, "lsr": 3, "ror": 4, "rrx": 5,
    }
    for raw_tok in _split_top_level(op_str):
        tok = raw_tok.strip().lower()
        # Register list `{r0, r1, lr}`
        if tok.startswith("{") and tok.endswith("}"):
            for item in tok[1:-1].split(","):
                it = item.strip()
                if "-" in it:
                    a, b = [x.strip() for x in it.split("-", 1)]
                    if a in _ARM_REG_BY_NAME and b in _ARM_REG_BY_NAME:
                        ra, rb = _ARM_REG_BY_NAME[a], _ARM_REG_BY_NAME[b]
                        for r in range(min(ra, rb), max(ra, rb) + 1):
                            ops.append(_Operand(otype=1, reg=r, size=4))
                elif it in _ARM_REG_BY_NAME:
                    ops.append(_Operand(otype=1, reg=_ARM_REG_BY_NAME[it], size=4))
            continue
        clean = tok.rstrip("!").strip()
        if clean in _ARM_REG_BY_NAME:
            ops.append(_Operand(otype=1, reg=_ARM_REG_BY_NAME[clean], size=4))
            continue
        # Shift modifier attached to previous operand (`lsl #2` or `asr r3` or `rrx`)
        parts = clean.split()
        if parts and parts[0] in shift_map and ops:
            st = shift_map[parts[0]]
            if st == 5:
                ops[-1].shift = _ShiftOp(5, 0)
            elif len(parts) >= 2:
                if parts[1] in _ARM_REG_BY_NAME:
                    ops[-1].shift = _ShiftOp(st + 5, _ARM_REG_BY_NAME[parts[1]])
                else:
                    sv = _parse_int(parts[1]) or 0
                    ops[-1].shift = _ShiftOp(st, sv)
            continue
        # Memory `[base, #disp]` or `[base, idx, lsl #n]`
        if clean.startswith("[") and clean.endswith("]"):
            inner = _split_top_level(clean[1:-1])
            base = 0
            index = 0
            disp = 0
            lshift = 0
            subtracted = False
            if inner and inner[0].strip() in _ARM_REG_BY_NAME:
                base = _ARM_REG_BY_NAME[inner[0].strip()]
            if len(inner) >= 2:
                t1 = inner[1].strip()
                if t1.startswith("-"):
                    subtracted = True
                    t1_pos = t1[1:].strip()
                else:
                    t1_pos = t1
                if t1_pos in _ARM_REG_BY_NAME:
                    index = _ARM_REG_BY_NAME[t1_pos]
                else:
                    disp = _parse_int(t1) or 0
            if len(inner) >= 3:
                sp = inner[2].strip().split()
                if len(sp) >= 2 and sp[0] == "lsl":
                    lshift = _parse_int(sp[1]) or 0
            ops.append(_Operand(otype=3, mem=_MemOp(base=base, index=index, scale=1, disp=disp, lshift=lshift),
                                size=4, subtracted=subtracted))
            continue
        iv = _parse_int(clean)
        if iv is not None:
            ops.append(_Operand(otype=2, imm=iv, size=4))
            continue
        ops.append(_Operand(otype=0))
    return ins_id, cc, update_flags, writeback, ops


def _parse_mips_operands(op_str: str) -> List[_Operand]:
    if not op_str.strip():
        return []
    ops: List[_Operand] = []
    for raw_tok in _split_top_level(op_str):
        tok = raw_tok.strip().lower()
        if tok.startswith("$") and tok[1:] in _MIPS_REG_BY_NAME:
            ops.append(_Operand(otype=1, reg=_MIPS_REG_BY_NAME[tok[1:]], size=8))
            continue
        m_mem = re.match(r"^([+-]?(?:0x[0-9a-f]+|\d+))?\(\$([a-z0-9]+)\)$", tok)
        if m_mem:
            disp = _parse_int(m_mem.group(1)) if m_mem.group(1) else 0
            base = _MIPS_REG_BY_NAME.get(m_mem.group(2), 0)
            ops.append(_Operand(otype=3, mem=_MemOp(base=base, disp=disp or 0), size=8))
            continue
        iv = _parse_int(tok)
        if iv is not None:
            ops.append(_Operand(otype=2, imm=iv, size=8))
            continue
        ops.append(_Operand(otype=0))
    return ops


def _parse_sysz_operands(op_str: str) -> List[_Operand]:
    if not op_str.strip():
        return []
    ops: List[_Operand] = []
    for raw_tok in _split_top_level(op_str):
        tok = raw_tok.strip().lower()
        if tok.startswith("%") and tok[1:] in _SYSZ_REG_BY_NAME:
            ops.append(_Operand(otype=1, reg=_SYSZ_REG_BY_NAME[tok[1:]], size=8))
            continue
        # Memory `disp(%index, %base)` or `disp(%base)` or `disp(len, %base)`
        m_mem = re.match(r"^([+-]?(?:0x[0-9a-f]+|\d+))?\(([^)]+)\)$", tok)
        if m_mem:
            disp = _parse_int(m_mem.group(1)) if m_mem.group(1) else 0
            inner = [x.strip() for x in m_mem.group(2).split(",")]
            base = 0
            index = 0
            if len(inner) == 1:
                if inner[0].startswith("%"):
                    base = _SYSZ_REG_BY_NAME.get(inner[0][1:], 0)
            elif len(inner) >= 2:
                if inner[0].startswith("%"):
                    index = _SYSZ_REG_BY_NAME.get(inner[0][1:], 0)
                if inner[1].startswith("%"):
                    base = _SYSZ_REG_BY_NAME.get(inner[1][1:], 0)
            ops.append(_Operand(otype=3, mem=_MemOp(base=base, index=index, disp=disp or 0), size=8))
            continue
        iv = _parse_int(tok)
        if iv is not None:
            ops.append(_Operand(otype=2, imm=iv, size=8))
            continue
        ops.append(_Operand(otype=0))
    return ops


# ---------------------------------------------------------------------------
# Capstone Cs Class Backed by Pluggable Disassembly Callback
# ---------------------------------------------------------------------------
_DISASM_CALLBACK: Optional[Callable[[int, int, bytes, int, int], List[Dict[str, Any]]]] = None


class BrowserCs:
    def __init__(self, arch: int, mode: int):
        self.arch = int(arch)
        self.mode = int(mode)
        self.detail = False

    def disasm(self, code: bytes, offset: int, count: int = 0) -> Iterable[_CsInsn]:
        if _DISASM_CALLBACK is None:
            raise RuntimeError("Browser Capstone WASM backend is not initialized")
        raw_insns = _DISASM_CALLBACK(self.arch, self.mode, bytes(code), int(offset), int(count))
        out: List[_CsInsn] = []
        for item in raw_insns:
            addr = int(item["address"])
            sz = int(item["size"])
            mn = str(item["mnemonic"])
            op_str = str(item["op_str"])
            raw = bytes(item["bytes"])
            ins_id = int(item.get("id", 0))
            prefix = (0, 0, 0, 0)
            cc = ARM_CONSTS["ARM_CC_AL"]
            update_flags = False
            writeback = False
            if self.arch == CS_ARCH_X86:
                def_sz = 8 if (self.mode & CS_MODE_64) else (4 if (self.mode & CS_MODE_32) else 2)
                ops = _parse_x86_operands(op_str, def_sz)
                prefix = _extract_x86_prefixes(raw)
            elif self.arch == CS_ARCH_ARM:
                ins_id, cc, update_flags, writeback, ops = _parse_arm_insn(mn, op_str)
            elif self.arch == CS_ARCH_MIPS:
                ops = _parse_mips_operands(op_str)
            elif self.arch == CS_ARCH_SYSZ:
                ops = _parse_sysz_operands(op_str)
            else:
                ops = []
            out.append(_CsInsn(
                ins_id=ins_id, address=addr, size=sz, raw=raw,
                mnemonic=mn, op_str=op_str, operands=ops,
                prefix=prefix, cc=cc, update_flags=update_flags, writeback=writeback,
            ))
        return iter(out)


def install_browser_capstone(
    disasm_callback: Callable[[int, int, bytes, int, int], List[Dict[str, Any]]],
    *,
    force: bool = False,
) -> None:
    """Register `capstone` and its arch sub-modules in `sys.modules`."""
    global _DISASM_CALLBACK
    _DISASM_CALLBACK = disasm_callback
    if not force and "capstone" in sys.modules:
        return

    cs_mod = types.ModuleType("capstone")
    cs_mod.Cs = BrowserCs  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_ARM = CS_ARCH_ARM  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_ARM64 = CS_ARCH_ARM64  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_MIPS = CS_ARCH_MIPS  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_X86 = CS_ARCH_X86  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_PPC = CS_ARCH_PPC  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_SPARC = CS_ARCH_SPARC  # type: ignore[attr-defined]
    cs_mod.CS_ARCH_SYSZ = CS_ARCH_SYSZ  # type: ignore[attr-defined]
    cs_mod.CS_MODE_LITTLE_ENDIAN = CS_MODE_LITTLE_ENDIAN  # type: ignore[attr-defined]
    cs_mod.CS_MODE_ARM = CS_MODE_ARM  # type: ignore[attr-defined]
    cs_mod.CS_MODE_16 = CS_MODE_16  # type: ignore[attr-defined]
    cs_mod.CS_MODE_32 = CS_MODE_32  # type: ignore[attr-defined]
    cs_mod.CS_MODE_64 = CS_MODE_64  # type: ignore[attr-defined]
    cs_mod.CS_MODE_THUMB = CS_MODE_THUMB  # type: ignore[attr-defined]
    cs_mod.CS_MODE_MIPS32 = CS_MODE_MIPS32  # type: ignore[attr-defined]
    cs_mod.CS_MODE_MIPS64 = CS_MODE_MIPS64  # type: ignore[attr-defined]
    cs_mod.CS_MODE_BIG_ENDIAN = CS_MODE_BIG_ENDIAN  # type: ignore[attr-defined]

    def _make_sub(name: str, consts: Dict[str, int]) -> types.ModuleType:
        m = types.ModuleType(name)
        for k, v in consts.items():
            setattr(m, k, v)
        return m

    x86_m = _make_sub("capstone.x86", X86_CONSTS)
    x86_c = _make_sub("capstone.x86_const", X86_CONSTS)
    arm_m = _make_sub("capstone.arm", ARM_CONSTS)
    arm_c = _make_sub("capstone.arm_const", ARM_CONSTS)
    mips_m = _make_sub("capstone.mips", MIPS_CONSTS)
    mips_c = _make_sub("capstone.mips_const", MIPS_CONSTS)
    sysz_m = _make_sub("capstone.sysz", SYSZ_CONSTS)
    sysz_c = _make_sub("capstone.sysz_const", SYSZ_CONSTS)

    cs_mod.x86 = x86_m  # type: ignore[attr-defined]
    cs_mod.x86_const = x86_c  # type: ignore[attr-defined]
    cs_mod.arm = arm_m  # type: ignore[attr-defined]
    cs_mod.arm_const = arm_c  # type: ignore[attr-defined]
    cs_mod.mips = mips_m  # type: ignore[attr-defined]
    cs_mod.mips_const = mips_c  # type: ignore[attr-defined]
    cs_mod.sysz = sysz_m  # type: ignore[attr-defined]
    cs_mod.sysz_const = sysz_c  # type: ignore[attr-defined]

    sys.modules["capstone"] = cs_mod
    sys.modules["capstone.x86"] = x86_m
    sys.modules["capstone.x86_const"] = x86_c
    sys.modules["capstone.arm"] = arm_m
    sys.modules["capstone.arm_const"] = arm_c
    sys.modules["capstone.mips"] = mips_m
    sys.modules["capstone.mips_const"] = mips_c
    sys.modules["capstone.sysz"] = sysz_m
    sys.modules["capstone.sysz_const"] = sysz_c
