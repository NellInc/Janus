"""JANUS-AOT v2.0.0 Direct LLVM-IR Backend (`--backend llvm-ir`).

Emits typed LLVM IR (`.ll`, opaque pointers compatible with LLVM 18-23) directly from
decoded guest x86-64 machine code without passing through a C frontend:
  1. `noalias` memory arenas (`ptr noalias nocapture %cpu, ptr noalias nocapture %mem, ptr noalias nocapture %harden`)
     so LLVM BasicAA/GlobalsAA proves guest RAM, register file, and harden state never alias.
  2. `musttail call fastcc` block-to-block and dispatcher edges for O(1) stack space.
  3. Native LLVM vector IR (`<4 x i32>`, `<2 x i64>`, `<4 x float>`, `<2 x double>`) for
     128-bit SSE2 vector instructions (`paddd`/`psubd`/`pmulld`/`pxor`/`pand`/`por`/`pandn`/
     `paddq`/`addps`/`subps`/`mulps`/`addpd`/`mulpd`/`movdqu`/`movups`).
  4. Universal `--harden` containment lowered directly in LLVM IR:
       - Stack canary verification (`-11`)
       - Bounds-checked guest memory loads/stores (`-12`)
       - Forward-edge CFI switch allowlist (`-13`)
       - Bounded loop step-budget tripwire (`-15`)

Clean-room Apache-2.0 implementation; zero em/en dashes.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import capstone as cs
    from capstone import x86 as X
except ImportError:  # pragma: no cover - Pyodide pure-Python mode
    cs = None  # type: ignore[assignment]
    X = None  # type: ignore[assignment]

from .formats import IMAGE_SCN_MEM_EXECUTE, LoadedDriver
try:
    from .lift_x64 import XMM_REG_MAP
except ImportError:  # pragma: no cover
    XMM_REG_MAP = {}

LLVM_IR_SUPPORTED_ARCHS: Tuple[str, ...] = ("x86_64", "arm64", "riscv64")


def _is_exec_section(sec) -> bool:
    return bool(getattr(sec, "characteristics", 0) & IMAGE_SCN_MEM_EXECUTE) or getattr(sec, "name", "") in (".text", "CODE")


def _va_to_offset(driver: LoadedDriver, va: int) -> Optional[int]:
    off = va - driver.image_base
    if 0 <= off < len(driver.image):
        return off
    return None


# CPU struct layout (%struct.JanusLlCpu):
#   field 0: [16 x i64] gpr   (byte offset 0..127)
#   field 1: [16 x <2 x i64>] xmm (byte offset 128..383)
#   field 2: i64 rip          (byte offset 384)
#   field 3: i64 flags_a      (lazy LHS / result, offset 392)
#   field 4: i64 flags_b      (lazy RHS, offset 400)
#   field 5: i64 cf           (carry flag 0/1, offset 408)
#   field 6: i64 zf           (zero flag 0/1, offset 416)
#   field 7: i64 sf           (sign flag 0/1, offset 424)
#   field 8: i64 of           (overflow flag 0/1, offset 432)
#   field 9: i64 halted       (offset 440)
#
# Memory arena struct (%struct.JanusLlMem):
#   field 0: ptr base         (host RAM pointer)
#   field 1: i64 base_va      (guest RAM base VA)
#   field 2: i64 size         (guest RAM byte size)
#   field 3: ptr ro_base      (guest image/rodata host pointer)
#   field 4: i64 ro_va        (guest image base VA)
#   field 5: i64 ro_size      (guest image byte size)
#
# Harden state struct (%struct.JanusLlHarden):
#   field 0: i64 steps
#   field 1: i64 max_blocks
#   field 2: i64 canary_head
#   field 3: i64 canary_tail
#   field 4: i32 last_error
#   field 5: i32 pad

CANARY_HEAD = 0x5A5AA5A5C33C3CC3
CANARY_TAIL = 0xA5A55A5A3CC3C33C
RET_SENTINEL = 0xDEADBEEFCAFEBABE

# Map Capstone x86 register IDs -> (gpr_index, width_bits, is_hi8)
_REG_INFO: Dict[int, Tuple[int, int, bool]] = {} if X is None else {
    X.X86_REG_RAX: (0, 64, False), X.X86_REG_EAX: (0, 32, False), X.X86_REG_AX: (0, 16, False), X.X86_REG_AL: (0, 8, False), X.X86_REG_AH: (0, 8, True),
    X.X86_REG_RCX: (1, 64, False), X.X86_REG_ECX: (1, 32, False), X.X86_REG_CX: (1, 16, False), X.X86_REG_CL: (1, 8, False), X.X86_REG_CH: (1, 8, True),
    X.X86_REG_RDX: (2, 64, False), X.X86_REG_EDX: (2, 32, False), X.X86_REG_DX: (2, 16, False), X.X86_REG_DL: (2, 8, False), X.X86_REG_DH: (2, 8, True),
    X.X86_REG_RBX: (3, 64, False), X.X86_REG_EBX: (3, 32, False), X.X86_REG_BX: (3, 16, False), X.X86_REG_BL: (3, 8, False), X.X86_REG_BH: (3, 8, True),
    X.X86_REG_RSP: (4, 64, False), X.X86_REG_ESP: (4, 32, False), X.X86_REG_SP: (4, 16, False), X.X86_REG_SPL: (4, 8, False),
    X.X86_REG_RBP: (5, 64, False), X.X86_REG_EBP: (5, 32, False), X.X86_REG_BP: (5, 16, False), X.X86_REG_BPL: (5, 8, False),
    X.X86_REG_RSI: (6, 64, False), X.X86_REG_ESI: (6, 32, False), X.X86_REG_SI: (6, 16, False), X.X86_REG_SIL: (6, 8, False),
    X.X86_REG_RDI: (7, 64, False), X.X86_REG_EDI: (7, 32, False), X.X86_REG_DI: (7, 16, False), X.X86_REG_DIL: (7, 8, False),
    X.X86_REG_R8:  (8, 64, False), X.X86_REG_R8D: (8, 32, False), X.X86_REG_R8W: (8, 16, False), X.X86_REG_R8B: (8, 8, False),
    X.X86_REG_R9:  (9, 64, False), X.X86_REG_R9D: (9, 32, False), X.X86_REG_R9W: (9, 16, False), X.X86_REG_R9B: (9, 8, False),
    X.X86_REG_R10: (10, 64, False), X.X86_REG_R10D: (10, 32, False), X.X86_REG_R10W: (10, 16, False), X.X86_REG_R10B: (10, 8, False),
    X.X86_REG_R11: (11, 64, False), X.X86_REG_R11D: (11, 32, False), X.X86_REG_R11W: (11, 16, False), X.X86_REG_R11B: (11, 8, False),
    X.X86_REG_R12: (12, 64, False), X.X86_REG_R12D: (12, 32, False), X.X86_REG_R12W: (12, 16, False), X.X86_REG_R12B: (12, 8, False),
    X.X86_REG_R13: (13, 64, False), X.X86_REG_R13D: (13, 32, False), X.X86_REG_R13W: (13, 16, False), X.X86_REG_R13B: (13, 8, False),
    X.X86_REG_R14: (14, 64, False), X.X86_REG_R14D: (14, 32, False), X.X86_REG_R14W: (14, 16, False), X.X86_REG_R14B: (14, 8, False),
    X.X86_REG_R15: (15, 64, False), X.X86_REG_R15D: (15, 32, False), X.X86_REG_R15W: (15, 16, False), X.X86_REG_R15B: (15, 8, False),
}

_COND_JCC = {
    "je": "e", "jz": "e", "jne": "ne", "jnz": "ne",
    "jb": "b", "jc": "b", "jnae": "b", "jae": "ae", "jnb": "ae", "jnc": "ae",
    "jbe": "be", "jna": "be", "ja": "a", "jnbe": "a",
    "jl": "l", "jnge": "l", "jge": "ge", "jnl": "ge",
    "jle": "le", "jng": "le", "jg": "g", "jnle": "g",
    "js": "s", "jns": "ns", "jo": "o", "jno": "no",
}


@dataclass
class LlvmIrLiftResult:
    prefix: str
    arch: str
    entry_va: int
    insn_count: int
    block_count: int
    vector_ops_emitted: int
    harden: bool
    ir_source: str
    cfi_targets: Tuple[int, ...]
    input_sha256: str


def find_llvm_tool(name: str) -> Optional[str]:
    for cand in (f"/opt/homebrew/opt/llvm/bin/{name}", f"/opt/homebrew/opt/lld/bin/{name}", name):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _decode_x64_cfg(driver: LoadedDriver) -> Tuple[Dict[int, cs.CsInsn], List[int], Dict[int, List[cs.CsInsn]]]:
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    exec_ranges: List[Tuple[int, int]] = []
    for sec in driver.sections:
        if _is_exec_section(sec):
            lo = driver.image_base + sec.vaddr if sec.vaddr < driver.image_base else sec.vaddr
            hi = lo + max(sec.vsize, sec.raw_size)
            exec_ranges.append((lo, hi))
    if not exec_ranges:
        exec_ranges.append((driver.image_base, driver.image_base + len(driver.image)))

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    insns: Dict[int, cs.CsInsn] = {}
    leaders: Set[int] = {driver.entry_va}
    work: List[int] = [driver.entry_va]
    visited: Set[int] = set()

    while work:
        cur = work.pop()
        if cur in visited or not in_exec(cur):
            continue
        while cur not in visited and in_exec(cur):
            visited.add(cur)
            off = _va_to_offset(driver, cur)
            if off is None or off >= len(driver.image):
                break
            chunk = bytes(driver.image[off : min(len(driver.image), off + 15)])
            decoded = list(md.disasm(chunk, cur, count=1))
            if not decoded:
                break
            ins = decoded[0]
            insns[cur] = ins
            mn = ins.mnemonic.lower()
            nxt = cur + ins.size
            if mn in ("ret", "retq", "hlt", "ud2"):
                break
            if mn == "jmp":
                if ins.operands and ins.operands[0].type == X.X86_OP_IMM:
                    tgt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                    leaders.add(tgt)
                    work.append(tgt)
                break
            if mn == "call":
                leaders.add(nxt)
                work.append(nxt)
                if ins.operands and ins.operands[0].type == X.X86_OP_IMM:
                    tgt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                    leaders.add(tgt)
                    work.append(tgt)
                break
            if mn in _COND_JCC:
                leaders.add(nxt)
                work.append(nxt)
                if ins.operands and ins.operands[0].type == X.X86_OP_IMM:
                    tgt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                    leaders.add(tgt)
                    work.append(tgt)
                break
            cur = nxt

    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[cs.CsInsn]] = {}
    for lva in sorted_leaders:
        blist: List[cs.CsInsn] = []
        va = lva
        while va in insns:
            if blist and va in leader_set:
                break
            ins = insns[va]
            blist.append(ins)
            mn = ins.mnemonic.lower()
            if mn in ("ret", "retq", "jmp", "call", "hlt", "ud2") or mn in _COND_JCC:
                break
            va += ins.size
        blocks[lva] = blist
    return insns, sorted_leaders, blocks


class _IrBuilder:
    def __init__(self, prefix: str, leader_set: Set[int], harden: bool) -> None:
        self.prefix = prefix
        self.leader_set = leader_set
        self.harden = harden
        self.tmp_id = 0
        self.lines: List[str] = []
        self.vector_ops = 0

    def tmp(self, hint: str = "t") -> str:
        self.tmp_id += 1
        return f"%{hint}_{self.tmp_id}"

    def emit(self, line: str) -> None:
        self.lines.append(line)

    def gpr_ptr(self, idx: int) -> str:
        p = self.tmp("gp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 0, i32 {idx}")
        return p

    def xmm_ptr(self, idx: int) -> str:
        p = self.tmp("xp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 1, i32 {idx}")
        return p

    def field_ptr(self, field: int) -> str:
        p = self.tmp("fp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 {field}")
        return p

    def load_gpr64(self, idx: int) -> str:
        p = self.gpr_ptr(idx)
        v = self.tmp("r")
        self.emit(f"  {v} = load i64, ptr {p}, align 8")
        return v

    def store_gpr64(self, idx: int, val: str) -> None:
        p = self.gpr_ptr(idx)
        self.emit(f"  store i64 {val}, ptr {p}, align 8")

    def read_reg(self, reg_id: int) -> Tuple[str, int]:
        idx, bits, hi8 = _REG_INFO[reg_id]
        v64 = self.load_gpr64(idx)
        if bits == 64:
            return v64, 64
        if hi8:
            sh = self.tmp("hi")
            self.emit(f"  {sh} = lshr i64 {v64}, 8")
            t = self.tmp("b")
            self.emit(f"  {t} = trunc i64 {sh} to i8")
            return t, 8
        t = self.tmp("tr")
        self.emit(f"  {t} = trunc i64 {v64} to i{bits}")
        return t, bits

    def write_reg(self, reg_id: int, val: str, bits: int) -> None:
        idx, rbits, hi8 = _REG_INFO[reg_id]
        if rbits == 64:
            self.store_gpr64(idx, val)
        elif rbits == 32:
            # x86-64 zero-extends 32-bit GPR writes into 64-bit register
            z = self.tmp("z")
            self.emit(f"  {z} = zext i32 {val} to i64")
            self.store_gpr64(idx, z)
        elif rbits == 16:
            old = self.load_gpr64(idx)
            hi = self.tmp("mhi")
            self.emit(f"  {hi} = and i64 {old}, -65536")
            z = self.tmp("z")
            self.emit(f"  {z} = zext i16 {val} to i64")
            res = self.tmp("mrg")
            self.emit(f"  {res} = or i64 {hi}, {z}")
            self.store_gpr64(idx, res)
        elif hi8:
            old = self.load_gpr64(idx)
            clr = self.tmp("clr")
            self.emit(f"  {clr} = and i64 {old}, -65281")
            z = self.tmp("z")
            self.emit(f"  {z} = zext i8 {val} to i64")
            sh = self.tmp("sh")
            self.emit(f"  {sh} = shl i64 {z}, 8")
            res = self.tmp("mrg")
            self.emit(f"  {res} = or i64 {clr}, {sh}")
            self.store_gpr64(idx, res)
        else:
            old = self.load_gpr64(idx)
            clr = self.tmp("clr")
            self.emit(f"  {clr} = and i64 {old}, -256")
            z = self.tmp("z")
            self.emit(f"  {z} = zext i8 {val} to i64")
            res = self.tmp("mrg")
            self.emit(f"  {res} = or i64 {clr}, {z}")
            self.store_gpr64(idx, res)

    def ea_expr(self, ins: cs.CsInsn, op) -> str:
        m = op.mem
        acc: Optional[str] = None
        if m.base == X.X86_REG_RIP:
            acc = str((ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF)
            return acc
        if m.base != 0:
            b, _ = self.read_reg(m.base)
            if _REG_INFO[m.base][1] < 64:
                z = self.tmp("bz")
                self.emit(f"  {z} = zext i{_REG_INFO[m.base][1]} {b} to i64")
                b = z
            acc = b
        if m.index != 0:
            ix, _ = self.read_reg(m.index)
            if _REG_INFO[m.index][1] < 64:
                z = self.tmp("iz")
                self.emit(f"  {z} = zext i{_REG_INFO[m.index][1]} {ix} to i64")
                ix = z
            if m.scale > 1:
                sc = self.tmp("sc")
                self.emit(f"  {sc} = mul i64 {ix}, {m.scale}")
                ix = sc
            if acc is None:
                acc = ix
            else:
                s = self.tmp("ea")
                self.emit(f"  {s} = add i64 {acc}, {ix}")
                acc = s
        if m.disp != 0 or acc is None:
            dval = m.disp
            if acc is None:
                acc = str(dval & 0xFFFFFFFFFFFFFFFF)
            else:
                s = self.tmp("ea")
                self.emit(f"  {s} = add i64 {acc}, {dval}")
                acc = s
        return acc

    def read_mem(self, ea: str, bits: int) -> str:
        res = self.tmp("ml")
        self.emit(f"  {res} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
        return res

    def write_mem(self, ea: str, val: str, bits: int) -> None:
        self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea}, i{bits} {val})")

    def read_mem_v128(self, ea: str) -> str:
        res = self.tmp("vl")
        self.emit(f"  {res} = call fastcc <2 x i64> @janus_ll_mem_r128(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
        return res

    def write_mem_v128(self, ea: str, val: str) -> None:
        self.emit(f"  call fastcc void @janus_ll_mem_w128(ptr noalias %mem, ptr noalias %harden, i64 {ea}, <2 x i64> {val})")

    def read_op(self, ins: cs.CsInsn, op, bits: int) -> str:
        if op.type == X.X86_OP_REG:
            v, rb = self.read_reg(op.reg)
            if rb == bits:
                return v
            t = self.tmp("cast")
            if rb > bits:
                self.emit(f"  {t} = trunc i{rb} {v} to i{bits}")
            else:
                self.emit(f"  {t} = zext i{rb} {v} to i{bits}")
            return t
        if op.type == X.X86_OP_IMM:
            mask = (1 << bits) - 1
            return str(op.imm & mask)
        if op.type == X.X86_OP_MEM:
            return self.read_mem(self.ea_expr(ins, op), bits)
        raise ValueError(f"Unsupported operand at 0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")

    def write_op(self, ins: cs.CsInsn, op, val: str, bits: int) -> None:
        if op.type == X.X86_OP_REG:
            self.write_reg(op.reg, val, bits)
        elif op.type == X.X86_OP_MEM:
            self.write_mem(self.ea_expr(ins, op), val, bits)
        else:
            raise ValueError(f"Cannot write to operand at 0x{ins.address:x}")

    def read_xmm(self, ins: cs.CsInsn, op) -> str:
        if op.type == X.X86_OP_REG:
            p = self.xmm_ptr(XMM_REG_MAP[op.reg])
            v = self.tmp("xv")
            self.emit(f"  {v} = load <2 x i64>, ptr {p}, align 8")
            return v
        if op.type == X.X86_OP_MEM:
            return self.read_mem_v128(self.ea_expr(ins, op))
        raise ValueError(f"Unsupported XMM operand at 0x{ins.address:x}")

    def write_xmm(self, ins: cs.CsInsn, op, val: str) -> None:
        if op.type == X.X86_OP_REG:
            p = self.xmm_ptr(XMM_REG_MAP[op.reg])
            self.emit(f"  store <2 x i64> {val}, ptr {p}, align 8")
        elif op.type == X.X86_OP_MEM:
            self.write_mem_v128(self.ea_expr(ins, op), val)
        else:
            raise ValueError(f"Cannot write XMM operand at 0x{ins.address:x}")

    def set_flags_logic(self, res: str, bits: int) -> None:
        zf1 = self.tmp("zf1")
        sf1 = self.tmp("sf1")
        zf = self.tmp("zf")
        sf = self.tmp("sf")
        self.emit(f"  {zf1} = icmp eq i{bits} {res}, 0")
        self.emit(f"  {sf1} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {zf} = zext i1 {zf1} to i64")
        self.emit(f"  {sf} = zext i1 {sf1} to i64")
        self.emit(f"  store i64 0, ptr {self.field_ptr(5)}, align 8")
        self.emit(f"  store i64 {zf}, ptr {self.field_ptr(6)}, align 8")
        self.emit(f"  store i64 {sf}, ptr {self.field_ptr(7)}, align 8")
        self.emit(f"  store i64 0, ptr {self.field_ptr(8)}, align 8")

    def set_flags_add(self, a: str, b: str, res: str, bits: int) -> None:
        cf1 = self.tmp("cf1")
        zf1 = self.tmp("zf1")
        sf1 = self.tmp("sf1")
        # OF = ((~(a ^ b)) & (a ^ res)) < 0
        x1 = self.tmp("x1"); x2 = self.tmp("x2"); nx1 = self.tmp("nx1"); oa = self.tmp("oa"); of1 = self.tmp("of1")
        self.emit(f"  {cf1} = icmp ult i{bits} {res}, {a}")
        self.emit(f"  {zf1} = icmp eq i{bits} {res}, 0")
        self.emit(f"  {sf1} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {x1} = xor i{bits} {a}, {b}")
        self.emit(f"  {nx1} = xor i{bits} {x1}, -1")
        self.emit(f"  {x2} = xor i{bits} {a}, {res}")
        self.emit(f"  {oa} = and i{bits} {nx1}, {x2}")
        self.emit(f"  {of1} = icmp slt i{bits} {oa}, 0")
        for fidx, bval in ((5, cf1), (6, zf1), (7, sf1), (8, of1)):
            z = self.tmp("fl")
            self.emit(f"  {z} = zext i1 {bval} to i64")
            self.emit(f"  store i64 {z}, ptr {self.field_ptr(fidx)}, align 8")

    def set_flags_sub(self, a: str, b: str, res: str, bits: int) -> None:
        cf1 = self.tmp("cf1")
        zf1 = self.tmp("zf1")
        sf1 = self.tmp("sf1")
        x1 = self.tmp("x1"); x2 = self.tmp("x2"); oa = self.tmp("oa"); of1 = self.tmp("of1")
        self.emit(f"  {cf1} = icmp ult i{bits} {a}, {b}")
        self.emit(f"  {zf1} = icmp eq i{bits} {res}, 0")
        self.emit(f"  {sf1} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {x1} = xor i{bits} {a}, {b}")
        self.emit(f"  {x2} = xor i{bits} {a}, {res}")
        self.emit(f"  {oa} = and i{bits} {x1}, {x2}")
        self.emit(f"  {of1} = icmp slt i{bits} {oa}, 0")
        for fidx, bval in ((5, cf1), (6, zf1), (7, sf1), (8, of1)):
            z = self.tmp("fl")
            self.emit(f"  {z} = zext i1 {bval} to i64")
            self.emit(f"  store i64 {z}, ptr {self.field_ptr(fidx)}, align 8")

    def eval_cc(self, cc: str) -> str:
        def ld(fidx: int) -> str:
            v = self.tmp("fv")
            self.emit(f"  {v} = load i64, ptr {self.field_ptr(fidx)}, align 8")
            b = self.tmp("fb")
            self.emit(f"  {b} = icmp ne i64 {v}, 0")
            return b

        if cc == "e":
            return ld(6)
        if cc == "ne":
            v = ld(6); n = self.tmp("n"); self.emit(f"  {n} = xor i1 {v}, true"); return n
        if cc == "b":
            return ld(5)
        if cc == "ae":
            v = ld(5); n = self.tmp("n"); self.emit(f"  {n} = xor i1 {v}, true"); return n
        if cc == "be":
            c, z = ld(5), ld(6); r = self.tmp("o"); self.emit(f"  {r} = or i1 {c}, {z}"); return r
        if cc == "a":
            c, z = ld(5), ld(6); r = self.tmp("o"); n = self.tmp("n")
            self.emit(f"  {r} = or i1 {c}, {z}"); self.emit(f"  {n} = xor i1 {r}, true"); return n
        if cc == "s":
            return ld(7)
        if cc == "ns":
            v = ld(7); n = self.tmp("n"); self.emit(f"  {n} = xor i1 {v}, true"); return n
        if cc == "o":
            return ld(8)
        if cc == "no":
            v = ld(8); n = self.tmp("n"); self.emit(f"  {n} = xor i1 {v}, true"); return n
        if cc == "l":
            s, o = ld(7), ld(8); r = self.tmp("x"); self.emit(f"  {r} = xor i1 {s}, {o}"); return r
        if cc == "ge":
            s, o = ld(7), ld(8); r = self.tmp("x"); self.emit(f"  {r} = icmp eq i1 {s}, {o}"); return r
        if cc == "le":
            s, o, z = ld(7), ld(8), ld(6); x = self.tmp("x"); r = self.tmp("o")
            self.emit(f"  {x} = xor i1 {s}, {o}"); self.emit(f"  {r} = or i1 {z}, {x}"); return r
        if cc == "g":
            s, o, z = ld(7), ld(8), ld(6); x = self.tmp("x"); r = self.tmp("o"); n = self.tmp("n")
            self.emit(f"  {x} = xor i1 {s}, {o}"); self.emit(f"  {r} = or i1 {z}, {x}"); self.emit(f"  {n} = xor i1 {r}, true"); return n
        raise ValueError(f"Unsupported condition code: {cc}")

    def tail_to(self, target_va: int) -> None:
        if target_va in self.leader_set:
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_bb_{target_va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
        else:
            self.emit(f"  store i64 {target_va}, ptr {self.field_ptr(2)}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")

    def emit_insn(self, ins: cs.CsInsn) -> bool:
        mn = ins.mnemonic.lower()
        ops = ins.operands
        if mn in ("nop", "endbr64", "endbr32", "pause", "mfence", "lfence", "sfence"):
            return False

        # --- Native LLVM 128-bit Vector Instructions (<4 x i32>, <2 x i64>, <4 x float>, <2 x double>) ---
        if mn in ("movdqu", "movdqa", "movups", "movaps", "movupd", "movapd") and len(ops) == 2:
            v = self.read_xmm(ins, ops[1])
            self.write_xmm(ins, ops[0], v)
            self.vector_ops += 1
            return False

        if mn in ("pxor", "xorps", "xorpd", "pand", "andps", "andpd", "por", "orps", "orpd", "pandn", "andnps", "andnpd") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0])
            b = self.read_xmm(ins, ops[1])
            if mn in ("pandn", "andnps", "andnpd"):
                inv = self.tmp("inv")
                self.emit(f"  {inv} = xor <2 x i64> {a}, <i64 -1, i64 -1>")
                res = self.tmp("v")
                self.emit(f"  {res} = and <2 x i64> {inv}, {b}")
            else:
                op_ll = {"pxor": "xor", "xorps": "xor", "xorpd": "xor", "pand": "and", "andps": "and", "andpd": "and", "por": "or", "orps": "or", "orpd": "or"}[mn]
                res = self.tmp("v")
                self.emit(f"  {res} = {op_ll} <2 x i64> {a}, {b}")
            self.write_xmm(ins, ops[0], res)
            self.vector_ops += 1
            return False

        if mn in ("paddd", "psubd", "pmulld") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            a4 = self.tmp("a4"); b4 = self.tmp("b4"); r4 = self.tmp("r4"); out = self.tmp("vo")
            op_ll = {"paddd": "add", "psubd": "sub", "pmulld": "mul"}[mn]
            self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x i32>")
            self.emit(f"  {b4} = bitcast <2 x i64> {b} to <4 x i32>")
            self.emit(f"  {r4} = {op_ll} <4 x i32> {a4}, {b4}")
            self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("paddq", "psubq") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            op_ll = "add" if mn == "paddq" else "sub"
            out = self.tmp("vo")
            self.emit(f"  {out} = {op_ll} <2 x i64> {a}, {b}")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("addps", "subps", "mulps", "divps") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            a4 = self.tmp("f4a"); b4 = self.tmp("f4b"); r4 = self.tmp("f4r"); out = self.tmp("vo")
            op_ll = {"addps": "fadd", "subps": "fsub", "mulps": "fmul", "divps": "fdiv"}[mn]
            self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x float>")
            self.emit(f"  {b4} = bitcast <2 x i64> {b} to <4 x float>")
            self.emit(f"  {r4} = {op_ll} <4 x float> {a4}, {b4}")
            self.emit(f"  {out} = bitcast <4 x float> {r4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("addpd", "subpd", "mulpd", "divpd") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            a2 = self.tmp("d2a"); b2 = self.tmp("d2b"); r2 = self.tmp("d2r"); out = self.tmp("vo")
            op_ll = {"addpd": "fadd", "subpd": "fsub", "mulpd": "fmul", "divpd": "fdiv"}[mn]
            self.emit(f"  {a2} = bitcast <2 x i64> {a} to <2 x double>")
            self.emit(f"  {b2} = bitcast <2 x i64> {b} to <2 x double>")
            self.emit(f"  {r2} = {op_ll} <2 x double> {a2}, {b2}")
            self.emit(f"  {out} = bitcast <2 x double> {r2} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("addss", "subss", "mulss", "divss") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0])
            if ops[1].type == X.X86_OP_MEM:
                ea = self.ea_expr(ins, ops[1])
                b32 = self.read_mem(ea, 32)
                bf = self.tmp("bf"); self.emit(f"  {bf} = bitcast i32 {b32} to float")
            else:
                bv = self.read_xmm(ins, ops[1])
                b4 = self.tmp("b4"); bf = self.tmp("bf")
                self.emit(f"  {b4} = bitcast <2 x i64> {bv} to <4 x float>")
                self.emit(f"  {bf} = extractelement <4 x float> {b4}, i32 0")
            a4 = self.tmp("a4"); af = self.tmp("af"); rf = self.tmp("rf"); r4 = self.tmp("r4"); out = self.tmp("vo")
            op_ll = {"addss": "fadd", "subss": "fsub", "mulss": "fmul", "divss": "fdiv"}[mn]
            self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x float>")
            self.emit(f"  {af} = extractelement <4 x float> {a4}, i32 0")
            self.emit(f"  {rf} = {op_ll} float {af}, {bf}")
            self.emit(f"  {r4} = insertelement <4 x float> {a4}, float {rf}, i32 0")
            self.emit(f"  {out} = bitcast <4 x float> {r4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("addsd", "subsd", "mulsd", "divsd") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0])
            if ops[1].type == X.X86_OP_MEM:
                ea = self.ea_expr(ins, ops[1])
                b64 = self.read_mem(ea, 64)
                bd = self.tmp("bd"); self.emit(f"  {bd} = bitcast i64 {b64} to double")
            else:
                bv = self.read_xmm(ins, ops[1])
                b2 = self.tmp("b2"); bd = self.tmp("bd")
                self.emit(f"  {b2} = bitcast <2 x i64> {bv} to <2 x double>")
                self.emit(f"  {bd} = extractelement <2 x double> {b2}, i32 0")
            a2 = self.tmp("a2"); ad = self.tmp("ad"); rd = self.tmp("rd"); r2 = self.tmp("r2"); out = self.tmp("vo")
            op_ll = {"addsd": "fadd", "subsd": "fsub", "mulsd": "fmul", "divsd": "fdiv"}[mn]
            self.emit(f"  {a2} = bitcast <2 x i64> {a} to <2 x double>")
            self.emit(f"  {ad} = extractelement <2 x double> {a2}, i32 0")
            self.emit(f"  {rd} = {op_ll} double {ad}, {bd}")
            self.emit(f"  {r2} = insertelement <2 x double> {a2}, double {rd}, i32 0")
            self.emit(f"  {out} = bitcast <2 x double> {r2} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("movss", "movsd") and len(ops) == 2:
            is_sd = (mn == "movsd")
            nbits = 64 if is_sd else 32
            if ops[0].type == X.X86_OP_MEM:
                ea = self.ea_expr(ins, ops[0])
                sv = self.read_xmm(ins, ops[1])
                if is_sd:
                    lo = self.tmp("lo"); self.emit(f"  {lo} = extractelement <2 x i64> {sv}, i32 0")
                    self.write_mem(ea, lo, 64)
                else:
                    s4 = self.tmp("s4"); lo = self.tmp("lo")
                    self.emit(f"  {s4} = bitcast <2 x i64> {sv} to <4 x i32>")
                    self.emit(f"  {lo} = extractelement <4 x i32> {s4}, i32 0")
                    self.write_mem(ea, lo, 32)
            elif ops[1].type == X.X86_OP_MEM:
                ea = self.ea_expr(ins, ops[1])
                mv = self.read_mem(ea, nbits)
                if is_sd:
                    out = self.tmp("vo"); self.emit(f"  {out} = insertelement <2 x i64> zeroinitializer, i64 {mv}, i32 0")
                else:
                    v4 = self.tmp("v4"); out = self.tmp("vo")
                    self.emit(f"  {v4} = insertelement <4 x i32> zeroinitializer, i32 {mv}, i32 0")
                    self.emit(f"  {out} = bitcast <4 x i32> {v4} to <2 x i64>")
                self.write_xmm(ins, ops[0], out)
            else:
                dv = self.read_xmm(ins, ops[0]); sv = self.read_xmm(ins, ops[1])
                if is_sd:
                    lo = self.tmp("lo"); out = self.tmp("vo")
                    self.emit(f"  {lo} = extractelement <2 x i64> {sv}, i32 0")
                    self.emit(f"  {out} = insertelement <2 x i64> {dv}, i64 {lo}, i32 0")
                else:
                    d4 = self.tmp("d4"); s4 = self.tmp("s4"); lo = self.tmp("lo"); r4 = self.tmp("r4"); out = self.tmp("vo")
                    self.emit(f"  {d4} = bitcast <2 x i64> {dv} to <4 x i32>")
                    self.emit(f"  {s4} = bitcast <2 x i64> {sv} to <4 x i32>")
                    self.emit(f"  {lo} = extractelement <4 x i32> {s4}, i32 0")
                    self.emit(f"  {r4} = insertelement <4 x i32> {d4}, i32 {lo}, i32 0")
                    self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
                self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn == "pmuludq" and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            ma = self.tmp("mua"); mb = self.tmp("mub"); out = self.tmp("vo")
            self.emit(f"  {ma} = and <2 x i64> {a}, <i64 4294967295, i64 4294967295>")
            self.emit(f"  {mb} = and <2 x i64> {b}, <i64 4294967295, i64 4294967295>")
            self.emit(f"  {out} = mul <2 x i64> {ma}, {mb}")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("pandn", "andnpd", "andnps") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            na = self.tmp("vna"); out = self.tmp("vo")
            self.emit(f"  {na} = xor <2 x i64> {a}, <i64 -1, i64 -1>")
            self.emit(f"  {out} = and <2 x i64> {na}, {b}")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("pcmpeqd", "pcmpgtd") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            a4 = self.tmp("ca"); b4 = self.tmp("cb"); c4 = self.tmp("cc"); s4 = self.tmp("cs"); out = self.tmp("vo")
            pred = "eq" if mn == "pcmpeqd" else "sgt"
            self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x i32>")
            self.emit(f"  {b4} = bitcast <2 x i64> {b} to <4 x i32>")
            self.emit(f"  {c4} = icmp {pred} <4 x i32> {a4}, {b4}")
            self.emit(f"  {s4} = sext <4 x i1> {c4} to <4 x i32>")
            self.emit(f"  {out} = bitcast <4 x i32> {s4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn == "pshufd" and len(ops) == 3:
            src = self.read_xmm(ins, ops[1])
            imm = ops[2].imm & 0xFF
            i0, i1, i2, i3 = imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, (imm >> 6) & 3
            s4 = self.tmp("shs"); r4 = self.tmp("shr"); out = self.tmp("vo")
            self.emit(f"  {s4} = bitcast <2 x i64> {src} to <4 x i32>")
            self.emit(f"  {r4} = shufflevector <4 x i32> {s4}, <4 x i32> poison, <4 x i32> <i32 {i0}, i32 {i1}, i32 {i2}, i32 {i3}>")
            self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq") and len(ops) == 2:
            a = self.read_xmm(ins, ops[0]); b = self.read_xmm(ins, ops[1])
            if mn in ("punpckldq", "punpckhdq"):
                a4 = self.tmp("ua"); b4 = self.tmp("ub"); r4 = self.tmp("ur"); out = self.tmp("vo")
                mask = "<i32 0, i32 4, i32 1, i32 5>" if mn == "punpckldq" else "<i32 2, i32 6, i32 3, i32 7>"
                self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x i32>")
                self.emit(f"  {b4} = bitcast <2 x i64> {b} to <4 x i32>")
                self.emit(f"  {r4} = shufflevector <4 x i32> {a4}, <4 x i32> {b4}, <4 x i32> {mask}")
                self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
            else:
                out = self.tmp("vo")
                mask = "<i32 0, i32 2>" if mn == "punpcklqdq" else "<i32 1, i32 3>"
                self.emit(f"  {out} = shufflevector <2 x i64> {a}, <2 x i64> {b}, <2 x i32> {mask}")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("pslld", "psrld", "psrad", "psllq", "psrlq") and len(ops) == 2 and ops[1].type == X.X86_OP_IMM:
            a = self.read_xmm(ins, ops[0])
            cnt = ops[1].imm & 0xFF
            is_q = mn.endswith("q")
            llop = "shl" if "ll" in mn else ("ashr" if "ra" in mn else "lshr")
            if is_q:
                if cnt >= 64:
                    out = "zeroinitializer"
                else:
                    out = self.tmp("vsh")
                    self.emit(f"  {out} = {llop} <2 x i64> {a}, <i64 {cnt}, i64 {cnt}>")
            else:
                if cnt >= 32 and llop != "ashr":
                    out = "zeroinitializer"
                else:
                    shc = min(cnt, 31)
                    a4 = self.tmp("sa"); r4 = self.tmp("sr"); out = self.tmp("vo")
                    self.emit(f"  {a4} = bitcast <2 x i64> {a} to <4 x i32>")
                    self.emit(f"  {r4} = {llop} <4 x i32> {a4}, <i32 {shc}, i32 {shc}, i32 {shc}, i32 {shc}>")
                    self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("psrldq", "pslldq") and len(ops) == 2 and ops[1].type == X.X86_OP_IMM:
            a = self.read_xmm(ins, ops[0])
            cnt = min(16, ops[1].imm & 0xFF)
            a16 = self.tmp("bsa"); r16 = self.tmp("bsr"); out = self.tmp("vo")
            self.emit(f"  {a16} = bitcast <2 x i64> {a} to <16 x i8>")
            if mn == "psrldq":
                idxs = [i + cnt if i + cnt < 16 else 16 for i in range(16)]
            else:
                idxs = [i - cnt if i - cnt >= 0 else 16 for i in range(16)]
            mask_s = ", ".join(f"i32 {x}" for x in idxs)
            self.emit(f"  {r16} = shufflevector <16 x i8> {a16}, <16 x i8> zeroinitializer, <16 x i32> <{mask_s}>")
            self.emit(f"  {out} = bitcast <16 x i8> {r16} to <2 x i64>")
            self.write_xmm(ins, ops[0], out)
            self.vector_ops += 1
            return False

        if mn in ("movd", "movq") and len(ops) == 2:
            is_q = (mn == "movq")
            if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
                if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM_REG_MAP:
                    v = self.read_xmm(ins, ops[1])
                    lo = self.tmp("xlo")
                    self.emit(f"  {lo} = extractelement <2 x i64> {v}, i32 0")
                    out = self.tmp("xz")
                    self.emit(f"  {out} = insertelement <2 x i64> zeroinitializer, i64 {lo}, i32 0")
                    self.write_xmm(ins, ops[0], out)
                else:
                    raw_v = self.read_op(ins, ops[1], 64 if is_q else 32)
                    v64 = raw_v if is_q else self.tmp("z64")
                    if not is_q:
                        self.emit(f"  {v64} = zext i32 {raw_v} to i64")
                    out = self.tmp("xz")
                    self.emit(f"  {out} = insertelement <2 x i64> zeroinitializer, i64 {v64}, i32 0")
                    self.write_xmm(ins, ops[0], out)
            else:
                v = self.read_xmm(ins, ops[1])
                lo = self.tmp("xlo")
                self.emit(f"  {lo} = extractelement <2 x i64> {v}, i32 0")
                if is_q:
                    self.write_op(ins, ops[0], lo, 64)
                else:
                    lo32 = self.tmp("xlo32")
                    self.emit(f"  {lo32} = trunc i64 {lo} to i32")
                    self.write_op(ins, ops[0], lo32, 32)
            return False

        # --- Scalar Integer & Control Flow Instructions ---
        bits = (ops[0].size * 8) if ops and ops[0].size in (1, 2, 4, 8) else 64

        if mn in ("mov", "movabs"):
            val = self.read_op(ins, ops[1], bits)
            self.write_op(ins, ops[0], val, bits)
            return False

        if mn == "movzx":
            sb = ops[1].size * 8
            sv = self.read_op(ins, ops[1], sb)
            zv = self.tmp("zx")
            self.emit(f"  {zv} = zext i{sb} {sv} to i{bits}")
            self.write_op(ins, ops[0], zv, bits)
            return False

        if mn in ("movsx", "movsxd"):
            sb = ops[1].size * 8
            sv = self.read_op(ins, ops[1], sb)
            zv = self.tmp("sx")
            self.emit(f"  {zv} = sext i{sb} {sv} to i{bits}")
            self.write_op(ins, ops[0], zv, bits)
            return False

        if mn == "lea":
            ea = self.ea_expr(ins, ops[1])
            if bits == 64:
                self.write_op(ins, ops[0], ea, 64)
            else:
                tr = self.tmp("lea")
                self.emit(f"  {tr} = trunc i64 {ea} to i{bits}")
                self.write_op(ins, ops[0], tr, bits)
            return False

        if mn in ("add", "sub", "and", "or", "xor"):
            a = self.read_op(ins, ops[0], bits)
            b = self.read_op(ins, ops[1], bits)
            r = self.tmp(mn)
            self.emit(f"  {r} = {mn} i{bits} {a}, {b}")
            self.write_op(ins, ops[0], r, bits)
            if mn == "add":
                self.set_flags_add(a, b, r, bits)
            elif mn == "sub":
                self.set_flags_sub(a, b, r, bits)
            else:
                self.set_flags_logic(r, bits)
            return False

        if mn in ("inc", "dec"):
            a = self.read_op(ins, ops[0], bits)
            r = self.tmp(mn)
            self.emit(f"  {r} = {'add' if mn == 'inc' else 'sub'} i{bits} {a}, 1")
            self.write_op(ins, ops[0], r, bits)
            if mn == "inc":
                self.set_flags_add(a, "1", r, bits)
            else:
                self.set_flags_sub(a, "1", r, bits)
            return False

        if mn == "neg":
            a = self.read_op(ins, ops[0], bits)
            r = self.tmp("neg")
            self.emit(f"  {r} = sub i{bits} 0, {a}")
            self.write_op(ins, ops[0], r, bits)
            self.set_flags_sub("0", a, r, bits)
            return False

        if mn == "not":
            a = self.read_op(ins, ops[0], bits)
            r = self.tmp("not")
            self.emit(f"  {r} = xor i{bits} {a}, -1")
            self.write_op(ins, ops[0], r, bits)
            return False

        if mn == "imul":
            if len(ops) == 2:
                a = self.read_op(ins, ops[0], bits)
                b = self.read_op(ins, ops[1], bits)
                r = self.tmp("mul")
                self.emit(f"  {r} = mul i{bits} {a}, {b}")
                self.write_op(ins, ops[0], r, bits)
            elif len(ops) == 3:
                a = self.read_op(ins, ops[1], bits)
                b = self.read_op(ins, ops[2], bits)
                r = self.tmp("mul")
                self.emit(f"  {r} = mul i{bits} {a}, {b}")
                self.write_op(ins, ops[0], r, bits)
            else:
                a = self.read_reg(X.X86_REG_RAX if bits == 64 else X.X86_REG_EAX)[0]
                b = self.read_op(ins, ops[0], bits)
                r = self.tmp("mul")
                self.emit(f"  {r} = mul i{bits} {a}, {b}")
                self.write_reg(X.X86_REG_RAX if bits == 64 else X.X86_REG_EAX, r, bits)
            return False

        if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
            a = self.read_op(ins, ops[0], bits)
            if len(ops) == 1:
                cnt_raw = "1"
            else:
                c8 = self.read_op(ins, ops[1], 8)
                if bits == 8:
                    cnt_raw = c8
                else:
                    cnt_raw = self.tmp("cz")
                    self.emit(f"  {cnt_raw} = zext i8 {c8} to i{bits}")
            mask_c = 63 if bits == 64 else 31
            cnt = self.tmp("cm")
            self.emit(f"  {cnt} = and i{bits} {cnt_raw}, {mask_c}")
            if mn in ("shl", "sal"):
                r = self.tmp("shl"); self.emit(f"  {r} = shl i{bits} {a}, {cnt}")
            elif mn == "shr":
                r = self.tmp("shr"); self.emit(f"  {r} = lshr i{bits} {a}, {cnt}")
            elif mn == "sar":
                r = self.tmp("sar"); self.emit(f"  {r} = ashr i{bits} {a}, {cnt}")
            elif mn == "rol":
                r = self.tmp("rol"); self.emit(f"  {r} = call i{bits} @llvm.fshl.i{bits}(i{bits} {a}, i{bits} {a}, i{bits} {cnt})")
            else:
                r = self.tmp("ror"); self.emit(f"  {r} = call i{bits} @llvm.fshr.i{bits}(i{bits} {a}, i{bits} {a}, i{bits} {cnt})")
            self.write_op(ins, ops[0], r, bits)
            self.set_flags_logic(r, bits)
            return False

        if mn == "cmp":
            a = self.read_op(ins, ops[0], bits)
            b = self.read_op(ins, ops[1], bits)
            r = self.tmp("cmp")
            self.emit(f"  {r} = sub i{bits} {a}, {b}")
            self.set_flags_sub(a, b, r, bits)
            return False

        if mn == "test":
            a = self.read_op(ins, ops[0], bits)
            b = self.read_op(ins, ops[1], bits)
            r = self.tmp("tst")
            self.emit(f"  {r} = and i{bits} {a}, {b}")
            self.set_flags_logic(r, bits)
            return False

        if mn.startswith("cmov"):
            cc_key = "j" + mn[4:]
            cc = _COND_JCC.get(cc_key)
            if cc:
                cond = self.eval_cc(cc)
                cur = self.read_op(ins, ops[0], bits)
                src = self.read_op(ins, ops[1], bits)
                sel = self.tmp("cmv")
                self.emit(f"  {sel} = select i1 {cond}, i{bits} {src}, i{bits} {cur}")
                self.write_op(ins, ops[0], sel, bits)
                return False

        if mn.startswith("set"):
            cc = _COND_JCC.get("j" + mn[3:])
            if cc:
                cond = self.eval_cc(cc)
                v8 = self.tmp("sb")
                self.emit(f"  {v8} = zext i1 {cond} to i8")
                self.write_op(ins, ops[0], v8, 8)
                return False

        if mn == "push":
            v = self.read_op(ins, ops[0], 64)
            rsp = self.load_gpr64(4)
            nsp = self.tmp("sp")
            self.emit(f"  {nsp} = sub i64 {rsp}, 8")
            self.store_gpr64(4, nsp)
            self.write_mem(nsp, v, 64)
            return False

        if mn == "pop":
            rsp = self.load_gpr64(4)
            v = self.read_mem(rsp, 64)
            nsp = self.tmp("sp")
            self.emit(f"  {nsp} = add i64 {rsp}, 8")
            self.store_gpr64(4, nsp)
            self.write_op(ins, ops[0], v, 64)
            return False

        if mn == "cdqe":
            a32, _ = self.read_reg(X.X86_REG_EAX)
            a64 = self.tmp("sx")
            self.emit(f"  {a64} = sext i32 {a32} to i64")
            self.store_gpr64(0, a64)
            return False

        if mn == "syscall":
            sc = self.tmp("sc")
            self.emit(f"  {sc} = call i32 @janus_ll_syscall(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            is_h = self.tmp("sh")
            self.emit(f"  {is_h} = icmp ne i32 {sc}, 0")
            lbl_h = f"sys_halt_{self.tmp_id}"; lbl_c = f"sys_cont_{self.tmp_id}"
            self.emit(f"  br i1 {is_h}, label %{lbl_h}, label %{lbl_c}")
            self.emit(f"{lbl_h}:")
            self.emit(f"  ret i32 {sc}")
            self.emit(f"{lbl_c}:")
            return False

        if mn == "jmp":
            if ops[0].type == X.X86_OP_IMM:
                self.tail_to(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
            else:
                tgt = self.read_op(ins, ops[0], 64)
                self.emit(f"  store i64 {tgt}, ptr {self.field_ptr(2)}, align 8")
                r = self.tmp("tr")
                self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
                self.emit(f"  ret i32 {r}")
            return True

        if mn in _COND_JCC:
            cond = self.eval_cc(_COND_JCC[mn])
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            fall = ins.address + ins.size
            lt = f"j_taken_{self.tmp_id}"; lf = f"j_fall_{self.tmp_id}"
            self.emit(f"  br i1 {cond}, label %{lt}, label %{lf}")
            self.emit(f"{lt}:")
            self.tail_to(tgt)
            self.emit(f"{lf}:")
            self.tail_to(fall)
            return True

        if mn == "call":
            ret_va = ins.address + ins.size
            tgt = None if ops[0].type == X.X86_OP_IMM else self.read_op(ins, ops[0], 64)
            rsp = self.load_gpr64(4)
            nsp = self.tmp("sp")
            self.emit(f"  {nsp} = sub i64 {rsp}, 8")
            self.store_gpr64(4, nsp)
            self.write_mem(nsp, str(ret_va), 64)
            if ops[0].type == X.X86_OP_IMM:
                self.tail_to(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
            else:
                self.emit(f"  store i64 {tgt}, ptr {self.field_ptr(2)}, align 8")
                r = self.tmp("tr")
                self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
                self.emit(f"  ret i32 {r}")
            return True

        if mn in ("ret", "retq"):
            rsp = self.load_gpr64(4)
            ra = self.read_mem(rsp, 64)
            nsp = self.tmp("sp")
            self.emit(f"  {nsp} = add i64 {rsp}, 8")
            self.store_gpr64(4, nsp)
            is_ret = self.tmp("isr")
            self.emit(f"  {is_ret} = icmp eq i64 {ra}, {RET_SENTINEL}")
            ldone = f"ret_done_{self.tmp_id}"; ldisp = f"ret_disp_{self.tmp_id}"
            self.emit(f"  br i1 {is_ret}, label %{ldone}, label %{ldisp}")
            self.emit(f"{ldone}:")
            self.emit("  ret i32 0")
            self.emit(f"{ldisp}:")
            self.emit(f"  store i64 {ra}, ptr {self.field_ptr(2)}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
            return True

        raise ValueError(f"Unsupported x86-64 instruction in LLVM-IR backend at 0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")


def lift_x64_to_llvm_ir(
    driver: LoadedDriver,
    *,
    prefix: str = "janus_ll",
    harden: bool = True,
) -> LlvmIrLiftResult:
    """Lift a LoadedDriver (x86-64) directly into typed LLVM IR (`.ll`) with noalias, musttail,
    native <4 x i32>/<2 x i64>/<4 x float>/<2 x double> vectors, and --harden guards."""
    insns, leaders, blocks = _decode_x64_cfg(driver)
    leader_set = set(leaders)

    header = f"""; JANUS-AOT v2.0.0 Direct LLVM-IR Module ({driver.name})
; noalias arenas + musttail CFG + native <4 x i32>/<2 x i64>/<4 x float>/<2 x double> + --harden={harden}

%struct.JanusLlCpu = type {{ [16 x i64], [16 x <2 x i64>], i64, i64, i64, i64, i64, i64, i64, i64 }}
%struct.JanusLlMem = type {{ ptr, i64, i64, ptr, i64, i64 }}
%struct.JanusLlHarden = type {{ i64, i64, i64, i64, i32, i32 }}

declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)
declare i16 @llvm.fshl.i16(i16, i16, i16)
declare i16 @llvm.fshr.i16(i16, i16, i16)
declare i8  @llvm.fshl.i8(i8, i8, i8)
declare i8  @llvm.fshr.i8(i8, i8, i8)
declare i32 @janus_ll_syscall(ptr noalias, ptr noalias, ptr noalias)

define internal fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 %sz, i1 %is_write) alwaysinline {{
entry:
  %p_base_va = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 1
  %base_va = load i64, ptr %p_base_va, align 8
  %p_ram_sz  = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 2
  %ram_sz  = load i64, ptr %p_ram_sz, align 8
  %off     = sub i64 %va, %base_va
  %end     = add i64 %off, %sz
  %ok_ge   = icmp uge i64 %va, %base_va
  %ok_ovf  = icmp uge i64 %end, %off
  %ok_le   = icmp ule i64 %end, %ram_sz
  %ok1     = and i1 %ok_ge, %ok_ovf
  %ok_ram  = and i1 %ok1, %ok_le
  br i1 %ok_ram, label %hit_ram, label %try_ro

hit_ram:
  %rbase = load ptr, ptr %mem, align 8
  %rptr  = getelementptr inbounds i8, ptr %rbase, i64 %off
  ret ptr %rptr

try_ro:
  br i1 %is_write, label %oob, label %chk_ro

chk_ro:
  %p_ro_va = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 4
  %ro_va = load i64, ptr %p_ro_va, align 8
  %p_ro_sz = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 5
  %ro_sz = load i64, ptr %p_ro_sz, align 8
  %roff  = sub i64 %va, %ro_va
  %rend  = add i64 %roff, %sz
  %rok1  = icmp uge i64 %va, %ro_va
  %rok2  = icmp uge i64 %rend, %roff
  %rok3  = icmp ule i64 %rend, %ro_sz
  %rok12 = and i1 %rok1, %rok2
  %rok   = and i1 %rok12, %rok3
  br i1 %rok, label %hit_ro, label %oob

hit_ro:
  %p_ro_base = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 3
  %ro_ptr = load ptr, ptr %p_ro_base, align 8
  %p_ro   = getelementptr inbounds i8, ptr %ro_ptr, i64 %roff
  ret ptr %p_ro

oob:
  %errp = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4
  store i32 -12, ptr %errp, align 4
  ret ptr null
}}
"""
    mem_helpers: List[str] = []
    for bits in (8, 16, 32, 64):
        nbytes = bits // 8
        mem_helpers.append(f"""
define internal fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 %va) alwaysinline {{
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 {nbytes}, i1 false)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_ld, label %bad
do_ld:
  %v = load i{bits}, ptr %p, align 1
  ret i{bits} %v
bad:
  ret i{bits} 0
}}
define internal fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 %va, i{bits} %val) alwaysinline {{
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 {nbytes}, i1 true)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_st, label %bad
do_st:
  store i{bits} %val, ptr %p, align 1
  ret void
bad:
  ret void
}}""")
    mem_helpers.append("""
define internal fastcc <2 x i64> @janus_ll_mem_r128(ptr noalias %mem, ptr noalias %harden, i64 %va) alwaysinline {
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 16, i1 false)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_ld, label %bad
do_ld:
  %v = load <2 x i64>, ptr %p, align 1
  ret <2 x i64> %v
bad:
  ret <2 x i64> zeroinitializer
}
define internal fastcc void @janus_ll_mem_w128(ptr noalias %mem, ptr noalias %harden, i64 %va, <2 x i64> %val) alwaysinline {
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 16, i1 true)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_st, label %bad
do_st:
  store <2 x i64> %val, ptr %p, align 1
  ret void
bad:
  ret void
}
""")

    fn_chunks: List[str] = []
    total_vec_ops = 0
    for lva in leaders:
        b = _IrBuilder(prefix, leader_set, harden)
        b.emit(f"define internal fastcc i32 @{prefix}_bb_{lva:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{")
        b.emit("entry:")
        if harden:
            b.emit("  %p_ch = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 2")
            b.emit("  %ch = load i64, ptr %p_ch, align 8")
            b.emit("  %p_ct = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 3")
            b.emit("  %ct = load i64, ptr %p_ct, align 8")
            b.emit(f"  %c1 = icmp eq i64 %ch, {CANARY_HEAD}")
            b.emit(f"  %c2 = icmp eq i64 %ct, {CANARY_TAIL}")
            b.emit("  %cok = and i1 %c1, %c2")
            b.emit("  br i1 %cok, label %chk_oob, label %trap_canary")
            b.emit("trap_canary:")
            b.emit("  %p_ec = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4")
            b.emit("  store i32 -11, ptr %p_ec, align 4")
            b.emit("  ret i32 -11")
            b.emit("chk_oob:")
            b.emit("  %p_le = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4")
            b.emit("  %le = load i32, ptr %p_le, align 4")
            b.emit("  %ok_le = icmp eq i32 %le, 0")
            b.emit("  br i1 %ok_le, label %chk_fuel, label %trap_prev")
            b.emit("trap_prev:")
            b.emit("  ret i32 %le")
            b.emit("chk_fuel:")
            b.emit("  %st = load i64, ptr %harden, align 8")
            b.emit("  %st1 = add i64 %st, 1")
            b.emit("  store i64 %st1, ptr %harden, align 8")
            b.emit("  %p_mb = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 1")
            b.emit("  %mb = load i64, ptr %p_mb, align 8")
            b.emit("  %fok = icmp ule i64 %st1, %mb")
            b.emit("  br i1 %fok, label %body, label %trap_fuel")
            b.emit("trap_fuel:")
            b.emit("  %p_ef = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4")
            b.emit("  store i32 -15, ptr %p_ef, align 4")
            b.emit("  ret i32 -15")
            b.emit("body:")

        blist = blocks[lva]
        terminated = False
        for ins in blist:
            terminated = b.emit_insn(ins)
            if terminated:
                break
        if not terminated:
            last_ins = blist[-1]
            b.tail_to(last_ins.address + last_ins.size)
        b.emit("}")
        total_vec_ops += b.vector_ops
        fn_chunks.append("\n".join(b.lines))

    # Forward-edge CFI dispatcher switch with musttail
    sw_cases = "\n".join(f"    i64 {va}, label %tgt_{va:016x}" for va in leaders)
    sw_blocks = "\n".join(
        f"tgt_{va:016x}:\n"
        f"  %r_{va:016x} = musttail call fastcc i32 @{prefix}_bb_{va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)\n"
        f"  ret i32 %r_{va:016x}"
        for va in leaders
    )
    dispatcher = f"""
define internal fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{
entry:
  %p_pc = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 2
  %pc = load i64, ptr %p_pc, align 8
  %is_done = icmp eq i64 %pc, {RET_SENTINEL}
  br i1 %is_done, label %done, label %sw
done:
  ret i32 0
sw:
  switch i64 %pc, label %cfi_trap [
{sw_cases}
  ]
{sw_blocks}
cfi_trap:
  %p_ecfi = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4
  store i32 -13, ptr %p_ecfi, align 4
  ret i32 -13
}}

define i32 @{prefix}_entry(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden, i64 %start_va) {{
entry:
  %sp_ptr = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 0, i32 4
  %rsp = load i64, ptr %sp_ptr, align 8
  %nsp = sub i64 %rsp, 8
  store i64 %nsp, ptr %sp_ptr, align 8
  call fastcc void @janus_ll_mem_w64(ptr noalias %mem, ptr noalias %harden, i64 %nsp, i64 {RET_SENTINEL})
  %p_epc = getelementptr inbounds %struct.JanusLlCpu, ptr %cpu, i32 0, i32 2
  store i64 %start_va, ptr %p_epc, align 8
  %rc = call fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)
  ret i32 %rc
}}
"""
    ir_full = header + "\n".join(mem_helpers) + "\n\n" + "\n\n".join(fn_chunks) + "\n" + dispatcher
    return LlvmIrLiftResult(
        prefix=prefix,
        arch="x86_64",
        entry_va=driver.entry_va,
        insn_count=len(insns),
        block_count=len(leaders),
        vector_ops_emitted=total_vec_ops,
        harden=harden,
        ir_source=ir_full,
        cfi_targets=tuple(leaders),
        input_sha256=driver.sha256,
    )


def compile_llvm_ir_with_host_harness(
    ir_res: LlvmIrLiftResult,
    harness_c: str,
    out_path: Path,
    *,
    target: str = "native",  # "native" | "wasm32"
    opt_level: str = "O3",
    enable_simd128: bool = True,
) -> Path:
    """Optimize `.ll` with real LLVM `opt -passes='default<O3>'` and link with `harness_c`."""
    opt_bin = find_llvm_tool("opt")
    clang_bin = find_llvm_tool("clang")
    wasm_ld = find_llvm_tool("wasm-ld")
    if not (opt_bin and clang_bin):
        raise FileNotFoundError("LLVM opt and clang required for --backend llvm-ir")

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="janus_llir_") as td:
        tdp = Path(td)
        ll_raw = tdp / "lifted.ll"
        ll_opt = tdp / "lifted.opt.ll"
        har_c = tdp / "harness.c"
        ll_raw.write_text(ir_res.ir_source, encoding="utf-8")
        har_c.write_text(harness_c, encoding="utf-8")

        if target == "wasm32":
            if not wasm_ld:
                raise FileNotFoundError("wasm-ld required for wasm32 LLVM-IR target")
            # Run LLVM opt -O3 targeting wasm32-unknown-unknown
            ll_w = f'target triple = "wasm32-unknown-unknown"\n' + ir_res.ir_source
            ll_raw.write_text(ll_w, encoding="utf-8")
            subprocess.run([opt_bin, f"-passes=default<{opt_level}>", "-S", str(ll_raw), "-o", str(ll_opt)], check=True)
            o_ll = tdp / "lifted.o"
            o_har = tdp / "harness.o"
            w_flags = [
                "--target=wasm32-unknown-unknown", f"-{opt_level}", "-mtail-call",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
            ]
            if enable_simd128:
                w_flags.append("-msimd128")
            subprocess.run([clang_bin, *w_flags, "-Wno-override-module", "-c", str(ll_opt), "-o", str(o_ll)], check=True)
            subprocess.run([clang_bin, *w_flags, "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(har_c), "-o", str(o_har)], check=True)
            subprocess.run(
                [wasm_ld, "--no-entry", "--export-dynamic", "--gc-sections", "--strip-all", str(o_ll), str(o_har), "-o", str(out_path)],
                check=True,
            )
        else:
            subprocess.run([opt_bin, f"-passes=default<{opt_level}>", "-S", str(ll_raw), "-o", str(ll_opt)], check=True)
            o_ll = tdp / "lifted.o"
            o_har = tdp / "harness.o"
            subprocess.run([clang_bin, f"-{opt_level}", "-Wno-override-module", "-c", str(ll_opt), "-o", str(o_ll)], check=True)
            subprocess.run([clang_bin, f"-{opt_level}", "-c", str(har_c), "-o", str(o_har)], check=True)
            sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else clang_bin
            subprocess.run([sys_cc, f"-{opt_level}", str(o_ll), str(o_har), "-o", str(out_path)], check=True)
    return out_path


def _emit_ll_mem_helpers() -> str:
    """Shared bounds-checked memory arena helpers (`noalias`, `-12` OOB trap) for all LLVM-IR ISAs."""
    header = """
define internal fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 %sz, i1 %is_write) alwaysinline {
entry:
  %p_base_va = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 1
  %base_va = load i64, ptr %p_base_va, align 8
  %p_ram_sz  = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 2
  %ram_sz  = load i64, ptr %p_ram_sz, align 8
  %off     = sub i64 %va, %base_va
  %end     = add i64 %off, %sz
  %ok_ge   = icmp uge i64 %va, %base_va
  %ok_ovf  = icmp uge i64 %end, %off
  %ok_le   = icmp ule i64 %end, %ram_sz
  %ok1     = and i1 %ok_ge, %ok_ovf
  %ok_ram  = and i1 %ok1, %ok_le
  br i1 %ok_ram, label %hit_ram, label %try_ro

hit_ram:
  %rbase = load ptr, ptr %mem, align 8
  %rptr  = getelementptr inbounds i8, ptr %rbase, i64 %off
  ret ptr %rptr

try_ro:
  br i1 %is_write, label %oob, label %chk_ro

chk_ro:
  %p_ro_va = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 4
  %ro_va = load i64, ptr %p_ro_va, align 8
  %p_ro_sz = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 5
  %ro_sz = load i64, ptr %p_ro_sz, align 8
  %roff  = sub i64 %va, %ro_va
  %rend  = add i64 %roff, %sz
  %rok1  = icmp uge i64 %va, %ro_va
  %rok2  = icmp uge i64 %rend, %roff
  %rok3  = icmp ule i64 %rend, %ro_sz
  %rok12 = and i1 %rok1, %rok2
  %rok   = and i1 %rok12, %rok3
  br i1 %rok, label %hit_ro, label %oob

hit_ro:
  %p_ro_base = getelementptr inbounds %struct.JanusLlMem, ptr %mem, i32 0, i32 3
  %ro_ptr = load ptr, ptr %p_ro_base, align 8
  %p_ro   = getelementptr inbounds i8, ptr %ro_ptr, i64 %roff
  ret ptr %p_ro

oob:
  %errp = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4
  store i32 -12, ptr %errp, align 4
  ret ptr null
}
"""
    chunks = [header]
    for bits in (8, 16, 32, 64):
        nbytes = bits // 8
        chunks.append(f"""
define internal fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 %va) alwaysinline {{
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 {nbytes}, i1 false)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_ld, label %bad
do_ld:
  %v = load i{bits}, ptr %p, align 1
  ret i{bits} %v
bad:
  ret i{bits} 0
}}
define internal fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 %va, i{bits} %val) alwaysinline {{
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 {nbytes}, i1 true)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_st, label %bad
do_st:
  store i{bits} %val, ptr %p, align 1
  ret void
bad:
  ret void
}}""")
    chunks.append("""
define internal fastcc <2 x i64> @janus_ll_mem_r128(ptr noalias %mem, ptr noalias %harden, i64 %va) alwaysinline {
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 16, i1 false)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_ld, label %bad
do_ld:
  %v = load <2 x i64>, ptr %p, align 1
  ret <2 x i64> %v
bad:
  ret <2 x i64> zeroinitializer
}
define internal fastcc void @janus_ll_mem_w128(ptr noalias %mem, ptr noalias %harden, i64 %va, <2 x i64> %val) alwaysinline {
  %p = call fastcc ptr @janus_ll_resolve_ptr(ptr noalias %mem, ptr noalias %harden, i64 %va, i64 16, i1 true)
  %ok = icmp ne ptr %p, null
  br i1 %ok, label %do_st, label %bad
do_st:
  store <2 x i64> %val, ptr %p, align 1
  ret void
bad:
  ret void
}
""")
    return "\n".join(chunks)


def _emit_ll_harden_prologue(lines: List[str]) -> None:
    """Emit universal --harden canary (-11), OOB latch (-12), and step-budget (-15) checks."""
    lines.extend([
        "  %p_ch = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 2",
        "  %ch = load i64, ptr %p_ch, align 8",
        "  %p_ct = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 3",
        "  %ct = load i64, ptr %p_ct, align 8",
        f"  %c1 = icmp eq i64 %ch, {CANARY_HEAD}",
        f"  %c2 = icmp eq i64 %ct, {CANARY_TAIL}",
        "  %cok = and i1 %c1, %c2",
        "  br i1 %cok, label %chk_oob, label %trap_canary",
        "trap_canary:",
        "  %p_ec = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4",
        "  store i32 -11, ptr %p_ec, align 4",
        "  ret i32 -11",
        "chk_oob:",
        "  %p_le = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4",
        "  %le = load i32, ptr %p_le, align 4",
        "  %ok_le = icmp eq i32 %le, 0",
        "  br i1 %ok_le, label %chk_fuel, label %trap_prev",
        "trap_prev:",
        "  ret i32 %le",
        "chk_fuel:",
        "  %st = load i64, ptr %harden, align 8",
        "  %st1 = add i64 %st, 1",
        "  store i64 %st1, ptr %harden, align 8",
        "  %p_mb = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 1",
        "  %mb = load i64, ptr %p_mb, align 8",
        "  %fok = icmp ule i64 %st1, %mb",
        "  br i1 %fok, label %body, label %trap_fuel",
        "trap_fuel:",
        "  %p_ef = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4",
        "  store i32 -15, ptr %p_ef, align 4",
        "  ret i32 -15",
        "body:",
    ])


def _sext_bits(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


# ---------------------------------------------------------------------------
# ARM64 (AArch64) -> Direct Typed SSA LLVM-IR + Native 128-bit NEON Vectors
# ---------------------------------------------------------------------------
# %struct.JanusLlArm64Cpu = type { [32 x i64], [32 x <2 x i64>], i64, i64, i64, i64, i64, i64 }
#   0: x[32] (x0..x30, x31=SP)   1: v[32] (NEON 128-bit)
#   2: pc  3: n  4: z  5: c  6: v  7: halted

def _decode_arm64_cfg(driver: LoadedDriver) -> Tuple[Dict[int, int], List[int], Dict[int, List[Tuple[int, int]]]]:
    exec_ranges: List[Tuple[int, int]] = []
    for sec in driver.sections:
        if _is_exec_section(sec):
            lo = driver.image_base + sec.vaddr if sec.vaddr < driver.image_base else sec.vaddr
            hi = lo + max(sec.vsize, sec.raw_size)
            exec_ranges.append((lo, hi))
    if not exec_ranges:
        exec_ranges.append((driver.image_base, driver.image_base + len(driver.image)))

    def in_exec(va: int) -> bool:
        return (va & 3) == 0 and any(lo <= va < hi for lo, hi in exec_ranges)

    words: Dict[int, int] = {}
    leaders: Set[int] = {driver.entry_va}
    work: List[int] = [driver.entry_va]
    visited: Set[int] = set()

    def _is_arm64_term(va: int, w: int) -> Tuple[bool, List[int]]:
        nxt = va + 4
        # B / BL
        if ((w >> 26) & 0x1F) == 0b00101:
            tgt = (va + (_sext_bits(w & 0x3FFFFFF, 26) << 2)) & 0xFFFFFFFFFFFFFFFF
            is_bl = bool((w >> 31) & 1)
            return True, ([tgt, nxt] if is_bl else [tgt])
        # B.cond
        if ((w >> 24) & 0xFF) == 0b01010100 and ((w >> 4) & 1) == 0:
            tgt = (va + (_sext_bits((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
            return True, [tgt, nxt]
        # CBZ / CBNZ
        if ((w >> 25) & 0x3F) == 0b011010:
            tgt = (va + (_sext_bits((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
            return True, [tgt, nxt]
        # TBZ / TBNZ
        if ((w >> 25) & 0x3F) == 0b011011:
            tgt = (va + (_sext_bits((w >> 5) & 0x3FFF, 14) << 2)) & 0xFFFFFFFFFFFFFFFF
            return True, [tgt, nxt]
        # BR / BLR / RET
        if ((w >> 25) & 0x7F) == 0b1101011:
            opc = (w >> 21) & 0xF
            if opc == 1:  # BLR
                return True, [nxt]
            if opc in (0, 2):  # BR / RET
                return True, []
        # BRK / HLT
        if (w & 0xFFE0001F) in (0xD4200000, 0xD4400000):
            return True, []
        return False, []

    while work:
        cur = work.pop()
        if cur in visited or not in_exec(cur):
            continue
        while cur not in visited and in_exec(cur):
            visited.add(cur)
            off = _va_to_offset(driver, cur)
            if off is None or off + 4 > len(driver.image):
                break
            w = struct.unpack_from("<I", driver.image, off)[0]
            words[cur] = w
            term, tgts = _is_arm64_term(cur, w)
            if term:
                for t in tgts:
                    if in_exec(t):
                        leaders.add(t)
                        work.append(t)
                break
            cur += 4

    sorted_leaders = sorted(va for va in leaders if va in words)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[Tuple[int, int]]] = {}
    for lva in sorted_leaders:
        blist: List[Tuple[int, int]] = []
        va = lva
        while va in words:
            if blist and va in leader_set:
                break
            w = words[va]
            blist.append((va, w))
            term, _ = _is_arm64_term(va, w)
            if term:
                break
            va += 4
        blocks[lva] = blist
    return words, sorted_leaders, blocks


class _Arm64IrBuilder:
    def __init__(self, prefix: str, leader_set: Set[int], harden: bool) -> None:
        self.prefix = prefix
        self.leader_set = leader_set
        self.harden = harden
        self.lines: List[str] = []
        self.tid = 0
        self.vector_ops = 0

    def tmp(self, hint: str = "t") -> str:
        self.tid += 1
        return f"%{hint}{self.tid}"

    def emit(self, ln: str) -> None:
        self.lines.append(ln)

    def x_ptr(self, idx: int) -> str:
        p = self.tmp("xp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 0, i32 {idx}")
        return p

    def v_ptr(self, idx: int) -> str:
        p = self.tmp("vp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 1, i32 {idx}")
        return p

    def field_ptr(self, field: int) -> str:
        p = self.tmp("fp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 {field}")
        return p

    def r_gpr(self, reg: int, sf: int, allow_sp: bool = False) -> str:
        if reg == 31 and not allow_sp:
            return "0"
        v64 = self.tmp("r")
        self.emit(f"  {v64} = load i64, ptr {self.x_ptr(reg)}, align 8")
        if sf:
            return v64
        v32 = self.tmp("w")
        self.emit(f"  {v32} = trunc i64 {v64} to i32")
        return v32

    def w_gpr(self, reg: int, val: str, sf: int, allow_sp: bool = False) -> None:
        if reg == 31 and not allow_sp:
            return
        if not sf:
            z = self.tmp("zx")
            self.emit(f"  {z} = zext i32 {val} to i64")
            val = z
        self.emit(f"  store i64 {val}, ptr {self.x_ptr(reg)}, align 8")

    def r_vec(self, reg: int) -> str:
        v = self.tmp("v")
        self.emit(f"  {v} = load <2 x i64>, ptr {self.v_ptr(reg)}, align 8")
        return v

    def w_vec(self, reg: int, val: str) -> None:
        self.emit(f"  store <2 x i64> {val}, ptr {self.v_ptr(reg)}, align 8")

    def _set_nzcv(self, n: str, z: str, c: str, v: str) -> None:
        for fld, bit in ((3, n), (4, z), (5, c), (6, v)):
            if bit in ("0", "1"):
                self.emit(f"  store i64 {bit}, ptr {self.field_ptr(fld)}, align 8")
            else:
                zx = self.tmp("fl")
                self.emit(f"  {zx} = zext i1 {bit} to i64")
                self.emit(f"  store i64 {zx}, ptr {self.field_ptr(fld)}, align 8")

    def set_flags_add(self, a: str, b: str, res: str, bits: int) -> None:
        n = self.tmp("n"); z = self.tmp("z"); c = self.tmp("c")
        x1 = self.tmp("x1"); x2 = self.tmp("x2"); na = self.tmp("na"); ov = self.tmp("ov")
        self.emit(f"  {n} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {z} = icmp eq i{bits} {res}, 0")
        self.emit(f"  {c} = icmp ult i{bits} {res}, {a}")
        self.emit(f"  {x1} = xor i{bits} {a}, {res}")
        self.emit(f"  {x2} = xor i{bits} {b}, {res}")
        self.emit(f"  {na} = and i{bits} {x1}, {x2}")
        self.emit(f"  {ov} = icmp slt i{bits} {na}, 0")
        self._set_nzcv(n, z, c, ov)

    def set_flags_sub(self, a: str, b: str, res: str, bits: int) -> None:
        n = self.tmp("n"); z = self.tmp("z"); c = self.tmp("c")
        x1 = self.tmp("x1"); x2 = self.tmp("x2"); na = self.tmp("na"); ov = self.tmp("ov")
        self.emit(f"  {n} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {z} = icmp eq i{bits} {res}, 0")
        # ARM64 SUBS sets C = NOT borrow = (a >=u b)
        self.emit(f"  {c} = icmp uge i{bits} {a}, {b}")
        self.emit(f"  {x1} = xor i{bits} {a}, {b}")
        self.emit(f"  {x2} = xor i{bits} {a}, {res}")
        self.emit(f"  {na} = and i{bits} {x1}, {x2}")
        self.emit(f"  {ov} = icmp slt i{bits} {na}, 0")
        self._set_nzcv(n, z, c, ov)

    def set_flags_logic(self, res: str, bits: int) -> None:
        n = self.tmp("n"); z = self.tmp("z")
        self.emit(f"  {n} = icmp slt i{bits} {res}, 0")
        self.emit(f"  {z} = icmp eq i{bits} {res}, 0")
        self._set_nzcv(n, z, "0", "0")

    def eval_cond(self, cond: int) -> str:
        def ld(fld: int) -> str:
            v = self.tmp("f"); b = self.tmp("b")
            self.emit(f"  {v} = load i64, ptr {self.field_ptr(fld)}, align 8")
            self.emit(f"  {b} = icmp ne i64 {v}, 0")
            return b
        base = cond >> 1
        if base == 0:   res = ld(4)                                      # EQ: Z==1
        elif base == 1: res = ld(5)                                      # CS/HS: C==1
        elif base == 2: res = ld(3)                                      # MI: N==1
        elif base == 3: res = ld(6)                                      # VS: V==1
        elif base == 4:                                                  # HI: C==1 && Z==0
            c1 = ld(5); z1 = ld(4); nz = self.tmp("nz"); res = self.tmp("hi")
            self.emit(f"  {nz} = xor i1 {z1}, true")
            self.emit(f"  {res} = and i1 {c1}, {nz}")
        elif base == 5:                                                  # GE: N==V
            n1 = ld(3); v1 = ld(6); res = self.tmp("ge")
            self.emit(f"  {res} = icmp eq i1 {n1}, {v1}")
        elif base == 6:                                                  # GT: Z==0 && N==V
            z1 = ld(4); n1 = ld(3); v1 = ld(6); nz = self.tmp("nz"); eq = self.tmp("eq"); res = self.tmp("gt")
            self.emit(f"  {nz} = xor i1 {z1}, true")
            self.emit(f"  {eq} = icmp eq i1 {n1}, {v1}")
            self.emit(f"  {res} = and i1 {nz}, {eq}")
        else:
            return "true"
        if (cond & 1) and cond != 15:
            inv = self.tmp("ci")
            self.emit(f"  {inv} = xor i1 {res}, true")
            return inv
        return res

    def _apply_shift(self, val: str, shift: int, amt: int, bits: int) -> str:
        if amt == 0:
            return val
        amt &= (bits - 1)
        r = self.tmp("sh")
        if shift == 0:   self.emit(f"  {r} = shl i{bits} {val}, {amt}")
        elif shift == 1: self.emit(f"  {r} = lshr i{bits} {val}, {amt}")
        elif shift == 2: self.emit(f"  {r} = ashr i{bits} {val}, {amt}")
        else:            self.emit(f"  {r} = call i{bits} @llvm.fshr.i{bits}(i{bits} {val}, i{bits} {val}, i{bits} {amt})")
        return r

    def tail_to(self, target_va: int) -> None:
        if target_va in self.leader_set:
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_bb_{target_va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
        else:
            self.emit(f"  store i64 {target_va}, ptr {self.field_ptr(2)}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")

    def emit_word(self, va: int, w: int) -> bool:
        from .lift_arm64 import _decode_bitmasks

        # NOP / HINT / barriers
        if w == 0xD503201F or (w & 0xFFFFF01F) == 0xD503201F or (w >> 12) == 0xD5033:
            return False

        # --- Native 128-bit NEON SIMD Vector Ops (Q=1) ---
        if ((w >> 30) & 1) == 1:
            rd = w & 31; rn = (w >> 5) & 31; rm = (w >> 16) & 31
            # ADD.4S / ADD.2D / SUB.4S / SUB.2D / MUL.4S
            if (w & 0xBF20FC00) in (0x0E208400, 0x2E208400, 0x0E209C00):
                sz = (w >> 22) & 3
                u_bit = (w >> 29) & 1
                is_mul = (w & 0xBF20FC00) == 0x0E209C00
                va_v = self.r_vec(rn); vb_v = self.r_vec(rm)
                if sz == 2:
                    a4 = self.tmp("a4"); b4 = self.tmp("b4"); r4 = self.tmp("r4"); out = self.tmp("vo")
                    op = "mul" if is_mul else ("sub" if u_bit else "add")
                    self.emit(f"  {a4} = bitcast <2 x i64> {va_v} to <4 x i32>")
                    self.emit(f"  {b4} = bitcast <2 x i64> {vb_v} to <4 x i32>")
                    self.emit(f"  {r4} = {op} <4 x i32> {a4}, {b4}")
                    self.emit(f"  {out} = bitcast <4 x i32> {r4} to <2 x i64>")
                    self.w_vec(rd, out); self.vector_ops += 1
                    return False
                if sz == 3 and not is_mul:
                    op = "sub" if u_bit else "add"
                    out = self.tmp("vo")
                    self.emit(f"  {out} = {op} <2 x i64> {va_v}, {vb_v}")
                    self.w_vec(rd, out); self.vector_ops += 1
                    return False
            # AND / BIC / ORR / EOR .16B
            if (w & 0xBFE0FC00) in (0x0E201C00, 0x0E601C00, 0x0EA01C00, 0x2E201C00):
                m = w & 0xBFE0FC00
                va_v = self.r_vec(rn); vb_v = self.r_vec(rm)
                if m == 0x0E601C00:  # BIC
                    nb = self.tmp("nb"); out = self.tmp("vo")
                    self.emit(f"  {nb} = xor <2 x i64> {vb_v}, <i64 -1, i64 -1>")
                    self.emit(f"  {out} = and <2 x i64> {va_v}, {nb}")
                else:
                    op = {0x0E201C00: "and", 0x0EA01C00: "or", 0x2E201C00: "xor"}[m]
                    out = self.tmp("vo")
                    self.emit(f"  {out} = {op} <2 x i64> {va_v}, {vb_v}")
                self.w_vec(rd, out); self.vector_ops += 1
                return False
            # FADD / FSUB / FMUL / FDIV (.4S / .2D)
            if (w & 0xBFA0FC00) in (0x0E20D400, 0x0EA0D400, 0x2E20DC00, 0x2E20FC00):
                m = w & 0xBFA0FC00
                sz = (w >> 22) & 1
                op = {0x0E20D400: "fadd", 0x0EA0D400: "fsub", 0x2E20DC00: "fmul", 0x2E20FC00: "fdiv"}[m]
                vty = "<2 x double>" if sz else "<4 x float>"
                va_v = self.r_vec(rn); vb_v = self.r_vec(rm)
                ca = self.tmp("fa"); cb = self.tmp("fb"); cr = self.tmp("fr"); out = self.tmp("vo")
                self.emit(f"  {ca} = bitcast <2 x i64> {va_v} to {vty}")
                self.emit(f"  {cb} = bitcast <2 x i64> {vb_v} to {vty}")
                self.emit(f"  {cr} = {op} {vty} {ca}, {cb}")
                self.emit(f"  {out} = bitcast {vty} {cr} to <2 x i64>")
                self.w_vec(rd, out); self.vector_ops += 1
                return False
            # DUP Vd.4S/2D, Rn
            if (w & 0xBFE0FC00) == 0x0E000C00:
                imm5 = (w >> 16) & 0x1F
                if imm5 == 4:  # .4S
                    s32 = self.r_gpr(rn, 0)
                    v0 = self.tmp("d0"); v1 = self.tmp("d1"); out = self.tmp("vo")
                    self.emit(f"  {v0} = insertelement <4 x i32> undef, i32 {s32}, i32 0")
                    self.emit(f"  {v1} = shufflevector <4 x i32> {v0}, <4 x i32> undef, <4 x i32> zeroinitializer")
                    self.emit(f"  {out} = bitcast <4 x i32> {v1} to <2 x i64>")
                    self.w_vec(rd, out); self.vector_ops += 1
                    return False
                if imm5 == 8:  # .2D
                    s64 = self.r_gpr(rn, 1)
                    v0 = self.tmp("d0"); out = self.tmp("vo")
                    self.emit(f"  {v0} = insertelement <2 x i64> undef, i64 {s64}, i32 0")
                    self.emit(f"  {out} = shufflevector <2 x i64> {v0}, <2 x i64> undef, <2 x i32> zeroinitializer")
                    self.w_vec(rd, out); self.vector_ops += 1
                    return False

        # --- SIMD/FP 128-bit Q Load/Store (unsigned offset / unscaled / pre / post) ---
        if ((w >> 24) & 0x3F) == 0x3D and ((w >> 30) & 3) == 0 and ((w >> 22) & 3) in (2, 3):
            is_ld = ((w >> 22) & 3) == 3
            imm12 = ((w >> 10) & 0xFFF) * 16
            rn = (w >> 5) & 31; rt = w & 31
            base = self.r_gpr(rn, 1, allow_sp=True)
            ea = self.tmp("ea"); self.emit(f"  {ea} = add i64 {base}, {imm12}")
            if is_ld:
                vv = self.tmp("ql"); self.emit(f"  {vv} = call fastcc <2 x i64> @janus_ll_mem_r128(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
                self.w_vec(rt, vv)
            else:
                self.emit(f"  call fastcc void @janus_ll_mem_w128(ptr noalias %mem, ptr noalias %harden, i64 {ea}, <2 x i64> {self.r_vec(rt)})")
            self.vector_ops += 1
            return False

        if ((w >> 24) & 0x3F) == 0x3C and ((w >> 30) & 3) == 0 and ((w >> 22) & 3) in (2, 3) and ((w >> 21) & 1) == 0:
            is_ld = ((w >> 22) & 3) == 3
            mode = (w >> 10) & 3
            imm9 = _sext_bits((w >> 12) & 0x1FF, 9)
            rn = (w >> 5) & 31; rt = w & 31
            base = self.r_gpr(rn, 1, allow_sp=True)
            if mode == 1:  # post-index
                ea = base
            else:
                ea = self.tmp("ea"); self.emit(f"  {ea} = add i64 {base}, {imm9}")
            if is_ld:
                vv = self.tmp("ql"); self.emit(f"  {vv} = call fastcc <2 x i64> @janus_ll_mem_r128(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
                self.w_vec(rt, vv)
            else:
                self.emit(f"  call fastcc void @janus_ll_mem_w128(ptr noalias %mem, ptr noalias %harden, i64 {ea}, <2 x i64> {self.r_vec(rt)})")
            if mode in (1, 3):
                nb = self.tmp("nb"); self.emit(f"  {nb} = add i64 {base}, {imm9}")
                self.w_gpr(rn, nb, 1, allow_sp=True)
            self.vector_ops += 1
            return False

        # --- MOVZ / MOVN / MOVK ---
        if ((w >> 23) & 0x3F) == 0b100101:
            sf = (w >> 31) & 1; opc = (w >> 29) & 3; hw = (w >> 21) & 3
            imm16 = (w >> 5) & 0xFFFF; rd = w & 31
            bits = 64 if sf else 32
            sh = hw * 16
            if opc == 2:  # MOVZ
                self.w_gpr(rd, str((imm16 << sh) & ((1 << bits) - 1)), sf)
                return False
            if opc == 0:  # MOVN
                val = (~(imm16 << sh)) & ((1 << bits) - 1)
                self.w_gpr(rd, str(val), sf)
                return False
            if opc == 3:  # MOVK
                cur = self.r_gpr(rd, sf)
                clrm = (~(0xFFFF << sh)) & ((1 << bits) - 1)
                c1 = self.tmp("mkc"); c2 = self.tmp("mko")
                self.emit(f"  {c1} = and i{bits} {cur}, {clrm}")
                self.emit(f"  {c2} = or i{bits} {c1}, {(imm16 << sh) & ((1 << bits) - 1)}")
                self.w_gpr(rd, c2, sf)
                return False

        # --- ADR / ADRP ---
        if ((w >> 24) & 0x1F) == 0b10000:
            is_p = bool((w >> 31) & 1)
            imm = _sext_bits((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
            rd = w & 31
            res = (((va & ~0xFFF) + (imm << 12)) if is_p else (va + imm)) & 0xFFFFFFFFFFFFFFFF
            self.w_gpr(rd, str(res), 1)
            return False

        # --- ADD / ADDS / SUB / SUBS (Immediate) ---
        if ((w >> 24) & 0x1F) == 0b10001:
            sf = (w >> 31) & 1; op = (w >> 30) & 1; s_bit = (w >> 29) & 1
            sh = (w >> 22) & 1; imm12 = (w >> 10) & 0xFFF; rn = (w >> 5) & 31; rd = w & 31
            bits = 64 if sf else 32
            imm = (imm12 << 12) if sh else imm12
            a = self.r_gpr(rn, sf, allow_sp=True)
            r = self.tmp("ari")
            self.emit(f"  {r} = {'sub' if op else 'add'} i{bits} {a}, {imm}")
            if s_bit:
                if op: self.set_flags_sub(a, str(imm), r, bits)
                else:  self.set_flags_add(a, str(imm), r, bits)
                self.w_gpr(rd, r, sf, allow_sp=False)
            else:
                self.w_gpr(rd, r, sf, allow_sp=True)
            return False

        # --- ADD / ADDS / SUB / SUBS (Shifted Register) ---
        if ((w >> 24) & 0x1F) == 0b01011 and ((w >> 21) & 1) == 0:
            sf = (w >> 31) & 1; op = (w >> 30) & 1; s_bit = (w >> 29) & 1
            shift = (w >> 22) & 3; rm = (w >> 16) & 31; imm6 = (w >> 10) & 0x3F
            rn = (w >> 5) & 31; rd = w & 31; bits = 64 if sf else 32
            a = self.r_gpr(rn, sf)
            b = self._apply_shift(self.r_gpr(rm, sf), shift, imm6, bits)
            r = self.tmp("arr")
            self.emit(f"  {r} = {'sub' if op else 'add'} i{bits} {a}, {b}")
            if s_bit:
                if op: self.set_flags_sub(a, b, r, bits)
                else:  self.set_flags_add(a, b, r, bits)
            self.w_gpr(rd, r, sf)
            return False

        # --- AND / ORR / EOR / ANDS (Shifted Register) ---
        if ((w >> 24) & 0x1F) == 0b01010:
            sf = (w >> 31) & 1; opc = (w >> 29) & 3; shift = (w >> 22) & 3; inv_n = (w >> 21) & 1
            rm = (w >> 16) & 31; imm6 = (w >> 10) & 0x3F; rn = (w >> 5) & 31; rd = w & 31
            bits = 64 if sf else 32
            a = self.r_gpr(rn, sf)
            b = self._apply_shift(self.r_gpr(rm, sf), shift, imm6, bits)
            if inv_n:
                nb = self.tmp("not"); self.emit(f"  {nb} = xor i{bits} {b}, -1"); b = nb
            op = {0: "and", 1: "or", 2: "xor", 3: "and"}[opc]
            r = self.tmp("log")
            self.emit(f"  {r} = {op} i{bits} {a}, {b}")
            if opc == 3:
                self.set_flags_logic(r, bits)
            self.w_gpr(rd, r, sf)
            return False

        # --- AND / ORR / EOR / ANDS (Immediate) ---
        if ((w >> 23) & 0x3F) == 0b100100:
            sf = (w >> 31) & 1; opc = (w >> 29) & 3; n_bit = (w >> 22) & 1
            immr = (w >> 16) & 0x3F; imms = (w >> 10) & 0x3F; rn = (w >> 5) & 31; rd = w & 31
            bits = 64 if sf else 32
            bm = _decode_bitmasks(sf, n_bit, imms, immr, True)
            if bm is not None:
                imm_v = bm[0]
                a = self.r_gpr(rn, sf)
                op = {0: "and", 1: "or", 2: "xor", 3: "and"}[opc]
                r = self.tmp("logi")
                self.emit(f"  {r} = {op} i{bits} {a}, {imm_v}")
                if opc == 3:
                    self.set_flags_logic(r, bits)
                    self.w_gpr(rd, r, sf, allow_sp=False)
                else:
                    self.w_gpr(rd, r, sf, allow_sp=True)
                return False

        # --- UBFM / SBFM (LSL/LSR/ASR/UXT/SXT) ---
        if ((w >> 23) & 0x3F) == 0b100110 and ((w >> 29) & 3) in (0, 2):
            sf = (w >> 31) & 1; opc = (w >> 29) & 3; immr = (w >> 16) & 0x3F; imms = (w >> 10) & 0x3F
            rn = (w >> 5) & 31; rd = w & 31; bits = 64 if sf else 32
            src = self.r_gpr(rn, sf)
            if opc == 2:  # UBFM
                if imms == bits - 1:
                    r = self.tmp("lsr"); self.emit(f"  {r} = lshr i{bits} {src}, {immr}")
                elif imms + 1 == immr:
                    sh = (bits - immr) & (bits - 1)
                    r = self.tmp("lsl"); self.emit(f"  {r} = shl i{bits} {src}, {sh}")
                else:
                    wlen = (imms - immr + 1) & (bits - 1)
                    mask = ((1 << wlen) - 1) if wlen else ((1 << bits) - 1)
                    t1 = self.tmp("ub1"); r = self.tmp("ub2")
                    self.emit(f"  {t1} = lshr i{bits} {src}, {immr}")
                    self.emit(f"  {r} = and i{bits} {t1}, {mask}")
            else:  # SBFM
                if imms == bits - 1:
                    r = self.tmp("asr"); self.emit(f"  {r} = ashr i{bits} {src}, {immr}")
                else:
                    shl_amt = (bits - 1 - imms) & (bits - 1)
                    shr_amt = (shl_amt + immr) & (bits - 1)
                    t1 = self.tmp("sb1"); r = self.tmp("sb2")
                    self.emit(f"  {t1} = shl i{bits} {src}, {shl_amt}")
                    self.emit(f"  {r} = ashr i{bits} {t1}, {shr_amt}")
            self.w_gpr(rd, r, sf)
            return False

        # --- Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV ---
        if ((w >> 21) & 0xFF) == 0b11010110 and ((w >> 29) & 3) == 0:
            sf = (w >> 31) & 1; rm = (w >> 16) & 31; opc = (w >> 10) & 0x3F
            rn = (w >> 5) & 31; rd = w & 31; bits = 64 if sf else 32
            a = self.r_gpr(rn, sf); b = self.r_gpr(rm, sf)
            if opc in (8, 9, 10, 11):
                cm = self.tmp("cm"); r = self.tmp("sv")
                self.emit(f"  {cm} = and i{bits} {b}, {bits - 1}")
                if opc == 8:   self.emit(f"  {r} = shl i{bits} {a}, {cm}")
                elif opc == 9: self.emit(f"  {r} = lshr i{bits} {a}, {cm}")
                elif opc == 10: self.emit(f"  {r} = ashr i{bits} {a}, {cm}")
                else:          self.emit(f"  {r} = call i{bits} @llvm.fshr.i{bits}(i{bits} {a}, i{bits} {a}, i{bits} {cm})")
                self.w_gpr(rd, r, sf)
                return False
            if opc in (2, 3):
                is_z = self.tmp("dz"); safe_b = self.tmp("sb"); q = self.tmp("dv"); r = self.tmp("dr")
                self.emit(f"  {is_z} = icmp eq i{bits} {b}, 0")
                self.emit(f"  {safe_b} = select i1 {is_z}, i{bits} 1, i{bits} {b}")
                self.emit(f"  {q} = {'udiv' if opc == 2 else 'sdiv'} i{bits} {a}, {safe_b}")
                self.emit(f"  {r} = select i1 {is_z}, i{bits} 0, i{bits} {q}")
                self.w_gpr(rd, r, sf)
                return False

        # --- MADD / MSUB / MUL ---
        if ((w >> 21) & 0xFF) == 0b11011000 and ((w >> 29) & 3) == 0:
            sf = (w >> 31) & 1; rm = (w >> 16) & 31; o0 = (w >> 15) & 1
            ra = (w >> 10) & 31; rn = (w >> 5) & 31; rd = w & 31; bits = 64 if sf else 32
            a = self.r_gpr(rn, sf); b = self.r_gpr(rm, sf); acc = self.r_gpr(ra, sf)
            p = self.tmp("mp"); r = self.tmp("ma")
            self.emit(f"  {p} = mul i{bits} {a}, {b}")
            self.emit(f"  {r} = {'sub' if o0 else 'add'} i{bits} {acc}, {p}")
            self.w_gpr(rd, r, sf)
            return False

        # --- CSEL / CSINC / CSINV / CSNEG ---
        if ((w >> 21) & 0xFF) == 0b11010100 and ((w >> 11) & 1) == 0 and ((w >> 29) & 1) == 0:
            sf = (w >> 31) & 1; op = (w >> 30) & 1; rm = (w >> 16) & 31
            cond = (w >> 12) & 0xF; o2 = (w >> 10) & 1; rn = (w >> 5) & 31; rd = w & 31
            bits = 64 if sf else 32
            c_v = self.eval_cond(cond)
            a = self.r_gpr(rn, sf); b = self.r_gpr(rm, sf)
            if op:
                nb = self.tmp("ci"); self.emit(f"  {nb} = xor i{bits} {b}, -1"); b = nb
            if o2:
                ib = self.tmp("ca"); self.emit(f"  {ib} = add i{bits} {b}, 1"); b = ib
            r = self.tmp("cs")
            self.emit(f"  {r} = select i1 {c_v}, i{bits} {a}, i{bits} {b}")
            self.w_gpr(rd, r, sf)
            return False

        # --- GPR LDR / STR (unsigned offset) ---
        if ((w >> 24) & 0x3F) == 0x39:
            size = (w >> 30) & 3; opc = (w >> 22) & 3; imm12 = (w >> 10) & 0xFFF
            rn = (w >> 5) & 31; rt = w & 31
            bits = 8 << size
            ea = self.tmp("ea")
            self.emit(f"  {ea} = add i64 {self.r_gpr(rn, 1, allow_sp=True)}, {imm12 << size}")
            if opc == 0:  # STR
                v = self.r_gpr(rt, 1 if bits == 64 else 0)
                if bits < 32:
                    t = self.tmp("st"); self.emit(f"  {t} = trunc i32 {v} to i{bits}"); v = t
                self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea}, i{bits} {v})")
            else:  # LDR / LDRS
                mv = self.tmp("ld")
                self.emit(f"  {mv} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
                if opc == 1:
                    if bits < 32:
                        z = self.tmp("lz"); self.emit(f"  {z} = zext i{bits} {mv} to i32"); self.w_gpr(rt, z, 0)
                    else:
                        self.w_gpr(rt, mv, 1 if bits == 64 else 0)
                else:
                    sf_d = 1 if opc == 2 else 0
                    db = 64 if sf_d else 32
                    sx = self.tmp("ls"); self.emit(f"  {sx} = sext i{bits} {mv} to i{db}")
                    self.w_gpr(rt, sx, sf_d)
            return False

        # --- GPR LDR / STR (unscaled / pre / post) ---
        if ((w >> 24) & 0x3F) == 0x38 and ((w >> 21) & 1) == 0:
            size = (w >> 30) & 3; opc = (w >> 22) & 3; mode = (w >> 10) & 3
            imm9 = _sext_bits((w >> 12) & 0x1FF, 9); rn = (w >> 5) & 31; rt = w & 31
            bits = 8 << size
            base = self.r_gpr(rn, 1, allow_sp=True)
            ea = base if mode == 1 else self.tmp("ea")
            if mode != 1:
                self.emit(f"  {ea} = add i64 {base}, {imm9}")
            if opc == 0:
                v = self.r_gpr(rt, 1 if bits == 64 else 0)
                if bits < 32:
                    t = self.tmp("st"); self.emit(f"  {t} = trunc i32 {v} to i{bits}"); v = t
                self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea}, i{bits} {v})")
            else:
                mv = self.tmp("ld")
                self.emit(f"  {mv} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
                if opc == 1:
                    if bits < 32:
                        z = self.tmp("lz"); self.emit(f"  {z} = zext i{bits} {mv} to i32"); self.w_gpr(rt, z, 0)
                    else:
                        self.w_gpr(rt, mv, 1 if bits == 64 else 0)
                else:
                    sf_d = 1 if opc == 2 else 0; db = 64 if sf_d else 32
                    sx = self.tmp("ls"); self.emit(f"  {sx} = sext i{bits} {mv} to i{db}")
                    self.w_gpr(rt, sx, sf_d)
            if mode in (1, 3):
                nb = self.tmp("nb"); self.emit(f"  {nb} = add i64 {base}, {imm9}")
                self.w_gpr(rn, nb, 1, allow_sp=True)
            return False

        # --- LDP / STP (64-bit / 32-bit GPR) ---
        if ((w >> 25) & 0x1F) == 0b10100 and ((w >> 26) & 1) == 0:
            opc = (w >> 30) & 3; mode = (w >> 23) & 3; is_ld = (w >> 22) & 1
            imm7 = _sext_bits((w >> 15) & 0x7F, 7)
            rt2 = (w >> 10) & 31; rn = (w >> 5) & 31; rt = w & 31
            sf = 1 if opc == 2 else 0; bits = 64 if sf else 32; step = 8 if sf else 4
            disp = imm7 * step
            base = self.r_gpr(rn, 1, allow_sp=True)
            ea1 = base if mode == 1 else self.tmp("ea1")
            if mode != 1:
                self.emit(f"  {ea1} = add i64 {base}, {disp}")
            ea2 = self.tmp("ea2"); self.emit(f"  {ea2} = add i64 {ea1}, {step}")
            if is_ld:
                v1 = self.tmp("p1"); v2 = self.tmp("p2")
                self.emit(f"  {v1} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea1})")
                self.emit(f"  {v2} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea2})")
                self.w_gpr(rt, v1, sf); self.w_gpr(rt2, v2, sf)
            else:
                self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea1}, i{bits} {self.r_gpr(rt, sf)})")
                self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea2}, i{bits} {self.r_gpr(rt2, sf)})")
            if mode in (1, 3):
                nb = self.tmp("nb"); self.emit(f"  {nb} = add i64 {base}, {disp}")
                self.w_gpr(rn, nb, 1, allow_sp=True)
            return False

        # --- SVC (Linux ARM64 syscall) ---
        if (w & 0xFFE0001F) == 0xD4000001:
            sc = self.tmp("sc")
            self.emit(f"  {sc} = call i32 @janus_ll_arm64_syscall(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            ih = self.tmp("sh")
            self.emit(f"  {ih} = icmp ne i32 {sc}, 0")
            lh = f"svc_h_{self.tid}"; lc = f"svc_c_{self.tid}"
            self.emit(f"  br i1 {ih}, label %{lh}, label %{lc}")
            self.emit(f"{lh}:\n  ret i32 {sc}\n{lc}:")
            return False

        # --- B / BL ---
        if ((w >> 26) & 0x1F) == 0b00101:
            tgt = (va + (_sext_bits(w & 0x3FFFFFF, 26) << 2)) & 0xFFFFFFFFFFFFFFFF
            if (w >> 31) & 1:
                self.w_gpr(30, str(va + 4), 1)
            self.tail_to(tgt)
            return True

        # --- B.cond ---
        if ((w >> 24) & 0xFF) == 0b01010100 and ((w >> 4) & 1) == 0:
            tgt = (va + (_sext_bits((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
            c_v = self.eval_cond(w & 0xF)
            lt = f"bc_t_{self.tid}"; lf = f"bc_f_{self.tid}"
            self.emit(f"  br i1 {c_v}, label %{lt}, label %{lf}")
            self.emit(f"{lt}:"); self.tail_to(tgt)
            self.emit(f"{lf}:"); self.tail_to(va + 4)
            return True

        # --- CBZ / CBNZ ---
        if ((w >> 25) & 0x3F) == 0b011010:
            sf = (w >> 31) & 1; is_nz = bool((w >> 24) & 1); rt = w & 31; bits = 64 if sf else 32
            tgt = (va + (_sext_bits((w >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
            v = self.r_gpr(rt, sf); cond = self.tmp("cb")
            self.emit(f"  {cond} = icmp {'ne' if is_nz else 'eq'} i{bits} {v}, 0")
            lt = f"cb_t_{self.tid}"; lf = f"cb_f_{self.tid}"
            self.emit(f"  br i1 {cond}, label %{lt}, label %{lf}")
            self.emit(f"{lt}:"); self.tail_to(tgt)
            self.emit(f"{lf}:"); self.tail_to(va + 4)
            return True

        # --- TBZ / TBNZ ---
        if ((w >> 25) & 0x3F) == 0b011011:
            b5 = (w >> 31) & 1; is_nz = bool((w >> 24) & 1); bit = (b5 << 5) | ((w >> 19) & 0x1F)
            rt = w & 31; tgt = (va + (_sext_bits((w >> 5) & 0x3FFF, 14) << 2)) & 0xFFFFFFFFFFFFFFFF
            v = self.r_gpr(rt, 1); sh = self.tmp("tb"); m = self.tmp("tm"); cond = self.tmp("tc")
            self.emit(f"  {sh} = lshr i64 {v}, {bit}")
            self.emit(f"  {m} = and i64 {sh}, 1")
            self.emit(f"  {cond} = icmp {'ne' if is_nz else 'eq'} i64 {m}, 0")
            lt = f"tb_t_{self.tid}"; lf = f"tb_f_{self.tid}"
            self.emit(f"  br i1 {cond}, label %{lt}, label %{lf}")
            self.emit(f"{lt}:"); self.tail_to(tgt)
            self.emit(f"{lf}:"); self.tail_to(va + 4)
            return True

        # --- BR / BLR / RET ---
        if ((w >> 25) & 0x7F) == 0b1101011:
            opc = (w >> 21) & 0xF; rn = (w >> 5) & 31
            tgt = self.r_gpr(rn, 1)
            if opc == 1:
                self.w_gpr(30, str(va + 4), 1)
            if opc == 2:
                isr = self.tmp("isr")
                self.emit(f"  {isr} = icmp eq i64 {tgt}, {RET_SENTINEL}")
                ldone = f"ret_d_{self.tid}"; ldisp = f"ret_c_{self.tid}"
                self.emit(f"  br i1 {isr}, label %{ldone}, label %{ldisp}")
                self.emit(f"{ldone}:\n  ret i32 0\n{ldisp}:")
            self.emit(f"  store i64 {tgt}, ptr {self.field_ptr(2)}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
            return True

        raise ValueError(f"Unsupported ARM64 instruction in LLVM-IR backend at 0x{va:x}: 0x{w:08x}")


def lift_arm64_to_llvm_ir(
    driver: LoadedDriver,
    *,
    prefix: str = "janus_ll",
    harden: bool = True,
) -> LlvmIrLiftResult:
    """Lift an AArch64 LoadedDriver directly into typed SSA LLVM IR with native 128-bit NEON vectors."""
    words, leaders, blocks = _decode_arm64_cfg(driver)
    leader_set = set(leaders)
    header = f"""; JANUS-AOT v2.1.0 Direct LLVM-IR ARM64 Module ({driver.name})
; noalias arenas + musttail CFG + native 128-bit NEON <4 x i32>/<2 x i64>/<4 x float>/<2 x double> + --harden={harden}

%struct.JanusLlArm64Cpu = type {{ [32 x i64], [32 x <2 x i64>], i64, i64, i64, i64, i64, i64 }}
%struct.JanusLlMem = type {{ ptr, i64, i64, ptr, i64, i64 }}
%struct.JanusLlHarden = type {{ i64, i64, i64, i64, i32, i32 }}

declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i64 @llvm.fshr.i64(i64, i64, i64)
declare i32 @janus_ll_arm64_syscall(ptr noalias, ptr noalias, ptr noalias)
"""
    fn_chunks: List[str] = []
    total_vec = 0
    for lva in leaders:
        b = _Arm64IrBuilder(prefix, leader_set, harden)
        b.emit(f"define internal fastcc i32 @{prefix}_bb_{lva:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{")
        b.emit("entry:")
        if harden:
            _emit_ll_harden_prologue(b.lines)
        terminated = False
        blist = blocks[lva]
        for iva, iw in blist:
            terminated = b.emit_word(iva, iw)
            if terminated:
                break
        if not terminated:
            b.tail_to(blist[-1][0] + 4)
        b.emit("}")
        total_vec += b.vector_ops
        fn_chunks.append("\n".join(b.lines))

    sw_cases = "\n".join(f"    i64 {va}, label %tgt_{va:016x}" for va in leaders)
    sw_blocks = "\n".join(
        f"tgt_{va:016x}:\n"
        f"  %r_{va:016x} = musttail call fastcc i32 @{prefix}_bb_{va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)\n"
        f"  ret i32 %r_{va:016x}"
        for va in leaders
    )
    dispatcher = f"""
define internal fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{
entry:
  %p_pc = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 2
  %pc = load i64, ptr %p_pc, align 8
  %is_done = icmp eq i64 %pc, {RET_SENTINEL}
  br i1 %is_done, label %done, label %sw
done:
  ret i32 0
sw:
  switch i64 %pc, label %cfi_trap [
{sw_cases}
  ]
{sw_blocks}
cfi_trap:
  %p_ecfi = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4
  store i32 -13, ptr %p_ecfi, align 4
  ret i32 -13
}}

define i32 @{prefix}_entry(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden, i64 %start_va) {{
entry:
  %p_lr = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 0, i32 30
  store i64 {RET_SENTINEL}, ptr %p_lr, align 8
  %p_pc = getelementptr inbounds %struct.JanusLlArm64Cpu, ptr %cpu, i32 0, i32 2
  store i64 %start_va, ptr %p_pc, align 8
  %rc = call fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)
  ret i32 %rc
}}
"""
    ir_full = header + _emit_ll_mem_helpers() + "\n\n" + "\n\n".join(fn_chunks) + "\n" + dispatcher
    return LlvmIrLiftResult(
        prefix=prefix,
        arch="arm64",
        entry_va=driver.entry_va,
        insn_count=len(words),
        block_count=len(leaders),
        vector_ops_emitted=total_vec,
        harden=harden,
        ir_source=ir_full,
        cfi_targets=tuple(leaders),
        input_sha256=driver.sha256,
    )


# ---------------------------------------------------------------------------
# RISC-V 64 (RV64IMAC) -> Direct Typed SSA LLVM-IR
# ---------------------------------------------------------------------------
# %struct.JanusLlRv64Cpu = type { [32 x i64], i64, i64 }  (0: x[32], 1: pc, 2: halted)

class _Rv64IrBuilder:
    def __init__(self, prefix: str, leader_set: Set[int], harden: bool) -> None:
        self.prefix = prefix
        self.leader_set = leader_set
        self.harden = harden
        self.lines: List[str] = []
        self.tid = 0

    def tmp(self, hint: str = "t") -> str:
        self.tid += 1
        return f"%{hint}{self.tid}"

    def emit(self, ln: str) -> None:
        self.lines.append(ln)

    def x_ptr(self, reg: int) -> str:
        p = self.tmp("xp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlRv64Cpu, ptr %cpu, i32 0, i32 0, i32 {reg}")
        return p

    def pc_ptr(self) -> str:
        p = self.tmp("pp")
        self.emit(f"  {p} = getelementptr inbounds %struct.JanusLlRv64Cpu, ptr %cpu, i32 0, i32 1")
        return p

    def r(self, reg: int) -> str:
        if (reg & 31) == 0:
            return "0"
        v = self.tmp("r")
        self.emit(f"  {v} = load i64, ptr {self.x_ptr(reg & 31)}, align 8")
        return v

    def w(self, reg: int, val: str) -> None:
        if (reg & 31) == 0:
            return
        self.emit(f"  store i64 {val}, ptr {self.x_ptr(reg & 31)}, align 8")

    def tail_to(self, target_va: int) -> None:
        if target_va in self.leader_set:
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_bb_{target_va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
        else:
            self.emit(f"  store i64 {target_va}, ptr {self.pc_ptr()}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")

    def emit_insn(self, ins: Any) -> bool:
        op = ins.op
        rd, rs1, rs2, imm, va, nxt = ins.rd, ins.rs1, ins.rs2, ins.imm, ins.va, ins.va + ins.size
        if op in ("nop", "fence", "fence.i"):
            return False
        if op == "lui":
            self.w(rd, str(imm & 0xFFFFFFFFFFFFFFFF))
            return False
        if op == "auipc":
            self.w(rd, str((va + imm) & 0xFFFFFFFFFFFFFFFF))
            return False
        if op in ("addi", "xori", "ori", "andi"):
            llop = {"addi": "add", "xori": "xor", "ori": "or", "andi": "and"}[op]
            r = self.tmp("ai"); self.emit(f"  {r} = {llop} i64 {self.r(rs1)}, {imm}")
            self.w(rd, r); return False
        if op == "addiw":
            a32 = self.tmp("a32"); r32 = self.tmp("r32"); r64 = self.tmp("r64")
            self.emit(f"  {a32} = trunc i64 {self.r(rs1)} to i32")
            self.emit(f"  {r32} = add i32 {a32}, {imm}")
            self.emit(f"  {r64} = sext i32 {r32} to i64")
            self.w(rd, r64); return False
        if op in ("slli", "srli", "srai"):
            llop = {"slli": "shl", "srli": "lshr", "srai": "ashr"}[op]
            r = self.tmp("si"); self.emit(f"  {r} = {llop} i64 {self.r(rs1)}, {imm & 63}")
            self.w(rd, r); return False
        if op in ("slliw", "srliw", "sraiw"):
            llop = {"slliw": "shl", "srliw": "lshr", "sraiw": "ashr"}[op]
            a32 = self.tmp("a32"); r32 = self.tmp("r32"); r64 = self.tmp("r64")
            self.emit(f"  {a32} = trunc i64 {self.r(rs1)} to i32")
            self.emit(f"  {r32} = {llop} i32 {a32}, {imm & 31}")
            self.emit(f"  {r64} = sext i32 {r32} to i64")
            self.w(rd, r64); return False
        if op in ("slti", "sltiu"):
            pred = "slt" if op == "slti" else "ult"
            c = self.tmp("sc"); r = self.tmp("sr")
            self.emit(f"  {c} = icmp {pred} i64 {self.r(rs1)}, {imm}")
            self.emit(f"  {r} = zext i1 {c} to i64")
            self.w(rd, r); return False
        if op in ("add", "sub", "xor", "or", "and", "mul"):
            r = self.tmp("ar"); self.emit(f"  {r} = {op} i64 {self.r(rs1)}, {self.r(rs2)}")
            self.w(rd, r); return False
        if op in ("addw", "subw", "mulw"):
            llop = op[:-1]
            a32 = self.tmp("a32"); b32 = self.tmp("b32"); r32 = self.tmp("r32"); r64 = self.tmp("r64")
            self.emit(f"  {a32} = trunc i64 {self.r(rs1)} to i32")
            self.emit(f"  {b32} = trunc i64 {self.r(rs2)} to i32")
            self.emit(f"  {r32} = {llop} i32 {a32}, {b32}")
            self.emit(f"  {r64} = sext i32 {r32} to i64")
            self.w(rd, r64); return False
        if op in ("sll", "srl", "sra"):
            llop = {"sll": "shl", "srl": "lshr", "sra": "ashr"}[op]
            sh = self.tmp("sh"); r = self.tmp("sr")
            self.emit(f"  {sh} = and i64 {self.r(rs2)}, 63")
            self.emit(f"  {r} = {llop} i64 {self.r(rs1)}, {sh}")
            self.w(rd, r); return False
        if op in ("sllw", "srlw", "sraw"):
            llop = {"sllw": "shl", "srlw": "lshr", "sraw": "ashr"}[op]
            a32 = self.tmp("a32"); b32 = self.tmp("b32"); sh = self.tmp("sh"); r32 = self.tmp("r32"); r64 = self.tmp("r64")
            self.emit(f"  {a32} = trunc i64 {self.r(rs1)} to i32")
            self.emit(f"  {b32} = trunc i64 {self.r(rs2)} to i32")
            self.emit(f"  {sh} = and i32 {b32}, 31")
            self.emit(f"  {r32} = {llop} i32 {a32}, {sh}")
            self.emit(f"  {r64} = sext i32 {r32} to i64")
            self.w(rd, r64); return False
        if op in ("slt", "sltu"):
            pred = "slt" if op == "slt" else "ult"
            c = self.tmp("sc"); r = self.tmp("sr")
            self.emit(f"  {c} = icmp {pred} i64 {self.r(rs1)}, {self.r(rs2)}")
            self.emit(f"  {r} = zext i1 {c} to i64")
            self.w(rd, r); return False
        if op in ("div", "divu", "rem", "remu"):
            a = self.r(rs1); b = self.r(rs2)
            isz = self.tmp("dz"); sb = self.tmp("sb"); q = self.tmp("q"); r = self.tmp("dr")
            self.emit(f"  {isz} = icmp eq i64 {b}, 0")
            self.emit(f"  {sb} = select i1 {isz}, i64 1, i64 {b}")
            llop = {"div": "sdiv", "divu": "udiv", "rem": "srem", "remu": "urem"}[op]
            self.emit(f"  {q} = {llop} i64 {a}, {sb}")
            zero_res = "-1" if op in ("div", "divu") else a
            self.emit(f"  {r} = select i1 {isz}, i64 {zero_res}, i64 {q}")
            self.w(rd, r); return False
        if op in ("lb", "lbu", "lh", "lhu", "lw", "lwu", "ld"):
            bits = {"lb": 8, "lbu": 8, "lh": 16, "lhu": 16, "lw": 32, "lwu": 32, "ld": 64}[op]
            ea = self.tmp("ea"); mv = self.tmp("ld")
            self.emit(f"  {ea} = add i64 {self.r(rs1)}, {imm}")
            self.emit(f"  {mv} = call fastcc i{bits} @janus_ll_mem_r{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea})")
            if bits == 64:
                self.w(rd, mv)
            else:
                ext = "zext" if op.endswith("u") else "sext"
                r = self.tmp("ex"); self.emit(f"  {r} = {ext} i{bits} {mv} to i64")
                self.w(rd, r)
            return False
        if op in ("sb", "sh", "sw", "sd"):
            bits = {"sb": 8, "sh": 16, "sw": 32, "sd": 64}[op]
            ea = self.tmp("ea"); val = self.r(rs2)
            self.emit(f"  {ea} = add i64 {self.r(rs1)}, {imm}")
            if bits < 64:
                t = self.tmp("st"); self.emit(f"  {t} = trunc i64 {val} to i{bits}"); val = t
            self.emit(f"  call fastcc void @janus_ll_mem_w{bits}(ptr noalias %mem, ptr noalias %harden, i64 {ea}, i{bits} {val})")
            return False
        if op in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
            pred = {"beq": "eq", "bne": "ne", "blt": "slt", "bge": "sge", "bltu": "ult", "bgeu": "uge"}[op]
            c = self.tmp("bc")
            self.emit(f"  {c} = icmp {pred} i64 {self.r(rs1)}, {self.r(rs2)}")
            lt = f"br_t_{self.tid}"; lf = f"br_f_{self.tid}"
            self.emit(f"  br i1 {c}, label %{lt}, label %{lf}")
            self.emit(f"{lt}:"); self.tail_to((va + imm) & 0xFFFFFFFFFFFFFFFF)
            self.emit(f"{lf}:"); self.tail_to(nxt)
            return True
        if op == "jal":
            self.w(rd, str(nxt))
            self.tail_to((va + imm) & 0xFFFFFFFFFFFFFFFF)
            return True
        if op == "jalr":
            base = self.r(rs1)
            t1 = self.tmp("ja"); tgt = self.tmp("jt")
            self.emit(f"  {t1} = add i64 {base}, {imm}")
            self.emit(f"  {tgt} = and i64 {t1}, -2")
            self.w(rd, str(nxt))
            isr = self.tmp("isr")
            self.emit(f"  {isr} = icmp eq i64 {tgt}, {RET_SENTINEL}")
            ldone = f"jr_d_{self.tid}"; ldisp = f"jr_c_{self.tid}"
            self.emit(f"  br i1 {isr}, label %{ldone}, label %{ldisp}")
            self.emit(f"{ldone}:\n  ret i32 0\n{ldisp}:")
            self.emit(f"  store i64 {tgt}, ptr {self.pc_ptr()}, align 8")
            r = self.tmp("tr")
            self.emit(f"  {r} = musttail call fastcc i32 @{self.prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            self.emit(f"  ret i32 {r}")
            return True
        if op == "ecall":
            sc = self.tmp("sc")
            self.emit(f"  {sc} = call i32 @janus_ll_rv64_syscall(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
            ih = self.tmp("sh"); self.emit(f"  {ih} = icmp ne i32 {sc}, 0")
            lh = f"ec_h_{self.tid}"; lc = f"ec_c_{self.tid}"
            self.emit(f"  br i1 {ih}, label %{lh}, label %{lc}")
            self.emit(f"{lh}:\n  ret i32 {sc}\n{lc}:")
            return False
        raise ValueError(f"Unsupported RISC-V 64 instruction in LLVM-IR backend at 0x{va:x}: {op} ({ins.disasm})")


def lift_riscv64_to_llvm_ir(
    driver: LoadedDriver,
    *,
    prefix: str = "janus_ll",
    harden: bool = True,
) -> LlvmIrLiftResult:
    """Lift a RISC-V 64 (RV64IMAC) LoadedDriver directly into typed SSA LLVM IR."""
    from .lift_riscv64 import _discover_cfg

    insns, raw_leaders = _discover_cfg(driver, None)
    sorted_leaders = sorted(va for va in raw_leaders if va in insns)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[Any]] = {}
    for lva in sorted_leaders:
        blist: List[Any] = []
        va = lva
        while va in insns:
            if blist and va in leader_set:
                break
            ins = insns[va]
            blist.append(ins)
            if ins.is_term:
                break
            va += ins.size
        blocks[lva] = blist

    header = f"""; JANUS-AOT v2.1.0 Direct LLVM-IR RISC-V 64 Module ({driver.name})
; noalias arenas + musttail CFG + RV64IMAC + --harden={harden}

%struct.JanusLlRv64Cpu = type {{ [32 x i64], i64, i64 }}
%struct.JanusLlMem = type {{ ptr, i64, i64, ptr, i64, i64 }}
%struct.JanusLlHarden = type {{ i64, i64, i64, i64, i32, i32 }}

declare i32 @janus_ll_rv64_syscall(ptr noalias, ptr noalias, ptr noalias)
"""
    fn_chunks: List[str] = []
    for lva in sorted_leaders:
        b = _Rv64IrBuilder(prefix, leader_set, harden)
        b.emit(f"define internal fastcc i32 @{prefix}_bb_{lva:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{")
        b.emit("entry:")
        if harden:
            _emit_ll_harden_prologue(b.lines)
        terminated = False
        blist = blocks[lva]
        for ins in blist:
            terminated = b.emit_insn(ins)
            if terminated:
                break
        if not terminated:
            b.tail_to(blist[-1].va + blist[-1].size)
        b.emit("}")
        fn_chunks.append("\n".join(b.lines))

    sw_cases = "\n".join(f"    i64 {va}, label %tgt_{va:016x}" for va in sorted_leaders)
    sw_blocks = "\n".join(
        f"tgt_{va:016x}:\n"
        f"  %r_{va:016x} = musttail call fastcc i32 @{prefix}_bb_{va:016x}(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)\n"
        f"  ret i32 %r_{va:016x}"
        for va in sorted_leaders
    )
    dispatcher = f"""
define internal fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden) {{
entry:
  %p_pc = getelementptr inbounds %struct.JanusLlRv64Cpu, ptr %cpu, i32 0, i32 1
  %pc = load i64, ptr %p_pc, align 8
  %is_done = icmp eq i64 %pc, {RET_SENTINEL}
  br i1 %is_done, label %done, label %sw
done:
  ret i32 0
sw:
  switch i64 %pc, label %cfi_trap [
{sw_cases}
  ]
{sw_blocks}
cfi_trap:
  %p_ecfi = getelementptr inbounds %struct.JanusLlHarden, ptr %harden, i32 0, i32 4
  store i32 -13, ptr %p_ecfi, align 4
  ret i32 -13
}}

define i32 @{prefix}_entry(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden, i64 %start_va) {{
entry:
  %p_ra = getelementptr inbounds %struct.JanusLlRv64Cpu, ptr %cpu, i32 0, i32 0, i32 1
  store i64 {RET_SENTINEL}, ptr %p_ra, align 8
  %p_pc = getelementptr inbounds %struct.JanusLlRv64Cpu, ptr %cpu, i32 0, i32 1
  store i64 %start_va, ptr %p_pc, align 8
  %rc = call fastcc i32 @{prefix}_dispatch(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)
  ret i32 %rc
}}
"""
    ir_full = header + _emit_ll_mem_helpers() + "\n\n" + "\n\n".join(fn_chunks) + "\n" + dispatcher
    return LlvmIrLiftResult(
        prefix=prefix,
        arch="riscv64",
        entry_va=driver.entry_va,
        insn_count=len(insns),
        block_count=len(sorted_leaders),
        vector_ops_emitted=0,
        harden=harden,
        ir_source=ir_full,
        cfi_targets=tuple(sorted_leaders),
        input_sha256=driver.sha256,
    )


def lift_any_to_llvm_ir(
    driver: LoadedDriver,
    *,
    prefix: str = "janus_ll",
    harden: bool = True,
) -> LlvmIrLiftResult:
    """Unified multi-ISA Direct LLVM-IR lifter dispatcher (x86_64, arm64, riscv64)."""
    arch = driver.arch
    if arch == "x86_64":
        return lift_x64_to_llvm_ir(driver, prefix=prefix, harden=harden)
    if arch == "arm64":
        return lift_arm64_to_llvm_ir(driver, prefix=prefix, harden=harden)
    if arch == "riscv64":
        return lift_riscv64_to_llvm_ir(driver, prefix=prefix, harden=harden)
    raise ValueError(
        f"Direct LLVM-IR backend supports {LLVM_IR_SUPPORTED_ARCHS}; got arch={arch!r}"
    )


__all__ = [
    "CANARY_HEAD",
    "CANARY_TAIL",
    "LLVM_IR_SUPPORTED_ARCHS",
    "LlvmIrLiftResult",
    "RET_SENTINEL",
    "compile_llvm_ir_with_host_harness",
    "find_llvm_tool",
    "lift_any_to_llvm_ir",
    "lift_arm64_to_llvm_ir",
    "lift_riscv64_to_llvm_ir",
    "lift_x64_to_llvm_ir",
]
