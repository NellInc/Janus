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
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple

import capstone as cs
from capstone import x86 as X

from .formats import IMAGE_SCN_MEM_EXECUTE, LoadedDriver
from .lift_x64 import XMM_REG_MAP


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
_REG_INFO: Dict[int, Tuple[int, int, bool]] = {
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
            self.emit(f"  {v} = load <2 x i64>, ptr {p}, align 16")
            return v
        if op.type == X.X86_OP_MEM:
            return self.read_mem_v128(self.ea_expr(ins, op))
        raise ValueError(f"Unsupported XMM operand at 0x{ins.address:x}")

    def write_xmm(self, ins: cs.CsInsn, op, val: str) -> None:
        if op.type == X.X86_OP_REG:
            p = self.xmm_ptr(XMM_REG_MAP[op.reg])
            self.emit(f"  store <2 x i64> {val}, ptr {p}, align 16")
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
            self.emit(f"  {sc} = call fastcc i32 @janus_ll_syscall(ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden)")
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
            rsp = self.load_gpr64(4)
            nsp = self.tmp("sp")
            self.emit(f"  {nsp} = sub i64 {rsp}, 8")
            self.store_gpr64(4, nsp)
            self.write_mem(nsp, str(ret_va), 64)
            if ops[0].type == X.X86_OP_IMM:
                self.tail_to(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
            else:
                tgt = self.read_op(ins, ops[0], 64)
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
declare fastcc i32 @janus_ll_syscall(ptr noalias, ptr noalias, ptr noalias)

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


__all__ = [
    "CANARY_HEAD",
    "CANARY_TAIL",
    "LlvmIrLiftResult",
    "RET_SENTINEL",
    "compile_llvm_ir_with_host_harness",
    "find_llvm_tool",
    "lift_x64_to_llvm_ir",
]
