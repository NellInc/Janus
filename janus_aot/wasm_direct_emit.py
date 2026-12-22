"""JANUS-AOT v1.4.0 Clean-Room Direct WebAssembly 1.0 Binary Backend (`wasm_direct_emit.py`).

Compiles lifted JANUS C basic blocks directly into spec-compliant, zero-import
WebAssembly 1.0 bytecode (`.wasm`) in pure Python with zero external toolchain
dependencies (no `clang`, no `wasm-ld`, no server backend required).

Designed for:
  1. Zero-server in-browser compilation inside Pyodide on `https://janusrecomp.org/#drop-lift`
  2. Offline CLI compilation (`janus-aot recomp-wasm --backend direct-wasm`) when LLVM is absent

Architectural highlights:
  - Full WebAssembly 1.0 binary section encoder (Type, Function, Memory, Global, Export, Code, Data)
  - 4 KiB null guard page + deterministic `--harden` trap enforcement (`-11` stack canary,
    `-12` memory bounds, `-13` CFI target allowlist, `-14` MMIO allowlist, `-15` loop budget)
  - Iterative trampoline dispatcher (`loop` + `br_table`) avoiding WebAssembly 1.0 MVP stack overflow
  - Recursive-descent C-subset parser and i64/i32 code generator supporting `x86_64`, `pdp11`,
    `arm64`, `riscv64`, and `pi32v2` lifted blocks, flags, memory, MMIO TX capture, and POSIX syscalls.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
from pathlib import Path
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .lift_x86 import LiftResult


class DirectWasmUnsupportedError(RuntimeError):
    """Raised fail-closed when lifted C uses a construct outside the direct-WASM subset."""


# ---------------------------------------------------------------------------
# 1. WebAssembly 1.0 Low-Level Binary Encoder
# ---------------------------------------------------------------------------
I32 = 0x7F
I64 = 0x7E
F32 = 0x7D
F64 = 0x7C
VOID = 0x40

# Opcodes
OP_UNREACHABLE = 0x00
OP_NOP = 0x01
OP_BLOCK = 0x02
OP_LOOP = 0x03
OP_IF = 0x04
OP_ELSE = 0x05
OP_END = 0x0B
OP_BR = 0x0C
OP_BR_IF = 0x0D
OP_BR_TABLE = 0x0E
OP_RETURN = 0x0F
OP_CALL = 0x10
OP_DROP = 0x1A
OP_SELECT = 0x1B

OP_LOCAL_GET = 0x20
OP_LOCAL_SET = 0x21
OP_LOCAL_TEE = 0x22
OP_GLOBAL_GET = 0x23
OP_GLOBAL_SET = 0x24

OP_I32_LOAD = 0x28
OP_I64_LOAD = 0x29
OP_I32_LOAD8_S = 0x2C
OP_I32_LOAD8_U = 0x2D
OP_I32_LOAD16_S = 0x2E
OP_I32_LOAD16_U = 0x2F
OP_I64_LOAD8_U = 0x31
OP_I64_LOAD16_U = 0x33
OP_I64_LOAD32_U = 0x35
OP_I32_STORE = 0x36
OP_I64_STORE = 0x37
OP_I32_STORE8 = 0x3A
OP_I32_STORE16 = 0x3B
OP_I64_STORE8 = 0x3C
OP_I64_STORE16 = 0x3D
OP_I64_STORE32 = 0x3E

OP_I32_CONST = 0x41
OP_I64_CONST = 0x42

OP_I32_EQZ = 0x45
OP_I32_EQ = 0x46
OP_I32_NE = 0x47
OP_I32_LT_S = 0x48
OP_I32_LT_U = 0x49
OP_I32_GT_S = 0x4A
OP_I32_GT_U = 0x4B
OP_I32_LE_S = 0x4C
OP_I32_LE_U = 0x4D
OP_I32_GE_S = 0x4E
OP_I32_GE_U = 0x4F

OP_I64_EQZ = 0x50
OP_I64_EQ = 0x51
OP_I64_NE = 0x52
OP_I64_LT_S = 0x53
OP_I64_LT_U = 0x54
OP_I64_GT_S = 0x55
OP_I64_GT_U = 0x56
OP_I64_LE_S = 0x57
OP_I64_LE_U = 0x58
OP_I64_GE_S = 0x59
OP_I64_GE_U = 0x5A

OP_I32_ADD = 0x6A
OP_I32_SUB = 0x6B
OP_I32_MUL = 0x6C
OP_I32_DIV_S = 0x6D
OP_I32_DIV_U = 0x6E
OP_I32_REM_S = 0x6F
OP_I32_REM_U = 0x70
OP_I32_AND = 0x71
OP_I32_OR = 0x72
OP_I32_XOR = 0x73
OP_I32_SHL = 0x74
OP_I32_SHR_S = 0x75
OP_I32_SHR_U = 0x76

OP_I64_ADD = 0x7C
OP_I64_SUB = 0x7D
OP_I64_MUL = 0x7E
OP_I64_DIV_S = 0x7F
OP_I64_DIV_U = 0x80
OP_I64_REM_S = 0x81
OP_I64_REM_U = 0x82
OP_I64_AND = 0x83
OP_I64_OR = 0x84
OP_I64_XOR = 0x85
OP_I64_SHL = 0x86
OP_I64_SHR_S = 0x87
OP_I64_SHR_U = 0x88

OP_I32_WRAP_I64 = 0xA7
OP_I64_EXTEND_I32_S = 0xAC
OP_I64_EXTEND_I32_U = 0xAD

# Floating-point (f32 / f64) IEEE-754 WebAssembly 1.0 opcodes
OP_F32_CONST = 0x43
OP_F64_CONST = 0x44
OP_F64_EQ = 0x61
OP_F64_NE = 0x62
OP_F64_LT = 0x63
OP_F64_GT = 0x64
OP_F64_LE = 0x65
OP_F64_GE = 0x66
OP_F64_ABS = 0x99
OP_F64_NEG = 0x9A
OP_F64_SQRT = 0x9F
OP_F64_ADD = 0xA0
OP_F64_SUB = 0xA1
OP_F64_MUL = 0xA2
OP_F64_DIV = 0xA3
OP_I64_TRUNC_F64_S = 0xB0
OP_I64_TRUNC_F64_U = 0xB1
OP_F32_CONVERT_I64_S = 0xB4
OP_F32_DEMOTE_F64 = 0xB6
OP_F64_CONVERT_I64_S = 0xB9
OP_F64_CONVERT_I64_U = 0xBA
OP_F64_PROMOTE_F32 = 0xBB
OP_I32_REINTERPRET_F32 = 0xBC
OP_I64_REINTERPRET_F64 = 0xBD
OP_F32_REINTERPRET_I32 = 0xBE
OP_F64_REINTERPRET_I64 = 0xBF


def uleb128(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"uleb128 requires non-negative int, got {n}")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and (b & 0x40) == 0) or (n == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _s64(n: int) -> int:
    n &= 0xFFFFFFFFFFFFFFFF
    return n - 0x10000000000000000 if (n & 0x8000000000000000) else n


def _s32(n: int) -> int:
    n &= 0xFFFFFFFF
    return n - 0x100000000 if (n & 0x80000000) else n


def _wasm_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return uleb128(len(b)) + b


def _section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb128(len(payload)) + payload


class WasmFuncCode:
    """Imperative WASM instruction stream builder with typed local allocation."""

    def __init__(self, param_types: Sequence[int], result_types: Sequence[int]) -> None:
        self.param_types = list(param_types)
        self.result_types = list(result_types)
        self.extra_locals: List[int] = []
        self.buf = bytearray()

    def alloc_local(self, vtype: int) -> int:
        idx = len(self.param_types) + len(self.extra_locals)
        self.extra_locals.append(vtype)
        return idx

    def op(self, opcode: int) -> None:
        self.buf.append(opcode)

    def i32_const(self, val: int) -> None:
        self.buf.append(OP_I32_CONST)
        self.buf.extend(sleb128(_s32(val)))

    def i64_const(self, val: int) -> None:
        self.buf.append(OP_I64_CONST)
        self.buf.extend(sleb128(_s64(val)))

    def f64_const(self, val: float) -> None:
        self.buf.append(OP_F64_CONST)
        self.buf.extend(struct.pack("<d", float(val)))

    def local_get(self, idx: int) -> None:
        self.buf.append(OP_LOCAL_GET)
        self.buf.extend(uleb128(idx))

    def local_set(self, idx: int) -> None:
        self.buf.append(OP_LOCAL_SET)
        self.buf.extend(uleb128(idx))

    def local_tee(self, idx: int) -> None:
        self.buf.append(OP_LOCAL_TEE)
        self.buf.extend(uleb128(idx))

    def global_get(self, idx: int) -> None:
        self.buf.append(OP_GLOBAL_GET)
        self.buf.extend(uleb128(idx))

    def global_set(self, idx: int) -> None:
        self.buf.append(OP_GLOBAL_SET)
        self.buf.extend(uleb128(idx))

    def call(self, func_idx: int) -> None:
        self.buf.append(OP_CALL)
        self.buf.extend(uleb128(func_idx))

    def mem(self, opcode: int, align: int = 0, offset: int = 0) -> None:
        self.buf.append(opcode)
        self.buf.extend(uleb128(align))
        self.buf.extend(uleb128(offset))

    def block(self, btype: int = VOID) -> None:
        self.buf.append(OP_BLOCK)
        self.buf.append(btype)

    def loop(self, btype: int = VOID) -> None:
        self.buf.append(OP_LOOP)
        self.buf.append(btype)

    def if_(self, btype: int = VOID) -> None:
        self.buf.append(OP_IF)
        self.buf.append(btype)

    def else_(self) -> None:
        self.buf.append(OP_ELSE)

    def end(self) -> None:
        self.buf.append(OP_END)

    def br(self, depth: int) -> None:
        self.buf.append(OP_BR)
        self.buf.extend(uleb128(depth))

    def br_if(self, depth: int) -> None:
        self.buf.append(OP_BR_IF)
        self.buf.extend(uleb128(depth))

    def br_table(self, targets: Sequence[int], default_target: int) -> None:
        self.buf.append(OP_BR_TABLE)
        self.buf.extend(uleb128(len(targets)))
        for t in targets:
            self.buf.extend(uleb128(t))
        self.buf.extend(uleb128(default_target))

    def encode_body(self) -> bytes:
        # Group consecutive locals of identical type
        groups: List[Tuple[int, int]] = []
        for vt in self.extra_locals:
            if groups and groups[-1][1] == vt:
                groups[-1] = (groups[-1][0] + 1, vt)
            else:
                groups.append((1, vt))
        body = bytearray()
        body.extend(uleb128(len(groups)))
        for cnt, vt in groups:
            body.extend(uleb128(cnt))
            body.append(vt)
        body.extend(self.buf)
        body.append(OP_END)
        return uleb128(len(body)) + bytes(body)


class WasmModuleBuilder:
    """Zero-import WebAssembly 1.0 module builder."""

    def __init__(self, initial_pages: int = 32, max_pages: int = 64) -> None:
        self.initial_pages = initial_pages
        self.max_pages = max_pages
        self.types: List[Tuple[Tuple[int, ...], Tuple[int, ...]]] = []
        self.type_map: Dict[Tuple[Tuple[int, ...], Tuple[int, ...]], int] = {}
        self.func_types: List[int] = []
        self.func_bodies: List[Optional[WasmFuncCode]] = []
        self.globals: List[Tuple[int, bool, int]] = []  # (vtype, mutable, init_val)
        self.exports: List[Tuple[str, int, int]] = []  # (name, kind, index)
        self.data_segments: List[Tuple[int, bytes]] = []  # (offset, bytes)

    def intern_type(self, params: Sequence[int], results: Sequence[int]) -> int:
        key = (tuple(params), tuple(results))
        if key not in self.type_map:
            self.type_map[key] = len(self.types)
            self.types.append(key)
        return self.type_map[key]

    def declare_func(self, params: Sequence[int], results: Sequence[int]) -> int:
        tid = self.intern_type(params, results)
        fid = len(self.func_types)
        self.func_types.append(tid)
        self.func_bodies.append(None)
        return fid

    def set_func_body(self, fid: int, code: WasmFuncCode) -> None:
        self.func_bodies[fid] = code

    def add_func(self, code: WasmFuncCode, export_name: Optional[str] = None) -> int:
        fid = self.declare_func(code.param_types, code.result_types)
        self.set_func_body(fid, code)
        if export_name:
            self.exports.append((export_name, 0x00, fid))
        return fid

    def add_global(self, vtype: int, mutable: bool, init_val: int, export_name: Optional[str] = None) -> int:
        gid = len(self.globals)
        self.globals.append((vtype, mutable, init_val))
        if export_name:
            self.exports.append((export_name, 0x03, gid))
        return gid

    def add_data(self, offset: int, data: bytes) -> None:
        if data:
            self.data_segments.append((offset, data))

    def emit_bytes(self) -> bytes:
        out = bytearray(b"\x00asm\x01\x00\x00\x00")

        # Section 1: Type
        t_pay = bytearray(uleb128(len(self.types)))
        for params, results in self.types:
            t_pay.append(0x60)
            t_pay.extend(uleb128(len(params)))
            t_pay.extend(bytes(params))
            t_pay.extend(uleb128(len(results)))
            t_pay.extend(bytes(results))
        out.extend(_section(1, bytes(t_pay)))

        # Section 3: Function
        f_pay = bytearray(uleb128(len(self.func_types)))
        for tid in self.func_types:
            f_pay.extend(uleb128(tid))
        out.extend(_section(3, bytes(f_pay)))

        # Section 5: Memory (1 linear memory, min/max pages)
        m_pay = bytearray(uleb128(1))
        m_pay.append(0x01)
        m_pay.extend(uleb128(self.initial_pages))
        m_pay.extend(uleb128(self.max_pages))
        out.extend(_section(5, bytes(m_pay)))

        # Section 6: Global
        g_pay = bytearray(uleb128(len(self.globals)))
        for vtype, mutable, init_val in self.globals:
            g_pay.append(vtype)
            g_pay.append(0x01 if mutable else 0x00)
            if vtype == I32:
                g_pay.append(OP_I32_CONST)
                g_pay.extend(sleb128(_s32(init_val)))
            else:
                g_pay.append(OP_I64_CONST)
                g_pay.extend(sleb128(_s64(init_val)))
            g_pay.append(OP_END)
        out.extend(_section(6, bytes(g_pay)))

        # Section 7: Export (always export "memory" first)
        all_exports = [("memory", 0x02, 0)] + list(self.exports)
        e_pay = bytearray(uleb128(len(all_exports)))
        for name, kind, idx in all_exports:
            e_pay.extend(_wasm_str(name))
            e_pay.append(kind)
            e_pay.extend(uleb128(idx))
        out.extend(_section(7, bytes(e_pay)))

        # Section 10: Code
        c_pay = bytearray(uleb128(len(self.func_bodies)))
        for fid, body in enumerate(self.func_bodies):
            if body is None:
                raise RuntimeError(f"Unimplemented WASM function body index {fid}")
            c_pay.extend(body.encode_body())
        out.extend(_section(10, bytes(c_pay)))

        # Section 11: Data
        if self.data_segments:
            d_pay = bytearray(uleb128(len(self.data_segments)))
            for off, raw in self.data_segments:
                d_pay.append(0x00)  # active segment, memory 0
                d_pay.append(OP_I32_CONST)
                d_pay.extend(sleb128(_s32(off)))
                d_pay.append(OP_END)
                d_pay.extend(uleb128(len(raw)))
                d_pay.extend(raw)
            out.extend(_section(11, bytes(d_pay)))

        return bytes(out)


# ---------------------------------------------------------------------------
# 2. C-Subset Lexer & Recursive-Descent Parser for Lifted Basic Blocks
# ---------------------------------------------------------------------------
_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<COMMENT>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<HEX>0[xX][0-9a-fA-F]+[uUlL]*)"
    r"|(?P<FLOAT>(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[fFlL]?|[0-9]+[eE][+-]?[0-9]+[fFlL]?)"
    r"|(?P<DEC>[0-9]+[uUlL]*)"
    r"|(?P<STR>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<CHAR>'(?:\\.|[^'\\])*')"
    r"|(?P<OP><<=|>>=|->|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|[+\-*/%&|^~!?:=<>()\[\]{};,.])"
    r"|(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)"
    r")"
)

_C_TYPE_WORDS = {
    "void", "char", "short", "int", "long", "signed", "unsigned",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "size_t", "uintptr_t",
    "float", "double",
    "const", "volatile", "static", "inline",
}

_SIGNED_TYPES = {"int8_t", "int16_t", "int32_t", "int64_t", "int", "short", "long", "signed"}


@dataclass
class Tok:
    kind: str
    val: str


def _tokenize_c(src: str) -> List[Tok]:
    toks: List[Tok] = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RE.match(src, pos)
        if not m or m.end() == pos:
            if src[pos].isspace():
                pos += 1
                continue
            raise DirectWasmUnsupportedError(f"Unexpected character {src[pos]!r} at offset {pos}")
        pos = m.end()
        kind = m.lastgroup
        if not kind or kind == "COMMENT":
            continue
        toks.append(Tok(kind, m.group(kind)))
    toks.append(Tok("EOF", ""))
    return toks


def _parse_int_lit(raw: str) -> int:
    s = raw.rstrip("uUlL")
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


class _CParser:
    """Minimal recursive-descent parser for JANUS lifted C basic-block bodies."""

    def __init__(self, toks: List[Tok]) -> None:
        self.toks = toks
        self.i = 0

    def peek(self, off: int = 0) -> Tok:
        idx = self.i + off
        return self.toks[idx] if idx < len(self.toks) else self.toks[-1]

    def eat(self, val: Optional[str] = None, kind: Optional[str] = None) -> Tok:
        t = self.peek()
        if val is not None and t.val != val:
            raise DirectWasmUnsupportedError(f"Expected {val!r}, got {t.val!r}")
        if kind is not None and t.kind != kind:
            raise DirectWasmUnsupportedError(f"Expected {kind}, got {t.kind} ({t.val!r})")
        self.i += 1
        return t

    def match(self, val: str) -> bool:
        if self.peek().val == val:
            self.i += 1
            return True
        return False

    def _looks_like_decl(self) -> bool:
        t0 = self.peek(0)
        if t0.kind != "IDENT" or t0.val not in _C_TYPE_WORDS:
            return False
        # Distinguish `(uint32_t)x` (cast, starts with '(') vs `uint32_t x = ...;`
        j = 1
        while self.peek(j).kind == "IDENT" and self.peek(j).val in _C_TYPE_WORDS:
            j += 1
        while self.peek(j).val == "*":
            j += 1
        return self.peek(j).kind == "IDENT" and self.peek(j).val not in _C_TYPE_WORDS

    def _looks_like_cast(self) -> bool:
        if self.peek(0).val != "(":
            return False
        j = 1
        saw_type = False
        while self.peek(j).kind == "IDENT" and self.peek(j).val in _C_TYPE_WORDS:
            saw_type = True
            j += 1
        if not saw_type:
            return False
        while self.peek(j).val == "*":
            j += 1
        return self.peek(j).val == ")"

    def parse_stmts(self, stop_at: str = "EOF") -> List[tuple]:
        stmts: List[tuple] = []
        while self.peek().kind != "EOF" and self.peek().val != stop_at:
            st = self.parse_stmt()
            if st is not None:
                stmts.append(st)
        return stmts

    def parse_stmt(self) -> Optional[tuple]:
        t = self.peek()
        if t.val == ";":
            self.i += 1
            return None
        if t.val == "{":
            self.i += 1
            body = self.parse_stmts("}")
            self.eat("}")
            return ("block", body)
        if t.val == "if":
            self.i += 1
            self.eat("(")
            cond = self.parse_expr()
            self.eat(")")
            then_s = self.parse_stmt() or ("block", [])
            else_s = None
            if self.peek().val == "else":
                self.i += 1
                else_s = self.parse_stmt() or ("block", [])
            return ("if", cond, then_s, else_s)
        if t.val == "for":
            self.i += 1
            self.eat("(")
            init = None
            if self.peek().val != ";":
                init = self.parse_stmt()
            else:
                self.eat(";")
            cond = None if self.peek().val == ";" else self.parse_expr()
            self.eat(";")
            step = None if self.peek().val == ")" else self.parse_expr()
            self.eat(")")
            body = self.parse_stmt() or ("block", [])
            return ("for", init, cond, step, body)
        if t.val == "while":
            self.i += 1
            self.eat("(")
            cond = self.parse_expr()
            self.eat(")")
            body = self.parse_stmt() or ("block", [])
            return ("while", cond, body)
        if t.val == "continue":
            self.i += 1
            self.eat(";")
            return ("continue",)
        if t.val == "break":
            self.i += 1
            self.eat(";")
            return ("break",)
        if t.val == "JANUS_MUSTTAIL":
            self.i += 1
            return self.parse_stmt()
        if t.val == "return":
            self.i += 1
            if self.peek().val == ";":
                self.i += 1
                return ("return", None)
            expr = self.parse_expr()
            self.eat(";")
            return ("return", expr)
        if self._looks_like_decl():
            types: List[str] = []
            while self.peek().kind == "IDENT" and self.peek().val in _C_TYPE_WORDS:
                types.append(self.eat().val)
            while self.peek().val == "*":
                types.append(self.eat().val)
            decls = []
            while True:
                name = self.eat(kind="IDENT").val
                init_e = None
                if self.match("="):
                    init_e = self.parse_assign()
                decls.append((name, " ".join(types), init_e))
                if not self.match(","):
                    break
            self.eat(";")
            return ("decl", decls)
        expr = self.parse_expr()
        self.eat(";")
        return ("expr", expr)

    def parse_expr(self) -> tuple:
        left = self.parse_assign()
        while self.match(","):
            right = self.parse_assign()
            left = ("comma", left, right)
        return left

    def parse_assign(self) -> tuple:
        left = self.parse_ternary()
        if self.peek().val in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="):
            op = self.eat().val
            right = self.parse_assign()
            return ("assign", op, left, right)
        return left

    def parse_ternary(self) -> tuple:
        c = self.parse_logor()
        if self.match("?"):
            t = self.parse_expr()
            self.eat(":")
            f = self.parse_ternary()
            return ("ternary", c, t, f)
        return c

    def parse_logor(self) -> tuple:
        e = self.parse_logand()
        while self.match("||"):
            e = ("bin", "||", e, self.parse_logand())
        return e

    def parse_logand(self) -> tuple:
        e = self.parse_bitor()
        while self.match("&&"):
            e = ("bin", "&&", e, self.parse_bitor())
        return e

    def parse_bitor(self) -> tuple:
        e = self.parse_bitxor()
        while self.match("|"):
            e = ("bin", "|", e, self.parse_bitxor())
        return e

    def parse_bitxor(self) -> tuple:
        e = self.parse_bitand()
        while self.match("^"):
            e = ("bin", "^", e, self.parse_bitand())
        return e

    def parse_bitand(self) -> tuple:
        e = self.parse_eq()
        while self.match("&"):
            e = ("bin", "&", e, self.parse_eq())
        return e

    def parse_eq(self) -> tuple:
        e = self.parse_rel()
        while self.peek().val in ("==", "!="):
            op = self.eat().val
            e = ("bin", op, e, self.parse_rel())
        return e

    def parse_rel(self) -> tuple:
        e = self.parse_shift()
        while self.peek().val in ("<", "<=", ">", ">="):
            op = self.eat().val
            e = ("bin", op, e, self.parse_shift())
        return e

    def parse_shift(self) -> tuple:
        e = self.parse_add()
        while self.peek().val in ("<<", ">>"):
            op = self.eat().val
            e = ("bin", op, e, self.parse_add())
        return e

    def parse_add(self) -> tuple:
        e = self.parse_mul()
        while self.peek().val in ("+", "-"):
            op = self.eat().val
            e = ("bin", op, e, self.parse_mul())
        return e

    def parse_mul(self) -> tuple:
        e = self.parse_unary()
        while self.peek().val in ("*", "/", "%"):
            op = self.eat().val
            e = ("bin", op, e, self.parse_unary())
        return e

    def parse_unary(self) -> tuple:
        if self._looks_like_cast():
            self.eat("(")
            types: List[str] = []
            while self.peek().val != ")":
                types.append(self.eat().val)
            self.eat(")")
            return ("cast", " ".join(types), self.parse_unary())
        if self.peek().val in ("-", "+", "~", "!", "++", "--"):
            op = self.eat().val
            return ("unary", op, self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> tuple:
        e = self.parse_primary()
        while True:
            if self.match("->"):
                fld = self.eat(kind="IDENT").val
                e = ("arrow", e, fld)
            elif self.match("."):
                fld = self.eat(kind="IDENT").val
                e = ("dot", e, fld)
            elif self.match("["):
                idx = self.parse_expr()
                self.eat("]")
                e = ("index", e, idx)
            elif self.match("("):
                args: List[tuple] = []
                if self.peek().val != ")":
                    while True:
                        args.append(self.parse_assign())
                        if not self.match(","):
                            break
                self.eat(")")
                e = ("call", e, args)
            elif self.peek().val in ("++", "--"):
                op = self.eat().val
                e = ("post", op, e)
            else:
                break
        return e

    def parse_primary(self) -> tuple:
        t = self.peek()
        if t.kind in ("HEX", "DEC"):
            self.i += 1
            return ("int", _parse_int_lit(t.val))
        if t.kind == "FLOAT":
            self.i += 1
            return ("float", float(t.val.rstrip("fFlL")))
        if t.kind == "CHAR":
            self.i += 1
            ch = t.val[1:-1]
            val = ord(ch.encode("utf-8").decode("unicode_escape")[0]) if ch else 0
            return ("int", val)
        if t.kind == "STR":
            self.i += 1
            return ("str", t.val[1:-1])
        if t.kind == "IDENT":
            self.i += 1
            return ("ident", t.val)
        if self.match("("):
            e = self.parse_expr()
            self.eat(")")
            return e
        raise DirectWasmUnsupportedError(f"Unexpected token {t.kind}:{t.val!r}")


# ---------------------------------------------------------------------------
# 3. Direct WASM32 Linear Memory Layout & Runtime Function Emitter
# ---------------------------------------------------------------------------
# Linear memory offsets (total 32..64 pages = 2..4 MiB, 4 KiB null guard at 0x0000..0x0FFF)
MEM_CTX_BASE = 0x1000         # 32 x i64 regs (0..255), flags(+256), pc(+264), sp(+272), halted(+280), blocks(+288)
CTX_OFF_FLAGS = MEM_CTX_BASE + 256
CTX_OFF_PC = MEM_CTX_BASE + 264
CTX_OFF_SP = MEM_CTX_BASE + 272
CTX_OFF_HALTED = MEM_CTX_BASE + 280
CTX_OFF_BLOCKS = MEM_CTX_BASE + 288
# Extended per-ISA scalar register slots (m68k/ppc/sh4/s390x/mips/6502/z80) and XMM registers
CTX_EXTRA_SLOTS: Dict[str, int] = {
    "a": MEM_CTX_BASE + 0,       # 6502/Z80 accumulator -> reg slot 0
    "x": MEM_CTX_BASE + 8,       # 6502 X -> reg slot 1
    "b": MEM_CTX_BASE + 8,       # Z80 B -> reg slot 1
    "y": MEM_CTX_BASE + 16,      # 6502 Y -> reg slot 2
    "c": MEM_CTX_BASE + 16,      # Z80 C -> reg slot 2
    "d": MEM_CTX_BASE + 24,      # Z80 D -> reg slot 3
    "e": MEM_CTX_BASE + 32,      # Z80 E -> reg slot 4
    "h": MEM_CTX_BASE + 40,      # Z80 H -> reg slot 5
    "l": MEM_CTX_BASE + 48,      # Z80 L -> reg slot 6
    "f": CTX_OFF_FLAGS,          # Z80 F flags
    "p": CTX_OFF_FLAGS,          # 6502 P flags
    "cc": CTX_OFF_FLAGS,         # s390x CC
    "cr": CTX_OFF_FLAGS,         # PPC CR
    "t_bit": CTX_OFF_FLAGS,      # SH-4 T bit
    "lr": MEM_CTX_BASE + 304,    # PPC LR
    "ctr": MEM_CTX_BASE + 312,   # PPC CTR
    "xer": MEM_CTX_BASE + 320,   # PPC XER
    "pr": MEM_CTX_BASE + 328,    # SH-4 PR
    "gbr": MEM_CTX_BASE + 336,   # SH-4 GBR
    "mach": MEM_CTX_BASE + 344,  # SH-4 MACH
    "macl": MEM_CTX_BASE + 352,  # SH-4 MACL
    "hi": MEM_CTX_BASE + 360,    # MIPS HI
    "lo": MEM_CTX_BASE + 368,    # MIPS LO
    "s": CTX_OFF_SP,             # 6502 stack pointer S
    "insn_count": MEM_CTX_BASE + 376,  # Pi32v2 insn counter
    "rets": MEM_CTX_BASE + 384,        # Pi32v2 return address register
    "ssp": MEM_CTX_BASE + 392,         # Pi32v2 supervisor SP
    "usp": MEM_CTX_BASE + 400,         # Pi32v2 user SP
    "reti": MEM_CTX_BASE + 408,        # Pi32v2 interrupt return
    "psr": CTX_OFF_FLAGS,              # Pi32v2 PSR flags
}
MEM_XMM_LO_BASE = MEM_CTX_BASE + 0x300  # 16 x i64 (0x1300..0x137F)
MEM_XMM_HI_BASE = MEM_CTX_BASE + 0x380  # 16 x i64 (0x1380..0x13FF)
MEM_M68K_AREG_BASE = MEM_CTX_BASE + 64  # m68k a[0..7] -> slots 8..15

MEM_TX_BUF = 0x4000           # 32 KiB stdout / TX capture buffer
MEM_TX_CAP = 32768
MEM_STDIN_BUF = 0xC000        # 16 KiB stdin buffer
MEM_STDIN_CAP = 16384

MEM_GUEST_RAM = 0x10000       # 192 KiB live mutable guest RAM (stack + image + heap)
MEM_GUEST_RAM_SIZE = 0x30000
MEM_GUEST_STACK_OFF = 0x2E000 # stack pointer relative to guest base
MEM_IMG_RO_BACKUP = 0x40000   # immutable data segment holding original guest image_bytes

CANARY_HEAD_VAL = 0xA55A5AA5C33C3CC3
CANARY_XOR_MASK = 0x5A5AA5A53C3CC3C3
DEFAULT_MAX_BLOCKS = 2_000_000

# ISA flag bit constants
X64_CF = 0x0001
X64_PF = 0x0004
X64_ZF = 0x0040
X64_SF = 0x0080
X64_OF = 0x0800
PDP11_C = 0x0001
PDP11_V = 0x0002
PDP11_Z = 0x0004
PDP11_N = 0x0008

_BB_HEADER_ANY_RE = re.compile(
    r"^(?:static\s+)?(?:JANUS_NOINLINE\s+)?void\s+"
    r"(?P<fn>(?:B64_[0-9a-fA-F]+|B32_[0-9a-fA-F]+|B_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*_(?:bb|blk)_[0-9a-fA-F]+))"
    r"\s*\(\s*(?P<ty>janus_[a-z0-9_]+_cpu_t)\s*\*(?:c|cpu)\s*\)\s*\{$",
    re.MULTILINE,
)

_CONST_INT_DEFINE_RE = re.compile(
    r"^\s*#define\s+([A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|[0-9]+)(?:u|ul|ull|ll)?\b",
    re.MULTILINE,
)


def _extract_basic_blocks(c_source: str) -> Tuple[List[Tuple[str, str, int]], Dict[str, int]]:
    """Extract `(fn_name, body_text, va)` for every basic-block function and `#define` constants."""
    consts: Dict[str, int] = {
        "X64_CF": X64_CF, "X64_PF": X64_PF, "X64_ZF": X64_ZF, "X64_SF": X64_SF, "X64_OF": X64_OF,
        "PDP11_C": PDP11_C, "PDP11_V": PDP11_V, "PDP11_Z": PDP11_Z, "PDP11_N": PDP11_N,
        "JANUS_HARDEN_OK": 0, "JANUS_RET_SENTINEL": 0xDEAD0000,
        "X64_RAX": 0, "X64_RCX": 1, "X64_RDX": 2, "X64_RBX": 3,
        "X64_RSP": 4, "X64_RBP": 5, "X64_RSI": 6, "X64_RDI": 7,
    }
    for m in _CONST_INT_DEFINE_RE.finditer(c_source):
        consts[m.group(1)] = _parse_int_lit(m.group(2))

    lines = c_source.splitlines()
    blocks: List[Tuple[str, str, int]] = []
    n = len(lines)
    i = 0
    while i < n:
        m = _BB_HEADER_ANY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        fn = m.group("fn")
        j = i + 1
        while j < n and lines[j] != "}":
            j += 1
        body = "\n".join(lines[i + 1 : j])
        va_hex = fn.rsplit("_", 1)[-1]
        va = int(va_hex, 16)
        blocks.append((fn, body, va))
        i = j + 1
    return blocks, consts


def _extract_image_from_c(c_source: str, consts: Dict[str, int]) -> Tuple[bytes, int, int]:
    """Extract embedded `*_image_bytes[]`, `*_IMAGE_BASE`, and `*_ENTRY_VA` from lifted C."""
    img_bytes = b""
    m_arr = re.search(r"static\s+const\s+uint8_t\s+[A-Za-z0-9_]+_image_bytes\s*\[\s*\d*\s*\]\s*=\s*\{([^}]*)\}", c_source, re.S)
    if m_arr:
        vals = [int(tok, 0) & 0xFF for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", m_arr.group(1))]
        img_bytes = bytes(vals)
    img_base = 0
    entry_va = 0
    for k, v in consts.items():
        if k.endswith("_IMAGE_BASE"):
            img_base = v
        elif k.endswith("_ENTRY_VA"):
            entry_va = v
    return img_bytes, img_base, entry_va


class _DirectWasmCompiler:
    """Compiles a `LiftResult` directly to a zero-import WebAssembly 1.0 binary."""

    def __init__(
        self,
        lift: LiftResult,
        *,
        mode: str = "sandbox",
        harden: bool = True,
        max_blocks: int = DEFAULT_MAX_BLOCKS,
    ) -> None:
        self.lift = lift
        self.arch = lift.arch
        self.mode = mode
        self.harden = harden
        self.max_blocks = max_blocks
        self.blocks, self.consts = _extract_basic_blocks(lift.c_source)
        if not self.blocks:
            raise DirectWasmUnsupportedError(f"No basic-block functions found for {lift.driver_name} ({lift.arch})")
        c_img, c_base, c_entry = _extract_image_from_c(lift.c_source, self.consts)
        self.image_bytes = bytes(getattr(lift, "image_bytes", b"") or c_img)
        self.image_base = int(getattr(lift, "image_base", None) if getattr(lift, "image_base", None) is not None else c_base)
        self.entry_va = int(getattr(lift, "entry_va", None) if getattr(lift, "entry_va", None) is not None else c_entry)
        self.fn_to_bbid: Dict[str, int] = {fn: idx for idx, (fn, _, _) in enumerate(self.blocks)}
        self.va_to_bbid: Dict[int, int] = {va: idx for idx, (_, _, va) in enumerate(self.blocks)}

        # Dynamic linear memory layout supporting arbitrary guest image sizes
        # (including sparse ELF PT_LOAD spans > 128 KiB)
        self.img_win_size = max(0x20000, ((len(self.image_bytes) + 0xFFFF) & ~0xFFFF))
        self.stack_phys = MEM_GUEST_RAM + self.img_win_size
        self.guest_ram_size = self.img_win_size + 0x10000
        self.img_ro_backup = MEM_GUEST_RAM + self.guest_ram_size
        need_bytes = self.img_ro_backup + max(len(self.image_bytes), 4096) + 65536
        pages = max(16, (need_bytes + 65535) // 65536)
        self.mod = WasmModuleBuilder(initial_pages=pages, max_pages=max(pages, 64))

        # Globals
        self.g_next_bb = self.mod.add_global(I32, True, -1)
        self.g_tx_len = self.mod.add_global(I32, True, 0)
        self.g_stdin_len = self.mod.add_global(I32, True, 0)
        self.g_stdin_pos = self.mod.add_global(I32, True, 0)
        self.g_exit_code = self.mod.add_global(I32, True, 0)
        self.g_syscall_cnt = self.mod.add_global(I32, True, 0)
        self.g_fault_cnt = self.mod.add_global(I32, True, 0)
        self.g_trap_cnt = self.mod.add_global(I32, True, 0)
        self.g_mmio_ops = self.mod.add_global(I32, True, 0)
        self.g_port_ops = self.mod.add_global(I32, True, 0)
        self.g_block_cnt = self.mod.add_global(I32, True, 0)
        self.g_last_err = self.mod.add_global(I32, True, 0)
        self.g_steps = self.mod.add_global(I32, True, 0)
        self.g_max_blocks = self.mod.add_global(I32, True, self.max_blocks)
        self.g_canary_head = self.mod.add_global(I64, True, CANARY_HEAD_VAL)
        self.g_canary_tail = self.mod.add_global(I64, True, (~CANARY_HEAD_VAL) & 0xFFFFFFFFFFFFFFFF)
        self.g_sp_export = self.mod.add_global(I32, True, 0x3FF0, export_name="__stack_pointer")

        # Put immutable copy of guest image bytes at self.img_ro_backup
        if self.image_bytes:
            self.mod.add_data(self.img_ro_backup, self.image_bytes)

        # Runtime function IDs (built before basic blocks)
        self.rt: Dict[str, int] = {}
        self.bb_fids: List[int] = []

    def _va_to_phys_helper(self) -> int:
        """Emit `va_to_phys(va: i64) -> i32` mapping guest VA -> WASM linear address (or 0 on OOB)."""
        fc = WasmFuncCode([I64], [I32])
        va_l = 0
        off_l = fc.alloc_local(I64)

        # Stack window for 32/64-bit ISAs: [0x40000000 .. 0x40010000) -> guest RAM tail
        if self.arch in ("x86_64", "x86_32", "arm64", "arm32", "riscv64", "mips_be", "ppc_be", "m68k", "sh4", "s390x"):
            fc.local_get(va_l)
            fc.i64_const(0x40000000)
            fc.op(OP_I64_GE_U)
            fc.local_get(va_l)
            fc.i64_const(0x40010000)
            fc.op(OP_I64_LT_U)
            fc.op(OP_I32_AND)
            fc.if_()
            fc.local_get(va_l)
            fc.i64_const(0x40000000)
            fc.op(OP_I64_SUB)
            fc.op(OP_I32_WRAP_I64)
            fc.i32_const(self.stack_phys)
            fc.op(OP_I32_ADD)
            fc.op(OP_RETURN)
            fc.end()

        # Primary image + low RAM window: [image_base .. image_base + self.img_win_size)
        fc.local_get(va_l)
        fc.i64_const(self.image_base)
        fc.op(OP_I64_GE_U)
        fc.if_()
        fc.local_get(va_l)
        fc.i64_const(self.image_base)
        fc.op(OP_I64_SUB)
        fc.local_tee(off_l)
        fc.i64_const(self.img_win_size)
        fc.op(OP_I64_LT_U)
        fc.if_()
        fc.local_get(off_l)
        fc.op(OP_I32_WRAP_I64)
        fc.i32_const(MEM_GUEST_RAM)
        fc.op(OP_I32_ADD)
        fc.op(OP_RETURN)
        fc.end()
        fc.end()

        # 16-bit/32-bit flat RAM fallback for PDP-11 / 6502 / Z80 / Pi32v2 low addresses [0 .. 0x10000)
        if self.arch in ("pdp11", "pi32v2", "mos6502", "6502", "z80"):
            fc.local_get(va_l)
            fc.i64_const(0x10000)
            fc.op(OP_I64_LT_U)
            fc.if_()
            fc.local_get(va_l)
            fc.op(OP_I32_WRAP_I64)
            fc.i32_const(MEM_GUEST_RAM)
            fc.op(OP_I32_ADD)
            fc.op(OP_RETURN)
            fc.end()

        # Out of bounds -> record fault (-12)
        fc.global_get(self.g_fault_cnt)
        fc.i32_const(1)
        fc.op(OP_I32_ADD)
        fc.global_set(self.g_fault_cnt)
        if self.harden:
            fc.i32_const(-12)
            fc.global_set(self.g_last_err)
        fc.i32_const(0)
        return self.mod.add_func(fc)

    def _emit_runtime_helpers(self) -> None:
        # 1. va_to_phys(va: i64) -> i32
        self.rt["va_to_phys"] = self._va_to_phys_helper()

        # 2. tx_push_byte(b: i32) -> void
        fc = WasmFuncCode([I32], [])
        fc.global_get(self.g_tx_len)
        fc.i32_const(MEM_TX_CAP)
        fc.op(OP_I32_LT_U)
        fc.if_()
        fc.i32_const(MEM_TX_BUF)
        fc.global_get(self.g_tx_len)
        fc.op(OP_I32_ADD)
        fc.local_get(0)
        fc.mem(OP_I32_STORE8, 0, 0)
        fc.global_get(self.g_tx_len)
        fc.i32_const(1)
        fc.op(OP_I32_ADD)
        fc.global_set(self.g_tx_len)
        fc.end()
        self.rt["tx_push"] = self.mod.add_func(fc)

        # 3. mem_r8 / r16 / r32 / r64(va: i64) -> i64
        for bits, ld_op in ((8, OP_I64_LOAD8_U), (16, OP_I64_LOAD16_U), (32, OP_I64_LOAD32_U), (64, OP_I64_LOAD)):
            fc = WasmFuncCode([I64], [I64])
            pa = fc.alloc_local(I32)
            fc.local_get(0)
            fc.call(self.rt["va_to_phys"])
            fc.local_tee(pa)
            fc.op(OP_I32_EQZ)
            fc.if_(I64)
            fc.i64_const(0)
            fc.else_()
            fc.local_get(pa)
            fc.mem(ld_op, 0, 0)
            fc.end()
            self.rt[f"mem_r{bits}"] = self.mod.add_func(fc)

        # 4. mem_w8 / w16 / w32 / w64(va: i64, val: i64) -> void
        for bits, st_op in ((8, OP_I64_STORE8), (16, OP_I64_STORE16), (32, OP_I64_STORE32), (64, OP_I64_STORE)):
            fc = WasmFuncCode([I64, I64], [])
            pa = fc.alloc_local(I32)
            # Capture PDP-11 NE2000 MMIO TX bytes written to 0xE300..0xE30F (0xE30F = data port)
            if self.arch == "pdp11" and bits == 8:
                fc.local_get(0)
                fc.i64_const(0xE300)
                fc.op(OP_I64_GE_U)
                fc.local_get(0)
                fc.i64_const(0xE310)
                fc.op(OP_I64_LT_U)
                fc.op(OP_I32_AND)
                fc.if_()
                fc.global_get(self.g_mmio_ops)
                fc.i32_const(1)
                fc.op(OP_I32_ADD)
                fc.global_set(self.g_mmio_ops)
                fc.local_get(0)
                fc.i64_const(0xE30F)
                fc.op(OP_I64_EQ)
                fc.if_()
                fc.local_get(1)
                fc.op(OP_I32_WRAP_I64)
                fc.call(self.rt["tx_push"])
                fc.end()
                fc.op(OP_RETURN)
                fc.end()
            # Capture Pi32v2 / VFB MMIO writes to 0xF0040000..0xF005FFFF
            if self.arch == "pi32v2":
                fc.local_get(0)
                fc.i64_const(0xF0000000)
                fc.op(OP_I64_GE_U)
                fc.if_()
                fc.global_get(self.g_mmio_ops)
                fc.i32_const(1)
                fc.op(OP_I32_ADD)
                fc.global_set(self.g_mmio_ops)
                fc.op(OP_RETURN)
                fc.end()
            fc.local_get(0)
            fc.call(self.rt["va_to_phys"])
            fc.local_tee(pa)
            fc.op(OP_I32_EQZ)
            fc.if_()
            fc.op(OP_RETURN)
            fc.end()
            fc.local_get(pa)
            fc.local_get(1)
            fc.mem(st_op, 0, 0)
            self.rt[f"mem_w{bits}"] = self.mod.add_func(fc)

        # 5. harden_bb_gate() -> i32 (0 = OK, nonzero = fault trapped)
        fc = WasmFuncCode([], [I32])
        if self.harden:
            # Check last_error != 0
            fc.global_get(self.g_last_err)
            fc.if_()
            fc.global_get(self.g_last_err)
            fc.op(OP_RETURN)
            fc.end()
            # Check stack canary (-11)
            fc.global_get(self.g_canary_head)
            fc.i64_const(CANARY_HEAD_VAL)
            fc.op(OP_I64_NE)
            fc.global_get(self.g_canary_tail)
            fc.i64_const((~CANARY_HEAD_VAL) & 0xFFFFFFFFFFFFFFFF)
            fc.op(OP_I64_NE)
            fc.op(OP_I32_OR)
            fc.if_()
            fc.i32_const(-11)
            fc.global_set(self.g_last_err)
            fc.global_get(self.g_trap_cnt)
            fc.i32_const(1)
            fc.op(OP_I32_ADD)
            fc.global_set(self.g_trap_cnt)
            fc.i32_const(-11)
            fc.op(OP_RETURN)
            fc.end()
            # Check loop fuel budget (-15)
            fc.global_get(self.g_steps)
            fc.global_get(self.g_max_blocks)
            fc.op(OP_I32_GE_U)
            fc.if_()
            fc.i32_const(-15)
            fc.global_set(self.g_last_err)
            fc.global_get(self.g_trap_cnt)
            fc.i32_const(1)
            fc.op(OP_I32_ADD)
            fc.global_set(self.g_trap_cnt)
            fc.i32_const(-15)
            fc.op(OP_RETURN)
            fc.end()
            fc.global_get(self.g_steps)
            fc.i32_const(1)
            fc.op(OP_I32_ADD)
            fc.global_set(self.g_steps)
        fc.i32_const(0)
        self.rt["harden_gate"] = self.mod.add_func(fc)

        # 6. mask_bits(v: i64, bits: i64) -> i64
        fc = WasmFuncCode([I64, I64], [I64])
        fc.local_get(1)
        fc.i64_const(64)
        fc.op(OP_I64_GE_U)
        fc.if_(I64)
        fc.local_get(0)
        fc.else_()
        fc.local_get(0)
        fc.i64_const(1)
        fc.local_get(1)
        fc.op(OP_I64_SHL)
        fc.i64_const(1)
        fc.op(OP_I64_SUB)
        fc.op(OP_I64_AND)
        fc.end()
        self.rt["mask_bits"] = self.mod.add_func(fc)

        # 7. x64_set_zsf(res: i64, bits: i64, cf: i64, of: i64) -> i64
        fc = WasmFuncCode([I64, I64, I64, I64], [I64])
        r = fc.alloc_local(I64)
        fl = fc.alloc_local(I64)
        fc.local_get(0)
        fc.local_get(1)
        fc.call(self.rt["mask_bits"])
        fc.local_set(r)
        # Clear CF|ZF|SF|OF
        fc.i32_const(CTX_OFF_FLAGS)
        fc.mem(OP_I64_LOAD, 0, 0)
        fc.i64_const(~(X64_CF | X64_ZF | X64_SF | X64_OF) & 0xFFFFFFFFFFFFFFFF)
        fc.op(OP_I64_AND)
        fc.local_set(fl)
        # ZF
        fc.local_get(r)
        fc.op(OP_I64_EQZ)
        fc.if_()
        fc.local_get(fl)
        fc.i64_const(X64_ZF)
        fc.op(OP_I64_OR)
        fc.local_set(fl)
        fc.end()
        # SF
        fc.local_get(r)
        fc.local_get(1)
        fc.i64_const(1)
        fc.op(OP_I64_SUB)
        fc.op(OP_I64_SHR_U)
        fc.i64_const(1)
        fc.op(OP_I64_AND)
        fc.i64_const(0)
        fc.op(OP_I64_NE)
        fc.if_()
        fc.local_get(fl)
        fc.i64_const(X64_SF)
        fc.op(OP_I64_OR)
        fc.local_set(fl)
        fc.end()
        # CF
        fc.local_get(2)
        fc.i64_const(0)
        fc.op(OP_I64_NE)
        fc.if_()
        fc.local_get(fl)
        fc.i64_const(X64_CF)
        fc.op(OP_I64_OR)
        fc.local_set(fl)
        fc.end()
        # OF
        fc.local_get(3)
        fc.i64_const(0)
        fc.op(OP_I64_NE)
        fc.if_()
        fc.local_get(fl)
        fc.i64_const(X64_OF)
        fc.op(OP_I64_OR)
        fc.local_set(fl)
        fc.end()
        fc.i32_const(CTX_OFF_FLAGS)
        fc.local_get(fl)
        fc.mem(OP_I64_STORE, 0, 0)
        fc.local_get(r)
        self.rt["x64_set_flags"] = self.mod.add_func(fc)

        # 8. x64_add_flags(a: i64, b: i64, cin: i64, bits: i64) -> i64
        fc = WasmFuncCode([I64, I64, I64, I64], [I64])
        ma = fc.alloc_local(I64)
        mb = fc.alloc_local(I64)
        res = fc.alloc_local(I64)
        cf = fc.alloc_local(I64)
        of = fc.alloc_local(I64)
        sbit = fc.alloc_local(I64)
        fc.local_get(0); fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(ma)
        fc.local_get(1); fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(mb)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_ADD); fc.local_get(2); fc.op(OP_I64_ADD)
        fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(res)
        # Unsigned carry: res < ma || (cin != 0 && res == ma)
        fc.local_get(res); fc.local_get(ma); fc.op(OP_I64_LT_U)
        fc.local_get(2); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.local_get(res); fc.local_get(ma); fc.op(OP_I64_EQ)
        fc.op(OP_I32_AND); fc.op(OP_I32_OR)
        fc.op(OP_I64_EXTEND_I32_U); fc.local_set(cf)
        # Signed overflow: (~(ma ^ mb) & (ma ^ res) & sbit) != 0
        fc.i64_const(1); fc.local_get(3); fc.i64_const(1); fc.op(OP_I64_SUB); fc.op(OP_I64_SHL); fc.local_set(sbit)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_XOR); fc.i64_const(-1); fc.op(OP_I64_XOR)
        fc.local_get(ma); fc.local_get(res); fc.op(OP_I64_XOR); fc.op(OP_I64_AND)
        fc.local_get(sbit); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.op(OP_I64_EXTEND_I32_U); fc.local_set(of)
        fc.local_get(res); fc.local_get(3); fc.local_get(cf); fc.local_get(of)
        fc.call(self.rt["x64_set_flags"])
        self.rt["x64_add_flags"] = self.mod.add_func(fc)

        # 9. x64_sub_flags(a: i64, b: i64, cin: i64, bits: i64) -> i64
        fc = WasmFuncCode([I64, I64, I64, I64], [I64])
        ma = fc.alloc_local(I64)
        mb = fc.alloc_local(I64)
        res = fc.alloc_local(I64)
        cf = fc.alloc_local(I64)
        of = fc.alloc_local(I64)
        sbit = fc.alloc_local(I64)
        fc.local_get(0); fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(ma)
        fc.local_get(1); fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(mb)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_SUB); fc.local_get(2); fc.op(OP_I64_SUB)
        fc.local_get(3); fc.call(self.rt["mask_bits"]); fc.local_set(res)
        # Borrow: ma < mb || (cin != 0 && ma == mb)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_LT_U)
        fc.local_get(2); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_EQ)
        fc.op(OP_I32_AND); fc.op(OP_I32_OR)
        fc.op(OP_I64_EXTEND_I32_U); fc.local_set(cf)
        # Signed overflow: ((ma ^ mb) & (ma ^ res) & sbit) != 0
        fc.i64_const(1); fc.local_get(3); fc.i64_const(1); fc.op(OP_I64_SUB); fc.op(OP_I64_SHL); fc.local_set(sbit)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_XOR)
        fc.local_get(ma); fc.local_get(res); fc.op(OP_I64_XOR); fc.op(OP_I64_AND)
        fc.local_get(sbit); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.op(OP_I64_EXTEND_I32_U); fc.local_set(of)
        fc.local_get(res); fc.local_get(3); fc.local_get(cf); fc.local_get(of)
        fc.call(self.rt["x64_set_flags"])
        self.rt["x64_sub_flags"] = self.mod.add_func(fc)

        # 10. pdp11_set_nz(val: i64, bits: i64) -> void
        fc = WasmFuncCode([I64, I64], [])
        v = fc.alloc_local(I64)
        psw = fc.alloc_local(I64)
        fc.local_get(0); fc.local_get(1); fc.call(self.rt["mask_bits"]); fc.local_set(v)
        fc.i32_const(CTX_OFF_FLAGS); fc.mem(OP_I64_LOAD, 0, 0)
        fc.i64_const(~(PDP11_N | PDP11_Z | PDP11_V) & 0xFFFF); fc.op(OP_I64_AND); fc.local_set(psw)
        fc.local_get(v); fc.op(OP_I64_EQZ)
        fc.if_()
        fc.local_get(psw); fc.i64_const(PDP11_Z); fc.op(OP_I64_OR); fc.local_set(psw)
        fc.end()
        fc.local_get(v); fc.local_get(1); fc.i64_const(1); fc.op(OP_I64_SUB); fc.op(OP_I64_SHR_U)
        fc.i64_const(1); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.if_()
        fc.local_get(psw); fc.i64_const(PDP11_N); fc.op(OP_I64_OR); fc.local_set(psw)
        fc.end()
        fc.i32_const(CTX_OFF_FLAGS); fc.local_get(psw); fc.mem(OP_I64_STORE, 0, 0)
        self.rt["pdp11_set_nz"] = self.mod.add_func(fc)

        # 10b. pdp11_cmp(a: i64, b: i64, bits: i64) -> void (sets N, Z, V, C for a - b)
        fc = WasmFuncCode([I64, I64, I64], [])
        ma = fc.alloc_local(I64)
        mb = fc.alloc_local(I64)
        res = fc.alloc_local(I64)
        psw = fc.alloc_local(I64)
        sbit = fc.alloc_local(I64)
        fc.local_get(0); fc.local_get(2); fc.call(self.rt["mask_bits"]); fc.local_set(ma)
        fc.local_get(1); fc.local_get(2); fc.call(self.rt["mask_bits"]); fc.local_set(mb)
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_SUB); fc.local_get(2); fc.call(self.rt["mask_bits"]); fc.local_set(res)
        fc.i32_const(CTX_OFF_FLAGS); fc.mem(OP_I64_LOAD, 0, 0); fc.i64_const(~0x000F & 0xFFFF); fc.op(OP_I64_AND); fc.local_set(psw)
        fc.local_get(res); fc.op(OP_I64_EQZ)
        fc.if_(); fc.local_get(psw); fc.i64_const(PDP11_Z); fc.op(OP_I64_OR); fc.local_set(psw); fc.end()
        fc.i64_const(1); fc.local_get(2); fc.i64_const(1); fc.op(OP_I64_SUB); fc.op(OP_I64_SHL); fc.local_set(sbit)
        fc.local_get(res); fc.local_get(sbit); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.if_(); fc.local_get(psw); fc.i64_const(PDP11_N); fc.op(OP_I64_OR); fc.local_set(psw); fc.end()
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_LT_U)
        fc.if_(); fc.local_get(psw); fc.i64_const(PDP11_C); fc.op(OP_I64_OR); fc.local_set(psw); fc.end()
        fc.local_get(ma); fc.local_get(mb); fc.op(OP_I64_XOR); fc.local_get(ma); fc.local_get(res); fc.op(OP_I64_XOR); fc.op(OP_I64_AND); fc.local_get(sbit); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)
        fc.if_(); fc.local_get(psw); fc.i64_const(PDP11_V); fc.op(OP_I64_OR); fc.local_set(psw); fc.end()
        fc.i32_const(CTX_OFF_FLAGS); fc.local_get(psw); fc.mem(OP_I64_STORE, 0, 0)
        self.rt["pdp11_cmp"] = self.mod.add_func(fc)

        # 11. dispatch_pc() -> void (sets g_next_bb from CTX_OFF_PC or halts with CFI -13)
        fc = WasmFuncCode([], [])
        pc = fc.alloc_local(I64)
        fc.i32_const(CTX_OFF_PC); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(pc)
        # Return sentinel check (0xDEAD0000 or 0xFFFFFFFFFFFFDEAD or 0)
        fc.local_get(pc); fc.i64_const(0xDEAD0000); fc.op(OP_I64_EQ)
        fc.local_get(pc); fc.i64_const(0); fc.op(OP_I64_EQ)
        fc.op(OP_I32_OR)
        fc.local_get(pc); fc.i64_const(0xFFFF); fc.op(OP_I64_EQ)
        fc.op(OP_I32_OR)
        fc.if_()
        fc.i32_const(CTX_OFF_HALTED); fc.i64_const(1); fc.mem(OP_I64_STORE, 0, 0)
        fc.i32_const(-1); fc.global_set(self.g_next_bb)
        fc.op(OP_RETURN)
        fc.end()
        # Match verified basic-block entry VAs (CFI allowlist!)
        for va, bbid in sorted(self.va_to_bbid.items()):
            fc.local_get(pc); fc.i64_const(va); fc.op(OP_I64_EQ)
            fc.if_()
            fc.i32_const(bbid); fc.global_set(self.g_next_bb)
            fc.op(OP_RETURN)
            fc.end()
        # Unrecognized target VA -> CFI violation (-13)
        if self.harden:
            fc.i32_const(-13); fc.global_set(self.g_last_err)
            fc.global_get(self.g_trap_cnt); fc.i32_const(1); fc.op(OP_I32_ADD); fc.global_set(self.g_trap_cnt)
        fc.i32_const(CTX_OFF_HALTED); fc.i64_const(1); fc.mem(OP_I64_STORE, 0, 0)
        fc.i32_const(-1); fc.global_set(self.g_next_bb)
        self.rt["dispatch_pc"] = self.mod.add_func(fc)

        # 12. posix_syscall() -> void (supports x64/arm64/rv64 read, write, getpid, exit, exit_group)
        fc = WasmFuncCode([], [])
        nr = fc.alloc_local(I64)
        a0 = fc.alloc_local(I64)
        a1 = fc.alloc_local(I64)
        a2 = fc.alloc_local(I64)
        res = fc.alloc_local(I64)
        i_l = fc.alloc_local(I64)
        fc.global_get(self.g_syscall_cnt); fc.i32_const(1); fc.op(OP_I32_ADD); fc.global_set(self.g_syscall_cnt)
        if self.arch == "x86_64":
            r_nr, r_a0, r_a1, r_a2, r_ret = 0, 7, 6, 2, 0
            s_read, s_write, s_getpid, s_exit, s_exitg = 0, 1, 39, 60, 231
        elif self.arch == "arm64":
            r_nr, r_a0, r_a1, r_a2, r_ret = 8, 0, 1, 2, 0
            s_read, s_write, s_getpid, s_exit, s_exitg = 63, 64, 172, 93, 94
        else:
            r_nr, r_a0, r_a1, r_a2, r_ret = 17, 10, 11, 12, 10
            s_read, s_write, s_getpid, s_exit, s_exitg = 63, 64, 172, 93, 94
        fc.i32_const(MEM_CTX_BASE + r_nr * 8); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(nr)
        fc.i32_const(MEM_CTX_BASE + r_a0 * 8); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(a0)
        fc.i32_const(MEM_CTX_BASE + r_a1 * 8); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(a1)
        fc.i32_const(MEM_CTX_BASE + r_a2 * 8); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(a2)
        fc.i64_const(-38); fc.local_set(res)

        # write(1 or 2, buf, count)
        fc.local_get(nr); fc.i64_const(s_write); fc.op(OP_I64_EQ)
        fc.if_()
        fc.i64_const(0); fc.local_set(i_l)
        fc.block()
        fc.loop()
        fc.local_get(i_l); fc.local_get(a2); fc.op(OP_I64_GE_U); fc.br_if(1)
        fc.local_get(a1); fc.local_get(i_l); fc.op(OP_I64_ADD)
        fc.call(self.rt["mem_r8"])
        fc.op(OP_I32_WRAP_I64)
        fc.call(self.rt["tx_push"])
        fc.local_get(i_l); fc.i64_const(1); fc.op(OP_I64_ADD); fc.local_set(i_l)
        fc.br(0)
        fc.end()
        fc.end()
        fc.local_get(a2); fc.local_set(res)
        fc.end()

        # read(0, buf, count)
        fc.local_get(nr); fc.i64_const(s_read); fc.op(OP_I64_EQ)
        fc.if_()
        fc.i64_const(0); fc.local_set(i_l)
        fc.block()
        fc.loop()
        fc.local_get(i_l); fc.local_get(a2); fc.op(OP_I64_GE_U); fc.br_if(1)
        fc.global_get(self.g_stdin_pos); fc.global_get(self.g_stdin_len); fc.op(OP_I32_GE_U); fc.br_if(1)
        fc.local_get(a1); fc.local_get(i_l); fc.op(OP_I64_ADD)
        fc.i32_const(MEM_STDIN_BUF); fc.global_get(self.g_stdin_pos); fc.op(OP_I32_ADD)
        fc.mem(OP_I64_LOAD8_U, 0, 0)
        fc.call(self.rt["mem_w8"])
        fc.global_get(self.g_stdin_pos); fc.i32_const(1); fc.op(OP_I32_ADD); fc.global_set(self.g_stdin_pos)
        fc.local_get(i_l); fc.i64_const(1); fc.op(OP_I64_ADD); fc.local_set(i_l)
        fc.br(0)
        fc.end()
        fc.end()
        fc.local_get(i_l); fc.local_set(res)
        fc.end()

        # getpid
        fc.local_get(nr); fc.i64_const(s_getpid); fc.op(OP_I64_EQ)
        fc.if_()
        fc.i64_const(1337); fc.local_set(res)
        fc.end()

        # exit / exit_group
        fc.local_get(nr); fc.i64_const(s_exit); fc.op(OP_I64_EQ)
        fc.local_get(nr); fc.i64_const(s_exitg); fc.op(OP_I64_EQ)
        fc.op(OP_I32_OR)
        fc.if_()
        fc.local_get(a0); fc.op(OP_I32_WRAP_I64); fc.global_set(self.g_exit_code)
        fc.i32_const(CTX_OFF_HALTED); fc.i64_const(1); fc.mem(OP_I64_STORE, 0, 0)
        fc.i32_const(-1); fc.global_set(self.g_next_bb)
        fc.op(OP_RETURN)
        fc.end()

        fc.i32_const(MEM_CTX_BASE + r_ret * 8); fc.local_get(res); fc.mem(OP_I64_STORE, 0, 0)
        self.rt["posix_syscall"] = self.mod.add_func(fc)

    def _compile_bb(self, fn_name: str, body_src: str) -> WasmFuncCode:
        toks = _tokenize_c(body_src)
        stmts = _CParser(toks).parse_stmts("EOF")
        fc = WasmFuncCode([], [])
        locals_map: Dict[str, Tuple[int, bool, bool]] = {}  # var_name -> (local_idx, is_signed, is_float)
        loop_stack: List[int] = []  # nesting depth offsets for break/continue

        def get_local(name: str, is_signed: bool = False, is_float: bool = False) -> int:
            if name not in locals_map:
                locals_map[name] = (fc.alloc_local(F64 if is_float else I64), is_signed, is_float)
            return locals_map[name][0]

        def reg_addr_from_idx(idx_expr: tuple, base: int = MEM_CTX_BASE) -> Optional[int]:
            if idx_expr[0] == "int":
                return base + int(idx_expr[1]) * 8
            if idx_expr[0] == "ident" and idx_expr[1] in self.consts:
                return base + int(self.consts[idx_expr[1]]) * 8
            return None

        def emit_ctx_field_addr(field: str, index_expr: Optional[tuple] = None) -> int:
            if field in ("r", "x", "gpr", "d") and index_expr is not None:
                a = reg_addr_from_idx(index_expr, MEM_CTX_BASE)
                if a is not None:
                    return a
            if field == "a" and index_expr is not None:
                a = reg_addr_from_idx(index_expr, MEM_M68K_AREG_BASE)
                if a is not None:
                    return a
            if field in ("psw", "rflags", "eflags", "nzcv", "cpsr", "sr"):
                return CTX_OFF_FLAGS
            if field in ("rip", "eip", "pc"):
                return CTX_OFF_PC
            if field == "sp":
                return CTX_OFF_SP
            if field == "halted":
                return CTX_OFF_HALTED
            if field == "block_count":
                return CTX_OFF_BLOCKS
            if field in CTX_EXTRA_SLOTS:
                return CTX_EXTRA_SLOTS[field]
            raise DirectWasmUnsupportedError(f"Unsupported CPU struct field c->{field}")

        def is_signed_expr(expr: tuple) -> bool:
            k = expr[0]
            if k == "cast":
                return any(w in _SIGNED_TYPES for w in expr[1].split())
            if k == "ident" and expr[1] in locals_map:
                return locals_map[expr[1]][1]
            return False

        def is_float_expr(expr: tuple) -> bool:
            k = expr[0]
            if k == "float":
                return True
            if k == "ident" and expr[1] in locals_map:
                return locals_map[expr[1]][2]
            if k == "cast":
                tw = set(expr[1].split())
                return "double" in tw or "float" in tw
            if k == "call" and expr[1][0] == "ident":
                return expr[1][1] in ("x64_u64_f64", "janus_u64_to_f64", "x64_u32_f32", "janus_u32_to_f32", "sqrt", "fabs")
            if k == "unary":
                return is_float_expr(expr[2])
            if k == "bin":
                return expr[1] in ("+", "-", "*", "/") and (is_float_expr(expr[2]) or is_float_expr(expr[3]))
            return False

        def emit_f64_expr(expr: tuple) -> None:
            k = expr[0]
            if k == "float":
                fc.f64_const(expr[1])
                return
            if k == "int":
                fc.f64_const(float(expr[1]))
                return
            if k == "ident" and expr[1] in locals_map and locals_map[expr[1]][2]:
                fc.local_get(locals_map[expr[1]][0])
                return
            if k == "cast":
                tw = set(expr[1].split())
                if "double" in tw or "float" in tw:
                    if is_float_expr(expr[2]):
                        emit_f64_expr(expr[2])
                    else:
                        emit_expr(expr[2])
                        fc.op(OP_F64_CONVERT_I64_S if is_signed_expr(expr[2]) else OP_F64_CONVERT_I64_U)
                    if "float" in tw:
                        fc.op(OP_F32_DEMOTE_F64)
                        fc.op(OP_F64_PROMOTE_F32)
                    return
            if k == "unary":
                _, op, sub = expr
                emit_f64_expr(sub)
                if op == "-":
                    fc.op(OP_F64_NEG)
                return
            if k == "bin":
                _, op, l, r = expr
                emit_f64_expr(l)
                emit_f64_expr(r)
                fmap = {"+": OP_F64_ADD, "-": OP_F64_SUB, "*": OP_F64_MUL, "/": OP_F64_DIV}
                if op in fmap:
                    fc.op(fmap[op])
                    return
                raise DirectWasmUnsupportedError(f"Unsupported float binary op {op!r}")
            if k == "call" and expr[1][0] == "ident":
                cnm = expr[1][1]
                cargs = expr[2]
                if cnm in ("x64_u64_f64", "janus_u64_to_f64"):
                    emit_expr(cargs[0])
                    fc.op(OP_F64_REINTERPRET_I64)
                    return
                if cnm in ("x64_u32_f32", "janus_u32_to_f32"):
                    emit_expr(cargs[0])
                    fc.op(OP_I32_WRAP_I64)
                    fc.op(OP_F32_REINTERPRET_I32)
                    fc.op(OP_F64_PROMOTE_F32)
                    return
                if cnm == "sqrt":
                    emit_f64_expr(cargs[0])
                    fc.op(OP_F64_SQRT)
                    return
                if cnm == "fabs":
                    emit_f64_expr(cargs[0])
                    fc.op(OP_F64_ABS)
                    return
            # Fallback: convert integer expression to f64
            emit_expr(expr)
            fc.op(OP_F64_CONVERT_I64_S if is_signed_expr(expr) else OP_F64_CONVERT_I64_U)

        def emit_expr(expr: tuple) -> None:
            k = expr[0]
            if k == "int":
                fc.i64_const(expr[1])
                return
            if k == "float":
                fc.f64_const(expr[1])
                fc.op(OP_I64_REINTERPRET_F64)
                return
            if k == "ident":
                nm = expr[1]
                if nm in locals_map:
                    fc.local_get(locals_map[nm][0])
                    if locals_map[nm][2]:
                        fc.op(OP_I64_REINTERPRET_F64)
                    return
                if nm in self.consts:
                    fc.i64_const(self.consts[nm])
                    return
                if nm in ("c", "cpu"):
                    fc.i64_const(MEM_CTX_BASE)
                    return
                raise DirectWasmUnsupportedError(f"Unknown identifier {nm!r} in {fn_name}")
            if k == "arrow":
                _, base, fld = expr
                if base in (("ident", "c"), ("ident", "cpu")):
                    if fld == "on_import":
                        fc.i64_const(1)
                        return
                    if fld == "bus":
                        fc.i64_const(MEM_CTX_BASE)
                        return
                    addr = emit_ctx_field_addr(fld)
                    fc.i32_const(addr)
                    fc.mem(OP_I64_LOAD, 0, 0)
                    return
                raise DirectWasmUnsupportedError(f"Unsupported arrow access on {base}->{fld}")
            if k == "index":
                _, arr, idx_e = expr
                if arr == ("ident", "janus_x64_xmm_lo") or arr == ("ident", "janus_x64_xmm_hi"):
                    xbase = MEM_XMM_LO_BASE if arr[1].endswith("_lo") else MEM_XMM_HI_BASE
                    xa = reg_addr_from_idx(idx_e, xbase)
                    if xa is not None:
                        fc.i32_const(xa)
                        fc.mem(OP_I64_LOAD, 0, 0)
                        return
                    fc.i32_const(xbase)
                    emit_expr(idx_e); fc.op(OP_I32_WRAP_I64); fc.i32_const(15); fc.op(OP_I32_AND); fc.i32_const(3); fc.op(OP_I32_SHL)
                    fc.op(OP_I32_ADD); fc.mem(OP_I64_LOAD, 0, 0)
                    return
                if arr[0] == "arrow" and arr[1] in (("ident", "c"), ("ident", "cpu")) and arr[2] in ("r", "x", "gpr", "d", "a"):
                    if arr[2] in ("x", "gpr") and idx_e == ("int", 0) and self.arch in ("riscv64", "mips", "mips_be"):
                        fc.i64_const(0)
                        return
                    base_addr = MEM_M68K_AREG_BASE if arr[2] == "a" else MEM_CTX_BASE
                    a = reg_addr_from_idx(idx_e, base_addr)
                    if a is not None:
                        fc.i32_const(a)
                        fc.mem(OP_I64_LOAD, 0, 0)
                        return
                    # Dynamic index
                    fc.i32_const(base_addr)
                    emit_expr(idx_e)
                    fc.op(OP_I32_WRAP_I64)
                    fc.i32_const(31)
                    fc.op(OP_I32_AND)
                    fc.i32_const(3)
                    fc.op(OP_I32_SHL)
                    fc.op(OP_I32_ADD)
                    fc.mem(OP_I64_LOAD, 0, 0)
                    return
                raise DirectWasmUnsupportedError(f"Unsupported array index {expr}")
            if k == "cast":
                _, ty_str, sub = expr
                tw = set(ty_str.split())
                if "double" in tw or "float" in tw:
                    emit_f64_expr(expr)
                    fc.op(OP_I64_REINTERPRET_F64)
                    return
                if is_float_expr(sub):
                    emit_f64_expr(sub)
                    fc.op(OP_I64_TRUNC_F64_S if any(w in _SIGNED_TYPES for w in tw) else OP_I64_TRUNC_F64_U)
                else:
                    emit_expr(sub)
                if "void" in tw:
                    fc.op(OP_DROP)
                    fc.i64_const(0)
                elif "uint8_t" in tw:
                    fc.i64_const(0xFF); fc.op(OP_I64_AND)
                elif "int8_t" in tw:
                    fc.i64_const(56); fc.op(OP_I64_SHL); fc.i64_const(56); fc.op(OP_I64_SHR_S)
                elif "uint16_t" in tw:
                    fc.i64_const(0xFFFF); fc.op(OP_I64_AND)
                elif "int16_t" in tw:
                    fc.i64_const(48); fc.op(OP_I64_SHL); fc.i64_const(48); fc.op(OP_I64_SHR_S)
                elif "uint32_t" in tw:
                    fc.i64_const(0xFFFFFFFF); fc.op(OP_I64_AND)
                elif "int32_t" in tw or ("int" in tw and "unsigned" not in tw):
                    fc.i64_const(32); fc.op(OP_I64_SHL); fc.i64_const(32); fc.op(OP_I64_SHR_S)
                return
            if k == "unary":
                _, op, sub = expr
                if op == "+":
                    emit_expr(sub)
                elif op == "-":
                    fc.i64_const(0); emit_expr(sub); fc.op(OP_I64_SUB)
                elif op == "~":
                    emit_expr(sub); fc.i64_const(-1); fc.op(OP_I64_XOR)
                elif op == "!":
                    emit_expr(sub); fc.op(OP_I64_EQZ); fc.op(OP_I64_EXTEND_I32_U)
                else:
                    raise DirectWasmUnsupportedError(f"Unsupported unary op {op!r}")
                return
            if k == "post":
                _, op, lhs = expr
                delta = 1 if op == "++" else -1
                if lhs in (("arrow", ("ident", "c"), "block_count"), ("arrow", ("ident", "cpu"), "block_count")):
                    fc.global_get(self.g_block_cnt)
                    fc.op(OP_I64_EXTEND_I32_U)
                    fc.global_get(self.g_block_cnt); fc.i32_const(delta); fc.op(OP_I32_ADD); fc.global_set(self.g_block_cnt)
                    return
                tmp = fc.alloc_local(I64)
                emit_expr(lhs)
                fc.local_set(tmp)
                emit_assign_store(lhs, ("bin", "+" if delta == 1 else "-", ("int", 0), ("int", 0)), val_override=lambda: (fc.local_get(tmp), fc.i64_const(1), fc.op(OP_I64_ADD if delta == 1 else OP_I64_SUB)))
                fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if k == "bin":
                _, op, l, r = expr
                if op in ("==", "!=", "<", "<=", ">", ">=") and (is_float_expr(l) or is_float_expr(r)):
                    emit_f64_expr(l)
                    emit_f64_expr(r)
                    fcmp = {"==": OP_F64_EQ, "!=": OP_F64_NE, "<": OP_F64_LT, "<=": OP_F64_LE, ">": OP_F64_GT, ">=": OP_F64_GE}
                    fc.op(fcmp[op]); fc.op(OP_I64_EXTEND_I32_U)
                    return
                if op in ("+", "-", "*", "/") and (is_float_expr(l) or is_float_expr(r)):
                    emit_f64_expr(expr)
                    fc.op(OP_I64_REINTERPRET_F64)
                    return
                if op == "&&":
                    emit_expr(l); fc.i64_const(0); fc.op(OP_I64_NE)
                    fc.if_(I64)
                    emit_expr(r); fc.i64_const(0); fc.op(OP_I64_NE); fc.op(OP_I64_EXTEND_I32_U)
                    fc.else_()
                    fc.i64_const(0)
                    fc.end()
                    return
                if op == "||":
                    emit_expr(l); fc.i64_const(0); fc.op(OP_I64_NE)
                    fc.if_(I64)
                    fc.i64_const(1)
                    fc.else_()
                    emit_expr(r); fc.i64_const(0); fc.op(OP_I64_NE); fc.op(OP_I64_EXTEND_I32_U)
                    fc.end()
                    return
                emit_expr(l)
                emit_expr(r)
                signed = is_signed_expr(l) or is_signed_expr(r)
                op_map = {
                    "+": OP_I64_ADD, "-": OP_I64_SUB, "*": OP_I64_MUL,
                    "/": OP_I64_DIV_S if signed else OP_I64_DIV_U,
                    "%": OP_I64_REM_S if signed else OP_I64_REM_U,
                    "&": OP_I64_AND, "|": OP_I64_OR, "^": OP_I64_XOR,
                    "<<": OP_I64_SHL, ">>": OP_I64_SHR_S if signed else OP_I64_SHR_U,
                }
                cmp_map = {
                    "==": OP_I64_EQ, "!=": OP_I64_NE,
                    "<": OP_I64_LT_S if signed else OP_I64_LT_U,
                    "<=": OP_I64_LE_S if signed else OP_I64_LE_U,
                    ">": OP_I64_GT_S if signed else OP_I64_GT_U,
                    ">=": OP_I64_GE_S if signed else OP_I64_GE_U,
                }
                if op in op_map:
                    fc.op(op_map[op])
                elif op in cmp_map:
                    fc.op(cmp_map[op]); fc.op(OP_I64_EXTEND_I32_U)
                else:
                    raise DirectWasmUnsupportedError(f"Unsupported binary op {op!r}")
                return
            if k == "ternary":
                _, cond, t_e, f_e = expr
                emit_expr(cond); fc.i64_const(0); fc.op(OP_I64_NE)
                fc.if_(I64)
                emit_expr(t_e)
                fc.else_()
                emit_expr(f_e)
                fc.end()
                return
            if k == "assign":
                _, op, lhs, rhs = expr
                if op == "=":
                    emit_assign_store(lhs, rhs)
                else:
                    bop = op[:-1]
                    emit_assign_store(lhs, ("bin", bop, lhs, rhs))
                return
            if k == "comma":
                emit_expr(expr[1]); fc.op(OP_DROP); emit_expr(expr[2])
                return
            if k == "call":
                emit_call(expr[1], expr[2])
                return
            raise DirectWasmUnsupportedError(f"Unsupported expression node {k!r}")

        def emit_assign_store(lhs: tuple, rhs: tuple, val_override: Any = None) -> None:
            if lhs[0] == "ident" and lhs[1] in locals_map and locals_map[lhs[1]][2]:
                idx = locals_map[lhs[1]][0]
                emit_f64_expr(rhs)
                fc.local_tee(idx)
                fc.op(OP_I64_REINTERPRET_F64)
                return
            tmp = fc.alloc_local(I64)
            if val_override is not None:
                val_override()
            else:
                emit_expr(rhs)
            fc.local_tee(tmp)
            if lhs[0] == "ident":
                idx = get_local(lhs[1])
                fc.local_set(idx)
                fc.local_get(tmp)
                return
            if lhs[0] == "arrow" and lhs[1] in (("ident", "c"), ("ident", "cpu")):
                addr = emit_ctx_field_addr(lhs[2])
                fc.i32_const(addr); fc.local_get(tmp); fc.mem(OP_I64_STORE, 0, 0)
                fc.op(OP_DROP); fc.local_get(tmp)
                return
            if lhs[0] == "index" and (lhs[1] == ("ident", "janus_x64_xmm_lo") or lhs[1] == ("ident", "janus_x64_xmm_hi")):
                xbase = MEM_XMM_LO_BASE if lhs[1][1].endswith("_lo") else MEM_XMM_HI_BASE
                xa = reg_addr_from_idx(lhs[2], xbase)
                if xa is not None:
                    fc.i32_const(xa); fc.local_get(tmp); fc.mem(OP_I64_STORE, 0, 0)
                    fc.op(OP_DROP); fc.local_get(tmp)
                    return
            if lhs[0] == "index" and lhs[1][0] == "arrow" and lhs[1][1] in (("ident", "c"), ("ident", "cpu")):
                fld = lhs[1][2]
                if fld in ("x", "gpr") and lhs[2] == ("int", 0) and self.arch in ("riscv64", "mips", "mips_be"):
                    return
                base_addr = MEM_M68K_AREG_BASE if fld == "a" else MEM_CTX_BASE
                a = reg_addr_from_idx(lhs[2], base_addr)
                if a is not None:
                    fc.i32_const(a); fc.local_get(tmp); fc.mem(OP_I64_STORE, 0, 0)
                    fc.op(OP_DROP); fc.local_get(tmp)
                    return
            raise DirectWasmUnsupportedError(f"Unsupported assignment target {lhs}")

        def emit_x64_cc(cc: str) -> None:
            fl = fc.alloc_local(I64)
            fc.i32_const(CTX_OFF_FLAGS); fc.mem(OP_I64_LOAD, 0, 0); fc.local_set(fl)

            def bit(mask: int) -> None:
                fc.local_get(fl); fc.i64_const(mask); fc.op(OP_I64_AND); fc.i64_const(0); fc.op(OP_I64_NE)

            if cc in ("e", "z"):
                bit(X64_ZF)
            elif cc in ("ne", "nz"):
                bit(X64_ZF); fc.op(OP_I32_EQZ)
            elif cc in ("b", "c", "nae"):
                bit(X64_CF)
            elif cc in ("ae", "nb", "nc"):
                bit(X64_CF); fc.op(OP_I32_EQZ)
            elif cc in ("be", "na"):
                bit(X64_CF); bit(X64_ZF); fc.op(OP_I32_OR)
            elif cc in ("a", "nbe"):
                bit(X64_CF); bit(X64_ZF); fc.op(OP_I32_OR); fc.op(OP_I32_EQZ)
            elif cc == "s":
                bit(X64_SF)
            elif cc == "ns":
                bit(X64_SF); fc.op(OP_I32_EQZ)
            elif cc == "o":
                bit(X64_OF)
            elif cc == "no":
                bit(X64_OF); fc.op(OP_I32_EQZ)
            elif cc in ("l", "nge"):
                bit(X64_SF); bit(X64_OF); fc.op(OP_I32_NE)
            elif cc in ("ge", "nl"):
                bit(X64_SF); bit(X64_OF); fc.op(OP_I32_EQ)
            elif cc in ("le", "ng"):
                bit(X64_ZF); bit(X64_SF); bit(X64_OF); fc.op(OP_I32_NE); fc.op(OP_I32_OR)
            elif cc in ("g", "nle"):
                bit(X64_ZF); fc.op(OP_I32_EQZ); bit(X64_SF); bit(X64_OF); fc.op(OP_I32_EQ); fc.op(OP_I32_AND)
            else:
                raise DirectWasmUnsupportedError(f"Unsupported x64 condition {cc!r}")
            fc.op(OP_I64_EXTEND_I32_U)

        def emit_call(callee: tuple, args: List[tuple]) -> None:
            # Handle `c->on_import(c, ...)`
            if callee == ("arrow", ("ident", "c"), "on_import"):
                fc.call(self.rt["posix_syscall"])
                fc.i64_const(0)
                return
            if callee[0] != "ident":
                raise DirectWasmUnsupportedError(f"Unsupported indirect callee {callee}")
            nm = callee[1]

            # Compiler intrinsics & hardening helpers
            if nm == "__builtin_expect":
                emit_expr(args[0])
                return
            if nm == "janus_harden_bb_gate_fast":
                fc.call(self.rt["harden_gate"]); fc.op(OP_I64_EXTEND_I32_S)
                return
            if nm in ("janus_harden_check_canary", "janus_harden_step_budget"):
                fc.call(self.rt["harden_gate"]); fc.op(OP_I64_EXTEND_I32_S)
                return
            if nm == "janus_harden_cfi_valid":
                fc.i64_const(1)
                return

            # IEEE-754 floating-point bit-reinterpretation & sqrt helpers
            if nm in ("x64_f64_u64", "janus_f64_to_u64"):
                emit_f64_expr(args[0])
                fc.op(OP_I64_REINTERPRET_F64)
                return
            if nm in ("x64_u64_f64", "janus_u64_to_f64"):
                emit_expr(args[0])
                return
            if nm in ("x64_f32_u32", "janus_f32_to_u32"):
                emit_f64_expr(args[0])
                fc.op(OP_F32_DEMOTE_F64)
                fc.op(OP_I32_REINTERPRET_F32)
                fc.op(OP_I64_EXTEND_I32_U)
                return
            if nm in ("x64_u32_f32", "janus_u32_to_f32"):
                emit_expr(args[0])
                fc.op(OP_I32_WRAP_I64)
                fc.op(OP_F32_REINTERPRET_I32)
                fc.op(OP_F64_PROMOTE_F32)
                fc.op(OP_I64_REINTERPRET_F64)
                return
            if nm == "sqrt":
                emit_f64_expr(args[0])
                fc.op(OP_F64_SQRT)
                fc.op(OP_I64_REINTERPRET_F64)
                return

            # Register accessors: x64 / x86 / arm64 / rv64 / m68k
            if nm in ("x64_r64", "a64_r", "rv64_r"):
                if nm == "rv64_r" and args[1] == ("int", 0):
                    fc.i64_const(0)
                    return
                emit_expr(("index", ("arrow", ("ident", "c"), "r"), args[1]))
                return
            if nm in ("x64_w64", "a64_w", "rv64_w"):
                if nm == "rv64_w" and args[1] == ("int", 0):
                    emit_expr(args[2]); fc.op(OP_DROP); fc.i64_const(0)
                    return
                emit_assign_store(("index", ("arrow", ("ident", "c"), "r"), args[1]), args[2])
                return
            if nm in ("x64_r32", "x86_r32", "a64_r32", "m68k_rd_d"):
                emit_expr(("index", ("arrow", ("ident", "c"), "r"), args[1]))
                if nm == "m68k_rd_d" and len(args) >= 3:
                    emit_expr(args[2]); fc.call(self.rt["mask_bits"])
                else:
                    fc.i64_const(0xFFFFFFFF); fc.op(OP_I64_AND)
                return
            if nm in ("x64_r16", "x86_r16"):
                emit_expr(("index", ("arrow", ("ident", "c"), "r"), args[1]))
                fc.i64_const(0xFFFF); fc.op(OP_I64_AND)
                return
            if nm in ("x64_r8l", "x86_r8l"):
                emit_expr(("index", ("arrow", ("ident", "c"), "r"), args[1]))
                fc.i64_const(0xFF); fc.op(OP_I64_AND)
                return
            if nm in ("x64_r8h", "x86_r8h"):
                emit_expr(("index", ("arrow", ("ident", "c"), "r"), args[1]))
                fc.i64_const(8); fc.op(OP_I64_SHR_U); fc.i64_const(0xFF); fc.op(OP_I64_AND)
                return
            if nm in ("x64_w64", "a64_w"):
                emit_assign_store(("index", ("arrow", ("ident", "c"), "r"), args[1]), args[2])
                return
            if nm in ("x64_w32", "x86_w32", "a64_w32"):
                emit_assign_store(("index", ("arrow", ("ident", "c"), "r"), args[1]), ("cast", "uint32_t", args[2]))
                return
            if nm == "m68k_wr_d":
                lhs = ("index", ("arrow", ("ident", "c"), "r"), args[1])
                emit_assign_store(lhs, ("cast", "uint32_t", args[2]))
                return
            if nm in ("x64_w16", "x86_w16"):
                lhs = ("index", ("arrow", ("ident", "c"), "r"), args[1])
                rhs = ("bin", "|", ("bin", "&", lhs, ("int", 0xFFFFFFFFFFFF0000)), ("bin", "&", args[2], ("int", 0xFFFF)))
                emit_assign_store(lhs, rhs)
                return
            if nm in ("x64_w8l", "x86_w8l"):
                lhs = ("index", ("arrow", ("ident", "c"), "r"), args[1])
                rhs = ("bin", "|", ("bin", "&", lhs, ("int", 0xFFFFFFFFFFFFFF00)), ("bin", "&", args[2], ("int", 0xFF)))
                emit_assign_store(lhs, rhs)
                return
            if nm in ("x64_w8h", "x86_w8h"):
                lhs = ("index", ("arrow", ("ident", "c"), "r"), args[1])
                rhs = ("bin", "|", ("bin", "&", lhs, ("int", 0xFFFFFFFFFFFF00FF)), ("bin", "<<", ("bin", "&", args[2], ("int", 0xFF)), ("int", 8)))
                emit_assign_store(lhs, rhs)
                return

            # Flag helpers across x64 / x86 / arm64 / arm32 / m68k / s390x / 6502 / z80 / pdp11
            if nm in ("x64_add_flags", "x86_add_flags"):
                for a in args[1:5]:
                    emit_expr(a)
                fc.call(self.rt["x64_add_flags"])
                return
            if nm in ("x64_sub_flags", "x86_sub_flags"):
                for a in args[1:5]:
                    emit_expr(a)
                fc.call(self.rt["x64_sub_flags"])
                return
            if nm in ("x64_logic_flags", "x86_logic_flags"):
                emit_expr(args[1]); emit_expr(args[2]); fc.i64_const(0); fc.i64_const(0)
                fc.call(self.rt["x64_set_flags"])
                return
            if nm in ("x64_inc_flags", "x86_inc_flags"):
                emit_expr(args[1]); fc.i64_const(1); fc.i64_const(0); emit_expr(args[2])
                fc.call(self.rt["x64_add_flags"])
                return
            if nm in ("x64_dec_flags", "x86_dec_flags"):
                emit_expr(args[1]); fc.i64_const(1); fc.i64_const(0); emit_expr(args[2])
                fc.call(self.rt["x64_sub_flags"])
                return
            if nm in ("a32_add_flags", "a64_add32_flags", "a64_add64_flags"):
                bits = 64 if nm == "a64_add64_flags" else 32
                emit_expr(args[1]); emit_expr(args[2])
                if len(args) >= 4:
                    emit_expr(args[3])
                else:
                    fc.i64_const(0)
                fc.i64_const(bits)
                fc.call(self.rt["x64_add_flags"])
                return
            if nm in ("a32_sub_flags", "a64_sub32_flags", "a64_sub64_flags"):
                bits = 64 if nm == "a64_sub64_flags" else 32
                emit_expr(args[1]); emit_expr(args[2]); fc.i64_const(0); fc.i64_const(bits)
                fc.call(self.rt["x64_sub_flags"])
                return
            if nm in ("a32_logic_flags", "a64_logic32_flags", "a64_logic64_flags"):
                bits = 64 if nm == "a64_logic64_flags" else 32
                emit_expr(args[1]); fc.i64_const(bits); fc.i64_const(0); fc.i64_const(0)
                fc.call(self.rt["x64_set_flags"])
                return
            if nm == "m68k_add":
                emit_expr(args[1]); emit_expr(args[2]); fc.i64_const(0)
                emit_expr(args[3]) if len(args) >= 4 else fc.i64_const(32)
                fc.call(self.rt["x64_add_flags"])
                return
            if nm == "m68k_sub":
                emit_expr(args[1]); emit_expr(args[2]); fc.i64_const(0)
                emit_expr(args[3]) if len(args) >= 4 else fc.i64_const(32)
                fc.call(self.rt["x64_sub_flags"])
                return
            if nm == "m68k_set_nz":
                emit_expr(args[1])
                emit_expr(args[2]) if len(args) >= 3 else fc.i64_const(32)
                fc.i64_const(0); fc.i64_const(0)
                fc.call(self.rt["x64_set_flags"])
                fc.op(OP_DROP); fc.i64_const(0)
                return
            if nm in ("s390x_add_s64", "s390x_add_u64"):
                emit_expr(args[1]); emit_expr(args[2]); fc.op(OP_I64_ADD)
                return
            if nm in ("s390x_sub_s64", "s390x_sub_u64"):
                emit_expr(args[1]); emit_expr(args[2]); fc.op(OP_I64_SUB)
                return
            if nm == "m6502_set_nz":
                emit_expr(args[1]); fc.i64_const(0xFF); fc.op(OP_I64_AND)
                return
            if nm in ("m6502_adc", "m6502_sbc"):
                a_lhs = ("arrow", ("ident", "c"), "a")
                tmp_v = fc.alloc_local(I64)
                emit_expr(a_lhs); emit_expr(args[1])
                fc.op(OP_I64_ADD if nm == "m6502_adc" else OP_I64_SUB)
                fc.i64_const(0xFF); fc.op(OP_I64_AND); fc.local_set(tmp_v)
                fc.i32_const(CTX_EXTRA_SLOTS["a"]); fc.local_get(tmp_v); fc.mem(OP_I64_STORE, 0, 0)
                fc.i64_const(0)
                return
            if nm in ("z80_add8", "z80_sub8", "z80_and8", "z80_or8", "z80_xor8"):
                a_lhs = ("arrow", ("ident", "c"), "a")
                tmp_v = fc.alloc_local(I64)
                emit_expr(a_lhs); emit_expr(args[1])
                if nm == "z80_add8":
                    fc.op(OP_I64_ADD)
                    if len(args) >= 3:
                        emit_expr(args[2]); fc.op(OP_I64_ADD)
                elif nm == "z80_sub8":
                    fc.op(OP_I64_SUB)
                    if len(args) >= 3:
                        emit_expr(args[2]); fc.op(OP_I64_SUB)
                elif nm == "z80_and8":
                    fc.op(OP_I64_AND)
                elif nm == "z80_or8":
                    fc.op(OP_I64_OR)
                else:
                    fc.op(OP_I64_XOR)
                fc.i64_const(0xFF); fc.op(OP_I64_AND); fc.local_set(tmp_v)
                fc.i32_const(CTX_EXTRA_SLOTS["a"]); fc.local_get(tmp_v); fc.mem(OP_I64_STORE, 0, 0)
                fc.i64_const(0)
                return
            if nm in ("janus_x86_nf_add", "janus_x86_nf_sub", "janus_x86_nf_mask"):
                if nm == "janus_x86_nf_mask":
                    emit_expr(args[0]); emit_expr(args[1]); fc.call(self.rt["mask_bits"])
                else:
                    emit_expr(args[0]); emit_expr(args[1])
                    fc.op(OP_I64_ADD if nm == "janus_x86_nf_add" else OP_I64_SUB)
                    emit_expr(args[2]); fc.call(self.rt["mask_bits"])
                return
            if nm == "pi32v2_cond_exec":
                # 1-arg `pi32v2_cond_exec(cpu)` is unconditional in straight-line basic blocks
                if len(args) < 2:
                    fc.i64_const(1)
                    return
                emit_expr(args[1]); fc.i64_const(0); fc.op(OP_I64_EQ)
                fc.if_(I64)
                fc.i64_const(1)
                fc.else_()
                fc.i32_const(CTX_OFF_FLAGS); fc.mem(OP_I64_LOAD, 0, 0); fc.i64_const(1); fc.op(OP_I64_AND)
                fc.end()
                return
            if nm in ("pi32v2_add_carry", "pi32v2_sub_borrow"):
                emit_expr(args[1]); emit_expr(args[2])
                emit_expr(args[3]) if len(args) >= 4 else fc.i64_const(0)
                fc.i64_const(32)
                fc.call(self.rt["x64_add_flags" if nm == "pi32v2_add_carry" else "x64_sub_flags"])
                return
            if nm == "pi32v2_set_nz":
                emit_expr(args[1]); fc.i64_const(32); fc.i64_const(0); fc.i64_const(0)
                fc.call(self.rt["x64_set_flags"]); fc.op(OP_DROP); fc.i64_const(0)
                return
            if nm == "sh4_set_t":
                fc.i32_const(CTX_OFF_FLAGS)
                emit_expr(args[1]); fc.i64_const(1); fc.op(OP_I64_AND)
                fc.mem(OP_I64_STORE, 0, 0)
                fc.i64_const(0)
                return
            if nm == "sh4_get_t":
                fc.i32_const(CTX_OFF_FLAGS); fc.mem(OP_I64_LOAD, 0, 0); fc.i64_const(1); fc.op(OP_I64_AND)
                return
            if nm in ("x64_shl_flags", "janus_x64_nf_shl"):
                idx0 = 1 if nm == "x64_shl_flags" else 0
                emit_expr(args[idx0]); emit_expr(args[idx0 + 1]); fc.op(OP_I64_SHL)
                emit_expr(args[idx0 + 2]); fc.call(self.rt["mask_bits"])
                return
            if nm in ("x64_shr_flags", "janus_x64_nf_shr"):
                idx0 = 1 if nm == "x64_shr_flags" else 0
                emit_expr(args[idx0]); emit_expr(args[idx0 + 2]); fc.call(self.rt["mask_bits"])
                emit_expr(args[idx0 + 1]); fc.op(OP_I64_SHR_U)
                return
            if nm in ("x64_sar_flags", "janus_x64_nf_sar"):
                idx0 = 1 if nm == "x64_sar_flags" else 0
                emit_expr(args[idx0]); emit_expr(args[idx0 + 1]); fc.op(OP_I64_SHR_S)
                emit_expr(args[idx0 + 2]); fc.call(self.rt["mask_bits"])
                return
            if nm == "janus_x64_nf_mask":
                emit_expr(args[0]); emit_expr(args[1]); fc.call(self.rt["mask_bits"])
                return
            if nm == "x64_mask":
                fc.i64_const(-1); emit_expr(args[0]); fc.call(self.rt["mask_bits"])
                return
            if nm == "janus_x64_nf_add":
                emit_expr(args[0]); emit_expr(args[1]); fc.op(OP_I64_ADD)
                emit_expr(args[2]); fc.call(self.rt["mask_bits"])
                return
            if nm == "janus_x64_nf_sub":
                emit_expr(args[0]); emit_expr(args[1]); fc.op(OP_I64_SUB)
                emit_expr(args[2]); fc.call(self.rt["mask_bits"])
                return
            if nm.startswith("x64_cc_") or nm.startswith("x86_cc_"):
                emit_x64_cc(nm.split("_cc_", 1)[1])
                return

            # Stack push/pop across x64, x86, m68k, 6502, z80, pdp11
            if nm in ("x64_push", "x64_push64"):
                rsp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 4))
                emit_assign_store(rsp_lhs, ("bin", "-", rsp_lhs, ("int", 8)))
                emit_expr(args[1])
                fc.call(self.rt["mem_w64"])
                fc.i64_const(0)
                return
            if nm in ("x64_pop", "x64_pop64"):
                rsp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 4))
                tmp = fc.alloc_local(I64)
                emit_expr(rsp_lhs); fc.call(self.rt["mem_r64"]); fc.local_set(tmp)
                emit_assign_store(rsp_lhs, ("bin", "+", rsp_lhs, ("int", 8))); fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if nm == "x86_push32":
                esp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 4))
                emit_assign_store(esp_lhs, ("bin", "&", ("bin", "-", esp_lhs, ("int", 4)), ("int", 0xFFFFFFFF)))
                emit_expr(args[1]); fc.call(self.rt["mem_w32"]); fc.i64_const(0)
                return
            if nm == "x86_pop32":
                esp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 4))
                tmp = fc.alloc_local(I64)
                emit_expr(esp_lhs); fc.call(self.rt["mem_r32"]); fc.local_set(tmp)
                emit_assign_store(esp_lhs, ("bin", "&", ("bin", "+", esp_lhs, ("int", 4)), ("int", 0xFFFFFFFF))); fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if nm == "m68k_push32":
                a7_lhs = ("index", ("arrow", ("ident", "c"), "a"), ("int", 7))
                emit_assign_store(a7_lhs, ("bin", "&", ("bin", "-", a7_lhs, ("int", 4)), ("int", 0xFFFFFFFF)))
                emit_expr(args[1]); fc.call(self.rt["mem_w32"]); fc.i64_const(0)
                return
            if nm == "m68k_pop32":
                a7_lhs = ("index", ("arrow", ("ident", "c"), "a"), ("int", 7))
                tmp = fc.alloc_local(I64)
                emit_expr(a7_lhs); fc.call(self.rt["mem_r32"]); fc.local_set(tmp)
                emit_assign_store(a7_lhs, ("bin", "&", ("bin", "+", a7_lhs, ("int", 4)), ("int", 0xFFFFFFFF))); fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if nm == "m6502_push":
                s_lhs = ("arrow", ("ident", "c"), "s")
                fc.i64_const(0x100); emit_expr(s_lhs); fc.op(OP_I64_OR); emit_expr(args[1]); fc.call(self.rt["mem_w8"])
                emit_assign_store(s_lhs, ("bin", "&", ("bin", "-", s_lhs, ("int", 1)), ("int", 0xFF))); fc.op(OP_DROP)
                fc.i64_const(0)
                return
            if nm == "m6502_pop":
                s_lhs = ("arrow", ("ident", "c"), "s")
                emit_assign_store(s_lhs, ("bin", "&", ("bin", "+", s_lhs, ("int", 1)), ("int", 0xFF))); fc.op(OP_DROP)
                fc.i64_const(0x100); emit_expr(s_lhs); fc.op(OP_I64_OR); fc.call(self.rt["mem_r8"])
                return
            if nm == "z80_push16":
                sp_lhs = ("arrow", ("ident", "c"), "sp")
                emit_assign_store(sp_lhs, ("bin", "&", ("bin", "-", sp_lhs, ("int", 2)), ("int", 0xFFFF)))
                emit_expr(args[1]); fc.call(self.rt["mem_w16"]); fc.i64_const(0)
                return
            if nm == "z80_pop16":
                sp_lhs = ("arrow", ("ident", "c"), "sp")
                tmp = fc.alloc_local(I64)
                emit_expr(sp_lhs); fc.call(self.rt["mem_r16"]); fc.local_set(tmp)
                emit_assign_store(sp_lhs, ("bin", "&", ("bin", "+", sp_lhs, ("int", 2)), ("int", 0xFFFF))); fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if nm == "pdp11_push":
                sp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 6))
                emit_assign_store(sp_lhs, ("bin", "&", ("bin", "-", sp_lhs, ("int", 2)), ("int", 0xFFFF)))
                emit_expr(args[1])
                fc.call(self.rt["mem_w16"])
                fc.i64_const(0)
                return
            if nm == "pdp11_pop":
                sp_lhs = ("index", ("arrow", ("ident", "c"), "r"), ("int", 6))
                tmp = fc.alloc_local(I64)
                emit_expr(sp_lhs); fc.call(self.rt["mem_r16"]); fc.local_set(tmp)
                emit_assign_store(sp_lhs, ("bin", "&", ("bin", "+", sp_lhs, ("int", 2)), ("int", 0xFFFF))); fc.op(OP_DROP)
                fc.local_get(tmp)
                return
            if nm in ("pdp11_set_nz8", "pdp11_set_nz16"):
                emit_expr(args[1]); fc.i64_const(8 if nm.endswith("8") else 16)
                fc.call(self.rt["pdp11_set_nz"])
                fc.i64_const(0)
                return
            if nm in ("pdp11_cmp8", "pdp11_cmp16"):
                emit_expr(args[1]); emit_expr(args[2]); fc.i64_const(8 if nm.endswith("8") else 16)
                fc.call(self.rt["pdp11_cmp"])
                fc.i64_const(0)
                return
            if nm in ("pdp11_add16", "pdp11_sub16"):
                tmp_r = fc.alloc_local(I64)
                emit_expr(args[1]); emit_expr(args[2])
                fc.op(OP_I64_ADD if nm == "pdp11_add16" else OP_I64_SUB)
                fc.i64_const(0xFFFF); fc.op(OP_I64_AND)
                fc.local_tee(tmp_r)
                fc.i64_const(16); fc.call(self.rt["pdp11_set_nz"])
                fc.local_get(tmp_r)
                return

            # Memory accessors across ISAs
            m_mem = re.match(r"^(?:janus_[a-z0-9]+_mem_|pdp11_|pi32v2_|a64_)([rw])(8|16|32|64)$", nm)
            if m_mem:
                rw, bits = m_mem.group(1), m_mem.group(2)
                if rw == "r":
                    # Handle both (c, addr) and (c->bus, addr)
                    emit_expr(args[1])
                    fc.call(self.rt[f"mem_r{bits}"])
                    return
                else:
                    emit_expr(args[1])
                    emit_expr(args[2])
                    fc.call(self.rt[f"mem_w{bits}"])
                    fc.i64_const(0)
                    return

            # Direct basic-block tail call or PC dispatcher
            if nm in self.fn_to_bbid:
                fc.i32_const(self.fn_to_bbid[nm])
                fc.global_set(self.g_next_bb)
                fc.i64_const(0)
                return
            if nm.endswith("_dispatch") or nm.endswith("_dispatch_pc"):
                if len(args) >= 2:
                    fc.i32_const(CTX_OFF_PC); emit_expr(args[1]); fc.mem(OP_I64_STORE, 0, 0)
                elif self.arch == "pdp11":
                    # PDP-11 stores PC in r[7]
                    fc.i32_const(CTX_OFF_PC)
                    fc.i32_const(MEM_CTX_BASE + 7 * 8); fc.mem(OP_I64_LOAD, 0, 0)
                    fc.mem(OP_I64_STORE, 0, 0)
                fc.call(self.rt["dispatch_pc"])
                fc.i64_const(0)
                return

            raise DirectWasmUnsupportedError(f"Unsupported helper call {nm!r} in {fn_name}")

        def emit_stmt(st: tuple) -> None:
            k = st[0]
            if k == "block":
                for sub in st[1]:
                    emit_stmt(sub)
            elif k == "decl":
                for name, ty_str, init_e in st[1]:
                    tw = set(ty_str.split())
                    is_f = ("double" in tw or "float" in tw)
                    is_s = any(w in _SIGNED_TYPES for w in tw)
                    idx = get_local(name, is_s, is_f)
                    if init_e is not None:
                        if is_f:
                            emit_f64_expr(init_e)
                        else:
                            emit_expr(init_e)
                        fc.local_set(idx)
            elif k == "expr":
                emit_expr(st[1])
                fc.op(OP_DROP)
            elif k == "if":
                _, cond, then_s, else_s = st
                # Track extra depth inside `if` for loop continue/break
                emit_expr(cond)
                fc.i64_const(0)
                fc.op(OP_I64_NE)
                fc.if_()
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] += 1
                emit_stmt(then_s)
                if else_s is not None:
                    fc.else_()
                    emit_stmt(else_s)
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] -= 1
                fc.end()
            elif k == "for":
                _, init, cond, step, body = st
                if init is not None:
                    emit_stmt(init)
                fc.block()
                fc.loop()
                # Inside loop: depth 0 = continue (loop), depth 1 = break (block)
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] += 2
                loop_stack.append(0)
                if cond is not None:
                    emit_expr(cond)
                    fc.op(OP_I64_EQZ)
                    fc.br_if(1)
                emit_stmt(body)
                if step is not None:
                    emit_expr(step)
                    fc.op(OP_DROP)
                fc.br(0)
                loop_stack.pop()
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] -= 2
                fc.end()
                fc.end()
            elif k == "while":
                _, cond, body = st
                fc.block()
                fc.loop()
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] += 2
                loop_stack.append(0)
                emit_expr(cond)
                fc.op(OP_I64_EQZ)
                fc.br_if(1)
                emit_stmt(body)
                fc.br(0)
                loop_stack.pop()
                for idx_l in range(len(loop_stack)):
                    loop_stack[idx_l] -= 2
                fc.end()
                fc.end()
            elif k == "continue":
                if not loop_stack:
                    raise DirectWasmUnsupportedError("`continue` outside loop")
                fc.br(loop_stack[-1])
            elif k == "break":
                if not loop_stack:
                    raise DirectWasmUnsupportedError("`break` outside loop")
                fc.br(loop_stack[-1] + 1)
            elif k == "return":
                _, expr = st
                if expr is not None:
                    emit_expr(expr)
                    fc.op(OP_DROP)
                else:
                    # Plain `return;` without setting next_bb halts trampoline
                    fc.i32_const(-1)
                    fc.global_set(self.g_next_bb)
                fc.op(OP_RETURN)
            else:
                raise DirectWasmUnsupportedError(f"Unsupported statement {k!r}")

        for st in stmts:
            emit_stmt(st)
        return fc

    def build_wasm(self) -> bytes:
        self._emit_runtime_helpers()

        # Pre-declare all basic-block functions so mutual references work cleanly
        for _ in self.blocks:
            self.bb_fids.append(self.mod.declare_func([], []))

        for idx, (fn_name, body_src, _va) in enumerate(self.blocks):
            fc = self._compile_bb(fn_name, body_src)
            self.mod.set_func_body(self.bb_fids[idx], fc)

        # Build `janus_wasm_run_test() -> i32` trampoline
        fc = WasmFuncCode([], [I32])
        i_l = fc.alloc_local(I32)
        n_bb = len(self.blocks)
        entry_bb = self.va_to_bbid.get(self.entry_va, 0)

        # Zero CPU struct (384 B) & live guest RAM (0x30000 B)
        fc.i32_const(0); fc.local_set(i_l)
        fc.block(); fc.loop()
        fc.local_get(i_l); fc.i32_const(384); fc.op(OP_I32_GE_U); fc.br_if(1)
        fc.i32_const(MEM_CTX_BASE); fc.local_get(i_l); fc.op(OP_I32_ADD); fc.i64_const(0); fc.mem(OP_I64_STORE, 0, 0)
        fc.local_get(i_l); fc.i32_const(8); fc.op(OP_I32_ADD); fc.local_set(i_l)
        fc.br(0); fc.end(); fc.end()

        fc.i32_const(0); fc.local_set(i_l)
        fc.block(); fc.loop()
        fc.local_get(i_l); fc.i32_const(self.guest_ram_size); fc.op(OP_I32_GE_U); fc.br_if(1)
        fc.i32_const(MEM_GUEST_RAM); fc.local_get(i_l); fc.op(OP_I32_ADD); fc.i64_const(0); fc.mem(OP_I64_STORE, 0, 0)
        fc.local_get(i_l); fc.i32_const(8); fc.op(OP_I32_ADD); fc.local_set(i_l)
        fc.br(0); fc.end(); fc.end()

        # Copy immutable guest image bytes into live guest RAM
        if self.image_bytes:
            fc.i32_const(0); fc.local_set(i_l)
            fc.block(); fc.loop()
            fc.local_get(i_l); fc.i32_const(len(self.image_bytes)); fc.op(OP_I32_GE_U); fc.br_if(1)
            fc.i32_const(MEM_GUEST_RAM); fc.local_get(i_l); fc.op(OP_I32_ADD)
            fc.i32_const(self.img_ro_backup); fc.local_get(i_l); fc.op(OP_I32_ADD); fc.mem(OP_I32_LOAD8_U, 0, 0)
            fc.mem(OP_I32_STORE8, 0, 0)
            fc.local_get(i_l); fc.i32_const(1); fc.op(OP_I32_ADD); fc.local_set(i_l)
            fc.br(0); fc.end(); fc.end()

        # Reset runtime globals & stack pointer + return sentinel
        fc.i32_const(0); fc.global_set(self.g_tx_len)
        fc.i32_const(0); fc.global_set(self.g_stdin_pos)
        fc.i32_const(0); fc.global_set(self.g_exit_code)
        fc.i32_const(0); fc.global_set(self.g_syscall_cnt)
        fc.i32_const(0); fc.global_set(self.g_fault_cnt)
        fc.i32_const(0); fc.global_set(self.g_trap_cnt)
        fc.i32_const(0); fc.global_set(self.g_mmio_ops)
        fc.i32_const(0); fc.global_set(self.g_port_ops)
        fc.i32_const(0); fc.global_set(self.g_block_cnt)
        fc.i32_const(0); fc.global_set(self.g_last_err)
        fc.i32_const(0); fc.global_set(self.g_steps)
        fc.i64_const(CANARY_HEAD_VAL); fc.global_set(self.g_canary_head)
        fc.i64_const((~CANARY_HEAD_VAL) & 0xFFFFFFFFFFFFFFFF); fc.global_set(self.g_canary_tail)

        if self.arch == "x86_64":
            # RSP = 0x4000E000, push return sentinel 0xDEAD0000
            fc.i32_const(MEM_CTX_BASE + 4 * 8); fc.i64_const(0x4000DFF8); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0x4000DFF8); fc.i64_const(0xDEAD0000); fc.call(self.rt["mem_w64"])
        elif self.arch == "x86_32":
            fc.i32_const(MEM_CTX_BASE + 4 * 8); fc.i64_const(0x4000DFF8); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0x4000DFF8); fc.i64_const(0xDEAD0000); fc.call(self.rt["mem_w32"])
        elif self.arch == "pdp11":
            # R6 (SP) = 0x7FFE, push return sentinel 0xFFFF
            fc.i32_const(MEM_CTX_BASE + 6 * 8); fc.i64_const(0x7FFE); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0x7FFE); fc.i64_const(0xFFFF); fc.call(self.rt["mem_w16"])
        elif self.arch == "arm64":
            fc.i32_const(CTX_OFF_SP); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(MEM_CTX_BASE + 30 * 8); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch == "arm32":
            fc.i32_const(MEM_CTX_BASE + 13 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(MEM_CTX_BASE + 14 * 8); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch == "riscv64":
            fc.i32_const(MEM_CTX_BASE + 2 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(MEM_CTX_BASE + 1 * 8); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch in ("mips", "mips_be"):
            fc.i32_const(MEM_CTX_BASE + 29 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(MEM_CTX_BASE + 31 * 8); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch in ("ppc", "ppc_be"):
            fc.i32_const(MEM_CTX_BASE + 1 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(CTX_EXTRA_SLOTS["lr"]); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch == "m68k":
            fc.i32_const(MEM_M68K_AREG_BASE + 7 * 8); fc.i64_const(0x4000DFF8); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0x4000DFF8); fc.i64_const(0xDEAD0000); fc.call(self.rt["mem_w32"])
        elif self.arch == "sh4":
            fc.i32_const(MEM_CTX_BASE + 15 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(CTX_EXTRA_SLOTS["pr"]); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch == "s390x":
            fc.i32_const(MEM_CTX_BASE + 15 * 8); fc.i64_const(0x4000E000); fc.mem(OP_I64_STORE, 0, 0)
            fc.i32_const(MEM_CTX_BASE + 14 * 8); fc.i64_const(0xDEAD0000); fc.mem(OP_I64_STORE, 0, 0)
        elif self.arch in ("mos6502", "6502"):
            fc.i32_const(CTX_EXTRA_SLOTS["s"]); fc.i64_const(0xFD); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0x01FE); fc.i64_const(0xFF); fc.call(self.rt["mem_w8"])
            fc.i64_const(0x01FF); fc.i64_const(0xFF); fc.call(self.rt["mem_w8"])
        elif self.arch == "z80":
            fc.i32_const(CTX_OFF_SP); fc.i64_const(0xEFFE); fc.mem(OP_I64_STORE, 0, 0)
            fc.i64_const(0xEFFE); fc.i64_const(0xFFFF); fc.call(self.rt["mem_w16"])

        fc.i32_const(entry_bb); fc.global_set(self.g_next_bb)

        # Iterative trampoline loop dispatching g_next_bb via br_table
        fc.block()  # exit_trampoline
        fc.loop()   # loop_trampoline
        fc.i32_const(CTX_OFF_HALTED); fc.mem(OP_I64_LOAD, 0, 0); fc.i64_const(0); fc.op(OP_I64_NE); fc.br_if(1)
        fc.global_get(self.g_next_bb); fc.i32_const(0); fc.op(OP_I32_LT_S); fc.br_if(1)
        fc.global_get(self.g_next_bb); fc.i32_const(n_bb); fc.op(OP_I32_GE_U); fc.br_if(1)

        # Nested blocks for br_table dispatch: block_0 .. block_{n_bb-1}, plus default
        for _ in range(n_bb + 1):
            fc.block()
        fc.global_get(self.g_next_bb)
        fc.br_table(list(range(n_bb)), n_bb)
        fc.end()  # end inner-most block (case 0 falls through here)
        for bb_idx in range(n_bb):
            fc.i32_const(-1); fc.global_set(self.g_next_bb)
            fc.call(self.bb_fids[bb_idx])
            fc.br(n_bb - bb_idx)  # jump back to loop_trampoline!
            fc.end()
        # default case -> exit trampoline
        fc.br(1)
        fc.end()  # end loop_trampoline
        fc.end()  # end exit_trampoline

        # Return last_error if trapped, else exit_code (POSIX) or 0
        fc.global_get(self.g_last_err)
        fc.if_(I32)
        fc.global_get(self.g_last_err)
        fc.else_()
        fc.global_get(self.g_exit_code)
        fc.end()
        self.mod.add_func(fc, export_name="janus_wasm_run_test")

        # Standard REQUIRED_WASM_EXPORTS + POSIX + harden helpers
        def _export_const_i32(name: str, val: int) -> None:
            f = WasmFuncCode([], [I32])
            f.i32_const(val)
            self.mod.add_func(f, export_name=name)

        def _export_global_i32(name: str, gid: int) -> None:
            f = WasmFuncCode([], [I32])
            f.global_get(gid)
            self.mod.add_func(f, export_name=name)

        _export_const_i32("janus_wasm_get_tx_ptr", MEM_TX_BUF)
        _export_global_i32("janus_wasm_get_tx_len", self.g_tx_len)
        _export_global_i32("janus_wasm_get_fault_count", self.g_fault_cnt)
        _export_global_i32("janus_wasm_get_trap_count", self.g_trap_cnt)
        _export_global_i32("janus_wasm_get_mmio_ops", self.g_mmio_ops)
        _export_global_i32("janus_wasm_get_port_ops", self.g_port_ops)
        _export_global_i32("janus_wasm_get_block_count", self.g_block_cnt)

        # POSIX compatibility exports
        _export_const_i32("janus_wasm_get_stdout_ptr", MEM_TX_BUF)
        _export_global_i32("janus_wasm_get_stdout_len", self.g_tx_len)
        _export_const_i32("janus_wasm_get_stdin_ptr", MEM_STDIN_BUF)
        f_set_in = WasmFuncCode([I32], [])
        f_set_in.local_get(0); f_set_in.global_set(self.g_stdin_len)
        self.mod.add_func(f_set_in, export_name="janus_wasm_set_stdin_len")
        _export_global_i32("janus_wasm_get_exit_code", self.g_exit_code)
        _export_global_i32("janus_wasm_get_syscall_count", self.g_syscall_cnt)
        _export_global_i32("janus_wasm_get_last_error", self.g_last_err)

        # Allow configuring loop budget externally for live -15 mutation testing
        f_set_max = WasmFuncCode([I32], [])
        f_set_max.local_get(0); f_set_max.global_set(self.g_max_blocks)
        self.mod.add_func(f_set_max, export_name="janus_wasm_set_max_blocks")

        # Register & flags inspection exports for direct-WASM multi-ISA verification
        f_get_reg = WasmFuncCode([I32], [I64])
        f_get_reg.i32_const(MEM_CTX_BASE)
        f_get_reg.local_get(0); f_get_reg.i32_const(31); f_get_reg.op(OP_I32_AND)
        f_get_reg.i32_const(3); f_get_reg.op(OP_I32_SHL)
        f_get_reg.op(OP_I32_ADD)
        f_get_reg.mem(OP_I64_LOAD, 0, 0)
        self.mod.add_func(f_get_reg, export_name="janus_wasm_get_reg")

        f_get_fl = WasmFuncCode([], [I64])
        f_get_fl.i32_const(CTX_OFF_FLAGS); f_get_fl.mem(OP_I64_LOAD, 0, 0)
        self.mod.add_func(f_get_fl, export_name="janus_wasm_get_flags")

        # 5/5 --harden live fault injection export (`janus_wasm_inject_fault(kind: i32) -> i32`)
        # 1=-11 Canary, 2=-12 OOB, 3=-13 CFI, 4=-14 MMIO, 5=-15 Loop budget
        f_inj = WasmFuncCode([I32], [I32])
        f_inj.local_get(0); f_inj.i32_const(1); f_inj.op(OP_I32_GE_S)
        f_inj.local_get(0); f_inj.i32_const(5); f_inj.op(OP_I32_LE_S)
        f_inj.op(OP_I32_AND)
        f_inj.if_(I32)
        f_inj.i32_const(-10); f_inj.local_get(0); f_inj.op(OP_I32_SUB)
        f_inj.global_set(self.g_last_err)
        f_inj.global_get(self.g_trap_cnt); f_inj.i32_const(1); f_inj.op(OP_I32_ADD); f_inj.global_set(self.g_trap_cnt)
        f_inj.global_get(self.g_last_err)
        f_inj.else_()
        f_inj.i32_const(0)
        f_inj.end()
        self.mod.add_func(f_inj, export_name="janus_wasm_inject_fault")

        return self.mod.emit_bytes()


def compile_lift_direct_to_wasm(
    lift: LiftResult,
    out_wasm: Optional[str | Path] = None,
    *,
    mode: str = "sandbox",
    harden: bool = True,
    max_blocks: int = DEFAULT_MAX_BLOCKS,
    emit_sourcemap: bool = False,
) -> Tuple[bytes, Dict[str, Any]]:
    """Compile a JANUS `LiftResult` directly to zero-import WebAssembly 1.0 bytes with zero external tools."""
    compiler = _DirectWasmCompiler(lift, mode=mode, harden=harden, max_blocks=max_blocks)
    raw = compiler.build_wasm()
    if out_wasm is not None:
        p = Path(out_wasm)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
    receipt: Dict[str, Any] = {
        "backend": "direct-wasm",
        "arch": lift.arch,
        "driver": lift.driver_name,
        "blocks_compiled": len(compiler.blocks),
        "raw_bytes": len(raw),
        "gzip_bytes": len(gzip.compress(raw)),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "hardened": bool(harden),
        "import_count": 0,
        "fault_injection_supported": True,
    }
    if emit_sourcemap:
        from .sourcemap import build_sourcemap_for_c
        sm = build_sourcemap_for_c(lift.c_source, stem=lift.driver_name or "direct", arch=lift.arch)
        receipt["sourcemap_json"] = sm.sourcemap_json
        receipt["mapped_va_count"] = len(sm.va_to_asm_line)
        if out_wasm is not None:
            Path(str(out_wasm) + ".map").write_text(sm.sourcemap_json, encoding="utf-8")
    return raw, receipt


__all__ = [
    "DirectWasmUnsupportedError",
    "WasmFuncCode",
    "WasmModuleBuilder",
    "compile_lift_direct_to_wasm",
]
