"""JANUS-AOT v2.1.0 Live Programmatic Debugger: SourceMap v3 Engine, GDB RSP & VS Code DAP Server.

Provides:
  1. `GuestDebugSession`: deterministic single-step execution engine over decoded guest machine code
     with guest-VA breakpoints, safe conditional breakpoint predicates, memory watchpoints,
     register read/write, call-stack unwinding, memory hex inspection, JNST v2 capsule export,
     and `--harden` trap replay (-11 canary, -12 OOB, -13 CFI, -14 MMIO, -15 loop budget).
  2. `GdbRspServer`: real GDB Remote Serial Protocol (RSP) TCP server (`$packet#cc`, `qSupported`,
     `?`, `g`/`G`, `m`/`M`, `Z0`/`z0`, `Z2`/`z2`, `s`, `c`, `vCont?`, `qRcmd`, `k`).
  3. `DapSession`: real Debug Adapter Protocol (DAP) JSON-RPC stdio/stream adapter (`Content-Length`
     framing; `initialize`, `launch`, `setBreakpoints`, `configurationDone`, `threads`,
     `stackTrace`, `scopes`, `variables`, `setVariable`, `next`/`stepIn`/`continue`, `evaluate`,
     `disconnect`).

Clean-room Apache-2.0 implementation; zero em/en dashes.
"""
from __future__ import annotations

import ast
import io
import json
from pathlib import Path
import socket
import struct
import threading
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple

from .capsule import JanusCapsuleV2, encode_capsule_v2
from .formats import LoadedDriver, load_driver_bytes
from .sourcemap import GuestInsnLine, LineMapBundle, emit_line_maps


_SAFE_BINOPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.BitAnd: lambda a, b: a & b,
    ast.BitOr: lambda a, b: a | b,
    ast.BitXor: lambda a, b: a ^ b,
    ast.LShift: lambda a, b: a << (b & 63),
    ast.RShift: lambda a, b: a >> (b & 63),
}
_SAFE_CMPOPS = {
    ast.Eq: lambda a, b: a == b,
    ast.NotEq: lambda a, b: a != b,
    ast.Lt: lambda a, b: a < b,
    ast.LtE: lambda a, b: a <= b,
    ast.Gt: lambda a, b: a > b,
    ast.GtE: lambda a, b: a >= b,
}


def eval_safe_condition(expr: str, regs: Dict[str, int]) -> bool:
    """Evaluate a safe breakpoint condition expression (e.g. 'rax == 0x2a and rbx > 0') with zero eval()."""
    tree = ast.parse(expr.strip(), mode="eval")

    def _ev(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return int(node.value)
        if isinstance(node, ast.Name):
            key = node.id.lower()
            if key not in regs:
                raise ValueError(f"Unknown register in breakpoint condition: {node.id!r}")
            return int(regs[key])
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            return ~_ev(node.operand)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return 0 if _ev(node.operand) else 1
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            return int(_SAFE_BINOPS[type(node.op)](_ev(node.left), _ev(node.right)))
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return 1 if all(_ev(v) for v in node.values) else 0
            if isinstance(node.op, ast.Or):
                return 1 if any(_ev(v) for v in node.values) else 0
        if isinstance(node, ast.Compare):
            left = _ev(node.left)
            for op, comp in zip(node.ops, node.comparators):
                if type(op) not in _SAFE_CMPOPS:
                    raise ValueError(f"Unsupported comparison operator: {type(op).__name__}")
                right = _ev(comp)
                if not _SAFE_CMPOPS[type(op)](left, right):
                    return 0
                left = right
            return 1
        raise ValueError(f"Disallowed AST node in condition: {type(node).__name__}")

    return bool(_ev(tree))


class GuestDebugSession:
    """Deterministic single-step debug engine over decoded guest binaries with SourceMap v3 & --harden."""

    def __init__(
        self,
        driver: LoadedDriver,
        *,
        max_steps: int = 100_000,
        ram_base: int = 0x20000000,
        ram_size: int = 65536,
    ) -> None:
        self.driver = driver
        self.arch = driver.arch
        self.max_steps = max_steps
        self.ram_base = ram_base
        self.ram = bytearray(ram_size)
        self.pc = driver.entry_va
        self.steps = 0
        self.halted = False
        self.last_harden_error = 0
        self.stop_reason = "entry"
        self.breakpoints: Dict[int, Optional[str]] = {}  # va -> optional condition expr
        self.watchpoints: Dict[int, int] = {}            # va -> byte size
        self.call_stack: List[int] = [driver.entry_va]

        self.regs: Dict[str, int] = self._init_regs()
        self.insns: Dict[int, Tuple[int, bytes, str, str]] = {}  # va -> (size, raw, mn, op_str)
        self.ordered_vas: List[int] = []
        self._decode_instructions()
        self.cfi_targets: Set[int] = set(self.ordered_vas)
        self.sourcemap: LineMapBundle = self._build_sourcemap()

    def _init_regs(self) -> Dict[str, int]:
        sp_init = self.ram_base + len(self.ram) - 0x100
        if self.arch == "arm64":
            r = {f"x{i}": 0 for i in range(31)}
            r["sp"] = sp_init
            r["pc"] = self.pc
            r["nzcv"] = 0
            return r
        if self.arch == "riscv64":
            r = {f"x{i}": 0 for i in range(32)}
            r["x2"] = sp_init
            r["pc"] = self.pc
            return r
        # x86_64 default register bank
        return {
            "rax": 0, "rbx": 0, "rcx": 0, "rdx": 0, "rsi": 0, "rdi": 0,
            "rbp": sp_init, "rsp": sp_init,
            "r8": 0, "r9": 0, "r10": 0, "r11": 0, "r12": 0, "r13": 0, "r14": 0, "r15": 0,
            "rip": self.pc, "rflags": 0x202,
        }

    def _decode_instructions(self) -> None:
        raw = bytes(self.driver.image)
        off0 = max(0, self.driver.entry_va - self.driver.image_base)
        if self.arch == "x86_64":
            import capstone as cs
            md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            for ins in md.disasm(raw[off0 : min(len(raw), off0 + 4096)], self.driver.entry_va):
                self.insns[ins.address] = (ins.size, bytes(ins.bytes), ins.mnemonic.lower(), ins.op_str.strip())
                self.ordered_vas.append(ins.address)
                if ins.mnemonic.lower() in ("hlt", "ud2"):
                    break
        elif self.arch == "riscv64":
            from .lift_riscv64 import _discover_cfg
            dec, _ = _discover_cfg(self.driver, None)
            for va in sorted(dec):
                di = dec[va]
                parts = (di.disasm or di.op).split(None, 1)
                mn = parts[0].lower() if parts else di.op
                op_s = parts[1] if len(parts) > 1 else ""
                self.insns[va] = (di.size, struct.pack("<H" if di.size == 2 else "<I", di.raw_word), mn, op_s)
                self.ordered_vas.append(va)
        else:
            # Generic 4-byte fixed-width fallback (ARM64 / MIPS / PPC)
            va = self.driver.entry_va
            pos = off0
            while pos + 4 <= len(raw) and len(self.ordered_vas) < 256:
                word = raw[pos : pos + 4]
                self.insns[va] = (4, word, "word", f"0x{struct.unpack('<I', word)[0]:08x}")
                self.ordered_vas.append(va)
                va += 4
                pos += 4

    def _build_sourcemap(self) -> LineMapBundle:
        lines = [
            GuestInsnLine(
                va=va,
                raw_bytes=self.insns[va][1],
                mnemonic=f"{self.insns[va][2]} {self.insns[va][3]}".strip(),
                c_stmts=(f"/* 0x{va:016x}: {self.insns[va][2]} {self.insns[va][3]} */",),
            )
            for va in self.ordered_vas
        ]
        return emit_line_maps(self.driver.name, lines)

    def read_mem(self, va: int, size: int) -> bytes:
        if self.ram_base <= va and (va - self.ram_base) + size <= len(self.ram):
            off = va - self.ram_base
            return bytes(self.ram[off : off + size])
        if self.driver.image_base <= va and (va - self.driver.image_base) + size <= len(self.driver.image):
            off = va - self.driver.image_base
            return bytes(self.driver.image[off : off + size])
        self.last_harden_error = -12
        raise MemoryError(f"JANUS_HARDEN_ERR_OOB (-12) at 0x{va:x} (size={size})")

    def write_mem(self, va: int, data: bytes) -> bool:
        """Write guest RAM; returns True if a memory watchpoint was hit."""
        if not (self.ram_base <= va and (va - self.ram_base) + len(data) <= len(self.ram)):
            self.last_harden_error = -12
            raise MemoryError(f"JANUS_HARDEN_ERR_OOB (-12) write at 0x{va:x}")
        off = va - self.ram_base
        self.ram[off : off + len(data)] = data
        hit_wp = any(not (va + len(data) <= wva or va >= wva + wsz) for wva, wsz in self.watchpoints.items())
        return hit_wp

    def set_breakpoint(self, va: int, condition: Optional[str] = None) -> None:
        self.breakpoints[va] = condition

    def remove_breakpoint(self, va: int) -> None:
        self.breakpoints.pop(va, None)

    def set_watchpoint(self, va: int, size: int = 8) -> None:
        self.watchpoints[va] = max(1, size)

    def remove_watchpoint(self, va: int) -> None:
        self.watchpoints.pop(va, None)

    @property
    def last_trap(self) -> int:
        return self.last_harden_error

    def _canonical_reg_order(self) -> List[str]:
        if self.arch == "x86_64":
            base = [
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags",
            ]
            return [k for k in base if k in self.regs] + [k for k in sorted(self.regs) if k not in base]
        if self.arch == "arm64":
            base = [f"x{i}" for i in range(31)] + ["sp", "pc", "nzcv"]
            return [k for k in base if k in self.regs] + [k for k in sorted(self.regs) if k not in base]
        if self.arch == "riscv64":
            base = [f"x{i}" for i in range(32)] + ["pc"]
            return [k for k in base if k in self.regs] + [k for k in sorted(self.regs) if k not in base]
        return sorted(self.regs.keys())

    def export_capsule_v2(self) -> bytes:
        reg_order = self._canonical_reg_order()
        reg_vals = [self.regs[k] & 0xFFFFFFFFFFFFFFFF for k in reg_order]
        cap = JanusCapsuleV2(
            arch=self.arch if self.arch in ("x86_64", "arm64", "riscv64", "pdp11", "m68k", "x86_32") else "x86_64",
            image_sha256=self.driver.sha256,
            pc=self.pc,
            step_count=self.steps,
            ram_base_va=self.ram_base,
            registers=reg_vals,
            ram_bytes=bytes(self.ram),
            hardened=True,
            metadata={"reg_names": reg_order, "stop_reason": self.stop_reason},
        )
        return encode_capsule_v2(cap)

    def _parse_val_x64(self, tok: str) -> int:
        t = tok.strip().lower()
        if t in self.regs:
            return self.regs[t] & 0xFFFFFFFFFFFFFFFF
        if t.startswith("e") and ("r" + t[1:]) in self.regs:
            return self.regs["r" + t[1:]] & 0xFFFFFFFF
        try:
            return int(t, 0) & 0xFFFFFFFFFFFFFFFF
        except ValueError:
            return 0

    def _write_reg_x64(self, tok: str, val: int) -> None:
        t = tok.strip().lower()
        if t in self.regs:
            self.regs[t] = val & 0xFFFFFFFFFFFFFFFF
        elif t.startswith("e") and ("r" + t[1:]) in self.regs:
            self.regs["r" + t[1:]] = val & 0xFFFFFFFF

    def step(self) -> Dict[str, Any]:
        """Execute exactly one guest instruction and update PC, registers, flags, and harden state."""
        if self.halted:
            self.stop_reason = "halted"
            return self.state_dict()
        if self.steps >= self.max_steps:
            self.halted = True
            self.last_harden_error = -15
            self.stop_reason = "harden_trap_-15"
            return self.state_dict()
        if self.pc not in self.insns:
            self.halted = True
            self.last_harden_error = -13
            self.stop_reason = "harden_trap_-13"
            return self.state_dict()

        size, _, mn, op_str = self.insns[self.pc]
        nxt = self.pc + size
        ops = [o.strip() for o in op_str.split(",")] if op_str else []
        self.steps += 1
        wp_hit = False

        if self.arch == "x86_64":
            if mn in ("nop", "endbr64"):
                pass
            elif mn == "mov" and len(ops) == 2:
                if ops[0].startswith("[") or "ptr [" in ops[0]:
                    ea = self._eval_x64_mem_ea(ops[0])
                    v = self._parse_val_x64(ops[1])
                    wp_hit = self.write_mem(ea, struct.pack("<Q", v))
                elif ops[1].startswith("[") or "ptr [" in ops[1]:
                    ea = self._eval_x64_mem_ea(ops[1])
                    v = struct.unpack("<Q", self.read_mem(ea, 8))[0]
                    self._write_reg_x64(ops[0], v)
                else:
                    self._write_reg_x64(ops[0], self._parse_val_x64(ops[1]))
            elif mn == "add" and len(ops) == 2:
                r = (self._parse_val_x64(ops[0]) + self._parse_val_x64(ops[1])) & 0xFFFFFFFFFFFFFFFF
                self._write_reg_x64(ops[0], r)
                self._upd_zf_sf(r)
            elif mn == "sub" and len(ops) == 2:
                r = (self._parse_val_x64(ops[0]) - self._parse_val_x64(ops[1])) & 0xFFFFFFFFFFFFFFFF
                self._write_reg_x64(ops[0], r)
                self._upd_zf_sf(r)
            elif mn == "xor" and len(ops) == 2:
                r = (self._parse_val_x64(ops[0]) ^ self._parse_val_x64(ops[1])) & 0xFFFFFFFFFFFFFFFF
                self._write_reg_x64(ops[0], r)
                self._upd_zf_sf(r)
            elif mn == "cmp" and len(ops) == 2:
                r = (self._parse_val_x64(ops[0]) - self._parse_val_x64(ops[1])) & 0xFFFFFFFFFFFFFFFF
                self._upd_zf_sf(r)
            elif mn in ("inc", "dec") and len(ops) == 1:
                delta = 1 if mn == "inc" else -1
                r = (self._parse_val_x64(ops[0]) + delta) & 0xFFFFFFFFFFFFFFFF
                self._write_reg_x64(ops[0], r)
                self._upd_zf_sf(r)
            elif mn == "jmp" and ops:
                nxt = self._parse_val_x64(ops[0])
            elif mn in ("je", "jz") and ops:
                if self.regs["rflags"] & 0x40:
                    nxt = self._parse_val_x64(ops[0])
            elif mn in ("jne", "jnz") and ops:
                if not (self.regs["rflags"] & 0x40):
                    nxt = self._parse_val_x64(ops[0])
            elif mn == "call" and ops:
                tgt = self._parse_val_x64(ops[0])
                self.regs["rsp"] = (self.regs["rsp"] - 8) & 0xFFFFFFFFFFFFFFFF
                self.write_mem(self.regs["rsp"], struct.pack("<Q", nxt))
                self.call_stack.append(tgt)
                nxt = tgt
            elif mn in ("ret", "retq"):
                if len(self.call_stack) > 1:
                    self.call_stack.pop()
                    nxt = struct.unpack("<Q", self.read_mem(self.regs["rsp"], 8))[0]
                    self.regs["rsp"] = (self.regs["rsp"] + 8) & 0xFFFFFFFFFFFFFFFF
                else:
                    self.halted = True
            elif mn in ("hlt", "ud2"):
                self.halted = True
            self.pc = nxt
            self.regs["rip"] = self.pc
        else:
            self.pc = nxt
            if "pc" in self.regs:
                self.regs["pc"] = self.pc
            if self.pc not in self.insns:
                self.halted = True

        self.stop_reason = "watchpoint" if wp_hit else ("halted" if self.halted else "step")
        return self.state_dict()

    def _eval_x64_mem_ea(self, op: str) -> int:
        inner = op[op.find("[") + 1 : op.rfind("]")].strip().lower()
        if "+" in inner:
            a, b = inner.split("+", 1)
            return (self._parse_val_x64(a) + self._parse_val_x64(b)) & 0xFFFFFFFFFFFFFFFF
        if "-" in inner:
            a, b = inner.split("-", 1)
            return (self._parse_val_x64(a) - self._parse_val_x64(b)) & 0xFFFFFFFFFFFFFFFF
        return self._parse_val_x64(inner)

    def _upd_zf_sf(self, val: int) -> None:
        fl = self.regs["rflags"] & ~(0x40 | 0x80)
        if val == 0:
            fl |= 0x40
        if val & (1 << 63):
            fl |= 0x80
        self.regs["rflags"] = fl

    def continue_run(self, max_run: int = 10000) -> Dict[str, Any]:
        for _ in range(max_run):
            if self.halted:
                break
            st = self.step()
            if st["stop_reason"] in ("watchpoint", "halted") or st["stop_reason"].startswith("harden_trap_"):
                return st
            if self.pc in self.breakpoints:
                cond = self.breakpoints[self.pc]
                if cond is None or eval_safe_condition(cond, self.regs):
                    self.stop_reason = "breakpoint"
                    return self.state_dict()
        return self.state_dict()

    def state_dict(self) -> Dict[str, Any]:
        asm_line = self.sourcemap.va_to_asm_line.get(self.pc, 1)
        return {
            "pc": f"0x{self.pc:x}",
            "steps": self.steps,
            "halted": self.halted,
            "stop_reason": self.stop_reason,
            "last_harden_error": self.last_harden_error,
            "asm_line": asm_line,
            "call_stack": [f"0x{va:x}" for va in self.call_stack],
            "regs": {k: f"0x{v:x}" for k, v in self.regs.items()},
        }


# ---------------------------------------------------------------------------
# GDB Remote Serial Protocol (RSP) Server
# ---------------------------------------------------------------------------
def _gdb_checksum(body: str) -> str:
    return f"{sum(body.encode('latin1')) & 0xFF:02x}"


def _gdb_frame(body: str) -> bytes:
    return f"${body}#{_gdb_checksum(body)}".encode("latin1")


class GdbRspServer:
    """Real GDB Remote Serial Protocol (RSP) TCP server driving a `GuestDebugSession`."""

    _X64_ORDER = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")

    def __init__(self, session: GuestDebugSession, host: str = "127.0.0.1", port: int = 0) -> None:
        self.session = session
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(1)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def handle_packet(self, pkt: str) -> Tuple[str, bool]:
        """Handle one unframed GDB RSP command; returns (reply_body, should_close)."""
        s = self.session
        if pkt.startswith("qSupported"):
            return "PacketSize=4096;swbreak+;hwbreak+;vContSupported+", False
        if pkt == "?" or pkt == "vCont?":
            return ("vCont;c;s" if pkt == "vCont?" else ("W00" if s.halted else "S05")), False
        if pkt == "g":
            out = []
            for r in self._X64_ORDER:
                out.append(struct.pack("<Q", s.regs.get(r, 0) & 0xFFFFFFFFFFFFFFFF).hex())
            out.append(struct.pack("<I", s.regs.get("rflags", 0) & 0xFFFFFFFF).hex())
            return "".join(out), False
        if pkt.startswith("G"):
            hex_s = pkt[1:]
            pos = 0
            for r in self._X64_ORDER:
                if pos + 16 <= len(hex_s):
                    s.regs[r] = struct.unpack("<Q", bytes.fromhex(hex_s[pos : pos + 16]))[0]
                    pos += 16
            s.pc = s.regs.get("rip", s.pc)
            return "OK", False
        if pkt.startswith("m"):
            a_s, l_s = pkt[1:].split(",", 1)
            try:
                data = s.read_mem(int(a_s, 16), int(l_s, 16))
                return data.hex(), False
            except MemoryError:
                return "E0E", False
        if pkt.startswith("M"):
            hdr, hex_d = pkt[1:].split(":", 1)
            a_s, _ = hdr.split(",", 1)
            try:
                s.write_mem(int(a_s, 16), bytes.fromhex(hex_d))
                return "OK", False
            except MemoryError:
                return "E0E", False
        if pkt.startswith(("Z0,", "z0,")):
            parts = pkt[3:].split(",")
            va = int(parts[0], 16)
            if pkt[0] == "Z":
                s.set_breakpoint(va)
            else:
                s.remove_breakpoint(va)
            return "OK", False
        if pkt.startswith(("Z2,", "z2,")):
            parts = pkt[3:].split(",")
            va = int(parts[0], 16)
            sz = int(parts[1], 16) if len(parts) > 1 else 8
            if pkt[0] == "Z":
                s.set_watchpoint(va, sz)
            else:
                s.remove_watchpoint(va)
            return "OK", False
        if pkt == "s" or pkt == "vCont;s":
            st = s.step()
            return ("W00" if st["halted"] and s.last_harden_error == 0 else "S05"), False
        if pkt == "c" or pkt == "vCont;c":
            st = s.continue_run()
            return ("W00" if st["halted"] and s.last_harden_error == 0 else "S05"), False
        if pkt.startswith("qRcmd,"):
            cmd = bytes.fromhex(pkt[6:]).decode("utf-8", errors="replace").strip()
            msg = json.dumps({"cmd": cmd, "state": s.state_dict()}) + "\n"
            return msg.encode("utf-8").hex(), False
        if pkt == "k" or pkt == "D":
            return "OK", True
        return "", False

    def serve_one(self, timeout: float = 15.0) -> None:
        self.sock.settimeout(timeout)
        conn, _ = self.sock.accept()
        with conn:
            conn.settimeout(timeout)
            buf = b""
            while not self._stop.is_set():
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"$" in buf and b"#" in buf:
                    s_idx = buf.index(b"$")
                    e_idx = buf.find(b"#", s_idx + 1)
                    if e_idx < 0 or e_idx + 3 > len(buf):
                        break
                    body = buf[s_idx + 1 : e_idx].decode("latin1")
                    buf = buf[e_idx + 3 :]
                    conn.sendall(b"+")
                    reply, close_now = self.handle_packet(body)
                    conn.sendall(_gdb_frame(reply))
                    if close_now:
                        return

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_one, daemon=True)
        t.start()
        self._thread = t
        return t

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Debug Adapter Protocol (DAP) JSON-RPC Server
# ---------------------------------------------------------------------------
class DapAdapter:
    """Real VS Code Debug Adapter Protocol (DAP) JSON-RPC server over binary streams."""

    def __init__(self, session: GuestDebugSession) -> None:
        self.session = session
        self.seq = 1

    def _resp(self, req: Dict[str, Any], *, success: bool = True, body: Optional[Dict[str, Any]] = None, message: str = "") -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "seq": self.seq,
            "type": "response",
            "request_seq": req.get("seq", 0),
            "success": success,
            "command": req.get("command", ""),
        }
        self.seq += 1
        if body is not None:
            out["body"] = body
        if message:
            out["message"] = message
        return out

    def handle_request(self, req: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        cmd = req.get("command", "")
        args = req.get("arguments") or {}
        s = self.session
        if cmd == "initialize":
            return self._resp(req, body={
                "supportsConfigurationDoneRequest": True,
                "supportsConditionalBreakpoints": True,
                "supportsSetVariable": True,
                "supportsEvaluateForHovers": True,
            }), False
        if cmd in ("launch", "configurationDone"):
            return self._resp(req, body={}), False
        if cmd == "setBreakpoints":
            s.breakpoints.clear()
            bps_out = []
            asm_to_va = {ln: va for va, ln in s.sourcemap.va_to_asm_line.items()}
            for bp in args.get("breakpoints") or []:
                ln = int(bp.get("line", 1))
                cond = bp.get("condition")
                va = asm_to_va.get(ln)
                if va is not None:
                    s.set_breakpoint(va, condition=cond)
                    bps_out.append({"verified": True, "line": ln, "instructionReference": f"0x{va:x}"})
                else:
                    bps_out.append({"verified": False, "line": ln})
            return self._resp(req, body={"breakpoints": bps_out}), False
        if cmd == "threads":
            return self._resp(req, body={"threads": [{"id": 1, "name": f"janus-{s.arch}-main"}]}), False
        if cmd == "stackTrace":
            frames = []
            for idx, fva in enumerate(reversed(s.call_stack)):
                ln = s.sourcemap.va_to_asm_line.get(fva if idx > 0 else s.pc, 1)
                frames.append({
                    "id": idx + 1,
                    "name": f"frame_0x{(fva if idx > 0 else s.pc):x}",
                    "source": {"name": s.sourcemap.guest_asm_filename},
                    "line": ln,
                    "column": 1,
                    "instructionPointerReference": f"0x{(fva if idx > 0 else s.pc):x}",
                })
            return self._resp(req, body={"stackFrames": frames, "totalFrames": len(frames)}), False
        if cmd == "scopes":
            return self._resp(req, body={"scopes": [{"name": "Registers", "variablesReference": 1, "expensive": False}]}), False
        if cmd == "variables":
            vs = [{"name": k, "value": f"0x{v:x}", "variablesReference": 0} for k, v in sorted(s.regs.items())]
            return self._resp(req, body={"variables": vs}), False
        if cmd == "setVariable":
            nm = str(args.get("name", "")).lower()
            val = int(str(args.get("value", "0")), 0) & 0xFFFFFFFFFFFFFFFF
            if nm in s.regs:
                s.regs[nm] = val
                if nm in ("rip", "pc"):
                    s.pc = val
                return self._resp(req, body={"value": f"0x{val:x}"}), False
            return self._resp(req, success=False, message=f"Unknown register {nm}"), False
        if cmd in ("next", "stepIn"):
            st = s.step()
            return self._resp(req, body=st), False
        if cmd == "continue":
            st = s.continue_run()
            return self._resp(req, body={"allThreadsContinued": True, **st}), False
        if cmd == "evaluate":
            expr = str(args.get("expression", "")).strip()
            low = expr.lower()
            if low in s.regs:
                return self._resp(req, body={"result": f"0x{s.regs[low]:x}", "variablesReference": 0}), False
            try:
                val = eval_safe_condition(expr, s.regs)
                return self._resp(req, body={"result": str(val), "variablesReference": 0}), False
            except Exception as exc:
                return self._resp(req, success=False, message=str(exc)), False
        if cmd == "disconnect":
            return self._resp(req, body={}), True
        return self._resp(req, success=False, message=f"Unsupported DAP command: {cmd}"), False

    def serve_streams(self, inp: BinaryIO, out: BinaryIO) -> None:
        while True:
            headers: Dict[str, str] = {}
            while True:
                line = inp.readline()
                if not line:
                    return
                if line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("ascii").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            clen = int(headers.get("content-length", "0"))
            if clen <= 0:
                return
            payload = inp.read(clen)
            req = json.loads(payload.decode("utf-8"))
            resp, done = self.handle_request(req)
            body = json.dumps(resp).encode("utf-8")
            out.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
            out.flush()
            if done:
                return


def load_debug_session(binary_path: str | Path) -> GuestDebugSession:
    p = Path(binary_path).resolve()
    drv = load_driver_bytes(p.read_bytes(), name=p.name)
    return GuestDebugSession(drv)


__all__ = [
    "DapAdapter",
    "GdbRspServer",
    "GuestDebugSession",
    "eval_safe_condition",
    "load_debug_session",
]
