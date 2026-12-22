"""JANUS-AOT v2.1.0 Pillar 7 Verification Suite: Live GDB RSP + VS Code DAP Debugger."""
from __future__ import annotations

import io
import json
import socket
import struct
import pytest

from janus_aot.capsule import decode_capsule_v2
from janus_aot.debugger import DapAdapter, GdbRspServer, GuestDebugSession, eval_safe_condition
from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo


def _make_x64_loop_driver() -> LoadedDriver:
    # 0x1000: mov rax, 0       (48 c7 c0 00 00 00 00)
    # 0x1007: mov rbx, 4       (48 c7 c3 04 00 00 00)
    # 0x100e: add rax, rbx     (48 01 d8)
    # 0x1011: sub rbx, 1       (48 83 eb 01)
    # 0x1015: jne -9 (0x100e)  (75 f7)
    # 0x1017: ret              (c3)
    code = bytes([
        0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0xC3, 0x04, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xD8,
        0x48, 0x83, 0xEB, 0x01,
        0x75, 0xF7,
        0xC3,
    ])
    return LoadedDriver(
        name="dbg_loop_x64",
        source_path="dbg_loop_x64.bin",
        sha256="a" * 64,
        raw_size=len(code),
        fmt="RAW",
        arch="x86_64",
        image_base=0x1000,
        entry_va=0x1000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x1000, len(code), len(code), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )


def _gdb_send_recv(sock: socket.socket, body: str) -> str:
    csum = sum(body.encode("latin1")) & 0xFF
    sock.sendall(f"${body}#{csum:02x}".encode("latin1"))
    buf = b""
    while b"#" not in buf or (buf.index(b"#") + 3 > len(buf)):
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    s = buf.index(b"$")
    e = buf.index(b"#", s + 1)
    return buf[s + 1 : e].decode("latin1")


def _dap_encode(obj: dict) -> bytes:
    raw = json.dumps(obj).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw


def _dap_read_all(stream: io.BytesIO) -> list[dict]:
    stream.seek(0)
    out = []
    while True:
        headers = {}
        while True:
            ln = stream.readline()
            if not ln:
                return out
            if ln in (b"\r\n", b"\n"):
                break
            k, v = ln.decode("ascii").split(":", 1)
            headers[k.strip().lower()] = v.strip()
        n = int(headers["content-length"])
        out.append(json.loads(stream.read(n).decode("utf-8")))


@pytest.mark.fast
def test_v21_debugger_safe_conditions_watchpoints_and_capsule_export() -> None:
    assert eval_safe_condition("rax == 10 and rbx != 0", {"rax": 10, "rbx": 2}) is True
    assert eval_safe_condition("rax == 10 and rbx == 0", {"rax": 10, "rbx": 2}) is False
    # Safety check: arbitrary code execution MUST fail closed!
    with pytest.raises(ValueError):
        eval_safe_condition("__import__('os').system('id')", {"rax": 0})

    sess = GuestDebugSession(_make_x64_loop_driver())
    # Conditional breakpoint at loop body when rbx == 2
    sess.set_breakpoint(0x100E, condition="rbx == 2")
    st = sess.continue_run()
    assert st["stop_reason"] == "breakpoint"
    assert sess.pc == 0x100E
    assert sess.regs["rbx"] == 2
    assert sess.regs["rax"] == 7  # 4 + 3 before rbx==2 iteration

    # Export JNST v2 capsule directly from paused debug session & verify seal!
    cap_bytes = sess.export_capsule_v2()
    cap = decode_capsule_v2(cap_bytes)
    assert cap.arch == "x86_64"
    assert cap.pc == 0x100E
    assert cap.registers[0] == 7  # rax

    # Remove BP and finish to ret -> rax = 4+3+2+1 = 10
    sess.remove_breakpoint(0x100E)
    fin = sess.continue_run()
    assert fin["stop_reason"] in ("halted", "exited")
    assert sess.regs["rax"] == 10

    # Fuel budget trap (-15)
    sess_fuel = GuestDebugSession(_make_x64_loop_driver(), max_steps=3)
    fres = sess_fuel.continue_run()
    assert fres["stop_reason"] == "harden_trap_-15"
    assert sess_fuel.last_trap == -15


@pytest.mark.fast
def test_v21_live_gdb_rsp_tcp_server() -> None:
    sess = GuestDebugSession(_make_x64_loop_driver())
    srv = GdbRspServer(sess, host="127.0.0.1", port=0)
    t = srv.start_background()
    try:
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5.0) as cli:
            sup = _gdb_send_recv(cli, "qSupported")
            assert "PacketSize=" in sup
            assert _gdb_send_recv(cli, "?") == "S05"
            # Set software breakpoint at 0x1017 (ret)
            assert _gdb_send_recv(cli, "Z0,1017,1") == "OK"
            cont = _gdb_send_recv(cli, "c")
            assert cont.startswith("S")
            # Read all registers (`g`): first 8 bytes LE = rax == 10
            regs_hex = _gdb_send_recv(cli, "g")
            rax_val = struct.unpack("<Q", bytes.fromhex(regs_hex[:16]))[0]
            assert rax_val == 10
            # Read memory at 0x1017 (`m1017,1` -> c3 = ret)
            mem_hex = _gdb_send_recv(cli, "m1017,1")
            assert mem_hex.lower() == "c3"
            # Kill/disconnect cleanly
            assert _gdb_send_recv(cli, "k") == "OK"
    finally:
        srv.close()
        t.join(timeout=2.0)


@pytest.mark.fast
def test_v21_live_dap_json_rpc_adapter() -> None:
    sess = GuestDebugSession(_make_x64_loop_driver())
    dap = DapAdapter(sess)
    # Find assembly line for 0x1017 (ret) via SourceMap v3
    ret_line = sess.sourcemap.va_to_asm_line[0x1017]
    reqs = [
        {"seq": 1, "type": "request", "command": "initialize"},
        {"seq": 2, "type": "request", "command": "launch"},
        {"seq": 3, "type": "request", "command": "setBreakpoints", "arguments": {"breakpoints": [{"line": ret_line}]}},
        {"seq": 4, "type": "request", "command": "configurationDone"},
        {"seq": 5, "type": "request", "command": "continue"},
        {"seq": 6, "type": "request", "command": "threads"},
        {"seq": 7, "type": "request", "command": "stackTrace"},
        {"seq": 8, "type": "request", "command": "variables"},
        {"seq": 9, "type": "request", "command": "evaluate", "arguments": {"expression": "rax == 10"}},
        {"seq": 10, "type": "request", "command": "disconnect"},
    ]
    inp = io.BytesIO(b"".join(_dap_encode(r) for r in reqs))
    out = io.BytesIO()
    dap.serve_streams(inp, out)
    resps = _dap_read_all(out)
    assert len(resps) == len(reqs)
    assert all(r["success"] for r in resps)
    by_cmd = {r["command"]: r["body"] for r in resps}
    assert by_cmd["setBreakpoints"]["breakpoints"][0]["verified"] is True
    assert by_cmd["evaluate"]["result"] == "True"
    vars_map = {v["name"]: v["value"] for v in by_cmd["variables"]["variables"]}
    assert vars_map["rax"] == "0xa"
