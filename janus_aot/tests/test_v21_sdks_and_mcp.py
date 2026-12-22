"""JANUS-AOT v2.1.0 Pillar 8 Verification Suite: MCP Server, Typed Python API, C/C++ SDK, Rust SDK & Web SDK 2.1.0."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import pytest

from janus_aot import api
from janus_aot.capsule import JanusCapsuleV2, encode_capsule_v2
from janus_aot.mcp_server import JanusMcpServer, MCP_PROTOCOL_VERSION
from janus_aot.sourcemap import build_sourcemap_for_c

PKG_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_DIR.parent if (PKG_DIR.parent / "janus_aot").is_dir() else PKG_DIR


def _make_sample_arm64_elf(path: Path) -> Path:
    code = struct.pack("<III", 0xD28002A0, 0x91000400, 0xD65F03C0)  # mov x0,#21; add x0,x0,#1; ret
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2, 183, 1, 0x400100, 64, 0, 0, 64, 56, 1, 0, 0, 0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0x110, 0x110, 0x1000)
    img = bytearray(0x110)
    img[:64] = ehdr
    img[64:120] = phdr
    img[0x100 : 0x100 + len(code)] = code
    path.write_bytes(bytes(img))
    return path


@pytest.mark.fast
def test_v21_mcp_server_protocol_and_typed_python_api(tmp_path: Path) -> None:
    elf_p = _make_sample_arm64_elf(tmp_path / "sample_a64.elf")

    # 1. Typed Python API (`janus_aot.api`) + PEP 561 py.typed marker
    assert (PKG_DIR / "py.typed").is_file()
    ins = api.inspect_binary(elf_p)
    assert ins["arch"] == "arm64"
    aud = api.audit_binary(elf_p, output_format="sarif")
    assert aud["version"] == "2.1.0"
    dec = api.decompile_binary(elf_p, strict=True)
    assert dec.arch == "arm64" and dec.function_count >= 1
    ll = api.lift_binary(elf_p, backend="llvm-ir", harden=True)
    assert "define internal fastcc" in ll.ir_source and "janus_ll_entry" in ll.ir_source

    # 2. Live JSON-RPC 2.0 MCP stdio protocol
    cap = JanusCapsuleV2(
        arch="arm64",
        image_sha256=hashlib.sha256(elf_p.read_bytes()).hexdigest(),
        pc=0x400100,
        step_count=12,
        ram_base_va=0x20000000,
        registers=[22, 0, 0, 0],
        ram_bytes=b"\x01\x02\x03\x04",
    )
    cap_p = tmp_path / "sample.jnst"
    cap_p.write_bytes(encode_capsule_v2(cap, compress=False))

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "janus_inspect", "arguments": {"path": str(elf_p)}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "janus_audit", "arguments": {"path": str(elf_p), "format": "sarif"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "janus_decompile", "arguments": {"path": str(elf_p), "format": "mermaid"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "janus_verify_capsule", "arguments": {"path": str(cap_p)}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nonexistent_tool", "arguments": {}}},
    ]
    inp = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
    out = io.StringIO()
    JanusMcpServer().serve_stdio(inp, out)
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(resps) == len(messages)
    assert resps[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    tool_names = {t["name"] for t in resps[1]["result"]["tools"]}
    assert {"janus_inspect", "janus_audit", "janus_decompile", "janus_diff", "janus_lift", "janus_verify_capsule"}.issubset(tool_names)
    assert json.loads(resps[2]["result"]["content"][0]["text"])["arch"] == "arm64"
    assert json.loads(resps[3]["result"]["content"][0]["text"])["version"] == "2.1.0"
    assert "flowchart TD" in json.loads(resps[4]["result"]["content"][0]["text"])["content"]
    assert json.loads(resps[5]["result"]["content"][0]["text"])["verified"] is True
    assert "error" in resps[6]  # Fail-closed unknown tool


@pytest.mark.fast
def test_v21_c_sdk_rust_sdk_and_web_sdk_cross_compat(tmp_path: Path) -> None:
    # 1. Header-only C/C++ SDK (`packaging/c_sdk/janus_embed.h`) under -Wall -Wextra -Werror + ASan/UBSan
    clang = shutil.which("clang")
    c_sdk_dir = REPO_ROOT / "packaging" / "c_sdk"
    if clang and sys.platform != "win32" and (c_sdk_dir / "example_embed.c").is_file():
        exe = tmp_path / "janus_c_sdk_test"
        cmd = [
            clang, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", str(c_sdk_dir), str(c_sdk_dir / "example_embed.c"), "-o", str(exe),
        ]
        if sys.platform == "darwin":
            cmd.insert(3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        run_c = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        assert "JANUS_C_SDK_OK" in run_c.stdout

    # 2. Rust SDK (`packaging/rust/janus-aot-rs`) via `cargo test --offline`
    cargo = shutil.which("cargo") or ("/Users/nellwatson/.cargo/bin/cargo" if Path("/Users/nellwatson/.cargo/bin/cargo").is_file() else None)
    rust_dir = REPO_ROOT / "packaging" / "rust" / "janus-aot-rs"
    if cargo and (rust_dir / "Cargo.toml").is_file():
        env = dict(**__import__("os").environ)
        env["CARGO_TARGET_DIR"] = str(tmp_path / "cargo_target")
        r = subprocess.run([cargo, "test", "--offline", "-j", "1", "--", "--test-threads=1"], cwd=str(rust_dir), env=env, capture_output=True, text=True, check=True)
        assert "test result: ok." in r.stdout

    # 3. @nellinc/janus-aot-web@2.1.0 cross-compatibility with Python JNST v2 + SourceMap v3 VLQ!
    node = shutil.which("node")
    npm_dir = REPO_ROOT / "packaging" / "npm"
    if node and (npm_dir / "index.mjs").is_file():
        cap = JanusCapsuleV2(
            arch="x86_64",
            image_sha256="ab" * 32,
            pc=0x1040,
            step_count=77,
            ram_base_va=0x20000000,
            registers=[111, 222, 333],
            ram_bytes=b"JANUS_CROSS_SDK_OK",
            hardened=True,
            metadata={"from": "python"},
        )
        wire_hex = encode_capsule_v2(cap, compress=True).hex()
        sample_c = "/* 0x00001000: mov eax, 1 */\n    c->r[0] = 1;\n/* 0x00001005: ret */\n    return;\n"
        sm = build_sourcemap_for_c(sample_c, stem="demo", arch="x86_64")
        js = f"""
import {{ parseCapsuleV2, encodeCapsuleV2, resolveSourceMapLine }} from {json.dumps((npm_dir / 'index.mjs').as_uri())};
const wire = Uint8Array.from(Buffer.from({json.dumps(wire_hex)}, 'hex'));
const dec = await parseCapsuleV2(wire, {{ expectedImageSha256: {'ab'*32!r} }});
if (!dec.verified || dec.arch !== 'x86_64' || dec.stepCount !== 77n || dec.registers[1] !== 222n) throw new Error('py->js decode mismatch');
if (new TextDecoder().decode(dec.ramBytes) !== 'JANUS_CROSS_SDK_OK') throw new Error('ram mismatch');
// Mutation check: flip 1 bit -> MUST throw
const bad = wire.slice(); bad[bad.length - 1] ^= 1;
let caught = false;
try {{ await parseCapsuleV2(bad); }} catch {{ caught = true; }}
if (!caught) throw new Error('tamper not caught');
// JS encode -> parse roundtrip
const re = await encodeCapsuleV2({{ arch: 'arm64', imageSha256: {'cd'*32!r}, pc: 0x2000n, stepCount: 5n, ramBaseVa: 0x30000000n, registers: [42n], ramBytes: new Uint8Array([9,8,7]) }});
const reDec = await parseCapsuleV2(re);
if (reDec.arch !== 'arm64' || reDec.registers[0] !== 42n) throw new Error('js roundtrip mismatch');
// SourceMap v3 VLQ resolution
const sm = {json.dumps(sm.sourcemap_json)};
const hit = resolveSourceMapLine(sm, 1);
if (!hit || hit.originalLine < 1) throw new Error('sourcemap resolve failed');
console.log('WEB_SDK_210_OK');
"""
        r = subprocess.run([node, "--input-type=module", "-e", js], capture_output=True, text=True, check=True)
        assert "WEB_SDK_210_OK" in r.stdout
