"""JANUS-AOT v2.1.0 Native Model Context Protocol (MCP) JSON-RPC 2.0 Stdio Server (`janus-aot mcp`).

Exposes JANUS-AOT binary analysis, security auditing (SARIF/SBOM), structured decompilation,
semantic binary diffing, multi-ISA lifting, WASM recompilation, cross-OS translation, and
JNST v2 capsule verification directly to MCP-compatible AI agents and developer IDEs.

Clean-room Apache-2.0 implementation; zero external dependencies; zero em/en dashes.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, IO, List, Optional

from . import __version__

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_INPUT_BYTES = 32 * 1024 * 1024  # 32 MiB fail-closed file size cap

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "janus_inspect",
        "description": "Inspect any of 56 JANUS-AOT binary format families (ELF, PE, Mach-O, firmware, ROMs).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Absolute or relative path to binary"}},
            "required": ["path"],
        },
    },
    {
        "name": "janus_audit",
        "description": "Run static binary security audit (NX, W^X, PIE, RELRO, Canary, CFI, dangerous imports, entropy, --harden delta) and optionally return SARIF 2.1.0 or CycloneDX 1.5.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "format": {"type": "string", "enum": ["json", "sarif", "spdx", "cyclonedx", "slsa"], "default": "json"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "janus_decompile",
        "description": "Lift and recover structured pseudo-C, dominator loops, call graph, and DOT/Mermaid CFG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "format": {"type": "string", "enum": ["c", "dot", "mermaid", "json"], "default": "c"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "janus_diff",
        "description": "Semantic binary diff comparing lifted function CFG fingerprints, imports, and security deltas between two binaries.",
        "inputSchema": {
            "type": "object",
            "properties": {"path_a": {"type": "string"}, "path_b": {"type": "string"}},
            "required": ["path_a", "path_b"],
        },
    },
    {
        "name": "janus_lift",
        "description": "Lift a binary across 33 CPU ISAs to portable C11 or direct LLVM IR (x86_64/arm64/riscv64) with optional --harden.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "out": {"type": "string"},
                "backend": {"type": "string", "enum": ["c11", "llvm-ir"], "default": "c11"},
                "harden": {"type": "boolean", "default": True},
            },
            "required": ["path", "out"],
        },
    },
    {
        "name": "janus_recomp_wasm",
        "description": "Recompile a binary or built-in showcase into zero-import or WASI WebAssembly (.wasm).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string"},
                "out": {"type": "string"},
                "backend": {"type": "string", "enum": ["auto", "clang", "direct-wasm", "llvm-ir"], "default": "auto"},
                "harden": {"type": "boolean", "default": True},
            },
            "required": ["source", "out"],
        },
    },
    {
        "name": "janus_verify_capsule",
        "description": "Verify SHA-256 integrity seal and inspect metadata of a JNST v2 cross-runtime checkpoint capsule.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "expected_image_sha256": {"type": "string"},
            },
            "required": ["path"],
        },
    },
]


def _check_file(path_str: str) -> Path:
    p = Path(path_str).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    sz = p.stat().st_size
    if sz > MAX_MCP_INPUT_BYTES:
        raise ValueError(f"File exceeds {MAX_MCP_INPUT_BYTES} byte safety bound: {sz} bytes")
    return p


def dispatch_mcp_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a registered JANUS-AOT MCP tool and return a structured JSON-serializable result."""
    args = arguments or {}
    if name == "janus_inspect":
        from .universal_converter import inspect_driver_source
        p = _check_file(str(args["path"]))
        return inspect_driver_source(str(p))

    if name == "janus_audit":
        from .security_audit import (
            audit_binary_file,
            to_cyclonedx_15,
            to_sarif_210,
            to_slsa_provenance_v1,
            to_spdx_23,
        )
        p = _check_file(str(args["path"]))
        rep = audit_binary_file(p)
        fmt = str(args.get("format", "json")).lower()
        if fmt == "sarif":
            return to_sarif_210(rep)
        if fmt == "spdx":
            return to_spdx_23(rep)
        if fmt == "cyclonedx":
            return to_cyclonedx_15(rep)
        if fmt == "slsa":
            return to_slsa_provenance_v1(rep)
        return rep

    if name == "janus_decompile":
        from .decompiler import decompile_binary_bytes
        p = _check_file(str(args["path"]))
        res = decompile_binary_bytes(p.read_bytes(), name=p.name, strict=False)
        fmt = str(args.get("format", "c")).lower()
        if fmt == "dot":
            return {"format": "dot", "content": res.dot_cfg, "summary": res.to_dict()}
        if fmt == "mermaid":
            return {"format": "mermaid", "content": res.mermaid_cfg, "summary": res.to_dict()}
        if fmt == "json":
            return res.to_dict()
        return {"format": "c", "content": res.pseudo_c, "summary": res.to_dict()}

    if name == "janus_diff":
        from .decompiler import diff_binaries
        pa = _check_file(str(args["path_a"]))
        pb = _check_file(str(args["path_b"]))
        return diff_binaries(pa, pb)

    if name == "janus_lift":
        from .formats import load_driver
        from .llvm_ir_emit import lift_any_to_llvm_ir
        from .universal_converter import lift_any_driver
        from .universal_hardening_and_raw_flash import harden_lifted_c

        p = _check_file(str(args["path"]))
        out_p = Path(str(args["out"])).resolve()
        backend = str(args.get("backend", "c11"))
        harden = bool(args.get("harden", True))
        drv = load_driver(str(p))
        if backend == "llvm-ir":
            ir = lift_any_to_llvm_ir(drv, harden=harden)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(ir.ir_source, encoding="utf-8")
            return {"arch": ir.arch, "backend": "llvm-ir", "blocks": ir.block_count, "insns": ir.insn_count, "out": str(out_p)}
        lifted = lift_any_driver(drv, strict=False)
        if harden and lifted.arch != "plc_iec61131":
            lifted = harden_lifted_c(lifted).lift
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(lifted.c_source, encoding="utf-8")
        return {"arch": lifted.arch, "backend": "c11", "blocks": lifted.block_count, "insns": lifted.insn_count, "out": str(out_p)}

    if name == "janus_recomp_wasm":
        from .recomp_wasm import recomp_binary_to_wasm
        out_p = Path(str(args["out"])).resolve()
        return recomp_binary_to_wasm(
            str(args["source"]),
            out_p,
            harden=bool(args.get("harden", True)),
            backend=str(args.get("backend", "auto")),
            verify_node=False,
        )

    if name == "janus_verify_capsule":
        from .capsule import verify_capsule_file
        p = _check_file(str(args["path"]))
        return verify_capsule_file(p, expected_image_sha256=args.get("expected_image_sha256"))

    raise KeyError(f"Unknown MCP tool: {name!r}")


class JanusMcpServer:
    """Line-delimited JSON-RPC 2.0 MCP server (2024-11-05) over stdio."""

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = msg.get("id")
        method = str(msg.get("method", ""))
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "janus-aot", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
        if method == "tools/call":
            tname = str(params.get("name", ""))
            targs = params.get("arguments") or {}
            try:
                out = dispatch_mcp_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                        "isError": False,
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, inp: Optional[IO[str]] = None, out: Optional[IO[str]] = None) -> None:
        r_in = inp or sys.stdin
        w_out = out or sys.stdout
        for raw_line in r_in:
            ln = raw_line.strip()
            if not ln:
                continue
            try:
                msg = json.loads(ln)
            except json.JSONDecodeError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                w_out.write(json.dumps(err) + "\n")
                w_out.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                w_out.write(json.dumps(resp) + "\n")
                w_out.flush()


__all__ = [
    "JanusMcpServer",
    "MCP_PROTOCOL_VERSION",
    "MCP_TOOLS",
    "dispatch_mcp_tool",
]
