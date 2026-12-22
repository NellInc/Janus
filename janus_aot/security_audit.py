"""JANUS-AOT v2.1.0 Static Binary Security Auditor, SARIF 2.1.0, SPDX 2.3, CycloneDX 1.5 & SLSA v1.0 Provenance.

Pure-Python (zero native dependencies; runs identically in CLI and Pyodide browser workbench).
Analyzes ELF32/ELF64, PE32/PE32+, Mach-O thin/fat, and bare-metal firmware for memory-safety
mitigations (NX/DEP, W^X/RWX, PIE/ASLR, RELRO, Stack Canary, CFI/CET/PAC), dangerous API imports,
Shannon entropy packing heuristics, and computes the exact pre-lift vs post-`--harden` delta.

Clean-room Apache-2.0 implementation; zero em/en dashes.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
import struct
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    load_driver_bytes,
)

DANGEROUS_IMPORTS: Dict[str, Tuple[str, str]] = {
    "gets": ("error", "Unbounded stack buffer read (CWE-242)"),
    "strcpy": ("warning", "Unbounded string copy (CWE-120)"),
    "strcat": ("warning", "Unbounded string concatenation (CWE-120)"),
    "sprintf": ("warning", "Unbounded formatted string write (CWE-120)"),
    "vsprintf": ("warning", "Unbounded variadic formatted write (CWE-120)"),
    "scanf": ("warning", "Potential unbounded input format specifier (CWE-120)"),
    "mktemp": ("warning", "Predictable temporary filename race (CWE-377)"),
    "tmpnam": ("warning", "Predictable temporary filename race (CWE-377)"),
    "system": ("warning", "Shell command execution surface (CWE-78)"),
    "popen": ("warning", "Shell pipeline execution surface (CWE-78)"),
    "winexec": ("warning", "Legacy Windows process execution API (CWE-78)"),
    "shellexecutea": ("warning", "Windows shell execution API (CWE-78)"),
    "shellexecutew": ("warning", "Windows shell execution API (CWE-78)"),
}

_AUDIT_RULES: Dict[str, Dict[str, str]] = {
    "JANUS-SEC-001": {"name": "WritableAndExecutableSegment", "level": "error", "short": "W^X violation: RWX section or segment present"},
    "JANUS-SEC-002": {"name": "ExecutableStack", "level": "error", "short": "NX/DEP disabled or executable stack (PT_GNU_STACK PF_X)"},
    "JANUS-SEC-003": {"name": "NoPIEOrASLR", "level": "warning", "short": "Position-independent executable / ASLR disabled"},
    "JANUS-SEC-004": {"name": "MissingStackCanary", "level": "warning", "short": "No stack canary symbol detected (__stack_chk_fail / __security_cookie)"},
    "JANUS-SEC-005": {"name": "MissingFullRELRO", "level": "note", "short": "Full RELRO (PT_GNU_RELRO + BIND_NOW) not enabled"},
    "JANUS-SEC-006": {"name": "MissingCFI", "level": "note", "short": "No Control Flow Guard / CET / PAC enforcement detected"},
    "JANUS-SEC-007": {"name": "DangerousImportAPI", "level": "warning", "short": "Binary imports memory-unsafe or shell-exec API"},
    "JANUS-SEC-008": {"name": "HighEntropySection", "level": "note", "short": "High Shannon entropy section (>= 7.20 bits/byte; possible packing/compression)"},
}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def _inspect_elf_mitigations(raw: bytes, imports: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "nx": True, "wx_clean": True, "pie_aslr": False,
        "relro": "none", "stack_canary": False, "cfi": False, "fortify": False,
    }
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return out
    is_64 = raw[4] == 2
    le = raw[5] == 1
    end = "<" if le else ">"
    e_type = struct.unpack_from(f"{end}H", raw, 16)[0]
    out["pie_aslr"] = (e_type == 3)  # ET_DYN
    if is_64 and len(raw) >= 64:
        e_phoff = struct.unpack_from(f"{end}Q", raw, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{end}HH", raw, 54)
    else:
        e_phoff = struct.unpack_from(f"{end}I", raw, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{end}HH", raw, 42)
    has_relro = False
    has_bind_now = (b"BIND_NOW" in raw)
    for i in range(min(e_phnum, 64)):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(raw):
            break
        p_type = struct.unpack_from(f"{end}I", raw, off)[0]
        p_flags = struct.unpack_from(f"{end}I", raw, off + 4)[0] if is_64 else struct.unpack_from(f"{end}I", raw, off + 24)[0]
        if p_type == 1 and (p_flags & 2) and (p_flags & 1):  # PT_LOAD PF_W | PF_X
            out["wx_clean"] = False
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            if p_flags & 1:  # PF_X
                out["nx"] = False
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            has_relro = True
        elif p_type == 0x6474E553:  # PT_GNU_PROPERTY
            out["cfi"] = True
    if has_relro:
        out["relro"] = "full" if has_bind_now else "partial"
    imp_low = {s.lower() for s in imports}
    out["stack_canary"] = any("stack_chk" in s for s in imp_low) or (b"__stack_chk_fail" in raw)
    out["fortify"] = any(s.endswith("_chk") and s.startswith("__") for s in imp_low)
    return out


def _inspect_pe_mitigations(raw: bytes, imports: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "nx": False, "wx_clean": True, "pie_aslr": False,
        "relro": "n/a", "stack_canary": False, "cfi": False, "fortify": False,
    }
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return out
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return out
    opt_off = pe_off + 24
    if opt_off + 72 <= len(raw):
        magic = struct.unpack_from("<H", raw, opt_off)[0]
        if magic in (0x10B, 0x20B):
            dll_chars = struct.unpack_from("<H", raw, opt_off + 70)[0]
            out["pie_aslr"] = bool(dll_chars & 0x0040)
            out["nx"] = bool(dll_chars & 0x0100)
            out["cfi"] = bool(dll_chars & 0x4000)
    imp_low = {s.lower() for s in imports}
    out["stack_canary"] = any("security_cookie" in s or "security_check_cookie" in s for s in imp_low) or (b"__security_cookie" in raw)
    return out


def _inspect_macho_mitigations(raw: bytes, imports: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "nx": True, "wx_clean": True, "pie_aslr": False,
        "relro": "n/a", "stack_canary": False, "cfi": False, "fortify": False,
    }
    if len(raw) < 32:
        return out
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic in (0xFEEDFACF, 0xFEEDFACE):
        flags = struct.unpack_from("<I", raw, 24)[0]
        out["pie_aslr"] = bool(flags & 0x00200000)
        if flags & 0x00020000:  # MH_ALLOW_STACK_EXECUTION
            out["nx"] = False
    out["stack_canary"] = (b"___stack_chk_fail" in raw) or any("stack_chk" in s.lower() for s in imports)
    return out


def audit_binary_bytes(raw: bytes, *, name: str = "input.bin") -> Dict[str, Any]:
    """Perform comprehensive static binary security audit & compute `--harden` mitigation delta."""
    sha = hashlib.sha256(raw).hexdigest()
    drv: Optional[LoadedDriver] = None
    try:
        drv = load_driver_bytes(raw, name=name)
    except Exception:
        drv = None

    fmt = drv.fmt if drv else "RAW_BIN"
    arch = drv.arch if drv else "unknown"
    raw_imports: List[str] = []
    if drv is not None:
        if isinstance(drv.imports, dict):
            raw_imports = [str(v) for v in drv.imports.values()]
        else:
            raw_imports = [str(getattr(imp, "name", imp)) for imp in drv.imports]
    imports = sorted({(imp.split("!")[-1] if "!" in imp else imp) for imp in raw_imports if imp})
    exports = sorted(drv.exports.keys()) if drv else []

    if raw[:4] == b"\x7fELF":
        mit = _inspect_elf_mitigations(raw, imports)
    elif raw[:2] == b"MZ":
        mit = _inspect_pe_mitigations(raw, imports)
    elif len(raw) >= 4 and struct.unpack_from("<I", raw, 0)[0] in (0xFEEDFACF, 0xFEEDFACE, 0xBEBAFECA, 0xCAFEBABE):
        mit = _inspect_macho_mitigations(raw, imports)
    else:
        mit = {"nx": False, "wx_clean": True, "pie_aslr": False, "relro": "n/a", "stack_canary": False, "cfi": False, "fortify": False}

    sections_report: List[Dict[str, Any]] = []
    rwx_sections: List[str] = []
    high_entropy_sections: List[str] = []
    if drv is not None:
        for sec in drv.sections:
            is_w = bool(sec.characteristics & IMAGE_SCN_MEM_WRITE)
            is_x = bool(sec.characteristics & IMAGE_SCN_MEM_EXECUTE)
            rwx = is_w and is_x
            if rwx:
                mit["wx_clean"] = False
                rwx_sections.append(sec.name)
            off = sec.vaddr - drv.image_base if sec.vaddr >= drv.image_base else sec.vaddr
            sec_bytes = bytes(drv.image[off : off + sec.raw_size]) if 0 <= off < len(drv.image) else b""
            ent = _shannon_entropy(sec_bytes)
            if ent >= 7.2 and len(sec_bytes) >= 256:
                high_entropy_sections.append(sec.name)
            sections_report.append({
                "name": sec.name,
                "vaddr": f"0x{sec.vaddr:x}",
                "size": int(max(sec.vsize, sec.raw_size)),
                "writable": is_w,
                "executable": is_x,
                "rwx": rwx,
                "entropy": ent,
            })

    findings: List[Dict[str, Any]] = []
    risk = 0
    if not mit["wx_clean"]:
        findings.append({"rule_id": "JANUS-SEC-001", "level": "error", "message": f"W^X violation: writable+executable section(s): {', '.join(rwx_sections) or 'PT_LOAD RWX'}"})
        risk += 30
    if not mit["nx"]:
        findings.append({"rule_id": "JANUS-SEC-002", "level": "error", "message": "Executable stack or NX/DEP disabled"})
        risk += 25
    if not mit["pie_aslr"]:
        findings.append({"rule_id": "JANUS-SEC-003", "level": "warning", "message": "PIE / ASLR is disabled (fixed load base)"})
        risk += 12
    if not mit["stack_canary"]:
        findings.append({"rule_id": "JANUS-SEC-004", "level": "warning", "message": "No compiler stack canary detected"})
        risk += 12
    if mit["relro"] in ("none", "partial"):
        findings.append({"rule_id": "JANUS-SEC-005", "level": "note", "message": f"ELF RELRO level is {mit['relro']!r} (Full RELRO recommended)"})
        risk += 5
    if not mit["cfi"]:
        findings.append({"rule_id": "JANUS-SEC-006", "level": "note", "message": "No hardware/compiler forward-edge CFI (CFG/CET/PAC) detected"})
        risk += 6

    dangerous_found: List[Dict[str, str]] = []
    for imp in imports:
        key = imp.lstrip("_").lower()
        if key in DANGEROUS_IMPORTS:
            lvl, desc = DANGEROUS_IMPORTS[key]
            dangerous_found.append({"symbol": imp, "level": lvl, "detail": desc})
            findings.append({"rule_id": "JANUS-SEC-007", "level": lvl, "message": f"Dangerous import '{imp}': {desc}"})
            risk += 10 if lvl == "error" else 5

    for sname in high_entropy_sections:
        findings.append({"rule_id": "JANUS-SEC-008", "level": "note", "message": f"Section '{sname}' has Shannon entropy >= 7.20 (packed/compressed)"})
        risk += 4

    risk = min(100, risk)
    post_harden_risk = max(0, risk - (30 if not mit["wx_clean"] else 0) - (25 if not mit["nx"] else 0) - (12 if not mit["stack_canary"] else 0) - (6 if not mit["cfi"] else 0))

    harden_delta = {
        "stack_canary_trap_m11": {"before": mit["stack_canary"], "after": True, "guard": "JANUS_HARDEN_ERR_CANARY (-11)"},
        "buffer_oob_trap_m12": {"before": False, "after": True, "guard": "JANUS_HARDEN_ERR_OOB (-12)"},
        "forward_edge_cfi_trap_m13": {"before": mit["cfi"], "after": True, "guard": "JANUS_HARDEN_ERR_CFI (-13)"},
        "mmio_wraparound_trap_m14": {"before": False, "after": True, "guard": "JANUS_HARDEN_ERR_MMIO (-14)"},
        "loop_fuel_budget_trap_m15": {"before": False, "after": True, "guard": "JANUS_HARDEN_ERR_LOOP_BUDGET (-15)"},
        "wx_clean_output": {"before": mit["wx_clean"], "after": True, "guard": "AOT static codegen (zero RWX/JIT)"},
    }

    return {
        "schema_version": 1,
        "tool_version": __version__,
        "binary_name": name,
        "sha256": sha,
        "size_bytes": len(raw),
        "format": fmt,
        "arch": arch,
        "overall_entropy": _shannon_entropy(raw),
        "mitigations": mit,
        "sections": sections_report,
        "imports": imports,
        "exports": exports,
        "dangerous_imports": dangerous_found,
        "findings": findings,
        "risk_score": risk,
        "post_harden_risk_score": post_harden_risk,
        "harden_delta": harden_delta,
    }


def audit_binary_file(path: str | Path) -> Dict[str, Any]:
    p = Path(path).resolve()
    return audit_binary_bytes(p.read_bytes(), name=p.name)


def to_sarif_210(report: Dict[str, Any]) -> Dict[str, Any]:
    """Emit a schema-valid SARIF 2.1.0 security report compatible with GitHub Code Scanning & IDEs."""
    rules = [
        {
            "id": rid,
            "name": info["name"],
            "shortDescription": {"text": info["short"]},
            "defaultConfiguration": {"level": info["level"]},
        }
        for rid, info in sorted(_AUDIT_RULES.items())
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report["binary_name"]},
                    }
                }
            ],
        }
        for f in report["findings"]
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "JANUS-AOT",
                        "version": __version__,
                        "informationUri": "https://janusrecomp.org",
                        "rules": rules,
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": report["binary_name"]},
                        "hashes": {"sha-256": report["sha256"]},
                        "length": report["size_bytes"],
                    }
                ],
                "results": results,
            }
        ],
    }


def to_spdx_23(report: Dict[str, Any]) -> Dict[str, Any]:
    """Emit a valid SPDX 2.3 JSON Software Bill of Materials for the audited/lifted artifact."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pkg_id = f"SPDXRef-Package-{report['sha256'][:12]}"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"janus-aot-sbom-{report['binary_name']}",
        "documentNamespace": f"https://janusrecomp.org/spdx/{report['sha256']}",
        "creationInfo": {
            "created": now,
            "creators": [f"Tool: JANUS-AOT-{__version__}"],
        },
        "packages": [
            {
                "SPDXID": pkg_id,
                "name": report["binary_name"],
                "versionInfo": report["arch"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "checksums": [{"algorithm": "SHA256", "checksumValue": report["sha256"]}],
                "licenseConcluded": "NOASSERTION",
                "comment": f"Format={report['format']} RiskScore={report['risk_score']} PostHardenRisk={report['post_harden_risk_score']}",
            }
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": pkg_id}
        ],
    }


def to_cyclonedx_15(report: Dict[str, Any]) -> Dict[str, Any]:
    """Emit a valid CycloneDX 1.5 JSON SBOM."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:janus-{report['sha256'][:32]}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [{"vendor": "NellInc", "name": "JANUS-AOT", "version": __version__}],
            "component": {
                "type": "application",
                "name": report["binary_name"],
                "hashes": [{"alg": "SHA-256", "content": report["sha256"]}],
            },
        },
        "components": [
            {
                "type": "library",
                "name": imp,
                "bom-ref": f"import:{imp}",
            }
            for imp in report["imports"]
        ],
        "properties": [
            {"name": "janus:format", "value": report["format"]},
            {"name": "janus:arch", "value": report["arch"]},
            {"name": "janus:risk_score", "value": str(report["risk_score"])},
            {"name": "janus:post_harden_risk_score", "value": str(report["post_harden_risk_score"])},
        ],
    }


def to_slsa_provenance_v1(report: Dict[str, Any], *, output_path: Optional[str] = None, output_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Emit an in-toto Statement v1 / SLSA v1.0 provenance attestation document."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    subj_name = output_path or report["binary_name"]
    subj_sha = output_sha256 or report["sha256"]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subj_name, "digest": {"sha256": subj_sha}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://janusrecomp.org/slsa/aot-lift/v1",
                "externalParameters": {
                    "sourceBinary": report["binary_name"],
                    "sourceArch": report["arch"],
                    "sourceFormat": report["format"],
                    "hardenEnabled": True,
                },
                "resolvedDependencies": [
                    {"uri": f"file://{report['binary_name']}", "digest": {"sha256": report["sha256"]}}
                ],
            },
            "runDetails": {
                "builder": {"id": f"https://janusrecomp.org/builders/janus-aot@{__version__}"},
                "metadata": {"finishedOn": now},
            },
        },
    }


__all__ = [
    "DANGEROUS_IMPORTS",
    "audit_binary_bytes",
    "audit_binary_file",
    "to_cyclonedx_15",
    "to_sarif_210",
    "to_slsa_provenance_v1",
    "to_spdx_23",
]
