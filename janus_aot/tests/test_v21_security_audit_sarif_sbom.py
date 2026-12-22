"""JANUS-AOT v2.1.0 Pillar 5 Verification Suite: Security Auditor, SARIF 2.1.0, SPDX 2.3, CycloneDX 1.5, SLSA v1.0."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import pytest

from janus_aot.cli import main as cli_main
from janus_aot.security_audit import (
    audit_binary_bytes,
    to_cyclonedx_15,
    to_sarif_210,
    to_slsa_provenance_v1,
    to_spdx_23,
)


def _build_elf64(*, rwx: bool, nx_stack: bool, pie: bool) -> bytes:
    """Build a synthetic ELF64 AArch64 binary with selectable security posture for mutation testing."""
    code = struct.pack("<II", 0xD2800540, 0xD65F03C0)
    e_type = 3 if pie else 2
    p_flags = 7 if rwx else 5  # PF_R|PF_W|PF_X vs PF_R|PF_X
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        e_type, 183, 1, 0x100, 64, 0, 0, 64, 56, 2, 0, 0, 0,
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, p_flags, 0, 0, 0, 0x120, 0x120, 0x1000)
    # PT_GNU_STACK = 0x6474e551; PF_R|PF_W = 6 (NX) vs PF_R|PF_W|PF_X = 7 (exec stack)
    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6 if nx_stack else 7, 0, 0, 0, 0, 0, 16)
    img = bytearray(0x120)
    img[:64] = ehdr
    img[64:120] = ph_load
    img[120:176] = ph_stack
    img[0x100 : 0x100 + len(code)] = code
    return bytes(img)


@pytest.mark.fast
def test_v21_security_audit_mitigations_sarif_sbom_slsa_and_mutation(tmp_path: Path) -> None:
    weak_elf = _build_elf64(rwx=True, nx_stack=False, pie=False)
    strong_elf = _build_elf64(rwx=False, nx_stack=True, pie=True)

    rep_weak = audit_binary_bytes(weak_elf, name="weak_legacy.elf")
    rep_strong = audit_binary_bytes(strong_elf, name="strong_pie.elf")

    # Weak binary MUST trigger W^X (JANUS-SEC-001), NX (JANUS-SEC-002), and PIE (JANUS-SEC-003)
    weak_rules = {f["rule_id"] for f in rep_weak["findings"]}
    assert {"JANUS-SEC-001", "JANUS-SEC-002", "JANUS-SEC-003"}.issubset(weak_rules)
    assert rep_weak["mitigations"]["wx_clean"] is False
    assert rep_weak["mitigations"]["nx"] is False
    assert rep_weak["mitigations"]["pie_aslr"] is False

    # Mutation check: flipping to strong ELF MUST clear W^X, NX, PIE findings & drop risk score!
    strong_rules = {f["rule_id"] for f in rep_strong["findings"]}
    assert "JANUS-SEC-001" not in strong_rules
    assert "JANUS-SEC-002" not in strong_rules
    assert "JANUS-SEC-003" not in strong_rules
    assert rep_strong["risk_score"] < rep_weak["risk_score"]

    # Post-harden risk score MUST drop strictly below pre-lift risk score on weak binary
    assert rep_weak["post_harden_risk_score"] < rep_weak["risk_score"]
    assert rep_weak["harden_delta"]["wx_clean_output"]["after"] is True
    assert rep_weak["harden_delta"]["stack_canary_trap_m11"]["after"] is True

    # Schema checks: SARIF 2.1.0, SPDX 2.3, CycloneDX 1.5, SLSA v1.0
    sarif = to_sarif_210(rep_weak)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) >= 3

    spdx = to_spdx_23(rep_weak)
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert spdx["packages"][0]["checksums"][0]["checksumValue"] == rep_weak["sha256"]

    cdx = to_cyclonedx_15(rep_weak)
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert cdx["metadata"]["component"]["hashes"][0]["content"] == rep_weak["sha256"]

    slsa = to_slsa_provenance_v1(rep_weak)
    assert slsa["_type"] == "https://in-toto.io/Statement/v1"
    assert slsa["predicateType"] == "https://slsa.dev/provenance/v1"
    assert slsa["subject"][0]["digest"]["sha256"] == rep_weak["sha256"]

    # CLI `janus-aot audit --sarif --sbom-spdx --sbom-cdx --provenance`
    weak_p = tmp_path / "weak.elf"
    weak_p.write_bytes(weak_elf)
    sarif_p = tmp_path / "out.sarif"
    spdx_p = tmp_path / "out.spdx.json"
    cdx_p = tmp_path / "out.cdx.json"
    slsa_p = tmp_path / "out.slsa.json"
    rc = cli_main([
        "audit", str(weak_p),
        "--sarif", str(sarif_p),
        "--sbom-spdx", str(spdx_p),
        "--sbom-cdx", str(cdx_p),
        "--provenance", str(slsa_p),
    ])
    assert rc == 0
    assert json.loads(sarif_p.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert json.loads(spdx_p.read_text(encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"
    assert json.loads(cdx_p.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
    assert json.loads(slsa_p.read_text(encoding="utf-8"))["predicateType"] == "https://slsa.dev/provenance/v1"
