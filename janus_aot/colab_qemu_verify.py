"""Standalone NE2000 x86-64 QEMU hardware MMU W^X verifier on Google Colab.

Reuses the single canonical dual-ISA UEFI PE32+ hardware MMU W^X carrier from
`colab_qemu_matrix.py` (`extract_uefi_wx_carrier_c`) with zero duplicated UEFI,
page-table, or `#PF` IDT assembly code.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict
import zlib

from .colab_qemu_matrix import extract_uefi_wx_carrier_c


REMOTE_NE2K_WRAPPER = r'''
import base64, hashlib, json, os, shutil, struct, subprocess, sys, zlib
from pathlib import Path

SYS_Z_B64 = "__SYS_Z_B64__"
SYS_SHA = "__SYS_SHA__"
SENTINEL = b"JANUS-AOT-NE2000-X64-CROSSING!"
LOADER_C = __LOADER_C_REPR__

work = Path("/tmp/janus_aot_qemu")
if work.exists(): shutil.rmtree(work)
work.mkdir(parents=True)

sys_bytes = zlib.decompress(base64.b64decode(SYS_Z_B64))
assert hashlib.sha256(sys_bytes).hexdigest() == SYS_SHA, "SHA mismatch"
(work / "JANUS.SYS").write_bytes(sys_bytes)

env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
subprocess.run(["apt-get", "update", "-qq"], check=True, env=env, stdout=subprocess.DEVNULL)
subprocess.run(["apt-get", "install", "-y", "-qq", "qemu-system-x86", "ovmf", "clang", "lld"],
               check=True, env=env, stdout=subprocess.DEVNULL)

ovmf_code = ovmf_vars = None
for c, v in [("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
             ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd")]:
    if Path(c).exists() and Path(v).exists():
        ovmf_code, ovmf_vars = c, v
        break
assert ovmf_code, "OVMF not found"
ovmf_vars_rw = work / "OVMF_VARS.fd"
shutil.copyfile(ovmf_vars, ovmf_vars_rw)

(work / "loader.c").write_text(LOADER_C)
subprocess.run(["clang", "-target", "x86_64-pc-windows-msvc", "-O2", "-ffreestanding",
                "-fno-stack-protector", "-fno-builtin", "-mno-stack-arg-probe", "-mno-red-zone",
                "-c", str(work / "loader.c"), "-o", str(work / "loader.obj")], check=True)
subprocess.run(["lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                f"/out:{work / 'BOOTX64.EFI'}", str(work / "loader.obj")], check=True)

esp = work / "esp"
(esp / "EFI" / "BOOT").mkdir(parents=True)
shutil.copyfile(work / "BOOTX64.EFI", esp / "EFI" / "BOOT" / "BOOTX64.EFI")
shutil.copyfile(work / "JANUS.SYS", esp / "JANUS.SYS")

def run_boot(tag: str, with_nic: bool):
    dbg, com1, pcap = work / f"{tag}_e9.log", work / f"{tag}_com1.log", work / f"{tag}.pcap"
    for p in (dbg, com1, pcap):
        if p.exists(): p.unlink()
    cmd = [
        "qemu-system-x86_64", "-machine", "pc", "-m", "256M", "-display", "none", "-no-reboot",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={ovmf_vars_rw}",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        "-debugcon", f"file:{dbg}", "-global", "isa-debugcon.iobase=0xe9",
        "-serial", f"file:{com1}",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    if with_nic:
        cmd += ["-netdev", "user,id=n0",
                "-device", "ne2k_isa,iobase=0x300,irq=10,mac=52:54:00:12:34:56,netdev=n0",
                "-object", f"filter-dump,id=f0,netdev=n0,file={pcap}"]
    else:
        cmd += ["-nic", "none"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    dbg_txt = dbg.read_text(errors="replace") if dbg.exists() else ""
    com1_txt = com1.read_text(errors="replace") if com1.exists() else ""
    b = pcap.read_bytes() if pcap.exists() else b""
    frames, pos = [], 24
    while pos + 16 <= len(b):
        _ts, _tu, incl, _orig = struct.unpack_from("<IIII", b, pos)
        pos += 16; frames.append(b[pos:pos + incl]); pos += incl
    hits = [f for f in frames if SENTINEL in f]
    wx_ok = (
        "w_pf=0x0000000000000001 w_err=0x0000000000000003" in dbg_txt
        and "x_pf=0x0000000000000001 x_err=0x0000000000000011" in dbg_txt
        and "[UEFI-WX-MMU] driver_pf=0x0000000000000000" in dbg_txt
    )
    return {
        "tag": tag, "qemu_rc": r.returncode, "hw_wx_mmu_verified": wx_ok,
        "pcap_bytes": len(b), "frame_count": len(frames), "sentinel_frame_count": len(hits),
        "first_len": len(hits[0]) if hits else 0,
        "first_mac": ":".join(f"{x:02x}" for x in hits[0][6:12]) if hits else None,
        "first_eth": f"0x{struct.unpack_from('>H', hits[0], 12)[0]:04x}" if hits else None,
        "com1_has_janus": ("JANUS-AOT-X64" in com1_txt),
        "debugcon_lines": [ln for ln in dbg_txt.splitlines() if "JANUS" in ln or "UEFI-CARRIER" in ln or "UEFI-WX-MMU" in ln],
    }

b1, b2, neg = run_boot("boot1", True), run_boot("boot2", True), run_boot("neg_no_nic", False)
res = {
    "sys_sha256": SYS_SHA, "ovmf": ovmf_code, "boot1": b1, "boot2": b2, "neg_no_nic": neg,
    "all_passed": bool(
        b1["sentinel_frame_count"] >= 1 and b2["sentinel_frame_count"] >= 1 and neg["sentinel_frame_count"] == 0
        and b1["hw_wx_mmu_verified"] and b2["hw_wx_mmu_verified"] and neg["hw_wx_mmu_verified"]
        and b1["com1_has_janus"] and b2["com1_has_janus"]
    ),
}
print("JANUS_COLAB_QEMU_RESULT_JSON=" + json.dumps(res))
sys.exit(0 if res["all_passed"] else 1)
'''


def run_colab_real_qemu_crossing(sys_path: str | Path) -> Dict[str, Any]:
    """Run the exact compiled NE2000 PE32+ .sys inside REAL QEMU x86-64 on an ephemeral Colab VM."""
    raw = Path(sys_path).read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    z_b64 = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
    script_src = (
        REMOTE_NE2K_WRAPPER
        .replace("__SYS_Z_B64__", z_b64)
        .replace("__SYS_SHA__", sha)
        .replace("__LOADER_C_REPR__", repr(extract_uefi_wx_carrier_c()))
    )
    with tempfile.TemporaryDirectory(prefix="janus_colab_qemu_") as td:
        sf, cfg = Path(td) / "run_qemu_aot.py", Path(td) / "colab_isolated.json"
        sf.write_text(script_src)
        r = subprocess.run(
            ["colab", "--config", str(cfg), "run", "--timeout", "300", "-s", "janus-aot-qemu", str(sf)],
            capture_output=True, text=True, timeout=360,
        )
        for line in r.stdout.splitlines():
            if line.startswith("JANUS_COLAB_QEMU_RESULT_JSON="):
                data = json.loads(line.split("=", 1)[1])
                data["colab_rc"] = r.returncode
                return data
        raise RuntimeError(
            f"Colab QEMU run did not emit result JSON (rc={r.returncode}).\nSTDOUT:\n{r.stdout[-2000:]}\nSTDERR:\n{r.stderr[-2000:]}"
        )
