"""Fast smoke & packaging test suite for JANUS-AOT (<15s feedback loop).

Run quickly with:
    pytest -m fast research/win98-dvd-fix/ntmini/janus_aot/tests/test_fast_smoke.py
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import urllib.request

import pytest

from janus_aot.converter_app import create_converter_server
from janus_aot.formats import load_driver_bytes
from janus_aot.parser_fuzzer_and_host_proxies import (
    DriverParseError,
    safe_load_driver_bytes,
)
from janus_aot.stock_linux_ko_and_io_bridges import verify_io_bridges_and_deployment
from janus_aot.universal_converter import (
    lift_any_driver,
    list_builtin_drivers,
    list_supported_targets,
    load_builtin_driver,
)
from janus_aot.universal_hardening_and_raw_flash import (
    discover_raw_flash,
    harden_lifted_c,
)


@pytest.mark.fast
def test_fast_catalog_and_harden_idempotency() -> None:
    targets = list_supported_targets()
    builtins = list_builtin_drivers()
    assert len(targets) >= 144
    assert len(builtins) >= 94

    drv = load_builtin_driver("unix_v7_pdp11_aout")
    lift = lift_any_driver(drv, prefix="fast_pdp", strict=True)
    assert len(lift.unsupported) == 0
    h1 = harden_lifted_c(lift)
    h2 = harden_lifted_c(h1.lift)
    assert h1.lift.c_source == h2.lift.c_source
    assert h1.instrumented_blocks == lift.block_count


@pytest.mark.fast
def test_fast_parser_fail_closed_and_raw_flash() -> None:
    with pytest.raises(DriverParseError):
        safe_load_driver_bytes(b"MZ" + b"\xff" * 64, name="corrupt_pe.sys")

    # Minimal valid Intel HEX carrying 6502 reset vector + NOP/RTS
    ihex = (
        b":04080000EAEAEAEAEA\n"  # bad checksum must fail or good checksum below
    )
    # Build checksum-valid Intel HEX record at 0x0800: LDA #$42; RTS (A9 42 60)
    rec = bytes([3, 0x08, 0x00, 0x00, 0xA9, 0x42, 0x60])
    ck = (-sum(rec)) & 0xFF
    valid_ihex = f":{rec.hex().upper()}{ck:02X}\n:00000001FF\n".encode("ascii")
    disc = discover_raw_flash(valid_ihex, hint_arch="mos6502")
    assert disc.container == "INTEL_HEX"
    assert disc.detected_arch == "mos6502"


@pytest.mark.fast
def test_fast_io_bridges_pty_usbip_pcap_and_services() -> None:
    res = verify_io_bridges_and_deployment()
    assert res["passed"] is True
    assert res["pty_serial_bridge"]["passed"] is True
    assert res["usbip_v1_interposer"]["passed"] is True
    assert res["pcap_exploit_capture"]["passed"] is True
    assert res["service_templates"]["passed"] is True


@pytest.mark.fast
def test_fast_web_ui_endpoints_and_proxy_service_export(tmp_path: Path) -> None:
    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path, quiet=True)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "Host Interposer" in html
            assert "Auto-Harden (--harden)" in html
            # Regression guard: extract inline <script> and verify strict JS syntax via Node
            if shutil.which("node"):
                s_idx = html.index("<script>") + len("<script>")
                e_idx = html.index("</script>", s_idx)
                js_path = tmp_path / "converter_ui_inline.js"
                js_path.write_text(html[s_idx:e_idx], encoding="utf-8")
                chk = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True, timeout=10)
                assert chk.returncode == 0, f"Inline Web UI JS syntax error:\n{chk.stderr}"

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/proxy_service",
            data=json.dumps({"protocol": "scada_modbus", "os": "linux"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["service_kind"] == "systemd"
            assert "NoNewPrivileges=yes" in data["content"]
            dl_url = data["download_url"]

        with urllib.request.urlopen(f"http://127.0.0.1:{port}{dl_url}", timeout=5) as resp:
            dl_txt = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "--proto scada_modbus" in dl_txt
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2)


@pytest.mark.fast
def test_fast_pep517_wheel_build_and_clean_venv_install(tmp_path: Path) -> None:
    """Copy package into tmp_path, build PEP 517 wheel warning-free, install in isolated venv, run CLI."""
    pkg_src = Path(__file__).resolve().parents[1]
    stage = tmp_path / "pkg_stage"
    stage.mkdir()
    for p in pkg_src.iterdir():
        if p.name in ("__pycache__", "build", "dist", ".pytest_cache", "tests") or p.name.endswith(".egg-info"):
            continue
        if p.is_file():
            shutil.copy2(p, stage / p.name)
        elif p.is_dir() and p.name in ("shims", "verification", "fuzz"):
            shutil.copytree(p, stage / p.name)

    dist_dir = tmp_path / "dist"
    bproc = subprocess.run(
        [sys.executable, "-B", "-m", "build", "--wheel", "--no-isolation", "--outdir", str(dist_dir), str(stage)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert bproc.returncode == 0, f"Wheel build failed:\n{bproc.stdout}\n{bproc.stderr}"
    assert "SetuptoolsDeprecationWarning" not in (bproc.stdout + bproc.stderr)
    wheels = list(dist_dir.glob("janus_aot-*.whl"))
    assert len(wheels) == 1

    venv_dir = tmp_path / "venv"
    subprocess.run([sys.executable, "-B", "-m", "venv", "--system-site-packages", str(venv_dir)], check=True, timeout=30)
    scripts_dir = venv_dir / ("Scripts" if sys.platform == "win32" else "bin")
    pip_bin = scripts_dir / ("pip.exe" if sys.platform == "win32" else "pip")
    cli_bin = scripts_dir / ("janus-aot.exe" if sys.platform == "win32" else "janus-aot")
    subprocess.run(
        [str(pip_bin), "install", "--no-deps", "--no-build-isolation", str(wheels[0])],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert cli_bin.is_file()
    hproc = subprocess.run([str(cli_bin), "--help"], capture_output=True, text=True, timeout=15)
    assert hproc.returncode == 0
    assert "JANUS-AOT" in hproc.stdout
    cproc = subprocess.run([str(cli_bin), "catalog"], capture_output=True, text=True, timeout=20)
    assert cproc.returncode == 0
    cat = json.loads(cproc.stdout)
    assert len(cat["targets"]) >= 144
    assert len(cat["builtins"]) >= 94


@pytest.mark.fast
def test_fast_cli_build_pathb_win11(tmp_path: Path) -> None:
    from janus_aot.cli import main as cli_main
    sample_pe = Path(__file__).resolve().parents[2] / "docs" / "assets" / "samples" / "win64_ne2000_x64.pe"
    assert sample_pe.is_file()
    out_dir = tmp_path / "pathb_out"
    rc = cli_main(["build-pathb", "--source", str(sample_pe), "--target", "win11-arm64", "--out-dir", str(out_dir)])
    assert rc == 0
    manifests = list(out_dir.glob("*_pathb_manifest.json"))
    assert len(manifests) == 1
    m = json.loads(manifests[0].read_text(encoding="utf-8"))
    assert m["target"] == "win11-arm64"
    assert m["target_arch"] == "arm64"
    assert m["foreign_driver_ran_in_ring0"] is False
    assert m["unsupported_insns"] == 0
    assert all(v is False for v in m["credits"].values())
    assert (out_dir / m["c_file"]).is_file()
