import os
import plistlib
import re
import zipfile
import subprocess

import pytest

from janus_aot import universal_converter as conv
from janus_aot import wasm_and_packaging as pkg


def test_conversion_guards_and_artifacts(tmp_path):
    raw = conv.load_builtin_driver("unix_v7_pdp11_aout")
    lift = conv.lift_any_driver(raw)
    with pytest.raises(ValueError, match="C-level guards"):
        conv.convert_driver(raw, target="vax_bsd43_aout", out_dir=tmp_path, harden=True)
    rec = conv.convert_driver(raw, target="vax_bsd43_aout", out_dir=tmp_path)
    assert not rec.valid and rec.audit_details["container_valid"]
    target = "macos_dext_arm64"
    with pytest.raises(ValueError, match="requires an artifact"):
        pkg.generate_install_package(lift, target=target, out_dir=tmp_path)
    bundle = tmp_path / "sample.dext"
    exe = bundle / "Contents/MacOS/probe"
    exe.parent.mkdir(parents=True)
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "probe"}))
    with pytest.raises(ValueError, match="declared executable"):
        pkg.generate_install_package(lift, target=target, artifact_path=bundle, out_dir=tmp_path)
    exe.write_bytes(b"sample executable")
    exe.chmod(0o755)
    result = pkg.generate_install_package(lift, target=target, artifact_path=bundle, out_dir=tmp_path)
    assert result.valid, result.errors
    with zipfile.ZipFile(result.zip_path) as z:
        name = "sample.dext/Contents/MacOS/probe"
        assert z.read(name) == exe.read_bytes()
        assert z.getinfo(name).external_attr >> 16 & 0o111


def test_stage_only_and_stack_contract(tmp_path):
    xtensa = conv.lift_any_driver(conv.load_builtin_driver("esp32_xtensa_sample"))
    size = pkg._wasm_isa_spec(xtensa)["stack_size"]
    assert f"g_wasm_stack_ram[{size}]" in pkg._wasm_sandbox_c_source(xtensa)
    assert f"g_janus_pkg_stack[{size}]" in pkg._kernel_guest_runner_snippet(xtensa)
    files = pkg._build_linux_dkms_files(xtensa, "probe", "linux_arm64", "network")
    script = files["install_dkms.sh"][0].decode()
    subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    assert "dkms build" in script
    assert not any(s in script for s in ("rm -rf", "--all", "modprobe", "dkms install"))
    assert b'AUTOINSTALL="no"' in files["dkms.conf"][0]


def test_no_implicit_le_fallback(monkeypatch, tmp_path):
    drv = conv.load_builtin_driver("unix_v7_pdp11_aout")
    drv.fmt = "LE"
    calls = []

    def fake(*args, strict, **kwargs):
        calls.append(strict)
        raise conv.UnsupportedInstructionError("unsupported")

    monkeypatch.setattr(conv, "lift_any_driver", fake)
    with pytest.raises(conv.UnsupportedInstructionError):
        conv.convert_driver(drv, target="linux_arm64", out_dir=tmp_path, strict=True)
    assert calls == [True]


def test_dkms_installer_runtime_safety(tmp_path):
    xtensa = conv.lift_any_driver(conv.load_builtin_driver("esp32_xtensa_sample"))
    files = pkg._build_linux_dkms_files(xtensa, "probe", "linux_arm64", "network")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    for name, (data, mode) in files.items():
        dest = bundle / name
        dest.write_bytes(data)
        dest.chmod(mode)
    installer = bundle / "install_dkms.sh"
    conf_text = files["dkms.conf"][0].decode("utf-8")
    pkg_name = re.search(r'^PACKAGE_NAME="([^"]+)"', conf_text, re.M).group(1)
    pkg_ver = re.search(r'^PACKAGE_VERSION="([^"]+)"', conf_text, re.M).group(1)

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    log_file = tmp_path / "dkms_calls.log"
    state_file = tmp_path / "dkms_registry.txt"

    (fake_bin / "uname").write_text("#!/usr/bin/env bash\necho 6.8.0-fake-janus\n", encoding="utf-8")
    (fake_bin / "uname").chmod(0o755)
    for forbidden in ("modprobe", "insmod"):
        tool = fake_bin / forbidden
        tool.write_text(
            f'#!/usr/bin/env bash\necho "{forbidden} $*" >> "${{FAKE_DKMS_LOG}}"\nexit 99\n',
            encoding="utf-8",
        )
        tool.chmod(0o755)
    fake_dkms = fake_bin / "dkms"
    fake_dkms.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
echo "dkms $*" >> "${FAKE_DKMS_LOG}"
sub="${1:-}"
case "$sub" in
  add)
    echo "added:$*" >> "${FAKE_DKMS_STATE}"
    exit 0
    ;;
  build)
    if [[ "${FAKE_DKMS_FAIL_BUILD:-0}" == "1" ]]; then
      echo "simulated build failure" >&2
      exit 1
    fi
    echo "built:$*" >> "${FAKE_DKMS_STATE}"
    exit 0
    ;;
  *)
    echo "forbidden dkms subcommand: $sub" >&2
    exit 98
    ;;
esac
""",
        encoding="utf-8",
    )
    fake_dkms.chmod(0o755)

    def run_installer(src_root, *, fail_build=False, allow_nonroot=True):
        log_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["FAKE_DKMS_LOG"] = str(log_file)
        env["FAKE_DKMS_STATE"] = str(state_file)
        env["FAKE_DKMS_FAIL_BUILD"] = "1" if fail_build else "0"
        env.pop("JANUS_DKMS_SRC_ROOT", None)
        env.pop("JANUS_DKMS_ALLOW_NONROOT_TEST", None)
        if src_root is not None:
            env["JANUS_DKMS_SRC_ROOT"] = str(src_root)
        if allow_nonroot:
            env["JANUS_DKMS_ALLOW_NONROOT_TEST"] = "1"
        return subprocess.run(
            ["bash", str(installer)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    # 0. Default non-root execution fails closed (and cannot bypass for /usr/src)
    if os.geteuid() != 0:
        state_file.write_text(f"{pkg_name}/1.0.0+prior=installed\n", encoding="utf-8")
        for bad_root, allow in ((None, False), (None, True), ("/usr/src", True)):
            r0 = run_installer(bad_root, allow_nonroot=allow)
            assert r0.returncode != 0
            assert "Run as root" in r0.stderr
            assert log_file.read_text(encoding="utf-8") == ""

    # (a) dkms build failure -> non-zero exit, prior source dir & prior DKMS registration intact
    src_a = tmp_path / "src_a"
    src_a.mkdir()
    prior_dir_a = src_a / f"{pkg_name}-1.0.0+prior"
    prior_dir_a.mkdir()
    prior_sentinel_a = prior_dir_a / "prior.sentinel"
    prior_sentinel_a.write_bytes(b"prior-installed-tree")
    state_file.write_text(f"{pkg_name}/1.0.0+prior=installed\n", encoding="utf-8")

    ra = run_installer(src_a, fail_build=True)
    assert ra.returncode != 0
    assert prior_sentinel_a.read_bytes() == b"prior-installed-tree"
    state_lines_a = state_file.read_text(encoding="utf-8").splitlines()
    assert f"{pkg_name}/1.0.0+prior=installed" in state_lines_a
    calls_a = log_file.read_text(encoding="utf-8").splitlines()
    assert calls_a == [
        f"dkms add -m {pkg_name} -v {pkg_ver}",
        f"dkms build -m {pkg_name} -v {pkg_ver} -k 6.8.0-fake-janus",
    ]

    # (b) Existing SRC_DIR collision -> non-zero exit, sentinel files untouched, zero dkms calls
    src_b = tmp_path / "src_b"
    src_b.mkdir()
    collide = src_b / f"{pkg_name}-{pkg_ver}"
    collide.mkdir()
    sentinel_b = collide / "keep.sentinel"
    sentinel_b.write_bytes(b"do-not-overwrite")
    existing_conf = collide / "dkms.conf"
    existing_conf.write_bytes(b"prior-conf")
    state_file.write_text(f"{pkg_name}/1.0.0+prior=installed\n", encoding="utf-8")

    rb = run_installer(src_b, fail_build=False)
    assert rb.returncode != 0
    assert sentinel_b.read_bytes() == b"do-not-overwrite"
    assert existing_conf.read_bytes() == b"prior-conf"
    assert sorted(p.name for p in collide.iterdir()) == ["dkms.conf", "keep.sentinel"]
    assert log_file.read_text(encoding="utf-8") == ""

    # (c) Successful dkms build -> exit 0, no remove/install/modprobe/insmod, undo command printed
    src_c = tmp_path / "src_c"
    src_c.mkdir()
    prior_dir_c = src_c / f"{pkg_name}-1.0.0+prior"
    prior_dir_c.mkdir()
    prior_sentinel_c = prior_dir_c / "prior.sentinel"
    prior_sentinel_c.write_bytes(b"prior-installed-tree")
    state_file.write_text(f"{pkg_name}/1.0.0+prior=installed\n", encoding="utf-8")

    rc = run_installer(src_c, fail_build=False)
    assert rc.returncode == 0, rc.stderr
    staged = src_c / f"{pkg_name}-{pkg_ver}"
    assert (staged / "dkms.conf").read_bytes() == files["dkms.conf"][0]
    assert (staged / "Makefile").read_bytes() == files["Makefile"][0]
    assert (staged / "probe_dkms.c").read_bytes() == files["probe_dkms.c"][0]
    assert prior_sentinel_c.read_bytes() == b"prior-installed-tree"
    assert f"{pkg_name}/1.0.0+prior=installed" in state_file.read_text(encoding="utf-8").splitlines()
    calls_c = log_file.read_text(encoding="utf-8").splitlines()
    assert calls_c == [
        f"dkms add -m {pkg_name} -v {pkg_ver}",
        f"dkms build -m {pkg_name} -v {pkg_ver} -k 6.8.0-fake-janus",
    ]
    assert not any(
        bad in line for line in calls_c for bad in ("dkms remove", "dkms install", "modprobe", "insmod")
    )
    assert f"Built {pkg_name}/{pkg_ver} for 6.8.0-fake-janus. Existing installations unchanged." in rc.stdout
    assert f"Undo staging: dkms remove -m {pkg_name} -v {pkg_ver} -k 6.8.0-fake-janus" in rc.stdout



def test_browser_plc_and_flash():
    from janus_aot.browser_lifter import inspect_and_lift_bytes
    from janus_aot.lift_infra_medical_isas import build_sample_plc_iec61131
    plc = inspect_and_lift_bytes(build_sample_plc_iec61131(), "fixture.il", harden=False)
    assert plc["ok"] and plc["lifted"] and plc["c_source"], plc.get("note", plc.get("error"))
    flash = inspect_and_lift_bytes(b"\x00\x20\x00\x20\x09\x00\x00\x08\x00\xbf\x70\x47" + bytes(256), harden=False)
    assert flash.get("parse_mode") == "raw_flash_autodiscovery", flash.get("error")

