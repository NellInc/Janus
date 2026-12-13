"""Exercise the real CLI parser and selection logic without invoking compilers."""
from dataclasses import dataclass
import json
from types import SimpleNamespace

import pytest

from janus_aot import cli
from janus_aot.linux_shims import LINUX_TARGET_SPECS
from janus_aot.macos_shims import MACOS_TARGETS


@dataclass
class Audit:
    valid: bool
    errors: tuple[str, ...] = ()


@pytest.fixture
def source(monkeypatch):
    monkeypatch.setattr(cli, "load_driver", lambda name: name)
    monkeypatch.setattr(cli, "_lift_by_arch", lambda *a, **kw: SimpleNamespace(driver_name="example", input_sha256="abc"))


@pytest.mark.parametrize("cmd", ["build", "build-linux-ko"])
def test_registered_targets_and_incomplete_results(cmd, source, capsys, monkeypatch):
    targets = tuple(LINUX_TARGET_SPECS)
    if cmd == "build":
        targets = ("x86_64", "arm64", "arm32", "x86_32", *MACOS_TARGETS, *targets)
    seen = []

    def build(*args, **kw):
        target = kw["target" if cmd == "build" else "target_arch"]
        seen.append(target)
        if target == targets[0]:
            raise FileNotFoundError("missing tool")
        if target == targets[1]:
            raise RuntimeError("compiler failed")
        if target == targets[2]:
            return Audit(False, ("invalid machine",))
        return Audit(True)

    monkeypatch.setattr(cli, "build_driver_target" if cmd == "build" else "build_linux_ko_shim", build)
    assert cli.main([cmd, "sample", "--arch", "all", "--out-dir", "unused"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["complete"] and tuple(seen) == targets
    assert [r["target"] for r in report["results"]] == seen
    assert [r["status"] for r in report["results"][:3]] == ["skipped", "failed", "failed"]
    assert all(r["reason"] for r in report["results"][:3])
    assert report["results"][-1]["status"] == "passed"
    assert cli.main([cmd, "sample", "--arch", targets[-1], "--out-dir", "unused"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["driver"] == "example" and report["complete"]
    assert report["audits"] == [{"valid": True, "errors": []}]
    assert report["input_sha256"] == "abc" if cmd == "build" else report["framework"] == "pci"


def test_failed_source_skips_each_target(monkeypatch, capsys):
    def fail(path):
        raise ValueError("bad source")

    monkeypatch.setattr(cli, "load_driver", fail)
    assert cli.main(["build", "example", "--out-dir", "unused"]) == 1
    rows = json.loads(capsys.readouterr().out)["results"]
    assert [r["target"] for r in rows] == ["x86_64", "arm64"]
    assert all(r["status"] == "skipped" and "bad source" in r["reason"] for r in rows)


def test_empty_risc_suite_fails(monkeypatch):
    monkeypatch.setattr(cli, "certify_risc_with_mutation_controls", dict)
    assert cli.main(["certify", "--arch", "risc"]) == 1


def test_catalogue_tracks_installed_inputs(monkeypatch, tmp_path, capsys):
    from janus_aot import universal_converter as conv

    monkeypatch.setattr(conv, "_EMBEDDED_SOURCE_DIR", tmp_path)
    for status in ("missing", "external"):
        assert cli.main(["catalog"]) == 0
        items = json.loads(capsys.readouterr().out)["builtins"]
        sample = next(i for i in items if i["key"] == "winnt_alpha_aha154x")
        assert sample["availability"] == status
        (tmp_path / sample["required_input"]).touch()
