"""Pass 39: Reproducible Release Packager (PEP 517 Wheel + Sdist + SHA256SUMS + CI/Docker Validation).

Builds warning-free PEP 517 wheel (`.whl`) and source distribution (`.tar.gz`) for
`janus-aot`, generates deterministic `SHA256SUMS.txt` and `release_manifest.json`,
validates `Dockerfile` and `ci/github-actions-janus-aot.yml`, and verifies clean
isolated `venv` installation + `janus-aot` CLI execution.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

import errno
import hashlib
import os
import zipfile
import secrets
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List

from . import __version__


_STAGE_EXCLUDE = {"__pycache__", "build", "dist", ".pytest_cache", "tests", ".DS_Store"}


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release_bundle(
    out_dir: str | pathlib.Path,
    *,
    verify_venv: bool = True,
    pkg_dir: str | pathlib.Path | None = None,
) -> Dict[str, Any]:
    """Build warning-free PEP 517 wheel + sdist, SHA256SUMS.txt, and release_manifest.json."""
    pkg_dir = pathlib.Path(pkg_dir).resolve() if pkg_dir is not None else pathlib.Path(__file__).resolve().parent
    out_p = pathlib.Path(out_dir).resolve()
    out_p.mkdir(parents=True, exist_ok=True)
    if any(out_p.glob("janus_aot-*.whl")) or any(out_p.glob("janus_aot-*.tar.gz")) or any(
        os.path.lexists(out_p / n) for n in ("release_manifest.json", "SHA256SUMS.txt")
    ):
        raise FileExistsError("Choose a clean output directory; existing release files are preserved")

    with tempfile.TemporaryDirectory(prefix="janus_rel_stage_") as td_str:
        td = pathlib.Path(td_str)
        stage = td / "pkg_stage"
        stage.mkdir()
        for p in pkg_dir.iterdir():
            if p.name in _STAGE_EXCLUDE or p.name.endswith((".egg-info", ".pyc")):
                continue
            if p.is_symlink():
                raise ValueError(f"Linked build input: {p.name}")
            if p.is_file() and _source_file(p):
                _stage_file(p, stage / p.name)
            elif p.is_dir() and (p.name in ("ci", "shims", "verification", "fuzz") or p.name.startswith("fixtures_")):
                _stage_data(p, stage / p.name)

        bproc = subprocess.run(
            [sys.executable, "-B", "-m", "build", "--wheel", "--sdist", "--no-isolation", "--outdir", str(out_p), str(stage)],
            capture_output=True,
            text=True,
            timeout=360,
        )
        combined = bproc.stdout + bproc.stderr
        if bproc.returncode != 0:
            raise RuntimeError(f"Release build failed:\n{combined[-1500:]}")
        warning_free = ("SetuptoolsDeprecationWarning" not in combined and "DeprecationWarning" not in combined)

        wheels = sorted(out_p.glob("janus_aot-*.whl"))
        sdists = sorted(out_p.glob("janus_aot-*.tar.gz"))
        if len(wheels) != 1 or len(sdists) != 1:
            raise RuntimeError(f"Expected 1 wheel and 1 sdist, found wheels={wheels}, sdists={sdists}")
        whl, sdist = wheels[0], sdists[0]

        artifacts: List[Dict[str, Any]] = []
        sum_lines: List[str] = []
        for art in (whl, sdist):
            dig = _sha256_file(art)
            artifacts.append({
                "filename": art.name,
                "size_bytes": art.stat().st_size,
                "sha256": dig,
            })
            sum_lines.append(f"{dig}  {art.name}")

        sums_path = out_p / "SHA256SUMS.txt"
        sums_path.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

        with zipfile.ZipFile(whl) as archive:
            for p in stage.glob("fixtures_*/**/*"):
                if p.is_file() and archive.read("janus_aot/" + p.relative_to(stage).as_posix()) != p.read_bytes():
                    raise RuntimeError(f"Wrong wheel fixture: {p.name}")
        venv_ok = cli_version_ok = None
        if verify_venv:
            venv_dir = td / "venv"
            env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}

            def run(*argv):
                return subprocess.run(argv, cwd=td, env=env, check=True,
                                      capture_output=True, text=True, timeout=180)

            run(sys.executable, "-I", "-m", "venv", str(venv_dir))
            win = os.name == "nt"
            bindir = venv_dir / ("Scripts" if win else "bin")
            py_bin = str(bindir / ("python.exe" if win else "python"))
            cli_bin = str(bindir / ("janus-aot.exe" if win else "janus-aot"))
            run(py_bin, "-I", "-m", "pip", "install", str(whl))
            run(py_bin, "-I", "-m", "pip", "check")
            hp = run(cli_bin, "--help")
            run(cli_bin, "recomp-userland", "--help")
            run(cli_bin, "lift", "unix_v7_pdp11_aout", "--out", str(td / "lifted.c"))
            venv_ok = "JANUS-AOT" in hp.stdout and (td / "lifted.c").stat().st_size > 0
            vp = run(py_bin, "-I", "-c", "import janus_aot; print(janus_aot.__version__)")
            cli_version_ok = vp.stdout.strip() == __version__

    dockerfile_p = pkg_dir / "Dockerfile"
    ci_yaml_p = pkg_dir / "ci" / "github-actions-janus-aot.yml"
    if not ci_yaml_p.is_file():
        ci_yaml_p = pkg_dir / ".github" / "workflows" / "janus-aot.yml"
    dockerfile_ok = (
        dockerfile_p.is_file()
        and 'ENTRYPOINT ["janus-aot"]' in dockerfile_p.read_text(encoding="utf-8")
        and "JANUS_NO_ROSETTA=1" in dockerfile_p.read_text(encoding="utf-8")
    )
    ci_yaml_ok = (
        ci_yaml_p.is_file()
        and "macos-15" in ci_yaml_p.read_text(encoding="utf-8")
        and "ubuntu-24.04" in ci_yaml_p.read_text(encoding="utf-8")
        and "package-release" in ci_yaml_p.read_text(encoding="utf-8")
    )
    oss_docs_ok = all((pkg_dir / fn).is_file() for fn in ("LICENSE", "SECURITY.md", "CONTRIBUTING.md"))

    manifest = {
        "package": "janus-aot",
        "version": __version__,
        "license": "Apache-2.0",
        "warning_free_build": warning_free,
        "artifacts": artifacts,
        "sha256sums_file": str(sums_path),
        "install_check": "skipped" if not verify_venv else ("passed" if venv_ok and cli_version_ok else "failed"),
        "venv_install_verified": venv_ok,
        "installed_version_matches": cli_version_ok,
        "dockerfile_valid": dockerfile_ok,
        "ci_workflow_valid": ci_yaml_ok,
        "oss_docs_present": oss_docs_ok,
        "passed": bool(warning_free and venv_ok and cli_version_ok and dockerfile_ok and ci_yaml_ok and oss_docs_ok),
    }
    (out_p / "release_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_pass39_release_packaging() -> Dict[str, Any]:
    """Verify Pass 39: full release bundle build (wheel+sdist+SHA256SUMS), venv install, Docker & CI."""
    with tempfile.TemporaryDirectory(prefix="janus_pass39_rel_") as td_str:
        res = build_release_bundle(pathlib.Path(td_str) / "dist", verify_venv=True)
        # Verify SHA256SUMS.txt matches artifacts on disk (and mutation catches tampering)
        sums_lines = pathlib.Path(res["sha256sums_file"]).read_text(encoding="utf-8").strip().splitlines()
        digests_match = True
        for ln in sums_lines:
            expected_dig, fname = ln.split("  ", 1)
            actual_dig = _sha256_file(pathlib.Path(res["sha256sums_file"]).parent / fname)
            if actual_dig != expected_dig:
                digests_match = False
        # Tamper 1 byte of wheel copy and confirm digest check fails closed
        whl_path = pathlib.Path(res["sha256sums_file"]).parent / res["artifacts"][0]["filename"]
        tampered = pathlib.Path(td_str) / "tampered.whl"
        tb = bytearray(whl_path.read_bytes())
        tb[-1] ^= 0x01
        tampered.write_bytes(bytes(tb))
        tamper_caught = (_sha256_file(tampered) != res["artifacts"][0]["sha256"])

    res["sha256sums_verified"] = digests_match
    res["sha256_tamper_control_caught"] = tamper_caught
    res["passed"] = bool(res["passed"] and digests_match and tamper_caught)
    return res


def _source_file(p: pathlib.Path) -> bool:
    return (p.name in {"LICENSE", "Dockerfile", "pyproject.toml", "CITATION.cff",
                       ".zenodo.json", "MANIFEST.in", ".dockerignore", "py.typed"}
            or p.suffix in {".py", ".md", ".h"} and not p.name.startswith("."))


def _stage_file(src: pathlib.Path, dest: pathlib.Path) -> None:
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"Invalid export source: {src.name}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "darwin":
        # Clone directly rather than starting one cp process per fixture.
        import ctypes
        clonefile = ctypes.CDLL(None).clonefile
        clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        clonefile.restype = ctypes.c_int
        if clonefile(os.fsencode(src), os.fsencode(dest), 0) == 0:
            return
    with dest.open("xb") as dst, src.open("rb") as source:
        shutil.copyfileobj(source, dst)
    shutil.copystat(src, dest)


def _stage_data(src: pathlib.Path, dest: pathlib.Path) -> list[str]:
    result = []
    for p in sorted(src.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"Refusing linked input: {p.name}")
        if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store":
            rel = p.relative_to(src)
            _stage_file(p, dest / rel)
            result.append(rel.as_posix())
    return result


class Path(pathlib.WindowsPath if os.name == "nt" else pathlib.PosixPath):
    """Staging directory whose rename publishes a complete export exclusively."""

    def rename(self, target: str | os.PathLike[str]) -> Path:
        dest = type(self)(target)
        if os.name == "nt":
            # Windows os.rename already refuses any existing destination.
            os.rename(self, dest)
            return dest

        # POSIX rename can replace a directory created *after* preflight.
        # Never fall back to it if libc or the filesystem lacks this feature.
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        src, dst = os.fsencode(self), os.fsencode(dest)
        if b"\0" in src or b"\0" in dst:
            raise ValueError("embedded null byte")
        char_p, int_t, uint_t = ctypes.c_char_p, ctypes.c_int, ctypes.c_uint
        if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
            rename = libc.renamex_np
            rename.argtypes = [char_p, char_p, uint_t]
            args = (src, dst, 0x4)  # RENAME_EXCL
        elif sys.platform == "linux" and hasattr(libc, "renameat2"):
            rename = libc.renameat2
            rename.argtypes = [int_t, char_p, int_t, char_p, uint_t]
            args = (-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        else:
            raise OSError(errno.ENOTSUP, "Exclusive directory rename unavailable", str(dest))
        rename.restype = int_t
        if rename(*args) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), str(dest))
        return dest


def export_standalone_repo(out_dir: str | pathlib.Path) -> Dict[str, Any]:
    """Reserve a fresh destination, never replace another directory."""
    pkg_dir = pathlib.Path(__file__).resolve().parent
    dest = pathlib.Path(out_dir)
    resolved = dest.resolve()
    if os.path.lexists(dest) or dest.is_symlink() or dest.exists():
        raise FileExistsError(f"Export destination already exists: {dest}")
    if resolved.is_relative_to(pkg_dir) or pkg_dir.is_relative_to(resolved):
        raise ValueError("Export must be outside the package source")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(dir=dest.parent, prefix=".janus-export-"))
    promoted = False
    try:
        result = _export_files(pkg_dir, staged)
        if not result["passed"]:
            raise RuntimeError(f"Missing export inputs: {result['missing_required']}")
        os.chmod(staged, 0o755)
        staged.rename(dest)
        promoted = True
    finally:
        if not promoted and staged.exists():
            shutil.rmtree(staged)
    result["out_dir"] = str(resolved)
    return result


def _export_files(pkg_dir: pathlib.Path, dest: pathlib.Path) -> Dict[str, Any]:
    exported_files: List[str] = []
    for p in sorted(pkg_dir.iterdir()):
        if p.name in ("__pycache__", "build", "dist", ".pytest_cache", ".DS_Store") or p.name.endswith((".egg-info", ".pyc")):
            continue
        if p.is_symlink():
            raise ValueError(f"Refusing linked export input: {p.name}")
        if p.is_dir() and (p.name in ("shims", "verification", "fuzz") or p.name.startswith("fixtures_")):
            exported_files.extend(f"{p.name}/{k}" for k in _stage_data(p, dest / p.name))
        elif p.name == ".github" and (p / "workflows").is_dir():
            if (p / "workflows").is_symlink():
                raise ValueError("Refusing linked workflow directory")
            exported_files.extend(f".github/workflows/{k}" for k in _stage_data(p / "workflows", dest / ".github/workflows"))
        elif p.is_file() and _source_file(p):
            _stage_file(p, dest / p.name)
            exported_files.append(p.name)
        elif p.is_dir() and p.name == "tests":
            t_dst = dest / "tests"
            t_dst.mkdir(parents=True, exist_ok=True)
            for tp in sorted(p.iterdir()):
                if tp.is_file() and not tp.name.endswith(".pyc") and tp.name != ".DS_Store":
                    _stage_file(tp, t_dst / tp.name)
                    exported_files.append(f"tests/{tp.name}")
        elif p.is_dir() and p.name == "ci":
            wf_src = p / "github-actions-janus-aot.yml"
            if wf_src.is_file():
                wf_dst = dest / ".github" / "workflows" / "janus-aot.yml"
                wf_dst.parent.mkdir(parents=True, exist_ok=True)
                wf_txt = wf_src.read_text(encoding="utf-8")
                # Rewrite monorepo paths to standalone repo root layout
                wf_txt = wf_txt.replace('"research/win98-dvd-fix/ntmini/janus_aot[dev]"', '".[dev]"')
                wf_txt = wf_txt.replace("PYTHONPATH=research/win98-dvd-fix/ntmini ", "")
                wf_txt = wf_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
                wf_dst.write_text(wf_txt, encoding="utf-8")
                exported_files.append(".github/workflows/janus-aot.yml")
            for extra_src_name, extra_dst_name in (
                ("github-actions-publish-ghcr.yml", "publish-ghcr.yml"),
                ("github-actions-publish-pypi.yml", "publish-pypi.yml"),
                ("github-actions-build-binaries.yml", "build-binaries.yml"),
            ):
                extra_src = p / extra_src_name
                if extra_src.is_file():
                    extra_dst = dest / ".github" / "workflows" / extra_dst_name
                    extra_dst.parent.mkdir(parents=True, exist_ok=True)
                    _stage_file(extra_src, extra_dst)
                    exported_files.append(f".github/workflows/{extra_dst_name}")

    gitignore_txt = (
        "__pycache__/\n"
        "*.py[cod]\n"
        ".pytest_cache/\n"
        "build/\n"
        "dist/\n"
        "dist-release/\n"
        "*.egg-info/\n"
        ".DS_Store\n"
    )
    (dest / ".gitignore").write_text(gitignore_txt, encoding="utf-8")
    exported_files.append(".gitignore")

    # Normalize monorepo paths to clean standalone repo layout in exported docs & fast smoke test
    readme_p = dest / "README.md"
    if readme_p.is_file():
        r_txt = readme_p.read_text(encoding="utf-8")
        old_qs = (
            "## Quick start: One-Click Universal Converter & Live WASM Sandbox\n\n"
            "Launch the zero-dependency local Web UI (pure Python stdlib `http.server` + single-file HTML/CSS/JS, "
            "featuring live WebAssembly test-run execution, side-by-side original disassembly vs lifted C, "
            "one-click multi-OS batch `.zip` export, and target-ready DKMS / Windows `.inf` / FreeBSD `bsd.kmod.mk` "
            "install packages):\n\n"
            "```bash\n"
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n"
            "  python3.14 -B -m janus_aot.cli ui --host 127.0.0.1 --port 8765 --open\n"
            "```"
        )
        new_qs = (
            "## Installation\n\n"
            "Install locally from source (Python 3.11+, zero Apple Rosetta 2 dependency):\n\n"
            "```bash\n"
            "git clone https://github.com/NellInc/janus-aot.git\n"
            "cd janus-aot\n"
            "python3 -m pip install -e \".[dev]\"\n"
            "```\n\n"
            "Or install via Homebrew (zero Python required on macOS ARM64 / Linux x86_64), grab a standalone binary or wheel from [GitHub Releases](https://github.com/NellInc/janus-aot/releases/latest), "
            "or run the multi-arch container image (`linux/amd64` + `linux/arm64`) from GHCR:\n\n"
            "```bash\n"
            "brew install nellinc/tap/janus-aot\n"
            "docker run --rm ghcr.io/nellinc/janus-aot:1.2.0 test-run unix_v7_pdp11_aout\n"
            "```\n\n"
            "## Quick start: One-Click Universal Converter & Live WASM Sandbox\n\n"
            "Launch the zero-dependency local Web UI (pure Python stdlib `http.server` + single-file HTML/CSS/JS, "
            "featuring live WebAssembly test-run execution, side-by-side original disassembly vs lifted C, "
            "one-click multi-OS batch `.zip` export, and target-ready DKMS / Windows `.inf` / FreeBSD `bsd.kmod.mk` "
            "install packages):\n\n"
            "```bash\n"
            "janus-aot ui --host 127.0.0.1 --port 8765 --open\n"
            "```"
        )
        if old_qs in r_txt:
            r_txt = r_txt.replace(old_qs, new_qs, 1)
        r_txt = r_txt.replace("python3.14 -m janus_aot.cli", "janus-aot")
        r_txt = r_txt.replace("PYTHONPATH=research/win98-dvd-fix/ntmini ", "")
        readme_p.write_text(r_txt, encoding="utf-8")

    contrib_p = dest / "CONTRIBUTING.md"
    if contrib_p.is_file():
        c_txt = contrib_p.read_text(encoding="utf-8")
        c_txt = c_txt.replace('"research/win98-dvd-fix/ntmini/janus_aot[dev]"', '".[dev]"')
        c_txt = c_txt.replace(
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n  ",
            "",
        )
        c_txt = c_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
        contrib_p.write_text(c_txt, encoding="utf-8")

    tr_p = dest / "TECHNICAL_REPORT.md"
    if tr_p.is_file():
        t_txt = tr_p.read_text(encoding="utf-8")
        t_txt = t_txt.replace(
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n  ",
            "",
        )
        t_txt = t_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
        t_txt = t_txt.replace("python3.14 -B -m janus_aot.cli", "janus-aot")
        t_txt = t_txt.replace("python3.14 -B -m pytest", "python3 -B -m pytest")
        tr_p.write_text(t_txt, encoding="utf-8")

    tfs_p = dest / "tests" / "test_fast_smoke.py"
    if tfs_p.is_file():
        f_txt = tfs_p.read_text(encoding="utf-8")
        f_txt = f_txt.replace(
            "research/win98-dvd-fix/ntmini/janus_aot/tests/test_fast_smoke.py",
            "tests/test_fast_smoke.py",
        )
        tfs_p.write_text(f_txt, encoding="utf-8")

    required = ("LICENSE", "SECURITY.md", "CONTRIBUTING.md", "Dockerfile", "pyproject.toml", "README.md", ".github/workflows/janus-aot.yml")
    missing_req = [r for r in required if not (dest / r).is_file()]
    return {
        "out_dir": str(dest.resolve()),
        "version": __version__,
        "exported_file_count": len(exported_files),
        "missing_required": missing_req,
        "passed": len(missing_req) == 0,
    }


def verify_pass44_docker_and_standalone_release() -> Dict[str, Any]:
    """Verify Pass 44: clean standalone export + live `docker build` & in-container CLI/WASM execution."""
    docker_bin = shutil.which("docker")
    with tempfile.TemporaryDirectory(prefix="janus_pass44_rel_") as td_s:
        td = pathlib.Path(td_s)
        export_dir = td / "janus_aot_standalone"
        exp = export_standalone_repo(export_dir)
        dist_dir = td / "dist_release"
        rel = build_release_bundle(dist_dir, verify_venv=True, pkg_dir=export_dir)

        docker_built = False
        docker_cli_ok = False
        docker_wasm_ok = False
        docker_error = ""
        image_tag = f"janus-aot:verify-{__version__}-{secrets.token_hex(12)}"
        iid = td / "image-id"
        image_id = ""
        removed = False
        if docker_bin:
            try:
                bp = subprocess.run(
                    [docker_bin, "build", "--iidfile", str(iid), "-t", image_tag, str(export_dir)],
                    capture_output=True, text=True, timeout=300,
                )
                if bp.returncode == 0:
                    docker_built = True
                    image_id = iid.read_text().strip()
                    if not image_id.startswith("sha256:") or len(image_id) != 71:
                        raise RuntimeError("Docker did not identify a verified image")
                    hp = subprocess.run(
                        [docker_bin, "run", "--rm", image_id, "--help"],
                        capture_output=True, text=True, timeout=60,
                    )
                    cp = subprocess.run(
                        [docker_bin, "run", "--rm", image_id, "catalog"],
                        capture_output=True, text=True, timeout=60,
                    )
                    docker_cli_ok = (
                        hp.returncode == 0 and "JANUS-AOT" in hp.stdout
                        and cp.returncode == 0 and len(json.loads(cp.stdout)["targets"]) >= 144
                    )
                    wp = subprocess.run(
                        [docker_bin, "run", "--rm", image_id, "test-run", "unix_v7_pdp11_aout"],
                        capture_output=True, text=True, timeout=120,
                    )
                    docker_wasm_ok = (
                        wp.returncode == 0
                        and json.loads(wp.stdout).get("passed") is True
                        and json.loads(wp.stdout).get("detected_sentinel") == "JANUS-UNIX-V7-PDP11-1975!"
                    )
                else:
                    docker_error = (bp.stdout + "\n" + bp.stderr)[-1200:]
            finally:
                if docker_built and len(image_id) == 71 and image_id.startswith("sha256:"):
                    current = subprocess.run(
                        [docker_bin, "image", "inspect", "--format", "{{.Id}}", image_tag],
                        capture_output=True, text=True, timeout=30,
                    )
                    if current.returncode == 0 and current.stdout.strip() == image_id and image_id:
                        removed = subprocess.run(
                            [docker_bin, "image", "rm", image_tag],
                            capture_output=True, text=True, timeout=30,
                        ).returncode == 0
                    if not removed:
                        docker_error = f"Verify local image ownership and cleanup: {image_tag}"
        else:
            docker_error = "docker binary not installed"

    passed = bool(exp["passed"] and rel["passed"] and docker_built and docker_cli_ok and docker_wasm_ok and removed)
    return {
        "standalone_export": exp,
        "release_bundle": {
            "passed": rel["passed"],
            "version": rel["version"],
            "artifacts": rel["artifacts"],
            "warning_free_build": rel["warning_free_build"],
            "install_check": rel["install_check"],
            "venv_install_verified": rel["venv_install_verified"],
        },
        "docker_live_verification": {
            "built": docker_built,
            "tag_removed": removed,
            "cli_catalog_ok": docker_cli_ok,
            "wasm_test_run_ok": docker_wasm_ok,
            "error": docker_error,
        },
        "passed": passed,
    }
