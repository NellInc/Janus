#!/usr/bin/env python3
"""Compile and run the JANUS-AOT C Runtime LibFuzzer + ASan/UBSan harness.

Prefers LLVM Clang `-fsanitize=fuzzer,address,undefined`, automatically falling
back to `-fsanitize=address,undefined -DJANUS_FUZZ_STANDALONE_MAIN` on hosts
without `libclang_rt.fuzzer`.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


_HERE = Path(__file__).resolve()
_PKG_DIR = _HERE.parents[1]
_FUZZ_C = _HERE.parent / "c_runtime_libfuzzer.c"
_PERSISTENT_CORPUS = _HERE.parent / "corpus_c"


def _find_fuzzer_clang() -> Tuple[str, bool]:
    candidates = [
        "/opt/homebrew/opt/llvm/bin/clang",
        "/usr/local/opt/llvm/bin/clang",
        shutil.which("clang-19") or "",
        shutil.which("clang-18") or "",
        shutil.which("clang") or "",
        "/usr/bin/clang",
    ]
    seen: set[str] = set()
    uniq = [c for c in candidates if c and Path(c).is_file() and not (c in seen or seen.add(c))]
    with tempfile.TemporaryDirectory(prefix="janus_fuzz_probe_") as td:
        probe_c = Path(td) / "probe.c"
        probe_c.write_text(
            "#include <stdint.h>\n#include <stddef.h>\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){return (int)(n & 0u);}\n",
            encoding="utf-8",
        )
        for cc in uniq:
            r = subprocess.run(
                [cc, "-fsanitize=fuzzer,address,undefined", str(probe_c), "-o", str(Path(td) / "p")],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if r.returncode == 0:
                return cc, True
    for cc in uniq:
        return cc, False
    raise FileNotFoundError("No clang compiler found for C runtime fuzzing")


def _seed_corpus(corpus_dir: Path) -> None:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    if _PERSISTENT_CORPUS.is_dir():
        for p in sorted(_PERSISTENT_CORPUS.iterdir()):
            if p.is_file():
                shutil.copy2(p, corpus_dir / p.name)
    seeds = {
        "seed_eh_valid.bin": bytes([0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0xFF, 0xFF, 0x00, 0x10] * 4),
        "seed_sig_wrap.bin": bytes([1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 11, 1, 0x40, 0x10, 0, 0]),
        "seed_atomics.bin": bytes([2, 0x10, 0, 0, 0, 0x20, 0, 0, 0, 0x40, 0, 0, 0, 1, 2, 3, 4]),
        "seed_vfs_trav.bin": b"\x03/../../etc/passwd//./a/../b/../../c\x00/foo/bar/..",
        "seed_reloc_closure.bin": bytes([4, 8, 3, 1, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 16, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]),
        "seed_vfs_fsm.bin": bytes([5, 12, 0, 4, 1, 2, 3, 4, 1, 4, 0, 1, 2, 3, 2, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 3, 3, 4, 5, 3, 4, 7, 4, 1, 2, 3, 4]),
        "seed_macho64.bin": b"\x06\xcf\xfa\xed\xfe\x0c\x00\x00\x01\x00\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x48\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\x00\x00\x00\x48\x00\x00\x00" + b"\x00" * 64,
        "seed_macho_fat.bin": b"\x06\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 44,
        "seed_eh_frame.bin": b"\x07\x10\x00\x00\x00\x00\x00\x00\x00\x01zR\x00\x01\x78\x10\x01\x1b\x0c\x07\x08\x08\x00\x00\x00\x18\x00\x00\x00\x80\x01",
        "seed_capsule_v2.bin": b"\x08JNST\x02\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00" + b"\x00" * 28 + b"\x02\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00" + b"\x00" * 72 + b"\x00" * 16 + b"{}" + b"\x01\x02\x03\x04",
        "seed_wasm_clean.bin": b"\x09\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x03\x02\x01\x00\x07\x06\x01\x02ok\x00\x00\x0a\x04\x01\x02\x00\x0b",
        "seed_wasm_imp.bin": b"\x09\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x02\x07\x01\x01e\x01f\x00\x00",
    }
    for name, data in seeds.items():
        dst = corpus_dir / name
        if not dst.exists():
            dst.write_bytes(data)


def run_c_runtime_fuzz(
    seconds: int = 20,
    receipt_path: Optional[Path] = None,
    persist_corpus: bool = False,
) -> Dict[str, Any]:
    cc, has_libfuzzer = _find_fuzzer_clang()
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="janus_crt_fuzz_") as td:
        td_path = Path(td)
        out_bin = td_path / "c_runtime_fuzzer"
        corpus_dir = td_path / "corpus"
        _seed_corpus(corpus_dir)

        if has_libfuzzer:
            cmd = [
                cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=fuzzer,address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{_PKG_DIR}",
                str(_FUZZ_C),
                "-o", str(out_bin),
            ]
        else:
            cmd = [
                cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-DJANUS_FUZZ_STANDALONE_MAIN",
                f"-I{_PKG_DIR}",
                str(_FUZZ_C),
                "-o", str(out_bin),
            ]
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if comp.returncode != 0 and has_libfuzzer:
            # Retry with lld (avoids Apple ld Mach-O relocation mismatch with Homebrew LLVM on macOS 15),
            # then fall back cleanly to standalone ASan/UBSan mode with Apple/system clang.
            lld_cmd = [cmd[0], "-fuse-ld=lld", *cmd[1:]]
            comp = subprocess.run(lld_cmd, capture_output=True, text=True, timeout=180)
            if comp.returncode != 0:
                fallback_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else cc
                has_libfuzzer = False
                cc = fallback_cc
                cmd = [
                    cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                    "-DJANUS_FUZZ_STANDALONE_MAIN",
                    f"-I{_PKG_DIR}",
                    str(_FUZZ_C),
                    "-o", str(out_bin),
                ]
                comp = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if comp.returncode != 0:
            raise RuntimeError(f"C runtime fuzzer build failed:\n{comp.stderr}")

        if has_libfuzzer:
            run_cmd = [
                str(out_bin),
                str(corpus_dir),
                f"-max_total_time={int(seconds)}",
                "-max_len=256",
                "-print_final_stats=1",
            ]
        else:
            run_cmd = [str(out_bin), str(max(50000, int(seconds) * 15000))]

        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=max(240, int(seconds) + 240))
        dt = round(time.monotonic() - t0, 3)
        combined = (run.stdout or "") + "\n" + (run.stderr or "")

        execs = 0
        m_ex = re.search(r"stat::number_of_executed_units:\s*(\d+)", combined)
        if m_ex:
            execs = int(m_ex.group(1))
        else:
            m_st = re.search(r"STANDALONE_ASAN_UBSAN_OK\s+(\d+)", combined)
            if m_st:
                execs = int(m_st.group(1))

        cov = 0
        m_cov = re.search(r"cov:\s*(\d+)", combined)
        if m_cov:
            cov = int(m_cov.group(1))

        if persist_corpus:
            _PERSISTENT_CORPUS.mkdir(parents=True, exist_ok=True)
            if has_libfuzzer:
                min_dir = td_path / "corpus_min"
                min_dir.mkdir(parents=True, exist_ok=True)
                mrun = subprocess.run(
                    [str(out_bin), "-merge=1", str(min_dir), str(corpus_dir)],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                src_c = min_dir if (mrun.returncode == 0 and any(min_dir.iterdir())) else corpus_dir
            else:
                src_c = corpus_dir
            # Persist up to 52 compact edge-covering seed files into fuzz/corpus_c/
            for old in _PERSISTENT_CORPUS.iterdir():
                if old.is_file():
                    old.unlink()
            kept = 0
            for p in sorted(src_c.iterdir(), key=lambda x: (x.stat().st_size, x.name)):
                if p.is_file() and p.stat().st_size <= 512:
                    shutil.copy2(p, _PERSISTENT_CORPUS / f"seed_{kept:02d}_{p.name[:24]}")
                    kept += 1
                    if kept >= 52:
                        break

        asan_ubsan_clean = (
            run.returncode == 0
            and "ERROR: AddressSanitizer" not in combined
            and "runtime error:" not in combined
            and "SUMMARY: UndefinedBehaviorSanitizer" not in combined
        )
        persistent_seeds = len([p for p in _PERSISTENT_CORPUS.iterdir() if p.is_file()]) if _PERSISTENT_CORPUS.is_dir() else 0
        report = {
            "schema_version": 2,
            "compiler": cc,
            "mode": "libfuzzer+asan+ubsan" if has_libfuzzer else "standalone+asan+ubsan",
            "duration_budget_s": int(seconds),
            "elapsed_s": dt,
            "returncode": run.returncode,
            "executed_units": execs,
            "peak_edge_cov": cov,
            "persistent_corpus_seeds": persistent_seeds,
            "asan_ubsan_findings": 0 if asan_ubsan_clean else 1,
            "passed": bool(asan_ubsan_clean and execs > 0),
            "surfaces": [
                "runtime_eh.h (FDE/callsite/action/CFI/RTTI/VEH)",
                "runtime_signals.h (sigaction/sigaltstack/sigframe/setjmp/longjmp/fibers)",
                "runtime_atomics_llsc.h (atomic fetch_add/CAS/LL-SC 32-64-128)",
                "POSIX VFS path normalization invariants",
                "ELF64/PE32+ relocation & dynamic closure loader (RELATIVE/GLOB_DAT/JUMP_SLOT/COPY/TPOFF64/DIR64)",
                "Stateful POSIX VFS fd/symlink/path-traversal state machine",
                "Mach-O thin/fat header & LC_SEGMENT_64 bounds parser",
                "DWARF .eh_frame CIE/FDE + ULEB128/SLEB128 parser",
                "JNST v2 portable binary capsule framing & bounds parser",
                "WebAssembly 1.0 section, ULEB128, import, and export bounds auditor",
            ],
        }
        if receipt_path is not None:
            receipt_path.parent.mkdir(parents=True, exist_ok=True)
            receipt_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Run JANUS-AOT C Runtime LibFuzzer + ASan/UBSan suite.")
    ap.add_argument("--seconds", type=int, default=20, help="Fuzzing duration in seconds")
    ap.add_argument("--receipt", type=Path, default=None, help="Optional JSON receipt output path")
    ap.add_argument("--persist-corpus", action="store_true", help="Minimize and persist seed corpus into fuzz/corpus_c/")
    args = ap.parse_args()
    rep = run_c_runtime_fuzz(seconds=args.seconds, receipt_path=args.receipt, persist_corpus=args.persist_corpus)
    print(json.dumps(rep, indent=2))
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
