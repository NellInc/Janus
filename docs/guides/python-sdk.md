# Python SDK Reference (`janus_aot` v1.5.0)

`janus_aot` exposes a clean programmatic Python API for parsing binaries across 56 format families, lifting across 33 CPU ISAs, applying universal `--harden` containment, running Pass (e)/(f)/(g) optimizations, compiling zero-import or WASI WebAssembly (via Clang or the zero-toolchain Direct-WASM backend), and running differential lockstep verification.

## 1. Parse, Lift, Harden, and Optimize in Memory

```python
import hashlib
from janus_aot import __version__
from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from janus_aot.universal_converter import lift_any_driver
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
from janus_aot.opt_passes import devirtualize_indirect_dispatch_c

# Minimal x86-64 function: mov eax, 42; ret
raw_x64 = bytes([0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
base_va = 0x00401000
drv = LoadedDriver(
    name="answer42",
    source_path="answer42.bin",
    sha256=hashlib.sha256(raw_x64).hexdigest(),
    raw_size=len(raw_x64),
    fmt="RAW",
    arch="x86_64",
    image_base=base_va,
    entry_va=base_va,
    image=bytearray(raw_x64),
    sections=[
        SectionInfo(
            name=".text",
            vaddr=base_va,
            vsize=len(raw_x64),
            raw_size=len(raw_x64),
            characteristics=IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        )
    ],
)

lifted = lift_any_driver(drv, prefix="ans42", strict=True)
hardened = harden_lifted_c(lifted)
opt_c, stats = devirtualize_indirect_dispatch_c(hardened.lift.c_source)

assert lifted.insn_count == 2
assert len(hardened.applied_guards) >= 4
assert "ans42_dispatch" in opt_c
print(f"JANUS-AOT {__version__}: lifted {lifted.insn_count} insns, {len(opt_c)} B hardened C")
```

## 2. Zero-Toolchain Direct-WASM Compilation (No Clang/LLVM Required)

The pure-Python `direct-wasm` backend compiles lifted binaries directly to zero-import WebAssembly 1.0 binaries with `--harden` traps intact and zero external toolchain dependencies:

```python
from pathlib import Path
import tempfile
from janus_aot.recomp_wasm import recomp_binary_to_wasm

with tempfile.TemporaryDirectory() as td:
    out_wasm = Path(td) / "pdp11_direct.wasm"
    out_html = Path(td) / "pdp11_player.html"
    report = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        out_wasm,
        backend="direct-wasm",
        harden=True,
        strict=True,
        emit_html=out_html,
        verify_node=False,
    )
    assert report["passed"] is True
    assert report["backend"] == "direct-wasm"
    assert report["import_count"] == 0
    assert out_wasm.read_bytes()[:4] == b"\x00asm"
    assert out_html.is_file()
```

## 3. CLI Quick Reference

```bash
# Zero-toolchain Direct-WASM build + standalone HTML5 player
janus-aot recomp-wasm unix_v7_pdp11_aout --out pdp11.wasm --backend direct-wasm --harden --emit-html pdp11.html --verify

# Full Clang wasm32 build with SIMD128, SourceMap v3, and WASI Preview 2 WIT
janus-aot recomp-wasm app.elf --out app.wasm --target wasip2 --harden --wasm-size-opt --wasm-simd128 --emit-sourcemap --verify
```
