# Add a New CPU ISA via SLEIGH Audit and Plugin Entry-Points (Pi32v2 Case Study)

JANUS added its 33rd CPU ISA, the Zhuhai JieLi AC791N/AC7911B `Pi32v2` (`EM_PI32V2 = 0xF1`), using an auditable clean-room workflow that you can follow for any niche MCU, DSP, or proprietary SoC.

## 1. Clean-Room Specification Audit

1. Verify permissive licensing on every reference specification (for Pi32v2, `quarkslab/ghidra-jieli` Apache-2.0 SLEIGH definitions and `jvitkauskas/m-bootloader` MIT container notes).
2. Exclude all vendor ROMs, proprietary SDK archives, and incompatible GPL-3.0 blobs via `scripts/forbidden_hashes.json` and `scripts/audit_legal_clearance.py`.

## 2. Implement Decoder, CFG Discovery, and C11 Lifter

- Handle variable-length instructions cleanly (Pi32v2 mixes 16-bit, 32-bit, and 48-bit encodings).
- Track fallthrough predecessors across basic-block boundaries so switch tables (`tbb`/`tbh`) recover every target address statically under `--harden` CFI (`-13`).
- Fail closed on any unassigned opcode (raising an explicit unsupported-opcode error rather than silently emitting a no-op).

## 3. Register as an Out-of-Tree Plugin (`PLUGIN_ABI_VERSION = 1`)

External lifters register via standard Python `importlib.metadata` entry points (`janus_aot.lifters`):

```python
from janus_aot.plugins import discover_plugins

report = discover_plugins()
for name, rec in report.lifters.items():
    print(name, rec.abi_version, rec.key)
print(f"Warnings: {len(report.warnings)}")
```

## 4. Prove Zero Undefined Behavior

Add a canonical probe binary to `tests/test_lifted_ub_matrix.py` and verify the lifted C compiles cleanly with `clang -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all`.
