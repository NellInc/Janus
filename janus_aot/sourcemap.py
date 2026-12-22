"""JANUS-AOT Sprint 89: DWARF `#line` Preservation and Source Map v3 Emitter (T053).

Implements `--emit-line-maps`:
  1. Emits `<module>.guest.asm` (one decoded instruction per line:
     `0x004012a0: 48 89 e5  mov rbp, rsp`).
  2. Injects `#line <line_no> "<module>.guest.asm"` immediately prior to each
     lifted instruction's C statements so native `clang -g` produces standard
     DWARF `.debug_line` mappings resolving GDB/LLDB/ASan/UBSan traces back to
     exact guest virtual addresses.
  3. Emits standard Source Map v3 (`<module>.wasm.map`, RFC/ECMA-426 VLQ mappings)
     linking generated C/WASM offsets back to `<module>.guest.asm` lines for the
     JANUS Browser Stage Debugger and 3-Pane Binary Inspector.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Dict, List, Optional, Sequence, Tuple

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def encode_vlq(value: int) -> str:
    """Encode a signed integer as Base64-VLQ per Source Map v3 / ECMA-426."""
    vlq = ((-value) << 1) | 1 if value < 0 else (value << 1)
    out: List[str] = []
    while True:
        digit = vlq & 0x1F
        vlq >>= 5
        if vlq > 0:
            digit |= 0x20
        out.append(_B64[digit])
        if vlq == 0:
            break
    return "".join(out)


def decode_vlq(text: str) -> List[int]:
    """Decode a Base64-VLQ segment back into signed integers."""
    vals: List[int] = []
    idx = 0
    n = len(text)
    while idx < n:
        result = 0
        shift = 0
        while True:
            ch = text[idx]
            idx += 1
            digit = _B64.index(ch)
            cont = digit & 0x20
            result += (digit & 0x1F) << shift
            shift += 5
            if not cont:
                break
        neg = (result & 1) == 1
        mag = result >> 1
        vals.append(-mag if neg else mag)
    return vals


@dataclass(frozen=True)
class GuestInsnLine:
    va: int
    raw_bytes: bytes
    mnemonic: str
    c_stmts: Tuple[str, ...]


@dataclass(frozen=True)
class LineMapBundle:
    guest_asm_filename: str
    guest_asm_text: str
    annotated_c_source: str
    sourcemap_v3: Dict[str, object]
    va_to_asm_line: Dict[int, int]
    c_line_to_va: Dict[int, int]

    @property
    def sourcemap_json(self) -> str:
        return json.dumps(self.sourcemap_v3, indent=2) + "\n"


def emit_line_maps(
    module_name: str,
    instructions: Sequence[GuestInsnLine],
    *,
    c_prologue: str = "",
    c_epilogue: str = "",
    generated_file: Optional[str] = None,
) -> LineMapBundle:
    """Emit `<module>.guest.asm`, `#line`-annotated C, and Source Map v3 JSON."""
    asm_filename = f"{module_name}.guest.asm"
    gen_file = generated_file or f"{module_name}.wasm"

    asm_lines: List[str] = []
    va_to_asm_line: Dict[int, int] = {}
    for idx, ins in enumerate(instructions, start=1):
        hex_b = " ".join(f"{b:02x}" for b in ins.raw_bytes)
        asm_lines.append(f"0x{ins.va:08x}: {hex_b:<24s}  {ins.mnemonic}")
        va_to_asm_line[ins.va] = idx
    guest_asm_text = "\n".join(asm_lines) + ("\n" if asm_lines else "")

    c_lines: List[str] = []
    c_line_to_va: Dict[int, int] = {}
    # Source Map v3 maps generated line (0-based) -> (source_idx=0, orig_line 0-based, orig_col=0)
    gen_line_to_asm0: Dict[int, int] = {}

    if c_prologue:
        for ln in c_prologue.rstrip("\n").splitlines():
            c_lines.append(ln)

    for ins in instructions:
        asm_no = va_to_asm_line[ins.va]
        c_lines.append(f'#line {asm_no} "{asm_filename}"')
        for stmt in ins.c_stmts:
            c_lines.append(stmt)
            cur_1based = len(c_lines)
            c_line_to_va[cur_1based] = ins.va
            gen_line_to_asm0[cur_1based - 1] = asm_no - 1

    if c_epilogue:
        for ln in c_epilogue.rstrip("\n").splitlines():
            c_lines.append(ln)

    annotated_c = "\n".join(c_lines) + "\n"

    # Build Source Map v3 VLQ `mappings` string across all generated lines
    prev_src = 0
    prev_orig_line = 0
    prev_orig_col = 0
    mapping_rows: List[str] = []
    for gen_idx in range(len(c_lines)):
        if gen_idx in gen_line_to_asm0:
            orig_line = gen_line_to_asm0[gen_idx]
            seg = (
                encode_vlq(0)  # gen_col = 0
                + encode_vlq(0 - prev_src)
                + encode_vlq(orig_line - prev_orig_line)
                + encode_vlq(0 - prev_orig_col)
            )
            prev_src = 0
            prev_orig_line = orig_line
            prev_orig_col = 0
            mapping_rows.append(seg)
        else:
            mapping_rows.append("")

    smap: Dict[str, object] = {
        "version": 3,
        "file": gen_file,
        "sourceRoot": "",
        "sources": [asm_filename],
        "sourcesContent": [guest_asm_text],
        "names": [],
        "mappings": ";".join(mapping_rows),
    }

    return LineMapBundle(
        guest_asm_filename=asm_filename,
        guest_asm_text=guest_asm_text,
        annotated_c_source=annotated_c,
        sourcemap_v3=smap,
        va_to_asm_line=va_to_asm_line,
        c_line_to_va=c_line_to_va,
    )


def write_line_map_bundle(bundle: LineMapBundle, out_dir: Path, module_name: str) -> Tuple[Path, Path, Path]:
    """Persist `<module>.guest.asm`, `<module>.lifted.c`, and `<module>.wasm.map`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    asm_p = out_dir / bundle.guest_asm_filename
    c_p = out_dir / f"{module_name}.lifted.c"
    map_p = out_dir / f"{module_name}.wasm.map"
    asm_p.write_text(bundle.guest_asm_text, encoding="utf-8")
    c_p.write_text(bundle.annotated_c_source, encoding="utf-8")
    map_p.write_text(json.dumps(bundle.sourcemap_v3, indent=2) + "\n", encoding="utf-8")
    return asm_p, c_p, map_p


def resolve_sourcemap_line(smap: Dict[str, object], generated_line_1based: int) -> Tuple[str, int] | None:
    """Resolve a 1-based generated line number back to `(source_file, 1-based guest_asm_line)`."""
    mappings = str(smap.get("mappings", ""))
    sources = list(smap.get("sources", []))  # type: ignore[arg-type]
    rows = mappings.split(";")
    src_idx = 0
    orig_line = 0
    target_row = generated_line_1based - 1
    for r_i, row in enumerate(rows):
        if row:
            for seg in row.split(","):
                vals = decode_vlq(seg)
                if len(vals) >= 4:
                    src_idx += vals[1]
                    orig_line += vals[2]
                    if r_i == target_row and 0 <= src_idx < len(sources):
                        return str(sources[src_idx]), orig_line + 1
    return None


_COMMENT_VA_RE = re.compile(
    r"(?:/\*|//)\s*(?:0x|\$)?([0-9a-fA-F]{4,16})(?:\s*\([0-7]+\)|\[\d+\])?\s*:\s*(.*?)(?:\*/|$)"
)
_CASE_VA_RE = re.compile(
    r"\b(?:case|bb_)\s*0x([0-9a-fA-F]{1,16})(?:ULL|UL|U)?\s*[:\s]?"
)


def build_sourcemap_for_c(
    c_source: str,
    *,
    stem: str = "module",
    arch: str = "",
    generated_file: Optional[str] = None,
) -> LineMapBundle:
    """Build a Source Map v3 bundle directly from lifted C containing VA comments/labels."""
    asm_filename = f"{stem}.guest.asm"
    gen_file = generated_file or f"{stem}.wasm"
    src_lines = c_source.splitlines()

    asm_lines: List[str] = []
    va_to_asm_line: Dict[int, int] = {}
    c_line_to_va: Dict[int, int] = {}
    gen_line_to_asm0: Dict[int, int] = {}

    cur_va: Optional[int] = None
    cur_asm0: Optional[int] = None

    for idx, line in enumerate(src_lines):
        m = _COMMENT_VA_RE.search(line)
        found_va: Optional[int] = None
        mnemonic = ""
        if m:
            found_va = int(m.group(1), 16)
            mnemonic = m.group(2).strip()
        else:
            mc = _CASE_VA_RE.search(line)
            if mc:
                found_va = int(mc.group(1), 16)
                mnemonic = f"block_0x{found_va:x}"

        if found_va is not None:
            if found_va not in va_to_asm_line:
                asm_no = len(asm_lines) + 1
                va_to_asm_line[found_va] = asm_no
                prefix = f"[{arch}] " if arch else ""
                asm_lines.append(f"0x{found_va:08x}: {prefix}{mnemonic}".rstrip())
            cur_va = found_va
            cur_asm0 = va_to_asm_line[found_va] - 1

        if cur_va is not None and cur_asm0 is not None:
            c_line_to_va[idx + 1] = cur_va
            gen_line_to_asm0[idx] = cur_asm0

    guest_asm_text = "\n".join(asm_lines) + ("\n" if asm_lines else "")

    prev_src = 0
    prev_orig_line = 0
    prev_orig_col = 0
    mapping_rows: List[str] = []
    for gen_idx in range(len(src_lines)):
        if gen_idx in gen_line_to_asm0:
            orig_line = gen_line_to_asm0[gen_idx]
            seg = (
                encode_vlq(0)
                + encode_vlq(0 - prev_src)
                + encode_vlq(orig_line - prev_orig_line)
                + encode_vlq(0 - prev_orig_col)
            )
            prev_src = 0
            prev_orig_line = orig_line
            prev_orig_col = 0
            mapping_rows.append(seg)
        else:
            mapping_rows.append("")

    smap: Dict[str, object] = {
        "version": 3,
        "file": gen_file,
        "sourceRoot": "",
        "sources": [asm_filename],
        "sourcesContent": [guest_asm_text],
        "names": [],
        "mappings": ";".join(mapping_rows),
    }

    return LineMapBundle(
        guest_asm_filename=asm_filename,
        guest_asm_text=guest_asm_text,
        annotated_c_source=c_source,
        sourcemap_v3=smap,
        va_to_asm_line=va_to_asm_line,
        c_line_to_va=c_line_to_va,
    )


__all__ = [
    "GuestInsnLine",
    "LineMapBundle",
    "build_sourcemap_for_c",
    "decode_vlq",
    "emit_line_maps",
    "encode_vlq",
    "resolve_sourcemap_line",
    "write_line_map_bundle",
]
