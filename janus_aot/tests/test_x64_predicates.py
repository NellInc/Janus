"""Execute Capstone predicate aliases and the explicit immediate form of SSE compares."""

import shutil
import struct
import subprocess

import pytest
from janus_aot import lift_x64 as x


def emit(raw):
    (i,) = x._make_cs64().disasm(raw, 0)
    decoded = x.DecodedX64Insn(0, i.size, raw, i.mnemonic, i.op_str, i)
    lines, terminal = x._emit_insn_x64(decoded, None, set(), "unused")
    assert not terminal
    return "\n".join(lines)


@pytest.mark.fast
def test_string_vs_scalar():
    assert "X64_RSI" in emit(b"\xa7")
    assert "X64_RSI" in emit(b"\xf3\xa7")
    # High bits in imm8 do not select a string operation.
    assert "janus_x64_xmm_lo" in emit(bytes.fromhex("f2 0f c2 e3 f0"))
    assert "janus_x64_mem_r32" in emit(bytes.fromhex("f3 0f c2 20 00"))


@pytest.mark.fast
def test_predicates(tmp_path):
    code = [
        "#define JANUS_NEED_X64_RUNTIME 1",
        x.RUNTIME_HEADER,
        x._X64_SSE_HELPERS,
        "int main(void) { janus_x64_cpu_t cpu={0}, *c=&cpu;",
    ]
    for prefix, fmt, packed in (
        ("f3", "f", False),
        ("f2", "d", False),
        ("", "f", True),
        ("66", "d", True),
    ):
        width = struct.calcsize(fmt) * 8
        mask = (1 << width) - 1
        for imm in (*range(8), 0xF0):
            statement = emit(bytes.fromhex(prefix + " 0f c2 e3") + bytes([imm]))
            for a, b in [(0.0, -0.0), (-1.0, 2.0), (2.0, 1.0), (float("nan"), 1.0)]:

                def bits(n, fmt=fmt):
                    return int.from_bytes(struct.pack("<" + fmt, n), "little")

                pred = (
                    a == b,
                    a < b,
                    a <= b,
                    a != a or b != b,
                    a != b,
                    not a < b,
                    not a <= b,
                    a == a and b == b,
                )[imm & 7]
                original = (0 if packed else 0x1234567800000000 & ~mask) | bits(a)
                expected = (original & ~mask) | (mask if pred else 0)
                if packed:
                    # The second qword compares equal; its lanes must both be overwritten.
                    hi = (2**64 - 1) if imm & 7 in (0, 2, 5, 7) else 0
                    if width == 32:
                        expected = (hi & ~mask) | (expected & mask)
                else:
                    hi = 123
                code += [
                    f"c->fp_xmm_lo[4]={original}ull; c->fp_xmm_lo[3]={bits(b)}ull;",
                    "c->fp_xmm_hi[4]=c->fp_xmm_hi[3]=123;",
                    statement,
                    f"if(c->fp_xmm_lo[4]!={expected}ull || c->fp_xmm_hi[4]!={hi}ull) return 1;",
                ]
    code.append("return 0; }")
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler required")
    source, exe = tmp_path / "cmp.c", tmp_path / "cmp.exe"
    source.write_text("\n".join(code))
    subprocess.run(
        [cc, "-std=c11", str(source), "-o", str(exe)], check=True, timeout=90
    )
    subprocess.run([str(exe)], check=True, timeout=30)
