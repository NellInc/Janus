"""Bitwise tests of the emitted C, including an optional native AArch64 oracle."""
import platform
import shutil
import subprocess

import pytest

from janus_aot import lift_arm64 as arm
from janus_aot.runtime_h import RUNTIME_HEADER


def emitted(native):
    parts = ["#define JANUS_NEED_ARM64_RUNTIME 1", RUNTIME_HEADER,
             "static void lifted(janus_arm64_cpu_t *c, unsigned op) {switch(op) {"]
    asm = []
    for wide, reg in enumerate("sd"):
        for op, name in enumerate(("fmul", "fdiv", "fadd", "fsub", "frintn", "frintp",
                                   "frintm", "frintz", "frinta", "frintx", "frinti")):
            key = wide * 11 + op
            word = (0x1e220820 | op << 12) if op < 4 else (
                0x1e204020 | (8, 9, 10, 11, 12, 14, 15)[op - 4] << 15)
            insn = arm.DecodedArm64(0, word | wide << 22, name)
            parts.append(f"case {key}: {{")
            parts.extend(arm._emit_arm64_insn(insn, "t", set(), "dispatch")[0])
            parts.append("break; }")
            operands = f"{reg}0, {reg}1" + (f", {reg}2" if op < 4 else "")
            asm.append(f'case {key}: NATIVE("{name} {operands}"); break;')
    parts.append("}}")
    if native:
        parts.append(ORACLE.replace("/* instructions */", "\n".join(asm)))
    parts.append(MAIN)
    return "\n".join(parts)


ORACLE = r"""
#define COMPARE_NATIVE 1
/* Save and restore the test thread's FP environment within a single asm block. */
#define NATIVE(ins) __asm__ volatile ( \
    "mrs x9, fpcr\n mrs x10, fpsr\n msr fpcr, %2\n msr fpsr, xzr\n" \
    "fmov d1, %3\n fmov d2, %4\n" ins "\n fmov %0, d0\n mrs %1, fpsr\n" \
    "msr fpcr, x9\n msr fpsr, x10" \
    : "=&r"(out), "=&r"(flags) : "r"(ctrl), "r"(a), "r"(b) \
    : "x9", "x10", "v0", "v1", "v2", "memory")
static uint64_t random_bits(void) {
    static uint64_t state = 0x4f554c49414eull;
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    return state;
}
static int compare(void) {
    static const uint64_t edge[] = {0, 1, 2, 0x000fffffffffffffull, 0x0010000000000000ull,
        0x3fdfffffffffffffull, 0x3fe0000000000000ull, 0x3fe0000000000001ull, 0x3ff0000000000000ull,
        0x3ff8000000000000ull, 0x4004000000000000ull, 0x7fefffffffffffffull, 0x7ff0000000000000ull,
        0x7ff0000000000001ull, 0x7ff8000000001234ull};
    for (unsigned op=0; op<22; ++op) for (unsigned mode=0; mode<16; ++mode) {
        for (unsigned i=0; i<1400; ++i) {
            uint64_t a=random_bits(), b=random_bits(), out=0, flags=0, ctrl=(uint64_t)mode<<22;
            if (i<900) {
                a=edge[i%15]; b=edge[i/15%15];
                if (op<11) {
                    /* Map binary64 special exponent, bias and adjacent values to binary32. */
                    static const uint32_t single[]={0,1,2,0x7fffff,0x800000,0x3effffff,0x3f000000,
                        0x3f000001,0x3f800000,0x3fc00000,0x40200000,0x7f7fffff,0x7f800000,0x7f800001,0x7fc01234};
                    a=single[i%15]; b=single[i/15%15];
                }
                if (i/225&1) a|=1ull<<(op<11?31:63);
                if (i/450) b|=1ull<<(op<11?31:63);
            }
            switch(op) { /* instructions */ }
            janus_arm64_cpu_t c={0};
            c.v_lo[1]=a; c.v_lo[2]=b; c.v_hi[0]=1; c.fpcr=(uint32_t)ctrl; c.fpsr=0x8000000;
            lifted(&c,op);
            if (c.v_lo[0]!=out || c.v_hi[0] || c.fpsr!=(flags|0x8000000)) {
                fprintf(stderr, "op=%u mode=%u a=%llx b=%llx got=%llx:%x expected=%llx:%llx\n",
                        op,mode,(unsigned long long)a,(unsigned long long)b,(unsigned long long)c.v_lo[0],
                        c.fpsr,(unsigned long long)out,(unsigned long long)(flags|0x8000000));
                return 1;
            }
        }
    }
    return 0;
}
"""
MAIN = r"""
#include <assert.h>
int main(void) {
    janus_arm64_cpu_t a={0}, b={0};
    a.fpcr=1u<<22; a.v_lo[1]=0x3e800000; a.v_hi[0]=1;
    b.v_lo[1]=0xbe800000;
    lifted(&a,9); lifted(&b,10);
    assert(a.v_lo[0]==0x3f800000 && !a.v_hi[0] && a.fpsr==16);
    assert(b.v_lo[0]==0x80000000 && !b.fpsr);
    a.v_lo[1]=0x3ff0000000000000ull; a.v_lo[2]=0;
    lifted(&a,12); assert(a.v_lo[0]==0x7ff0000000000000ull && a.fpsr==18);
    a.v_lo[1]=0; lifted(&a,12);
    assert(a.v_lo[0]==0x7ff8000000000000ull && a.fpsr==19);
    b.v_lo[1]=0x3f800000; b.v_lo[2]=0x33800000; lifted(&b,2);
    assert(b.v_lo[0]==0x3f800000 && b.fpsr==16);
    b.fpcr=1u<<22; lifted(&b,2); assert(b.v_lo[0]==0x3f800001);
    b.v_lo[1]=0x7f7fffff; b.v_lo[2]=0x40000000; lifted(&b,0);
    assert(b.v_lo[0]==0x7f800000 && b.fpsr==20);
    b.v_lo[1]=1; lifted(&b,1); assert(b.v_lo[0]==1 && b.fpsr==28);
#ifdef COMPARE_NATIVE
    return compare();
#else
    return 0;
#endif
}
"""


@pytest.mark.fast
def test_arm64_scalar_fp(tmp_path):
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("a C compiler is required")
    source = tmp_path / "fp.c"
    exe = tmp_path / "fp.exe"
    native = platform.machine().lower() in ("aarch64", "arm64") and platform.system() != "Windows"
    source.write_text("#include <stdio.h>\n" + emitted(native))
    subprocess.run([cc, "-std=c11", "-O1", str(source), "-o", str(exe)], check=True, timeout=120)
    subprocess.run([str(exe)], check=True, timeout=60)
