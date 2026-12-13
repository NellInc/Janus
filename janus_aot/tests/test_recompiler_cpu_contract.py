"""Exercise generated code on a host compiler without a guest or physical I/O."""
import subprocess

import capstone as cs
import pytest

from janus_aot import lift_arm32 as a32, lift_arm64 as a64, lift_riscv64 as rv
from janus_aot import lift_x86 as x86, lift_x64 as x64
from janus_aot.runtime_h import RUNTIME_HEADER


def test_generated_cpu_contract(tmp_path):
    parts = ["#define JANUS_NEED_" + arch + "_RUNTIME 1" for arch in
             ("X64", "ARM32", "ARM64", "RISCV64")]
    parts += [RUNTIME_HEADER, x86._X86_SSE_HELPERS, x64._X64_SSE_HELPERS]

    def function(name, cpu, emitted):
        parts.append(f"static void {name}(janus_{cpu}_cpu_t *c) {{")
        parts.extend(emitted[0])
        parts.append("}")

    def instruction(md, cls, code):
        ins = next(md.disasm(bytes.fromhex(code), 0x1000))
        return cls(ins.address, ins.size, bytes(ins.bytes), ins.mnemonic, ins.op_str, ins)

    for cpu, mode in (("x86", cs.CS_MODE_32), ("x64", cs.CS_MODE_64)):
        md = cs.Cs(cs.CS_ARCH_X86, mode)
        md.detail = True
        for op, code in (("divide", "f7f1"), ("signed_div", "f7f9"),
                         ("nearest", "f30f2dc0"), ("truncate", "f30f2cc0")):
            if cpu == "x86":
                ins = instruction(md, x86.DecodedInsn, code)
                emitted = x86._emit_insn_x86(ins, None, set(), False)
            else:
                ins = instruction(md, x64.DecodedX64Insn, code)
                emitted = x64._emit_insn_x64(ins, None, set(), "dispatch")
            function(cpu + op, cpu, emitted)
    for name, code in (("ld", "51e8000f"), ("st", "41e80023"), ("dmb", "bff35f8f")):
        ins = instruction(a32._make_cs_thumb(), a32.DecodedArm32Insn, code)
        function("thumb_" + name, "arm32", a32._emit_insn_arm32(ins, set(), "t"))
    for name, word in (("ld", 0xc85f7c20), ("clear", 0xd5033f5f), ("st", 0xc8037c22),
                       ("msr_fpcr", 0xd51b4402), ("mrs_fpcr", 0xd53b4403),
                       ("msr_fpsr", 0xd51b4422), ("mrs_fpsr", 0xd53b4424)):
        function("a64_" + name, "arm64", a64._emit_arm64_insn(
            a64.DecodedArm64(0, word, name), "t", set(), "dispatch"))
    for name, op in (("ld", "lr.w"), ("st", "sc.w")):
        ins = rv.DecodedRv64(0, 4, 0, op, op, rd=3, rs1=1, rs2=2)
        function("rv_" + name, "rv64", rv._emit_rv64_insn(ins, "t", set(), "dispatch"))
    with pytest.raises(x86.UnsupportedInstructionError):
        a64._emit_arm64_insn(a64.DecodedArm64(0, 0xd5181000, "msr sctlr_el1"), "t", set(), "d")
    with pytest.raises(x86.UnsupportedInstructionError):
        rv._emit_rv64_insn(rv.DecodedRv64(0, 4, 0, "csr", "csrrw"), "t", set(), "d")

    parts.append(r"""
#include <assert.h>
#define CHECK_X86(cpu, BUS) do { \
    BUS bus = {0}; janus_##cpu##_cpu_t a = {0}, b = {0}; \
    a.bus = &bus; a.fp_xmm_lo[0] = 0x3fe00000; b.fp_xmm_lo[0] = 0x40200000; \
    cpu##nearest(&a); cpu##nearest(&b); assert(a.r[0] == 2 && b.r[0] == 2); \
    cpu##truncate(&a); assert(a.r[0] == 1); \
    a.r[0] = 42; a.r[1] = 5; cpu##divide(&a); assert(a.r[0] == 8 && a.r[2] == 2); \
    a.r[2] = 1; a.r[1] = 1; cpu##divide(&a); \
    assert(a.halted && bus.trap_count == 1 && a.r[0] == 8 && a.r[2] == 1); \
    a.halted = 0; a.r[1] = 0; cpu##divide(&a); assert(a.halted && bus.trap_count == 2); \
    a.halted = 0; a.r[2] = 0x80000000; a.r[0] = 0; a.r[1] = 0xffffffff; \
    cpu##signed_div(&a); assert(a.halted && bus.trap_count == 3); \
} while (0)
int main(void) {
    CHECK_X86(x86, janus_bus_t);
    CHECK_X86(x64, janus_x64_bus_t);
    uint8_t buf[16] = {1};
    janus_bus_t bus = {0}; janus_arm32_cpu_t t = {0}; t.bus = &bus;
    janus_bus_map(&bus, 0, 16, buf, 0); t.r[2] = 42;
    thumb_ld(&t); janus_mem_w8(&bus, 1, 1); thumb_st(&t);
    assert(t.r[3] && buf[0] == 1);
    thumb_ld(&t); thumb_dmb(&t); thumb_st(&t); assert(!t.r[3] && buf[0] == 42);
    janus_arm64_bus_t ab = {0}; janus_arm64_cpu_t a = {0}; a.bus = &ab;
    janus_arm64_bus_map(&ab, 0, 16, buf, 0); a.x[2] = 17;
    a64_ld(&a); a64_clear(&a); a64_st(&a); assert(a.x[3] && buf[0] == 42);
    a64_ld(&a); a64_st(&a); assert(!a.x[3] && buf[0] == 17);
    a.x[2] = 0x00400000ull; a64_msr_fpcr(&a); a64_mrs_fpcr(&a); assert(a.x[3] == 0x00400000ull);
    a.x[2] = 0x0000001full; a64_msr_fpsr(&a); a64_mrs_fpsr(&a); assert(a.x[4] == 0x0000001full);
    janus_rv64_bus_t rb = {0}; janus_rv64_cpu_t r = {0}; r.bus = &rb;
    janus_rv64_bus_map(&rb, 0, 16, buf, 0); r.x[2] = 12;
    rv_st(&r); assert(r.x[3] && buf[0] == 17);
    rv_ld(&r); rv_st(&r); assert(!r.x[3] && buf[0] == 12);
}
""")
    exe = tmp_path / "probe"
    subprocess.run(["clang", "-O2", "-x", "c", "-", "-o", str(exe)],
                   input="\n".join(parts), text=True, check=True)
    subprocess.run([str(exe)], check=True)


def test_generated_atomic_rmw(tmp_path):
    parts = ["#define JANUS_NEED_ARM64_RUNTIME 1", "#define JANUS_NEED_RISCV64_RUNTIME 1",
             RUNTIME_HEADER]

    def emit(cpu, name, lines):
        parts.append(f"static void {name}(janus_{cpu}_cpu_t *c) {{")
        parts.extend(lines[0])
        parts.append("}")

    for name, word in (("add64", 0xf8e20023), ("swp8", 0x38228023),
                       ("cas64", 0xc8a37c22), ("min16", 0x78225023)):
        emit("arm64", name, a64._emit_arm64_insn(
            a64.DecodedArm64(0, word, name), "t", set(), "dispatch"))
    for name, word in (("amoadd", 0x0620b1af), ("amomax", 0xa020a1af)):
        emit("rv64", name, rv._emit_rv64_insn(
            rv._decode_rv32word(0, word, name), "t", set(), "dispatch"))

    parts.append(r"""
#include <pthread.h>
#include <assert.h>
enum { N = 30000 };
static void *arm_worker(void *arg) {
    for (int i = 0; i < N; ++i) add64(arg);
    return 0;
}
static void *rv_worker(void *arg) {
    for (int i = 0; i < N; ++i) amoadd(arg);
    return 0;
}
int main(void) {
    uint8_t buf[9] = {0};
    janus_arm64_bus_t ab = {0};
    janus_rv64_bus_t rb = {0};
    janus_arm64_cpu_t a = {.bus=&ab};
    janus_rv64_cpu_t r = {.bus=&rb};
    janus_arm64_bus_map(&ab, 0, 8, buf+1, 0);
    janus_rv64_bus_map(&rb, 0, 8, buf+1, 0);
    rb.shared_monitor = &ab.monitor;
    a.x[2] = r.x[2] = 1;
    pthread_t worker;
    assert(!pthread_create(&worker, 0, arm_worker, &a));
    rv_worker(&r);
    assert(!pthread_join(worker, 0));
    assert(janus_arm64_mem_r64(&ab, 0) == 2*N);
    janus_arm64_mem_w64(&ab, 0, 0xff80);
    janus_rv64_exclusive(&r, 0, 4, 0, 0);
    swp8(&a);
    assert(a.x[3] == 128 && janus_rv64_mem_r64(&rb, 0) == 0xff01);
    assert(janus_rv64_exclusive(&r, 0, 4, 1, 42) == 1);
    min16(&a);
    assert(a.x[3] == 0xff01 && janus_rv64_mem_r16(&rb, 0) == 0xff01);
    a.x[3] = 7;
    cas64(&a);
    assert(a.x[3] == 0xff01 && janus_rv64_mem_r64(&rb, 0) == 0xff01);
    cas64(&a);
    assert(a.x[3] == 0xff01 && janus_rv64_mem_r64(&rb, 0) == 1);
    janus_arm64_mem_w64(&ab, 0, 0x1234567880000000ull);
    amomax(&r);
    assert(r.x[3] == 0xffffffff80000000ull);
    assert(janus_rv64_mem_r64(&rb, 0) == 0x1234567800000001ull);
    for (int i = 0; i < 4; ++i) {
        ab.regions[0].flags = rb.regions[0].flags =
            i == 0 ? JANUS_MEM_MMIO : i == 1 ? JANUS_MEM_RO : 0;
        a.x[1] = r.x[1] = i == 2 ? 1 : i == 3 ? 8 : 0;
        a.halted = r.halted = 0;
        a.x[3] = r.x[3] = 47;
        add64(&a); amoadd(&r);
        assert(a.halted && r.halted && a.x[3] == 47 && r.x[3] == 47);
        assert(ab.trap_count == i+1 && rb.trap_count == i+1);
        assert(buf[1] == 1);
    }
}
""")
    exe = tmp_path / "atomic"
    subprocess.run(["clang", "-pthread", "-O2", "-x", "c", "-", "-o", str(exe)],
                   input="\n".join(parts), text=True, check=True)
    subprocess.run([str(exe)], check=True, timeout=10)
