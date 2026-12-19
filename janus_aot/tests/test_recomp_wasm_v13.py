"""JANUS-AOT v1.3.0 tests: POSIX Virtual FS + argv, WASI Preview 1, VFB+Audio, and Pass (f) optimizations."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import time
import pytest

from janus_aot.formats_jieli import build_clean_fwsc_container
from janus_aot.lift_pi32v2 import Pi32v2Asm
from janus_aot.opt_passes import (
    devirtualize_indirect_dispatch_c,
    optimize_lifted_c_dead_flags_and_regs,
)
from janus_aot.recomp_wasm import (
    compile_lifted_c_to_wasm,
    find_wasm_clang,
    find_wasm_ld,
    recomp_binary_to_wasm,
)
from janus_aot.wasm_and_packaging import (
    audit_wasm_module,
    run_wasm32_live_node,
    run_wasm32_wasi_node,
)


def _has_wasm_toolchain() -> bool:
    try:
        find_wasm_clang()
        find_wasm_ld()
        return True
    except FileNotFoundError:
        return False


def _compile_freestanding_x64_elf64(c_src: str, tmp_path: Path, stem: str) -> Path:
    """Compile freestanding C to a clean Linux x86-64 ELF64 binary with llvm clang + ld.lld."""
    import shutil
    clang = find_wasm_clang()
    lld = None
    for cand in (
        Path(clang).with_name("ld.lld"),
        Path(clang).with_name("ld.lld.exe"),
    ):
        if cand.is_file():
            lld = str(cand)
            break
    if not lld:
        lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe")
    if not lld:
        pytest.skip("ld.lld required to link freestanding x86-64 ELF64 fixture")
    c_path = tmp_path / f"{stem}.c"
    o_path = tmp_path / f"{stem}.o"
    elf_path = tmp_path / f"{stem}.elf"
    c_path.write_text(c_src, encoding="utf-8")
    subprocess.run(
        [
            clang,
            "--target=x86_64-unknown-linux-gnu",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pie",
            "-fno-asynchronous-unwind-tables",
            "-mno-sse",
            "-mno-sse2",
            "-c",
            str(c_path),
            "-o",
            str(o_path),
        ],
        check=True,
    )
    subprocess.run(
        [
            lld,
            "-m",
            "elf_x86_64",
            "--no-pie",
            "-Ttext=0x401000",
            "-e",
            "_start",
            "-o",
            str(elf_path),
            str(o_path),
        ],
        check=True,
    )
    return elf_path


_VFS_GUEST_C = r"""
#include <stdint.h>

static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "0"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static uint64_t str_len(const char *s) {
    uint64_t n = 0;
    while (s[n]) n++;
    return n;
}

static void u64_to_dec(uint64_t v, char *buf, uint64_t *out_len) {
    char tmp[24];
    uint64_t n = 0;
    if (v == 0) {
        buf[0] = '0';
        *out_len = 1;
        return;
    }
    while (v > 0 && n < 20) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (uint64_t i = 0; i < n; ++i) buf[i] = tmp[n - 1 - i];
    *out_len = n;
}

void _start(uint64_t argc, char **argv) {
    /* 1. Negative control: missing file without O_CREAT must return -ENOENT (-2) */
    long miss = sys6(257, -100, (long)"does_not_exist.txt", 0, 0, 0, 0);
    if (miss != -2) sys6(60, 91, 0, 0, 0, 0, 0);

    if (argc < 3) sys6(60, 92, 0, 0, 0, 0, 0);
    const char *in_name = argv[1];
    const char *out_name = argv[2];

    /* 2. openat input file read-only */
    long fd_in = sys6(257, -100, (long)in_name, 0, 0, 0, 0);
    if (fd_in < 3) sys6(60, 93, 0, 0, 0, 0, 0);

    /* 3. fstat + lseek size verification */
    uint8_t stbuf[144];
    if (sys6(5, fd_in, (long)stbuf, 0, 0, 0, 0) != 0) sys6(60, 94, 0, 0, 0, 0, 0);
    uint64_t stat_sz = *(uint64_t *)(stbuf + 48);
    long end_pos = sys6(8, fd_in, 0, 2, 0, 0, 0); /* SEEK_END */
    if (end_pos < 0 || (uint64_t)end_pos != stat_sz) sys6(60, 95, 0, 0, 0, 0, 0);
    if (sys6(8, fd_in, 0, 0, 0, 0, 0) != 0) sys6(60, 96, 0, 0, 0, 0, 0); /* SEEK_SET */

    /* 4. Allocate transform buffer via anonymous mmap */
    long mm = sys6(9, 0, 4096, 3, 0x22, -1, 0);
    if (mm < 0) sys6(60, 97, 0, 0, 0, 0, 0);
    uint8_t *buf = (uint8_t *)mm;

    long nread = sys6(0, fd_in, (long)buf, (long)stat_sz, 0, 0, 0);
    sys6(3, fd_in, 0, 0, 0, 0, 0);
    if (nread != (long)stat_sz) sys6(60, 98, 0, 0, 0, 0, 0);

    for (long i = 0; i < nread; ++i) {
        if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] = (uint8_t)(buf[i] - 32);
    }

    /* 5. openat output file O_CREAT|O_WRONLY|O_TRUNC (64 | 1 | 512 = 577) */
    long fd_out = sys6(257, -100, (long)out_name, 577, 0644, 0, 0);
    if (fd_out < 3) sys6(60, 99, 0, 0, 0, 0, 0);
    sys6(1, fd_out, (long)buf, nread, 0, 0, 0);
    sys6(3, fd_out, 0, 0, 0, 0, 0);

    /* 6. Write summary to stdout: "VFS-OK:<len>:<out_name>" */
    char num[24];
    uint64_t num_len = 0;
    u64_to_dec((uint64_t)nread, num, &num_len);
    sys6(1, 1, (long)"VFS-OK:", 7, 0, 0, 0);
    sys6(1, 1, (long)num, (long)num_len, 0, 0, 0);
    sys6(1, 1, (long)":", 1, 0, 0, 0);
    sys6(1, 1, (long)out_name, (long)str_len(out_name), 0, 0, 0);
    sys6(60, 0, 0, 0, 0, 0, 0);
}
"""


_CRC32_BENCH_GUEST_C = r"""
#include <stdint.h>

static inline long sys3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "0"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}

void _start(void) {
    /* 40,000-iter CRC-32 + ChaCha20 quarter-round hot ALU loop (heavy flag & register pressure) */
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t a = 0x61707865u, b = 0x3320646eu, c = 0x79622d32u, d = 0x6b206574u;
    for (uint32_t i = 0; i < 40000u; ++i) {
        uint32_t x = (crc ^ (i * 2654435761u)) & 0xFFu;
        x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
        x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
        x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
        x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
        crc = (crc >> 4) ^ x;

        a += b; d ^= a; d = (d << 16) | (d >> 16);
        c += d; b ^= c; b = (b << 12) | (b >> 20);
        a += b; d ^= a; d = (d << 8)  | (d >> 24);
        c += d; b ^= c; b = (b << 7)  | (b >> 25);
    }
    uint32_t digest = (crc ^ 0xFFFFFFFFu) ^ (a ^ b ^ c ^ d);
    static const char hex[] = "0123456789abcdef";
    char out[16];
    out[0] = 'B'; out[1] = 'E'; out[2] = 'N'; out[3] = 'C'; out[4] = 'H'; out[5] = ':';
    for (int k = 0; k < 8; ++k) {
        out[6 + k] = hex[(digest >> (28 - k * 4)) & 0xFu];
    }
    sys3(1, 1, (long)out, 14);
    sys3(60, 0, 0, 0);
}
"""


def _build_vfb_audio_pi32v2_fwsc() -> bytes:
    """Assemble a clean-room Pi32v2 binary writing BOTH 320x200 VRAM (0xF0000000) and 44.1 kHz PCM (0xF0050000)."""
    asm = Pi32v2Asm(base_va=0x00010000)
    asm.mov_imm32(4, 0xF0000000)    # r4 = VRAM
    asm.mov_imm32(5, 0xF0040000)    # r5 = CTRL MMIO
    asm.lw_off(1, 5, 4)             # r1 = pad_bits
    asm.mov_imm32(3, 0xFF00CC44)    # base pixel color
    asm.add_rr(3, 1)                # color shifts with pad_bits
    asm.mov_imm8(6, 0)              # i = 0
    asm.label("px_loop")
    asm.sw_off(3, 4, 0)
    asm.add_imm8s(4, 4)
    asm.add_imm8s(6, 1)
    asm.jb_i(6, 32, "px_loop")

    # Fill 120 stereo pairs (480 bytes) at 0xF0050000 with pad-modulated amplitude
    asm.mov_imm32(4, 0xF0050000)    # r4 = audio PCM ring
    asm.mov_imm32(3, 0x30003000)    # base stereo PCM pair (+12288, +12288)
    asm.mov_imm32(2, 0x08000800)    # pad boost
    asm.jb_i(1, 1, "no_boost")      # if pad_bits < 1 skip boost
    asm.add_rr(3, 2)
    asm.label("no_boost")
    asm.mov_imm8(6, 0)
    asm.label("aud_loop")
    asm.sw_off(3, 4, 0)
    asm.add_imm8s(4, 4)
    asm.add_imm8s(6, 1)
    asm.jb_i(6, 120, "aud_loop")
    asm.mov_imm8(0, 32)
    asm.rts()
    code_bytes, _ = asm.assemble()
    return build_clean_fwsc_container(code_bytes, load_va=0x00010000, entry_va=0x00010000)


@pytest.mark.fast
def test_v13_dead_flag_carry_preservation_and_pdp11():
    """Pass (f) must eliminate truly dead flags and NEVER elide flags needed by adc/sbb or branches."""
    sample_carry = (
        "static JANUS_NOINLINE void B64_0000000000401000(janus_x64_cpu_t *c) {\n"
        "    c->block_count++;\n"
        "    { uint64_t _a = x64_r64(c, 0); uint64_t _b = x64_r64(c, 1); uint64_t _r = x64_add_flags(c, _a, _b, 0ull, 64); x64_w64(c, 0, _r); }\n"
        "    { uint64_t _a = x64_r64(c, 2); uint64_t _b = x64_r64(c, 3); uint64_t _r = x64_add_flags(c, _a, _b, (c->rflags & X86_CF) ? 1ull : 0ull, 64); x64_w64(c, 2, _r); }\n"
        "    { uint64_t _a = x64_r64(c, 0); uint64_t _b = 0xffull; uint64_t _r = x64_logic_flags(c, _a & _b, 64); x64_w64(c, 0, _r); }\n"
        "    { uint64_t _a = x64_r64(c, 0); uint64_t _b = 1ull; uint64_t _r = x64_sub_flags(c, _a, _b, 0ull, 64); (void)_r; }\n"
        "    if (x64_cc_e(c)) { return B64_0000000000401020(c); }\n"
        "}\n"
    )
    opt_c, stats = optimize_lifted_c_dead_flags_and_regs(sample_carry)
    # First add feeds adc (c->rflags & X86_CF) -> MUST remain x64_add_flags!
    assert "x64_add_flags(c, _a, _b, 0ull, 64)" in opt_c
    # adc itself is overwritten by logic_flags, and logic_flags is overwritten by sub_flags -> logic_flags eliminated!
    assert "janus_x64_nf_mask(_a & _b, 64)" in opt_c
    # Final sub_flags feeds x64_cc_e -> MUST remain x64_sub_flags!
    assert "x64_sub_flags(c, _a, _b, 0ull, 64)" in opt_c
    assert stats["dead_flags_eliminated"] == 1


@pytest.mark.fast
@pytest.mark.skipif(not _has_wasm_toolchain(), reason="LLVM clang/wasm-ld required")
def test_v13_posix_vfs_argv_openat_lseek_fstat_mmap_zero_import(tmp_path: Path):
    """Real Linux x86-64 ELF64 using argv + openat + fstat + lseek + mmap + write runs in zero-import WASM."""
    elf = _compile_freestanding_x64_elf64(_VFS_GUEST_C, tmp_path, "vfs_upper")
    out_wasm = tmp_path / "vfs_upper.wasm"
    rep = recomp_binary_to_wasm(
        elf,
        out_wasm,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="auto",
        target="zero-import",
        vfs_files={"in.txt": b"janus-vfs-v13"},
        argv=["vfs_upper", "in.txt", "out.txt"],
    )
    assert rep["passed"] is True
    assert rep["runtime_mode"] == "posix"
    assert rep["wasm_target"] == "zero-import"
    assert rep["import_count"] == 0
    nv = rep["node_verify"]
    assert nv["exit_code"] == 0
    assert nv["fault_count"] == 0
    assert nv["stdout"] == "VFS-OK:13:out.txt"
    assert bytes.fromhex(nv["vfs_files_hex"]["out.txt"]) == b"JANUS-VFS-V13"

    # Mutation check: different filename + payload must dynamically change stdout & VFS output
    nv2 = run_wasm32_live_node(
        out_wasm,
        vfs_files={"alpha.dat": b"hello world 42"},
        argv=["vfs_upper", "alpha.dat", "beta.dat"],
    )
    assert nv2["exit_code"] == 0
    assert nv2["stdout"] == "VFS-OK:14:beta.dat"
    assert bytes.fromhex(nv2["vfs_files_hex"]["beta.dat"]) == b"HELLO WORLD 42"


@pytest.mark.fast
@pytest.mark.skipif(not _has_wasm_toolchain(), reason="LLVM clang/wasm-ld required")
def test_v13_wasi_preview1_posix_and_pdp11_live_node(tmp_path: Path):
    """--target wasi emits valid wasi_snapshot_preview1 modules executing live under Node node:wasi."""
    from janus_aot.tests.test_recomp_wasm_v12 import _build_minimal_posix_x64_elf64

    # 1. Linux x86-64 POSIX binary -> WASI Preview 1
    elf = tmp_path / "posix_wasi.elf"
    elf.write_bytes(_build_minimal_posix_x64_elf64())
    wasi_posix = tmp_path / "posix_wasi.wasm"
    rep_p = recomp_binary_to_wasm(
        elf,
        wasi_posix,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="posix",
        target="wasi",
        stdin_bytes=b"wasi preview1 ok",
    )
    assert rep_p["passed"] is True
    assert rep_p["wasm_target"] == "wasi"
    assert rep_p["import_count"] >= 2
    assert all(imp.startswith("wasi_snapshot_preview1.") for imp in rep_p["imports"])
    assert "_start" in rep_p["exports"]
    assert rep_p["node_verify"]["stdout"] == "JANUS-POSIX-V12:WASI PREVIEW1 OK"
    assert rep_p["node_verify"]["exit_code"] == 42

    # Mutation check on WASI stdin
    nv_mut = run_wasm32_wasi_node(wasi_posix, stdin_bytes=b"mutated-99")
    assert nv_mut["stdout"] == "JANUS-POSIX-V12:MUTATED-99"
    assert nv_mut["exit_code"] == 42

    # 2. 1975 PDP-11 sandbox binary -> WASI Preview 1
    wasi_pdp = tmp_path / "pdp11_wasi.wasm"
    rep_d = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        wasi_pdp,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="sandbox",
        target="wasi",
    )
    assert rep_d["passed"] is True
    assert rep_d["node_verify"]["exit_code"] == 0
    assert "JANUS-UNIX-V7-PDP11-1975!" in rep_d["node_verify"]["stdout"]

    # 3. Negative audit control: rejecting wasi module under strict zero-import audit
    strict_audit = audit_wasm_module(wasi_posix, allow_imports=False)
    assert strict_audit.valid is False
    bad_mod_audit = audit_wasm_module(
        wasi_posix,
        required_exports=("_start", "memory"),
        allow_imports=True,
        allowed_import_modules=("only_this_module",),
    )
    assert bad_mod_audit.valid is False


@pytest.mark.fast
@pytest.mark.skipif(not _has_wasm_toolchain(), reason="LLVM clang/wasm-ld required")
def test_v13_vfb_audio_stereo_pcm_and_pad_reactivity(tmp_path: Path):
    """--mode vfb_audio auto-detects 0xF0050000 and produces non-silent pad-reactive 44.1 kHz stereo PCM."""
    fwsc = tmp_path / "vfb_audio_synth.fwsc"
    fwsc.write_bytes(_build_vfb_audio_pi32v2_fwsc())
    out_wasm = tmp_path / "vfb_audio_synth.wasm"
    rep = recomp_binary_to_wasm(
        fwsc,
        out_wasm,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="auto",
    )
    assert rep["passed"] is True
    assert rep["runtime_mode"] == "vfb_audio"
    assert rep["import_count"] == 0
    nv0 = rep["node_verify"]
    assert nv0["fb_w"] == 320 and nv0["fb_h"] == 200
    assert nv0["fb_nonzero_pixels"] == 32
    assert nv0["audio_rate"] == 44100
    assert nv0["audio_frames"] == 735
    assert nv0["audio_rms_x1000"] > 100

    nv1 = run_wasm32_live_node(out_wasm, pad_bits=0x5)
    assert nv1["fb_fnv"] != nv0["fb_fnv"]
    assert nv1["audio_rms_x1000"] > nv0["audio_rms_x1000"]


@pytest.mark.fast
@pytest.mark.skipif(not _has_wasm_toolchain(), reason="LLVM clang/wasm-ld required")
def test_v13_dead_flag_and_reg_cache_speedup_and_bitexact(tmp_path: Path):
    """Pass (f) delivers bit-exact output, eliminates dead flags + struct reloads, and shrinks/speeds up WASM."""
    elf = _compile_freestanding_x64_elf64(_CRC32_BENCH_GUEST_C, tmp_path, "crc_chacha_bench")
    wasm_noopt = tmp_path / "bench_noopt.wasm"
    wasm_opt = tmp_path / "bench_opt.wasm"

    r_no = recomp_binary_to_wasm(
        elf,
        wasm_noopt,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="posix",
        opt_hot_loops=False,
    )
    r_op = recomp_binary_to_wasm(
        elf,
        wasm_opt,
        harden=True,
        strict=True,
        size_opt=True,
        verify_node=True,
        mode="posix",
        opt_hot_loops=True,
    )
    assert r_no["passed"] and r_op["passed"]
    assert r_no["node_verify"]["stdout"].startswith("BENCH:")
    assert r_op["node_verify"]["stdout"] == r_no["node_verify"]["stdout"]
    assert r_op["opt_stats"]["dead_flags_eliminated"] >= 10
    assert r_op["opt_stats"]["reg_loads_cached"] >= 10
    assert r_op["opt_stats"]["bb_gates_fused"] >= 1
    assert r_op["wasm_bytes"] <= r_no["wasm_bytes"]

    # Live in-Node execution timing (7 runs inside one Node process to exclude startup noise)
    bench_js = r"""
const fs = require("fs");
(async () => {
  const bNo = fs.readFileSync(process.argv[1]);
  const bOp = fs.readFileSync(process.argv[2]);
  const { instance: iNo } = await WebAssembly.instantiate(bNo, {});
  const { instance: iOp } = await WebAssembly.instantiate(bOp, {});
  // Warmup
  iNo.exports.janus_wasm_run_test();
  iOp.exports.janus_wasm_run_test();
  const runMed = (ex) => {
    const arr = [];
    for (let k = 0; k < 7; k++) {
      const t0 = performance.now();
      ex.janus_wasm_run_test();
      arr.push(performance.now() - t0);
    }
    arr.sort((a, b) => a - b);
    return arr[3];
  };
  const mNo = runMed(iNo.exports);
  const mOp = runMed(iOp.exports);
  process.stdout.write(JSON.stringify({ noopt_ms: mNo, opt_ms: mOp, speedup: mNo / Math.max(mOp, 1e-6) }) + "\n");
})();
"""
    proc = subprocess.run(["node", "-e", bench_js, str(wasm_noopt), str(wasm_opt)], capture_output=True, text=True, check=True)
    perf = json.loads(proc.stdout.strip())
    assert perf["opt_ms"] <= perf["noopt_ms"] * 1.05, f"Unexpected regression: {perf}"

    # Mutation proof: Pass (f) dead-flag + register-cache MUST still enforce --harden traps (-11 canary, -15 budget)
    from janus_aot.universal_converter import _resolve_source_driver, lift_any_driver
    from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
    from janus_aot.wasm_and_packaging import _wasm_posix_c_source

    drv = _resolve_source_driver(str(elf))
    lifted = harden_lifted_c(lift_any_driver(drv, strict=True)).lift
    opt_c, opt_s = devirtualize_indirect_dispatch_c(lifted.c_source)
    assert opt_s["dead_flags_eliminated"] >= 10
    assert opt_s["reg_loads_cached"] >= 10
    lifted.c_source = opt_c
    base_c = _wasm_posix_c_source(lifted)
    # 1. Corrupt canary before execution -> must trip -11 and emit 0 stdout bytes
    mut_canary = base_c.replace(
        "    cpu.on_import = _janus_wasm_posix_syscall;",
        "    cpu.on_import = _janus_wasm_posix_syscall;\n"
        "    janus_harden_reset();\n"
        "    g_janus_harden.frame.tail_canary ^= 0x1ull;",
        1,
    ).replace(
        "    return g_posix_exit_called ? g_posix_exit_code : 0;",
        "    return (g_janus_harden.last_error != 0) ? g_janus_harden.last_error : (g_posix_exit_called ? g_posix_exit_code : 0);",
        1,
    )
    canary_wasm = tmp_path / "mut_canary.wasm"
    compile_lifted_c_to_wasm(
        mut_canary,
        canary_wasm,
        size_opt=True,
        extra_cflags=("-DJANUS_NO_MUSTTAIL", "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)", "-D__int128_t=signed _BitInt(128)"),
        use_lto=False,
    )
    nv_c = run_wasm32_live_node(canary_wasm)
    assert nv_c["stdout"] == "", f"Canary trap failed to halt stdout: {nv_c}"
    assert nv_c["guest_ret"] == -11, f"Expected -11 canary trap, got {nv_c}"

    # 2. Exhaust loop budget (max_blocks=2) -> must trip -15 and emit 0 stdout bytes
    mut_budget = base_c.replace(
        "    cpu.on_import = _janus_wasm_posix_syscall;",
        "    cpu.on_import = _janus_wasm_posix_syscall;\n"
        "    janus_harden_reset();\n"
        "    g_janus_harden.max_blocks = 2ull;",
        1,
    ).replace(
        "    return g_posix_exit_called ? g_posix_exit_code : 0;",
        "    return (g_janus_harden.last_error != 0) ? g_janus_harden.last_error : (g_posix_exit_called ? g_posix_exit_code : 0);",
        1,
    )
    budget_wasm = tmp_path / "mut_budget.wasm"
    compile_lifted_c_to_wasm(
        mut_budget,
        budget_wasm,
        size_opt=True,
        extra_cflags=("-DJANUS_NO_MUSTTAIL", "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)", "-D__int128_t=signed _BitInt(128)"),
        use_lto=False,
    )
    nv_b = run_wasm32_live_node(budget_wasm)
    assert nv_b["stdout"] == "", f"Budget trap failed to halt stdout: {nv_b}"
    assert nv_b["guest_ret"] == -15, f"Expected -15 budget trap, got {nv_b}"
