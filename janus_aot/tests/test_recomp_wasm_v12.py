"""JANUS-AOT v1.2.0 tests for POSIX/VFB zero-import recomp-wasm modes and hot-loop devirtualization."""
from __future__ import annotations

from pathlib import Path
import struct
import pytest

from janus_aot.formats_jieli import build_clean_fwsc_container
from janus_aot.lift_pi32v2 import Pi32v2Asm
from janus_aot.opt_passes import devirtualize_indirect_dispatch_c
from janus_aot.recomp_wasm import (
    find_wasm_clang,
    find_wasm_ld,
    recomp_binary_to_wasm,
)
from janus_aot.wasm_and_packaging import run_wasm32_live_node


def _has_wasm_toolchain() -> bool:
    try:
        find_wasm_clang()
        find_wasm_ld()
        return True
    except FileNotFoundError:
        return False


def _build_minimal_posix_x64_elf64() -> bytes:
    """Assemble a clean-room multi-section Linux x86-64 ELF64 binary with real `syscall` insns.

    Behavior:
      1. SYS_read(0, rsp, 32)
      2. Uppercase ASCII lowercase letters in-place ('a'..'z' -> 'A'..'Z')
      3. SYS_write(1, rodata_prefix="JANUS-POSIX-V12:", 16)
      4. SYS_write(1, rsp, n_read)
      5. SYS_exit(42)
    """
    base_va = 0x00400000
    text_off = 0x100
    text_va = base_va + text_off
    rodata_off = 0x200
    rodata_va = base_va + rodata_off
    prefix = b"JANUS-POSIX-V12:"

    # x86-64 machine code (verified encoding):
    code = bytearray()
    # sub rsp, 64                       : 48 83 ec 40
    code += b"\x48\x83\xec\x40"
    # xor eax, eax (SYS_read = 0)       : 31 c0
    code += b"\x31\xc0"
    # xor edi, edi (fd = 0)             : 31 ff
    code += b"\x31\xff"
    # mov rsi, rsp                      : 48 89 e6
    code += b"\x48\x89\xe6"
    # mov edx, 32                       : ba 20 00 00 00
    code += b"\xba\x20\x00\x00\x00"
    # syscall                           : 0f 05
    code += b"\x0f\x05"
    # mov r12, rax (save n_read)        : 49 89 c4
    code += b"\x49\x89\xc4"
    # xor ecx, ecx (i = 0)              : 31 c9
    code += b"\x31\xc9"

    loop_pos = len(code)
    # cmp rcx, r12                      : 4c 39 e1
    code += b"\x4c\x39\xe1"
    # jge done                          : 7d <rel8>
    jge_pos = len(code)
    code += b"\x7d\x00"
    # movzx eax, byte ptr [rsp + rcx]   : 0f b6 04 0c
    code += b"\x0f\xb6\x04\x0c"
    # cmp al, 0x61 ('a')                : 3c 61
    code += b"\x3c\x61"
    # jb next_ch                        : 72 <rel8>
    jb_pos = len(code)
    code += b"\x72\x00"
    # cmp al, 0x7a ('z')                : 3c 7a
    code += b"\x3c\x7a"
    # ja next_ch                        : 77 <rel8>
    ja_pos = len(code)
    code += b"\x77\x00"
    # sub al, 0x20                      : 2c 20
    code += b"\x2c\x20"
    # mov byte ptr [rsp + rcx], al      : 88 04 0c
    code += b"\x88\x04\x0c"

    next_ch = len(code)
    code[jb_pos + 1] = (next_ch - (jb_pos + 2)) & 0xFF
    code[ja_pos + 1] = (next_ch - (ja_pos + 2)) & 0xFF
    # inc rcx                           : 48 ff c1
    code += b"\x48\xff\xc1"
    # jmp loop_pos                      : eb <rel8>
    jmp_rel = (loop_pos - (len(code) + 2)) & 0xFF
    code += bytes([0xEB, jmp_rel])

    done_pos = len(code)
    code[jge_pos + 1] = (done_pos - (jge_pos + 2)) & 0xFF

    # SYS_write(1, rodata_va, 16)
    # mov eax, 1                        : b8 01 00 00 00
    code += b"\xb8\x01\x00\x00\x00"
    # mov edi, 1                        : bf 01 00 00 00
    code += b"\xbf\x01\x00\x00\x00"
    # mov esi, rodata_va                : be <imm32>
    code += b"\xbe" + struct.pack("<I", rodata_va)
    # mov edx, 16                       : ba 10 00 00 00
    code += b"\xba" + struct.pack("<I", len(prefix))
    # syscall                           : 0f 05
    code += b"\x0f\x05"

    # SYS_write(1, rsp, r12)
    # mov eax, 1                        : b8 01 00 00 00
    code += b"\xb8\x01\x00\x00\x00"
    # mov edi, 1                        : bf 01 00 00 00
    code += b"\xbf\x01\x00\x00\x00"
    # mov rsi, rsp                      : 48 89 e6
    code += b"\x48\x89\xe6"
    # mov rdx, r12                      : 4c 89 e2
    code += b"\x4c\x89\xe2"
    # syscall                           : 0f 05
    code += b"\x0f\x05"

    # SYS_exit(42)
    # mov eax, 60                       : b8 3c 00 00 00
    code += b"\xb8\x3c\x00\x00\x00"
    # mov edi, 42                       : bf 2a 00 00 00
    code += b"\xbf\x2a\x00\x00\x00"
    # syscall                           : 0f 05
    code += b"\x0f\x05"
    # ret                               : c3
    code += b"\xc3"

    # Assemble ELF64 executable with 1 PT_LOAD covering [0x400000 .. 0x400300) and .text + .rodata sections
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    shstr_off = 0x240
    shoff = 0x280
    buf = bytearray(shoff + 4 * 64)

    # ELF64 header (64 bytes)
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        2,          # ET_EXEC
        62,         # EM_X86_64
        1,          # EV_CURRENT
        text_va,    # e_entry
        64,         # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        1,          # e_phnum
        64,         # e_shentsize
        4,          # e_shnum
        3,          # e_shstrndx
    )
    # PT_LOAD segment (56 bytes at offset 64)
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64,
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,          # p_offset
        base_va,    # p_vaddr
        base_va,    # p_paddr
        0x240,      # p_filesz
        0x240,      # p_memsz
        0x1000,     # p_align
    )
    buf[text_off : text_off + len(code)] = code
    buf[rodata_off : rodata_off + len(prefix)] = prefix
    buf[shstr_off : shstr_off + len(shstr)] = shstr

    # Section headers: 0=NULL, 1=.text, 2=.rodata, 3=.shstrtab
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64, 1, 1, 6, text_va, text_off, len(code), 0, 0, 16, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 128, 7, 1, 2, rodata_va, rodata_off, len(prefix), 0, 0, 4, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 192, 15, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(buf)


def _build_minimal_vfb_pi32v2_fwsc() -> bytes:
    """Build a clean-room Pi32v2 .fwsc that reads pad bits from 0xF0040004 and paints VRAM 0xF0000000."""
    asm = Pi32v2Asm(base_va=0x00010000)
    # r4 = 0xF0000000 (VRAM base), r5 = 0xF0040000 (VFB ctrl MMIO)
    asm.mov_imm32(4, 0xF0000000)
    asm.mov_imm32(5, 0xF0040000)
    # r1 = [r5 + 4] (pad_bits), r2 = [r5 + 0] (frame counter)
    asm.lw_off(1, 5, 4)
    asm.lw_off(2, 5, 0)
    # r3 = 0xFF204080 + pad_bits + frame
    asm.mov_imm32(3, 0xFF204080)
    asm.add_rr(3, 1)
    asm.add_rr(3, 2)
    # Paint 32 pixels at VRAM[0..124]
    asm.mov_imm8(6, 0)
    loop_lbl = "paint_loop"
    asm.label(loop_lbl)
    asm.sw_off(3, 4, 0)
    asm.add_imm8s(4, 4)
    asm.add_imm8s(3, 7)
    asm.add_imm8s(6, 1)
    asm.jb_i(6, 32, loop_lbl)
    asm.mov_imm8(0, 32)
    asm.rts()
    code_bytes, _ = asm.assemble()
    return build_clean_fwsc_container(code_bytes, entry_va=0x00010000, load_va=0x00010000)


@pytest.mark.fast
def test_v12_recomp_wasm_posix_multi_section_elf64_live_node(tmp_path: Path) -> None:
    if not _has_wasm_toolchain():
        pytest.skip("wasm-ld/clang wasm32 toolchain not installed on runner")

    elf_path = tmp_path / "posix_upper.elf"
    elf_path.write_bytes(_build_minimal_posix_x64_elf64())
    out_wasm = tmp_path / "posix_upper.wasm"

    rep = recomp_binary_to_wasm(
        elf_path,
        out_wasm,
        mode="auto",
        harden=True,
        size_opt=True,
        opt_hot_loops=True,
        verify_node=True,
        stdin_bytes=b"hello-v12\n",
    )
    assert rep["passed"] is True
    assert rep["arch"] == "x86_64"
    assert rep["runtime_mode"] == "posix"
    assert rep["import_count"] == 0
    nv = rep["node_verify"]
    assert nv["exit_code"] == 42
    assert nv["syscall_count"] >= 4
    assert nv["stdout"] == "JANUS-POSIX-V12:HELLO-V12\n"
    assert nv["fault_count"] == 0 and nv["trap_count"] == 0

    # Mutation control: different stdin MUST dynamically change stdout in the same .wasm
    nv2 = run_wasm32_live_node(out_wasm, stdin_bytes=b"janus-99!\n")
    assert nv2["exit_code"] == 42
    assert nv2["stdout"] == "JANUS-POSIX-V12:JANUS-99!\n"
    assert nv2["stdout"] != nv["stdout"]


@pytest.mark.fast
def test_v12_recomp_wasm_vfb_320x200_live_pixels_and_input_divergence(tmp_path: Path) -> None:
    if not _has_wasm_toolchain():
        pytest.skip("wasm-ld/clang wasm32 toolchain not installed on runner")

    fw_path = tmp_path / "vfb_painter.fwsc"
    fw_path.write_bytes(_build_minimal_vfb_pi32v2_fwsc())
    out_wasm = tmp_path / "vfb_painter.wasm"

    rep = recomp_binary_to_wasm(
        fw_path,
        out_wasm,
        mode="auto",
        harden=True,
        size_opt=True,
        opt_hot_loops=True,
        verify_node=True,
    )
    assert rep["passed"] is True
    assert rep["arch"] == "pi32v2"
    assert rep["runtime_mode"] == "vfb"
    assert rep["import_count"] == 0
    nv0 = rep["node_verify"]
    assert nv0["fb_w"] == 320 and nv0["fb_h"] == 200
    assert nv0["fb_nonzero_pixels"] == 32
    assert nv0["fault_count"] == 0 and nv0["trap_count"] == 0

    # Input mutation control: changing pad_bits MUST diverge framebuffer FNV-1a hash
    nv1 = run_wasm32_live_node(out_wasm, pad_bits=0x15)
    assert nv1["fb_nonzero_pixels"] == 32
    assert nv1["fb_fnv"] != nv0["fb_fnv"]
    assert nv1["fault_count"] == 0 and nv1["trap_count"] == 0


@pytest.mark.fast
def test_v12_devirtualize_hot_loops_shrinks_and_preserves_harden_traps(tmp_path: Path) -> None:
    # Pure unit test (runs even without wasm-ld): verifies devirtualization + gate fusion + mutation safety
    sample_c = (
        "#define JANUS_HARDEN_APPLIED_V1 1\n"
        "#endif /* JANUS_HARDEN_RUNTIME_DEFINED */\n"
        "static void drv_bb_1000(cpu_t *c) {\n"
        "    c->block_count++;\n"
        "    if (g_janus_harden.last_error != JANUS_HARDEN_OK) { c->halted = 1; return; }\n"
        "    if (g_janus_harden.canary_enabled && janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK) { c->halted = 1; return; }\n"
        "    if (g_janus_harden.budget_enabled && janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks) != JANUS_HARDEN_OK) { c->halted = 1; return; }\n"
        "    c->rip = 0x1010ull; JANUS_MUSTTAIL return drv_dispatch(c);\n"
        "}\n"
        "static void drv_dispatch(cpu_t *c) {\n"
        "    if (c->halted) return;\n"
        "    if (!janus_harden_cfi_valid(c->rip)) { return; }\n"
        "    switch (c->rip) {\n"
        "        case 0x1000ull: JANUS_MUSTTAIL return drv_bb_1000(c);\n"
        "        case 0x1010ull: JANUS_MUSTTAIL return drv_bb_1010(c);\n"
        "    }\n"
        "}\n"
    )
    opt_c, stats = devirtualize_indirect_dispatch_c(sample_c)
    assert stats["direct_fastpaths"] == 1
    assert stats["bb_gates_fused"] == 1
    assert stats["cold_hints_added"] == 2
    assert "return drv_bb_1010(c);" in opt_c
    assert "janus_harden_bb_gate_fast()" in opt_c
    assert "janus_harden_check_canary(&g_janus_harden.frame)" in opt_c
    assert "janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks)" in opt_c

    if not _has_wasm_toolchain():
        pytest.skip("wasm-ld/clang wasm32 toolchain not installed on runner")

    out_unopt = tmp_path / "pdp11_no_hot.wasm"
    out_opt = tmp_path / "pdp11_hot.wasm"
    rep_unopt = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout", out_unopt, harden=True, size_opt=True, opt_hot_loops=False, verify_node=True
    )
    rep_opt = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout", out_opt, harden=True, size_opt=True, opt_hot_loops=True, verify_node=True
    )
    assert rep_opt["passed"] is True
    assert rep_opt["opt_stats"]["bb_gates_fused"] == rep_opt["blocks"] >= 7
    assert rep_opt["wasm_bytes"] <= rep_unopt["wasm_bytes"]
    assert rep_opt["opt_stats"]["bytes_after"] < rep_opt["opt_stats"]["bytes_before"]
    assert rep_opt["node_verify"]["guest_ret"] == rep_unopt["node_verify"]["guest_ret"] == 60
    assert rep_opt["node_verify"]["detected_sentinel"] == "JANUS-UNIX-V7-PDP11-1975!"

    # Demonstrated mutation sensitivity on fused --harden gate:
    # Corrupting stack canary OR exhausting loop budget MUST still trip exact trap errors
    from janus_aot.recomp_wasm import compile_lifted_c_to_wasm
    from janus_aot.universal_converter import _resolve_source_driver, lift_any_driver
    from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
    from janus_aot.wasm_and_packaging import _wasm_sandbox_c_source

    drv = _resolve_source_driver("unix_v7_pdp11_aout")
    lifted = harden_lifted_c(lift_any_driver(drv, strict=True)).lift
    opt_src, _ = devirtualize_indirect_dispatch_c(lifted.c_source)
    lifted.c_source = opt_src
    probe_c = (
        _wasm_sandbox_c_source(lifted)
        + """
__attribute__((visibility("default")))
int32_t janus_wasm_probe_fused_traps(int32_t which) {
    janus_harden_reset();
    if (which == 1) {
        g_janus_harden.frame.head_canary ^= 1ULL;
        janus_wasm_run_test();
        return g_janus_harden.last_error;
    }
    if (which == 2) {
        janus_harden_set_max_blocks(3ULL);
        janus_wasm_run_test();
        return g_janus_harden.last_error;
    }
    return 0;
}
"""
    )
    probe_wasm = tmp_path / "pdp11_fused_probe.wasm"
    compile_lifted_c_to_wasm(
        probe_c,
        probe_wasm,
        size_opt=True,
        extra_cflags=("-DJANUS_NO_MUSTTAIL", "-Wno-unused-const-variable", "-Wno-parentheses-equality"),
        use_lto=False,
    )
    import subprocess
    proc = subprocess.run(
        [
            "node",
            "-e",
            (
                "const fs=require('fs');"
                "(async()=>{"
                "const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{});"
                "const c=instance.exports.janus_wasm_probe_fused_traps(1)|0;"
                "const b=instance.exports.janus_wasm_probe_fused_traps(2)|0;"
                "console.log(c+','+b);"
                "})();"
            ),
            str(probe_wasm),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    c_err, b_err = [int(x) for x in proc.stdout.strip().split(",")]
    assert c_err == -11, f"Expected canary trap -11, got {c_err}"
    assert b_err == -15, f"Expected loop budget trap -15, got {b_err}"
