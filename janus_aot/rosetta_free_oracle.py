"""Clean-room Rosetta-Free Oracle & Self-Hosting x86 Execution Engine for JANUS-AOT.

Guarantees 100% independence from Apple Rosetta 2 so JANUS-AOT continues working
indefinitely even after Apple sunsets Rosetta 2:

  1. ``rosetta_available()``:
     Detects Rosetta 2 availability while honoring the ``JANUS_NO_ROSETTA=1``
     kill-switch immediately without invoking ``/usr/bin/arch``.
  2. ``certify_x86_qemu_tcg_rosetta_free(states_per_form=8)``:
     Runs a freestanding NASM-assembled 32-bit Protected Mode flat Multiboot1
     kernel inside native Apple Silicon ARM64 ``qemu-system-x86_64`` (TCG
     ``-cpu qemu32``), executing 55 diverse x86-32 instruction forms x
     ``states_per_form`` across ALU, flags, shifts/rotates, mul/div, bit ops,
     string ops, conditional branches, and memory ops, streaming exact
     ``EAX..EDI + EFLAGS + mem_crc32`` over COM1 (``0x3F8``) and exiting via
     ``isa-debug-exit`` (``0xF4``). Compares every run against
     ``lift_x86_driver(..., strict=True)`` compiled natively with
     ``clang -arch arm64 -O2`` plus an assertion-guarded 1-bit CF mutation control.
  3. ``certify_x64_qemu_tcg_rosetta_free(states_per_form=8)``:
     Same hardware-faithful differential certifier in real 64-bit Long Mode
     (NASM identity-paged PML4/PDPT/PD bootstrap entering ``[BITS 64]`` on native
     ARM64 ``qemu-system-x86_64 -cpu qemu64``), certifying 55 diverse x86-64
     forms across ``RAX..R9``, 32-bit zero-extension, ``RFLAGS``, RIP-relative
     addressing, and memory CRC32 against ``lift_x64_driver(..., strict=True)``
     plus an assertion-guarded 1-bit CF mutation control.
  4. ``run_macos_x64_slice_rosetta_free(...)``:
     Loads any Intel ``x86_64`` thin or Universal Fat Mach-O binary via
     ``formats.load_driver_bytes(..., slice_arch="x86_64")``, statically lifts
     it with ``lift_x64_driver(..., strict=True)``, compiles the lifted C
     natively with ``clang -arch arm64 -O2``, and executes it directly on Apple
     Silicon ARM64 with zero Rosetta 2 usage.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple
import zlib

from .certifier import (
    CertReport,
    FormSpec,
    X64FormSpec,
    _generate_states,
    _generate_x64_states,
    _sanitize_state_for_form,
    _sanitize_x64_state_for_form,
    build_form_catalog,
    build_x64_form_catalog,
)
from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    LoadedDriver,
    SectionInfo,
    load_driver_bytes,
)
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver


# Safe bare-metal Ring-0 EFLAGS/RFLAGS mask:
# Keeps OF(0x800)|DF(0x400)|SF(0x80)|ZF(0x40)|AF(0x10)|PF(0x04)|CF(0x01) = 0x0CD5.
# Explicitly clears TF(0x100) and IF(0x200) so Ring-0 popfd/popfq never triggers
# single-step #DB or spurious hardware IRQs without an IDT.
_RING0_SAFE_FLAGS_MASK = 0x00000CD5
_RING0_SAFE_FLAGS_BASE = 0x00000002

# Guest physical addresses shared by QEMU TCG kernels and ARM64 lifted runners
_QEMU_IMAGE_BASE = 0x00100000
_SCRATCH_VA = 0x00400000
_PML4_VA = 0x00410000
_PDPT_VA = 0x00411000
_PD_VA = 0x00412000
_VARS_VA = 0x00420000
_STACK_BASE_VA = 0x00470000
_STACK_SIZE = 0x00010000
_STACK_TOP_VA = 0x0047F000

_X86_STUB_STRIDE = 64   # 1 << 6
_X64_STUB_STRIDE = 128  # 1 << 7


# ---------------------------------------------------------------------------
# 1. Rosetta Status & Kill-Switch + Native Tool Discovery
# ---------------------------------------------------------------------------

def rosetta_available() -> bool:
    """Return True if Apple Rosetta 2 x86_64 execution is available and enabled.

    Immediately returns False when ``JANUS_NO_ROSETTA=1`` is set in the
    environment, without spawning ``/usr/bin/arch``.
    """
    if os.environ.get("JANUS_NO_ROSETTA") == "1":
        return False
    arch_bin = "/usr/bin/arch"
    true_bin = "/usr/bin/true"
    if not (os.path.exists(arch_bin) and os.path.exists(true_bin)):
        return False
    try:
        proc = subprocess.run(
            [arch_bin, "-x86_64", true_bin],
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _find_qemu_x86_64() -> str:
    for cand in ("/opt/homebrew/bin/qemu-system-x86_64", shutil.which("qemu-system-x86_64")):
        if cand and os.path.exists(cand):
            return cand
    raise FileNotFoundError(
        "qemu-system-x86_64 not found (expected /opt/homebrew/bin/qemu-system-x86_64)"
    )


def _find_nasm() -> str:
    for cand in ("/opt/homebrew/bin/nasm", shutil.which("nasm")):
        if cand and os.path.exists(cand):
            return cand
    raise FileNotFoundError("nasm not found (expected /opt/homebrew/bin/nasm)")


def _host_arch_name() -> str:
    m = platform.machine().lower()
    if m in ("arm64", "aarch64"):
        return "arm64"
    return m


def _assemble_forms_batch(bits: int, bodies: Sequence[str], stride: int, td_p: Path, tag: str) -> bytes:
    """Assemble all form stubs in a SINGLE NASM invocation into a stride-aligned flat image."""
    nasm_bin = _find_nasm()
    lines = [f"[BITS {bits}]"]
    for i, body in enumerate(bodies):
        lines.append(f"_stub_{i}:")
        lines.append(body)
        lines.append("ret")
        lines.append(f"times ({(i + 1) * stride} - ($ - $$)) db 0x00")
    asm_path = td_p / f"batch_{tag}_{bits}.asm"
    bin_path = td_p / f"batch_{tag}_{bits}.bin"
    asm_path.write_text("\n".join(lines) + "\n")
    proc = subprocess.run(
        [nasm_bin, "-f", "bin", str(asm_path), "-o", str(bin_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Batch NASM ({bits}-bit) failed:\n{proc.stderr}")
    raw = bin_path.read_bytes()
    expected_len = len(bodies) * stride
    if len(raw) != expected_len:
        raise RuntimeError(f"Batch NASM size mismatch: got {len(raw)}, expected {expected_len}")
    return raw


# ---------------------------------------------------------------------------
# Curated Diverse Instruction Form Subsets (55 forms per ISA across all 9 classes)
# ---------------------------------------------------------------------------

_CURATED_X86_32_FORM_NAMES: Tuple[str, ...] = (
    # ALU: 32/16/8-bit binary + unary (11)
    "add_r32_r32", "adc_r32_r32", "sub_r32_r32", "sbb_r32_r32",
    "cmp_r32_r32", "and_r32_r32", "xor_r32_r32",
    "add_r16_r16", "sub_r8l_r8l", "inc_r32", "neg_r32",
    # Flags & flag transfer (5)
    "clc", "stc", "cmc", "std", "sahf_lahf",
    # Shifts & rotates + double-precision shifts (7)
    "shl_r32_1", "shr_r32_1", "sar_r32_5",
    "rol_r32_1", "ror_r32_7", "rcl_r32_1", "shld_r32_r32_7",
    # Multiply & divide across signed/unsigned 32/16-bit (6)
    "mul_r32", "imul_1op_r32", "imul_3op_r32_imm",
    "div_r32", "idiv_r32", "div_r16",
    # Bit test & bit scan (5)
    "bt_r32_imm", "bts_r32_r32", "btr_r32_imm", "bsf_r32_r32", "bsr_r32_r32",
    # Data movement, sign/zero extend, bswap, atomics (6)
    "movzx_r32_r8h", "movsx_r32_r16", "cdq", "bswap_r32",
    "xadd_r32_r32", "cmpxchg_r32_r32",
    # Conditional branches, SETcc, CMOVcc, loops (5)
    "sete_al", "cmovg_eax_ebx", "je_branch", "jl_branch", "loop_cnt",
    # Memory ALU, bit ops, atomics (5)
    "mem_add_r32", "mem_sub_r16", "mem_inc_32", "mem_bts_imm", "mem_xadd_32",
    # String ops & xlatb (5)
    "str_stosd_df0", "str_rep_stosb", "str_rep_movsb", "str_repe_cmpsb", "xlatb_mem",
)

_CURATED_X86_64_FORM_NAMES: Tuple[str, ...] = (
    # 64-bit, 32-bit zero-extending, and REX 8-bit ALU + unary (12)
    "add_r64_r64", "add_r64_r8", "adc_r64_r64", "sub_r64_r64",
    "sbb_r64_r64", "cmp_r64_r64", "xor_r64_r64",
    "add_r32_r32_zext", "sub_r32_r9d_zext", "add_r8rex_r8rex",
    "inc_r64", "neg_r64",
    # Flags & 64-bit stack (5)
    "clc", "stc", "cmc", "sahf_lahf", "push_pop_r64",
    # 64-bit & 32-bit zero-extending shifts & rotates (7)
    "shl_r64_1", "shl_r64_37", "shr_r64_7", "sar_r64_37",
    "shl_r32_1_zext", "rol_r64_13", "ror_r64_41",
    # 128-bit 64x64 mul/div & 32-bit zero-ext (6)
    "mul_r64", "mul_r32_zext", "imul_1op_r64", "imul_3op_r64_imm",
    "div_r64", "idiv_r64",
    # 64-bit bit test & bit scan (5)
    "bt_r64_imm", "bts_r64_r64", "btr_r64_imm", "bsf_r64_r64", "bsr_r64_r64",
    # Data movement, movabs, movsxd, sign-ext, bswap, cmpxchg (6)
    "movabs_r64_imm64", "mov_r32_r32_zext", "movsxd_r64_r32",
    "cqo", "bswap_r64", "cmpxchg_r64_r64",
    # Conditional branches, SETcc (REX r8b), CMOVcc (64-bit & 32-bit zext) (5)
    "sete_r8b", "cmovg_r64_r64", "cmovb_r32_r32_zext", "je_branch", "jl_branch",
    # 64-bit memory ALU, atomics, bit ops, RIP-relative (5)
    "mem_add_r64", "mem_xor_r8", "mem_xadd_64", "mem_bts_64_imm", "rip_rel_load_qword",
    # 64-bit & 32-bit zext string ops (4)
    "str_stosq_df0", "str_rep_stosq", "str_rep_movsq_df1", "str_lodsd_zext",
)


def _select_x86_32_forms() -> List[FormSpec]:
    by_name = {f.name: f for f in build_form_catalog()}
    selected: List[FormSpec] = []
    for name in _CURATED_X86_32_FORM_NAMES:
        if name not in by_name:
            raise KeyError(f"Curated x86-32 form {name!r} not found in build_form_catalog()")
        selected.append(by_name[name])
    return selected


def _select_x86_64_forms() -> List[X64FormSpec]:
    by_name = {f.name: f for f in build_x64_form_catalog()}
    selected: List[X64FormSpec] = []
    for name in _CURATED_X86_64_FORM_NAMES:
        if name not in by_name:
            raise KeyError(f"Curated x86-64 form {name!r} not found in build_x64_form_catalog()")
        selected.append(by_name[name])
    return selected


# ---------------------------------------------------------------------------
# 2. Rosetta-Free Native ARM64 QEMU TCG x86-32 Differential Certifier
# ---------------------------------------------------------------------------

def _build_qemu_x86_32_asm(n_forms: int, n_states: int) -> str:
    """Generate a freestanding NASM 32-bit Protected Mode Multiboot1 ELF32 kernel."""
    return f"""[BITS 32]
[ORG 0x{_QEMU_IMAGE_BASE:08X}]

%define N_FORMS        {n_forms}
%define N_STATES       {n_states}
%define SCRATCH_BUF    0x{_SCRATCH_VA:08X}
%define STACK_TOP      0x{_STACK_TOP_VA:08X}

%define VAR_CUR_FORM   0x{_VARS_VA + 0x00:08X}
%define VAR_CUR_STATE  0x{_VARS_VA + 0x04:08X}
%define VAR_REC_PTR    0x{_VARS_VA + 0x08:08X}
%define VAR_STUB_PTR   0x{_VARS_VA + 0x0C:08X}
%define VAR_MEM_OP     0x{_VARS_VA + 0x10:08X}
%define VAR_SAVED_ESP  0x{_VARS_VA + 0x14:08X}
%define VAR_SAVED_EBP  0x{_VARS_VA + 0x18:08X}
%define VAR_TMP_EDI    0x{_VARS_VA + 0x1C:08X}
%define VAR_OUT_REGS   0x{_VARS_VA + 0x20:08X}
%define VAR_OUT_FL     0x{_VARS_VA + 0x38:08X}
%define VAR_OUT_CRC    0x{_VARS_VA + 0x3C:08X}

_file_start:
    ; ELF32 header (52 bytes)
    db 0x7F, 'E', 'L', 'F', 1, 1, 1, 0
    times 8 db 0
    dw 2                        ; ET_EXEC
    dw 3                        ; EM_386
    dd 1                        ; EV_CURRENT
    dd _start                   ; e_entry
    dd 52                       ; e_phoff
    dd 0                        ; e_shoff
    dd 0                        ; e_flags
    dw 52                       ; e_ehsize
    dw 32                       ; e_phentsize
    dw 1                        ; e_phnum
    dw 0, 0, 0                  ; shentsize, shnum, shstrndx

    ; ELF32 PT_LOAD program header (32 bytes)
    dd 1                        ; PT_LOAD
    dd 0                        ; p_offset
    dd 0x{_QEMU_IMAGE_BASE:08X} ; p_vaddr
    dd 0x{_QEMU_IMAGE_BASE:08X} ; p_paddr
    dd _file_end - _file_start  ; p_filesz
    dd _file_end - _file_start  ; p_memsz
    dd 7                        ; PF_R | PF_W | PF_X
    dd 0x1000                   ; p_align

    times (0x60 - ($ - $$)) db 0
    ; Multiboot1 header (4-byte aligned inside first 8 KiB)
    dd 0x1BADB002
    dd 0x00000000
    dd -(0x1BADB002)

    times (0x80 - ($ - $$)) db 0
_start:
    cli
    mov esp, STACK_TOP
    mov ebp, STACK_TOP

    ; Mask all legacy PIC IRQs
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    ; Initialize COM1 (0x3F8) 115200 8N1
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x80
    out dx, al
    mov dx, 0x3F8
    mov al, 0x01
    out dx, al
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x03
    out dx, al
    mov dx, 0x3FA
    mov al, 0xC7
    out dx, al

    mov esi, msg_begin
    call com1_puts

    mov dword [VAR_CUR_FORM], 0
    mov dword [VAR_REC_PTR], inputs_bin

.form_loop:
    mov eax, [VAR_CUR_FORM]
    cmp eax, N_FORMS
    jae .all_done

    ; stub_ptr = stubs_bin + form * 64
    mov ecx, eax
    shl ecx, 6
    add ecx, stubs_bin
    mov [VAR_STUB_PTR], ecx

    ; mem_op = form_mem_bin[form]
    movzx edx, byte [form_mem_bin + eax]
    mov [VAR_MEM_OP], edx

    mov dword [VAR_CUR_STATE], 0

.state_loop:
    mov eax, [VAR_CUR_STATE]
    cmp eax, N_STATES
    jae .next_form

    ; Copy 256-byte base scratch buffer for state s to SCRATCH_BUF
    cld
    mov esi, eax
    shl esi, 8
    add esi, base_mem_bin
    mov edi, SCRATCH_BUF
    mov ecx, 64
    rep movsd

    ; Compute initial EDI before loading EFLAGS (avoids clobbering flags)
    mov esi, [VAR_REC_PTR]
    mov eax, [esi + 20]
    cmp dword [VAR_MEM_OP], 0
    je .edi_ready
    mov eax, SCRATCH_BUF
.edi_ready:
    mov [VAR_TMP_EDI], eax

    ; Save harness ESP/EBP
    mov [VAR_SAVED_ESP], esp
    mov [VAR_SAVED_EBP], ebp

    ; Load sanitized Ring-0 EFLAGS (TF=0, IF=0)
    mov eax, [esi + 24]
    and eax, 0x{_RING0_SAFE_FLAGS_MASK:08X}
    or eax, 0x{_RING0_SAFE_FLAGS_BASE:08X}
    push eax
    popfd

    ; Load all 6 GPRs without touching flags
    mov eax, [esi + 0]
    mov ecx, [esi + 4]
    mov edx, [esi + 8]
    mov ebx, [esi + 12]
    mov edi, [VAR_TMP_EDI]
    mov esi, [esi + 16]

    ; Execute the exact x86-32 form stub on real QEMU TCG x86 CPU!
    call dword [VAR_STUB_PTR]

    ; Capture EFLAGS immediately and restore DF=0
    pushfd
    pop dword [VAR_OUT_FL]
    cld

    ; Store post-execution GPRs
    mov [VAR_OUT_REGS + 0], eax
    mov [VAR_OUT_REGS + 4], ecx
    mov [VAR_OUT_REGS + 8], edx
    mov [VAR_OUT_REGS + 12], ebx
    mov [VAR_OUT_REGS + 16], esi
    mov [VAR_OUT_REGS + 20], edi

    ; Restore harness stack/frame
    mov esp, [VAR_SAVED_ESP]
    mov ebp, [VAR_SAVED_EBP]

    ; Zero output EDI for mem_op forms (matches certifier contract)
    cmp dword [VAR_MEM_OP], 0
    je .no_zero_edi
    mov dword [VAR_OUT_REGS + 20], 0
.no_zero_edi:

    ; Compute IEEE CRC32 of the 256-byte SCRATCH_BUF
    mov esi, SCRATCH_BUF
    mov ecx, 256
    call crc32_buf
    mov [VAR_OUT_CRC], eax

    ; Print: "R <f> <s> <eax> <ecx> <edx> <ebx> <esi> <edi> <eflags> <crc32>\\n"
    mov al, 'R'
    call com1_putc
    mov al, ' '
    call com1_putc
    mov eax, [VAR_CUR_FORM]
    call com1_put_hex16
    mov al, ' '
    call com1_putc
    mov eax, [VAR_CUR_STATE]
    call com1_put_hex8

    mov esi, VAR_OUT_REGS
    mov ecx, 8
.print_words:
    push ecx
    push esi
    mov al, ' '
    call com1_putc
    pop esi
    mov eax, [esi]
    add esi, 4
    push esi
    call com1_put_hex32
    pop esi
    pop ecx
    dec ecx
    jnz .print_words

    mov al, 10
    call com1_putc

    ; Advance rec_ptr by 28 bytes (7 dwords)
    add dword [VAR_REC_PTR], 28
    inc dword [VAR_CUR_STATE]
    jmp .state_loop

.next_form:
    inc dword [VAR_CUR_FORM]
    jmp .form_loop

.all_done:
    mov esi, msg_end
    call com1_puts

    ; Exit cleanly via isa-debug-exit (exit code = (0 << 1) | 1 = 1)
    mov dx, 0x00F4
    xor eax, eax
    out dx, al
.halt:
    cli
    hlt
    jmp .halt

; --- Helpers ---
com1_putc:
    push edx
    push eax
    mov dx, 0x3FD
.wait:
    in al, dx
    test al, 0x20
    jz .wait
    pop eax
    mov dx, 0x3F8
    out dx, al
    pop edx
    ret

com1_puts:
    lodsb
    test al, al
    jz .done
    call com1_putc
    jmp com1_puts
.done:
    ret

com1_put_hex32:
    push ebx
    push ecx
    mov ebx, eax
    mov ecx, 8
.h32_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [hex_digits + eax]
    call com1_putc
    dec ecx
    jnz .h32_loop
    pop ecx
    pop ebx
    ret

com1_put_hex16:
    push ebx
    push ecx
    mov ebx, eax
    shl ebx, 16
    mov ecx, 4
.h16_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [hex_digits + eax]
    call com1_putc
    dec ecx
    jnz .h16_loop
    pop ecx
    pop ebx
    ret

com1_put_hex8:
    push ebx
    push ecx
    mov ebx, eax
    shl ebx, 24
    mov ecx, 2
.h8_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [hex_digits + eax]
    call com1_putc
    dec ecx
    jnz .h8_loop
    pop ecx
    pop ebx
    ret

; IEEE 802.3 CRC32 (poly 0xEDB88320): ESI=buf, ECX=len -> EAX=crc32
crc32_buf:
    push ebx
    push edx
    mov eax, 0xFFFFFFFF
.byte_loop:
    movzx edx, byte [esi]
    inc esi
    xor eax, edx
    mov bl, 8
.bit_loop:
    shr eax, 1
    jnc .no_xor
    xor eax, 0xEDB88320
.no_xor:
    dec bl
    jnz .bit_loop
    dec ecx
    jnz .byte_loop
    not eax
    pop edx
    pop ebx
    ret

hex_digits: db "0123456789ABCDEF"
msg_begin:  db "JANUS_QEMU_X86_BEGIN", 10, 0
msg_end:    db "JANUS_QEMU_X86_END", 10, 0

align 64
stubs_bin:
    incbin "stubs.bin"

align 16
form_mem_bin:
    incbin "form_mem.bin"

align 16
base_mem_bin:
    incbin "base_mem.bin"

align 16
inputs_bin:
    incbin "inputs.bin"

_file_end:
"""


def _launch_qemu_x86_32_oracle(
    forms: Sequence[FormSpec],
    stubs_blob: bytes,
    states: Sequence[Dict[str, object]],
    sanitized_inputs: Sequence[Tuple[List[int], int]],
    td_p: Path,
) -> subprocess.Popen[str]:
    """Assemble the x86-32 QEMU TCG Multiboot1 kernel and spawn native ARM64 QEMU."""
    qemu_bin = _find_qemu_x86_64()
    nasm_bin = _find_nasm()

    (td_p / "stubs.bin").write_bytes(stubs_blob)
    (td_p / "form_mem.bin").write_bytes(bytes(1 if f.mem_op else 0 for f in forms))

    base_mem = bytearray()
    for st in states:
        m = st["mem"]
        if not (isinstance(m, (bytes, bytearray)) and len(m) == 256):
            raise RuntimeError('Invalid certification input: isinstance(m, (bytes, bytearray)) and len(m) == 256')
        base_mem.extend(m)
    (td_p / "base_mem.bin").write_bytes(base_mem)

    in_buf = bytearray()
    for regs, fl in sanitized_inputs:
        safe_fl = (fl & _RING0_SAFE_FLAGS_MASK) | _RING0_SAFE_FLAGS_BASE
        in_buf.extend(struct.pack("<6II", *regs, safe_fl))
    (td_p / "inputs.bin").write_bytes(in_buf)

    asm_path = td_p / "oracle_x86_32.asm"
    elf_path = td_p / "oracle_x86_32.elf"
    asm_path.write_text(_build_qemu_x86_32_asm(len(forms), len(states)))

    nasm_res = subprocess.run(
        [nasm_bin, "-f", "bin", str(asm_path), "-o", str(elf_path)],
        cwd=str(td_p),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if nasm_res.returncode != 0:
        raise RuntimeError(f"NASM failed assembling x86-32 QEMU oracle:\n{nasm_res.stderr}")
    elf_size = elf_path.stat().st_size
    if _QEMU_IMAGE_BASE + elf_size >= _SCRATCH_VA:
        raise RuntimeError(f"x86-32 QEMU oracle image too large ({elf_size} bytes)")

    qcmd = [
        qemu_bin,
        "-M", "pc",
        "-cpu", "qemu32",
        "-m", "64M",
        "-kernel", str(elf_path),
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial", "stdio",
        "-display", "none",
        "-no-reboot",
        "-nic", "none",
    ]
    return subprocess.Popen(qcmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _collect_qemu_x86_32_oracle(
    proc: subprocess.Popen[str],
    n_forms: int,
    n_states: int,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    stdout, stderr = proc.communicate(timeout=30)
    if proc.returncode != 1:
        raise RuntimeError(
            f"QEMU TCG x86-32 oracle exited unexpectedly (rc={proc.returncode}):\n"
            f"STDOUT:\n{stdout[-1500:]}\nSTDERR:\n{stderr[-1500:]}"
        )
    return _parse_qemu_x86_32_output(stdout, n_forms, n_states)


def _parse_qemu_x86_32_output(
    stdout: str,
    n_forms: int,
    n_states: int,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    in_block = False
    saw_end = False
    results: List[Tuple[Tuple[int, ...], int, int]] = []
    expected_idx = 0
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line == "JANUS_QEMU_X86_BEGIN":
            in_block = True
            continue
        if line == "JANUS_QEMU_X86_END":
            saw_end = True
            break
        if not in_block or not line.startswith("R "):
            continue
        parts = line.split()
        if len(parts) != 11:
            raise RuntimeError(f"Malformed x86-32 QEMU record: {line!r}")
        fi = int(parts[1], 16)
        si = int(parts[2], 16)
        exp_f = expected_idx // n_states
        exp_s = expected_idx % n_states
        if fi != exp_f or si != exp_s:
            raise RuntimeError(
                f"Out-of-order x86-32 QEMU record: got ({fi},{si}), expected ({exp_f},{exp_s})"
            )
        regs = tuple(int(parts[3 + k], 16) for k in range(6))
        eflags = int(parts[9], 16)
        mem_crc = int(parts[10], 16)
        results.append((regs, eflags, mem_crc))
        expected_idx += 1

    expected_total = n_forms * n_states
    if not (in_block and saw_end) or len(results) != expected_total:
        raise RuntimeError(
            f"Incomplete x86-32 QEMU TCG trace: got {len(results)}/{expected_total} "
            f"(begin={in_block}, end={saw_end})"
        )
    return results


def _run_lifted_x86_32_arm64(
    forms: Sequence[FormSpec],
    lifted_c: str,
    seeds: Sequence[int],
    states: Sequence[Dict[str, object]],
    sanitized_inputs: Sequence[Tuple[List[int], int]],
    td_p: Path,
    tag: str,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    """Compile lifted x86-32 C natively on ARM64 -O2 and return (regs, eflags, mem_crc32)."""
    n_forms = len(forms)
    n_states = len(states)
    arm_lines = [
        lifted_c,
        "#include <stdio.h>",
        "#include <string.h>",
        f"#define N_FORMS {n_forms}",
        f"#define N_STATES {n_states}",
        "static const uint32_t FORM_VAS[N_FORMS] = { "
        + ", ".join(f"0x{va:08x}u" for va in seeds) + " };",
        "static const int FORM_MEM[N_FORMS] = { "
        + ", ".join("1" if f.mem_op else "0" for f in forms) + " };",
        "typedef struct { uint32_t regs[6]; uint32_t eflags; uint8_t mem[256]; } state_t;",
        "int main(int argc, char **argv) {",
        '    FILE *fin = fopen(argv[1], "rb");',
        '    FILE *fout = fopen(argv[2], "wb");',
        "    if (!fin || !fout) return 2;",
        "    state_t st;",
        f"    static uint8_t stack_buf[{_STACK_SIZE}];",
        "    for (int f = 0; f < N_FORMS; ++f) {",
        "        for (int s = 0; s < N_STATES; ++s) {",
        "            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;",
        "            janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        f"            janus_bus_map(&bus, 0x{_SCRATCH_VA:08x}u, 256u, st.mem, JANUS_MEM_RAM);",
        f"            janus_bus_map(&bus, 0x{_STACK_BASE_VA:08x}u, sizeof(stack_buf), stack_buf, JANUS_MEM_RAM);",
        "            janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "            cpu.bus = &bus;",
        "            cpu.r[X86_EAX] = st.regs[0]; cpu.r[X86_ECX] = st.regs[1];",
        "            cpu.r[X86_EDX] = st.regs[2]; cpu.r[X86_EBX] = st.regs[3];",
        f"            cpu.r[X86_ESI] = st.regs[4]; cpu.r[X86_EDI] = FORM_MEM[f] ? 0x{_SCRATCH_VA:08x}u : st.regs[5];",
        f"            cpu.r[X86_ESP] = 0x{_STACK_TOP_VA:08x}u; cpu.r[X86_EBP] = 0x{_STACK_TOP_VA:08x}u;",
        "            cpu.eflags = st.eflags;",
        "            qcert32_call(&cpu, FORM_VAS[f]);",
        "            if (bus.trap_count != 0 || bus.fault_count != 0) return 4;",
        "            st.regs[0] = cpu.r[X86_EAX]; st.regs[1] = cpu.r[X86_ECX];",
        "            st.regs[2] = cpu.r[X86_EDX]; st.regs[3] = cpu.r[X86_EBX];",
        "            st.regs[4] = cpu.r[X86_ESI]; st.regs[5] = FORM_MEM[f] ? 0u : cpu.r[X86_EDI];",
        "            st.eflags = cpu.eflags;",
        "            fwrite(&st, sizeof(st), 1, fout);",
        "        }",
        "    }",
        "    fclose(fin); fclose(fout); return 0;",
        "}",
    ]
    arm_c = td_p / f"arm32_{tag}.c"
    arm_bin = td_p / f"arm32_{tag}"
    arm_in = td_p / f"arm32_in_{tag}.bin"
    arm_out = td_p / f"arm32_out_{tag}.bin"
    arm_c.write_text("\n".join(arm_lines))

    with open(arm_in, "wb") as fp:
        idx = 0
        for _f in forms:
            for st in states:
                regs, fl = sanitized_inputs[idx]
                safe_fl = (fl & _RING0_SAFE_FLAGS_MASK) | _RING0_SAFE_FLAGS_BASE
                fp.write(struct.pack("<6II", *regs, safe_fl))
                fp.write(st["mem"])  # type: ignore[arg-type]
                idx += 1

    cc = subprocess.run(
        [
            "clang", "-arch", "arm64", "-O2",
            "-Wno-unused-function", "-Wno-unused-const-variable",
            str(arm_c), "-o", str(arm_bin),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if cc.returncode != 0:
        raise RuntimeError(f"ARM64 x86-32 lifted compile failed ({tag}):\n{cc.stderr}")

    run = subprocess.run([str(arm_bin), str(arm_in), str(arm_out)], capture_output=True, text=True, timeout=30)
    if run.returncode != 0:
        raise RuntimeError(f"ARM64 x86-32 lifted runner failed ({tag}, rc={run.returncode}): {run.stderr}")

    raw = arm_out.read_bytes()
    rec_sz = 6 * 4 + 4 + 256
    if len(raw) != n_forms * n_states * rec_sz:
        raise RuntimeError("Invalid lifted record count")
    out: List[Tuple[Tuple[int, ...], int, int]] = []
    for k in range(n_forms * n_states):
        off = k * rec_sz
        unpacked = struct.unpack_from("<6II", raw, off)
        mem = raw[off + 28 : off + rec_sz]
        crc = zlib.crc32(mem) & 0xFFFFFFFF
        out.append((unpacked[:6], unpacked[6], crc))
    return out


def _exact_cf_mutation(forms, states, mutant, oracle, clean, target):
    """Only a carry inversion on all ADD vectors earns mutation credit."""
    count = states * len(forms)
    if (states < 1 or not forms or forms[0].name != target
            or len({f.name for f in forms}) != len(forms)
            or len(oracle) != count or len(clean) != count or len(mutant) != states):
        return False
    mask = forms[0].flag_mask
    for (mr, mf, mc), (qr, qf, qc), (cr, cf, cc) in zip(mutant, oracle, clean):
        if (mr != qr or qr != cr or mc != qc or qc != cc
                or ((mf ^ qf) & mask) != 1 or ((cf ^ qf) & mask) != 0):
            return False
    return True


def _compare_x86_32_results(
    forms: Sequence[FormSpec],
    n_states: int,
    arm_res: Sequence[Tuple[Tuple[int, ...], int, int]],
    qemu_res: Sequence[Tuple[Tuple[int, ...], int, int]],
) -> Tuple[int, int, List[str]]:
    identical = 0
    differ = 0
    diffs: List[str] = []
    for fi, f in enumerate(forms):
        form_ok = True
        for si in range(n_states):
            k = fi * n_states + si
            ar, afl, acrc = arm_res[k]
            qr, qfl, qcrc = qemu_res[k]
            if ar != qr or (afl & f.flag_mask) != (qfl & f.flag_mask) or acrc != qcrc:
                form_ok = False
                diffs.append(
                    f"{f.name}[s={si}]: regs_arm={[hex(x) for x in ar]} regs_qemu={[hex(x) for x in qr]} "
                    f"fl_arm=0x{afl & f.flag_mask:04x} fl_qemu=0x{qfl & f.flag_mask:04x} "
                    f"crc_arm=0x{acrc:08x} crc_qemu=0x{qcrc:08x}"
                )
                break
        if form_ok:
            identical += 1
        else:
            differ += 1
    return identical, differ, diffs


def certify_x86_qemu_tcg_rosetta_free(
    states_per_form: int = 8,
    forms: Optional[Sequence[FormSpec]] = None,
) -> CertReport:
    """100% Rosetta-free hardware-faithful x86-32 differential certifier on ARM64 QEMU TCG.

    Executes 55 diverse x86-32 instruction forms x ``states_per_form`` inside
    native ARM64 ``qemu-system-x86_64 -cpu qemu32`` and compares every post-state
    (``EAX..EDI``, Intel-SDM-defined ``EFLAGS``, and 256 B scratch ``mem_crc32``)
    against ``lift_x86_driver(..., strict=True)`` compiled with ``clang -arch arm64 -O2``.
    Includes an assertion-guarded 1-bit CF mutation control against the same QEMU TCG trace.
    """
    selected_forms = list(forms) if forms is not None else _select_x86_32_forms()
    if states_per_form < 1 or not selected_forms or len({f.name for f in selected_forms}) != len(selected_forms):
        raise ValueError("Missing or ambiguous QEMU certification coverage")
    states = _generate_states(states_per_form)

    sanitized_inputs: List[Tuple[List[int], int]] = []
    for f in selected_forms:
        for st in states:
            sanitized_inputs.append(_sanitize_state_for_form(f, st))

    with tempfile.TemporaryDirectory(prefix="janus_rf_x86_") as td:
        td_p = Path(td)
        stubs_blob = _assemble_forms_batch(
            32, [f.asm_32 for f in selected_forms], _X86_STUB_STRIDE, td_p, "x86"
        )

        # Spawn native ARM64 QEMU TCG immediately so it overlaps with lifting + ARM64 clang -O2
        qemu_proc = _launch_qemu_x86_32_oracle(selected_forms, stubs_blob, states, sanitized_inputs, td_p)
        try:
            base_va = 0x00100000
            img = bytearray(stubs_blob)
            seeds = [base_va + i * _X86_STUB_STRIDE for i in range(len(selected_forms))]

            drv = LoadedDriver(
                name="janus_qemu_tcg_x86_32",
                source_path="<rosetta_free_oracle_x86_32>",
                sha256="0" * 64,
                raw_size=len(img),
                fmt="PE32",
                arch="x86_32",
                image_base=base_va,
                entry_va=seeds[0],
                image=img,
                sections=[
                    SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)
                ],
            )
            lifted = lift_x86_driver(drv, prefix="qcert32", extra_seeds=seeds, embed_image=False, strict=True)
            clean_c = lifted.c_source

            # Assertion-guarded 1-bit CF mutation control (invert CF in x86_add_flags)
            # Recompile just ADD to isolate the carry inversion.
            mut_forms = selected_forms[:1]
            mut_seeds = seeds[:1]
            mut_lifted = lift_x86_driver(drv, prefix="qcert32", extra_seeds=mut_seeds, embed_image=False, strict=True)
            mut_clean = mut_lifted.c_source
            mutated_c = mut_clean.replace("if (full > mask) fl |= X86_CF;", "if (full <= mask) fl |= X86_CF;", 1)
            if not (mutated_c != mut_clean):
                raise RuntimeError("x86-32 Rosetta-free certifier CF mutation control did not match!")
            if not ("if (full > mask) fl |= X86_CF;" in clean_c):
                raise RuntimeError("x86-32 clean_c missing CF anchor!")

            arm_clean = _run_lifted_x86_32_arm64(selected_forms, clean_c, seeds, states, sanitized_inputs, td_p, "clean")
            arm_mut = _run_lifted_x86_32_arm64(
                mut_forms, mutated_c, mut_seeds, states, sanitized_inputs[: len(mut_forms) * states_per_form], td_p, "mut"
            )
            qemu_res = _collect_qemu_x86_32_oracle(qemu_proc, len(selected_forms), states_per_form)
        except Exception:
            if qemu_proc.poll() is None:
                qemu_proc.kill()
                qemu_proc.wait()
            raise

    identical, differ, diffs = _compare_x86_32_results(selected_forms, states_per_form, arm_clean, qemu_res)
    caught = differ == 0 and _exact_cf_mutation(
        selected_forms, states_per_form, arm_mut, qemu_res, arm_clean, "add_r32_r32"
    )
    return CertReport(
        forms_tested=len(selected_forms),
        states_per_form=states_per_form,
        total_runs=len(selected_forms) * states_per_form,
        forms_identical=identical,
        forms_differ=differ,
        diffs=diffs,
        mutation_caught=caught,
    )


# ---------------------------------------------------------------------------
# 3. Rosetta-Free Native ARM64 QEMU TCG x86-64 Long Mode Differential Certifier
# ---------------------------------------------------------------------------

def _build_qemu_x86_64_asm(n_forms: int, n_states: int) -> str:
    """Generate a freestanding NASM 32->64-bit identity-paged Long Mode Multiboot1 ELF32 kernel.

    QEMU SeaBIOS boots in 16-bit Real Mode -> Multiboot1 enters 32-bit Protected Mode ->
    our bootstrap builds 4-level identity page tables (PML4/PDPT/PD, 512 x 2 MiB pages
    covering 0..1 GiB), enables PAE + EFER.LME + PG, loads a 64-bit GDT, and enters
    true ``[BITS 64]`` x86-64 Long Mode on ``-cpu qemu64``.
    """
    return f"""[BITS 32]
[ORG 0x{_QEMU_IMAGE_BASE:08X}]

%define N_FORMS        {n_forms}
%define N_STATES       {n_states}
%define SCRATCH_BUF    0x{_SCRATCH_VA:08X}
%define PML4_ADDR      0x{_PML4_VA:08X}
%define PDPT_ADDR      0x{_PDPT_VA:08X}
%define PD_ADDR        0x{_PD_VA:08X}
%define STACK_TOP      0x{_STACK_TOP_VA:08X}

%define VAR64_CUR_FORM   0x{_VARS_VA + 0x00:08X}
%define VAR64_CUR_STATE  0x{_VARS_VA + 0x08:08X}
%define VAR64_REC_PTR    0x{_VARS_VA + 0x10:08X}
%define VAR64_STUB_PTR   0x{_VARS_VA + 0x18:08X}
%define VAR64_SAVED_RSP  0x{_VARS_VA + 0x20:08X}
%define VAR64_SAVED_RBP  0x{_VARS_VA + 0x28:08X}
%define VAR64_OUT_REGS   0x{_VARS_VA + 0x40:08X}
%define VAR64_OUT_FL     0x{_VARS_VA + 0x80:08X}
%define VAR64_OUT_CRC    0x{_VARS_VA + 0x88:08X}

_file_start:
    ; ELF32 header (52 bytes)
    db 0x7F, 'E', 'L', 'F', 1, 1, 1, 0
    times 8 db 0
    dw 2                        ; ET_EXEC
    dw 3                        ; EM_386
    dd 1                        ; EV_CURRENT
    dd _start32                 ; e_entry
    dd 52                       ; e_phoff
    dd 0                        ; e_shoff
    dd 0                        ; e_flags
    dw 52                       ; e_ehsize
    dw 32                       ; e_phentsize
    dw 1                        ; e_phnum
    dw 0, 0, 0                  ; shentsize, shnum, shstrndx

    ; ELF32 PT_LOAD program header (32 bytes)
    dd 1                        ; PT_LOAD
    dd 0                        ; p_offset
    dd 0x{_QEMU_IMAGE_BASE:08X} ; p_vaddr
    dd 0x{_QEMU_IMAGE_BASE:08X} ; p_paddr
    dd _file_end - _file_start  ; p_filesz
    dd _file_end - _file_start  ; p_memsz
    dd 7                        ; PF_R | PF_W | PF_X
    dd 0x1000                   ; p_align

    times (0x60 - ($ - $$)) db 0
    ; Multiboot1 header
    dd 0x1BADB002
    dd 0x00000000
    dd -(0x1BADB002)

    times (0x80 - ($ - $$)) db 0
_start32:
    cli
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    ; Zero PML4, PDPT, PD (3 x 4 KiB = 12 KiB)
    cld
    mov edi, PML4_ADDR
    xor eax, eax
    mov ecx, 0x3000 / 4
    rep stosd

    ; Identity-map 0..1 GiB using 512 x 2 MiB huge pages
    mov dword [PML4_ADDR], PDPT_ADDR | 0x03
    mov dword [PDPT_ADDR], PD_ADDR | 0x03

    mov edi, PD_ADDR
    mov eax, 0x00000083         ; Present | Writable | 2 MiB PS
    mov ecx, 512
.fill_pd:
    mov dword [edi], eax
    mov dword [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz .fill_pd

    ; Load CR3 = PML4_ADDR
    mov eax, PML4_ADDR
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5)
    mov eax, cr4
    or eax, 0x00000020
    mov cr4, eax

    ; Enable Long Mode (IA32_EFER.LME = bit 8)
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x00000100
    wrmsr

    ; Enable Paging + Protected Mode (CR0.PG | CR0.PE)
    mov eax, cr0
    or eax, 0x80000001
    mov cr0, eax

    ; Load 64-bit GDT and far-jump into true 64-bit Long Mode
    lgdt [gdt64_ptr]
    jmp 0x08:long_mode_start

align 8
gdt64:
    dq 0x0000000000000000       ; 0x00: null
    dq 0x00AF9A000000FFFF       ; 0x08: 64-bit kernel code (L=1, D=0)
    dq 0x00CF92000000FFFF       ; 0x10: kernel data
gdt64_end:

gdt64_ptr:
    dw gdt64_end - gdt64 - 1
    dd gdt64
    dd 0

[BITS 64]
align 16
long_mode_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax

    mov rsp, STACK_TOP
    mov rbp, STACK_TOP

    ; Initialize COM1 (0x3F8) 115200 8N1
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x80
    out dx, al
    mov dx, 0x3F8
    mov al, 0x01
    out dx, al
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x03
    out dx, al
    mov dx, 0x3FA
    mov al, 0xC7
    out dx, al

    mov esi, msg64_begin
    call com1_puts64

    mov qword [abs VAR64_CUR_FORM], 0
    mov eax, inputs64_bin
    mov [abs VAR64_REC_PTR], rax

.form_loop:
    mov rax, [abs VAR64_CUR_FORM]
    cmp rax, N_FORMS
    jae .all_done

    ; stub_ptr = stubs64_bin + form * 128
    mov rcx, rax
    shl rcx, 7
    mov edx, stubs64_bin
    add rcx, rdx
    mov [abs VAR64_STUB_PTR], rcx

    mov qword [abs VAR64_CUR_STATE], 0

.state_loop:
    mov rax, [abs VAR64_CUR_STATE]
    cmp rax, N_STATES
    jae .next_form

    ; Copy 256-byte base scratch buffer for state s to SCRATCH_BUF
    cld
    mov rsi, rax
    shl rsi, 8
    mov edx, base_mem64_bin
    add rsi, rdx
    mov edi, SCRATCH_BUF
    mov ecx, 32
    rep movsq

    ; Save harness RSP/RBP
    mov [abs VAR64_SAVED_RSP], rsp
    mov [abs VAR64_SAVED_RBP], rbp

    mov r10, [abs VAR64_STUB_PTR]
    mov r11, [abs VAR64_REC_PTR]
    mov r12d, SCRATCH_BUF

    ; Load sanitized Ring-0 RFLAGS (TF=0, IF=0)
    mov rax, [r11 + 64]
    and rax, 0x{_RING0_SAFE_FLAGS_MASK:08X}
    or rax, 0x{_RING0_SAFE_FLAGS_BASE:08X}
    push rax
    popfq

    ; Load 8 full 64-bit GPRs (RAX..R9) without touching flags
    mov rax, [r11 + 0]
    mov rcx, [r11 + 8]
    mov rdx, [r11 + 16]
    mov rbx, [r11 + 24]
    mov rsi, [r11 + 32]
    mov rdi, [r11 + 40]
    mov r8,  [r11 + 48]
    mov r9,  [r11 + 56]

    ; Execute the exact [BITS 64] machine code bytes in real 64-bit Long Mode!
    call r10

    ; Capture RFLAGS immediately and restore DF=0
    pushfq
    pop qword [abs VAR64_OUT_FL]
    cld

    ; Store post-execution 64-bit GPRs
    mov [abs VAR64_OUT_REGS + 0],  rax
    mov [abs VAR64_OUT_REGS + 8],  rcx
    mov [abs VAR64_OUT_REGS + 16], rdx
    mov [abs VAR64_OUT_REGS + 24], rbx
    mov [abs VAR64_OUT_REGS + 32], rsi
    mov [abs VAR64_OUT_REGS + 40], rdi
    mov [abs VAR64_OUT_REGS + 48], r8
    mov [abs VAR64_OUT_REGS + 56], r9

    ; Restore harness stack/frame
    mov rsp, [abs VAR64_SAVED_RSP]
    mov rbp, [abs VAR64_SAVED_RBP]

    ; Compute IEEE CRC32 of the 256-byte SCRATCH_BUF
    mov esi, SCRATCH_BUF
    mov ecx, 256
    call crc32_buf64
    mov [abs VAR64_OUT_CRC], eax

    ; Print: "R <f> <s> <rax> <rcx> <rdx> <rbx> <rsi> <rdi> <r8> <r9> <rflags> <crc32>\\n"
    mov al, 'R'
    call com1_putc64
    mov al, ' '
    call com1_putc64
    mov rax, [abs VAR64_CUR_FORM]
    call com1_put_hex16_64
    mov al, ' '
    call com1_putc64
    mov rax, [abs VAR64_CUR_STATE]
    call com1_put_hex8_64

    mov esi, VAR64_OUT_REGS
    mov ecx, 9
.print_qwords:
    push rcx
    push rsi
    mov al, ' '
    call com1_putc64
    pop rsi
    mov rax, [rsi]
    add rsi, 8
    push rsi
    call com1_put_hex64
    pop rsi
    pop rcx
    dec ecx
    jnz .print_qwords

    mov al, ' '
    call com1_putc64
    mov eax, [abs VAR64_OUT_CRC]
    call com1_put_hex32_64
    mov al, 10
    call com1_putc64

    ; Advance rec_ptr by 72 bytes (9 qwords)
    add qword [abs VAR64_REC_PTR], 72
    inc qword [abs VAR64_CUR_STATE]
    jmp .state_loop

.next_form:
    inc qword [abs VAR64_CUR_FORM]
    jmp .form_loop

.all_done:
    mov esi, msg64_end
    call com1_puts64

    ; Exit cleanly via isa-debug-exit (exit code = (0 << 1) | 1 = 1)
    mov dx, 0x00F4
    xor eax, eax
    out dx, al
.halt:
    cli
    hlt
    jmp .halt

; --- 64-bit Helpers ---
com1_putc64:
    push rdx
    push rax
    mov dx, 0x3FD
.wait:
    in al, dx
    test al, 0x20
    jz .wait
    pop rax
    mov dx, 0x3F8
    out dx, al
    pop rdx
    ret

com1_puts64:
    lodsb
    test al, al
    jz .done
    call com1_putc64
    jmp com1_puts64
.done:
    ret

com1_put_hex64:
    push rbx
    push rcx
    push rdx
    mov rbx, rax
    mov ecx, 16
    mov edx, hex64_digits
.h64_loop:
    rol rbx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [rdx + rax]
    call com1_putc64
    dec ecx
    jnz .h64_loop
    pop rdx
    pop rcx
    pop rbx
    ret

com1_put_hex32_64:
    push rbx
    push rcx
    push rdx
    mov ebx, eax
    mov ecx, 8
    mov edx, hex64_digits
.h32_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [rdx + rax]
    call com1_putc64
    dec ecx
    jnz .h32_loop
    pop rdx
    pop rcx
    pop rbx
    ret

com1_put_hex16_64:
    push rbx
    push rcx
    push rdx
    mov ebx, eax
    shl ebx, 16
    mov ecx, 4
    mov edx, hex64_digits
.h16_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [rdx + rax]
    call com1_putc64
    dec ecx
    jnz .h16_loop
    pop rdx
    pop rcx
    pop rbx
    ret

com1_put_hex8_64:
    push rbx
    push rcx
    push rdx
    mov ebx, eax
    shl ebx, 24
    mov ecx, 2
    mov edx, hex64_digits
.h8_loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [rdx + rax]
    call com1_putc64
    dec ecx
    jnz .h8_loop
    pop rdx
    pop rcx
    pop rbx
    ret

; IEEE 802.3 CRC32 (poly 0xEDB88320): RSI=buf, ECX=len -> EAX=crc32
crc32_buf64:
    push rbx
    push rdx
    mov eax, 0xFFFFFFFF
.byte_loop:
    movzx edx, byte [rsi]
    inc rsi
    xor eax, edx
    mov bl, 8
.bit_loop:
    shr eax, 1
    jnc .no_xor
    xor eax, 0xEDB88320
.no_xor:
    dec bl
    jnz .bit_loop
    dec ecx
    jnz .byte_loop
    not eax
    pop rdx
    pop rbx
    ret

hex64_digits: db "0123456789ABCDEF"
msg64_begin:  db "JANUS_QEMU_X64_BEGIN", 10, 0
msg64_end:    db "JANUS_QEMU_X64_END", 10, 0

align 128
stubs64_bin:
    incbin "stubs64.bin"

align 16
base_mem64_bin:
    incbin "base_mem64.bin"

align 16
inputs64_bin:
    incbin "inputs64.bin"

_file_end:
"""


def _launch_qemu_x86_64_oracle(
    forms: Sequence[X64FormSpec],
    stubs_blob: bytes,
    states: Sequence[Dict[str, object]],
    sanitized_inputs: Sequence[Tuple[List[int], int]],
    td_p: Path,
) -> subprocess.Popen[str]:
    """Assemble the x86-64 Long Mode QEMU TCG kernel and spawn native ARM64 QEMU."""
    qemu_bin = _find_qemu_x86_64()
    nasm_bin = _find_nasm()

    (td_p / "stubs64.bin").write_bytes(stubs_blob)

    base_mem = bytearray()
    for st in states:
        m = st["mem"]
        if not (isinstance(m, (bytes, bytearray)) and len(m) == 256):
            raise RuntimeError('Invalid certification input: isinstance(m, (bytes, bytearray)) and len(m) == 256')
        base_mem.extend(m)
    (td_p / "base_mem64.bin").write_bytes(base_mem)

    in_buf = bytearray()
    for regs, fl in sanitized_inputs:
        safe_fl = (fl & _RING0_SAFE_FLAGS_MASK) | _RING0_SAFE_FLAGS_BASE
        in_buf.extend(struct.pack("<8QQ", *regs, safe_fl))
    (td_p / "inputs64.bin").write_bytes(in_buf)

    asm_path = td_p / "oracle_x86_64.asm"
    elf_path = td_p / "oracle_x86_64.elf"
    asm_path.write_text(_build_qemu_x86_64_asm(len(forms), len(states)))

    nasm_res = subprocess.run(
        [nasm_bin, "-f", "bin", str(asm_path), "-o", str(elf_path)],
        cwd=str(td_p),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if nasm_res.returncode != 0:
        raise RuntimeError(f"NASM failed assembling x86-64 QEMU oracle:\n{nasm_res.stderr}")
    elf_size = elf_path.stat().st_size
    if _QEMU_IMAGE_BASE + elf_size >= _SCRATCH_VA:
        raise RuntimeError(f"x86-64 QEMU oracle image too large ({elf_size} bytes)")

    qcmd = [
        qemu_bin,
        "-M", "pc",
        "-cpu", "qemu64",
        "-m", "64M",
        "-kernel", str(elf_path),
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial", "stdio",
        "-display", "none",
        "-no-reboot",
        "-nic", "none",
    ]
    return subprocess.Popen(qcmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _collect_qemu_x86_64_oracle(
    proc: subprocess.Popen[str],
    n_forms: int,
    n_states: int,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    stdout, stderr = proc.communicate(timeout=30)
    if proc.returncode != 1:
        raise RuntimeError(
            f"QEMU TCG x86-64 oracle exited unexpectedly (rc={proc.returncode}):\n"
            f"STDOUT:\n{stdout[-1500:]}\nSTDERR:\n{stderr[-1500:]}"
        )
    return _parse_qemu_x86_64_output(stdout, n_forms, n_states)


def _parse_qemu_x86_64_output(
    stdout: str,
    n_forms: int,
    n_states: int,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    in_block = False
    saw_end = False
    results: List[Tuple[Tuple[int, ...], int, int]] = []
    expected_idx = 0
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line == "JANUS_QEMU_X64_BEGIN":
            in_block = True
            continue
        if line == "JANUS_QEMU_X64_END":
            saw_end = True
            break
        if not in_block or not line.startswith("R "):
            continue
        parts = line.split()
        if len(parts) != 13:
            raise RuntimeError(f"Malformed x86-64 QEMU record: {line!r}")
        fi = int(parts[1], 16)
        si = int(parts[2], 16)
        exp_f = expected_idx // n_states
        exp_s = expected_idx % n_states
        if fi != exp_f or si != exp_s:
            raise RuntimeError(
                f"Out-of-order x86-64 QEMU record: got ({fi},{si}), expected ({exp_f},{exp_s})"
            )
        regs = tuple(int(parts[3 + k], 16) for k in range(8))
        rflags = int(parts[11], 16)
        mem_crc = int(parts[12], 16)
        results.append((regs, rflags, mem_crc))
        expected_idx += 1

    expected_total = n_forms * n_states
    if not (in_block and saw_end) or len(results) != expected_total:
        raise RuntimeError(
            f"Incomplete x86-64 QEMU TCG trace: got {len(results)}/{expected_total} "
            f"(begin={in_block}, end={saw_end})"
        )
    return results


def _run_lifted_x86_64_arm64(
    forms: Sequence[X64FormSpec],
    lifted_c: str,
    seeds: Sequence[int],
    states: Sequence[Dict[str, object]],
    sanitized_inputs: Sequence[Tuple[List[int], int]],
    td_p: Path,
    tag: str,
) -> List[Tuple[Tuple[int, ...], int, int]]:
    """Compile lifted x86-64 C natively on ARM64 -O2 and return (regs8, rflags, mem_crc32)."""
    n_forms = len(forms)
    n_states = len(states)
    arm_lines = [
        lifted_c,
        "#include <stdio.h>",
        "#include <string.h>",
        f"#define N_FORMS {n_forms}",
        f"#define N_STATES {n_states}",
        "static const uint64_t FORM_VAS[N_FORMS] = { "
        + ", ".join(f"0x{va:016x}ull" for va in seeds) + " };",
        "typedef struct { uint64_t regs[8]; uint64_t rflags; uint8_t mem[256]; } state64_t;",
        "int main(int argc, char **argv) {",
        '    FILE *fin = fopen(argv[1], "rb");',
        '    FILE *fout = fopen(argv[2], "wb");',
        "    if (!fin || !fout) return 2;",
        "    state64_t st;",
        f"    static uint8_t stack_buf[{_STACK_SIZE}];",
        "    for (int f = 0; f < N_FORMS; ++f) {",
        "        for (int s = 0; s < N_STATES; ++s) {",
        "            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;",
        "            janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "            janus_x64_bus_map(&bus, QCERT64_IMAGE_BASE, QCERT64_IMAGE_SIZE, (uint8_t *)qcert64_image_bytes, JANUS_MEM_RO);",
        f"            janus_x64_bus_map(&bus, 0x{_SCRATCH_VA:016x}ull, 256u, st.mem, JANUS_MEM_RAM);",
        f"            janus_x64_bus_map(&bus, 0x{_STACK_BASE_VA:016x}ull, sizeof(stack_buf), stack_buf, JANUS_MEM_RAM);",
        "            janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "            cpu.bus = &bus;",
        "            cpu.r[X64_RAX] = st.regs[0]; cpu.r[X64_RCX] = st.regs[1];",
        "            cpu.r[X64_RDX] = st.regs[2]; cpu.r[X64_RBX] = st.regs[3];",
        "            cpu.r[X64_RSI] = st.regs[4]; cpu.r[X64_RDI] = st.regs[5];",
        "            cpu.r[X64_R8]  = st.regs[6]; cpu.r[X64_R9]  = st.regs[7];",
        f"            cpu.r[X64_R12] = 0x{_SCRATCH_VA:016x}ull;",
        f"            cpu.r[X64_RSP] = 0x{_STACK_TOP_VA:016x}ull; cpu.r[X64_RBP] = 0x{_STACK_TOP_VA:016x}ull;",
        "            cpu.rflags = st.rflags;",
        "            qcert64_call(&cpu, FORM_VAS[f]);",
        "            if (bus.trap_count != 0 || bus.fault_count != 0) return 4;",
        "            st.regs[0] = cpu.r[X64_RAX]; st.regs[1] = cpu.r[X64_RCX];",
        "            st.regs[2] = cpu.r[X64_RDX]; st.regs[3] = cpu.r[X64_RBX];",
        "            st.regs[4] = cpu.r[X64_RSI]; st.regs[5] = cpu.r[X64_RDI];",
        "            st.regs[6] = cpu.r[X64_R8];  st.regs[7] = cpu.r[X64_R9];",
        "            st.rflags = cpu.rflags;",
        "            fwrite(&st, sizeof(st), 1, fout);",
        "        }",
        "    }",
        "    fclose(fin); fclose(fout); return 0;",
        "}",
    ]
    arm_c = td_p / f"arm64_{tag}.c"
    arm_bin = td_p / f"arm64_{tag}"
    arm_in = td_p / f"arm64_in_{tag}.bin"
    arm_out = td_p / f"arm64_out_{tag}.bin"
    arm_c.write_text("\n".join(arm_lines))

    with open(arm_in, "wb") as fp:
        idx = 0
        for _f in forms:
            for st in states:
                regs, fl = sanitized_inputs[idx]
                safe_fl = (fl & _RING0_SAFE_FLAGS_MASK) | _RING0_SAFE_FLAGS_BASE
                fp.write(struct.pack("<8QQ", *regs, safe_fl))
                fp.write(st["mem"])  # type: ignore[arg-type]
                idx += 1

    cc = subprocess.run(
        [
            "clang", "-arch", "arm64", "-O2",
            "-Wno-unused-function", "-Wno-unused-const-variable",
            str(arm_c), "-o", str(arm_bin),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if cc.returncode != 0:
        raise RuntimeError(f"ARM64 x86-64 lifted compile failed ({tag}):\n{cc.stderr}")

    run = subprocess.run([str(arm_bin), str(arm_in), str(arm_out)], capture_output=True, text=True, timeout=30)
    if run.returncode != 0:
        raise RuntimeError(f"ARM64 x86-64 lifted runner failed ({tag}, rc={run.returncode}): {run.stderr}")

    raw = arm_out.read_bytes()
    rec_sz = 8 * 8 + 8 + 256
    if len(raw) != n_forms * n_states * rec_sz:
        raise RuntimeError("Invalid lifted record count")
    out: List[Tuple[Tuple[int, ...], int, int]] = []
    for k in range(n_forms * n_states):
        off = k * rec_sz
        unpacked = struct.unpack_from("<8QQ", raw, off)
        mem = raw[off + 72 : off + rec_sz]
        crc = zlib.crc32(mem) & 0xFFFFFFFF
        out.append((unpacked[:8], unpacked[8], crc))
    return out


def _compare_x86_64_results(
    forms: Sequence[X64FormSpec],
    n_states: int,
    arm_res: Sequence[Tuple[Tuple[int, ...], int, int]],
    qemu_res: Sequence[Tuple[Tuple[int, ...], int, int]],
) -> Tuple[int, int, List[str]]:
    identical = 0
    differ = 0
    diffs: List[str] = []
    for fi, f in enumerate(forms):
        form_ok = True
        for si in range(n_states):
            k = fi * n_states + si
            ar, afl, acrc = arm_res[k]
            qr, qfl, qcrc = qemu_res[k]
            if ar != qr or (afl & f.flag_mask) != (qfl & f.flag_mask) or acrc != qcrc:
                form_ok = False
                diffs.append(
                    f"{f.name}[s={si}]: regs_arm={[hex(x) for x in ar]} regs_qemu={[hex(x) for x in qr]} "
                    f"fl_arm=0x{afl & f.flag_mask:04x} fl_qemu=0x{qfl & f.flag_mask:04x} "
                    f"crc_arm=0x{acrc:08x} crc_qemu=0x{qcrc:08x}"
                )
                break
        if form_ok:
            identical += 1
        else:
            differ += 1
    return identical, differ, diffs


def certify_x64_qemu_tcg_rosetta_free(
    states_per_form: int = 8,
    forms: Optional[Sequence[X64FormSpec]] = None,
) -> CertReport:
    """100% Rosetta-free hardware-faithful x86-64 Long Mode differential certifier on ARM64 QEMU TCG.

    Executes 55 diverse ``[BITS 64]`` forms x ``states_per_form`` inside real
    64-bit Long Mode on native ARM64 ``qemu-system-x86_64 -cpu qemu64`` and
    compares every post-state (``RAX..R9``, Intel-SDM-defined ``RFLAGS``, and
    256 B scratch ``mem_crc32``) against ``lift_x64_driver(..., strict=True)``
    compiled natively with ``clang -arch arm64 -O2``. Includes an
    assertion-guarded 1-bit CF mutation control against the same QEMU TCG trace.
    """
    selected_forms = list(forms) if forms is not None else _select_x86_64_forms()
    if states_per_form < 1 or not selected_forms or len({f.name for f in selected_forms}) != len(selected_forms):
        raise ValueError("Missing or ambiguous QEMU certification coverage")
    states = _generate_x64_states(states_per_form)

    sanitized_inputs: List[Tuple[List[int], int]] = []
    for f in selected_forms:
        for st in states:
            sanitized_inputs.append(_sanitize_x64_state_for_form(f, st))

    with tempfile.TemporaryDirectory(prefix="janus_rf_x64_") as td:
        td_p = Path(td)
        stubs_blob = _assemble_forms_batch(
            64, [f.asm for f in selected_forms], _X64_STUB_STRIDE, td_p, "x64"
        )

        # Spawn native ARM64 QEMU TCG immediately so it overlaps with lifting + ARM64 clang -O2
        qemu_proc = _launch_qemu_x86_64_oracle(selected_forms, stubs_blob, states, sanitized_inputs, td_p)
        try:
            base_va = 0x0000000140000000
            img = bytearray(stubs_blob)
            seeds = [base_va + i * _X64_STUB_STRIDE for i in range(len(selected_forms))]

            drv = LoadedDriver(
                name="janus_qemu_tcg_x86_64",
                source_path="<rosetta_free_oracle_x86_64>",
                sha256="0" * 64,
                raw_size=len(img),
                fmt="PE32+",
                arch="x86_64",
                image_base=base_va,
                entry_va=seeds[0],
                image=img,
                sections=[
                    SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)
                ],
            )
            lifted = lift_x64_driver(drv, prefix="qcert64", extra_seeds=seeds, embed_image=True, strict=True)
            clean_c = lifted.c_source

            # Assertion-guarded 1-bit CF mutation control (invert CF in x64_add_flags)
            mut_forms = selected_forms[:1]
            mut_seeds = seeds[:1]
            mut_lifted = lift_x64_driver(drv, prefix="qcert64", extra_seeds=mut_seeds, embed_image=True, strict=True)
            mut_clean = mut_lifted.c_source
            mutated_c = mut_clean.replace("if (cf) fl |= X86_CF;", "if (!cf) fl |= X86_CF;", 1)
            if not (mutated_c != mut_clean):
                raise RuntimeError("x86-64 Rosetta-free certifier CF mutation control did not match!")
            if not ("if (cf) fl |= X86_CF;" in clean_c):
                raise RuntimeError("x86-64 clean_c missing CF anchor!")

            arm_clean = _run_lifted_x86_64_arm64(selected_forms, clean_c, seeds, states, sanitized_inputs, td_p, "clean")
            arm_mut = _run_lifted_x86_64_arm64(
                mut_forms, mutated_c, mut_seeds, states, sanitized_inputs[: len(mut_forms) * states_per_form], td_p, "mut"
            )
            qemu_res = _collect_qemu_x86_64_oracle(qemu_proc, len(selected_forms), states_per_form)
        except Exception:
            if qemu_proc.poll() is None:
                qemu_proc.kill()
                qemu_proc.wait()
            raise

    identical, differ, diffs = _compare_x86_64_results(selected_forms, states_per_form, arm_clean, qemu_res)
    caught = differ == 0 and _exact_cf_mutation(
        selected_forms, states_per_form, arm_mut, qemu_res, arm_clean, "add_r64_r64"
    )
    return CertReport(
        forms_tested=len(selected_forms),
        states_per_form=states_per_form,
        total_runs=len(selected_forms) * states_per_form,
        forms_identical=identical,
        forms_differ=differ,
        diffs=diffs,
        mutation_caught=caught,
    )


# ---------------------------------------------------------------------------
# 4. Rosetta-Free Self-Hosted Intel x86_64 Mac Binary Execution
# ---------------------------------------------------------------------------

@dataclass
class SelfHostedX64Result:
    arch: str
    host_arch: str
    rosetta_used: bool
    blocks_lifted: int
    insns_lifted: int
    blocks_executed: int
    guest_ret: int
    faults: int
    traps: int
    passed: bool
    driver_name: str = ""
    entry_va: int = 0
    input_sha256: str = ""


def _extract_macho_x64_slice(raw: bytes) -> bytes:
    """Return the raw thin x86_64 Mach-O slice bytes from a thin or Universal Fat Mach-O."""
    if len(raw) < 32:
        return raw
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        is_fat64 = (magic_be == 0xCAFEBABF)
        nfat = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat):
            if is_fat64:
                ct, _cs, off, sz, _al, _res = struct.unpack_from(">IIQQII", raw, 8 + i * 32)
            else:
                ct, _cs, off, sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            if ct == 0x01000007 and off + sz <= len(raw):
                return raw[off : off + sz]
    return raw


def _apply_macho_x64_object_relocs(raw: bytes, drv: LoadedDriver) -> None:
    """Apply internal x86_64 Mach-O MH_OBJECT relocations in-place on ``drv.image``.

    Handles ``X86_64_RELOC_BRANCH`` (calls/jumps to defined symbols),
    ``X86_64_RELOC_SIGNED*`` (RIP-relative references to defined symbols), and
    ``X86_64_RELOC_UNSIGNED`` (64-bit absolute addresses) so multi-function
    freestanding ``clang -arch x86_64 -c`` objects execute cleanly without a linker.
    """
    slice_raw = _extract_macho_x64_slice(raw)
    if len(slice_raw) < 32 or struct.unpack_from("<I", slice_raw, 0)[0] != 0xFEEDFACF:
        return
    cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags = struct.unpack_from("<6I", slice_raw, 4)
    if cputype != 0x01000007 or filetype != 1:  # Only MH_OBJECT (relocatable .o)
        return

    sec_metas: List[Tuple[int, int, int, int]] = []  # (saddr, ssize, sreloff, snreloc)
    symoff = nsyms = 0
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(slice_raw):
            break
        cmd, cmdsize = struct.unpack_from("<II", slice_raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = slice_raw[off + 8 : off + 24].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            nsects = struct.unpack_from("<I", slice_raw, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                saddr, ssize = struct.unpack_from("<QQ", slice_raw, soff + 32)
                _sfoff, _salign, sreloff, snreloc, _sflags = struct.unpack_from("<5I", slice_raw, soff + 48)
                if segname != "__PAGEZERO" and ssize > 0:
                    sec_metas.append((saddr, ssize, sreloff, snreloc))
                soff += 80
        elif cmd == 0x02:  # LC_SYMTAB
            symoff, nsyms, _stroff, _strsize = struct.unpack_from("<4I", slice_raw, off + 8)
        off += cmdsize

    if not sec_metas:
        return
    min_addr = min(m[0] for m in sec_metas)
    rebase = 0x0000000100000000 if min_addr == 0 else 0

    sym_vas: Dict[int, int] = {}
    if symoff and nsyms:
        for i in range(nsyms):
            poff = symoff + i * 16
            if poff + 16 > len(slice_raw):
                break
            _strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", slice_raw, poff)
            if (n_type & 0xE0) != 0:
                continue
            if (n_type & 0x0E) == 0x0E and n_sect > 0:
                sym_vas[i] = n_value + rebase

    signed_adj = {1: 4, 2: 4, 6: 5, 7: 6, 8: 8}
    for saddr, _ssize, sreloff, snreloc in sec_metas:
        if not (sreloff and snreloc):
            continue
        sec_va = saddr + rebase
        for ri in range(snreloc):
            roff = sreloff + ri * 8
            if roff + 8 > len(slice_raw):
                break
            r_addr, r_info = struct.unpack_from("<iI", slice_raw, roff)
            if r_addr < 0:
                continue
            r_symnum = r_info & 0x00FFFFFF
            r_pcrel = (r_info >> 24) & 1
            r_length = (r_info >> 25) & 3
            r_extern = (r_info >> 27) & 1
            r_type = (r_info >> 28) & 0x0F

            site_va = sec_va + r_addr
            site_off = site_va - drv.image_base
            if r_type in signed_adj and r_pcrel == 1 and r_length == 2:
                if r_extern == 1 and r_symnum in sym_vas and 0 <= site_off <= len(drv.image) - 4:
                    addend = struct.unpack_from("<i", drv.image, site_off)[0]
                    disp = (sym_vas[r_symnum] + addend) - (site_va + signed_adj[r_type])
                    struct.pack_into("<i", drv.image, site_off, disp)
                    drv.reloc_sites.add(site_va)
                    drv.reloc_targets.add(sym_vas[r_symnum])
            elif r_type == 0 and r_length == 3 and 0 <= site_off <= len(drv.image) - 8:
                existing = struct.unpack_from("<Q", drv.image, site_off)[0]
                if r_extern == 1 and r_symnum in sym_vas:
                    target = (sym_vas[r_symnum] + existing) & 0xFFFFFFFFFFFFFFFF
                    struct.pack_into("<Q", drv.image, site_off, target)
                    drv.reloc_sites.add(site_va)
                    drv.reloc_targets.add(target)
                elif r_extern == 0 and rebase:
                    target = (existing + rebase) & 0xFFFFFFFFFFFFFFFF
                    struct.pack_into("<Q", drv.image, site_off, target)
                    drv.reloc_sites.add(site_va)
                    drv.reloc_targets.add(target)


def run_macos_x64_slice_rosetta_free(
    binary: str | Path | bytes,
    *,
    name: Optional[str] = None,
    entry_symbol: Optional[str] = None,
    args: Sequence[int] = (),
    scratch_bytes: Optional[bytes] = None,
    scratch_va: int = 0x0000000000200000,
    extra_seeds: Optional[Sequence[int]] = None,
) -> SelfHostedX64Result:
    """Execute any Intel ``x86_64`` Mach-O (thin or Universal Fat) directly on ARM64 without Rosetta 2.

    Parses the ``x86_64`` slice via ``formats.load_driver_bytes(..., slice_arch="x86_64")``,
    statically lifts it with ``lift_x64_driver(..., strict=True)``, compiles the
    lifted C natively with ``clang -arch arm64 -O2``, and executes it directly on
    Apple Silicon ARM64 with zero Rosetta 2 invocations.
    """
    if isinstance(binary, (str, Path)):
        p = Path(binary)
        raw = p.read_bytes()
        drv_name = name or p.stem
        src_path = str(p.resolve())
    else:
        raw = bytes(binary)
        drv_name = name or "macos_x64_slice"
        src_path = "<memory>"

    drv = load_driver_bytes(raw, name=drv_name, source_path=src_path, slice_arch="x86_64")
    if drv.fmt != "MACHO" or drv.arch != "x86_64":
        raise ValueError(
            f"Expected x86_64 Mach-O binary for {drv_name}, got fmt={drv.fmt!r}, arch={drv.arch!r}"
        )

    _apply_macho_x64_object_relocs(raw, drv)

    if entry_symbol is not None:
        key = entry_symbol.lstrip("_")
        if entry_symbol in drv.exports:
            target_entry_va = drv.exports[entry_symbol]
        elif key in drv.exports:
            target_entry_va = drv.exports[key]
        else:
            raise KeyError(
                f"Entry symbol {entry_symbol!r} not found in Mach-O exports: {sorted(drv.exports)}"
            )
    else:
        target_entry_va = drv.entry_va

    seed_set = {target_entry_va}
    for exp_va in drv.exports.values():
        if drv.is_code_va(exp_va):
            seed_set.add(exp_va)
    if extra_seeds:
        seed_set.update(extra_seeds)

    lifted = lift_x64_driver(
        drv,
        prefix="selfx64",
        extra_seeds=sorted(seed_set),
        embed_image=True,
        strict=True,
    )

    # SysV AMD64 integer argument registers: RDI, RSI, RDX, RCX, R8, R9
    arg_regs = ("X64_RDI", "X64_RSI", "X64_RDX", "X64_RCX", "X64_R8", "X64_R9")
    if len(args) > len(arg_regs):
        raise ValueError(f"At most {len(arg_regs)} register arguments supported, got {len(args)}")

    arg_assigns = [
        f"    cpu.r[{arg_regs[i]}] = 0x{int(val) & 0xFFFFFFFFFFFFFFFF:016x}ull;"
        for i, val in enumerate(args)
    ]

    scratch_setup: List[str] = []
    if scratch_bytes is not None and len(scratch_bytes) > 0:
        arr_bytes = ", ".join(f"0x{b:02x}" for b in scratch_bytes)
        scratch_setup = [
            f"    static uint8_t scratch_buf[{len(scratch_bytes)}] = {{ {arr_bytes} }};",
            f"    janus_x64_bus_map(&bus, 0x{scratch_va:016x}ull, sizeof(scratch_buf), scratch_buf, JANUS_MEM_RAM);",
        ]

    runner_lines = [
        lifted.c_source,
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "int main(void) {",
        "    static uint8_t stack_buf[65536];",
        "    uint8_t *img_rw = (uint8_t *)malloc(SELFX64_IMAGE_SIZE);",
        "    if (!img_rw) return 2;",
        "    memcpy(img_rw, selfx64_image_bytes, SELFX64_IMAGE_SIZE);",
        "    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "    janus_x64_bus_map(&bus, SELFX64_IMAGE_BASE, SELFX64_IMAGE_SIZE, img_rw, JANUS_MEM_RAM);",
        "    janus_x64_bus_map(&bus, 0x0000000000400000ull, sizeof(stack_buf), stack_buf, JANUS_MEM_RAM);",
        *scratch_setup,
        "    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "    cpu.bus = &bus;",
        "    cpu.r[X64_RSP] = 0x000000000040f000ull;",
        "    cpu.r[X64_RBP] = 0x000000000040f000ull;",
        "    cpu.rflags = 0x202ull;",
        *arg_assigns,
        f"    selfx64_call(&cpu, 0x{target_entry_va:016x}ull);",
        '    printf("JANUS_SELFX64 %llu %llu %u %u %d\\n",',
        "           (unsigned long long)cpu.r[X64_RAX],",
        "           (unsigned long long)cpu.block_count,",
        "           (unsigned)bus.fault_count,",
        "           (unsigned)bus.trap_count,",
        "           (int)cpu.halted);",
        "    free(img_rw);",
        "    return 0;",
        "}",
    ]

    with tempfile.TemporaryDirectory(prefix="janus_selfx64_") as td:
        td_p = Path(td)
        c_path = td_p / "selfx64_runner.c"
        bin_path = td_p / "selfx64_runner"
        c_path.write_text("\n".join(runner_lines))

        cc = subprocess.run(
            [
                "clang", "-arch", "arm64", "-O2",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(c_path), "-o", str(bin_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"ARM64 compile failed for self-hosted x86_64 slice:\n{cc.stderr}")

        run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
        if run.returncode != 0:
            raise RuntimeError(
                f"Self-hosted x86_64 ARM64 execution failed (rc={run.returncode}): {run.stderr}"
            )

    parsed: Optional[Tuple[int, int, int, int, int]] = None
    for line in run.stdout.splitlines():
        if line.startswith("JANUS_SELFX64 "):
            parts = line.split()
            if len(parts) == 6:
                parsed = (
                    int(parts[1]),
                    int(parts[2]),
                    int(parts[3]),
                    int(parts[4]),
                    int(parts[5]),
                )
                break
    if parsed is None:
        raise RuntimeError(f"Self-hosted x86_64 runner emitted no result line:\n{run.stdout}")

    guest_ret, blocks_executed, faults, traps, halted = parsed
    passed = (faults == 0 and traps == 0 and halted == 0 and blocks_executed > 0)

    return SelfHostedX64Result(
        arch="x86_64",
        host_arch=_host_arch_name(),
        rosetta_used=False,
        blocks_lifted=lifted.block_count,
        insns_lifted=lifted.insn_count,
        blocks_executed=blocks_executed,
        guest_ret=guest_ret,
        faults=faults,
        traps=traps,
        passed=passed,
        driver_name=drv.name,
        entry_va=target_entry_va,
        input_sha256=drv.sha256,
    )
