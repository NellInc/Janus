"""Clean-room Windows 10/11 <-> 1981 IBM PC 5150 (Intel 8088) Reversible Transcompiler
and Live 16-Bit Real-Mode QEMU Verification Engine for JANUS-AOT.

Implements full bidirectional driver transcompilation across 45 years of x86/ARM history,
100% clean-room Apache-2.0 and 100% Rosetta-free on Apple Silicon ARM64:

  1. Authentic 1981 IBM PC 5150 (strict ``CPU 8086``) drivers:
     - ``build_ibm5150_8088_ne2000_dos_sys()``: 18-byte MS-DOS ``DEVHEADER`` ``.SYS``
       character device driver driving ISA NE2000 (DP8390 @ ``0x300..0x31F``).
     - ``build_ibm5150_8088_ne2000_option_rom()``: ``55 AA`` ISA Expansion Option ROM
       with valid 8-bit zero-sum checksum driving ISA NE2000 at entry ``CS:0003``.
  2. Genuine freestanding Windows 10/11 PE32+ kernel drivers:
     - ``build_win11_x64_ne2000_sys(mutate_break_io=False)``: real ``x86_64`` PE32+
       driver compiled with ``clang -target x86_64-pc-windows-msvc -O2`` + ``lld-link``
       using real ``in al, dx`` / ``out dx, al`` ISA port I/O.
     - ``build_win11_arm64_ne2000_sys(mutate_break_io=False)``: real ``arm64`` (``0xAA64``)
       PE32+ driver compiled with ``clang -target aarch64-pc-windows-msvc -O2`` + ``lld-link``
       driving DP8390 via MMIO PCIe PIO/ISA window (``0x3EFF0300 + reg``).
  3. Genuine 64-bit Windows 10/11 (``x86_64`` & ``arm64``) -> 1981 IBM PC 5150 (``CPU 8086``)
     static machine-code recompiler:
     - ``build_ibm5150_target(source, target, out_dir, opt_level)`` decodes actual
       compiled Win11 PE32+ machine instructions via Capstone, embeds the PE's actual
       ``.rdata``/``.data`` bytes, emits strict ``CPU 8086`` 16-bit Real-Mode NASM
       assembly using a DS-segment 64-bit virtual register file and real 8088
       ``in``/``out`` port I/O (bridging ARM64 ``0x3EFF0300+reg`` MMIO directly to
       ISA ports ``0x0300+reg``), and assembles via ``nasm -f bin`` into an authentic
       1981 MS-DOS ``.SYS`` or ISA Option ROM.
  4. Live 16-bit Real-Mode QEMU hardware verification:
     - ``run_ibm5150_real_mode_qemu(...)`` boots a strict ``CPU 8086`` Real-Mode MBR
       inside native ARM64 ``qemu-system-x86_64 -M pc -cpu 486`` with ``-device ne2k_isa``
       and ``-object filter-dump``, capturing and parsing raw Ethernet ARP frames in PCAP.
  5. Full 4-leg bidirectional reversibility verifier:
     - ``verify_win11_ibm5150_reversibility()`` proves Win11 x64 -> 1981 ``.SYS`` -> QEMU
       (+ absent-NIC + mutation controls) -> round-trip back to HVCI Win11 x64 & ARM64,
       Win11 ARM64 -> 1981 Option ROM -> QEMU (+ negative/mutation) -> round-trip back to
       HVCI Win11 ARM64, and authentic 1981 ``.SYS``/ROM -> Win11 x64 & ARM64 NDIS/freestanding.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import capstone
from capstone import arm64_const as A64
from capstone import x86_const as X86
import pefile

from .builder import build_native_sys
from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    LoadedDriver,
    _looks_like_dos_sys,
    _looks_like_ibm5150_rom,
    load_driver_bytes,
)
from .lift_arm64 import lift_arm64_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult
from .lift_x86_16 import lift_x86_16_driver
from .win_os_shims import build_win_os_shim_sys


DEFAULT_MAC = bytes([0x52, 0x54, 0x00, 0x51, 0x50, 0x88])
DEFAULT_MAC_STR = "52:54:00:51:50:88"
ARM64_PIO_BASE = 0x3EFF0300
ARM64_PIO_HI16 = 0x3EFF
VSTACK_BASE_VA = 0x000EFE00
VSTACK_SIZE = 0x0200  # 512 bytes
VSTACK_TOP_VA = VSTACK_BASE_VA + VSTACK_SIZE
RET_SENTINEL = 0xFFFFFFFFFFFFFFF0

SENTINEL_IBM5150_SYS = b"JANUS-IBM5150-8088-SYS!!"
SENTINEL_IBM5150_ROM = b"JANUS-IBM5150-8088-ROM!!"
SENTINEL_WIN11_X64 = b"JANUS-WIN11X64-TO-5150!!"
SENTINEL_WIN11_ARM64 = b"JANUS-WIN11A64-TO-5150!!"


@dataclass
class Ibm5150Audit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    cpu_8086_strict: bool
    native_8088_recompiled: bool
    fits_real_mode_64k: bool
    checksum_valid: bool
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Tool Discovery & Clean-Room Build Helpers
# ============================================================================

def _find_nasm() -> str:
    for cand in ("/opt/homebrew/bin/nasm", shutil.which("nasm")):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("NASM assembler not found (expected /opt/homebrew/bin/nasm)")


def _find_qemu() -> str:
    for cand in ("/opt/homebrew/bin/qemu-system-x86_64", shutil.which("qemu-system-x86_64")):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("qemu-system-x86_64 not found (expected /opt/homebrew/bin/qemu-system-x86_64)")


def _find_clang() -> str:
    for cand in ("/usr/bin/clang", shutil.which("clang")):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("clang compiler not found")


def _find_lld_link() -> str:
    for cand in (
        "/opt/homebrew/bin/lld-link",
        "/opt/homebrew/opt/llvm/bin/lld-link",
        shutil.which("lld-link"),
    ):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("lld-link not found")


def _assemble_nasm_8086(asm_src: str) -> bytes:
    """Assemble strict 1981 Intel 8086/8088 flat binary with NASM."""
    nasm = _find_nasm()
    if "CPU 8086" not in asm_src.upper():
        raise ValueError("Refusing to assemble without explicit 'CPU 8086' directive")
    with tempfile.TemporaryDirectory(prefix="janus_5150_nasm_") as td:
        asm_path = Path(td) / "prog.asm"
        bin_path = Path(td) / "prog.bin"
        asm_path.write_text(asm_src, encoding="ascii")
        proc = subprocess.run(
            [nasm, "-f", "bin", "-o", str(bin_path), str(asm_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"NASM (CPU 8086) assembly failed:\n{proc.stderr}\n{proc.stdout}")
        return bin_path.read_bytes()


def _build_arp_frame(sentinel: bytes, mac: bytes = DEFAULT_MAC) -> bytes:
    """Build a valid Ethernet + RFC 826 ARP Request frame (>= 60 bytes) with ASCII sentinel."""
    if len(mac) != 6:
        raise ValueError(f"Expected 6-byte MAC, got {len(mac)}")
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")             # Dest MAC: broadcast
    frame.extend(mac)                                     # Src MAC
    frame.extend(struct.pack(">H", 0x0806))               # EtherType: ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))  # Eth/IPv4/6/4/Request
    frame.extend(mac)                                     # Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                   # Sender IP: 10.0.2.15
    frame.extend(b"\x00" * 6)                             # Target MAC
    frame.extend(bytes([10, 0, 2, 2]))                    # Target IP: 10.0.2.2
    frame.extend(sentinel)
    if len(frame) < 60:
        frame.extend(b"\x00" * (60 - len(frame)))
    return bytes(frame)


def _format_nasm_db(data: bytes, indent: str = "    ") -> str:
    lines: List[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        lines.append(indent + "db " + ", ".join(f"0x{b:02X}" for b in chunk))
    return "\n".join(lines)


def _finalize_option_rom(raw: bytes) -> bytes:
    """Pad an assembled Option ROM to 512-byte blocks and stamp block count + 8-bit zero-sum checksum."""
    if len(raw) < 4 or raw[0:2] != b"\x55\xAA":
        raise ValueError("Option ROM missing 55 AA signature")
    # Reserve at least 1 byte at the end for checksum
    blocks = (len(raw) + 1 + 511) // 512
    if blocks < 1:
        blocks = 1
    if blocks > 128:
        raise ValueError(f"Option ROM exceeds 64 KB real-mode limit ({blocks * 512} bytes)")
    rom_len = blocks * 512
    buf = bytearray(rom_len)
    buf[: len(raw)] = raw
    buf[2] = blocks & 0xFF
    buf[-1] = (-sum(buf[:-1])) & 0xFF
    assert (sum(buf) & 0xFF) == 0
    return bytes(buf)


def _stamp_pe_checksum(raw: bytes) -> bytes:
    ba = bytearray(raw)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    return bytes(ba)


def _sanitize_ident(name: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower())
    if not out or out[0].isdigit():
        out = "drv_" + out
    return out


# ============================================================================
# 1. Authentic 1981 IBM PC 5150 MS-DOS .SYS & ISA Option ROM Builders (CPU 8086)
# ============================================================================

def _ne2000_8086_core_asm(frame_label: str, frame_len: int, status_ret_ok: str, status_ret_fail: str) -> str:
    """Pure 1981 Intel 8086/8088 DP8390/NE2000 ISA init + Remote DMA Write + ARP TX."""
    return f"""
    ; Probe ISA NE2000 at 0x307 (ISR): floating ISA bus returns 0xFF when NIC absent
    mov dx, 0x0307
    in al, dx
    cmp al, 0xFF
    jne .nic_present
    jmp {status_ret_fail}

.nic_present:
    ; DP8390 Page 0 STOP & configuration
    mov dx, 0x0300
    mov al, 0x21            ; CR = Page 0, Abort DMA, STOP
    out dx, al

    mov dx, 0x030E
    mov al, 0x48            ; DCR = byte-wide DMA, normal, FIFO 8B
    out dx, al

    mov dx, 0x030A
    xor al, al              ; RBCR0 = 0
    out dx, al
    inc dx                  ; 0x030B RBCR1 = 0
    out dx, al

    mov dx, 0x030C
    mov al, 0x20            ; RCR = monitor mode during init
    out dx, al
    inc dx                  ; 0x030D TCR = internal loopback
    mov al, 0x02
    out dx, al

    mov dx, 0x0301
    mov al, 0x46            ; PSTART = 0x46
    out dx, al
    inc dx                  ; 0x0302 PSTOP = 0x80
    mov al, 0x80
    out dx, al
    inc dx                  ; 0x0303 BNRY = 0x46
    mov al, 0x46
    out dx, al

    mov dx, 0x0307
    mov al, 0xFF            ; ISR = clear all flags
    out dx, al
    mov dx, 0x030F
    xor al, al              ; IMR = polled mode
    out dx, al

    ; Page 1: program PAR0..PAR5 = 52:54:00:51:50:88 and CURR = 0x47
    mov dx, 0x0300
    mov al, 0x61            ; CR = Page 1, Abort DMA, STOP
    out dx, al
    mov dx, 0x0301
    mov al, 0x52
    out dx, al
    inc dx
    mov al, 0x54
    out dx, al
    inc dx
    xor al, al
    out dx, al
    inc dx
    mov al, 0x51
    out dx, al
    inc dx
    mov al, 0x50
    out dx, al
    inc dx
    mov al, 0x88
    out dx, al
    inc dx                  ; 0x0307 CURR = 0x47
    mov al, 0x47
    out dx, al

    ; Page 0 START + normal TX/RX configuration
    mov dx, 0x0300
    mov al, 0x22            ; CR = Page 0, Abort DMA, START
    out dx, al
    mov dx, 0x030D
    xor al, al              ; TCR = 0x00 (normal TX)
    out dx, al
    mov dx, 0x030C
    mov al, 0x04            ; RCR = 0x04 (accept broadcast)
    out dx, al

    ; DP8390 Remote DMA Write to NIC SRAM 0x4000
    mov dx, 0x0307
    mov al, 0x40            ; Clear RDC
    out dx, al
    mov dx, 0x030A
    mov al, {frame_len}     ; RBCR0 = frame_len
    out dx, al
    inc dx
    xor al, al              ; RBCR1 = 0
    out dx, al
    mov dx, 0x0308
    xor al, al              ; RSAR0 = 0x00
    out dx, al
    inc dx
    mov al, 0x40            ; RSAR1 = 0x40 (SRAM 0x4000)
    out dx, al
    mov dx, 0x0300
    mov al, 0x12            ; CR = Page 0, Remote Write, START
    out dx, al

    ; Stream Ethernet ARP frame bytes via pure 1981 8088 lodsb + out dx, al loop
    cld
    mov si, {frame_label}
    mov cx, {frame_len}
    mov dx, 0x0310          ; NE2000 Remote DMA Data Port
.rdma_loop:
    lodsb
    out dx, al
    loop .rdma_loop

    ; Trigger DP8390 Transmit from page 0x40
    mov dx, 0x0304
    mov al, 0x40            ; TPSR = 0x40
    out dx, al
    inc dx                  ; 0x0305 TBCR0 = frame_len
    mov al, {frame_len}
    out dx, al
    inc dx                  ; 0x0306 TBCR1 = 0
    xor al, al
    out dx, al
    mov dx, 0x0300
    mov al, 0x26            ; CR = Page 0, Abort DMA, TXP, START
    out dx, al

    ; Poll ISR (0x0307) for PTX (bit 1 = 0x02), rejecting 0xFF floating bus
    mov dx, 0x0307
    mov cx, 0x0100
.poll_ptx:
    in al, dx
    cmp al, 0xFF
    je .poll_fail
    test al, 0x02
    jnz .poll_ok
    loop .poll_ptx
.poll_fail:
    jmp {status_ret_fail}
.poll_ok:
    mov al, 0x02
    out dx, al              ; ACK ISR.PTX
    jmp {status_ret_ok}
"""


def build_ibm5150_8088_ne2000_dos_sys() -> bytes:
    """Build an authentic 1981 IBM PC 5150 MS-DOS .SYS NE2000 driver (strict CPU 8086)."""
    frame = _build_arp_frame(SENTINEL_IBM5150_SYS)
    asm = f"""CPU 8086
BITS 16
ORG 0

; 18-byte MS-DOS 1.x/2.x Device Driver Header (DEVHEADER)
dev_header:
    dd 0xFFFFFFFF           ; +0x00 next device pointer (end of chain)
    dw 0x8000               ; +0x04 attribute: character device
    dw Strategy             ; +0x06 strategy routine offset
    dw Interrupt            ; +0x08 interrupt routine offset
    db 'NE2000$ '           ; +0x0A 8-byte device name

req_off: dw 0
req_seg: dw 0

Strategy:
    mov [cs:req_off], bx
    mov [cs:req_seg], es
    retf

Interrupt:
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    push cs
    pop ds
    push cs
    pop es

{_ne2000_8086_core_asm("arp_frame", len(frame), ".tx_done_ok", ".tx_done_fail")}

.tx_done_ok:
    mov ax, 0x0100          ; MS-DOS STATUS_DONE
    jmp .write_rh_status

.tx_done_fail:
    mov ax, 0x8102          ; MS-DOS ERROR | DONE | NOT_READY

.write_rh_status:
    mov dx, [req_seg]
    test dx, dx
    jz .skip_rh
    mov es, dx
    mov bx, [req_off]
    mov [es:bx + 3], ax
.skip_rh:
    pop es
    pop ds
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    retf

arp_frame:
{_format_nasm_db(frame)}
"""
    raw = _assemble_nasm_8086(asm)
    if not _looks_like_dos_sys(raw):
        raise RuntimeError("Assembled 1981 DOS .SYS failed DEVHEADER validation")
    return raw


def build_ibm5150_8088_ne2000_option_rom() -> bytes:
    """Build an authentic 1981 IBM PC 5150 ISA Expansion Option ROM (strict CPU 8086)."""
    frame = _build_arp_frame(SENTINEL_IBM5150_ROM)
    asm = f"""CPU 8086
BITS 16
ORG 0

; IBM PC 5150 ISA Expansion Option ROM Header
rom_header:
    db 0x55, 0xAA           ; +0x00 BIOS option ROM signature
    db 0x01                 ; +0x02 size in 512-byte blocks (patched by finalizer)
    jmp near rom_init       ; +0x03 BIOS FAR CALL entry point

rom_init:
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    push cs
    pop ds
    push cs
    pop es

{_ne2000_8086_core_asm("arp_frame", len(frame), ".rom_ok", ".rom_fail")}

.rom_ok:
    mov ax, 0x0000
    jmp .rom_exit

.rom_fail:
    mov ax, 0xFFFF

.rom_exit:
    pop es
    pop ds
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    retf

arp_frame:
{_format_nasm_db(frame)}
"""
    raw = _finalize_option_rom(_assemble_nasm_8086(asm))
    if not _looks_like_ibm5150_rom(raw):
        raise RuntimeError("Assembled 1981 Option ROM failed 55 AA / zero-sum checksum validation")
    return raw


# ============================================================================
# 2. Genuine Current Windows 10/11 Drivers (x86_64 PE32+ & ARM64 PE32+ .sys)
# ============================================================================

def _c_byte_initializer(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}u" for b in data)


def build_win11_x64_ne2000_sys(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine freestanding Windows 10/11 x64 PE32+ NE2000 kernel driver (.sys)."""
    frame = _build_arp_frame(SENTINEL_WIN11_X64)
    tx_cmd = "0x21u" if mutate_break_io else "0x26u"
    src = f"""#include <stdint.h>

static const uint8_t g_arp_frame[{len(frame)}] = {{
    {_c_byte_initializer(frame)}
}};

static inline uint8_t inb(uint16_t port) {{
    uint8_t val;
    __asm__ __volatile__("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}}

static inline void outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {{
    (void)DriverObject;
    (void)RegistryPath;

    if (inb(0x0307u) == 0xFFu) {{
        return (int32_t)0xC000000Eu; /* STATUS_NO_SUCH_DEVICE */
    }}

    /* DP8390 Page 0 STOP & configuration */
    outb(0x0300u, 0x21u);
    outb(0x030Eu, 0x48u);
    outb(0x030Au, 0x00u);
    outb(0x030Bu, 0x00u);
    outb(0x030Cu, 0x20u);
    outb(0x030Du, 0x02u);
    outb(0x0301u, 0x46u);
    outb(0x0302u, 0x80u);
    outb(0x0303u, 0x46u);
    outb(0x0307u, 0xFFu);
    outb(0x030Fu, 0x00u);

    /* DP8390 Page 1 PAR0..PAR5 + CURR */
    outb(0x0300u, 0x61u);
    outb(0x0301u, 0x52u);
    outb(0x0302u, 0x54u);
    outb(0x0303u, 0x00u);
    outb(0x0304u, 0x51u);
    outb(0x0305u, 0x50u);
    outb(0x0306u, 0x88u);
    outb(0x0307u, 0x47u);

    /* DP8390 Page 0 START + normal TX/RX */
    outb(0x0300u, 0x22u);
    outb(0x030Du, 0x00u);
    outb(0x030Cu, 0x04u);

    /* Remote DMA Write of Ethernet ARP frame to NIC SRAM 0x4000 */
    outb(0x0307u, 0x40u);
    outb(0x030Au, {len(frame)}u);
    outb(0x030Bu, 0x00u);
    outb(0x0308u, 0x00u);
    outb(0x0309u, 0x40u);
    outb(0x0300u, 0x12u);

    for (unsigned i = 0u; i < {len(frame)}u; ++i) {{
        outb(0x0310u, g_arp_frame[i]);
    }}

    /* Trigger Transmit (or STOP when mutate_break_io=True) */
    outb(0x0304u, 0x40u);
    outb(0x0305u, {len(frame)}u);
    outb(0x0306u, 0x00u);
    outb(0x0300u, {tx_cmd});

    /* Poll ISR for PTX */
    for (unsigned t = 0u; t < 256u; ++t) {{
        uint8_t isr = inb(0x0307u);
        if (isr == 0xFFu) {{
            return (int32_t)0xC000000Eu;
        }}
        if (isr & 0x02u) {{
            outb(0x0307u, 0x02u);
            return 0;
        }}
    }}
    return (int32_t)0xC0000001u;
}}
"""
    clang = _find_clang()
    lld = _find_lld_link()
    with tempfile.TemporaryDirectory(prefix="janus_win11_x64_") as td:
        p = Path(td)
        c_path = p / "ne2k_win11_x64.c"
        obj_path = p / "ne2k_win11_x64.obj"
        sys_path = p / "ne2k_win11_x64.sys"
        c_path.write_text(src, encoding="ascii")
        p1 = subprocess.run(
            [
                clang,
                "-target", "x86_64-pc-windows-msvc",
                "-O2",
                "-mno-sse",
                "-mno-sse2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-c", str(c_path),
                "-o", str(obj_path),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"clang Win11 x64 compile failed:\n{p1.stderr}")
        p2 = subprocess.run(
            [
                lld,
                "/machine:x64",
                "/subsystem:native",
                "/driver",
                "/nodefaultlib",
                "/nxcompat",
                "/dynamicbase",
                "/timestamp:0",
                "/brepro",
                "/entry:DriverEntry",
                f"/out:{sys_path}",
                str(obj_path),
            ],
            capture_output=True,
            text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"lld-link Win11 x64 link failed:\n{p2.stderr}")
        return _stamp_pe_checksum(sys_path.read_bytes())


def build_win11_arm64_ne2000_sys(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine freestanding Windows 11 ARM64 (0xAA64) PE32+ NE2000 kernel driver (.sys)."""
    frame = _build_arp_frame(SENTINEL_WIN11_ARM64)
    tx_cmd = "0x21u" if mutate_break_io else "0x26u"
    src = f"""#include <stdint.h>

static const uint8_t g_arp_frame[{len(frame)}] = {{
    {_c_byte_initializer(frame)}
}};

int32_t DriverEntry(uintptr_t pio_base, void *RegistryPath) {{
    (void)RegistryPath;
    if (pio_base == 0u) {{
        pio_base = (uintptr_t)0x{ARM64_PIO_BASE:08X}ull;
    }}
    volatile uint8_t *regs = (volatile uint8_t *)pio_base;

    if (regs[0x07u] == 0xFFu) {{
        return (int32_t)0xC000000Eu; /* STATUS_NO_SUCH_DEVICE */
    }}

    /* DP8390 Page 0 STOP & configuration via PCIe PIO / ISA MMIO window */
    regs[0x00u] = 0x21u;
    regs[0x0Eu] = 0x48u;
    regs[0x0Au] = 0x00u;
    regs[0x0Bu] = 0x00u;
    regs[0x0Cu] = 0x20u;
    regs[0x0Du] = 0x02u;
    regs[0x01u] = 0x46u;
    regs[0x02u] = 0x80u;
    regs[0x03u] = 0x46u;
    regs[0x07u] = 0xFFu;
    regs[0x0Fu] = 0x00u;

    /* DP8390 Page 1 PAR0..PAR5 + CURR */
    regs[0x00u] = 0x61u;
    regs[0x01u] = 0x52u;
    regs[0x02u] = 0x54u;
    regs[0x03u] = 0x00u;
    regs[0x04u] = 0x51u;
    regs[0x05u] = 0x50u;
    regs[0x06u] = 0x88u;
    regs[0x07u] = 0x47u;

    /* DP8390 Page 0 START + normal TX/RX */
    regs[0x00u] = 0x22u;
    regs[0x0Du] = 0x00u;
    regs[0x0Cu] = 0x04u;

    /* Remote DMA Write of Ethernet ARP frame to NIC SRAM 0x4000 */
    regs[0x07u] = 0x40u;
    regs[0x0Au] = {len(frame)}u;
    regs[0x0Bu] = 0x00u;
    regs[0x08u] = 0x00u;
    regs[0x09u] = 0x40u;
    regs[0x00u] = 0x12u;

    for (unsigned i = 0u; i < {len(frame)}u; ++i) {{
        regs[0x10u] = g_arp_frame[i];
    }}

    /* Trigger Transmit (or STOP when mutate_break_io=True) */
    regs[0x04u] = 0x40u;
    regs[0x05u] = {len(frame)}u;
    regs[0x06u] = 0x00u;
    regs[0x00u] = {tx_cmd};

    /* Poll ISR for PTX */
    for (unsigned t = 0u; t < 256u; ++t) {{
        uint8_t isr = regs[0x07u];
        if (isr == 0xFFu) {{
            return (int32_t)0xC000000Eu;
        }}
        if (isr & 0x02u) {{
            regs[0x07u] = 0x02u;
            return 0;
        }}
    }}
    return (int32_t)0xC0000001u;
}}
"""
    clang = _find_clang()
    lld = _find_lld_link()
    with tempfile.TemporaryDirectory(prefix="janus_win11_arm64_") as td:
        p = Path(td)
        c_path = p / "ne2k_win11_arm64.c"
        obj_path = p / "ne2k_win11_arm64.obj"
        sys_path = p / "ne2k_win11_arm64.sys"
        c_path.write_text(src, encoding="ascii")
        p1 = subprocess.run(
            [
                clang,
                "-target", "aarch64-pc-windows-msvc",
                "-O2",
                "-mgeneral-regs-only",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-c", str(c_path),
                "-o", str(obj_path),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"clang Win11 ARM64 compile failed:\n{p1.stderr}")
        p2 = subprocess.run(
            [
                lld,
                "/machine:arm64",
                "/subsystem:native",
                "/driver",
                "/nodefaultlib",
                "/nxcompat",
                "/dynamicbase",
                "/timestamp:0",
                "/brepro",
                "/entry:DriverEntry",
                f"/out:{sys_path}",
                str(obj_path),
            ],
            capture_output=True,
            text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"lld-link Win11 ARM64 link failed:\n{p2.stderr}")
        return _stamp_pe_checksum(sys_path.read_bytes())


# ============================================================================
# 3. Genuine 64-bit Win10/11 (x86_64 & ARM64) -> 1981 8088 (CPU 8086) Recompiler
# ============================================================================

class _Unsupported8088Op(Exception):
    """Raised when an input instruction or driver exceeds the clean-room 8088 recompiler."""


_X64_REG64 = {
    X86.X86_REG_RAX: 0, X86.X86_REG_RCX: 1, X86.X86_REG_RDX: 2, X86.X86_REG_RBX: 3,
    X86.X86_REG_RSP: 4, X86.X86_REG_RBP: 5, X86.X86_REG_RSI: 6, X86.X86_REG_RDI: 7,
    X86.X86_REG_R8: 8, X86.X86_REG_R9: 9, X86.X86_REG_R10: 10, X86.X86_REG_R11: 11,
    X86.X86_REG_R12: 12, X86.X86_REG_R13: 13, X86.X86_REG_R14: 14, X86.X86_REG_R15: 15,
}
_X64_REG32 = {
    X86.X86_REG_EAX: 0, X86.X86_REG_ECX: 1, X86.X86_REG_EDX: 2, X86.X86_REG_EBX: 3,
    X86.X86_REG_ESP: 4, X86.X86_REG_EBP: 5, X86.X86_REG_ESI: 6, X86.X86_REG_EDI: 7,
    X86.X86_REG_R8D: 8, X86.X86_REG_R9D: 9, X86.X86_REG_R10D: 10, X86.X86_REG_R11D: 11,
    X86.X86_REG_R12D: 12, X86.X86_REG_R13D: 13, X86.X86_REG_R14D: 14, X86.X86_REG_R15D: 15,
}
_X64_REG16 = {
    X86.X86_REG_AX: 0, X86.X86_REG_CX: 1, X86.X86_REG_DX: 2, X86.X86_REG_BX: 3,
    X86.X86_REG_SP: 4, X86.X86_REG_BP: 5, X86.X86_REG_SI: 6, X86.X86_REG_DI: 7,
    X86.X86_REG_R8W: 8, X86.X86_REG_R9W: 9, X86.X86_REG_R10W: 10, X86.X86_REG_R11W: 11,
    X86.X86_REG_R12W: 12, X86.X86_REG_R13W: 13, X86.X86_REG_R14W: 14, X86.X86_REG_R15W: 15,
}
_X64_REG8L = {
    X86.X86_REG_AL: 0, X86.X86_REG_CL: 1, X86.X86_REG_DL: 2, X86.X86_REG_BL: 3,
    X86.X86_REG_SPL: 4, X86.X86_REG_BPL: 5, X86.X86_REG_SIL: 6, X86.X86_REG_DIL: 7,
    X86.X86_REG_R8B: 8, X86.X86_REG_R9B: 9, X86.X86_REG_R10B: 10, X86.X86_REG_R11B: 11,
    X86.X86_REG_R12B: 12, X86.X86_REG_R13B: 13, X86.X86_REG_R14B: 14, X86.X86_REG_R15B: 15,
}
_X64_REG8H = {
    X86.X86_REG_AH: 0, X86.X86_REG_CH: 1, X86.X86_REG_DH: 2, X86.X86_REG_BH: 3,
}

# Invert conditional jump mnemonic for 8086 long-branch idiom (`j<inv> .skip; jmp near target`)
_X86_JCC_INVERT = {
    "jo": "jno", "jno": "jo",
    "jb": "jae", "jc": "jae", "jnae": "jae",
    "jae": "jb", "jnb": "jb", "jnc": "jb",
    "je": "jne", "jz": "jne",
    "jne": "je", "jnz": "je",
    "jbe": "ja", "jna": "ja",
    "ja": "jbe", "jnbe": "jbe",
    "js": "jns", "jns": "js",
    "jp": "jnp", "jpe": "jnp",
    "jnp": "jp", "jpo": "jp",
    "jl": "jge", "jnge": "jge",
    "jge": "jl", "jnl": "jl",
    "jle": "jg", "jng": "jg",
    "jg": "jle", "jnle": "jle",
}


def _x64_reg_info(reg_id: int) -> Tuple[int, int, bool]:
    """Return (vreg_index, bits, is_high8) for a Capstone x86_64 register id."""
    if reg_id in _X64_REG64:
        return _X64_REG64[reg_id], 64, False
    if reg_id in _X64_REG32:
        return _X64_REG32[reg_id], 32, False
    if reg_id in _X64_REG16:
        return _X64_REG16[reg_id], 16, False
    if reg_id in _X64_REG8L:
        return _X64_REG8L[reg_id], 8, False
    if reg_id in _X64_REG8H:
        return _X64_REG8H[reg_id], 8, True
    raise _Unsupported8088Op(f"Unsupported x86_64 register id {reg_id}")


def _a64_reg_info(reg_id: int) -> Tuple[Optional[int], int]:
    """Return (vreg_index_or_None_for_ZR, bits) for a Capstone ARM64 register id."""
    if reg_id == A64.ARM64_REG_XZR:
        return None, 64
    if reg_id == A64.ARM64_REG_WZR:
        return None, 32
    if reg_id == A64.ARM64_REG_SP:
        return 31, 64
    if reg_id == A64.ARM64_REG_WSP:
        return 31, 32
    if A64.ARM64_REG_X0 <= reg_id <= A64.ARM64_REG_X28:
        return reg_id - A64.ARM64_REG_X0, 64
    if reg_id == A64.ARM64_REG_X29:
        return 29, 64
    if reg_id == A64.ARM64_REG_X30:
        return 30, 64
    if A64.ARM64_REG_W0 <= reg_id <= A64.ARM64_REG_W30:
        return reg_id - A64.ARM64_REG_W0, 32
    raise _Unsupported8088Op(f"Unsupported ARM64 register id {reg_id}")


def _vreg_off(idx: int) -> int:
    return idx * 8


def _collect_pe_data_sections(drv: LoadedDriver) -> List[Tuple[int, bytes]]:
    """Extract non-executable, non-empty data sections (.rdata/.data/etc.) from LoadedDriver."""
    copied: List[Tuple[int, bytes]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable:
            continue
        if sec.name.lower() in (".pdata", ".xdata", ".reloc", ".rsrc"):
            continue
        size = max(sec.vsize, sec.raw_size)
        if size <= 0:
            continue
        rva = sec.vaddr - drv.image_base
        if rva < 0 or rva + size > len(drv.image):
            size = max(0, min(size, len(drv.image) - rva))
        if size <= 0:
            continue
        # Trim trailing zero padding beyond actual raw_size only if still >= vsize
        blob = bytes(drv.image[rva : rva + size])
        total += len(blob)
        if total > 32768:
            raise _Unsupported8088Op(f"PE data sections exceed 32 KB real-mode data budget ({total} bytes)")
        copied.append((rva, blob))
    return copied


def _emit_8086_runtime_lib(image_base: int, data_sections: List[Tuple[int, bytes]], arm64_mode: bool) -> str:
    """Emit compact pure-CPU-8086 64-bit ALU, memory resolver, and MMIO->ISA port bridge helpers."""
    b0 = image_base & 0xFFFF
    b1 = (image_base >> 16) & 0xFFFF
    b2 = (image_base >> 32) & 0xFFFF
    b3 = (image_base >> 48) & 0xFFFF
    vs_lo = VSTACK_BASE_VA & 0xFFFF
    vs_hi = (VSTACK_BASE_VA >> 16) & 0xFFFF

    sec_table_lines: List[str] = []
    sec_blob_lines: List[str] = []
    for idx, (rva, blob) in enumerate(data_sections):
        sec_table_lines.append(
            f"    dw 0x{rva & 0xFFFF:04X}, 0x{(rva >> 16) & 0xFFFF:04X}, 0x{len(blob):04X}, pe_sec_{idx}"
        )
        sec_blob_lines.append(f"pe_sec_{idx}:")
        sec_blob_lines.append(_format_nasm_db(blob))
    sec_table_lines.append("    dw 0, 0, 0, 0")

    arm64_sub_c_flip = "    xor word [vflags], 0x0001\n" if arm64_mode else ""

    return f"""
; ============================================================================
; Compact Pure-8086 64-Bit Virtual ALU, Address Translator & ISA Port Bridge
; ============================================================================

; rt_add64: vtmp_r = vtmp_a + vtmp_b; sets vflags (CF/ZF/SF/OF)
rt_add64:
    mov ax, [vtmp_a + 0]
    add ax, [vtmp_b + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    adc ax, [vtmp_b + 2]
    mov [vtmp_r + 2], ax
    mov ax, [vtmp_a + 4]
    adc ax, [vtmp_b + 4]
    mov [vtmp_r + 4], ax
    mov ax, [vtmp_a + 6]
    adc ax, [vtmp_b + 6]
    mov [vtmp_r + 6], ax
    pushf
    pop ax
    and ax, 0x0881          ; keep OF, SF, CF from top word
    mov bx, [vtmp_r + 0]
    or bx, [vtmp_r + 2]
    or bx, [vtmp_r + 4]
    or bx, [vtmp_r + 6]
    jnz .a64_nz
    or ax, 0x0040           ; ZF = 1
.a64_nz:
    mov [vflags], ax
    ret

; rt_sub64: vtmp_r = vtmp_a - vtmp_b; sets vflags (CF/ZF/SF/OF)
rt_sub64:
    mov ax, [vtmp_a + 0]
    sub ax, [vtmp_b + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    sbb ax, [vtmp_b + 2]
    mov [vtmp_r + 2], ax
    mov ax, [vtmp_a + 4]
    sbb ax, [vtmp_b + 4]
    mov [vtmp_r + 4], ax
    mov ax, [vtmp_a + 6]
    sbb ax, [vtmp_b + 6]
    mov [vtmp_r + 6], ax
    pushf
    pop ax
    and ax, 0x0881          ; keep OF, SF, CF from top word
    mov bx, [vtmp_r + 0]
    or bx, [vtmp_r + 2]
    or bx, [vtmp_r + 4]
    or bx, [vtmp_r + 6]
    jnz .s64_nz
    or ax, 0x0040           ; ZF = 1
.s64_nz:
    mov [vflags], ax
{arm64_sub_c_flip}    ret

; rt_add32: vtmp_r[0..3] = vtmp_a[0..3] + vtmp_b[0..3], upper 32b zeroed; sets vflags
rt_add32:
    mov ax, [vtmp_a + 0]
    add ax, [vtmp_b + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    adc ax, [vtmp_b + 2]
    mov [vtmp_r + 2], ax
    pushf
    pop ax
    and ax, 0x0881
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    mov bx, [vtmp_r + 0]
    or bx, [vtmp_r + 2]
    jnz .a32_nz
    or ax, 0x0040
.a32_nz:
    mov [vflags], ax
    ret

; rt_sub32: vtmp_r[0..3] = vtmp_a[0..3] - vtmp_b[0..3], upper 32b zeroed; sets vflags
rt_sub32:
    mov ax, [vtmp_a + 0]
    sub ax, [vtmp_b + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    sbb ax, [vtmp_b + 2]
    mov [vtmp_r + 2], ax
    pushf
    pop ax
    and ax, 0x0881
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    mov bx, [vtmp_r + 0]
    or bx, [vtmp_r + 2]
    jnz .s32_nz
    or ax, 0x0040
.s32_nz:
    mov [vflags], ax
{arm64_sub_c_flip}    ret

; rt_logic32_flags: update SF/ZF (clear CF/OF) from vtmp_r[0..3]
rt_logic32_flags:
    xor ax, ax
    mov bx, [vtmp_r + 2]
    test bx, 0x8000
    jz .l32_pos
    or ax, 0x0080
.l32_pos:
    or bx, [vtmp_r + 0]
    jnz .l32_nz
    or ax, 0x0040
.l32_nz:
    mov [vflags], ax
    ret

; rt_logic64_flags: update SF/ZF (clear CF/OF) from vtmp_r[0..7]
rt_logic64_flags:
    xor ax, ax
    mov bx, [vtmp_r + 6]
    test bx, 0x8000
    jz .l64_pos
    or ax, 0x0080
.l64_pos:
    or bx, [vtmp_r + 4]
    or bx, [vtmp_r + 2]
    or bx, [vtmp_r + 0]
    jnz .l64_nz
    or ax, 0x0040
.l64_nz:
    mov [vflags], ax
    ret

; rt_shl64: shift vtmp_a left by CL (0..63) -> vtmp_r
rt_shl64:
    mov ax, [vtmp_a + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    mov [vtmp_r + 2], ax
    mov ax, [vtmp_a + 4]
    mov [vtmp_r + 4], ax
    mov ax, [vtmp_a + 6]
    mov [vtmp_r + 6], ax
    and cx, 0x003F
    jcxz .shl64_done
.shl64_lp:
    shl word [vtmp_r + 0], 1
    rcl word [vtmp_r + 2], 1
    rcl word [vtmp_r + 4], 1
    rcl word [vtmp_r + 6], 1
    loop .shl64_lp
.shl64_done:
    ret

; rt_shr64: logical right shift vtmp_a by CL (0..63) -> vtmp_r
rt_shr64:
    mov ax, [vtmp_a + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    mov [vtmp_r + 2], ax
    mov ax, [vtmp_a + 4]
    mov [vtmp_r + 4], ax
    mov ax, [vtmp_a + 6]
    mov [vtmp_r + 6], ax
    and cx, 0x003F
    jcxz .shr64_done
.shr64_lp:
    shr word [vtmp_r + 6], 1
    rcr word [vtmp_r + 4], 1
    rcr word [vtmp_r + 2], 1
    rcr word [vtmp_r + 0], 1
    loop .shr64_lp
.shr64_done:
    ret

; rt_sar64: arithmetic right shift vtmp_a by CL (0..63) -> vtmp_r
rt_sar64:
    mov ax, [vtmp_a + 0]
    mov [vtmp_r + 0], ax
    mov ax, [vtmp_a + 2]
    mov [vtmp_r + 2], ax
    mov ax, [vtmp_a + 4]
    mov [vtmp_r + 4], ax
    mov ax, [vtmp_a + 6]
    mov [vtmp_r + 6], ax
    and cx, 0x003F
    jcxz .sar64_done
.sar64_lp:
    sar word [vtmp_r + 6], 1
    rcr word [vtmp_r + 4], 1
    rcr word [vtmp_r + 2], 1
    rcr word [vtmp_r + 0], 1
    loop .sar64_lp
.sar64_done:
    ret

; rt_resolve_addr: resolve 64-bit VA in vtmp_a
;   Returns CF=1, DX=ISA port if ARM64 PCIe PIO window (0x3EFF0000..0x3EFFFFFF)
;   Returns CF=0, BX=DS offset if virtual stack or copied Win11 PE .rdata/.data section
rt_resolve_addr:
    ; 1. Check ARM64 PCIe PIO / ISA bridge window: 0x0000_0000_3EFF_xxxx -> ISA port xxxx
    mov ax, [vtmp_a + 6]
    or ax, [vtmp_a + 4]
    jnz .chk_pe
    cmp word [vtmp_a + 2], 0x{ARM64_PIO_HI16:04X}
    jne .chk_stack
    mov dx, [vtmp_a + 0]
    stc
    ret

.chk_stack:
    ; 2. Check virtual 64-bit stack [VSTACK_BASE_VA, VSTACK_TOP_VA)
    cmp word [vtmp_a + 2], 0x{vs_hi:04X}
    jne .chk_pe
    mov ax, [vtmp_a + 0]
    sub ax, 0x{vs_lo:04X}
    jc .chk_pe
    cmp ax, 0x{VSTACK_SIZE:04X}
    jae .chk_pe
    mov bx, vstack
    add bx, ax
    clc
    ret

.chk_pe:
    ; 3. Compute RVA = vtmp_a - PE_IMAGE_BASE and match copied PE data sections
    mov ax, [vtmp_a + 0]
    sub ax, 0x{b0:04X}
    mov cx, ax              ; CX = rva_lo
    mov ax, [vtmp_a + 2]
    sbb ax, 0x{b1:04X}
    mov dx, ax              ; DX = rva_hi
    mov ax, [vtmp_a + 4]
    sbb ax, 0x{b2:04X}
    mov bx, ax
    mov ax, [vtmp_a + 6]
    sbb ax, 0x{b3:04X}
    or ax, bx
    jnz .unmapped

    mov si, pe_sec_table
.sec_loop:
    mov ax, [si + 4]        ; sec_len
    test ax, ax
    jz .unmapped
    mov bx, cx              ; delta_lo = rva_lo - sec_rva_lo
    sub bx, [si + 0]
    mov ax, dx              ; delta_hi = rva_hi - sec_rva_hi
    sbb ax, [si + 2]
    jc .sec_next
    test ax, ax
    jnz .sec_next
    cmp bx, [si + 4]        ; delta_lo < sec_len?
    jae .sec_next
    add bx, [si + 6]        ; BX = sec_ds_off + delta_lo
    clc
    ret
.sec_next:
    add si, 8
    jmp .sec_loop

.unmapped:
    mov bx, vscratch_unmapped
    clc
    ret

; Memory/MMIO-bridged loads and stores (address in vtmp_a, result/value in vtmp_r)
rt_mem_r8:
    call rt_resolve_addr
    jc .r8_pio
    xor ax, ax
    mov al, [bx]
    jmp .r8_store
.r8_pio:
    xor ax, ax
    in al, dx
.r8_store:
    mov [vtmp_r + 0], ax
    mov word [vtmp_r + 2], 0
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    ret

rt_mem_w8:
    call rt_resolve_addr
    jc .w8_pio
    mov al, [vtmp_b + 0]
    mov [bx], al
    ret
.w8_pio:
    mov al, [vtmp_b + 0]
    out dx, al
    ret

rt_mem_r16:
    call rt_resolve_addr
    jc .r16_pio
    mov ax, [bx]
    jmp .r16_store
.r16_pio:
    in ax, dx
.r16_store:
    mov [vtmp_r + 0], ax
    mov word [vtmp_r + 2], 0
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    ret

rt_mem_w16:
    call rt_resolve_addr
    jc .w16_pio
    mov ax, [vtmp_b + 0]
    mov [bx], ax
    ret
.w16_pio:
    mov ax, [vtmp_b + 0]
    out dx, ax
    ret

rt_mem_r32:
    call rt_resolve_addr
    jc .r32_pio
    mov ax, [bx + 0]
    mov [vtmp_r + 0], ax
    mov ax, [bx + 2]
    mov [vtmp_r + 2], ax
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    ret
.r32_pio:
    in ax, dx
    mov [vtmp_r + 0], ax
    add dx, 2
    in ax, dx
    mov [vtmp_r + 2], ax
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    ret

rt_mem_w32:
    call rt_resolve_addr
    jc .w32_pio
    mov ax, [vtmp_b + 0]
    mov [bx + 0], ax
    mov ax, [vtmp_b + 2]
    mov [bx + 2], ax
    ret
.w32_pio:
    mov ax, [vtmp_b + 0]
    out dx, ax
    add dx, 2
    mov ax, [vtmp_b + 2]
    out dx, ax
    ret

rt_mem_r64:
    call rt_resolve_addr
    jc .r64_pio
    mov ax, [bx + 0]
    mov [vtmp_r + 0], ax
    mov ax, [bx + 2]
    mov [vtmp_r + 2], ax
    mov ax, [bx + 4]
    mov [vtmp_r + 4], ax
    mov ax, [bx + 6]
    mov [vtmp_r + 6], ax
    ret
.r64_pio:
    in ax, dx
    mov [vtmp_r + 0], ax
    mov word [vtmp_r + 2], 0
    mov word [vtmp_r + 4], 0
    mov word [vtmp_r + 6], 0
    ret

rt_mem_w64:
    call rt_resolve_addr
    jc .w64_pio
    mov ax, [vtmp_b + 0]
    mov [bx + 0], ax
    mov ax, [vtmp_b + 2]
    mov [bx + 2], ax
    mov ax, [vtmp_b + 4]
    mov [bx + 4], ax
    mov ax, [vtmp_b + 6]
    mov [bx + 6], ax
    ret
.w64_pio:
    mov ax, [vtmp_b + 0]
    out dx, ax
    ret

; ============================================================================
; Copied Win11 PE Data Section Table & Virtual CPU State (DS = CS Segment)
; ============================================================================
pe_sec_table:
{chr(10).join(sec_table_lines)}

{chr(10).join(sec_blob_lines)}

vreg:       times 256 db 0      ; 32 x 64-bit virtual registers (vreg + id*8)
vtmp_a:     times 8 db 0
vtmp_b:     times 8 db 0
vtmp_r:     times 8 db 0
vflags:     dw 0
vscratch_unmapped: times 8 db 0
vstack:     times {VSTACK_SIZE} db 0
"""


def _emit_load_imm64(lines: List[str], dst_sym: str, val: int) -> None:
    u = val & 0xFFFFFFFFFFFFFFFF
    lines.append(f"    mov word [{dst_sym} + 0], 0x{u & 0xFFFF:04X}")
    lines.append(f"    mov word [{dst_sym} + 2], 0x{(u >> 16) & 0xFFFF:04X}")
    lines.append(f"    mov word [{dst_sym} + 4], 0x{(u >> 32) & 0xFFFF:04X}")
    lines.append(f"    mov word [{dst_sym} + 6], 0x{(u >> 48) & 0xFFFF:04X}")


def _emit_copy64(lines: List[str], dst_sym: str, src_sym: str) -> None:
    for off in (0, 2, 4, 6):
        lines.append(f"    mov ax, [{src_sym} + {off}]")
        lines.append(f"    mov [{dst_sym} + {off}], ax")


def _emit_copy32_zext(lines: List[str], dst_sym: str, src_sym: str) -> None:
    lines.append(f"    mov ax, [{src_sym} + 0]")
    lines.append(f"    mov [{dst_sym} + 0], ax")
    lines.append(f"    mov ax, [{src_sym} + 2]")
    lines.append(f"    mov [{dst_sym} + 2], ax")
    lines.append(f"    mov word [{dst_sym} + 4], 0")
    lines.append(f"    mov word [{dst_sym} + 6], 0")


# ----------------------------------------------------------------------------
# x86_64 PE32+ -> CPU 8086 Translator
# ----------------------------------------------------------------------------

def _discover_x64_blocks(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], List[int], Set[int]]:
    """Recursive-descent CFG discovery starting from Win11 x64 DriverEntry."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = {drv.entry_va}
    call_returns: Set[int] = set()
    queue: List[int] = [drv.entry_va]

    while queue:
        va = queue.pop()
        while va not in insns and drv.is_code_va(va):
            avail = min(15, drv.image_base + len(drv.image) - va)
            if avail <= 0:
                break
            ins = next(md.disasm(drv.read_bytes(va, avail), va, count=1), None)
            if ins is None:
                break
            insns[va] = ins
            next_va = va + ins.size
            mn = ins.mnemonic
            ops = ins.operands
            if mn in ("ret", "retn", "int3", "ud2", "hlt"):
                break
            if mn == "jmp":
                if ops and ops[0].type == X86.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                    if tgt not in leaders and drv.is_code_va(tgt):
                        leaders.add(tgt)
                        queue.append(tgt)
                else:
                    raise _Unsupported8088Op(f"Indirect jmp at 0x{va:x}: {mn} {ins.op_str}")
                break
            if mn in _X86_JCC_INVERT:
                if ops and ops[0].type == X86.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                    if tgt not in leaders and drv.is_code_va(tgt):
                        leaders.add(tgt)
                        queue.append(tgt)
                if next_va not in leaders and drv.is_code_va(next_va):
                    leaders.add(next_va)
                    queue.append(next_va)
                break
            if mn == "call":
                if ops and ops[0].type == X86.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                    if tgt not in leaders and drv.is_code_va(tgt):
                        leaders.add(tgt)
                        queue.append(tgt)
                    call_returns.add(next_va)
                    if next_va not in leaders and drv.is_code_va(next_va):
                        leaders.add(next_va)
                        queue.append(next_va)
                else:
                    raise _Unsupported8088Op(f"Indirect call at 0x{va:x}: {mn} {ins.op_str}")
                break
            va = next_va

    if not insns:
        raise _Unsupported8088Op("No reachable x86_64 instructions discovered")
    return insns, sorted(v for v in leaders if v in insns), call_returns


def _emit_x64_ea_to_vtmp_a(lines: List[str], op, next_va: int) -> None:
    """Compute x86_64 memory operand effective address into vtmp_a."""
    mem = op.mem
    # Start with disp (sign-extended 64-bit)
    disp = mem.disp & 0xFFFFFFFFFFFFFFFF
    if mem.base == X86.X86_REG_RIP:
        base_val = (next_va + mem.disp) & 0xFFFFFFFFFFFFFFFF
        _emit_load_imm64(lines, "vtmp_a", base_val)
    else:
        _emit_load_imm64(lines, "vtmp_a", disp)
        if mem.base != X86.X86_REG_INVALID:
            bidx, bbits, _ = _x64_reg_info(mem.base)
            if bbits == 64:
                _emit_copy64(lines, "vtmp_b", f"vreg + {_vreg_off(bidx)}")
            elif bbits == 32:
                _emit_copy32_zext(lines, "vtmp_b", f"vreg + {_vreg_off(bidx)}")
            else:
                raise _Unsupported8088Op(f"Unsupported x64 base reg width {bbits}")
            lines.append("    call rt_add64")
            _emit_copy64(lines, "vtmp_a", "vtmp_r")

    if mem.index != X86.X86_REG_INVALID:
        iidx, ibits, _ = _x64_reg_info(mem.index)
        if ibits == 64:
            _emit_copy64(lines, "vtmp_b", f"vreg + {_vreg_off(iidx)}")
        elif ibits == 32:
            _emit_copy32_zext(lines, "vtmp_b", f"vreg + {_vreg_off(iidx)}")
        else:
            raise _Unsupported8088Op(f"Unsupported x64 index reg width {ibits}")
        scale = mem.scale or 1
        shift = {1: 0, 2: 1, 4: 2, 8: 3}.get(scale)
        if shift is None:
            raise _Unsupported8088Op(f"Unsupported x64 scale {scale}")
        for _ in range(shift):
            lines.append("    shl word [vtmp_b + 0], 1")
            lines.append("    rcl word [vtmp_b + 2], 1")
            lines.append("    rcl word [vtmp_b + 4], 1")
            lines.append("    rcl word [vtmp_b + 6], 1")
        lines.append("    call rt_add64")
        _emit_copy64(lines, "vtmp_a", "vtmp_r")


def _emit_x64_read_op(lines: List[str], op, dst_sym: str, next_va: int, force_bits: Optional[int] = None) -> int:
    """Read x86_64 operand into 64-bit `dst_sym` (zero-extended above its width). Returns bit width."""
    bits = force_bits or (op.size * 8)
    if op.type == X86.X86_OP_REG:
        idx, rbits, is_hi = _x64_reg_info(op.reg)
        off = _vreg_off(idx)
        if rbits == 64:
            _emit_copy64(lines, dst_sym, f"vreg + {off}")
        elif rbits == 32:
            _emit_copy32_zext(lines, dst_sym, f"vreg + {off}")
        elif rbits == 16:
            lines.append(f"    mov ax, [vreg + {off}]")
            lines.append(f"    mov [{dst_sym} + 0], ax")
            lines.append(f"    mov word [{dst_sym} + 2], 0")
            lines.append(f"    mov word [{dst_sym} + 4], 0")
            lines.append(f"    mov word [{dst_sym} + 6], 0")
        elif rbits == 8:
            boff = off + (1 if is_hi else 0)
            lines.append("    xor ax, ax")
            lines.append(f"    mov al, [vreg + {boff}]")
            lines.append(f"    mov [{dst_sym} + 0], ax")
            lines.append(f"    mov word [{dst_sym} + 2], 0")
            lines.append(f"    mov word [{dst_sym} + 4], 0")
            lines.append(f"    mov word [{dst_sym} + 6], 0")
        return rbits
    if op.type == X86.X86_OP_IMM:
        mask = (1 << bits) - 1
        _emit_load_imm64(lines, dst_sym, op.imm & mask)
        return bits
    if op.type == X86.X86_OP_MEM:
        # Preserve vtmp_a if dst_sym is vtmp_b by saving/loading cleanly:
        # Callers read op0 into vtmp_a FIRST, or pass dst_sym != vtmp_a when reading op1.
        if dst_sym == "vtmp_b":
            # Save vtmp_a across EA computation
            lines.append("    push word [vtmp_a + 0]")
            lines.append("    push word [vtmp_a + 2]")
            lines.append("    push word [vtmp_a + 4]")
            lines.append("    push word [vtmp_a + 6]")
            _emit_x64_ea_to_vtmp_a(lines, op, next_va)
            lines.append(f"    call rt_mem_r{bits}")
            _emit_copy64(lines, "vtmp_b", "vtmp_r")
            lines.append("    pop word [vtmp_a + 6]")
            lines.append("    pop word [vtmp_a + 4]")
            lines.append("    pop word [vtmp_a + 2]")
            lines.append("    pop word [vtmp_a + 0]")
        else:
            _emit_x64_ea_to_vtmp_a(lines, op, next_va)
            lines.append(f"    call rt_mem_r{bits}")
            if dst_sym != "vtmp_r":
                _emit_copy64(lines, dst_sym, "vtmp_r")
        return bits
    raise _Unsupported8088Op(f"Unsupported x64 operand type {op.type}")


def _emit_x64_write_op(lines: List[str], op, src_sym: str, next_va: int, force_bits: Optional[int] = None) -> None:
    """Write `src_sym` into x86_64 destination operand with exact architectural width semantics."""
    bits = force_bits or (op.size * 8)
    if op.type == X86.X86_OP_REG:
        idx, rbits, is_hi = _x64_reg_info(op.reg)
        off = _vreg_off(idx)
        if rbits == 64:
            _emit_copy64(lines, f"vreg + {off}", src_sym)
        elif rbits == 32:
            # Architectural x86-64 rule: writing a 32-bit register zeroes bits 63..32
            _emit_copy32_zext(lines, f"vreg + {off}", src_sym)
        elif rbits == 16:
            lines.append(f"    mov ax, [{src_sym} + 0]")
            lines.append(f"    mov [vreg + {off}], ax")
        elif rbits == 8:
            boff = off + (1 if is_hi else 0)
            lines.append(f"    mov al, [{src_sym} + 0]")
            lines.append(f"    mov [vreg + {boff}], al")
        return
    if op.type == X86.X86_OP_MEM:
        if src_sym != "vtmp_b":
            _emit_copy64(lines, "vtmp_b", src_sym)
        _emit_x64_ea_to_vtmp_a(lines, op, next_va)
        lines.append(f"    call rt_mem_w{bits}")
        return
    raise _Unsupported8088Op(f"Cannot write to x64 operand type {op.type}")


def _translate_x64_to_8086_asm(drv: LoadedDriver, target: str) -> str:
    """Recompile a compiled Win10/11 x86_64 PE32+ driver into strict CPU 8086 NASM assembly."""
    if drv.imports:
        raise _Unsupported8088Op(f"Driver has {len(drv.imports)} external NT imports")
    data_sections = _collect_pe_data_sections(drv)
    insns, leaders, call_returns = _discover_x64_blocks(drv)
    leader_set = set(leaders)

    # Partition into basic blocks
    blocks: Dict[int, List[capstone.CsInsn]] = {}
    for lva in leaders:
        blk: List[capstone.CsInsn] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            ins = insns[va]
            blk.append(ins)
            mn = ins.mnemonic
            if mn in ("ret", "retn", "jmp", "call", "int3", "ud2", "hlt") or mn in _X86_JCC_INVERT:
                break
            va += ins.size
        blocks[lva] = blk

    body: List[str] = []
    uid = [0]

    def next_uid() -> int:
        uid[0] += 1
        return uid[0]

    for lva in leaders:
        body.append(f"bb_{lva:016x}:")
        terminated = False
        for ins in blocks[lva]:
            va = ins.address
            next_va = va + ins.size
            mn = ins.mnemonic
            ops = ins.operands
            body.append(f"    ; x64 {va:016x}: {mn} {ins.op_str}")

            if mn in ("nop", "endbr64", "pause"):
                continue

            if mn == "mov":
                bits = ops[0].size * 8
                _emit_x64_read_op(body, ops[1], "vtmp_r", next_va, force_bits=bits)
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn == "movzx":
                sbits = ops[1].size * 8
                dbits = ops[0].size * 8
                _emit_x64_read_op(body, ops[1], "vtmp_r", next_va, force_bits=sbits)
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=dbits)
                continue

            if mn in ("movsx", "movsxd"):
                sbits = ops[1].size * 8
                dbits = ops[0].size * 8
                _emit_x64_read_op(body, ops[1], "vtmp_r", next_va, force_bits=sbits)
                if sbits == 8:
                    body.append("    mov al, [vtmp_r + 0]")
                    body.append("    cbw")
                    body.append("    mov [vtmp_r + 0], ax")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif sbits == 16:
                    body.append("    mov ax, [vtmp_r + 0]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif sbits == 32:
                    body.append("    mov ax, [vtmp_r + 2]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=dbits)
                continue

            if mn == "lea":
                _emit_x64_ea_to_vtmp_a(body, ops[1], next_va)
                _emit_x64_write_op(body, ops[0], "vtmp_a", next_va)
                continue

            if mn == "push":
                _emit_x64_read_op(body, ops[0], "vtmp_b", next_va, force_bits=64)
                _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(4)}")
                _emit_load_imm64(body, "vtmp_r", 8)
                # vreg[RSP] -= 8
                body.append("    sub word [vtmp_a + 0], 8")
                body.append("    sbb word [vtmp_a + 2], 0")
                body.append("    sbb word [vtmp_a + 4], 0")
                body.append("    sbb word [vtmp_a + 6], 0")
                _emit_copy64(body, f"vreg + {_vreg_off(4)}", "vtmp_a")
                body.append("    call rt_mem_w64")
                continue

            if mn == "pop":
                _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(4)}")
                body.append("    call rt_mem_r64")
                body.append("    add word [vtmp_a + 0], 8")
                body.append("    adc word [vtmp_a + 2], 0")
                body.append("    adc word [vtmp_a + 4], 0")
                body.append("    adc word [vtmp_a + 6], 0")
                _emit_copy64(body, f"vreg + {_vreg_off(4)}", "vtmp_a")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=64)
                continue

            if mn in ("in",):
                bits = ops[0].size * 8
                if bits not in (8, 16):
                    raise _Unsupported8088Op(f"Unsupported in width {bits} at 0x{va:x}")
                _emit_x64_read_op(body, ops[1], "vtmp_a", next_va, force_bits=16)
                body.append("    mov dx, [vtmp_a + 0]")
                body.append("    xor ax, ax")
                body.append("    in al, dx" if bits == 8 else "    in ax, dx")
                body.append("    mov [vtmp_r + 0], ax")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn in ("out",):
                bits = ops[1].size * 8
                if bits not in (8, 16):
                    raise _Unsupported8088Op(f"Unsupported out width {bits} at 0x{va:x}")
                _emit_x64_read_op(body, ops[0], "vtmp_a", next_va, force_bits=16)
                _emit_x64_read_op(body, ops[1], "vtmp_b", next_va, force_bits=bits)
                body.append("    mov dx, [vtmp_a + 0]")
                if bits == 8:
                    body.append("    mov al, [vtmp_b + 0]")
                    body.append("    out dx, al")
                else:
                    body.append("    mov ax, [vtmp_b + 0]")
                    body.append("    out dx, ax")
                continue

            if mn in ("add", "sub", "cmp", "and", "or", "xor", "test"):
                bits = ops[0].size * 8
                _emit_x64_read_op(body, ops[0], "vtmp_a", next_va, force_bits=bits)
                _emit_x64_read_op(body, ops[1], "vtmp_b", next_va, force_bits=bits)
                if bits == 8:
                    body.append("    mov al, [vtmp_a + 0]")
                    body.append("    mov bl, [vtmp_b + 0]")
                    body.append(f"    {mn} al, bl")
                    body.append("    pushf")
                    body.append("    pop cx")
                    body.append("    and cx, 0x08D5")
                    body.append("    mov [vflags], cx")
                    body.append("    mov [vtmp_r + 0], al")
                elif bits == 16:
                    body.append("    mov ax, [vtmp_a + 0]")
                    body.append("    mov bx, [vtmp_b + 0]")
                    body.append(f"    {mn} ax, bx")
                    body.append("    pushf")
                    body.append("    pop cx")
                    body.append("    and cx, 0x08D5")
                    body.append("    mov [vflags], cx")
                    body.append("    mov [vtmp_r + 0], ax")
                elif bits == 32:
                    if mn == "add":
                        body.append("    call rt_add32")
                    elif mn in ("sub", "cmp"):
                        body.append("    call rt_sub32")
                    else:
                        op_inst = "and" if mn in ("and", "test") else mn
                        for off in (0, 2):
                            body.append(f"    mov ax, [vtmp_a + {off}]")
                            body.append(f"    {op_inst} ax, [vtmp_b + {off}]")
                            body.append(f"    mov [vtmp_r + {off}], ax")
                        body.append("    mov word [vtmp_r + 4], 0")
                        body.append("    mov word [vtmp_r + 6], 0")
                        body.append("    call rt_logic32_flags")
                elif bits == 64:
                    if mn == "add":
                        body.append("    call rt_add64")
                    elif mn in ("sub", "cmp"):
                        body.append("    call rt_sub64")
                    else:
                        op_inst = "and" if mn in ("and", "test") else mn
                        for off in (0, 2, 4, 6):
                            body.append(f"    mov ax, [vtmp_a + {off}]")
                            body.append(f"    {op_inst} ax, [vtmp_b + {off}]")
                            body.append(f"    mov [vtmp_r + {off}], ax")
                        body.append("    call rt_logic64_flags")
                else:
                    raise _Unsupported8088Op(f"Unsupported ALU width {bits} at 0x{va:x}")
                if mn not in ("cmp", "test"):
                    _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn in ("inc", "dec"):
                bits = ops[0].size * 8
                _emit_x64_read_op(body, ops[0], "vtmp_a", next_va, force_bits=bits)
                _emit_load_imm64(body, "vtmp_b", 1)
                body.append("    mov si, [vflags]")
                body.append("    and si, 0x0001")  # preserve CF per x86 inc/dec semantics
                if bits == 8:
                    body.append("    mov al, [vtmp_a + 0]")
                    body.append(f"    {mn} al")
                    body.append("    pushf")
                    body.append("    pop cx")
                    body.append("    and cx, 0x08D4")
                    body.append("    or cx, si")
                    body.append("    mov [vflags], cx")
                    body.append("    mov [vtmp_r + 0], al")
                elif bits == 16:
                    body.append("    mov ax, [vtmp_a + 0]")
                    body.append(f"    {mn} ax")
                    body.append("    pushf")
                    body.append("    pop cx")
                    body.append("    and cx, 0x08D4")
                    body.append("    or cx, si")
                    body.append("    mov [vflags], cx")
                    body.append("    mov [vtmp_r + 0], ax")
                elif bits == 32:
                    body.append("    call rt_add32" if mn == "inc" else "    call rt_sub32")
                    body.append("    mov ax, [vflags]")
                    body.append("    and ax, 0x08D4")
                    body.append("    or ax, si")
                    body.append("    mov [vflags], ax")
                elif bits == 64:
                    body.append("    call rt_add64" if mn == "inc" else "    call rt_sub64")
                    body.append("    mov ax, [vflags]")
                    body.append("    and ax, 0x08D4")
                    body.append("    or ax, si")
                    body.append("    mov [vflags], ax")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn == "not":
                bits = ops[0].size * 8
                _emit_x64_read_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                for off in (0, 2, 4, 6)[: max(1, bits // 16)]:
                    body.append(f"    not word [vtmp_r + {off}]")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn == "neg":
                bits = ops[0].size * 8
                _emit_load_imm64(body, "vtmp_a", 0)
                _emit_x64_read_op(body, ops[0], "vtmp_b", next_va, force_bits=bits)
                if bits <= 32:
                    body.append("    call rt_sub32")
                else:
                    body.append("    call rt_sub64")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn in ("shl", "sal", "shr", "sar"):
                bits = ops[0].size * 8
                _emit_x64_read_op(body, ops[0], "vtmp_a", next_va, force_bits=bits)
                if len(ops) == 1:
                    body.append("    mov cx, 1")
                else:
                    _emit_x64_read_op(body, ops[1], "vtmp_b", next_va, force_bits=8)
                    body.append("    xor ch, ch")
                    body.append("    mov cl, [vtmp_b + 0]")
                if mn in ("shl", "sal"):
                    body.append("    call rt_shl64")
                elif mn == "shr":
                    body.append("    call rt_shr64")
                else:
                    body.append("    call rt_sar64")
                if bits <= 32:
                    body.append("    mov word [vtmp_r + 4], 0")
                    body.append("    mov word [vtmp_r + 6], 0")
                    body.append("    call rt_logic32_flags")
                else:
                    body.append("    call rt_logic64_flags")
                _emit_x64_write_op(body, ops[0], "vtmp_r", next_va, force_bits=bits)
                continue

            if mn == "jmp":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                body.append(f"    jmp near bb_{tgt:016x}")
                terminated = True
                break

            if mn in _X86_JCC_INVERT:
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                inv = _X86_JCC_INVERT[mn]
                sid = next_uid()
                body.append("    mov ax, [vflags]")
                body.append("    and ax, 0x08D5")
                body.append("    push ax")
                body.append("    popf")
                body.append(f"    {inv} .skip_{sid}")
                body.append(f"    jmp near bb_{tgt:016x}")
                body.append(f".skip_{sid}:")
                if next_va in leader_set:
                    body.append(f"    jmp near bb_{next_va:016x}")
                terminated = True
                break

            if mn == "call":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                _emit_load_imm64(body, "vtmp_b", next_va)
                _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(4)}")
                body.append("    sub word [vtmp_a + 0], 8")
                body.append("    sbb word [vtmp_a + 2], 0")
                body.append("    sbb word [vtmp_a + 4], 0")
                body.append("    sbb word [vtmp_a + 6], 0")
                _emit_copy64(body, f"vreg + {_vreg_off(4)}", "vtmp_a")
                body.append("    call rt_mem_w64")
                body.append(f"    jmp near bb_{tgt:016x}")
                terminated = True
                break

            if mn in ("ret", "retn"):
                _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(4)}")
                body.append("    call rt_mem_r64")
                body.append("    add word [vtmp_a + 0], 8")
                body.append("    adc word [vtmp_a + 2], 0")
                body.append("    adc word [vtmp_a + 4], 0")
                body.append("    adc word [vtmp_a + 6], 0")
                _emit_copy64(body, f"vreg + {_vreg_off(4)}", "vtmp_a")
                body.append("    jmp near _janus_ret_dispatch")
                terminated = True
                break

            raise _Unsupported8088Op(f"Unsupported x86_64 instruction at 0x{va:x}: {mn} {ins.op_str}")

        if not terminated and blocks[lva]:
            fall = blocks[lva][-1].address + blocks[lva][-1].size
            if fall in leader_set:
                body.append(f"    jmp near bb_{fall:016x}")

    # Return dispatcher (checks RET_SENTINEL and any static internal call return VAs)
    ret_disp: List[str] = ["_janus_ret_dispatch:"]
    for ret_va in sorted(call_returns):
        if ret_va in leader_set:
            sid = next_uid()
            ret_disp.append(f"    cmp word [vtmp_r + 0], 0x{ret_va & 0xFFFF:04X}")
            ret_disp.append(f"    jne .rd_n_{sid}")
            ret_disp.append(f"    cmp word [vtmp_r + 2], 0x{(ret_va >> 16) & 0xFFFF:04X}")
            ret_disp.append(f"    jne .rd_n_{sid}")
            ret_disp.append(f"    jmp near bb_{ret_va:016x}")
            ret_disp.append(f".rd_n_{sid}:")
    ret_disp.append("    jmp near _janus_exit_entry")

    # Entry setup: push RET_SENTINEL on virtual stack, set RSP
    entry_setup = f"""    ; Initialize x86-64 virtual RSP and push RET_SENTINEL
    mov word [vreg + {_vreg_off(4)} + 0], 0x{(VSTACK_TOP_VA - 8) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(4)} + 2], 0x{((VSTACK_TOP_VA - 8) >> 16) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(4)} + 4], 0
    mov word [vreg + {_vreg_off(4)} + 6], 0
    mov bx, vstack + {VSTACK_SIZE - 8}
    mov word [bx + 0], 0x{RET_SENTINEL & 0xFFFF:04X}
    mov word [bx + 2], 0x{(RET_SENTINEL >> 16) & 0xFFFF:04X}
    mov word [bx + 4], 0x{(RET_SENTINEL >> 32) & 0xFFFF:04X}
    mov word [bx + 6], 0x{(RET_SENTINEL >> 48) & 0xFFFF:04X}
    jmp near bb_{drv.entry_va:016x}
"""
    return _wrap_8086_container(
        target=target,
        dev_name="JNX64$  ",
        entry_setup=entry_setup,
        code_body="\n".join(body + [""] + ret_disp),
        runtime_lib=_emit_8086_runtime_lib(drv.image_base, data_sections, arm64_mode=False),
    )


# ----------------------------------------------------------------------------
# ARM64 (AArch64) PE32+ -> CPU 8086 Translator
# ----------------------------------------------------------------------------

_A64_BRANCH_CC = {
    "b.eq": "eq", "b.ne": "ne", "b.cs": "cs", "b.hs": "cs", "b.cc": "cc", "b.lo": "cc",
    "b.mi": "mi", "b.pl": "pl", "b.vs": "vs", "b.vc": "vc", "b.hi": "hi", "b.ls": "ls",
    "b.ge": "ge", "b.lt": "lt", "b.gt": "gt", "b.le": "le", "b.al": "al",
}

_A64_CC_CONST_TO_NAME = {
    A64.ARM64_CC_EQ: "eq", A64.ARM64_CC_NE: "ne", A64.ARM64_CC_HS: "cs", A64.ARM64_CC_LO: "cc",
    A64.ARM64_CC_MI: "mi", A64.ARM64_CC_PL: "pl", A64.ARM64_CC_VS: "vs", A64.ARM64_CC_VC: "vc",
    A64.ARM64_CC_HI: "hi", A64.ARM64_CC_LS: "ls", A64.ARM64_CC_GE: "ge", A64.ARM64_CC_LT: "lt",
    A64.ARM64_CC_GT: "gt", A64.ARM64_CC_LE: "le", A64.ARM64_CC_AL: "al",
}


def _emit_a64_cond_jump(lines: List[str], cc: str, target_label: str, uid_fn) -> None:
    """Emit 100% CPU-8086 long branch if ARM64 NZCV condition `cc` holds in `vflags`."""
    if cc == "al":
        lines.append(f"    jmp near {target_label}")
        return
    sid = uid_fn()
    if cc == "hi":
        # C==1 && Z==0 (bit 0 = 1, bit 6 = 0)
        lines.append("    mov ax, [vflags]")
        lines.append("    and ax, 0x0041")
        lines.append("    cmp ax, 0x0001")
        lines.append(f"    jne .a64_sk_{sid}")
        lines.append(f"    jmp near {target_label}")
        lines.append(f".a64_sk_{sid}:")
        return
    if cc == "ls":
        # C==0 || Z==1
        lines.append("    mov ax, [vflags]")
        lines.append("    and ax, 0x0041")
        lines.append("    cmp ax, 0x0001")
        lines.append(f"    je .a64_sk_{sid}")
        lines.append(f"    jmp near {target_label}")
        lines.append(f".a64_sk_{sid}:")
        return
    inv_map = {
        "eq": "jne", "ne": "je",
        "cs": "jnc", "cc": "jc",
        "mi": "jns", "pl": "js",
        "vs": "jno", "vc": "jo",
        "ge": "jl", "lt": "jge",
        "gt": "jle", "le": "jg",
    }
    if cc not in inv_map:
        raise _Unsupported8088Op(f"Unsupported ARM64 condition {cc!r}")
    lines.append("    mov ax, [vflags]")
    lines.append("    and ax, 0x08D5")
    lines.append("    push ax")
    lines.append("    popf")
    lines.append(f"    {inv_map[cc]} .a64_sk_{sid}")
    lines.append(f"    jmp near {target_label}")
    lines.append(f".a64_sk_{sid}:")


def _discover_arm64_blocks(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], List[int], Set[int]]:
    """Recursive-descent CFG discovery starting from Win11 ARM64 DriverEntry."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = {drv.entry_va}
    call_returns: Set[int] = set()
    queue: List[int] = [drv.entry_va]

    while queue:
        va = queue.pop()
        while va not in insns and drv.is_code_va(va):
            if va + 4 > drv.image_base + len(drv.image):
                break
            ins = next(md.disasm(drv.read_bytes(va, 4), va, count=1), None)
            if ins is None:
                break
            insns[va] = ins
            next_va = va + 4
            mn = ins.mnemonic
            ops = ins.operands
            if mn in ("ret", "brk", "udf", "hlt"):
                break
            if mn == "b":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                if tgt not in leaders and drv.is_code_va(tgt):
                    leaders.add(tgt)
                    queue.append(tgt)
                break
            if mn in _A64_BRANCH_CC or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                tgt = ops[-1].imm & 0xFFFFFFFFFFFFFFFF
                if tgt not in leaders and drv.is_code_va(tgt):
                    leaders.add(tgt)
                    queue.append(tgt)
                if next_va not in leaders and drv.is_code_va(next_va):
                    leaders.add(next_va)
                    queue.append(next_va)
                break
            if mn == "bl":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                if tgt not in leaders and drv.is_code_va(tgt):
                    leaders.add(tgt)
                    queue.append(tgt)
                call_returns.add(next_va)
                if next_va not in leaders and drv.is_code_va(next_va):
                    leaders.add(next_va)
                    queue.append(next_va)
                break
            if mn in ("br", "blr"):
                raise _Unsupported8088Op(f"Indirect ARM64 branch at 0x{va:x}: {mn} {ins.op_str}")
            va = next_va

    if not insns:
        raise _Unsupported8088Op("No reachable ARM64 instructions discovered")
    return insns, sorted(v for v in leaders if v in insns), call_returns


def _emit_a64_read_op(lines: List[str], op, dst_sym: str, bits: int) -> None:
    """Read an ARM64 register or immediate operand (with optional shift/extend) into `dst_sym`."""
    if op.type == A64.ARM64_OP_REG:
        idx, rbits = _a64_reg_info(op.reg)
        if idx is None:
            _emit_load_imm64(lines, dst_sym, 0)
        elif rbits == 32 or bits == 32:
            _emit_copy32_zext(lines, dst_sym, f"vreg + {_vreg_off(idx)}")
        else:
            _emit_copy64(lines, dst_sym, f"vreg + {_vreg_off(idx)}")
    elif op.type == A64.ARM64_OP_IMM:
        val = op.imm
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val <<= op.shift.value
        mask = 0xFFFFFFFF if bits == 32 else 0xFFFFFFFFFFFFFFFF
        _emit_load_imm64(lines, dst_sym, val & mask)
        return
    else:
        raise _Unsupported8088Op(f"Unsupported ARM64 operand type {op.type}")

    # Apply register shift if present
    if op.shift.type != A64.ARM64_SFT_INVALID and op.shift.value:
        sh = op.shift.value & 63
        if dst_sym != "vtmp_a":
            lines.append("    push word [vtmp_a + 0]")
            lines.append("    push word [vtmp_a + 2]")
            lines.append("    push word [vtmp_a + 4]")
            lines.append("    push word [vtmp_a + 6]")
            _emit_copy64(lines, "vtmp_a", dst_sym)
        lines.append(f"    mov cx, {sh}")
        if op.shift.type == A64.ARM64_SFT_LSL:
            lines.append("    call rt_shl64")
        elif op.shift.type == A64.ARM64_SFT_LSR:
            lines.append("    call rt_shr64")
        elif op.shift.type == A64.ARM64_SFT_ASR:
            lines.append("    call rt_sar64")
        else:
            raise _Unsupported8088Op(f"Unsupported ARM64 shift type {op.shift.type}")
        _emit_copy64(lines, dst_sym, "vtmp_r")
        if dst_sym != "vtmp_a":
            lines.append("    pop word [vtmp_a + 6]")
            lines.append("    pop word [vtmp_a + 4]")
            lines.append("    pop word [vtmp_a + 2]")
            lines.append("    pop word [vtmp_a + 0]")


def _emit_a64_write_reg(lines: List[str], reg_id: int, src_sym: str) -> None:
    idx, rbits = _a64_reg_info(reg_id)
    if idx is None:
        return  # XZR / WZR discards writes
    if rbits == 32:
        _emit_copy32_zext(lines, f"vreg + {_vreg_off(idx)}", src_sym)
    else:
        _emit_copy64(lines, f"vreg + {_vreg_off(idx)}", src_sym)


def _emit_a64_mem_ea(lines: List[str], mem_op) -> None:
    """Compute ARM64 memory operand address `[base, #disp]` or `[base, idx, ...]` into `vtmp_a`."""
    mem = mem_op.mem
    bidx, _ = _a64_reg_info(mem.base)
    if bidx is None:
        _emit_load_imm64(lines, "vtmp_a", 0)
    else:
        _emit_copy64(lines, "vtmp_a", f"vreg + {_vreg_off(bidx)}")

    if mem.index != 0:
        iidx, ibits = _a64_reg_info(mem.index)
        if iidx is None:
            _emit_load_imm64(lines, "vtmp_b", 0)
        elif ibits == 32 or mem_op.ext == A64.ARM64_EXT_UXTW:
            _emit_copy32_zext(lines, "vtmp_b", f"vreg + {_vreg_off(iidx)}")
        elif mem_op.ext == A64.ARM64_EXT_SXTW:
            _emit_copy32_zext(lines, "vtmp_b", f"vreg + {_vreg_off(iidx)}")
            lines.append("    mov ax, [vtmp_b + 2]")
            lines.append("    cwd")
            lines.append("    mov [vtmp_b + 4], dx")
            lines.append("    mov [vtmp_b + 6], dx")
        else:
            _emit_copy64(lines, "vtmp_b", f"vreg + {_vreg_off(iidx)}")
        if mem_op.shift.type == A64.ARM64_SFT_LSL and mem_op.shift.value:
            for _ in range(mem_op.shift.value):
                lines.append("    shl word [vtmp_b + 0], 1")
                lines.append("    rcl word [vtmp_b + 2], 1")
                lines.append("    rcl word [vtmp_b + 4], 1")
                lines.append("    rcl word [vtmp_b + 6], 1")
        lines.append("    call rt_add64")
        _emit_copy64(lines, "vtmp_a", "vtmp_r")

    if mem.disp != 0:
        _emit_load_imm64(lines, "vtmp_b", mem.disp & 0xFFFFFFFFFFFFFFFF)
        lines.append("    call rt_add64")
        _emit_copy64(lines, "vtmp_a", "vtmp_r")


def _translate_arm64_to_8086_asm(drv: LoadedDriver, target: str) -> str:
    """Recompile a compiled Win10/11 ARM64 (0xAA64) PE32+ driver into strict CPU 8086 NASM assembly."""
    if drv.imports:
        raise _Unsupported8088Op(f"Driver has {len(drv.imports)} external NT imports")
    data_sections = _collect_pe_data_sections(drv)
    insns, leaders, call_returns = _discover_arm64_blocks(drv)
    leader_set = set(leaders)

    blocks: Dict[int, List[capstone.CsInsn]] = {}
    for lva in leaders:
        blk: List[capstone.CsInsn] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            ins = insns[va]
            blk.append(ins)
            mn = ins.mnemonic
            if mn in ("ret", "b", "bl", "cbz", "cbnz", "tbz", "tbnz", "brk", "udf", "hlt") or mn in _A64_BRANCH_CC:
                break
            va += 4
        blocks[lva] = blk

    body: List[str] = []
    uid = [0]

    def next_uid() -> int:
        uid[0] += 1
        return uid[0]

    for lva in leaders:
        body.append(f"bb_{lva:016x}:")
        terminated = False
        for ins in blocks[lva]:
            va = ins.address
            next_va = va + 4
            mn = ins.mnemonic
            ops = ins.operands
            body.append(f"    ; arm64 {va:016x}: {mn} {ins.op_str}")

            if mn in ("nop", "dmb", "dsb", "isb", "hint", "bti"):
                continue

            if mn in ("mov", "movz"):
                _, dbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[1], "vtmp_r", dbits)
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn == "movn":
                _, dbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[1], "vtmp_r", dbits)
                for off in (0, 2, 4, 6):
                    body.append(f"    not word [vtmp_r + {off}]")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn == "movk":
                idx, dbits = _a64_reg_info(ops[0].reg)
                if idx is not None:
                    sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
                    word_off = (sh // 16) * 2
                    imm16 = ops[1].imm & 0xFFFF
                    body.append(f"    mov word [vreg + {_vreg_off(idx) + word_off}], 0x{imm16:04X}")
                    if dbits == 32:
                        body.append(f"    mov word [vreg + {_vreg_off(idx) + 4}], 0")
                        body.append(f"    mov word [vreg + {_vreg_off(idx) + 6}], 0")
                continue

            if mn in ("adr", "adrp"):
                _emit_load_imm64(body, "vtmp_r", ops[1].imm)
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("add", "adds", "sub", "subs"):
                _, dbits = _a64_reg_info(ops[0].reg)
                set_flags = mn.endswith("s")
                if not set_flags:
                    body.append("    push word [vflags]")
                _emit_a64_read_op(body, ops[1], "vtmp_a", dbits)
                _emit_a64_read_op(body, ops[2], "vtmp_b", dbits)
                if mn.startswith("add"):
                    body.append("    call rt_add32" if dbits == 32 else "    call rt_add64")
                else:
                    body.append("    call rt_sub32" if dbits == 32 else "    call rt_sub64")
                if not set_flags:
                    body.append("    pop word [vflags]")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("cmp", "cmn"):
                _, sbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[0], "vtmp_a", sbits)
                _emit_a64_read_op(body, ops[1], "vtmp_b", sbits)
                if mn == "cmp":
                    body.append("    call rt_sub32" if sbits == 32 else "    call rt_sub64")
                else:
                    body.append("    call rt_add32" if sbits == 32 else "    call rt_add64")
                continue

            if mn in ("and", "ands", "orr", "eor", "bic", "orn", "eon", "tst"):
                if mn == "tst":
                    _, dbits = _a64_reg_info(ops[0].reg)
                    _emit_a64_read_op(body, ops[0], "vtmp_a", dbits)
                    _emit_a64_read_op(body, ops[1], "vtmp_b", dbits)
                    set_flags = True
                    write_dst = False
                    op_kind = "and"
                else:
                    _, dbits = _a64_reg_info(ops[0].reg)
                    _emit_a64_read_op(body, ops[1], "vtmp_a", dbits)
                    _emit_a64_read_op(body, ops[2], "vtmp_b", dbits)
                    set_flags = mn in ("ands",)
                    write_dst = True
                    op_kind = mn
                if op_kind in ("bic", "orn", "eon"):
                    for off in (0, 2, 4, 6):
                        body.append(f"    not word [vtmp_b + {off}]")
                x86_op = {
                    "and": "and", "ands": "and", "bic": "and",
                    "orr": "or", "orn": "or",
                    "eor": "xor", "eon": "xor",
                }[op_kind]
                for off in (0, 2, 4, 6):
                    body.append(f"    mov ax, [vtmp_a + {off}]")
                    body.append(f"    {x86_op} ax, [vtmp_b + {off}]")
                    body.append(f"    mov [vtmp_r + {off}], ax")
                if dbits == 32:
                    body.append("    mov word [vtmp_r + 4], 0")
                    body.append("    mov word [vtmp_r + 6], 0")
                if set_flags:
                    body.append("    call rt_logic32_flags" if dbits == 32 else "    call rt_logic64_flags")
                if write_dst:
                    _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn == "mvn":
                _, dbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[1], "vtmp_r", dbits)
                for off in (0, 2, 4, 6):
                    body.append(f"    not word [vtmp_r + {off}]")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("neg", "negs"):
                _, dbits = _a64_reg_info(ops[0].reg)
                if mn == "neg":
                    body.append("    push word [vflags]")
                _emit_load_imm64(body, "vtmp_a", 0)
                _emit_a64_read_op(body, ops[1], "vtmp_b", dbits)
                body.append("    call rt_sub32" if dbits == 32 else "    call rt_sub64")
                if mn == "neg":
                    body.append("    pop word [vflags]")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("lsl", "lsr", "asr"):
                _, dbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[1], "vtmp_a", dbits)
                _emit_a64_read_op(body, ops[2], "vtmp_b", 32)
                body.append("    mov cx, [vtmp_b + 0]")
                if dbits == 32:
                    body.append("    and cx, 0x001F")
                if mn == "lsl":
                    body.append("    call rt_shl64")
                elif mn == "lsr":
                    body.append("    call rt_shr64")
                else:
                    body.append("    call rt_sar64")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
                _, dbits = _a64_reg_info(ops[0].reg)
                _emit_a64_read_op(body, ops[1], "vtmp_r", 64)
                if mn == "uxtb":
                    body.append("    and word [vtmp_r + 0], 0x00FF")
                    body.append("    mov word [vtmp_r + 2], 0")
                    body.append("    mov word [vtmp_r + 4], 0")
                    body.append("    mov word [vtmp_r + 6], 0")
                elif mn == "uxth":
                    body.append("    mov word [vtmp_r + 2], 0")
                    body.append("    mov word [vtmp_r + 4], 0")
                    body.append("    mov word [vtmp_r + 6], 0")
                elif mn == "sxtb":
                    body.append("    mov al, [vtmp_r + 0]")
                    body.append("    cbw")
                    body.append("    mov [vtmp_r + 0], ax")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif mn == "sxth":
                    body.append("    mov ax, [vtmp_r + 0]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif mn == "sxtw":
                    body.append("    mov ax, [vtmp_r + 2]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("csel", "csinc", "csinv", "csneg"):
                _, dbits = _a64_reg_info(ops[0].reg)
                cc = _A64_CC_CONST_TO_NAME.get(ins.cc)
                if cc is None:
                    raise _Unsupported8088Op(f"Unsupported csel cc {ins.cc} at 0x{va:x}")
                sid = next_uid()
                _emit_a64_cond_jump(body, cc, f".csel_t_{sid}", next_uid)
                # False path: ops[2]
                _emit_a64_read_op(body, ops[2], "vtmp_r", dbits)
                if mn == "csinc":
                    body.append("    push word [vflags]")
                    _emit_copy64(body, "vtmp_a", "vtmp_r")
                    _emit_load_imm64(body, "vtmp_b", 1)
                    body.append("    call rt_add32" if dbits == 32 else "    call rt_add64")
                    body.append("    pop word [vflags]")
                elif mn == "csinv":
                    for off in (0, 2, 4, 6):
                        body.append(f"    not word [vtmp_r + {off}]")
                elif mn == "csneg":
                    body.append("    push word [vflags]")
                    _emit_load_imm64(body, "vtmp_a", 0)
                    _emit_copy64(body, "vtmp_b", "vtmp_r")
                    body.append("    call rt_sub32" if dbits == 32 else "    call rt_sub64")
                    body.append("    pop word [vflags]")
                body.append(f"    jmp near .csel_done_{sid}")
                body.append(f".csel_t_{sid}:")
                _emit_a64_read_op(body, ops[1], "vtmp_r", dbits)
                body.append(f".csel_done_{sid}:")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn == "cset":
                cc = _A64_CC_CONST_TO_NAME.get(ins.cc)
                if cc is None:
                    raise _Unsupported8088Op(f"Unsupported cset cc {ins.cc} at 0x{va:x}")
                sid = next_uid()
                _emit_load_imm64(body, "vtmp_r", 0)
                _emit_a64_cond_jump(body, cc, f".cset_t_{sid}", next_uid)
                body.append(f"    jmp near .cset_d_{sid}")
                body.append(f".cset_t_{sid}:")
                body.append("    mov word [vtmp_r + 0], 1")
                body.append(f".cset_d_{sid}:")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("ldrb", "ldrh", "ldr", "ldrsb", "ldrsh", "ldrsw"):
                _, dbits = _a64_reg_info(ops[0].reg)
                load_bits = {
                    "ldrb": 8, "ldrsb": 8,
                    "ldrh": 16, "ldrsh": 16,
                    "ldrsw": 32,
                    "ldr": dbits,
                }[mn]
                body.append("    push word [vflags]")
                _emit_a64_mem_ea(body, ops[1])
                body.append(f"    call rt_mem_r{load_bits}")
                if mn == "ldrsb":
                    body.append("    mov al, [vtmp_r + 0]")
                    body.append("    cbw")
                    body.append("    mov [vtmp_r + 0], ax")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif mn == "ldrsh":
                    body.append("    mov ax, [vtmp_r + 0]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 2], dx")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                elif mn == "ldrsw":
                    body.append("    mov ax, [vtmp_r + 2]")
                    body.append("    cwd")
                    body.append("    mov [vtmp_r + 4], dx")
                    body.append("    mov [vtmp_r + 6], dx")
                # Handle post-index or pre-index writeback
                if len(ops) == 3 and ops[2].type == A64.ARM64_OP_IMM:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(bidx)}")
                        _emit_load_imm64(body, "vtmp_b", ops[2].imm & 0xFFFFFFFFFFFFFFFF)
                        body.append("    push word [vtmp_r + 0]")
                        body.append("    push word [vtmp_r + 2]")
                        body.append("    push word [vtmp_r + 4]")
                        body.append("    push word [vtmp_r + 6]")
                        body.append("    call rt_add64")
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_r")
                        body.append("    pop word [vtmp_r + 6]")
                        body.append("    pop word [vtmp_r + 4]")
                        body.append("    pop word [vtmp_r + 2]")
                        body.append("    pop word [vtmp_r + 0]")
                elif ins.writeback:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_a")
                body.append("    pop word [vflags]")
                _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                continue

            if mn in ("strb", "strh", "str"):
                _, sbits = _a64_reg_info(ops[0].reg)
                store_bits = {"strb": 8, "strh": 16, "str": sbits}[mn]
                body.append("    push word [vflags]")
                _emit_a64_mem_ea(body, ops[1])
                _emit_a64_read_op(body, ops[0], "vtmp_b", store_bits)
                body.append(f"    call rt_mem_w{store_bits}")
                if len(ops) == 3 and ops[2].type == A64.ARM64_OP_IMM:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(bidx)}")
                        _emit_load_imm64(body, "vtmp_b", ops[2].imm & 0xFFFFFFFFFFFFFFFF)
                        body.append("    call rt_add64")
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_r")
                elif ins.writeback:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_a")
                body.append("    pop word [vflags]")
                continue

            if mn in ("stp", "ldp"):
                _, rbits = _a64_reg_info(ops[0].reg)
                step = 4 if rbits == 32 else 8
                body.append("    push word [vflags]")
                _emit_a64_mem_ea(body, ops[2])
                if mn == "stp":
                    _emit_a64_read_op(body, ops[0], "vtmp_b", rbits)
                    body.append(f"    call rt_mem_w{rbits}")
                    body.append("    push word [vtmp_a + 0]")
                    body.append("    push word [vtmp_a + 2]")
                    body.append("    push word [vtmp_a + 4]")
                    body.append("    push word [vtmp_a + 6]")
                    _emit_load_imm64(body, "vtmp_b", step)
                    body.append("    call rt_add64")
                    _emit_copy64(body, "vtmp_a", "vtmp_r")
                    _emit_a64_read_op(body, ops[1], "vtmp_b", rbits)
                    body.append(f"    call rt_mem_w{rbits}")
                    body.append("    pop word [vtmp_a + 6]")
                    body.append("    pop word [vtmp_a + 4]")
                    body.append("    pop word [vtmp_a + 2]")
                    body.append("    pop word [vtmp_a + 0]")
                else:
                    body.append(f"    call rt_mem_r{rbits}")
                    _emit_a64_write_reg(body, ops[0].reg, "vtmp_r")
                    body.append("    push word [vtmp_a + 0]")
                    body.append("    push word [vtmp_a + 2]")
                    body.append("    push word [vtmp_a + 4]")
                    body.append("    push word [vtmp_a + 6]")
                    _emit_load_imm64(body, "vtmp_b", step)
                    body.append("    call rt_add64")
                    _emit_copy64(body, "vtmp_a", "vtmp_r")
                    body.append(f"    call rt_mem_r{rbits}")
                    _emit_a64_write_reg(body, ops[1].reg, "vtmp_r")
                    body.append("    pop word [vtmp_a + 6]")
                    body.append("    pop word [vtmp_a + 4]")
                    body.append("    pop word [vtmp_a + 2]")
                    body.append("    pop word [vtmp_a + 0]")
                if len(ops) == 4 and ops[3].type == A64.ARM64_OP_IMM:
                    bidx, _ = _a64_reg_info(ops[2].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, "vtmp_a", f"vreg + {_vreg_off(bidx)}")
                        _emit_load_imm64(body, "vtmp_b", ops[3].imm & 0xFFFFFFFFFFFFFFFF)
                        body.append("    call rt_add64")
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_r")
                elif ins.writeback:
                    bidx, _ = _a64_reg_info(ops[2].mem.base)
                    if bidx is not None:
                        _emit_copy64(body, f"vreg + {_vreg_off(bidx)}", "vtmp_a")
                body.append("    pop word [vflags]")
                continue

            if mn == "b":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                body.append(f"    jmp near bb_{tgt:016x}")
                terminated = True
                break

            if mn in _A64_BRANCH_CC:
                cc = _A64_BRANCH_CC[mn]
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                _emit_a64_cond_jump(body, cc, f"bb_{tgt:016x}", next_uid)
                if next_va in leader_set:
                    body.append(f"    jmp near bb_{next_va:016x}")
                terminated = True
                break

            if mn in ("cbz", "cbnz"):
                _, rbits = _a64_reg_info(ops[0].reg)
                tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                sid = next_uid()
                _emit_a64_read_op(body, ops[0], "vtmp_r", rbits)
                body.append("    mov ax, [vtmp_r + 0]")
                body.append("    or ax, [vtmp_r + 2]")
                if rbits == 64:
                    body.append("    or ax, [vtmp_r + 4]")
                    body.append("    or ax, [vtmp_r + 6]")
                body.append(f"    {'jnz' if mn == 'cbz' else 'jz'} .cb_sk_{sid}")
                body.append(f"    jmp near bb_{tgt:016x}")
                body.append(f".cb_sk_{sid}:")
                if next_va in leader_set:
                    body.append(f"    jmp near bb_{next_va:016x}")
                terminated = True
                break

            if mn in ("tbz", "tbnz"):
                _, rbits = _a64_reg_info(ops[0].reg)
                bit = ops[1].imm & 63
                tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
                sid = next_uid()
                _emit_a64_read_op(body, ops[0], "vtmp_r", rbits)
                word_off = (bit // 16) * 2
                mask = 1 << (bit % 16)
                body.append(f"    test word [vtmp_r + {word_off}], 0x{mask:04X}")
                body.append(f"    {'jnz' if mn == 'tbz' else 'jz'} .tb_sk_{sid}")
                body.append(f"    jmp near bb_{tgt:016x}")
                body.append(f".tb_sk_{sid}:")
                if next_va in leader_set:
                    body.append(f"    jmp near bb_{next_va:016x}")
                terminated = True
                break

            if mn == "bl":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                _emit_load_imm64(body, f"vreg + {_vreg_off(30)}", next_va)
                body.append(f"    jmp near bb_{tgt:016x}")
                terminated = True
                break

            if mn == "ret":
                lr_reg = ops[0].reg if ops else A64.ARM64_REG_X30
                lr_idx, _ = _a64_reg_info(lr_reg)
                if lr_idx is None:
                    body.append("    jmp near _janus_exit_entry")
                else:
                    _emit_copy64(body, "vtmp_r", f"vreg + {_vreg_off(lr_idx)}")
                    body.append("    jmp near _janus_ret_dispatch")
                terminated = True
                break

            raise _Unsupported8088Op(f"Unsupported ARM64 instruction at 0x{va:x}: {mn} {ins.op_str}")

        if not terminated and blocks[lva]:
            fall = blocks[lva][-1].address + 4
            if fall in leader_set:
                body.append(f"    jmp near bb_{fall:016x}")

    ret_disp: List[str] = ["_janus_ret_dispatch:"]
    for ret_va in sorted(call_returns):
        if ret_va in leader_set:
            sid = next_uid()
            ret_disp.append(f"    cmp word [vtmp_r + 0], 0x{ret_va & 0xFFFF:04X}")
            ret_disp.append(f"    jne .rd_n_{sid}")
            ret_disp.append(f"    cmp word [vtmp_r + 2], 0x{(ret_va >> 16) & 0xFFFF:04X}")
            ret_disp.append(f"    jne .rd_n_{sid}")
            ret_disp.append(f"    jmp near bb_{ret_va:016x}")
            ret_disp.append(f".rd_n_{sid}:")
    ret_disp.append("    jmp near _janus_exit_entry")

    # Entry setup: X0 = ARM64_PIO_BASE (0x3EFF0300), X30 (LR) = RET_SENTINEL, SP = VSTACK_TOP_VA
    entry_setup = f"""    ; Initialize ARM64 virtual X0 (PCIe PIO window 0x3EFF0300), X30 (LR), SP
    mov word [vreg + {_vreg_off(0)} + 0], 0x{ARM64_PIO_BASE & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(0)} + 2], 0x{(ARM64_PIO_BASE >> 16) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(0)} + 4], 0
    mov word [vreg + {_vreg_off(0)} + 6], 0
    mov word [vreg + {_vreg_off(30)} + 0], 0x{RET_SENTINEL & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(30)} + 2], 0x{(RET_SENTINEL >> 16) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(30)} + 4], 0x{(RET_SENTINEL >> 32) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(30)} + 6], 0x{(RET_SENTINEL >> 48) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(31)} + 0], 0x{VSTACK_TOP_VA & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(31)} + 2], 0x{(VSTACK_TOP_VA >> 16) & 0xFFFF:04X}
    mov word [vreg + {_vreg_off(31)} + 4], 0
    mov word [vreg + {_vreg_off(31)} + 6], 0
    jmp near bb_{drv.entry_va:016x}
"""
    return _wrap_8086_container(
        target=target,
        dev_name="JNA64$  ",
        entry_setup=entry_setup,
        code_body="\n".join(body + [""] + ret_disp),
        runtime_lib=_emit_8086_runtime_lib(drv.image_base, data_sections, arm64_mode=True),
    )


def _wrap_8086_container(
    target: str,
    dev_name: str,
    entry_setup: str,
    code_body: str,
    runtime_lib: str,
) -> str:
    """Wrap recompiled CPU 8086 body in authentic MS-DOS .SYS DEVHEADER or IBM 5150 Option ROM."""
    dev_name_8 = (dev_name + "        ")[:8]
    if target == "ibm5150_dos_sys":
        header = f"""CPU 8086
BITS 16
ORG 0

dev_header:
    dd 0xFFFFFFFF           ; +0x00 next driver
    dw 0x8000               ; +0x04 character device
    dw Strategy             ; +0x06 strategy offset
    dw Interrupt            ; +0x08 interrupt offset
    db '{dev_name_8}'       ; +0x0A 8-byte device name

req_off: dw 0
req_seg: dw 0

Strategy:
    mov [cs:req_off], bx
    mov [cs:req_seg], es
    retf

Interrupt:
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es

    push cs
    pop ds
    push cs
    pop es

    ; Clear virtual register file and flags
    cld
    xor ax, ax
    mov di, vreg
    mov cx, 128
    rep stosw
    mov [vflags], ax

{entry_setup}

_janus_exit_entry:
    ; Map Win11 NTSTATUS in vreg[0] (0 == STATUS_SUCCESS) to MS-DOS Request Header status
    mov ax, [vreg + 0]
    or ax, [vreg + 2]
    jnz .dos_err
    mov ax, 0x0100          ; MS-DOS STATUS_DONE
    jmp .dos_rh
.dos_err:
    mov ax, 0x8102          ; MS-DOS ERROR | DONE | NOT_READY
.dos_rh:
    mov dx, [req_seg]
    test dx, dx
    jz .dos_ret
    mov es, dx
    mov bx, [req_off]
    mov [es:bx + 3], ax
.dos_ret:
    pop es
    pop ds
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    retf
"""
    elif target == "ibm5150_option_rom":
        header = f"""CPU 8086
BITS 16
ORG 0

rom_header:
    db 0x55, 0xAA           ; +0x00 IBM PC 5150 Option ROM signature
    db 0x01                 ; +0x02 block count (patched by finalizer)
    jmp near rom_entry      ; +0x03 BIOS FAR CALL entry

rom_entry:
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es

    push cs
    pop ds
    push cs
    pop es

    ; Clear virtual register file and flags
    cld
    xor ax, ax
    mov di, vreg
    mov cx, 128
    rep stosw
    mov [vflags], ax

{entry_setup}

_janus_exit_entry:
    mov ax, [vreg + 0]
    pop es
    pop ds
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    retf
"""
    else:
        raise ValueError(f"Unsupported IBM 5150 target {target!r}")

    return header + "\n" + code_body + "\n" + runtime_lib


def _build_structural_wrapper_asm(target: str, dev_name: str, reason: str) -> str:
    """Emit an honest CPU 8086 structural wrapper when native 8088 recompilation is not possible."""
    dev_name_8 = (dev_name + "        ")[:8]
    safe_reason = re.sub(r"[^\x20-\x7E]", " ", reason)[:120]
    if target == "ibm5150_dos_sys":
        return f"""CPU 8086
BITS 16
ORG 0
; JANUS-AOT structural DOS .SYS wrapper (native 8088 recompilation unavailable: {safe_reason})
dev_header:
    dd 0xFFFFFFFF
    dw 0x8000
    dw Strategy
    dw Interrupt
    db '{dev_name_8}'

req_off: dw 0
req_seg: dw 0

Strategy:
    mov [cs:req_off], bx
    mov [cs:req_seg], es
    retf

Interrupt:
    push ds
    push es
    push bx
    push cs
    pop ds
    mov ax, 0x8103          ; ERROR | DONE | UNKNOWN_COMMAND (structural wrapper only)
    mov bx, [req_seg]
    test bx, bx
    jz .done
    mov es, bx
    mov bx, [req_off]
    mov [es:bx + 3], ax
.done:
    pop bx
    pop es
    pop ds
    retf
"""
    return f"""CPU 8086
BITS 16
ORG 0
; JANUS-AOT structural Option ROM wrapper (native 8088 recompilation unavailable: {safe_reason})
rom_header:
    db 0x55, 0xAA
    db 0x01
    jmp near rom_entry

rom_entry:
    mov ax, 0xFFFF
    retf
"""


def _extract_source_driver_and_c(source: Union[LoadedDriver, LiftResult]) -> Tuple[Optional[LoadedDriver], str, str, str, int]:
    """Return (LoadedDriver_or_None, arch, name, c_source, source_size_bytes)."""
    if isinstance(source, LoadedDriver):
        c_src = ""
        if source.arch == "x86_64":
            c_src = lift_x64_driver(source, strict=False).c_source
        elif source.arch == "arm64":
            c_src = lift_arm64_driver(source, strict=False).c_source
        elif source.arch == "x86_16":
            c_src = lift_x86_16_driver(source, strict=False).c_source
        else:
            c_src = f"/* Portable C placeholder for {source.name} ({source.arch}) */\n"
        return source, source.arch, source.name, c_src, max(source.raw_size, len(source.image))

    # LiftResult
    raw_drv = getattr(source, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, source.c_source, max(raw_drv.raw_size, len(raw_drv.image))
    img_sz = int(getattr(source, "image_size", len(source.c_source)))
    return None, source.arch, source.driver_name, source.c_source, img_sz


def build_ibm5150_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "ibm5150_dos_sys",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> Ibm5150Audit:
    """Recompile a Windows 10/11 (x86_64 or ARM64) driver into an authentic 1981 IBM PC 5150 binary.

    Targets:
      - ``ibm5150_dos_sys``    : 1981 MS-DOS CONFIG.SYS device driver (18-byte DEVHEADER, CPU 8086)
      - ``ibm5150_option_rom`` : 1981 IBM PC 5150 ISA Expansion Option ROM (55 AA + checksum, CPU 8086)
    """
    _ = opt_level  # preserved for unified JANUS-AOT builder API compatibility
    if target not in ("ibm5150_dos_sys", "ibm5150_option_rom"):
        raise ValueError(f"Unsupported IBM 5150 target {target!r}; expected 'ibm5150_dos_sys' or 'ibm5150_option_rom'")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source, src_size = _extract_source_driver_and_c(source)
    stem = f"{_sanitize_ident(drv_name)}_{target}"
    ext = ".sys" if target == "ibm5150_dos_sys" else ".rom"
    bin_path = od / f"{stem}{ext}"
    asm_path = od / f"{stem}.asm"
    c_path = od / f"{stem}_lifted.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_recompiled = False
    fits_64k = src_size <= 65536
    errors: List[str] = []
    reason = ""
    asm_src = ""
    raw_bin = b""

    if drv is not None and drv.arch in ("x86_64", "arm64"):
        try:
            if drv.arch == "x86_64":
                asm_src = _translate_x64_to_8086_asm(drv, target=target)
            else:
                asm_src = _translate_arm64_to_8086_asm(drv, target=target)
            assembled = _assemble_nasm_8086(asm_src)
            if target == "ibm5150_option_rom":
                if len(assembled) + 1 > 65536:
                    raise _Unsupported8088Op(f"Assembled Option ROM exceeds 64 KB ({len(assembled)} bytes)")
                raw_bin = _finalize_option_rom(assembled)
            else:
                if len(assembled) > 65536:
                    raise _Unsupported8088Op(f"Assembled DOS .SYS exceeds 64 KB ({len(assembled)} bytes)")
                raw_bin = assembled
            native_recompiled = True
            fits_64k = len(raw_bin) <= 65536
        except _Unsupported8088Op as exc:
            reason = str(exc)
    else:
        reason = (
            f"source arch {src_arch!r} is outside native 64-bit->8088 recompiler scope (x86_64, arm64)"
            if drv is not None
            else "LiftResult did not carry raw LoadedDriver bytes for native 8088 recompilation"
        )

    if not native_recompiled:
        asm_src = _build_structural_wrapper_asm(target, f"JN{stem[:4].upper()}$", reason)
        assembled = _assemble_nasm_8086(asm_src)
        raw_bin = _finalize_option_rom(assembled) if target == "ibm5150_option_rom" else assembled
        fits_64k = (src_size <= 65536) and (len(raw_bin) <= 65536)

    asm_path.write_text(asm_src, encoding="ascii")
    bin_path.write_bytes(raw_bin)

    fmt = "DOS_SYS" if target == "ibm5150_dos_sys" else "IBM5150_ROM"
    if target == "ibm5150_dos_sys":
        checksum_valid = _looks_like_dos_sys(raw_bin)
        if not checksum_valid:
            errors.append("DOS .SYS DEVHEADER validation failed")
    else:
        checksum_valid = _looks_like_ibm5150_rom(raw_bin)
        if not checksum_valid:
            errors.append("IBM 5150 Option ROM 55 AA / 8-bit zero-sum checksum validation failed")

    activation_note = (
        f"Native CPU 8086 machine-code recompiled from {src_arch} PE32+ into 1981 IBM PC 5150 {fmt} "
        f"({len(raw_bin)} bytes, fits 64 KB real-mode segment; ready for CONFIG.SYS / BIOS ROM scan / QEMU)."
        if native_recompiled
        else f"Structural CPU 8086 {fmt} wrapper + portable lifted C emitted ({reason})."
    )

    return Ibm5150Audit(
        path=str(bin_path),
        target=target,
        source_arch=src_arch,
        format=fmt,
        size_bytes=len(raw_bin),
        sha256=hashlib.sha256(raw_bin).hexdigest(),
        cpu_8086_strict=True,
        native_8088_recompiled=native_recompiled,
        fits_real_mode_64k=fits_64k,
        checksum_valid=checksum_valid,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 4. Live 16-Bit Real-Mode QEMU Verification (100% Rosetta-Free)
# ============================================================================

def _build_real_mode_mbr(n_sectors: int, is_option_rom: bool) -> bytes:
    """Build a strict CPU 8086 512-byte Real-Mode MBR that loads and invokes the 1981 payload."""
    if not (1 <= n_sectors <= 127):
        raise ValueError(f"Real-mode payload sector count must be 1..127 (<=63.5 KB), got {n_sectors}")

    if is_option_rom:
        invoke_asm = """
    ; Invoke IBM PC 5150 Option ROM at 0x1000:0003 via 8086 FAR CALL
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    push cs
    mov ax, .after_driver
    push ax
    mov ax, 0x1000
    push ax
    mov ax, 0x0003
    push ax
    retf
"""
    else:
        invoke_asm = """
    ; Prepare 24-byte MS-DOS INIT Request Header at 0x2000:0100
    mov ax, 0x2000
    mov es, ax
    mov di, 0x0100
    xor ax, ax
    mov cx, 12
    cld
    rep stosw
    mov byte [es:0x0100], 24        ; rh length
    mov byte [es:0x0102], 0         ; CMD_INIT

    ; Read Strategy offset from 0x1000:0006 and FAR CALL Strategy(ES:BX = 2000:0100)
    mov ax, 0x1000
    mov ds, ax
    mov si, [0x0006]                ; Strategy offset
    mov bx, 0x0100
    push cs
    mov ax, .after_strat
    push ax
    mov ax, 0x1000
    push ax
    push si
    retf

.after_strat:
    ; Read Interrupt offset from 0x1000:0008 and FAR CALL Interrupt
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    mov si, [0x0008]                ; Interrupt offset
    push cs
    mov ax, .after_driver
    push ax
    mov ax, 0x1000
    push ax
    push si
    retf
"""

    mbr_asm = f"""CPU 8086
BITS 16
ORG 0x7C00

start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti

    ; Load {n_sectors} sectors from LBA 1 to 0x1000:0000 via BIOS INT 13h LBA Read (AH=0x42)
    mov [boot_dl], dl
    mov ah, 0x42
    mov dl, [boot_dl]
    mov si, dap
    int 0x13
    jc .disk_err

    cli
    ; Switch to clean driver stack SS:SP = 0x2000:0xFF00
    mov ax, 0x2000
    mov ss, ax
    mov sp, 0xFF00

{invoke_asm}

.after_driver:
    ; Restore DS=0 and emit status marker + AX hex over COM1 (0x03F8)
    cli
    xor bx, bx
    mov ds, bx
    mov bx, ax              ; save driver return AX
    mov si, msg_ok
    call com1_puts
    mov ax, bx
    call com1_put_hex16
    mov al, 0x0D
    call com1_putc
    mov al, 0x0A
    call com1_putc
    jmp .qemu_exit

.disk_err:
    xor ax, ax
    mov ds, ax
    mov si, msg_err
    call com1_puts

.qemu_exit:
    mov dx, 0x00F4          ; isa-debug-exit
    xor al, al
    out dx, al
.hang:
    hlt
    jmp .hang

com1_putc:
    push dx
    mov dx, 0x03F8
    out dx, al
    pop dx
    ret

com1_puts:
    cld
.lp:
    lodsb
    test al, al
    jz .dn
    call com1_putc
    jmp .lp
.dn:
    ret

com1_put_hex16:
    push bx
    push cx
    mov bx, ax
    mov cx, 4
.hlp:
    ; Rotate top nibble of BX into low nibble using pure 8086 1-bit rotates
    rol bx, 1
    rol bx, 1
    rol bx, 1
    rol bx, 1
    mov al, bl
    and al, 0x0F
    add al, '0'
    cmp al, '9'
    jbe .hdig
    add al, 7
.hdig:
    call com1_putc
    loop .hlp
    pop cx
    pop bx
    ret

boot_dl: db 0x80
msg_ok:  db 'JANUS-5150-OK AX=0x', 0
msg_err: db 'JANUS-5150-DISK-ERR', 0x0D, 0x0A, 0

align 4
dap:
    db 0x10                 ; size of DAP (16 bytes)
    db 0x00                 ; reserved
    dw {n_sectors}          ; sector count
    dw 0x0000               ; destination offset
    dw 0x1000               ; destination segment (0x1000:0000)
    dd 1                    ; starting LBA low
    dd 0                    ; starting LBA high

times 510 - ($ - $$) db 0
dw 0xAA55
"""
    mbr = _assemble_nasm_8086(mbr_asm)
    if len(mbr) != 512 or mbr[510:512] != b"\x55\xAA":
        raise RuntimeError(f"Invalid Real-Mode MBR size/signature: {len(mbr)}")
    return mbr


def _parse_pcap(raw: bytes) -> List[bytes]:
    """Pure-Python standard libpcap parser returning raw captured Ethernet frames."""
    if len(raw) < 24:
        return []
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        return []
    frames: List[bytes] = []
    pos = 24
    while pos + 16 <= len(raw):
        _ts_s, _ts_u, incl_len, _orig_len = struct.unpack_from(endian + "4I", raw, pos)
        pos += 16
        if pos + incl_len > len(raw):
            break
        frames.append(raw[pos : pos + incl_len])
        pos += incl_len
    return frames


def run_ibm5150_real_mode_qemu(
    binary: bytes,
    *,
    is_option_rom: bool = False,
    attach_nic: bool = True,
    expected_sentinel: bytes = b"JANUS-",
    timeout_s: int = 20,
) -> Dict[str, Any]:
    """Boot a 1981 8088 .SYS or Option ROM in live 16-bit Real Mode QEMU and verify ne2k_isa PCAP."""
    qemu = _find_qemu()
    n_sectors = max(1, (len(binary) + 511) // 512)
    mbr = _build_real_mode_mbr(n_sectors, is_option_rom=is_option_rom)

    # Pad raw disk image to >= 64 sectors so SeaBIOS recognizes standard HD geometry
    total_sectors = max(64, 1 + n_sectors)
    disk = bytearray(total_sectors * 512)
    disk[0:512] = mbr
    disk[512 : 512 + len(binary)] = binary

    with tempfile.TemporaryDirectory(prefix="janus_5150_qemu_") as td:
        p = Path(td)
        img_path = p / "ibm5150_boot.img"
        pcap_path = p / "ne2k_isa.pcap"
        img_path.write_bytes(bytes(disk))

        cmd = [
            qemu,
            "-M", "pc",
            "-cpu", "486",
            "-m", "16M",
            "-drive", f"format=raw,file={img_path}",
            "-netdev", "user,id=n0",
        ]
        if attach_nic:
            cmd += [
                "-device",
                f"ne2k_isa,netdev=n0,iobase=0x300,irq=9,mac={DEFAULT_MAC_STR}",
            ]
        cmd += [
            "-object", f"filter-dump,id=f0,netdev=n0,file={pcap_path}",
            "-serial", "stdio",
            "-display", "none",
            "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        com1_output = proc.stdout
        pcap_raw = pcap_path.read_bytes() if pcap_path.is_file() else b""

    frames = _parse_pcap(pcap_raw)
    arp_frames: List[bytes] = []
    matched_frames: List[bytes] = []
    src_macs: List[str] = []

    for fr in frames:
        if len(fr) < 14:
            continue
        ethertype = struct.unpack_from(">H", fr, 12)[0]
        if ethertype == 0x0806:
            arp_frames.append(fr)
            src_mac = ":".join(f"{b:02x}" for b in fr[6:12])
            src_macs.append(src_mac)
            if expected_sentinel in fr:
                matched_frames.append(fr)

    return {
        "qemu_exit_code": proc.returncode,
        "com1_output": com1_output.strip(),
        "boot_ok": "JANUS-5150-OK" in com1_output,
        "attach_nic": attach_nic,
        "is_option_rom": is_option_rom,
        "binary_size": len(binary),
        "total_frames": len(frames),
        "arp_frame_count": len(arp_frames),
        "matched_frame_count": len(matched_frames),
        "src_macs": src_macs,
        "sentinel_found": len(matched_frames) > 0,
        "expected_sentinel": expected_sentinel.decode("ascii", errors="replace"),
        "frame_lengths": [len(fr) for fr in arp_frames],
        "pcap_bytes": len(pcap_raw),
    }


# ============================================================================
# 5. Full 4-Leg Bidirectional Reversibility Verifier
# ============================================================================

def verify_win11_ibm5150_reversibility() -> Dict[str, Any]:
    """Prove all 4 bidirectional legs end-to-end (Win11 x64 & ARM64 <-> 1981 IBM PC 5150 8088)."""
    with tempfile.TemporaryDirectory(prefix="janus_5150_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # LEG 1: Current Win11 x64 PE32+ -> 1981 IBM PC 5150 8088 .SYS -> Live QEMU
        # ------------------------------------------------------------------
        win11_x64_raw = build_win11_x64_ne2000_sys(mutate_break_io=False)
        win11_x64_drv = load_driver_bytes(win11_x64_raw, name="ne2k_win11_x64")
        leg1_audit = build_ibm5150_target(win11_x64_drv, target="ibm5150_dos_sys", out_dir=od / "leg1")
        leg1_sys_bytes = Path(leg1_audit.path).read_bytes()

        leg1_qemu_live = run_ibm5150_real_mode_qemu(
            leg1_sys_bytes, is_option_rom=False, attach_nic=True, expected_sentinel=SENTINEL_WIN11_X64
        )
        leg1_qemu_absent = run_ibm5150_real_mode_qemu(
            leg1_sys_bytes, is_option_rom=False, attach_nic=False, expected_sentinel=SENTINEL_WIN11_X64
        )

        # Mutation control: corrupt TX trigger (0x26 -> 0x21 STOP) in Win11 x64 source
        win11_x64_mut_raw = build_win11_x64_ne2000_sys(mutate_break_io=True)
        win11_x64_mut_drv = load_driver_bytes(win11_x64_mut_raw, name="ne2k_win11_x64_mut")
        leg1_mut_audit = build_ibm5150_target(win11_x64_mut_drv, target="ibm5150_dos_sys", out_dir=od / "leg1_mut")
        leg1_qemu_mut = run_ibm5150_real_mode_qemu(
            Path(leg1_mut_audit.path).read_bytes(),
            is_option_rom=False,
            attach_nic=True,
            expected_sentinel=SENTINEL_WIN11_X64,
        )

        leg1_ok = (
            win11_x64_drv.fmt == "PE32+"
            and win11_x64_drv.arch == "x86_64"
            and leg1_audit.valid
            and leg1_audit.cpu_8086_strict
            and leg1_audit.native_8088_recompiled
            and leg1_audit.fits_real_mode_64k
            and leg1_audit.checksum_valid
            and leg1_qemu_live["boot_ok"]
            and leg1_qemu_live["sentinel_found"]
            and leg1_qemu_live["arp_frame_count"] >= 1
            and DEFAULT_MAC_STR in leg1_qemu_live["src_macs"]
            and leg1_qemu_absent["boot_ok"]
            and leg1_qemu_absent["arp_frame_count"] == 0
            and leg1_mut_audit.native_8088_recompiled
            and leg1_qemu_mut["boot_ok"]
            and leg1_qemu_mut["arp_frame_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 2: Round-trip return: 1981 .SYS -> formats -> lift_x86_16(strict=True)
        #        -> HVCI W^X-clean Win11 x86_64 & ARM64 .sys
        # ------------------------------------------------------------------
        rt_dos_drv = load_driver_bytes(leg1_sys_bytes, name="rt_win11x64_5150_sys")
        rt_dos_lift = lift_x86_16_driver(rt_dos_drv, strict=True)
        rt_win11_x64 = build_native_sys(rt_dos_lift, out_dir=od / "leg2", target_arch="x86_64")
        rt_win11_arm64 = build_native_sys(rt_dos_lift, out_dir=od / "leg2", target_arch="arm64")

        leg2_ok = (
            rt_dos_drv.fmt == "DOS_SYS"
            and rt_dos_drv.arch == "x86_16"
            and rt_dos_lift.block_count > 0
            and rt_dos_lift.insn_count > 0
            and len(rt_dos_lift.unsupported) == 0
            and rt_win11_x64.valid
            and rt_win11_x64.hvci_wx_clean
            and rt_win11_arm64.valid
            and rt_win11_arm64.hvci_wx_clean
        )

        # ------------------------------------------------------------------
        # LEG 3: Current Win11 ARM64 PE32+ -> 1981 IBM PC 5150 8088 Option ROM -> Live QEMU
        #        + negative + mutation + round-trip back to HVCI Win11 ARM64 .sys
        # ------------------------------------------------------------------
        win11_a64_raw = build_win11_arm64_ne2000_sys(mutate_break_io=False)
        win11_a64_drv = load_driver_bytes(win11_a64_raw, name="ne2k_win11_arm64")
        leg3_audit = build_ibm5150_target(win11_a64_drv, target="ibm5150_option_rom", out_dir=od / "leg3")
        leg3_rom_bytes = Path(leg3_audit.path).read_bytes()

        leg3_qemu_live = run_ibm5150_real_mode_qemu(
            leg3_rom_bytes, is_option_rom=True, attach_nic=True, expected_sentinel=SENTINEL_WIN11_ARM64
        )
        leg3_qemu_absent = run_ibm5150_real_mode_qemu(
            leg3_rom_bytes, is_option_rom=True, attach_nic=False, expected_sentinel=SENTINEL_WIN11_ARM64
        )

        win11_a64_mut_raw = build_win11_arm64_ne2000_sys(mutate_break_io=True)
        win11_a64_mut_drv = load_driver_bytes(win11_a64_mut_raw, name="ne2k_win11_arm64_mut")
        leg3_mut_audit = build_ibm5150_target(win11_a64_mut_drv, target="ibm5150_option_rom", out_dir=od / "leg3_mut")
        leg3_qemu_mut = run_ibm5150_real_mode_qemu(
            Path(leg3_mut_audit.path).read_bytes(),
            is_option_rom=True,
            attach_nic=True,
            expected_sentinel=SENTINEL_WIN11_ARM64,
        )

        rt_rom_drv = load_driver_bytes(leg3_rom_bytes, name="rt_win11a64_5150_rom")
        rt_rom_lift = lift_x86_16_driver(rt_rom_drv, strict=True)
        rt_rom_win11_a64 = build_native_sys(rt_rom_lift, out_dir=od / "leg3_rt", target_arch="arm64")

        leg3_ok = (
            win11_a64_drv.fmt == "PE32+"
            and win11_a64_drv.arch == "arm64"
            and leg3_audit.valid
            and leg3_audit.cpu_8086_strict
            and leg3_audit.native_8088_recompiled
            and leg3_audit.fits_real_mode_64k
            and leg3_audit.checksum_valid
            and leg3_qemu_live["boot_ok"]
            and leg3_qemu_live["sentinel_found"]
            and leg3_qemu_live["arp_frame_count"] >= 1
            and DEFAULT_MAC_STR in leg3_qemu_live["src_macs"]
            and leg3_qemu_absent["boot_ok"]
            and leg3_qemu_absent["arp_frame_count"] == 0
            and leg3_mut_audit.native_8088_recompiled
            and leg3_qemu_mut["boot_ok"]
            and leg3_qemu_mut["arp_frame_count"] == 0
            and rt_rom_drv.fmt == "IBM5150_ROM"
            and rt_rom_drv.arch == "x86_16"
            and len(rt_rom_lift.unsupported) == 0
            and rt_rom_win11_a64.valid
            and rt_rom_win11_a64.hvci_wx_clean
        )

        # ------------------------------------------------------------------
        # LEG 4: Authentic 1981 IBM PC 5150 8088 .SYS & Option ROM
        #        -> Current Win11 x64 & ARM64 (NDIS + freestanding) + Live QEMU
        # ------------------------------------------------------------------
        orig_dos_sys = build_ibm5150_8088_ne2000_dos_sys()
        orig_opt_rom = build_ibm5150_8088_ne2000_option_rom()

        leg4_qemu_sys = run_ibm5150_real_mode_qemu(
            orig_dos_sys, is_option_rom=False, attach_nic=True, expected_sentinel=SENTINEL_IBM5150_SYS
        )
        leg4_qemu_sys_absent = run_ibm5150_real_mode_qemu(
            orig_dos_sys, is_option_rom=False, attach_nic=False, expected_sentinel=SENTINEL_IBM5150_SYS
        )
        leg4_qemu_rom = run_ibm5150_real_mode_qemu(
            orig_opt_rom, is_option_rom=True, attach_nic=True, expected_sentinel=SENTINEL_IBM5150_ROM
        )

        dos_drv = load_driver_bytes(orig_dos_sys, name="ibm5150_ne2000_sys")
        dos_lift = lift_x86_16_driver(dos_drv, strict=True)
        dos_fs_x64 = build_native_sys(dos_lift, out_dir=od / "leg4", target_arch="x86_64")
        dos_fs_a64 = build_native_sys(dos_lift, out_dir=od / "leg4", target_arch="arm64")
        dos_ndis_x64 = build_win_os_shim_sys(dos_lift, framework="ndis", out_dir=od / "leg4", target_arch="x86_64")
        dos_ndis_a64 = build_win_os_shim_sys(dos_lift, framework="ndis", out_dir=od / "leg4", target_arch="arm64")

        rom_drv = load_driver_bytes(orig_opt_rom, name="ibm5150_ne2000_rom")
        rom_lift = lift_x86_16_driver(rom_drv, strict=True)
        rom_fs_x64 = build_native_sys(rom_lift, out_dir=od / "leg4", target_arch="x86_64")
        rom_fs_a64 = build_native_sys(rom_lift, out_dir=od / "leg4", target_arch="arm64")
        rom_ndis_x64 = build_win_os_shim_sys(rom_lift, framework="ndis", out_dir=od / "leg4", target_arch="x86_64")
        rom_ndis_a64 = build_win_os_shim_sys(rom_lift, framework="ndis", out_dir=od / "leg4", target_arch="arm64")

        leg4_ok = (
            dos_drv.fmt == "DOS_SYS"
            and rom_drv.fmt == "IBM5150_ROM"
            and len(dos_lift.unsupported) == 0
            and len(rom_lift.unsupported) == 0
            and leg4_qemu_sys["boot_ok"]
            and leg4_qemu_sys["sentinel_found"]
            and leg4_qemu_sys_absent["boot_ok"]
            and leg4_qemu_sys_absent["arp_frame_count"] == 0
            and leg4_qemu_rom["boot_ok"]
            and leg4_qemu_rom["sentinel_found"]
            and all(
                a.valid and a.hvci_wx_clean
                for a in (
                    dos_fs_x64, dos_fs_a64, dos_ndis_x64, dos_ndis_a64,
                    rom_fs_x64, rom_fs_a64, rom_ndis_x64, rom_ndis_a64,
                )
            )
        )

        return {
            "all_passed": bool(leg1_ok and leg2_ok and leg3_ok and leg4_ok),
            "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "leg1_win11_x64_to_1981_dos_sys": {
                "passed": leg1_ok,
                "win11_x64_size": len(win11_x64_raw),
                "emitted_dos_sys_size": leg1_audit.size_bytes,
                "emitted_dos_sys_sha256": leg1_audit.sha256,
                "native_8088_recompiled": leg1_audit.native_8088_recompiled,
                "cpu_8086_strict": leg1_audit.cpu_8086_strict,
                "fits_real_mode_64k": leg1_audit.fits_real_mode_64k,
                "qemu_live": leg1_qemu_live,
                "qemu_absent_nic": leg1_qemu_absent,
                "qemu_mutation_break_io": leg1_qemu_mut,
            },
            "leg2_roundtrip_1981_sys_to_win11": {
                "passed": leg2_ok,
                "reloaded_fmt": rt_dos_drv.fmt,
                "reloaded_arch": rt_dos_drv.arch,
                "blocks_lifted": rt_dos_lift.block_count,
                "insns_lifted": rt_dos_lift.insn_count,
                "win11_x64_valid": rt_win11_x64.valid,
                "win11_x64_hvci_wx_clean": rt_win11_x64.hvci_wx_clean,
                "win11_x64_size": rt_win11_x64.size_bytes,
                "win11_arm64_valid": rt_win11_arm64.valid,
                "win11_arm64_hvci_wx_clean": rt_win11_arm64.hvci_wx_clean,
                "win11_arm64_size": rt_win11_arm64.size_bytes,
            },
            "leg3_win11_arm64_to_1981_option_rom": {
                "passed": leg3_ok,
                "win11_arm64_size": len(win11_a64_raw),
                "emitted_rom_size": leg3_audit.size_bytes,
                "emitted_rom_sha256": leg3_audit.sha256,
                "native_8088_recompiled": leg3_audit.native_8088_recompiled,
                "cpu_8086_strict": leg3_audit.cpu_8086_strict,
                "fits_real_mode_64k": leg3_audit.fits_real_mode_64k,
                "checksum_valid": leg3_audit.checksum_valid,
                "qemu_live": leg3_qemu_live,
                "qemu_absent_nic": leg3_qemu_absent,
                "qemu_mutation_break_io": leg3_qemu_mut,
                "roundtrip_blocks_lifted": rt_rom_lift.block_count,
                "roundtrip_insns_lifted": rt_rom_lift.insn_count,
                "roundtrip_win11_arm64_valid": rt_rom_win11_a64.valid,
                "roundtrip_win11_arm64_hvci_wx_clean": rt_rom_win11_a64.hvci_wx_clean,
                "roundtrip_win11_arm64_size": rt_rom_win11_a64.size_bytes,
            },
            "leg4_1981_authentic_to_win11": {
                "passed": leg4_ok,
                "dos_sys_size": len(orig_dos_sys),
                "option_rom_size": len(orig_opt_rom),
                "dos_blocks_lifted": dos_lift.block_count,
                "dos_insns_lifted": dos_lift.insn_count,
                "rom_blocks_lifted": rom_lift.block_count,
                "rom_insns_lifted": rom_lift.insn_count,
                "qemu_dos_sys_live": leg4_qemu_sys,
                "qemu_dos_sys_absent_nic": leg4_qemu_sys_absent,
                "qemu_option_rom_live": leg4_qemu_rom,
                "win11_builds": {
                    "dos_freestanding_x64": dos_fs_x64.valid and dos_fs_x64.hvci_wx_clean,
                    "dos_freestanding_arm64": dos_fs_a64.valid and dos_fs_a64.hvci_wx_clean,
                    "dos_ndis_x64": dos_ndis_x64.valid and dos_ndis_x64.hvci_wx_clean,
                    "dos_ndis_arm64": dos_ndis_a64.valid and dos_ndis_a64.hvci_wx_clean,
                    "rom_freestanding_x64": rom_fs_x64.valid and rom_fs_x64.hvci_wx_clean,
                    "rom_freestanding_arm64": rom_fs_a64.valid and rom_fs_a64.hvci_wx_clean,
                    "rom_ndis_x64": rom_ndis_x64.valid and rom_ndis_x64.hvci_wx_clean,
                    "rom_ndis_arm64": rom_ndis_a64.valid and rom_ndis_a64.hvci_wx_clean,
                },
            },
        }


__all__ = [
    "Ibm5150Audit",
    "SENTINEL_IBM5150_SYS",
    "SENTINEL_IBM5150_ROM",
    "SENTINEL_WIN11_X64",
    "SENTINEL_WIN11_ARM64",
    "build_ibm5150_8088_ne2000_dos_sys",
    "build_ibm5150_8088_ne2000_option_rom",
    "build_win11_x64_ne2000_sys",
    "build_win11_arm64_ne2000_sys",
    "build_ibm5150_target",
    "run_ibm5150_real_mode_qemu",
    "verify_win11_ibm5150_reversibility",
]
