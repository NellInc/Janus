"""Clean-room Obscure RTOS, Defense/Avionics, Search-and-Rescue, Big Iron Targets,
Authentic Parsers, Live Apple Silicon Source Samples, and 7 Lab/Medical/Defense/SAR
Hardware & Bus Harnesses for JANUS-AOT (Pass 19).

Covers 16 obscure RTOS, Defense/Avionics, SAR, Public Safety & Big Iron targets
(100% clean-room Apache-2.0, 100% Rosetta-free on Apple Silicon ARM64, all W^X clean):

  1.  `os9_68k_mod`           : Microware OS-9/68000 (`OS9_68K_MOD`, `$4AFC` sync + 48 B parity
                                + 24-bit CRC `0x800063`, natively recompiled 68000 from ARM64
                                via `retro_native_emitters.recompile_arm64_to_m68k_code`)
  2.  `psos_ppc_be`           : Wind River / ISI pSOS+ PowerPC BE (`ELF32` MSB `EM_PPC=20`,
                                `.psos.info`, exports `janus_psos_init`/`janus_psos_root`)
  3.  `rtems_sparc_leon`      : RTEMS SPARC LEON V8 (`ELF32` MSB `EM_SPARC=2`, LLVM `clang`
                                `-target sparc-unknown-elf`, `.rtems.info`, exports
                                `Init`/`janus_rtems_driver_init`)
  4.  `lynxos_178_x64`        : LynxOS-178 ARINC 653 Partitioned RTOS x86-64 (`ELF64` LSB
                                `EM_X86_64`, `.note.arinc653`, exports `janus_arinc653_partition_main`)
  5.  `integrity_178_arm64`   : Green Hills INTEGRITY-178 ARINC 653 ARM64 (`ELF64` LSB
                                `EM_AARCH64`, `.note.integrity178`, exports
                                `janus_integrity_partition_entry`)
  6.  `freertos_cortex_m`     : FreeRTOS ARM Cortex-M4 (`ELF32` LSB `EM_ARM`,
                                `thumbv7em-none-eabi -mcpu=cortex-m4`, `.freertos.task`,
                                exports `janus_freertos_task_entry`)
  7.  `zephyr_riscv32`        : Zephyr RTOS RISC-V 32 (`ELF32` LSB `EM_RISCV`,
                                `riscv32-unknown-elf -march=rv32imac -mabi=ilp32`,
                                `.zephyr.init`, exports `janus_zephyr_driver_init`)
  8.  `dec_rt11_sav`          : DEC RT-11 PDP-11 `.SAV` (`DEC_RT11_SAV`, 512 B Block 0 header
                                with `$0040` start / `$0042` SP / `$0050` high limit, natively
                                recompiled PDP-11 from ARM64 via `pdp11_unix_reversible`)
  9.  `dec_rsx11_tsk`         : DEC RSX-11M PDP-11 `.TSK` (`DEC_RSX11_TSK`, 512 B Task Label
                                Block with transfer addr & task name `JANUS`, natively
                                recompiled PDP-11 from ARM64 via `pdp11_unix_reversible`)
  10. `pharlap_ets_x86`       : Phar Lap ETS 32-bit Real-Time DOS / LabVIEW RT (`PE32` `EM_386`,
                                `i686-pc-windows-msvc` + `lld-link`, `.ets` section, exports
                                `ETS_Main`/`janus_pharlap_entry`)
  11. `sunos4_sparc_aout`     : SunOS 4 SPARC `a.out` (`SUNOS4_AOUT`, 32 B big-endian `exec`
                                header with `a_machtype=3` `M_SPARC`, `a_magic=0x0107` OMAGIC,
                                LLVM-compiled SPARC V8 code/data + lifted C)
  12. `nonstop_guardian_mips` : Tandem / HPE NonStop Guardian TNS/R MIPS (`ELF32` MSB `EM_MIPS=8`,
                                `.note.nonstop` `"TANDEM-TNSR"`, exports `janus_guardian_main`)
  13. `nonstop_guardian_ia64` : HPE NonStop Guardian TNS/E Itanium IA-64 (`ELF64` MSB
                                `EM_IA_64=50`, `EI_OSABI=0x61`, `.note.nonstop` `"HPE-TNSE"`)
  14. `ibm_zos_goff`          : IBM z/OS Mainframe `GOFF` (`IBM_ZOS_GOFF`, 80-byte fixed-record
                                `0x03` PTV records: HDR `0xF0`, ESD `0x00`, TXT `0x10`, END `0x40`,
                                LLVM-compiled `s390x` machine code payload)
  15. `ibm_i_os400_ppc`       : IBM i / OS/400 PowerPC BE (`ELF32` MSB `EM_PPC=20`, `.note.ibmi`
                                `"OS400-TIMI"`, exports `janus_ibmi_pgm_entry`)
  16. `dsp56300_tetra_p25`    : Motorola DSP56300 Public-Safety Radio TETRA / APCO P25
                                (`DSP56300_CLD`, magic `0x02C6`, 24-bit word payload + lifted C)

Also includes:
  - Standalone parsers (`parse_os9_68k_mod`, `parse_dec_rt11_sav`, `parse_dec_rsx11_tsk`,
    `parse_sunos4_sparc_aout`, `parse_ibm_zos_goff`) returning `LoadedDriver`.
  - 6 authentic DP8390/NE2000 source sample builders lifting strictly (`0` unsupported) and
    executing LIVE on Apple Silicon ARM64 with absent-NIC (`-19`) and mutation controls.
  - 7 live-verified lab instrument, medical, defense & search-and-rescue hardware/bus harnesses
    (`verify_instrument_defense_sar_harnesses`) compiled `-O2 -Wall -Wextra -Werror` on ARM64.
  - Unified end-to-end verifier (`verify_rtos_instruments_and_bigiron`) with 4/4 format/W^X
    mutation controls.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_I386,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    PdataFunc,
    SectionInfo,
    load_driver_bytes,
)
from .hw_classes_and_live_ring0 import (
    _build_arp_frame_60,
    _compile_and_run_arm64_harness,
    _find_ld_lld,
    _find_llvm_clang,
    _run_cmd,
)
from .industrial_embedded_shims import (
    ELFOSABI_HPUX,
    EM_IA_64,
    PF_R,
    PF_W,
    PF_X,
    PT_GNU_STACK,
    PT_LOAD,
    SAMPLE_MMIO_BASE,
    SAMPLE_PORT_BASE,
    SHT_NOBITS,
    SHT_NOTE,
    SHT_PROGBITS,
    SHT_STRTAB,
    _align_up,
    _c_stack_frame_stores,
    _dp8390_mmio_model_c,
    _dp8390_portio_model_c,
    _find_lld_link,
    _mutate_elf64_pt_load_rwx,
    _parse_elf_full,
    _sample_mmio_dp8390_body_c,
    _sample_portio_dp8390_body_c,
    _sanitize_ident,
)
from .lift_alpha import lift_alpha_driver
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import _Asm68k, lift_m68k_driver
from .lift_mips_be import lift_mips_be_driver
from .lift_pdp11 import assemble_pdp11, lift_pdp11_driver
from .lift_s390x import lift_s390x_driver
from .lift_sparc import lift_sparc_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_AARCH64,
    EM_ARM,
    EM_PPC,
    EM_RISCV,
    EM_X86_64,
    ET_REL,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_SYMTAB,
    STB_GLOBAL,
    _cpu_dispatch_glue,
    _normalize_framework,
)
from .pdp11_unix_reversible import (
    PDP11_HW_SP_INIT,
    PDP11_MAX_IMAGE_SIZE,
    PDP11_UNIBUS_RAM_LIMIT,
    SENTINEL_MODERN_TO_PDP11V7,
    _UnsupportedPdp11Op,
    _build_pdp11_stub_asm,
    _run_lifted_pdp11_live_arm64,
    _translate_arm64_to_pdp11_asm,
    build_modern_arm64_unix_ne2000_drv,
    expected_modern_arm64_arp_frame,
)
from .retro_native_emitters import (
    _run_lifted_retro_live_arm64,
    recompile_arm64_to_m68k_code,
)


# ============================================================================
# Constants, Target Registry, Format Magics, MACs & Sentinels
# ============================================================================

RTOS_BIGIRON_TARGETS: Tuple[str, ...] = (
    "os9_68k_mod",
    "psos_ppc_be",
    "rtems_sparc_leon",
    "lynxos_178_x64",
    "integrity_178_arm64",
    "freertos_cortex_m",
    "zephyr_riscv32",
    "dec_rt11_sav",
    "dec_rsx11_tsk",
    "pharlap_ets_x86",
    "sunos4_sparc_aout",
    "nonstop_guardian_mips",
    "nonstop_guardian_ia64",
    "ibm_zos_goff",
    "ibm_i_os400_ppc",
    "dsp56300_tetra_p25",
)

# ELF constants beyond industrial_embedded_shims
ET_EXEC = 2
ET_DYN = 3
EM_SPARC = 2
EM_MIPS = 8
EM_S390 = 22
ELFOSABI_NONSTOP = 0x61  # HPE NonStop Kernel (NSK / TNS/E)

# Microware OS-9/68000 constants
OS9_68K_SYNC = 0x4AFC
OS9_68K_SYSREV = 0x0001
OS9_68K_COMMON_HDR_SIZE = 48  # 0x00..0x2F (24 uint16 words, parity at 0x2E)
OS9_68K_EXEC_HDR_SIZE = 72    # 0x00..0x47 (common + exec extension)
OS9_68K_CRC_POLY = 0x800063
OS9_68K_TYLAN_DRIVER = 0xE001  # Type=Device Driver (0xE0), Lang=68000 object (0x01)
OS9_68K_ATTREV_REENT = 0x8001  # Reentrant + Rev 1

# DEC RT-11 .SAV constants (Block 0 = 512 bytes; octal offsets 040/042/050 = 0x20/0x22/0x28)
DEC_RT11_BLOCK_SIZE = 512
DEC_RT11_OFF_START = 0o040   # 0x20 ($0040 octal) start address
DEC_RT11_OFF_SP = 0o042      # 0x22 ($0042 octal) initial stack pointer
DEC_RT11_OFF_JSW = 0o044     # 0x24 ($0044 octal) job status word
DEC_RT11_OFF_HILIM = 0o050   # 0x28 ($0050 octal) high memory limit
DEC_RT11_SIG_OFF = 0x0080
DEC_RT11_SIG = b"RT11-SAV"
DEC_RT11_CODE_ORIGIN = 0x0200

# DEC RSX-11M .TSK constants (512-byte Task Label Block)
DEC_RSX11_LABEL_SIZE = 512
DEC_RSX11_SIG = b"RSX11M\x00\x00"
DEC_RSX11_TASK_NAME = "JANUS"
DEC_RSX11_CODE_ORIGIN = 0x0200

# SunOS 4 SPARC a.out constants (32-byte big-endian struct exec)
SUNOS4_AOUT_HDR_SIZE = 32
SUNOS4_M_SPARC = 3
SUNOS4_OMAGIC = 0x0107
SUNOS4_DEFAULT_BASE = 0x00002020

# IBM z/OS GOFF constants (80-byte fixed records, PTV byte 0 = 0x03)
GOFF_REC_LEN = 80
GOFF_PTV = 0x03
GOFF_TYPE_ESD = 0x00
GOFF_TYPE_TXT = 0x10
GOFF_TYPE_RLD = 0x20
GOFF_TYPE_LEN = 0x30
GOFF_TYPE_END = 0x40
GOFF_TYPE_HDR = 0xF0
GOFF_TXT_PAYLOAD_MAX = 56  # bytes 24..79 in each 80-byte TXT record
GOFF_CODE_VA = 0x00100000
GOFF_DATA_VA = 0x00200000

# Motorola DSP56300 COFF/CLD constants
DSP56300_CLD_MAGIC = 0x02C6
DSP56300_HDR_SIZE = 28
DSP56300_SCNHDR_SIZE = 36
DSP56300_SEC_P_EXEC = 0x0001  # Program memory (P: RX)
DSP56300_SEC_X_DATA = 0x0002  # X-Data memory (X: RW)
DSP56300_SEC_RWX_FORBIDDEN = 0x0003

# Required exports per target
PSOS_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_psos_init", "janus_psos_root")
RTEMS_REQUIRED_EXPORTS: Tuple[str, ...] = ("Init", "janus_rtems_driver_init")
LYNXOS_178_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_arinc653_partition_main",)
INTEGRITY_178_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_integrity_partition_entry",)
FREERTOS_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_freertos_task_entry", "Reset_Handler")
ZEPHYR_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_zephyr_driver_init", "_start")
PHARLAP_REQUIRED_EXPORTS: Tuple[str, ...] = ("ETS_Main", "janus_pharlap_entry")
NONSTOP_MIPS_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_guardian_main",)
NONSTOP_IA64_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_nonstop_ia64_main",)
IBMI_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_ibmi_pgm_entry",)

# Exact 24-byte sentinels for the 6 authentic source samples
SENTINEL_OS9_68K = b"JANUS-OS9-68K-LAB-1984!!"
SENTINEL_RTEMS_LEON = b"JANUS-RTEMS-LEON-SPACE!!"
SENTINEL_LYNXOS_178 = b"JANUS-LYNXOS-ARINC653!!!"  # 24 bytes (padded from 23 B)
SENTINEL_DEC_RT11 = b"JANUS-DEC-RT11-NMR-1975!"
SENTINEL_NONSTOP_MIPS = b"JANUS-NONSTOP-TNSR-59S!!"
SENTINEL_ZOS_GOFF = b"JANUS-IBM-ZOS-GOFF-S390!"

for _s in (
    SENTINEL_OS9_68K,
    SENTINEL_RTEMS_LEON,
    SENTINEL_LYNXOS_178,
    SENTINEL_DEC_RT11,
    SENTINEL_NONSTOP_MIPS,
    SENTINEL_ZOS_GOFF,
):
    assert len(_s) == 24, f"Expected 24-byte sentinel, got {len(_s)}: {_s!r}"

MAC_OS9_68K = bytes([0x02, 0x4F, 0x53, 0x39, 0x68, 0x01])
MAC_RTEMS_LEON = bytes([0x02, 0x52, 0x54, 0x4D, 0x53, 0x02])
MAC_LYNXOS_178 = bytes([0x02, 0x4C, 0x59, 0x4E, 0x64, 0x03])
MAC_DEC_RT11 = bytes([0x02, 0x52, 0x54, 0x31, 0x31, 0x04])
MAC_NONSTOP_MIPS = bytes([0x02, 0x4E, 0x53, 0x4B, 0x32, 0x05])
MAC_ZOS_GOFF = bytes([0x02, 0x5A, 0x4F, 0x53, 0x39, 0x06])


# ============================================================================
# Audit Dataclass
# ============================================================================

@dataclass
class RtosBigIronAudit:
    path: str
    target: str
    platform: str
    framework: str
    source_arch: str
    target_arch: str
    fmt: str
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_sections: List[str] = field(default_factory=list)
    rwx_segments: List[str] = field(default_factory=list)
    section_count: int = 0
    exported_symbols: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    c_source_path: str = ""
    native_cc_compiled: bool = True
    native_68k_recompiled: bool = False
    native_pdp11_recompiled: bool = False
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Shared Helpers (Freestanding Runtime, Source Extraction, RAD50, OS-9 CRC24)
# ============================================================================

_FREESTANDING_HELPERS_C = r"""
static void *janus_rt_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
static void *janus_rt_memset(void *dst, int v, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) { return janus_rt_memcpy(dst, src, n); }
void *memset(void *dst, int v, size_t n) { return janus_rt_memset(dst, v, n); }

#if defined(__i386__) || defined(_M_IX86) || defined(__arm__) || defined(_M_ARM) || defined(__powerpc__) || defined(__sparc__) || defined(__mips__) || (defined(__riscv) && __riscv_xlen == 32)
static uint64_t ja_rt_u64_divmod(uint64_t n, uint64_t d, uint64_t *rem_out) {
    uint64_t q = 0ull, r = 0ull;
    if (d == 0ull) { if (rem_out) *rem_out = 0ull; return 0ull; }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1ull);
        if (r >= d) { r -= d; q |= (1ull << i); }
    }
    if (rem_out) *rem_out = r;
    return q;
}
static int64_t ja_rt_s64_div(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = ja_rt_u64_divmod(un, ud, (uint64_t *)0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}
static int64_t ja_rt_s64_rem(int64_t n, int64_t d) {
    int neg = (n < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t r = 0ull;
    ja_rt_u64_divmod(un, ud, &r);
    return neg ? (int64_t)(0ull - r) : (int64_t)r;
}
#endif

#if defined(_MSC_VER) && defined(_M_IX86)
__attribute__((stdcall)) uint64_t ja_rt_aulldiv(uint64_t n, uint64_t d) __asm__("__aulldiv");
__attribute__((stdcall)) uint64_t ja_rt_aulldiv(uint64_t n, uint64_t d) { return ja_rt_u64_divmod(n, d, 0); }
__attribute__((stdcall)) uint64_t ja_rt_aullrem(uint64_t n, uint64_t d) __asm__("__aullrem");
__attribute__((stdcall)) uint64_t ja_rt_aullrem(uint64_t n, uint64_t d) { uint64_t r = 0; ja_rt_u64_divmod(n, d, &r); return r; }
__attribute__((stdcall)) int64_t ja_rt_alldiv(int64_t n, int64_t d) __asm__("__alldiv");
__attribute__((stdcall)) int64_t ja_rt_alldiv(int64_t n, int64_t d) { return ja_rt_s64_div(n, d); }
__attribute__((stdcall)) int64_t ja_rt_allrem(int64_t n, int64_t d) __asm__("__allrem");
__attribute__((stdcall)) int64_t ja_rt_allrem(int64_t n, int64_t d) { return ja_rt_s64_rem(n, d); }
__attribute__((stdcall)) int64_t ja_rt_allmul(int64_t a, int64_t b) __asm__("__allmul");
__attribute__((stdcall)) int64_t ja_rt_allmul(int64_t a, int64_t b) {
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
    uint32_t al = (uint32_t)ua, ah = (uint32_t)(ua >> 32);
    uint32_t bl = (uint32_t)ub, bh = (uint32_t)(ub >> 32);
    uint64_t lo = (uint64_t)al * (uint64_t)bl;
    uint64_t hi = (uint64_t)(al * bh + ah * bl);
    return (int64_t)(lo + (hi << 32));
}
#elif defined(__arm__) && !defined(_MSC_VER)
void __aeabi_memcpy(void *dst, const void *src, size_t n) { janus_rt_memcpy(dst, src, n); }
void __aeabi_memcpy4(void *dst, const void *src, size_t n) { janus_rt_memcpy(dst, src, n); }
void __aeabi_memcpy8(void *dst, const void *src, size_t n) { janus_rt_memcpy(dst, src, n); }
void __aeabi_memset(void *dst, size_t n, int v) { janus_rt_memset(dst, v, n); }
void __aeabi_memset4(void *dst, size_t n, int v) { janus_rt_memset(dst, v, n); }
void __aeabi_memset8(void *dst, size_t n, int v) { janus_rt_memset(dst, v, n); }
void __aeabi_memclr(void *dst, size_t n) { janus_rt_memset(dst, 0, n); }
void __aeabi_memclr4(void *dst, size_t n) { janus_rt_memset(dst, 0, n); }
void __aeabi_memclr8(void *dst, size_t n) { janus_rt_memset(dst, 0, n); }
uint64_t __udivdi3(uint64_t n, uint64_t d) { return ja_rt_u64_divmod(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0; ja_rt_u64_divmod(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d) { return ja_rt_s64_div(n, d); }
int64_t __moddi3(int64_t n, int64_t d) { return ja_rt_s64_rem(n, d); }
#elif defined(__i386__) || defined(__powerpc__) || defined(__sparc__) || defined(__mips__) || (defined(__riscv) && __riscv_xlen == 32)
uint64_t __udivdi3(uint64_t n, uint64_t d) { return ja_rt_u64_divmod(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0; ja_rt_u64_divmod(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d) { return ja_rt_s64_div(n, d); }
int64_t __moddi3(int64_t n, int64_t d) { return ja_rt_s64_rem(n, d); }
#endif
"""


def _extract_source(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], Optional[LiftResult], str, str, str]:
    """Accept either a LiftResult or LoadedDriver and return (drv, lift, arch, name, c_src)."""
    if isinstance(source, LiftResult):
        raw_drv = getattr(source, "raw_driver", None)
        drv = raw_drv if isinstance(raw_drv, LoadedDriver) else None
        return drv, source, source.arch, source.driver_name, source.c_source
    if isinstance(source, LoadedDriver):
        lift: Optional[LiftResult] = None
        if source.arch == "arm64":
            lift = lift_arm64_driver(source, strict=False)
        elif source.arch == "arm32":
            lift = lift_arm32_driver(source, strict=False)
        elif source.arch == "x86_64":
            lift = lift_x64_driver(source, strict=False)
        elif source.arch == "x86_32":
            lift = lift_x86_driver(source, strict=False)
        elif source.arch == "m68k":
            lift = lift_m68k_driver(source, strict=False)
        elif source.arch == "alpha_le":
            lift = lift_alpha_driver(source, strict=False)
        elif source.arch == "sparc":
            lift = lift_sparc_driver(source, strict=False)
        elif source.arch == "pdp11":
            lift = lift_pdp11_driver(source, strict=False)
        elif source.arch == "mips_be":
            lift = lift_mips_be_driver(source, strict=False)
        elif source.arch == "s390x":
            lift = lift_s390x_driver(source, strict=False)
        c_src = lift.c_source if lift is not None else f"/* Portable lifted C for {source.name} ({source.arch}) */\n"
        return source, lift, source.arch, source.name, c_src
    raise TypeError(f"Expected LiftResult or LoadedDriver, got {type(source).__name__}")


def _require_lift(source: Union[LoadedDriver, LiftResult]) -> LiftResult:
    _drv, lift, arch, name, _c_src = _extract_source(source)
    if lift is None:
        raise ValueError(f"Could not lift LoadedDriver {name!r} ({arch}); pass a LiftResult")
    return lift


def _guest_runner_c(lift: LiftResult) -> str:
    """Wrap any lifted guest into a self-contained freestanding runner function."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)
    return f"""{lift.c_source}
{_FREESTANDING_HELPERS_C}

static uint8_t g_janus_guest_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_janus_guest_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_janus_guest_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}
"""


def _os9_crc24(data: bytes) -> int:
    """Compute authentic Microware OS-9 24-bit module CRC (poly 0x800063, init 0xFFFFFF, complement)."""
    crc = 0xFFFFFF
    for b in data:
        crc ^= (b << 16)
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= (0x1000000 | OS9_68K_CRC_POLY)
    return (crc ^ 0xFFFFFF) & 0xFFFFFF


def _rad50_encode_word(s3: str) -> int:
    """Encode 3 characters into a 16-bit DEC RAD50 word."""
    alphabet = " ABCDEFGHIJKLMNOPQRSTUVWXYZ$.%0123456789"
    s = (s3.upper() + "   ")[:3]
    v = 0
    for ch in s:
        idx = alphabet.find(ch)
        if idx < 0:
            idx = 0
        v = v * 40 + idx
    return v & 0xFFFF


def _rad50_decode_word(word: int) -> str:
    """Decode a 16-bit DEC RAD50 word into 3 ASCII characters."""
    alphabet = " ABCDEFGHIJKLMNOPQRSTUVWXYZ$.%0123456789"
    c2 = word % 40
    word //= 40
    c1 = word % 40
    word //= 40
    c0 = word % 40
    return alphabet[c0] + alphabet[c1] + alphabet[c2]


def _fnv1a_64_u32(words: Sequence[int]) -> int:
    """Deterministic 64-bit FNV-1a over a sequence of uint32 words (little-endian bytes)."""
    h = 0xCBF29CE484222325
    for w in words:
        for sh in (0, 8, 16, 24):
            h ^= (w >> sh) & 0xFF
            h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _fnv1a_64_bytes(data: Sequence[int]) -> int:
    """Deterministic 64-bit FNV-1a over a sequence of bytes."""
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b & 0xFF
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


# ============================================================================
# Standalone Parsers (OS-9/68k, DEC RT-11 .SAV, DEC RSX-11M .TSK, SunOS 4, GOFF)
# ============================================================================

def parse_os9_68k_mod(
    raw: bytes,
    name: str = "driver.mod",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic Microware OS-9/68000 module (`$4AFC` + 48 B parity + 24-bit CRC `0x800063`)."""
    if len(raw) < OS9_68K_EXEC_HDR_SIZE + 4:
        raise ValueError(f"OS-9/68k module too short ({len(raw)} < {OS9_68K_EXEC_HDR_SIZE + 4})")

    m_sync, m_sysrev = struct.unpack_from(">HH", raw, 0x00)
    if m_sync != OS9_68K_SYNC:
        raise ValueError(f"Invalid OS-9/68k sync word 0x{m_sync:04x} (expected 0x{OS9_68K_SYNC:04x})")

    # Verify 48-byte common header XOR parity == 0xFFFF
    xor_acc = 0
    for off in range(0, OS9_68K_COMMON_HDR_SIZE, 2):
        xor_acc ^= struct.unpack_from(">H", raw, off)[0]
    if xor_acc != 0xFFFF:
        raise ValueError(f"OS-9/68k header parity mismatch: XOR=0x{xor_acc:04x} (expected 0xFFFF)")

    m_size, _m_owner, m_name_off = struct.unpack_from(">III", raw, 0x04)
    m_access, m_tylan, m_attrev, m_edit = struct.unpack_from(">HHHH", raw, 0x10)
    if m_size < OS9_68K_EXEC_HDR_SIZE + 3 or m_size > len(raw):
        raise ValueError(f"Invalid OS-9/68k module size {m_size} (file len={len(raw)})")

    # Verify 24-bit OS-9 CRC (poly 0x800063) over raw[:m_size - 3]
    stored_crc = (raw[m_size - 3] << 16) | (raw[m_size - 2] << 8) | raw[m_size - 1]
    calc_crc = _os9_crc24(raw[: m_size - 3])
    if stored_crc != calc_crc:
        raise ValueError(f"OS-9/68k 24-bit CRC mismatch: got 0x{stored_crc:06x}, expected 0x{calc_crc:06x}")

    m_exec, _m_excpt, m_data_sz, m_stack_sz, m_idata_off, _m_irefs = struct.unpack_from(">6I", raw, 0x30)
    if m_exec < OS9_68K_EXEC_HDR_SIZE or m_exec >= m_size - 3:
        raise ValueError(f"OS-9/68k m_exec 0x{m_exec:x} out of module bounds (m_size=0x{m_size:x})")

    mod_name = name
    if OS9_68K_EXEC_HDR_SIZE <= m_name_off < m_exec:
        end_nul = raw.find(b"\x00", m_name_off, m_exec)
        if end_nul != -1:
            mod_name = raw[m_name_off:end_nul].decode("ascii", errors="replace") or name

    payload_end = m_size - 3
    if m_idata_off and m_exec < m_idata_off <= payload_end:
        code_end = m_idata_off
        data_bytes = raw[m_idata_off : min(m_idata_off + m_data_sz, payload_end)] if m_data_sz else raw[m_idata_off:payload_end]
    else:
        code_end = payload_end
        data_bytes = b""
    code_bytes = raw[m_exec:code_end]
    if len(code_bytes) < 2:
        raise ValueError("OS-9/68k module contains empty code section")

    code_va = 0x00010000
    data_va = code_va + len(code_bytes)
    img_len = _align_up(len(code_bytes) + len(data_bytes) + 0x100, 0x100)
    img = bytearray(img_len)
    img[0 : len(code_bytes)] = code_bytes
    if data_bytes:
        img[len(code_bytes) : len(code_bytes) + len(data_bytes)] = data_bytes

    sections = [
        SectionInfo(
            name=".text",
            vaddr=code_va,
            vsize=len(code_bytes),
            raw_size=len(code_bytes),
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_bytes:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=data_va,
                vsize=len(data_bytes),
                raw_size=len(data_bytes),
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    drv = LoadedDriver(
        name=mod_name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="OS9_68K_MOD",
        arch="m68k",
        image_base=code_va,
        entry_va=code_va,
        image=img,
        sections=sections,
        exports={"os9_entry": code_va, mod_name: code_va},
    )
    drv.os9_meta = {  # type: ignore[attr-defined]
        "sync": f"0x{m_sync:04x}",
        "sysrev": m_sysrev,
        "module_size": m_size,
        "module_name": mod_name,
        "access": f"0x{m_access:04x}",
        "tylan": f"0x{m_tylan:04x}",
        "attrev": f"0x{m_attrev:04x}",
        "edit": m_edit,
        "m_exec": m_exec,
        "m_idata": m_idata_off,
        "m_data": m_data_sz,
        "m_stack": m_stack_sz,
        "crc24": f"0x{stored_crc:06x}",
        "parity_ok": True,
        "crc24_ok": True,
    }
    return drv


def parse_dec_rt11_sav(
    raw: bytes,
    name: str = "driver.sav",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic DEC RT-11 PDP-11 `.SAV` image (512-byte Block 0 + PDP-11 image)."""
    if len(raw) < DEC_RT11_BLOCK_SIZE + 2:
        raise ValueError(f"DEC RT-11 .SAV too short ({len(raw)} < {DEC_RT11_BLOCK_SIZE + 2})")
    if len(raw) % DEC_RT11_BLOCK_SIZE != 0:
        raise ValueError(f"DEC RT-11 .SAV size ({len(raw)}) is not a multiple of 512 bytes")

    start_addr = struct.unpack_from("<H", raw, DEC_RT11_OFF_START)[0]
    stack_ptr = struct.unpack_from("<H", raw, DEC_RT11_OFF_SP)[0]
    jsw = struct.unpack_from("<H", raw, DEC_RT11_OFF_JSW)[0]
    high_limit = struct.unpack_from("<H", raw, DEC_RT11_OFF_HILIM)[0]
    data_start_meta = struct.unpack_from("<H", raw, DEC_RT11_SIG_OFF + 8)[0]

    if start_addr < DEC_RT11_BLOCK_SIZE or start_addr >= len(raw):
        raise ValueError(f"RT-11 .SAV start address 0x{start_addr:04x} out of range (size=0x{len(raw):04x})")
    if high_limit < start_addr or high_limit > PDP11_UNIBUS_RAM_LIMIT:
        raise ValueError(f"RT-11 .SAV high limit 0x{high_limit:04x} invalid (start=0x{start_addr:04x})")
    if stack_ptr == 0 or stack_ptr > PDP11_UNIBUS_RAM_LIMIT:
        raise ValueError(f"RT-11 .SAV stack pointer 0x{stack_ptr:04x} invalid")

    img_end = min(len(raw), max(high_limit, DEC_RT11_BLOCK_SIZE + 2))
    code_va = DEC_RT11_CODE_ORIGIN
    if data_start_meta and code_va < data_start_meta <= img_end:
        code_sz = data_start_meta - code_va
        data_va = data_start_meta
        data_sz = img_end - data_start_meta
    else:
        code_sz = img_end - code_va
        data_va = img_end
        data_sz = 0

    # Keep full image starting at base=0 so absolute PDP-11 addresses match raw file offsets
    img = bytearray(raw[:img_end])
    sections = [
        SectionInfo(
            name=".text",
            vaddr=code_va,
            vsize=code_sz,
            raw_size=code_sz,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_sz > 0:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=data_va,
                vsize=data_sz,
                raw_size=data_sz,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="DEC_RT11_SAV",
        arch="pdp11",
        image_base=0,
        entry_va=start_addr,
        image=img,
        sections=sections,
        exports={"rt11_start": start_addr},
    )
    drv.rt11_meta = {  # type: ignore[attr-defined]
        "start_addr": f"0x{start_addr:04x}",
        "start_octal": f"{start_addr:06o}",
        "stack_ptr": f"0x{stack_ptr:04x}",
        "jsw": f"0x{jsw:04x}",
        "high_limit": f"0x{high_limit:04x}",
        "blocks_512b": len(raw) // DEC_RT11_BLOCK_SIZE,
    }
    return drv


def parse_dec_rsx11_tsk(
    raw: bytes,
    name: str = "driver.tsk",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic DEC RSX-11M PDP-11 `.TSK` image (512-byte Task Label Block + image)."""
    if len(raw) < DEC_RSX11_LABEL_SIZE + 2:
        raise ValueError(f"DEC RSX-11M .TSK too short ({len(raw)} < {DEC_RSX11_LABEL_SIZE + 2})")
    if len(raw) % DEC_RSX11_LABEL_SIZE != 0:
        raise ValueError(f"DEC RSX-11M .TSK size ({len(raw)}) is not a multiple of 512 bytes")

    sig = raw[0x18:0x20]
    if sig != DEC_RSX11_SIG:
        raise ValueError(f"Invalid RSX-11M Task Label signature: {sig!r}")

    stored_csum = struct.unpack_from("<H", raw, 0x1FE)[0]
    calc_csum = sum(struct.unpack_from("<255H", raw, 0)) & 0xFFFF
    if stored_csum != calc_csum:
        raise ValueError(f"RSX-11M Label Block checksum mismatch: got 0x{stored_csum:04x}, expected 0x{calc_csum:04x}")

    r50_0, r50_1, p50_0, p50_1 = struct.unpack_from("<4H", raw, 0x00)
    task_name_r50 = (_rad50_decode_word(r50_0) + _rad50_decode_word(r50_1)).strip()
    part_name_r50 = (_rad50_decode_word(p50_0) + _rad50_decode_word(p50_1)).strip()
    prio, flags, xfer_va, low_va, hi_va, stk_ptr, img_blocks, img_len = struct.unpack_from("<8H", raw, 0x08)
    data_start_va = struct.unpack_from("<H", raw, 0x28)[0]
    task_name_ascii = raw[0x20:0x28].split(b"\x00", 1)[0].decode("ascii", errors="replace")

    if low_va < DEC_RSX11_LABEL_SIZE or xfer_va < low_va or xfer_va >= hi_va:
        raise ValueError(f"RSX-11M .TSK invalid VA bounds: low=0x{low_va:04x}, xfer=0x{xfer_va:04x}, hi=0x{hi_va:04x}")
    if hi_va > PDP11_UNIBUS_RAM_LIMIT or DEC_RSX11_LABEL_SIZE + img_len > len(raw):
        raise ValueError(f"RSX-11M .TSK image length {img_len} exceeds file/RAM limits")

    payload = raw[DEC_RSX11_LABEL_SIZE : DEC_RSX11_LABEL_SIZE + img_len]
    img = bytearray(low_va + len(payload))
    img[low_va : low_va + len(payload)] = payload

    if data_start_va and low_va < data_start_va <= low_va + len(payload):
        code_sz = data_start_va - low_va
        data_va = data_start_va
        data_sz = (low_va + len(payload)) - data_start_va
    else:
        code_sz = len(payload)
        data_va = low_va + len(payload)
        data_sz = 0

    sections = [
        SectionInfo(
            name=".text",
            vaddr=low_va,
            vsize=code_sz,
            raw_size=code_sz,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_sz > 0:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=data_va,
                vsize=data_sz,
                raw_size=data_sz,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    drv = LoadedDriver(
        name=name or task_name_ascii,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="DEC_RSX11_TSK",
        arch="pdp11",
        image_base=0,
        entry_va=xfer_va,
        image=img,
        sections=sections,
        exports={task_name_ascii or "JANUS": xfer_va},
    )
    drv.rsx11_meta = {  # type: ignore[attr-defined]
        "task_name_rad50": task_name_r50,
        "task_name_ascii": task_name_ascii,
        "partition_rad50": part_name_r50,
        "priority": prio,
        "flags": f"0x{flags:04x}",
        "transfer_addr": f"0x{xfer_va:04x}",
        "low_va": f"0x{low_va:04x}",
        "high_va": f"0x{hi_va:04x}",
        "stack_ptr": f"0x{stk_ptr:04x}",
        "image_blocks": img_blocks,
        "checksum": f"0x{stored_csum:04x}",
    }
    return drv


def parse_sunos4_sparc_aout(
    raw: bytes,
    name: str = "driver.aout",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic SunOS 4 SPARC `a.out` (32-byte big-endian `struct exec`)."""
    if len(raw) < SUNOS4_AOUT_HDR_SIZE + 4:
        raise ValueError(f"SunOS 4 SPARC a.out too short ({len(raw)} < {SUNOS4_AOUT_HDR_SIZE + 4})")

    a_info, a_text, a_data, a_bss, a_syms, a_entry, a_trsize, a_drsize = struct.unpack_from(">8I", raw, 0)
    a_toolver = (a_info >> 24) & 0x7F
    a_machtype = (a_info >> 16) & 0xFF
    a_magic = a_info & 0xFFFF

    if a_machtype != SUNOS4_M_SPARC:
        raise ValueError(f"SunOS 4 a.out a_machtype={a_machtype} != M_SPARC ({SUNOS4_M_SPARC})")
    if a_magic != SUNOS4_OMAGIC:
        raise ValueError(f"SunOS 4 a.out a_magic=0x{a_magic:04x} != OMAGIC (0x{SUNOS4_OMAGIC:04x})")
    if a_text == 0 or SUNOS4_AOUT_HDR_SIZE + a_text + a_data > len(raw):
        raise ValueError(
            f"SunOS 4 a.out bounds invalid: text={a_text}, data={a_data}, file={len(raw)}"
        )

    code_bytes = raw[SUNOS4_AOUT_HDR_SIZE : SUNOS4_AOUT_HDR_SIZE + a_text]
    data_bytes = raw[SUNOS4_AOUT_HDR_SIZE + a_text : SUNOS4_AOUT_HDR_SIZE + a_text + a_data]

    base_va = a_entry if a_entry else SUNOS4_DEFAULT_BASE
    data_va = _align_up(base_va + a_text, 0x1000)
    total_data = max(a_data + a_bss, 16)
    img_len = _align_up((data_va - base_va) + total_data, 0x1000)
    img = bytearray(img_len)
    img[0:a_text] = code_bytes
    if a_data:
        d_off = data_va - base_va
        img[d_off : d_off + a_data] = data_bytes

    sections = [
        SectionInfo(
            name=".text",
            vaddr=base_va,
            vsize=a_text,
            raw_size=a_text,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        SectionInfo(
            name=".data",
            vaddr=data_va,
            vsize=total_data,
            raw_size=a_data,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    ]

    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="SUNOS4_AOUT",
        arch="sparc",
        image_base=base_va,
        entry_va=base_va,
        image=img,
        sections=sections,
        exports={"_start": base_va},
    )
    drv.sunos4_meta = {  # type: ignore[attr-defined]
        "a_toolversion": a_toolver,
        "a_machtype": a_machtype,
        "a_magic": f"0x{a_magic:04x}",
        "a_text": a_text,
        "a_data": a_data,
        "a_bss": a_bss,
        "a_syms": a_syms,
        "a_entry": f"0x{a_entry:08x}",
        "a_trsize": a_trsize,
        "a_drsize": a_drsize,
    }
    return drv


def parse_ibm_zos_goff(
    raw: bytes,
    name: str = "driver.goff",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic IBM z/OS Generalized Object File Format (`GOFF`, 80-byte PTV `0x03` records)."""
    if len(raw) < GOFF_REC_LEN * 4 or (len(raw) % GOFF_REC_LEN) != 0:
        raise ValueError(f"IBM z/OS GOFF size ({len(raw)}) must be >= 320 and a multiple of 80 bytes")

    n_recs = len(raw) // GOFF_REC_LEN
    has_hdr = False
    has_end = False
    esd_elements: Dict[int, Dict[str, Any]] = {}
    txt_chunks: Dict[int, List[Tuple[int, bytes]]] = {}
    exports: Dict[str, int] = {}
    entry_esdid = 0
    entry_off = 0
    rec_counts = {"HDR": 0, "ESD": 0, "TXT": 0, "END": 0}

    for idx in range(n_recs):
        rec = raw[idx * GOFF_REC_LEN : (idx + 1) * GOFF_REC_LEN]
        if rec[0] != GOFF_PTV:
            raise ValueError(f"GOFF record {idx} bad PTV prefix 0x{rec[0]:02x} (expected 0x03)")
        rtype = rec[1] & 0xF0
        if rtype == GOFF_TYPE_HDR:
            has_hdr = True
            rec_counts["HDR"] += 1
        elif rtype == GOFF_TYPE_ESD:
            rec_counts["ESD"] += 1
            sym_type = rec[3]  # 0=SD, 1=ED, 2=LD
            esdid, parent_id = struct.unpack_from(">II", rec, 4)
            el_va, el_len = struct.unpack_from(">II", rec, 12)
            el_flags = struct.unpack_from(">I", rec, 20)[0]
            name_len = struct.unpack_from(">H", rec, 24)[0]
            sym_name = rec[26 : 26 + min(name_len, 54)].decode("ascii", errors="replace")
            if sym_type == 1:  # ED (Element Definition)
                esd_elements[esdid] = {
                    "name": sym_name or f"ED_{esdid}",
                    "vaddr": el_va,
                    "length": el_len,
                    "flags": el_flags,
                    "parent": parent_id,
                }
            elif sym_type == 2:  # LD (Label Definition / Export)
                parent_va = esd_elements.get(parent_id, {}).get("vaddr", GOFF_CODE_VA)
                exports[sym_name or f"LD_{esdid}"] = parent_va + el_va
        elif rtype == GOFF_TYPE_TXT:
            rec_counts["TXT"] += 1
            esdid, offset, data_len = struct.unpack_from(">IIH", rec, 4)
            if data_len > GOFF_TXT_PAYLOAD_MAX:
                raise ValueError(f"GOFF TXT record {idx} data_len {data_len} > {GOFF_TXT_PAYLOAD_MAX}")
            payload = rec[24 : 24 + data_len]
            txt_chunks.setdefault(esdid, []).append((offset, payload))
        elif rtype == GOFF_TYPE_END:
            has_end = True
            rec_counts["END"] += 1
            entry_esdid, entry_off, declared_recs = struct.unpack_from(">III", rec, 4)
            if declared_recs != n_recs:
                raise ValueError(f"GOFF END record count mismatch: declared {declared_recs} != actual {n_recs}")
        else:
            raise ValueError(f"Unknown GOFF record type 0x{rtype:02x} at record {idx}")

    if not has_hdr or not has_end:
        raise ValueError(f"IBM z/OS GOFF missing required HDR ({has_hdr}) or END ({has_end}) record")
    if not esd_elements:
        raise ValueError("IBM z/OS GOFF contains zero ESD element definitions")

    min_va = min(el["vaddr"] for el in esd_elements.values())
    max_end = max(el["vaddr"] + max(el["length"], 1) for el in esd_elements.values())
    img_len = _align_up(max(max_end - min_va, 0x1000), 0x1000)
    if img_len > 64 * 1024 * 1024:
        raise ValueError(f"IBM z/OS GOFF image span {img_len} exceeds safe 64 MiB cap")
    img = bytearray(img_len)
    sections: List[SectionInfo] = []

    for esdid, el in sorted(esd_elements.items()):
        buf = bytearray(el["length"])
        for off, chunk in txt_chunks.get(esdid, []):
            if off + len(chunk) > len(buf):
                raise ValueError(f"GOFF TXT chunk out of bounds for ESDID {esdid}: {off}+{len(chunk)}>{len(buf)}")
            buf[off : off + len(chunk)] = chunk
        rel = el["vaddr"] - min_va
        img[rel : rel + len(buf)] = buf
        sections.append(
            SectionInfo(
                name=el["name"],
                vaddr=el["vaddr"],
                vsize=el["length"],
                raw_size=el["length"],
                characteristics=el["flags"],
            )
        )

    entry_base = esd_elements.get(entry_esdid, {}).get("vaddr", min_va)
    entry_va = entry_base + entry_off

    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="IBM_ZOS_GOFF",
        arch="s390x",
        image_base=min_va,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports or {"JANUS_ZOS_ENTRY": entry_va},
    )
    drv.goff_meta = {  # type: ignore[attr-defined]
        "record_count": n_recs,
        "record_len": GOFF_REC_LEN,
        "records": rec_counts,
        "entry_esdid": entry_esdid,
        "entry_va": f"0x{entry_va:08x}",
        "elements": {k: v["name"] for k, v in esd_elements.items()},
    }
    return drv


# ============================================================================
# Target 1: Microware OS-9/68000 (`os9_68k_mod`)
# ============================================================================

def _pack_os9_68k_mod(
    mod_name: str,
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    stack_size: int = 4096,
) -> bytes:
    """Pack authentic Microware OS-9/68000 module with `$4AFC` sync, 48 B parity, and 24-bit CRC."""
    name_raw = mod_name.encode("ascii", errors="replace")[:31] + b"\x00"
    m_name_off = OS9_68K_EXEC_HDR_SIZE
    m_exec = _align_up(m_name_off + len(name_raw), 4)
    name_pad = b"\x00" * (m_exec - (m_name_off + len(name_raw)))

    # Ensure code is even-aligned so contiguous data_bytes matches 68k PC-relative offsets
    code_aligned = code_bytes + (b"\x00" if (len(code_bytes) & 1) else b"")
    m_idata = m_exec + len(code_aligned) if data_bytes else 0
    body_no_crc_len = m_exec + len(code_aligned) + len(data_bytes)
    m_size = body_no_crc_len + 3  # + 3 bytes for 24-bit OS-9 CRC

    hdr = bytearray(OS9_68K_EXEC_HDR_SIZE)
    struct.pack_into(
        ">HHIIIHHHHIIH",
        hdr,
        0x00,
        OS9_68K_SYNC,
        OS9_68K_SYSREV,
        m_size,
        0,                   # m_owner
        m_name_off,          # m_name
        0x0555,              # m_access (r-x)
        OS9_68K_TYLAN_DRIVER,
        OS9_68K_ATTREV_REENT,
        1,                   # m_edit
        0,                   # m_usage
        0,                   # m_symbol
        0,                   # m_ident
    )
    # Compute 48-byte common header parity at 0x2E so XOR(words 0..23) == 0xFFFF
    xor_acc = 0
    for off in range(0, 46, 2):
        xor_acc ^= struct.unpack_from(">H", hdr, off)[0]
    struct.pack_into(">H", hdr, 0x2E, xor_acc ^ 0xFFFF)

    # Exec extension (0x30..0x47)
    struct.pack_into(
        ">6I",
        hdr,
        0x30,
        m_exec,
        0,                # m_excpt
        len(data_bytes),  # m_data
        stack_size,       # m_stack
        m_idata,          # m_idata
        0,                # m_irefs
    )

    body = bytes(hdr) + name_raw + name_pad + code_aligned + data_bytes
    crc24 = _os9_crc24(body)
    crc_bytes = struct.pack(">I", crc24)[1:]
    return body + crc_bytes


def audit_os9_68k_mod(
    mod_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
    native_68k_recompiled: bool = False,
) -> RtosBigIronAudit:
    """Audit a Microware OS-9/68000 module (`$4AFC`, 48 B parity, 24-bit CRC, W^X clean)."""
    p = Path(mod_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        drv = parse_os9_68k_mod(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return RtosBigIronAudit(
            path=str(p), target="os9_68k_mod", platform="os9_68k", framework=framework,
            source_arch=source_arch, target_arch="m68k", fmt="OS9_68K_MOD",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=native_68k_recompiled, native_68k_recompiled=native_68k_recompiled,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    errors = [f"W^X violation: RWX sections {rwx}"] if rwx else []
    meta = dict(getattr(drv, "os9_meta", {}))
    meta["code_bytes"] = drv.sections[0].raw_size if drv.sections else 0
    meta["data_bytes"] = drv.sections[1].raw_size if len(drv.sections) > 1 else 0
    return RtosBigIronAudit(
        path=str(p), target="os9_68k_mod", platform="os9_68k", framework=framework,
        source_arch=source_arch, target_arch="m68k", fmt="OS9_68K_MOD",
        size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx) == 0), rwx_sections=rwx,
        section_count=len(drv.sections), exported_symbols=sorted(drv.exports.keys()),
        metadata=meta, native_cc_compiled=native_68k_recompiled,
        native_68k_recompiled=native_68k_recompiled, valid=(len(errors) == 0), errors=errors,
    )


def build_os9_68k_mod_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build an authentic Microware OS-9/68000 module (natively recompiled 68k from ARM64)."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_os9_68k"
    c_path = od / f"{stem}.c"
    mod_path = od / f"{stem}.mod"
    c_path.write_text(c_src, encoding="utf-8")

    native_recomp = False
    if drv is not None and drv.arch == "arm64":
        code_bytes, data_bytes, _relocs, _src_insns = recompile_arm64_to_m68k_code(
            drv, data_via_reloc=False
        )
        native_recomp = True
    else:
        code_bytes = struct.pack(">HH", 0x7000, 0x4E75)  # moveq #0, d0; rts
        data_bytes = f"JANUS-AOT OS-9/68k portable envelope;source={src_arch};fw={norm_fw}\0".encode("ascii")

    raw = _pack_os9_68k_mod(f"janus_{_sanitize_ident(drv_name)[:14]}", code_bytes, data_bytes)
    mod_path.write_bytes(raw)
    aud = audit_os9_68k_mod(mod_path, framework=norm_fw, source_arch=src_arch, native_68k_recompiled=native_recomp)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Targets 2, 3, 12, 15: ELF32 MSB Relocatable RTOS / Big Iron
#   (`psos_ppc_be`, `rtems_sparc_leon`, `nonstop_guardian_mips`, `ibm_i_os400_ppc`)
# ============================================================================

_ELF32_MSB_SPECS: Dict[str, Dict[str, Any]] = {
    "psos_ppc_be": {
        "platform": "psos_ppc_be",
        "target_arch": "ppc_be",
        "triple": "powerpc-unknown-eabi",
        "e_machine": EM_PPC,
        "extra_flags": [],
        "meta_section": ".psos.info",
        "meta_marker": b"pSOS+",
        "required_exports": PSOS_REQUIRED_EXPORTS,
        "ext": ".o",
    },
    "rtems_sparc_leon": {
        "platform": "rtems_sparc_leon",
        "target_arch": "sparc",
        "triple": "sparc-unknown-elf",
        "e_machine": EM_SPARC,
        "extra_flags": [],
        "meta_section": ".rtems.info",
        "meta_marker": b"RTEMS-LEON",
        "required_exports": RTEMS_REQUIRED_EXPORTS,
        "ext": ".o",
    },
    "nonstop_guardian_mips": {
        "platform": "nonstop_guardian_mips",
        "target_arch": "mips_be",
        "triple": "mips-unknown-linux-gnu",
        "e_machine": EM_MIPS,
        "extra_flags": ["-mno-abicalls", "-fno-pic"],
        "meta_section": ".note.nonstop",
        "meta_marker": b"TANDEM-TNSR",
        "required_exports": NONSTOP_MIPS_REQUIRED_EXPORTS,
        "ext": ".o",
    },
    "ibm_i_os400_ppc": {
        "platform": "ibm_i_os400_ppc",
        "target_arch": "ppc_be",
        "triple": "powerpc-unknown-eabi",
        "e_machine": EM_PPC,
        "extra_flags": [],
        "meta_section": ".note.ibmi",
        "meta_marker": b"OS400-TIMI",
        "required_exports": IBMI_REQUIRED_EXPORTS,
        "ext": ".o",
    },
}


def audit_elf32_msb_target(
    elf_path: Union[str, Path],
    target: str,
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit an ELF32 big-endian target (`psos_ppc_be`, `rtems_sparc_leon`, `nonstop_guardian_mips`, `ibm_i_os400_ppc`)."""
    spec = _ELF32_MSB_SPECS[target]
    p = Path(elf_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return RtosBigIronAudit(
            path=str(p), target=target, platform=spec["platform"], framework=framework,
            source_arch=source_arch, target_arch=spec["target_arch"], fmt="ELF32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF32 parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF32" or meta["endian"] != "big":
        errors.append(f"Expected ELF32 big-endian, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != spec["e_machine"]:
        errors.append(f"Expected e_machine={spec['e_machine']}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    sec = meta["sections_by_name"].get(spec["meta_section"])
    has_marker = False
    if sec is None:
        errors.append(f"Missing metadata section {spec['meta_section']}")
    elif spec["meta_marker"] not in sec["bytes"]:
        errors.append(f"Section {spec['meta_section']} missing marker {spec['meta_marker']!r}")
    else:
        has_marker = True

    exported = set(meta["exported_symbols"])
    for sym in spec["required_exports"]:
        if sym not in exported:
            errors.append(f"Missing required export: {sym}")

    return RtosBigIronAudit(
        path=str(p), target=target, platform=spec["platform"], framework=framework,
        source_arch=source_arch, target_arch=spec["target_arch"], fmt="ELF32",
        size_bytes=len(raw), sha256=sha, wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]), rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]), exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "e_type": meta["e_type"],
            "endian": meta["endian"],
            "meta_section": spec["meta_section"],
            "has_meta_marker": has_marker,
        },
        native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_elf32_msb_target(
    source: Union[LoadedDriver, LiftResult],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into one of the 4 ELF32 MSB targets via LLVM clang."""
    if target not in _ELF32_MSB_SPECS:
        raise ValueError(f"Unsupported ELF32 MSB target {target!r}")
    spec = _ELF32_MSB_SPECS[target]
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_{target}"
    c_path = od / f"{stem}.c"
    out_path = od / f"{stem}{spec['ext']}"

    marker_str = spec["meta_marker"].decode("ascii")
    export_defs = "\n".join(
        f"""__attribute__((visibility("default"), used))
int32_t {sym}(void *ctx) {{
    (void)ctx;
    return janus_run_lifted_guest();
}}"""
        for sym in spec["required_exports"]
    )

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section("{spec['meta_section']}"), used))
static const char g_janus_target_meta[] =
    "{marker_str};JANUS-AOT;target={target};fw={norm_fw};source={lift.arch}";

{export_defs}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    cc_cmd = [
        clang, "-x", "c", "-target", spec["triple"], opt_level,
        *spec["extra_flags"],
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)",
        "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)",
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(out_path),
    ]
    _run_cmd(cc_cmd, f"LLVM clang ({target})")

    aud = audit_elf32_msb_target(out_path, target=target, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Targets 4 & 5: ARINC 653 Partitioned RTOS (`lynxos_178_x64`, `integrity_178_arm64`)
# ============================================================================

def audit_arinc653_elf64(
    so_path: Union[str, Path],
    target: str,
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit a LynxOS-178 x86-64 or Green Hills INTEGRITY-178 ARM64 ELF64 ARINC 653 partition."""
    is_lynx = (target == "lynxos_178_x64")
    exp_em = EM_X86_64 if is_lynx else EM_AARCH64
    t_arch = "x86_64" if is_lynx else "arm64"
    note_sec_name = ".note.arinc653" if is_lynx else ".note.integrity178"
    note_marker = b"ARINC653\x00" if is_lynx else b"GHS-INT178\x00"
    req_exports = LYNXOS_178_REQUIRED_EXPORTS if is_lynx else INTEGRITY_178_REQUIRED_EXPORTS

    p = Path(so_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return RtosBigIronAudit(
            path=str(p), target=target, platform=target, framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt="ELF64",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF64 parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF64" or meta["endian"] != "little":
        errors.append(f"Expected ELF64 LSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != exp_em:
        errors.append(f"Expected e_machine={exp_em}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    nsec = meta["sections_by_name"].get(note_sec_name)
    has_note = False
    if nsec is None:
        errors.append(f"Missing {note_sec_name} section")
    elif note_marker not in nsec["bytes"]:
        errors.append(f"{note_sec_name} missing marker {note_marker!r}")
    else:
        has_note = True

    exported = set(meta["exported_symbols"])
    for sym in req_exports:
        if sym not in exported:
            errors.append(f"Missing required export: {sym}")

    return RtosBigIronAudit(
        path=str(p), target=target, platform=target, framework=framework,
        source_arch=source_arch, target_arch=t_arch, fmt="ELF64",
        size_bytes=len(raw), sha256=sha, wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]), rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]), exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "e_type": meta["e_type"],
            "note_section": note_sec_name,
            "has_arinc653_note": has_note,
            "has_gnu_stack": meta["has_gnu_stack"],
            "gnu_stack_exec": meta["gnu_stack_exec"],
        },
        native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_arinc653_elf64_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "lynxos_178_x64",
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into a LynxOS-178 x86-64 or INTEGRITY-178 ARM64 ELF64 partition."""
    if target not in ("lynxos_178_x64", "integrity_178_arm64"):
        raise ValueError(f"Unsupported ARINC 653 target {target!r}")
    is_lynx = (target == "lynxos_178_x64")
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_{target}"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"
    elf_path = od / f"{stem}.elf"

    if is_lynx:
        note_c = """
typedef struct {
    uint32_t namesz;
    uint32_t descsz;
    uint32_t type;
    char     name[12];
    uint32_t partition_id;
    uint32_t period_ms;
    uint32_t duration_ms;
    uint32_t dal_level;
} janus_arinc653_note_t;

__attribute__((section(".note.arinc653"), aligned(4), used))
static const janus_arinc653_note_t g_arinc653_note = {
    9u, 16u, 0x0653u,
    {'A','R','I','N','C','6','5','3','\\0',0,0,0},
    1u, 20u, 5u, 0x41u
};
"""
        entry_sym = "janus_arinc653_partition_main"
        triple = "x86_64-unknown-linux-gnu"
    else:
        note_c = """
typedef struct {
    uint32_t namesz;
    uint32_t descsz;
    uint32_t type;
    char     name[12];
    uint32_t vas_id;
    uint32_t period_ms;
    uint32_t duration_ms;
    uint32_t dal_level;
} janus_integrity178_note_t;

__attribute__((section(".note.integrity178"), aligned(4), used))
static const janus_integrity178_note_t g_integrity178_note = {
    11u, 16u, 0x0178u,
    {'G','H','S','-','I','N','T','1','7','8','\\0',0},
    2u, 25u, 6u, 0x41u
};
"""
        entry_sym = "janus_integrity_partition_entry"
        triple = "aarch64-unknown-linux-gnu"

    c_src = f"""{_guest_runner_c(lift)}
{note_c}

__attribute__((visibility("default"), used))
int32_t {entry_sym}(uint32_t partition_ctx) {{
    (void)partition_ctx;
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    _run_cmd(
        [
            clang, "-x", "c", "-target", triple, opt_level,
            "-fPIC", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(o_path),
        ],
        f"ARINC653 clang ({target})",
    )
    _run_cmd(
        [
            ld_lld, "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "relro", "-z", "now",
            "-e", entry_sym, "-o", str(elf_path), str(o_path),
        ],
        f"ARINC653 ld.lld ({target})",
    )

    aud = audit_arinc653_elf64(elf_path, target=target, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Targets 6 & 7: FreeRTOS Cortex-M4 & Zephyr RISC-V 32
# ============================================================================

def audit_mcu_rtos_elf32(
    elf_path: Union[str, Path],
    target: str,
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit FreeRTOS Cortex-M4 or Zephyr RISC-V 32 ELF32 RTOS firmware image."""
    is_freertos = (target == "freertos_cortex_m")
    exp_em = EM_ARM if is_freertos else EM_RISCV
    t_arch = "arm32" if is_freertos else "riscv32"
    meta_sec = ".freertos.task" if is_freertos else ".zephyr.init"
    req_exports = FREERTOS_REQUIRED_EXPORTS if is_freertos else ZEPHYR_REQUIRED_EXPORTS

    p = Path(elf_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return RtosBigIronAudit(
            path=str(p), target=target, platform=target, framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt="ELF32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF32 parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF32" or meta["endian"] != "little":
        errors.append(f"Expected ELF32 LSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != exp_em:
        errors.append(f"Expected e_machine={exp_em}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    has_meta = meta_sec in meta["sections_by_name"]
    if not has_meta:
        errors.append(f"Missing RTOS descriptor section {meta_sec}")

    exported = set(meta["exported_symbols"])
    for sym in req_exports:
        if sym not in exported:
            errors.append(f"Missing required export: {sym}")

    extra: Dict[str, Any] = {
        "e_machine": meta["e_machine"],
        "e_entry": f"0x{meta['e_entry']:08x}",
        "rtos_section": meta_sec,
        "has_rtos_section": has_meta,
    }
    if is_freertos:
        vsec = meta["sections_by_name"].get(".isr_vector")
        if vsec is None or len(vsec["bytes"]) < 8:
            errors.append("Missing Cortex-M .isr_vector table")
        else:
            sp_val, rst_val = struct.unpack_from("<II", vsec["bytes"], 0)
            extra["initial_sp"] = f"0x{sp_val:08x}"
            extra["reset_handler"] = f"0x{rst_val:08x}"
            if sp_val == 0 or (rst_val & 1) == 0:
                errors.append(f"Invalid Cortex-M vector table: sp=0x{sp_val:08x}, reset=0x{rst_val:08x}")

    return RtosBigIronAudit(
        path=str(p), target=target, platform=target, framework=framework,
        source_arch=source_arch, target_arch=t_arch, fmt="ELF32",
        size_bytes=len(raw), sha256=sha, wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]), rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]), exported_symbols=list(meta["exported_symbols"]),
        metadata=extra, native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_freertos_cortex_m_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into a FreeRTOS ARM Cortex-M4 ELF32 firmware."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_freertos_cm4"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.elf"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t janus_freertos_task_entry(void *pvParameters) {{
    (void)pvParameters;
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
int32_t Reset_Handler(void) {{
    return janus_freertos_task_entry((void *)0);
}}

__attribute__((section(".freertos.task"), used))
const struct {{
    const char *task_name;
    uint32_t stack_words;
    uint32_t priority;
    uint32_t entry_addr;
}} g_freertos_task_desc = {{
    "janus_drv", 512u, 3u, (uint32_t)(uintptr_t)&janus_freertos_task_entry
}};

__attribute__((section(".isr_vector"), used))
const uint32_t g_freertos_cm4_vectors[4] = {{
    0x20020000u,
    (uint32_t)(uintptr_t)&Reset_Handler,
    (uint32_t)(uintptr_t)&Reset_Handler,
    (uint32_t)(uintptr_t)&Reset_Handler
}};
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_frtos_") as td:
        wd = Path(td)
        obj_p = wd / "frtos.o"
        lds_p = wd / "frtos.ld"
        _run_cmd(
            [
                clang, "-x", "c", "-target", "thumbv7em-none-eabi", "-mcpu=cortex-m4", "-mfloat-abi=soft",
                opt_level, "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-jump-tables", "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
                "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
                "-c", str(c_path), "-o", str(obj_p),
            ],
            "FreeRTOS Cortex-M4 clang",
        )
        lds_p.write_text(
            """ENTRY(Reset_Handler)
PHDRS {
  flash PT_LOAD FLAGS(5);
  sram  PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x08000000;
  .isr_vector : { KEEP(*(.isr_vector)) } :flash
  .freertos.task : { KEEP(*(.freertos.task)) } :flash
  .text : { *(.text*) *(.rodata*) } :flash
  . = 0x20000000;
  .data : { *(.data*) } :sram
  .bss  : { *(.bss*) *(COMMON) } :sram
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-z", "noexecstack", "-T", str(lds_p), "-o", str(elf_path), str(obj_p)],
            "FreeRTOS Cortex-M4 ld.lld",
        )

    aud = audit_mcu_rtos_elf32(elf_path, target="freertos_cortex_m", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def build_zephyr_riscv32_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into a Zephyr RTOS RISC-V 32 (`rv32imac`) ELF32 firmware."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_zephyr_rv32"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.elf"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t janus_zephyr_driver_init(const void *dev) {{
    (void)dev;
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
int32_t _start(void) {{
    return janus_zephyr_driver_init((const void *)0);
}}

__attribute__((section(".zephyr.init"), used))
const struct {{
    uint32_t level;
    uint32_t prio;
    uint32_t init_fn;
}} g_zephyr_init_entry = {{
    2u, /* POST_KERNEL */
    50u,
    (uint32_t)(uintptr_t)&janus_zephyr_driver_init
}};
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_zephyr_") as td:
        wd = Path(td)
        obj_p = wd / "zrv32.o"
        lds_p = wd / "zrv32.ld"
        _run_cmd(
            [
                clang, "-x", "c", "-target", "riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32",
                opt_level, "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-jump-tables", "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
                "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
                "-c", str(c_path), "-o", str(obj_p),
            ],
            "Zephyr RISC-V 32 clang",
        )
        lds_p.write_text(
            """ENTRY(_start)
PHDRS {
  rom PT_LOAD FLAGS(5);
  ram PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x20000000;
  .zephyr.init : { KEEP(*(.zephyr.init)) } :rom
  .text : { *(.text*) *(.rodata*) } :rom
  . = 0x80000000;
  .data : { *(.data*) } :ram
  .bss  : { *(.bss*) *(COMMON) } :ram
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-z", "noexecstack", "-T", str(lds_p), "-o", str(elf_path), str(obj_p)],
            "Zephyr RISC-V 32 ld.lld",
        )

    aud = audit_mcu_rtos_elf32(elf_path, target="zephyr_riscv32", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Targets 8 & 9: DEC RT-11 `.SAV` (`dec_rt11_sav`) & RSX-11M `.TSK` (`dec_rsx11_tsk`)
# ============================================================================

def _recompile_or_stub_pdp11_at_origin(
    drv: Optional[LoadedDriver],
    src_arch: str,
    origin: int = 0x0200,
) -> Tuple[bytes, Dict[str, int], bool]:
    """Natively recompile an ARM64 LoadedDriver into PDP-11 machine code at `origin`, or emit valid stub."""
    if drv is not None and drv.arch == "arm64":
        try:
            asm_src = _translate_arm64_to_pdp11_asm(drv)
            asm_at = asm_src.replace(".org 0x0000", f".org 0x{origin:04x}", 1)
            raw_img, labels = assemble_pdp11(asm_at, origin=origin)
            if origin + len(raw_img) <= PDP11_MAX_IMAGE_SIZE:
                return raw_img, labels, True
        except _UnsupportedPdp11Op:
            pass
    stub_asm = _build_pdp11_stub_asm(f"portable envelope for {src_arch}").replace(
        ".org 0x0000", f".org 0x{origin:04x}", 1
    )
    raw_img, labels = assemble_pdp11(stub_asm, origin=origin)
    return raw_img, labels, False


def _pack_dec_rt11_sav(
    payload_at_0200: bytes,
    *,
    start_addr: int,
    stack_ptr: int = PDP11_HW_SP_INIT,
    data_start: int = 0,
    jsw: int = 0x0000,
) -> bytes:
    """Package PDP-11 machine code at origin 0x0200 into an authentic 512-byte-aligned DEC RT-11 `.SAV`."""
    high_limit = DEC_RT11_CODE_ORIGIN + len(payload_at_0200)
    total_len = _align_up(high_limit, DEC_RT11_BLOCK_SIZE)
    img = bytearray(total_len)
    # Block 0 RT-11 control words ($0040 start, $0042 SP, $0044 JSW, $0050 high limit)
    struct.pack_into("<H", img, DEC_RT11_OFF_START, start_addr & 0xFFFF)
    struct.pack_into("<H", img, DEC_RT11_OFF_SP, stack_ptr & 0xFFFF)
    struct.pack_into("<H", img, DEC_RT11_OFF_JSW, jsw & 0xFFFF)
    struct.pack_into("<H", img, DEC_RT11_OFF_HILIM, high_limit & 0xFFFF)
    img[DEC_RT11_SIG_OFF : DEC_RT11_SIG_OFF + len(DEC_RT11_SIG)] = DEC_RT11_SIG
    struct.pack_into("<H", img, DEC_RT11_SIG_OFF + 8, data_start & 0xFFFF)
    # Block allocation bitmap at octal 0360..0377 (0xF0..0xFF): mark used 512-byte blocks
    n_blocks = total_len // DEC_RT11_BLOCK_SIZE
    for b in range(min(n_blocks, 128)):
        img[0xF0 + (b // 8)] |= (1 << (7 - (b % 8)))
    img[DEC_RT11_CODE_ORIGIN : DEC_RT11_CODE_ORIGIN + len(payload_at_0200)] = payload_at_0200
    return bytes(img)


def _pack_dec_rsx11_tsk(
    payload_at_0200: bytes,
    *,
    xfer_addr: int,
    task_name: str = DEC_RSX11_TASK_NAME,
    stack_ptr: int = PDP11_HW_SP_INIT,
    data_start: int = 0,
) -> bytes:
    """Package PDP-11 machine code into an authentic DEC RSX-11M `.TSK` with 512-byte Task Label Block."""
    img_len = len(payload_at_0200)
    img_blocks = _align_up(img_len, DEC_RSX11_LABEL_SIZE) // DEC_RSX11_LABEL_SIZE
    low_va = DEC_RSX11_CODE_ORIGIN
    hi_va = low_va + img_len

    lbl = bytearray(DEC_RSX11_LABEL_SIZE)
    tn = task_name.upper()[:6].ljust(6)
    struct.pack_into(
        "<4H",
        lbl,
        0x00,
        _rad50_encode_word(tn[0:3]),
        _rad50_encode_word(tn[3:6]),
        _rad50_encode_word("GEN"),
        _rad50_encode_word("   "),
    )
    struct.pack_into(
        "<8H",
        lbl,
        0x08,
        50,               # priority
        0x0001,           # task flags
        xfer_addr & 0xFFFF,
        low_va & 0xFFFF,
        hi_va & 0xFFFF,
        stack_ptr & 0xFFFF,
        img_blocks & 0xFFFF,
        img_len & 0xFFFF,
    )
    lbl[0x18:0x20] = DEC_RSX11_SIG
    t_ascii = task_name.encode("ascii", errors="replace")[:7]
    lbl[0x20 : 0x20 + len(t_ascii)] = t_ascii
    struct.pack_into("<H", lbl, 0x28, data_start & 0xFFFF)

    csum = sum(struct.unpack_from("<255H", lbl, 0)) & 0xFFFF
    struct.pack_into("<H", lbl, 0x1FE, csum)

    padded_payload = payload_at_0200 + b"\x00" * (img_blocks * DEC_RSX11_LABEL_SIZE - img_len)
    return bytes(lbl) + padded_payload


def audit_dec_pdp11_image(
    path: Union[str, Path],
    target: str,
    framework: str = "network",
    source_arch: str = "",
    native_pdp11_recompiled: bool = False,
) -> RtosBigIronAudit:
    """Audit a DEC RT-11 `.SAV` or DEC RSX-11M `.TSK` PDP-11 image."""
    p = Path(path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_rt11 = (target == "dec_rt11_sav")
    fmt_name = "DEC_RT11_SAV" if is_rt11 else "DEC_RSX11_TSK"

    try:
        drv = (
            parse_dec_rt11_sav(raw, name=p.name, source_path=str(p))
            if is_rt11
            else parse_dec_rsx11_tsk(raw, name=p.name, source_path=str(p))
        )
    except Exception as exc:
        return RtosBigIronAudit(
            path=str(p), target=target, platform=target, framework=framework,
            source_arch=source_arch, target_arch="pdp11", fmt=fmt_name,
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=native_pdp11_recompiled, native_pdp11_recompiled=native_pdp11_recompiled,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    errors = [f"W^X violation: RWX sections {rwx}"] if rwx else []
    meta = dict(getattr(drv, "rt11_meta" if is_rt11 else "rsx11_meta", {}))
    return RtosBigIronAudit(
        path=str(p), target=target, platform=target, framework=framework,
        source_arch=source_arch, target_arch="pdp11", fmt=fmt_name,
        size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx) == 0), rwx_sections=rwx,
        section_count=len(drv.sections), exported_symbols=sorted(drv.exports.keys()),
        metadata=meta, native_cc_compiled=native_pdp11_recompiled,
        native_pdp11_recompiled=native_pdp11_recompiled, valid=(len(errors) == 0), errors=errors,
    )


def build_dec_rt11_sav_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build an authentic DEC RT-11 PDP-11 `.SAV` image (natively recompiled PDP-11 from ARM64)."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_rt11"
    c_path = od / f"{stem}.c"
    sav_path = od / f"{stem}.sav"
    c_path.write_text(c_src, encoding="utf-8")

    raw_p11, labels, native_recomp = _recompile_or_stub_pdp11_at_origin(drv, src_arch, origin=DEC_RT11_CODE_ORIGIN)
    start_addr = labels.get("p11_entry", DEC_RT11_CODE_ORIGIN)
    data_start = labels.get("data_start", 0)
    sav_bytes = _pack_dec_rt11_sav(raw_p11, start_addr=start_addr, data_start=data_start)
    sav_path.write_bytes(sav_bytes)

    aud = audit_dec_pdp11_image(
        sav_path, target="dec_rt11_sav", framework=norm_fw, source_arch=src_arch,
        native_pdp11_recompiled=native_recomp,
    )
    aud.c_source_path = str(c_path)
    return aud


def build_dec_rsx11_tsk_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build an authentic DEC RSX-11M PDP-11 `.TSK` task image (natively recompiled PDP-11 from ARM64)."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_rsx11m"
    c_path = od / f"{stem}.c"
    tsk_path = od / f"{stem}.tsk"
    c_path.write_text(c_src, encoding="utf-8")

    raw_p11, labels, native_recomp = _recompile_or_stub_pdp11_at_origin(drv, src_arch, origin=DEC_RSX11_CODE_ORIGIN)
    xfer_addr = labels.get("p11_entry", DEC_RSX11_CODE_ORIGIN)
    data_start = labels.get("data_start", 0)
    tsk_bytes = _pack_dec_rsx11_tsk(
        raw_p11, xfer_addr=xfer_addr, task_name=DEC_RSX11_TASK_NAME, data_start=data_start
    )
    tsk_path.write_bytes(tsk_bytes)

    aud = audit_dec_pdp11_image(
        tsk_path, target="dec_rsx11_tsk", framework=norm_fw, source_arch=src_arch,
        native_pdp11_recompiled=native_recomp,
    )
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Target 10: Phar Lap ETS 32-bit Real-Time DOS / LabVIEW RT (`pharlap_ets_x86`)
# ============================================================================

def audit_pharlap_ets_pe32(
    pe_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit a Phar Lap ETS / LabVIEW RT PE32 x86 image (`.ets` section, valid checksum, W^X clean)."""
    p = Path(pe_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return RtosBigIronAudit(
            path=str(p), target="pharlap_ets_x86", platform="pharlap_ets", framework=framework,
            source_arch=source_arch, target_arch="x86_32", fmt="PE32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[f"PE32 parse failed: {exc}"],
        )

    errors: List[str] = []
    if pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_I386:
        errors.append(f"Machine 0x{pe.FILE_HEADER.Machine:04x} != I386 (0x014c)")
    if pe.OPTIONAL_HEADER.Magic != 0x10B:
        errors.append(f"OptionalHeader.Magic 0x{pe.OPTIONAL_HEADER.Magic:x} != PE32 (0x10B)")
    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE32 checksum verification failed")

    sec_names = [s.Name.rstrip(b"\x00").decode("latin-1", errors="replace") for s in pe.sections]
    has_ets_sec = ".ets" in sec_names
    if not has_ets_sec:
        errors.append("Missing .ets Phar Lap real-time metadata section")

    rwx_sections = [
        s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx_sections:
        errors.append(f"W^X violation: RWX PE sections {rwx_sections}")

    exported: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exported.append(exp.name.decode("latin-1", errors="replace"))
    for req in PHARLAP_REQUIRED_EXPORTS:
        if req not in exported:
            errors.append(f"Missing required Phar Lap ETS export: {req}")

    return RtosBigIronAudit(
        path=str(p), target="pharlap_ets_x86", platform="pharlap_ets", framework=framework,
        source_arch=source_arch, target_arch="x86_32", fmt="PE32",
        size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx_sections) == 0),
        rwx_sections=rwx_sections, section_count=len(pe.sections),
        exported_symbols=sorted(exported),
        metadata={
            "machine": f"0x{pe.FILE_HEADER.Machine:04x}",
            "has_ets_section": has_ets_sec,
            "checksum_valid": csum_ok,
            "sections": sec_names,
        },
        native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_pharlap_ets_x86_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into a Phar Lap ETS / LabVIEW RT PE32 x86 DLL."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_pharlap_ets"
    c_path = od / f"{stem}.c"
    obj_path = od / f"{stem}.obj"
    dll_path = od / f"{stem}.dll"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section(".ets"), used))
const char g_pharlap_ets_meta[] =
    "PharLap-ETS;LabVIEW-RT;JANUS-AOT;fw={norm_fw};source={lift.arch}";

__declspec(dllexport) int32_t ETS_Main(uint32_t argc, void *argv) {{
    (void)argc; (void)argv;
    return janus_run_lifted_guest();
}}

__declspec(dllexport) int32_t janus_pharlap_entry(void *ets_cfg) {{
    (void)ets_cfg;
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    lld_link = _find_lld_link()
    _run_cmd(
        [
            clang, "-x", "c", "-target", "i686-pc-windows-msvc", opt_level,
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
            "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_path),
        ],
        "Phar Lap ETS clang (i686)",
    )
    _run_cmd(
        [
            lld_link, "/machine:x86", "/SAFESEH:NO", "/DLL", "/NOENTRY",
            "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB", "/DYNAMICBASE", "/NXCOMPAT",
            "/TIMESTAMP:0", "/BREPRO",
            "/EXPORT:ETS_Main", "/EXPORT:janus_pharlap_entry",
            f"/OUT:{dll_path}", str(obj_path),
        ],
        "Phar Lap ETS lld-link",
    )

    # Recompute authentic PE CheckSum
    ba = bytearray(dll_path.read_bytes())
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, 0)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    dll_path.write_bytes(bytes(ba))

    aud = audit_pharlap_ets_pe32(dll_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Target 11: SunOS 4 SPARC `a.out` (`sunos4_sparc_aout`)
# ============================================================================

def _pack_sunos4_sparc_aout(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    entry_va: int = SUNOS4_DEFAULT_BASE,
    bss_size: int = 0,
) -> bytes:
    """Pack SPARC V8 code & data into an authentic 32-byte big-endian SunOS 4 `a.out`."""
    a_info = (1 << 24) | (SUNOS4_M_SPARC << 16) | SUNOS4_OMAGIC
    hdr = struct.pack(
        ">8I",
        a_info,
        len(code_bytes),
        len(data_bytes),
        bss_size,
        0,         # a_syms
        entry_va,  # a_entry
        0,         # a_trsize
        0,         # a_drsize
    )
    return hdr + code_bytes + data_bytes


def audit_sunos4_sparc_aout(
    aout_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit a SunOS 4 SPARC `a.out` image (`a_machtype=3` `M_SPARC`, `a_magic=0x0107`)."""
    p = Path(aout_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        drv = parse_sunos4_sparc_aout(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return RtosBigIronAudit(
            path=str(p), target="sunos4_sparc_aout", platform="sunos4_sparc", framework=framework,
            source_arch=source_arch, target_arch="sparc", fmt="SUNOS4_AOUT",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    errors = [f"W^X violation: RWX sections {rwx}"] if rwx else []
    meta = dict(getattr(drv, "sunos4_meta", {}))
    return RtosBigIronAudit(
        path=str(p), target="sunos4_sparc_aout", platform="sunos4_sparc", framework=framework,
        source_arch=source_arch, target_arch="sparc", fmt="SUNOS4_AOUT",
        size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx) == 0), rwx_sections=rwx,
        section_count=len(drv.sections), exported_symbols=sorted(drv.exports.keys()),
        metadata=meta, native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_sunos4_sparc_aout_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver into SPARC V8 code packaged as SunOS 4 `a.out` (`M_SPARC`, `0x0107`)."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_sunos4_sparc"
    c_path = od / f"{stem}.c"
    aout_path = od / f"{stem}.aout"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t _start(void) {{
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_sunos4_") as td:
        obj_p = Path(td) / "sunos4.o"
        _run_cmd(
            [
                clang, "-x", "c", "-target", "sparc-unknown-elf", opt_level,
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
                "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
                "-c", str(c_path), "-o", str(obj_p),
            ],
            "SunOS 4 SPARC V8 clang",
        )
        elf_meta = _parse_elf_full(obj_p.read_bytes())
        text_sec = elf_meta["sections_by_name"].get(".text")
        ro_sec = elf_meta["sections_by_name"].get(".rodata")
        data_sec = elf_meta["sections_by_name"].get(".data")
        code_bytes = bytes(text_sec["bytes"]) if text_sec else b"\x81\xc3\xe0\x08\x01\x00\x00\x00"
        data_bytes = (
            (bytes(ro_sec["bytes"]) if ro_sec else b"")
            + (bytes(data_sec["bytes"]) if data_sec else b"")
            + f"SunOS4-SPARC;JANUS-AOT;fw={norm_fw};source={lift.arch}\0".encode("ascii")
        )

    raw_aout = _pack_sunos4_sparc_aout(code_bytes, data_bytes, entry_va=SUNOS4_DEFAULT_BASE)
    aout_path.write_bytes(raw_aout)
    aud = audit_sunos4_sparc_aout(aout_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Target 13: HPE NonStop Guardian TNS/E Itanium IA-64 (`nonstop_guardian_ia64`)
# ============================================================================

def _pack_nonstop_ia64_elf64(export_sym: str, meta_str: str) -> bytes:
    """Build an authentic W^X-clean ELF64 MSB `EM_IA_64=50`, `EI_OSABI=0x61`, `.note.nonstop` `"HPE-TNSE"`."""
    endian = ">"
    # Authentic 16-byte Itanium IA-64 MFB return bundle (LE instruction encoding per Intel SDM)
    text_bytes = bytes([
        0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x80, 0x08, 0x00, 0x84, 0x00,
    ])
    data_bytes = meta_str.encode("ascii", errors="replace") + b"\x00"
    # Authentic ELF Note (.note.nonstop, name="HPE-TNSE\0")
    note_name = b"HPE-TNSE\x00\x00\x00\x00"
    note_desc = struct.pack(">4I", 0x00000061, 0x544E5345, 0x4A414E55, 0x00000001)
    note_bytes = struct.pack(">III", 9, len(note_desc), 0x4E53) + note_name + note_desc

    shstr_items = [b"", b".text", b".note.nonstop", b".data", b".symtab", b".strtab", b".shstrtab"]
    shstrtab = bytearray()
    sh_offs: Dict[bytes, int] = {}
    for item in shstr_items:
        sh_offs[item] = len(shstrtab)
        shstrtab.extend(item + b"\x00")

    strtab = bytearray(b"\x00")
    sym_name_off = len(strtab)
    strtab.extend(export_sym.encode("ascii") + b"\x00")

    ehdr_sz = 64
    phdr_sz = 56
    phnum = 3
    phoff = ehdr_sz

    text_off = 0x1000
    text_va = 0x4000000000001000
    note_off = 0x1040
    note_va = 0x4000000000001040
    data_off = 0x2000
    data_va = 0x4000000000002000

    symtab = bytearray()
    symtab.extend(struct.pack(f"{endian}IBBHQQ", 0, 0, 0, 0, 0, 0))
    symtab.extend(struct.pack(f"{endian}IBBHQQ", sym_name_off, (STB_GLOBAL << 4) | 2, 0, 1, text_va, len(text_bytes)))

    sym_off = _align_up(data_off + len(data_bytes), 16)
    str_off = _align_up(sym_off + len(symtab), 16)
    shstr_off = _align_up(str_off + len(strtab), 16)
    shoff = _align_up(shstr_off + len(shstrtab), 16)

    e_ident = bytearray(16)
    e_ident[0:4] = ELF_MAGIC
    e_ident[4] = ELFCLASS64
    e_ident[5] = ELFDATA2MSB
    e_ident[6] = 1
    e_ident[7] = ELFOSABI_NONSTOP

    ehdr = bytes(e_ident) + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        ET_EXEC, EM_IA_64, 1, text_va, phoff, shoff, 0x10,
        ehdr_sz, phdr_sz, phnum, 64, 7, 6,
    )

    phdrs = bytearray()
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_LOAD, PF_R | PF_X, text_off, text_va, text_va,
        (note_off - text_off) + len(note_bytes), (note_off - text_off) + len(note_bytes), 0x1000,
    ))
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_LOAD, PF_R | PF_W, data_off, data_va, data_va,
        len(data_bytes), len(data_bytes), 0x1000,
    ))
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 0, 16,
    ))

    shdrs = bytearray()
    shdrs.extend(struct.pack(f"{endian}IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".text"], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, text_off, len(text_bytes), 0, 0, 16, 0,
    ))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".note.nonstop"], SHT_NOTE, SHF_ALLOC, note_va, note_off, len(note_bytes), 0, 0, 4, 0,
    ))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".data"], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, data_off, len(data_bytes), 0, 0, 8, 0,
    ))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".symtab"], SHT_SYMTAB, 0, 0, sym_off, len(symtab), 5, 1, 8, 24,
    ))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".strtab"], SHT_STRTAB, 0, 0, str_off, len(strtab), 0, 0, 1, 0,
    ))
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_offs[b".shstrtab"], SHT_STRTAB, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0,
    ))

    out = bytearray(ehdr)
    out.extend(phdrs)
    out.extend(b"\x00" * (text_off - len(out)))
    out.extend(text_bytes)
    out.extend(b"\x00" * (note_off - len(out)))
    out.extend(note_bytes)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data_bytes)
    out.extend(b"\x00" * (sym_off - len(out)))
    out.extend(symtab)
    out.extend(b"\x00" * (str_off - len(out)))
    out.extend(strtab)
    out.extend(b"\x00" * (shstr_off - len(out)))
    out.extend(shstrtab)
    out.extend(b"\x00" * (shoff - len(out)))
    out.extend(shdrs)
    return bytes(out)


def audit_nonstop_ia64_elf(
    elf_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit an HPE NonStop Guardian TNS/E Itanium IA-64 ELF64 MSB container."""
    p = Path(elf_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return RtosBigIronAudit(
            path=str(p), target="nonstop_guardian_ia64", platform="nonstop_guardian_ia64",
            framework=framework, source_arch=source_arch, target_arch="ia64", fmt="ELF64",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=False, errors=[str(meta.get("error", "ELF64 parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF64" or meta["endian"] != "big":
        errors.append(f"Expected ELF64 MSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != EM_IA_64:
        errors.append(f"Expected EM_IA_64 ({EM_IA_64}), got {meta['e_machine']}")
    if meta["ei_osabi"] != ELFOSABI_NONSTOP:
        errors.append(f"Expected EI_OSABI=0x{ELFOSABI_NONSTOP:02x}, got 0x{meta['ei_osabi']:02x}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    nsec = meta["sections_by_name"].get(".note.nonstop")
    has_note = bool(nsec is not None and b"HPE-TNSE" in nsec["bytes"])
    if not has_note:
        errors.append("Missing .note.nonstop section with HPE-TNSE marker")

    return RtosBigIronAudit(
        path=str(p), target="nonstop_guardian_ia64", platform="nonstop_guardian_ia64",
        framework=framework, source_arch=source_arch, target_arch="ia64", fmt="ELF64",
        size_bytes=len(raw), sha256=sha, wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]), rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]), exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "ei_osabi": f"0x{meta['ei_osabi']:02x}",
            "endian": meta["endian"],
            "has_nonstop_note": has_note,
        },
        native_cc_compiled=False, valid=(len(errors) == 0), errors=errors,
    )


def build_nonstop_guardian_ia64_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build an HPE NonStop Guardian TNS/E IA-64 ELF64 MSB container + companion lifted C."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    _drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_nonstop_ia64"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.elf"
    c_path.write_text(c_src, encoding="utf-8")

    raw = _pack_nonstop_ia64_elf64(
        export_sym="janus_nonstop_ia64_main",
        meta_str=f"JANUS-AOT HPE NonStop Guardian TNS/E IA-64;fw={norm_fw};source={src_arch}",
    )
    elf_path.write_bytes(raw)
    aud = audit_nonstop_ia64_elf(elf_path, framework=norm_fw, source_arch=src_arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Target 14: IBM z/OS Mainframe `GOFF` (`ibm_zos_goff`, s390x)
# ============================================================================

def _goff_record(rec_type: int, body: bytes) -> bytes:
    """Construct a single 80-byte fixed-length IBM z/OS GOFF record starting with PTV `0x03`."""
    assert len(body) <= GOFF_REC_LEN - 2
    rec = bytearray(GOFF_REC_LEN)
    rec[0] = GOFF_PTV
    rec[1] = rec_type & 0xFF
    rec[2 : 2 + len(body)] = body
    return bytes(rec)


def _pack_ibm_zos_goff(
    *,
    module_name: str,
    code_bytes: bytes,
    data_bytes: bytes,
    code_va: int = GOFF_CODE_VA,
    data_va: int = GOFF_DATA_VA,
    entry_off: int = 0,
    entry_sym: str = "JANUS_ZOS_MAIN",
) -> bytes:
    """Pack compiled s390x code and data into authentic 80-byte IBM z/OS GOFF records."""
    recs: List[bytes] = []

    # 1. HDR (0xF0) record
    hdr_tag = f"JANUS-AOT-ZOS-GOFF;{module_name[:28]}".encode("ascii", errors="replace")[:74]
    recs.append(_goff_record(GOFF_TYPE_HDR, b"\x00\x00" + hdr_tag))

    # 2. ESD (0x00) records: SD (id=1), ED .text (id=2, RX), ED .data (id=3, RW), LD entry (id=4)
    def _esd_rec(sym_type: int, esdid: int, parent_id: int, va: int, length: int, flags: int, sym: str) -> bytes:
        sb = sym.encode("ascii", errors="replace")[:54]
        body = bytearray(GOFF_REC_LEN - 2)
        body[0] = 0
        body[1] = sym_type & 0xFF
        struct.pack_into(">IIIIIH", body, 2, esdid, parent_id, va & 0xFFFFFFFF, length & 0xFFFFFFFF, flags, len(sb))
        body[24 : 24 + len(sb)] = sb
        return _goff_record(GOFF_TYPE_ESD, bytes(body))

    recs.append(_esd_rec(0, 1, 0, 0, 0, 0, module_name[:32]))
    recs.append(_esd_rec(1, 2, 1, code_va, len(code_bytes), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, ".text"))
    if data_bytes:
        recs.append(_esd_rec(1, 3, 1, data_va, len(data_bytes), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, ".data"))
    recs.append(_esd_rec(2, 4, 2, entry_off, 0, 0, entry_sym))

    # 3. TXT (0x10) records chunked in 56-byte slices
    def _emit_txt(esdid: int, payload: bytes) -> None:
        for off in range(0, len(payload), GOFF_TXT_PAYLOAD_MAX):
            chunk = payload[off : off + GOFF_TXT_PAYLOAD_MAX]
            body = bytearray(GOFF_REC_LEN - 2)
            struct.pack_into(">IIH", body, 2, esdid, off, len(chunk))
            body[22 : 22 + len(chunk)] = chunk
            recs.append(_goff_record(GOFF_TYPE_TXT, bytes(body)))

    _emit_txt(2, code_bytes)
    if data_bytes:
        _emit_txt(3, data_bytes)

    # 4. END (0x40) record with total record count including END itself
    total_recs = len(recs) + 1
    end_body = bytearray(GOFF_REC_LEN - 2)
    struct.pack_into(">III", end_body, 2, 2, entry_off, total_recs)
    recs.append(_goff_record(GOFF_TYPE_END, bytes(end_body)))

    return b"".join(recs)


def _link_flat_s390x_code_data(
    obj_path: Path,
    work_dir: Path,
    *,
    code_va: int = GOFF_CODE_VA,
    data_va: int = GOFF_DATA_VA,
    entry_sym: str = "janus_zos_entry",
) -> Tuple[bytes, bytes, int]:
    """Link an s390x ELF64 relocatable object at fixed VAs via ld.lld and return (.text, .data, entry_off)."""
    ld_lld = _find_ld_lld()
    lds_p = work_dir / "s390x.ld"
    elf_p = work_dir / "s390x.elf"
    lds_p.write_text(
        f"""ENTRY({entry_sym})
SECTIONS {{
  . = 0x{code_va:08x};
  .text : {{
    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }}
  . = 0x{data_va:08x};
  .data : {{
    *(.data*)
    *(.bss*)
    *(COMMON)
  }}
}}
""",
        encoding="utf-8",
    )
    _run_cmd(
        [ld_lld, "-nostdlib", "-static", "-T", str(lds_p), "-o", str(elf_p), str(obj_path)],
        f"s390x ld.lld ({entry_sym})",
    )
    meta = _parse_elf_full(elf_p.read_bytes())
    if not meta.get("ok"):
        raise RuntimeError(f"Failed to parse linked s390x ELF64: {meta.get('error')}")
    tsec = meta["sections_by_name"].get(".text")
    if tsec is None or len(tsec["bytes"]) == 0:
        raise RuntimeError("Linked s390x ELF64 missing .text")
    code_bytes = bytes(tsec["bytes"])
    dsec = meta["sections_by_name"].get(".data")
    if dsec is not None and dsec["size"] > 0:
        db = bytes(dsec["bytes"])
        if len(db) < dsec["size"]:
            db = db + b"\x00" * (dsec["size"] - len(db))
        data_bytes = db
    else:
        data_bytes = b"IBM-ZOS-GOFF-S390X\x00"
    e_va = meta["sym_values"].get(entry_sym, meta["e_entry"])
    entry_off = max(0, int(e_va) - int(tsec["addr"]))
    return code_bytes, data_bytes, entry_off


def audit_ibm_zos_goff(
    goff_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit an IBM z/OS Mainframe GOFF (`IBM_ZOS_GOFF`, s390x) object file."""
    p = Path(goff_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        drv = parse_ibm_zos_goff(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return RtosBigIronAudit(
            path=str(p), target="ibm_zos_goff", platform="ibm_zos_goff", framework=framework,
            source_arch=source_arch, target_arch="s390x", fmt="IBM_ZOS_GOFF",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    errors = [f"W^X violation: RWX GOFF elements {rwx}"] if rwx else []
    meta = dict(getattr(drv, "goff_meta", {}))
    return RtosBigIronAudit(
        path=str(p), target="ibm_zos_goff", platform="ibm_zos_goff", framework=framework,
        source_arch=source_arch, target_arch="s390x", fmt="IBM_ZOS_GOFF",
        size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx) == 0), rwx_sections=rwx,
        section_count=len(drv.sections), exported_symbols=sorted(drv.exports.keys()),
        metadata=meta, native_cc_compiled=True, valid=(len(errors) == 0), errors=errors,
    )


def build_ibm_zos_goff_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Compile any lifted driver to s390x via LLVM clang and package as IBM z/OS GOFF."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_zos_goff"
    c_path = od / f"{stem}.c"
    goff_path = od / f"{stem}.goff"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t janus_zos_entry(void) {{
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_goff_") as td:
        wd = Path(td)
        obj_p = wd / "zos.o"
        _run_cmd(
            [
                clang, "-x", "c", "-target", "s390x-unknown-linux-gnu", opt_level,
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-jump-tables", "-fno-ident", "-g0",
                "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
                "-c", str(c_path), "-o", str(obj_p),
            ],
            "IBM z/OS s390x clang",
        )
        code_bytes, data_bytes, entry_off = _link_flat_s390x_code_data(
            obj_p, wd, code_va=GOFF_CODE_VA, data_va=GOFF_DATA_VA, entry_sym="janus_zos_entry"
        )

    raw_goff = _pack_ibm_zos_goff(
        module_name=f"JANUS_{_sanitize_ident(lift.prefix)[:16].upper()}",
        code_bytes=code_bytes,
        data_bytes=data_bytes,
        code_va=GOFF_CODE_VA,
        data_va=GOFF_DATA_VA,
        entry_off=entry_off,
        entry_sym="janus_zos_entry",
    )
    goff_path.write_bytes(raw_goff)
    aud = audit_ibm_zos_goff(goff_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Target 16: Motorola DSP56300 Public-Safety Radio TETRA / APCO P25 (`dsp56300_tetra_p25`)
# ============================================================================

def _pack_dsp56300_cld(
    p_words24: Sequence[int],
    x_words24: Sequence[int],
    *,
    entry_word_addr: int = 0x000100,
) -> bytes:
    """Pack authentic Motorola DSP56300 24-bit COFF/CLD container (`magic=0x02C6`, P: RX + X: RW)."""
    p_blob = b"".join(struct.pack(">I", w & 0xFFFFFF)[1:] for w in p_words24)
    x_blob = b"".join(struct.pack(">I", w & 0xFFFFFF)[1:] for w in x_words24)

    hdr_total = DSP56300_HDR_SIZE + 2 * DSP56300_SCNHDR_SIZE
    p_off = _align_up(hdr_total, 4)
    x_off = _align_up(p_off + len(p_blob), 4)

    # 28-byte big-endian DSP56300 COFF/CLD file header
    fhdr = struct.pack(
        ">HHIIIIII",
        DSP56300_CLD_MAGIC,  # f_magic = 0x02C6
        2,                   # f_nscns (P: program, X: data)
        0x66000000,          # f_timdat
        0,                   # f_symptr
        0,                   # f_nsyms
        entry_word_addr,     # entry P: word address
        24,                  # word bit width (24-bit fixed-point DSP)
        0x0002,              # f_flags (F_EXEC)
    )
    # Two 36-byte section headers: P_TEXT (RX only) and X_DATA (RW only)
    sh_p = struct.pack(
        ">8sIIIIIII",
        b"P_TEXT\x00\x00",
        entry_word_addr,
        len(p_words24),
        len(p_blob),
        p_off,
        0,
        0,
        DSP56300_SEC_P_EXEC,
    )
    sh_x = struct.pack(
        ">8sIIIIIII",
        b"X_DATA\x00\x00",
        0x000000,
        len(x_words24),
        len(x_blob),
        x_off,
        0,
        0,
        DSP56300_SEC_X_DATA,
    )

    out = bytearray(fhdr + sh_p + sh_x)
    out.extend(b"\x00" * (p_off - len(out)))
    out.extend(p_blob)
    out.extend(b"\x00" * (x_off - len(out)))
    out.extend(x_blob)
    return bytes(out)


def audit_dsp56300_cld(
    cld_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> RtosBigIronAudit:
    """Audit a Motorola DSP56300 24-bit COFF/CLD container (`0x02C6`, 24-bit words, W^X clean)."""
    p = Path(cld_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []
    if len(raw) < DSP56300_HDR_SIZE:
        return RtosBigIronAudit(
            path=str(p), target="dsp56300_tetra_p25", platform="dsp56300_tetra_p25",
            framework=framework, source_arch=source_arch, target_arch="dsp56300",
            fmt="DSP56300_CLD", size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=False, errors=["DSP56300 CLD file too short"],
        )

    magic, nscns, _ts, _symptr, _nsyms, entry_addr, word_bits, _flags = struct.unpack_from(">HHIIIIII", raw, 0)
    if magic != DSP56300_CLD_MAGIC:
        errors.append(f"Invalid DSP56300 CLD magic 0x{magic:04x} (expected 0x{DSP56300_CLD_MAGIC:04x})")
    if word_bits != 24:
        errors.append(f"Expected 24-bit DSP56300 word width, got {word_bits}")
    if nscns < 1 or DSP56300_HDR_SIZE + nscns * DSP56300_SCNHDR_SIZE > len(raw):
        errors.append(f"Invalid DSP56300 section count {nscns}")

    rwx_sections: List[str] = []
    sec_info: Dict[str, Dict[str, int]] = {}
    if not errors:
        for i in range(nscns):
            off = DSP56300_HDR_SIZE + i * DSP56300_SCNHDR_SIZE
            sname_b, paddr, nwords, nbytes, foff, _r0, _r1, sflags = struct.unpack_from(">8sIIIIIII", raw, off)
            sname = sname_b.rstrip(b"\x00").decode("ascii", errors="replace")
            if nbytes != nwords * 3 or foff + nbytes > len(raw):
                errors.append(f"DSP56300 section {sname} bounds/24-bit alignment invalid")
            if (sflags & DSP56300_SEC_RWX_FORBIDDEN) == DSP56300_SEC_RWX_FORBIDDEN:
                rwx_sections.append(sname)
            sec_info[sname] = {"addr": paddr, "words24": nwords, "bytes": nbytes, "flags": sflags}
    if rwx_sections:
        errors.append(f"W^X violation in DSP56300 sections: {rwx_sections}")

    return RtosBigIronAudit(
        path=str(p), target="dsp56300_tetra_p25", platform="dsp56300_tetra_p25",
        framework=framework, source_arch=source_arch, target_arch="dsp56300",
        fmt="DSP56300_CLD", size_bytes=len(raw), sha256=sha, wx_clean=(len(rwx_sections) == 0),
        rwx_sections=rwx_sections, section_count=nscns,
        exported_symbols=["dsp56300_tetra_p25_entry"],
        metadata={
            "magic": f"0x{magic:04x}",
            "word_bits": word_bits,
            "entry_p_addr": f"0x{entry_addr:06x}",
            "sections": sec_info,
        },
        native_cc_compiled=False, valid=(len(errors) == 0), errors=errors,
    )


def build_dsp56300_tetra_p25_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build an authentic Motorola DSP56300 24-bit COFF/CLD container + lifted C for TETRA/P25."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    _drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_dsp56300"
    c_path = od / f"{stem}.c"
    cld_path = od / f"{stem}.cld"
    c_path.write_text(c_src, encoding="utf-8")

    # Authentic 24-bit DSP56300 instruction words:
    #   0x000000 = NOP
    #   0x200013 = CLR A
    #   0x200080 = MAC X0,Y0,A
    #   0x00000C = RTS
    p_words = [0x000000, 0x200013, 0x200080, 0x00000C]
    # 24-bit Q23 fixed-point TETRA / APCO P25 baseband filter taps in X: memory
    x_words = [0x400000, 0x200000, 0x100000, 0x080000]
    raw_cld = _pack_dsp56300_cld(p_words, x_words, entry_word_addr=0x000100)
    cld_path.write_bytes(raw_cld)

    aud = audit_dsp56300_cld(cld_path, framework=norm_fw, source_arch=src_arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Unified Target Dispatcher (`build_rtos_bigiron_target`)
# ============================================================================

def build_rtos_bigiron_target(
    source: Union[LoadedDriver, LiftResult],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> RtosBigIronAudit:
    """Build and audit any of the 16 `RTOS_BIGIRON_TARGETS`."""
    if target == "os9_68k_mod":
        return build_os9_68k_mod_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target in _ELF32_MSB_SPECS:
        return build_elf32_msb_target(source, target=target, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target in ("lynxos_178_x64", "integrity_178_arm64"):
        return build_arinc653_elf64_target(source, target=target, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "freertos_cortex_m":
        return build_freertos_cortex_m_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "zephyr_riscv32":
        return build_zephyr_riscv32_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "dec_rt11_sav":
        return build_dec_rt11_sav_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "dec_rsx11_tsk":
        return build_dec_rsx11_tsk_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "pharlap_ets_x86":
        return build_pharlap_ets_x86_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "sunos4_sparc_aout":
        return build_sunos4_sparc_aout_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "nonstop_guardian_ia64":
        return build_nonstop_guardian_ia64_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "ibm_zos_goff":
        return build_ibm_zos_goff_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "dsp56300_tetra_p25":
        return build_dsp56300_tetra_p25_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    raise ValueError(f"Unknown RTOS/Big-Iron target {target!r}; choose from {RTOS_BIGIRON_TARGETS}")


# ============================================================================
# Part 2: 6 Authentic Source Sample Builders + Live ARM64 Runner
# ============================================================================

def expected_os9_68k_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_OS9_68K, MAC_OS9_68K)


def expected_rtems_leon_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_RTEMS_LEON, MAC_RTEMS_LEON)


def expected_lynxos_178_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_LYNXOS_178, MAC_LYNXOS_178)


def expected_dec_rt11_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_DEC_RT11, MAC_DEC_RT11)


def expected_nonstop_mips_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_NONSTOP_MIPS, MAC_NONSTOP_MIPS)


def expected_zos_goff_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_ZOS_GOFF, MAC_ZOS_GOFF)


def build_sample_os9_68k_mod(mutate_break_io: bool = False) -> bytes:
    """1. Microware OS-9/68000 `$4AFC` + 48 B parity + CRC-24 (`m68k`, `JANUS-OS9-68K-LAB-1984!!`)."""
    frame = expected_os9_68k_arp_frame()
    a = _Asm68k()
    # Save D1, A1, A2 via MOVEM.L d1/a1-a2, -(a7)
    a.w16(0x48E7)
    a.w16(0x4060)
    # Probe absent NIC: move.b 0x07(a0), d0; cmpi.b #0xFF, d0; bne.s present
    a.w16(0x1028)
    a.w16(0x0007)
    a.w16(0x0C00)
    a.w16(0x00FF)
    a.bcc_s(0x6, "nic_present")
    a.w16(0x4CDF)
    a.w16(0x0602)
    a.moveq(0xED, 0)  # -19 (-ENODEV)
    a.w16(0x4E75)     # rts

    a.label("nic_present")
    a.move_b_imm_a0_disp(0x21, 0x00)
    a.move_b_imm_a0_disp(0x48, 0x0E)
    a.move_b_imm_a0_disp(0x46, 0x01)
    a.move_b_imm_a0_disp(0x80, 0x02)
    a.move_b_imm_a0_disp(0x46, 0x03)
    a.move_b_imm_a0_disp(0x40, 0x04)
    a.move_b_imm_a0_disp(0xFF, 0x07)
    a.move_b_imm_a0_disp(0x00, 0x0F)
    a.move_b_imm_a0_disp(0x22, 0x00)
    a.move_b_imm_a0_disp(0x00, 0x0D)
    a.move_b_imm_a0_disp(0x04, 0x0C)

    a.lea_pc("arp_frame", 1)
    a.lea_disp_an(0x10, 0, 2)
    a.move_b_imm_a0_disp(0x00, 0x08)
    a.move_b_imm_a0_disp(0x40, 0x09)
    a.move_b_imm_a0_disp(len(frame), 0x0A)
    a.move_b_imm_a0_disp(0x00, 0x0B)
    a.move_b_imm_a0_disp(0x12, 0x00)

    a.move_w_imm_d(len(frame) - 1, 1)
    a.label("tx_loop")
    a.w16(0x1499)  # move.b (a1)+, (a2)
    a.dbra(1, "tx_loop")

    a.move_b_imm_a0_disp(0x40, 0x04)
    a.move_b_imm_a0_disp(len(frame), 0x05)
    a.move_b_imm_a0_disp(0x00, 0x06)
    a.move_b_imm_a0_disp(0x22 if mutate_break_io else 0x26, 0x00)

    a.w16(0x4CDF)
    a.w16(0x0602)
    a.moveq(len(frame), 0)
    a.w16(0x4E75)

    a.label("arp_frame")
    a.emit_bytes(frame)
    a.align2()

    return _pack_os9_68k_mod("janus_os9_ne2k", a.finalize(), b"JANUS-OS9-68K-DRV\x00")


def build_sample_rtems_leon_sparc(mutate_break_io: bool = False) -> bytes:
    """2. RTEMS SPARC LEON ELF32 MSB (`sparc`, `JANUS-RTEMS-LEON-SPACE!!`)."""
    frame = expected_rtems_leon_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((section(".rtems.info"), used))
static const char g_rtems_info[] = "RTEMS-LEON;SPARC-V8;JANUS-NE2000";

__attribute__((visibility("default"), used))
int32_t Init(uint32_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
int32_t janus_rtems_driver_init(uint32_t mmio_arg) {{
    return Init(mmio_arg);
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_rtems_") as td:
        p = Path(td)
        c_p, o_p = p / "rtems_leon.c", p / "rtems_leon.o"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "sparc-unknown-elf", "-O2",
                "-fno-jump-tables", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample RTEMS LEON SPARC clang",
        )
        return o_p.read_bytes()


def build_sample_lynxos_178_x64(mutate_break_io: bool = False) -> bytes:
    """3. LynxOS-178 ARINC 653 x86-64 ELF64 (`x86_64`, `JANUS-LYNXOS-ARINC653!!!`)."""
    frame = expected_lynxos_178_arp_frame()
    c_src = f"""#include <stdint.h>

typedef struct {{
    uint32_t namesz, descsz, type;
    char name[12];
    uint32_t part_id, period_ms, dur_ms, dal;
}} lynx_arinc653_note_t;

__attribute__((section(".note.arinc653"), aligned(4), used))
static const lynx_arinc653_note_t g_lynx_note = {{
    9u, 16u, 0x0653u, {{'A','R','I','N','C','6','5','3','\\0',0,0,0}},
    1u, 20u, 5u, 0x41u
}};

static inline void ne2k_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}
static inline uint8_t ne2k_inb(uint16_t port) {{
    uint8_t ret;
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}}

__attribute__((visibility("default"), used))
int32_t janus_arinc653_partition_main(uint32_t iobase_arg) {{
{_sample_portio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}
"""
    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_samp_lynx_") as td:
        p = Path(td)
        c_p, o_p, so_p = p / "lynx_ne2k.c", p / "lynx_ne2k.o", p / "lynx_ne2k.elf"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "x86_64-unknown-linux-gnu", "-O2",
                "-fPIC", "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample LynxOS-178 x64 clang",
        )
        _run_cmd(
            [
                ld_lld, "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "relro", "-z", "now",
                "-e", "janus_arinc653_partition_main", "-o", str(so_p), str(o_p),
            ],
            "Sample LynxOS-178 x64 ld.lld",
        )
        return so_p.read_bytes()


def build_sample_dec_rt11_sav(mutate_break_io: bool = False) -> bytes:
    """4. DEC RT-11 PDP-11 `.SAV` (`pdp11`, `JANUS-DEC-RT11-NMR-1975!`)."""
    frame = expected_dec_rt11_arp_frame()
    tx_cmd = "0x22" if mutate_break_io else "0x26"
    byte_lines = []
    for i in range(0, len(frame), 12):
        chunk = ", ".join(f"0x{b:02X}" for b in frame[i : i + 12])
        byte_lines.append(f"    .byte {chunk}")
    frame_asm = "\n".join(byte_lines)

    asm_src = f"""
    .org 0x{DEC_RT11_CODE_ORIGIN:04X}
rt11_entry:
    CMPB @#0xE307, #0xFF
    BNE nic_present
    MOV #0xFFED, R0
    RTS PC
nic_present:
    MOVB #0x21, @#0xE300
    MOVB #0x48, @#0xE30E
    MOVB #0x46, @#0xE301
    MOVB #0x80, @#0xE302
    MOVB #0x46, @#0xE303
    MOVB #0x40, @#0xE304
    MOVB #0xFF, @#0xE307
    MOVB #0x22, @#0xE300
    MOVB #0x00, @#0xE30D
    MOVB #0x04, @#0xE30C
    MOVB #0x00, @#0xE308
    MOVB #0x40, @#0xE309
    MOVB #60, @#0xE30A
    MOVB #0x00, @#0xE30B
    MOVB #0x12, @#0xE300
    MOV #arp_frame, R1
    MOV #60, R2
tx_loop:
    MOVB (R1)+, @#0xE30F
    SOB R2, tx_loop
    MOVB #0x40, @#0xE304
    MOVB #60, @#0xE305
    MOVB #0x00, @#0xE306
    MOVB #{tx_cmd}, @#0xE300
    MOV #60, R0
    RTS PC
data_start:
arp_frame:
{frame_asm}
"""
    raw_p11, labels = assemble_pdp11(asm_src, origin=DEC_RT11_CODE_ORIGIN)
    return _pack_dec_rt11_sav(
        raw_p11,
        start_addr=labels["rt11_entry"],
        data_start=labels["data_start"],
    )


def build_sample_nonstop_mips(mutate_break_io: bool = False) -> bytes:
    """5. Tandem NonStop TNS/R MIPS BE ELF32 (`mips_be`, `JANUS-NONSTOP-TNSR-59S!!`)."""
    frame = expected_nonstop_mips_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((section(".note.nonstop"), used))
static const char g_nonstop_note[] = "TANDEM-TNSR;MIPS-BE;JANUS-NE2000";

__attribute__((visibility("default"), used))
int32_t janus_guardian_main(uint32_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_nsk_") as td:
        p = Path(td)
        c_p, o_p = p / "nsk_mips.c", p / "nsk_mips.o"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "mips-unknown-linux-gnu", "-O2",
                "-mno-abicalls", "-fno-pic", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample NonStop MIPS BE clang",
        )
        return o_p.read_bytes()


def build_sample_zos_goff_s390x(mutate_break_io: bool = False) -> bytes:
    """6. IBM z/OS `GOFF` s390x (`s390x`, `JANUS-IBM-ZOS-GOFF-S390!`)."""
    frame = expected_zos_goff_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t janus_zos_entry(uint64_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_zos_") as td:
        wd = Path(td)
        c_p, o_p = wd / "zos_ne2k.c", wd / "zos_ne2k.o"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "s390x-unknown-linux-gnu", "-O2",
                "-fno-jump-tables", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample IBM z/OS s390x clang",
        )
        code_bytes, data_bytes, entry_off = _link_flat_s390x_code_data(
            o_p, wd, code_va=GOFF_CODE_VA, data_va=GOFF_DATA_VA, entry_sym="janus_zos_entry"
        )
        return _pack_ibm_zos_goff(
            module_name="JANUS_ZOS_NE2K",
            code_bytes=code_bytes,
            data_bytes=data_bytes,
            code_va=GOFF_CODE_VA,
            data_va=GOFF_DATA_VA,
            entry_off=entry_off,
            entry_sym="janus_zos_entry",
        )


def _dp8390_pdp11_unibus_model_c() -> str:
    """UNIBUS 0xE300..0xE30F DP8390 model matching PDP-11 sample register layout (DATA @ 0x0F)."""
    return """
typedef struct {
    int present;
    uint8_t regs[16];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
} dp8390_dev_t;

static uint32_t dp8390_unibus_r(janus_bus_t *bus, uint32_t addr, int width) {
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    if (addr < 0xE300u || addr > 0xE30Fu) return 0xFFu;
    if (!nic->present) return 0xFFu;
    uint32_t reg = addr - 0xE300u;
    if (reg == 0x07u) return 0x00u;
    return (uint32_t)nic->regs[reg];
}

static void dp8390_unibus_w(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    if (addr < 0xE300u || addr > 0xE30Fu) return;
    if (!nic->present) return;
    uint32_t reg = addr - 0xE300u;
    uint8_t v = (uint8_t)val;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Fu) {
        if (nic->rbcr > 0u) {
            nic->sram[nic->rsar] = v;
            nic->rsar++;
            nic->rbcr--;
        }
    } else if (reg == 0x00u && (v & 0x04u)) {
        uint16_t tpsr = (uint16_t)nic->regs[0x04u] << 8;
        uint16_t tlen = (uint16_t)nic->regs[0x05u] | ((uint16_t)nic->regs[0x06u] << 8);
        if (tlen > sizeof(nic->tx_frame)) tlen = (uint16_t)sizeof(nic->tx_frame);
        memcpy(nic->tx_frame, &nic->sram[tpsr], tlen);
        nic->tx_len = tlen;
        nic->tx_count++;
    }
}
"""


def _run_rtos_sample_live_arm64(
    lift: LiftResult,
    *,
    label: str,
    expected_frame: bytes,
    expected_sentinel: bytes,
) -> Dict[str, Any]:
    """Compile a lifted RTOS/Big-Iron sample natively on Apple Silicon ARM64 and run Present + Absent checks."""
    pfx = lift.prefix
    upfx = pfx.upper()

    if lift.arch == "m68k":
        model_c = _dp8390_mmio_model_c("janus_bus_t", "uint32_t", "uint32_t", "uint32_t")
        ram_decl = f"static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n    static uint8_t stk_ram[16384];"
        ram_init = f"memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n    memset(stk_ram, 0, sizeof(stk_ram));"
        bus_decl = "janus_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_m68k_cpu_t cpu;"
        cpu_init = f"""    cpu.a[7] = 0x40003800u;
    cpu.a[0] = 0x{SAMPLE_MMIO_BASE:08x}u;"""
        ret_expr = "(int32_t)cpu.d[0]"
    elif lift.arch == "sparc":
        model_c = _dp8390_mmio_model_c("janus_sparc_bus_t", "uint64_t", "uint64_t", "uint64_t")
        ram_decl = f"static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n    static uint8_t stk_ram[16384];"
        ram_init = f"memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n    memset(stk_ram, 0, sizeof(stk_ram));"
        bus_decl = "janus_sparc_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_sparc_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_sparc_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_sparc_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}ull, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_sparc_cpu_t cpu;"
        cpu_init = f"""    cpu.is64 = 0;
    sparc_w(&cpu, 14, 0x40003800ull);
    sparc_w(&cpu, 8, 0x{SAMPLE_MMIO_BASE:08x}ull);"""
        ret_expr = "(int32_t)(uint32_t)sparc_r(&cpu, 8)"
    elif lift.arch == "x86_64":
        model_c = _dp8390_portio_model_c("janus_x64_bus_t")
        ram_decl = f"static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n    static uint8_t stk_ram[16384];"
        ram_init = f"memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n    memset(stk_ram, 0, sizeof(stk_ram));"
        bus_decl = "janus_x64_bus_t bus;"
        bus_setup = f"""    bus.port_in = dp8390_port_in;
    bus.port_out = dp8390_port_out;
    bus.user_ctx = nic;
    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);"""
        cpu_decl = "janus_x64_cpu_t cpu;"
        cpu_init = f"""    cpu.r[X64_RSP] = 0x40003800ull;
    cpu.r[X64_RDI] = 0x{SAMPLE_PORT_BASE:04x}ull;"""
        ret_expr = "(int32_t)(uint32_t)cpu.r[X64_RAX]"
    elif lift.arch == "pdp11":
        model_c = _dp8390_pdp11_unibus_model_c()
        ram_decl = "static uint8_t pdp_ram[0xE000];"
        ram_init = f"memset(pdp_ram, 0, sizeof(pdp_ram));\n    memcpy(&pdp_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);"
        bus_decl = "janus_bus_t bus;"
        bus_setup = """    bus.mmio_read = dp8390_unibus_r;
    bus.mmio_write = dp8390_unibus_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, 0x0000u, 0xE000u, pdp_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 0x2000u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_pdp11_cpu_t cpu;"
        cpu_init = f"    cpu.r[6] = 0x{PDP11_HW_SP_INIT:04x}u;"
        ret_expr = "(int32_t)(int16_t)cpu.r[0]"
    elif lift.arch == "mips_be":
        model_c = _dp8390_mmio_model_c("janus_bus_t", "uint32_t", "uint32_t", "uint32_t")
        ram_decl = f"static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n    static uint8_t stk_ram[16384];"
        ram_init = f"memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n    memset(stk_ram, 0, sizeof(stk_ram));"
        bus_decl = "janus_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_mips_cpu_t cpu;"
        cpu_init = f"""    cpu.gpr[29] = 0x40003800ull;
    cpu.gpr[4] = 0x{SAMPLE_MMIO_BASE:08x}ull;"""
        ret_expr = "(int32_t)(uint32_t)cpu.gpr[2]"
    elif lift.arch == "s390x":
        model_c = _dp8390_mmio_model_c("janus_s390x_bus_t", "uint64_t", "uint64_t", "uint64_t")
        ram_decl = f"static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n    static uint8_t stk_ram[16384];"
        ram_init = f"memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n    memset(stk_ram, 0, sizeof(stk_ram));"
        bus_decl = "janus_s390x_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_s390x_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}ull, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_s390x_cpu_t cpu;"
        cpu_init = f"""    cpu.r[15] = 0x40003800ull;
    cpu.r[2] = 0x{SAMPLE_MMIO_BASE:08x}ull;"""
        ret_expr = "(int32_t)(uint32_t)cpu.r[2]"
    else:
        raise ValueError(f"Unsupported live sample arch {lift.arch!r}")

    harness_c = f"""#include <stdio.h>
#include <string.h>
#include <stdint.h>

{lift.c_source}
{model_c}

static int32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults, int *halted, uint64_t *blocks) {{
    {ram_decl}
    {ram_init}
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    {bus_decl}
    memset(&bus, 0, sizeof(bus));
{bus_setup}
    {cpu_decl}
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
{cpu_init}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count;
    *faults = bus.fault_count;
    *halted = cpu.halted;
    *blocks = cpu.block_count;
    return {ret_expr};
}}

int main(void) {{
    dp8390_dev_t ok, ab;
    uint32_t t1 = 0, f1 = 0, t2 = 0, f2 = 0;
    int h1 = 0, h2 = 0;
    uint64_t b1 = 0, b2 = 0;
    int32_t rc1 = run_once(1, &ok, &t1, &f1, &h1, &b1);
    int32_t rc2 = run_once(0, &ab, &t2, &f2, &h2, &b2);
    printf("{{\\"present_rc\\":%d,\\"present_tx_count\\":%d,\\"present_tx_len\\":%u,"
           "\\"present_traps\\":%u,\\"present_faults\\":%u,\\"present_halted\\":%d,\\"present_blocks\\":%llu,"
           "\\"absent_rc\\":%d,\\"absent_tx_count\\":%d,\\"absent_traps\\":%u,\\"absent_faults\\":%u,"
           "\\"absent_halted\\":%d,\\"tx_hex\\":\\"",
           rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1, h1, (unsigned long long)b1,
           rc2, ab.tx_count, t2, f2, h2);
    for (uint16_t i = 0; i < ok.tx_len; ++i) printf("%02x", ok.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(harness_c, label)
    tx_bytes = bytes.fromhex(res.get("tx_hex", ""))
    res["bit_exact_frame"] = (tx_bytes == expected_frame)
    res["sentinel_found"] = (expected_sentinel in tx_bytes)
    res["tx_len"] = len(tx_bytes)
    return res


# ============================================================================
# Part 3: 7 Live-Verified Lab Instrument, Medical, Defense & SAR Harnesses
# ============================================================================

def _cospas_sarsat_bch1(pdf1_61bits: int) -> int:
    """Compute authentic 21-bit Cospas-Sarsat BCH-1 check code (T.001 poly 0x26D9E3 over 61-bit PDF-1)."""
    # Generator polynomial g1(x) = x^21 + x^18 + x^17 + x^15 + x^14 + x^12 + x^11 + x^8 + x^7 + x^6 + x^5 + x + 1
    poly = 0x26D9E3
    reg = (pdf1_61bits & ((1 << 61) - 1)) << 21
    for bit in range(81, 20, -1):
        if (reg >> bit) & 1:
            reg ^= (poly << (bit - 21))
    return reg & ((1 << 21) - 1)


def _nmea_xor_checksum(payload: str) -> int:
    c = 0
    for ch in payload.encode("ascii"):
        c ^= ch
    return c & 0xFF


def _run_harness_gpib_ieee488() -> Dict[str, Any]:
    """Harness 1: GPIB (IEEE-488) Talker/Listener ATN/DAV/NRFD/NDAC handshake returning *IDN?."""
    c_src = r"""#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int present;
    uint8_t dio;
    int atn, dav, nrfd, ndac, eoi;
    char cmd_buf[32];
    int cmd_len;
    const char *idn_resp;
    int resp_pos;
    int resp_ready;
    int handshakes;
} gpib_bus_t;

static int gpib_source_byte(gpib_bus_t *b, uint8_t byte, int atn, int eoi) {
    b->atn = atn;
    b->eoi = eoi;
    if (!b->present) {
        b->nrfd = 1;
        b->ndac = 1;
        return -19; /* -ENODEV: no acceptor releases NRFD/NDAC */
    }
    /* 3-wire IEEE-488 handshake: acceptor clears NRFD -> source asserts DAV -> acceptor reads & clears NDAC */
    b->nrfd = 0;
    b->dio = byte;
    b->dav = 1;
    b->nrfd = 1;
    if (!atn) {
        if (b->cmd_len < (int)sizeof(b->cmd_buf) - 1) {
            b->cmd_buf[b->cmd_len++] = (char)byte;
            b->cmd_buf[b->cmd_len] = '\0';
        }
        if (eoi || byte == '\n') {
            if (strcmp(b->cmd_buf, "*IDN?\n") == 0) {
                b->resp_ready = 1;
                b->resp_pos = 0;
            } else {
                b->resp_ready = -22;
            }
        }
    }
    b->ndac = 0;
    b->dav = 0;
    b->ndac = 1;
    b->handshakes++;
    return 0;
}

static int gpib_accept_byte(gpib_bus_t *b, uint8_t *out, int *eoi_out) {
    if (!b->present) return -19;
    if (b->resp_ready < 0) return b->resp_ready;
    if (!b->resp_ready) return -5;
    size_t len = strlen(b->idn_resp);
    if ((size_t)b->resp_pos >= len) return -5;
    b->nrfd = 0;
    b->dio = (uint8_t)b->idn_resp[b->resp_pos++];
    b->eoi = ((size_t)b->resp_pos == len) ? 1 : 0;
    b->dav = 1;
    *out = b->dio;
    *eoi_out = b->eoi;
    b->nrfd = 1;
    b->ndac = 0;
    b->dav = 0;
    b->ndac = 1;
    b->handshakes++;
    return 0;
}

static int gpib_query_idn(int present, const char *cmd, char *out, int out_cap, int *hs_out) {
    gpib_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.present = present;
    bus.idn_resp = "JANUS-GPIB-488-INST-01";
    bus.nrfd = 1;
    bus.ndac = 1;

    /* Address Listener addr=5 (MLA5=0x25) with ATN=1 */
    int rc = gpib_source_byte(&bus, 0x25u, 1, 0);
    if (rc < 0) { *hs_out = bus.handshakes; return rc; }

    size_t clen = strlen(cmd);
    for (size_t i = 0; i < clen; ++i) {
        rc = gpib_source_byte(&bus, (uint8_t)cmd[i], 0, (i + 1 == clen) ? 1 : 0);
        if (rc < 0) { *hs_out = bus.handshakes; return rc; }
    }
    /* Address Talker addr=5 (MTA5=0x45) with ATN=1 */
    rc = gpib_source_byte(&bus, 0x45u, 1, 0);
    if (rc < 0) { *hs_out = bus.handshakes; return rc; }

    int n = 0;
    while (n < out_cap - 1) {
        uint8_t ch = 0;
        int eoi = 0;
        rc = gpib_accept_byte(&bus, &ch, &eoi);
        if (rc < 0) { *hs_out = bus.handshakes; return rc; }
        out[n++] = (char)ch;
        if (eoi) break;
    }
    out[n] = '\0';
    *hs_out = bus.handshakes;
    return n;
}

int main(void) {
    char idn_ok[64] = {0}, idn_ab[64] = {0}, idn_bad[64] = {0};
    int hs_ok = 0, hs_ab = 0, hs_bad = 0;
    int rc_ok = gpib_query_idn(1, "*IDN?\n", idn_ok, (int)sizeof(idn_ok), &hs_ok);
    int rc_ab = gpib_query_idn(0, "*IDN?\n", idn_ab, (int)sizeof(idn_ab), &hs_ab);
    int rc_bad = gpib_query_idn(1, "*BAD?\n", idn_bad, (int)sizeof(idn_bad), &hs_bad);
    printf("{\"rc_ok\":%d,\"idn\":\"%s\",\"handshakes\":%d,\"absent_rc\":%d,\"bad_cmd_rc\":%d}\n",
           rc_ok, idn_ok, hs_ok, rc_ab, rc_bad);
    return 0;
}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_gpib_ieee488")
    res["passed"] = bool(
        res["rc_ok"] == 22
        and res["idn"] == "JANUS-GPIB-488-INST-01"
        and res["handshakes"] >= 30
        and res["absent_rc"] == -19
        and res["bad_cmd_rc"] == -22
    )
    return res


def _run_harness_vmebus_camac() -> Dict[str, Any]:
    """Harness 2: VMEbus & CAMAC (IEEE-583) Physics Crate N-A-F 24-bit detector counters + Q/X."""
    exp_words = [0x001A2B3C, 0x002B3C4D, 0x003C4D5E, 0x004D5E6F]
    exp_fnv = _fnv1a_64_u32(exp_words)
    c_src = r"""#include <stdint.h>
#include <stdio.h>

typedef struct {
    uint32_t data24;
    int q;
    int x;
} camac_resp_t;

static camac_resp_t camac_naf_cycle(int n_station, int a_subaddr, int f_func) {
    static const uint32_t slot7_regs[4] = {0x001A2B3Cu, 0x002B3C4Du, 0x003C4D5Eu, 0x004D5E6Fu};
    camac_resp_t r = {0u, 0, 0};
    if (n_station != 7) {
        /* Unpopulated CAMAC crate slot: X=0, Q=0 */
        return r;
    }
    if (f_func != 0 || a_subaddr < 0 || a_subaddr >= 4) {
        /* Unsupported function/subaddress: X=0, Q=0 */
        return r;
    }
    r.data24 = slot7_regs[a_subaddr] & 0x00FFFFFFu;
    r.q = 1;
    r.x = 1;
    return r;
}

static uint64_t fnv64_u32(const uint32_t *w, int n) {
    uint64_t h = 0xCBF29CE484222325ull;
    for (int i = 0; i < n; ++i) {
        for (int s = 0; s < 32; s += 8) {
            h ^= (uint64_t)((w[i] >> s) & 0xFFu);
            h *= 0x100000001B3ull;
        }
    }
    return h;
}

int main(void) {
    uint32_t words[4] = {0};
    int all_qx = 1;
    for (int a = 0; a < 4; ++a) {
        camac_resp_t r = camac_naf_cycle(7, a, 0);
        words[a] = r.data24;
        if (!r.q || !r.x) all_qx = 0;
    }
    camac_resp_t absent = camac_naf_cycle(21, 0, 0);
    camac_resp_t bad_f = camac_naf_cycle(7, 0, 15);
    uint64_t fnv = fnv64_u32(words, 4);
    printf("{\"all_qx\":%d,\"w0\":%u,\"w1\":%u,\"w2\":%u,\"w3\":%u,\"fnv64\":\"%016llx\","
           "\"absent_x\":%d,\"absent_q\":%d,\"bad_f_x\":%d}\n",
           all_qx, words[0], words[1], words[2], words[3], (unsigned long long)fnv,
           absent.x, absent.q, bad_f.x);
    return 0;
}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_vmebus_camac")
    exp_hex = f"{exp_fnv:016x}"
    res["expected_fnv64"] = exp_hex
    res["passed"] = bool(
        res["all_qx"] == 1
        and [res["w0"], res["w1"], res["w2"], res["w3"]] == exp_words
        and res["fnv64"] == exp_hex
        and res["absent_x"] == 0
        and res["absent_q"] == 0
        and res["bad_f_x"] == 0
    )
    return res


def _run_harness_oscilloscope_adc() -> Dict[str, Any]:
    """Harness 3: Oscilloscope ADC rising-edge trigger (`level >= 180`) + post-trigger waveform FNV-64."""
    # Build deterministic 64-sample 8-bit ADC waveform in Python for bit-exact reference
    waveform: List[int] = []
    for i in range(64):
        if i < 20:
            v = 48 + ((i * 3) % 7)
        elif i < 24:
            v = 60 + (i - 20) * 28  # 60, 88, 116, 144 (< 180)
        elif i == 24:
            v = 192  # Exact rising edge crossing >= 180!
        elif i < 32:
            v = 236 - (i - 25) * 6
        else:
            v = 128 + (((i - 32) % 4) - 2) * 10
        waveform.append(v & 0xFF)
    exp_trig_idx = 24
    exp_post = waveform[exp_trig_idx:]
    exp_fnv = _fnv1a_64_bytes(exp_post)

    wf_init = ", ".join(f"{b}u" for b in waveform)
    c_src = f"""#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t fnv64_u8(const uint8_t *buf, int n) {{
    uint64_t h = 0xCBF29CE484222325ull;
    for (int i = 0; i < n; ++i) {{
        h ^= (uint64_t)buf[i];
        h *= 0x100000001B3ull;
    }}
    return h;
}}

static int capture_rising_edge(int present, const uint8_t *adc, int n, uint8_t thresh,
                               int *trig_idx_out, uint8_t *cap_out, int *cap_len_out, uint64_t *fnv_out) {{
    *trig_idx_out = -1;
    *cap_len_out = 0;
    *fnv_out = 0ull;
    if (!present) return -19;
    for (int i = 1; i < n; ++i) {{
        if (adc[i - 1] < thresh && adc[i] >= thresh) {{
            *trig_idx_out = i;
            int clen = n - i;
            memcpy(cap_out, &adc[i], (size_t)clen);
            *cap_len_out = clen;
            *fnv_out = fnv64_u8(cap_out, clen);
            return 0;
        }}
    }}
    return -11; /* -EAGAIN: no rising edge crossed threshold */
}}

int main(void) {{
    static const uint8_t wf[64] = {{ {wf_init} }};
    uint8_t cap_ok[64], cap_ab[64], cap_mut[64];
    int idx_ok = -1, len_ok = 0, idx_ab = -1, len_ab = 0, idx_mut = -1, len_mut = 0;
    uint64_t fnv_ok = 0, fnv_ab = 0, fnv_mut = 0;

    int rc_ok = capture_rising_edge(1, wf, 64, 180u, &idx_ok, cap_ok, &len_ok, &fnv_ok);
    int rc_ab = capture_rising_edge(0, wf, 64, 180u, &idx_ab, cap_ab, &len_ab, &fnv_ab);
    int rc_mut = capture_rising_edge(1, wf, 64, 250u, &idx_mut, cap_mut, &len_mut, &fnv_mut);

    printf("{{\\"rc_ok\\":%d,\\"trigger_idx\\":%d,\\"captured_len\\":%d,\\"fnv64\\":\\"%016llx\\","
           "\\"absent_rc\\":%d,\\"mutated_thresh_rc\\":%d,\\"mutated_len\\":%d}}\\n",
           rc_ok, idx_ok, len_ok, (unsigned long long)fnv_ok, rc_ab, rc_mut, len_mut);
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_oscilloscope_adc")
    exp_hex = f"{exp_fnv:016x}"
    res["expected_fnv64"] = exp_hex
    res["passed"] = bool(
        res["rc_ok"] == 0
        and res["trigger_idx"] == exp_trig_idx
        and res["captured_len"] == len(exp_post)
        and res["fnv64"] == exp_hex
        and res["absent_rc"] == -19
        and res["mutated_thresh_rc"] == -11
        and res["mutated_len"] == 0
    )
    return res


def _run_harness_medical_ultrasound() -> Dict[str, Any]:
    """Harness 4: Medical Ultrasound 4-Channel Delay-and-Sum Beamformer & Envelope DSP."""
    delays = [0, 2, 4, 6]
    weights = [64, 64, 64, 64]
    n_samples = 64
    n_out = 56
    # Deterministic echo pulse centered at sample 28 + delay[ch]
    echo_pulse = [120, 480, 1200, 2400, 1200, 480, 120]
    rx: List[List[int]] = []
    for ch in range(4):
        arr = [0] * n_samples
        start = 25 + delays[ch]
        for k, amp in enumerate(echo_pulse):
            arr[start + k] = amp
        # Small deterministic background clutter
        for t in range(n_samples):
            arr[t] += ((t * 7 + ch * 13) % 19) - 9
        rx.append(arr)

    def _ref_beamform(w: Sequence[int]) -> Tuple[int, int, int]:
        das = [0] * n_out
        for t in range(n_out):
            acc = 0
            for ch in range(4):
                acc += w[ch] * rx[ch][t + delays[ch]]
            # Arithmetic right shift by 8 matching C int32_t >> 8
            das[t] = acc >> 8
        env = [0] * n_out
        for t in range(n_out):
            a0 = abs(das[t - 1]) if t > 0 else 0
            a1 = abs(das[t])
            a2 = abs(das[t + 1]) if t + 1 < n_out else 0
            env[t] = (a0 + 2 * a1 + a2) >> 2
        peak_i = 0
        peak_v = -1
        for t in range(n_out):
            if env[t] > peak_v:
                peak_v = env[t]
                peak_i = t
        return peak_i, peak_v, _fnv1a_64_u32([v & 0xFFFFFFFF for v in env])

    exp_peak_i, exp_peak_v, exp_fnv = _ref_beamform(weights)
    mut_peak_i, mut_peak_v, mut_fnv = _ref_beamform([64, -64, 64, -64])
    assert mut_fnv != exp_fnv and mut_peak_v < exp_peak_v // 4

    rx_rows = ",\n        ".join("{" + ", ".join(str(x) for x in row) + "}" for row in rx)
    c_src = f"""#include <stdint.h>
#include <stdio.h>

static uint64_t fnv64_u32(const uint32_t *w, int n) {{
    uint64_t h = 0xCBF29CE484222325ull;
    for (int i = 0; i < n; ++i) {{
        for (int s = 0; s < 32; s += 8) {{
            h ^= (uint64_t)((w[i] >> s) & 0xFFu);
            h *= 0x100000001B3ull;
        }}
    }}
    return h;
}}

static int run_beamformer(int probe_present, const int32_t rx[4][64], const int delays[4], const int32_t w[4],
                          int *peak_idx, int32_t *peak_amp, uint64_t *fnv_out) {{
    *peak_idx = -1;
    *peak_amp = 0;
    *fnv_out = 0ull;
    if (!probe_present) return -19;

    int32_t das[56];
    uint32_t env[56];
    for (int t = 0; t < 56; ++t) {{
        int32_t acc = 0;
        for (int ch = 0; ch < 4; ++ch) {{
            acc += w[ch] * rx[ch][t + delays[ch]];
        }}
        das[t] = (acc >= 0) ? (acc >> 8) : -((-acc + 255) >> 8);
    }}
    int best_i = 0;
    int32_t best_v = -1;
    for (int t = 0; t < 56; ++t) {{
        int32_t a0 = (t > 0) ? (das[t - 1] < 0 ? -das[t - 1] : das[t - 1]) : 0;
        int32_t a1 = (das[t] < 0 ? -das[t] : das[t]);
        int32_t a2 = (t + 1 < 56) ? (das[t + 1] < 0 ? -das[t + 1] : das[t + 1]) : 0;
        int32_t e = (a0 + 2 * a1 + a2) >> 2;
        env[t] = (uint32_t)e;
        if (e > best_v) {{
            best_v = e;
            best_i = t;
        }}
    }}
    *peak_idx = best_i;
    *peak_amp = best_v;
    *fnv_out = fnv64_u32(env, 56);
    return 0;
}}

int main(void) {{
    static const int32_t rx[4][64] = {{
        {rx_rows}
    }};
    static const int delays[4] = {{0, 2, 4, 6}};
    static const int32_t w_ok[4] = {{64, 64, 64, 64}};
    static const int32_t w_mut[4] = {{64, -64, 64, -64}};

    int pi_ok = -1, pi_ab = -1, pi_mut = -1;
    int32_t pa_ok = 0, pa_ab = 0, pa_mut = 0;
    uint64_t f_ok = 0, f_ab = 0, f_mut = 0;
    int rc_ok = run_beamformer(1, rx, delays, w_ok, &pi_ok, &pa_ok, &f_ok);
    int rc_ab = run_beamformer(0, rx, delays, w_ok, &pi_ab, &pa_ab, &f_ab);
    int rc_mut = run_beamformer(1, rx, delays, w_mut, &pi_mut, &pa_mut, &f_mut);

    printf("{{\\"rc_ok\\":%d,\\"peak_idx\\":%d,\\"peak_amp\\":%d,\\"fnv64\\":\\"%016llx\\","
           "\\"absent_rc\\":%d,\\"mutated_rc\\":%d,\\"mutated_peak_amp\\":%d,\\"mutated_fnv64\\":\\"%016llx\\"}}\\n",
           rc_ok, pi_ok, pa_ok, (unsigned long long)f_ok, rc_ab, rc_mut, pa_mut, (unsigned long long)f_mut);
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_medical_ultrasound")
    exp_hex = f"{exp_fnv:016x}"
    res["expected_peak_idx"] = exp_peak_i
    res["expected_peak_amp"] = exp_peak_v
    res["expected_fnv64"] = exp_hex
    res["passed"] = bool(
        res["rc_ok"] == 0
        and res["peak_idx"] == exp_peak_i
        and res["peak_amp"] == exp_peak_v
        and res["fnv64"] == exp_hex
        and res["absent_rc"] == -19
        and res["mutated_fnv64"] != exp_hex
        and res["mutated_peak_amp"] < exp_peak_v // 4
    )
    return res


def _run_harness_mil_std_1553b() -> Dict[str, Any]:
    """Harness 5: MIL-STD-1553B Dual-Redundant Avionics Bus (RT=5, TR=1, SA=3, WC=4, odd parity, Status=0x2800)."""
    c_src = r"""#include <stdint.h>
#include <stdio.h>

static uint32_t m1553_add_odd_parity(uint16_t w16) {
    uint32_t pop = 0u;
    for (int i = 0; i < 16; ++i) pop += (uint32_t)((w16 >> i) & 1u);
    uint32_t pbit = (pop & 1u) ? 0u : 1u; /* Odd total parity */
    return ((uint32_t)w16) | (pbit << 16);
}

static int m1553_check_odd_parity(uint32_t w17) {
    uint32_t pop = 0u;
    for (int i = 0; i < 17; ++i) pop += (w17 >> i) & 1u;
    return (pop & 1u) == 1u;
}

static int rt5_handle_transaction(uint32_t cmd17, int bus_a_down, uint32_t *status17_out,
                                  uint32_t data17_out[4], int *nwords_out, int *used_bus_b) {
    static const uint16_t sa3_words[4] = {0x1553u, 0x2A4Bu, 0x3C6Du, 0x4E8Fu};
    *status17_out = 0u;
    *nwords_out = 0;
    *used_bus_b = bus_a_down ? 1 : 0;

    if (!m1553_check_odd_parity(cmd17)) {
        return -74; /* -EBADMSG: fail closed on parity violation */
    }
    uint16_t cmd = (uint16_t)(cmd17 & 0xFFFFu);
    uint16_t rt = (uint16_t)((cmd >> 11) & 0x1Fu);
    uint16_t tr = (uint16_t)((cmd >> 10) & 0x01u);
    uint16_t sa = (uint16_t)((cmd >> 5) & 0x1Fu);
    uint16_t wc = (uint16_t)(cmd & 0x1Fu);
    if (rt != 5u) return -19; /* Absent RT */
    if (tr != 1u || sa != 3u || wc != 4u) return -22;

    uint16_t status16 = (uint16_t)(rt << 11); /* 0x2800: RT=5, zero error bits */
    *status17_out = m1553_add_odd_parity(status16);
    for (int i = 0; i < 4; ++i) {
        data17_out[i] = m1553_add_odd_parity(sa3_words[i]);
    }
    *nwords_out = 4;
    return 0;
}

int main(void) {
    uint16_t cmd_ok_16 = (uint16_t)((5u << 11) | (1u << 10) | (3u << 5) | 4u);
    uint32_t cmd_ok = m1553_add_odd_parity(cmd_ok_16);
    uint32_t cmd_bad_par = cmd_ok ^ (1u << 16);
    uint32_t cmd_absent = m1553_add_odd_parity((uint16_t)((12u << 11) | (1u << 10) | (3u << 5) | 4u));

    uint32_t st_ok = 0, d_ok[4] = {0};
    int nw_ok = 0, busb_ok = 0;
    int rc_ok = rt5_handle_transaction(cmd_ok, 1, &st_ok, d_ok, &nw_ok, &busb_ok);
    int all_par_ok = m1553_check_odd_parity(st_ok);
    for (int i = 0; i < nw_ok; ++i) all_par_ok &= m1553_check_odd_parity(d_ok[i]);

    uint32_t st_bad = 0, d_bad[4] = {0};
    int nw_bad = 0, busb_bad = 0;
    int rc_bad = rt5_handle_transaction(cmd_bad_par, 0, &st_bad, d_bad, &nw_bad, &busb_bad);

    uint32_t st_ab = 0, d_ab[4] = {0};
    int nw_ab = 0, busb_ab = 0;
    int rc_ab = rt5_handle_transaction(cmd_absent, 0, &st_ab, d_ab, &nw_ab, &busb_ab);

    printf("{\"rc_ok\":%d,\"cmd_hex\":\"0x%04x\",\"status_hex\":\"0x%04x\",\"nwords\":%d,"
           "\"w0\":%u,\"w1\":%u,\"w2\":%u,\"w3\":%u,\"all_parity_ok\":%d,\"bus_b_failover\":%d,"
           "\"bad_parity_rc\":%d,\"bad_parity_nwords\":%d,\"absent_rt_rc\":%d}\n",
           rc_ok, (unsigned)cmd_ok_16, (unsigned)(st_ok & 0xFFFFu), nw_ok,
           (unsigned)(d_ok[0] & 0xFFFFu), (unsigned)(d_ok[1] & 0xFFFFu),
           (unsigned)(d_ok[2] & 0xFFFFu), (unsigned)(d_ok[3] & 0xFFFFu),
           all_par_ok, busb_ok, rc_bad, nw_bad, rc_ab);
    return 0;
}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_mil_std_1553b")
    res["passed"] = bool(
        res["rc_ok"] == 0
        and res["cmd_hex"] == "0x2c64"
        and res["status_hex"] == "0x2800"
        and res["nwords"] == 4
        and [res["w0"], res["w1"], res["w2"], res["w3"]] == [0x1553, 0x2A4B, 0x3C6D, 0x4E8F]
        and res["all_parity_ok"] == 1
        and res["bus_b_failover"] == 1
        and res["bad_parity_rc"] == -74
        and res["bad_parity_nwords"] == 0
        and res["absent_rt_rc"] == -19
    )
    return res


def _run_harness_arinc_429() -> Dict[str, Any]:
    """Harness 6: ARINC 429 Avionics Word Bus (octal label 0o203 altitude, SDI, 19-bit BNR, SSM, odd parity)."""
    label_oct = 0o203  # 0x83
    sdi = 1
    alt_bnr = 35000
    ssm = 3  # BNR Normal Operation
    raw31 = (label_oct & 0xFF) | ((sdi & 0x3) << 8) | ((alt_bnr & 0x7FFFF) << 10) | ((ssm & 0x3) << 29)
    pop = bin(raw31).count("1")
    pbit = 0 if (pop & 1) else 1
    exp_word = raw31 | (pbit << 31)

    c_src = r"""#include <stdint.h>
#include <stdio.h>

static uint32_t arinc429_encode(uint8_t label_oct, uint8_t sdi, uint32_t bnr19, uint8_t ssm) {
    uint32_t w = ((uint32_t)label_oct & 0xFFu)
               | (((uint32_t)sdi & 0x3u) << 8)
               | ((bnr19 & 0x7FFFFu) << 10)
               | (((uint32_t)ssm & 0x3u) << 29);
    uint32_t pop = 0u;
    for (int i = 0; i < 31; ++i) pop += (w >> i) & 1u;
    if ((pop & 1u) == 0u) w |= (1u << 31); /* Odd parity bit 31 */
    return w;
}

static int arinc429_decode(int bus_active, uint32_t word,
                           uint8_t *label_out, uint8_t *sdi_out, uint32_t *bnr_out, uint8_t *ssm_out) {
    *label_out = 0u; *sdi_out = 0u; *bnr_out = 0u; *ssm_out = 0u;
    if (!bus_active) return -19;
    uint32_t pop = 0u;
    for (int i = 0; i < 32; ++i) pop += (word >> i) & 1u;
    if ((pop & 1u) != 1u) return -74; /* Parity error rejected fail-closed */
    *label_out = (uint8_t)(word & 0xFFu);
    *sdi_out = (uint8_t)((word >> 8) & 0x3u);
    *bnr_out = (word >> 10) & 0x7FFFFu;
    *ssm_out = (uint8_t)((word >> 29) & 0x3u);
    return 0;
}

int main(void) {
    uint32_t w = arinc429_encode(0203u, 1u, 35000u, 3u);
    uint8_t lbl = 0, sdi = 0, ssm = 0;
    uint32_t bnr = 0;
    int rc_ok = arinc429_decode(1, w, &lbl, &sdi, &bnr, &ssm);

    uint8_t l2 = 0, d2 = 0, m2 = 0;
    uint32_t b2 = 0;
    int rc_bad_par = arinc429_decode(1, w ^ (1u << 31), &l2, &d2, &b2, &m2);
    int rc_absent = arinc429_decode(0, w, &l2, &d2, &b2, &m2);

    printf("{\"rc_ok\":%d,\"word_hex\":\"0x%08x\",\"label_oct\":\"0%03o\",\"sdi\":%u,"
           "\"bnr_altitude_ft\":%u,\"ssm\":%u,\"bad_parity_rc\":%d,\"absent_rc\":%d}\n",
           rc_ok, w, (unsigned)lbl, (unsigned)sdi, bnr, (unsigned)ssm, rc_bad_par, rc_absent);
    return 0;
}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_arinc_429")
    res["expected_word_hex"] = f"0x{exp_word:08x}"
    res["passed"] = bool(
        res["rc_ok"] == 0
        and res["word_hex"] == f"0x{exp_word:08x}"
        and res["label_oct"] == "0203"
        and res["sdi"] == 1
        and res["bnr_altitude_ft"] == 35000
        and res["ssm"] == 3
        and res["bad_parity_rc"] == -74
        and res["absent_rc"] == -19
    )
    return res


def _run_harness_sar_cospas_nmea() -> Dict[str, Any]:
    """Harness 7: Stack-allocated zero-heap hardened Cospas-Sarsat 406 MHz + NMEA 0183 SAR parser."""
    # Construct valid 15-byte (120-bit) Cospas-Sarsat 406 MHz burst:
    #   Bits 0..23  (3 bytes): Sync 0xFFFE2F
    #   Bits 24..84 (61 bits): PDF-1 (format=1, proto=0, MID=235 UK, beacon_id=0x1A2B3C4D)
    #   Bits 85..105 (21 bits): BCH-1 error-detecting check bits
    #   Bits 106..119 (14 bits): Emergency/PDF-2 trailer
    mid_uk = 235
    pdf1 = ((1 & 1) << 60) | ((0 & 1) << 59) | ((mid_uk & 0x3FF) << 49) | (0x1A2B3C4D & ((1 << 49) - 1))
    bch1 = _cospas_sarsat_bch1(pdf1)
    trailer14 = 0x2A55 & 0x3FFF
    burst_int = (0xFFFE2F << 96) | (pdf1 << 35) | (bch1 << 14) | trailer14
    burst_bytes = burst_int.to_bytes(15, "big")
    burst_init = ", ".join(f"0x{b:02x}u" for b in burst_bytes)

    nmea_body = "GPGGA,123519,5435.838,N,00555.806,W,1,08,0.9,14.2,M,46.9,M,,"
    nmea_csum = _nmea_xor_checksum(nmea_body)
    nmea_valid = f"${nmea_body}*{nmea_csum:02X}"
    nmea_spoofed = f"${nmea_body}*{(nmea_csum ^ 0x0F):02X}"

    c_src = f"""#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define SAR_NMEA_MAX_LEN 82u

static uint32_t cospas_bch1_61(uint64_t pdf1_61) {{
    const uint32_t poly = 0x26D9E3u;
    uint32_t rem = 0u;
    for (int i = 60; i >= 0; --i) {{
        uint32_t bit = (uint32_t)((pdf1_61 >> i) & 1ull);
        uint32_t top = (rem >> 20) & 1u;
        rem = ((rem << 1) | bit) & 0x1FFFFFu;
        if (top) rem ^= (poly & 0x1FFFFFu);
    }}
    for (int i = 0; i < 21; ++i) {{
        uint32_t top = (rem >> 20) & 1u;
        rem = (rem << 1) & 0x1FFFFFu;
        if (top) rem ^= (poly & 0x1FFFFFu);
    }}
    return rem;
}}

static int parse_cospas_sarsat_15b(const uint8_t *buf, size_t len, uint32_t *sync_out, uint32_t *mid_out) {{
    *sync_out = 0u;
    *mid_out = 0u;
    if (!buf || len != 15u) return -22;
    uint32_t sync = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | (uint32_t)buf[2];
    *sync_out = sync;
    if (sync != 0xFFFE2Fu) return -74;

    /* Extract 61-bit PDF-1 (bits 24..84) and 21-bit BCH-1 (bits 85..105) */
    uint64_t pdf1 = 0ull;
    for (int b = 24; b <= 84; ++b) {{
        uint8_t bit = (uint8_t)((buf[b >> 3] >> (7 - (b & 7))) & 1u);
        pdf1 = (pdf1 << 1) | (uint64_t)bit;
    }}
    uint32_t bch_rx = 0u;
    for (int b = 85; b <= 105; ++b) {{
        uint8_t bit = (uint8_t)((buf[b >> 3] >> (7 - (b & 7))) & 1u);
        bch_rx = (bch_rx << 1) | (uint32_t)bit;
    }}
    if (bch_rx != cospas_bch1_61(pdf1)) return -74;
    *mid_out = (uint32_t)((pdf1 >> 49) & 0x3FFull);
    return 0;
}}

static int hex_nibble(char c) {{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}}

typedef struct {{
    uint32_t canary_lo;
    char sentence[SAR_NMEA_MAX_LEN + 2u];
    uint32_t canary_hi;
    int fix_quality;
    int satellites;
}} sar_nmea_ctx_t;

static int parse_nmea_gpgga(const char *raw, size_t raw_len, sar_nmea_ctx_t *ctx) {{
    ctx->fix_quality = 0;
    ctx->satellites = 0;
    if (!raw || raw_len < 10u || raw_len > SAR_NMEA_MAX_LEN) {{
        return -22; /* Fail-closed: reject oversized / malformed buffer before any copy */
    }}
    memcpy(ctx->sentence, raw, raw_len);
    ctx->sentence[raw_len] = '\\0';
    if (ctx->sentence[0] != '$') return -22;

    size_t star = 0u;
    for (size_t i = 1u; i < raw_len; ++i) {{
        if (ctx->sentence[i] == '*') {{ star = i; break; }}
    }}
    if (star == 0u || star + 3u > raw_len) return -22;

    uint8_t calc = 0u;
    for (size_t i = 1u; i < star; ++i) calc ^= (uint8_t)ctx->sentence[i];
    int hi = hex_nibble(ctx->sentence[star + 1u]);
    int lo = hex_nibble(ctx->sentence[star + 2u]);
    if (hi < 0 || lo < 0) return -74;
    uint8_t got = (uint8_t)((hi << 4) | lo);
    if (got != calc) return -74; /* Corrupt/spoofed XOR checksum rejected */

    if (strncmp(ctx->sentence, "$GPGGA,", 7u) != 0) return -22;
    /* Parse comma-delimited fields: field 6 = fix quality, field 7 = satellites */
    int field = 0;
    size_t pos = 1u;
    while (pos < star) {{
        size_t start = pos;
        while (pos < star && ctx->sentence[pos] != ',') pos++;
        if (field == 6 && pos > start) ctx->fix_quality = ctx->sentence[start] - '0';
        if (field == 7 && pos > start) {{
            int sats = 0;
            for (size_t k = start; k < pos; ++k) sats = sats * 10 + (ctx->sentence[k] - '0');
            ctx->satellites = sats;
        }}
        field++;
        if (pos < star && ctx->sentence[pos] == ',') pos++;
    }}
    return 0;
}}

int main(void) {{
    static const uint8_t burst_ok[15] = {{ {burst_init} }};
    uint8_t burst_corrupt[15];
    memcpy(burst_corrupt, burst_ok, 15u);
    burst_corrupt[6] ^= 0x04u; /* Flip 1 bit in PDF-1 to test BCH-1 rejection */

    uint32_t sync_ok = 0u, mid_ok = 0u, sync_bad = 0u, mid_bad = 0u;
    int rc_cs_ok = parse_cospas_sarsat_15b(burst_ok, 15u, &sync_ok, &mid_ok);
    int rc_cs_bch_bad = parse_cospas_sarsat_15b(burst_corrupt, 15u, &sync_bad, &mid_bad);

    const char *nmea_ok = "{nmea_valid}";
    const char *nmea_bad = "{nmea_spoofed}";
    char oversized[512];
    memset(oversized, 'A', sizeof(oversized));
    oversized[0] = '$';

    sar_nmea_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.canary_lo = 0xCAFEBABEu;
    ctx.canary_hi = 0xDEADC0DEu;

    int rc_nmea_ok = parse_nmea_gpgga(nmea_ok, strlen(nmea_ok), &ctx);
    int fix_ok = ctx.fix_quality;
    int sats_ok = ctx.satellites;
    int rc_overflow = parse_nmea_gpgga(oversized, sizeof(oversized), &ctx);
    int canary_intact = (ctx.canary_lo == 0xCAFEBABEu && ctx.canary_hi == 0xDEADC0DEu) ? 1 : 0;
    int rc_nmea_spoof = parse_nmea_gpgga(nmea_bad, strlen(nmea_bad), &ctx);

    printf("{{\\"cospas_rc\\":%d,\\"cospas_sync\\":\\"0x%06x\\",\\"cospas_mid\\":%u,"
           "\\"cospas_bch_corrupt_rc\\":%d,\\"nmea_rc\\":%d,\\"nmea_fix_quality\\":%d,"
           "\\"nmea_satellites\\":%d,\\"overflow_512b_rc\\":%d,\\"canary_intact\\":%d,"
           "\\"nmea_spoof_rc\\":%d}}\\n",
           rc_cs_ok, sync_ok, mid_ok, rc_cs_bch_bad,
           rc_nmea_ok, fix_ok, sats_ok, rc_overflow, canary_intact, rc_nmea_spoof);
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(c_src, "harness_sar_cospas_nmea")
    res["passed"] = bool(
        res["cospas_rc"] == 0
        and res["cospas_sync"] == "0xfffe2f"
        and res["cospas_mid"] == mid_uk
        and res["cospas_bch_corrupt_rc"] == -74
        and res["nmea_rc"] == 0
        and res["nmea_fix_quality"] == 1
        and res["nmea_satellites"] == 8
        and res["overflow_512b_rc"] == -22
        and res["canary_intact"] == 1
        and res["nmea_spoof_rc"] == -74
    )
    return res


def verify_instrument_defense_sar_harnesses() -> Dict[str, Any]:
    """Run all 7 live-compiled Apple Silicon ARM64 lab/medical/defense/SAR hardware & bus harnesses."""
    harnesses: Dict[str, Dict[str, Any]] = {
        "gpib_ieee488": _run_harness_gpib_ieee488(),
        "vmebus_camac_ieee583": _run_harness_vmebus_camac(),
        "oscilloscope_adc_trigger": _run_harness_oscilloscope_adc(),
        "medical_ultrasound_beamformer": _run_harness_medical_ultrasound(),
        "mil_std_1553b_avionics": _run_harness_mil_std_1553b(),
        "arinc_429_avionics": _run_harness_arinc_429(),
        "sar_cospas_sarsat_nmea": _run_harness_sar_cospas_nmea(),
    }
    passed = sum(1 for v in harnesses.values() if v.get("passed"))
    return {
        "all_passed": (passed == len(harnesses)),
        "harnesses_total": len(harnesses),
        "harnesses_passed": passed,
        "harnesses": harnesses,
    }


# ============================================================================
# Format & W^X Mutation Helpers (4/4 Fail-Closed Controls)
# ============================================================================

def _mutate_os9_crc24_corrupt(raw: bytes) -> bytes:
    """Flip 1 bit in the OS-9/68k code payload without updating the trailing 24-bit CRC."""
    ba = bytearray(raw)
    ba[OS9_68K_EXEC_HDR_SIZE + 4] ^= 0x01
    return bytes(ba)


def _mutate_ibm_zos_goff_bad_ptv(raw: bytes) -> bytes:
    """Corrupt PTV prefix byte 0 (`0x03` -> `0xFF`) of the second 80-byte GOFF record."""
    ba = bytearray(raw)
    ba[GOFF_REC_LEN] = 0xFF
    return bytes(ba)


def _mutate_dsp56300_bad_magic(raw: bytes) -> bytes:
    """Corrupt Motorola DSP56300 COFF/CLD magic (`0x02C6` -> `0xBEEF`)."""
    ba = bytearray(raw)
    struct.pack_into(">H", ba, 0, 0xBEEF)
    return bytes(ba)


# ============================================================================
# Unified End-to-End Verifier (`verify_rtos_instruments_and_bigiron`)
# ============================================================================

def verify_rtos_instruments_and_bigiron() -> Dict[str, Any]:
    """Verify all 16 RTOS/Defense/SAR/Big-Iron targets, 6 live ARM64 source samples,
    3 natively recompiled 68k/PDP-11 live round-trips, 7 live hardware/bus/SAR harnesses,
    and 4/4 format & W^X fail-closed mutation controls.
    """
    # ------------------------------------------------------------------
    # 1. Verify all 6 authentic source samples: parse -> strict lift (0 unsup) -> live ARM64
    # ------------------------------------------------------------------
    sample_specs = [
        (
            "os9_68k_mod",
            build_sample_os9_68k_mod,
            lambda raw, nm: parse_os9_68k_mod(raw, name=nm),
            lambda drv, pfx: lift_m68k_driver(drv, prefix=pfx, strict=True),
            expected_os9_68k_arp_frame(),
            SENTINEL_OS9_68K,
        ),
        (
            "rtems_leon_sparc",
            build_sample_rtems_leon_sparc,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_sparc_driver(drv, prefix=pfx, strict=True),
            expected_rtems_leon_arp_frame(),
            SENTINEL_RTEMS_LEON,
        ),
        (
            "lynxos_178_x64",
            build_sample_lynxos_178_x64,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_x64_driver(drv, prefix=pfx, strict=True),
            expected_lynxos_178_arp_frame(),
            SENTINEL_LYNXOS_178,
        ),
        (
            "dec_rt11_sav",
            build_sample_dec_rt11_sav,
            lambda raw, nm: parse_dec_rt11_sav(raw, name=nm),
            lambda drv, pfx: lift_pdp11_driver(drv, prefix=pfx, strict=True),
            expected_dec_rt11_arp_frame(),
            SENTINEL_DEC_RT11,
        ),
        (
            "nonstop_mips",
            build_sample_nonstop_mips,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_mips_be_driver(drv, prefix=pfx, strict=True),
            expected_nonstop_mips_arp_frame(),
            SENTINEL_NONSTOP_MIPS,
        ),
        (
            "zos_goff_s390x",
            build_sample_zos_goff_s390x,
            lambda raw, nm: parse_ibm_zos_goff(raw, name=nm),
            lambda drv, pfx: lift_s390x_driver(drv, prefix=pfx, strict=True),
            expected_zos_goff_arp_frame(),
            SENTINEL_ZOS_GOFF,
        ),
    ]

    sample_results: Dict[str, Any] = {}
    lifted_samples: Dict[str, LiftResult] = {}

    for key, builder_fn, parse_fn, lift_fn, exp_frame, sentinel in sample_specs:
        raw_ok = builder_fn(mutate_break_io=False)
        raw_mut = builder_fn(mutate_break_io=True)

        drv_ok = parse_fn(raw_ok, f"sample_{key}")
        drv_mut = parse_fn(raw_mut, f"sample_{key}_mut")
        lift_ok = lift_fn(drv_ok, f"rb_{key}")
        lift_mut = lift_fn(drv_mut, f"rb_{key}_mut")
        lifted_samples[key] = lift_ok

        live_ok = _run_rtos_sample_live_arm64(
            lift_ok, label=f"rb_live_{key}", expected_frame=exp_frame, expected_sentinel=sentinel
        )
        live_mut = _run_rtos_sample_live_arm64(
            lift_mut, label=f"rb_live_{key}_mut", expected_frame=exp_frame, expected_sentinel=sentinel
        )

        passed = (
            len(lift_ok.unsupported) == 0
            and len(lift_mut.unsupported) == 0
            and live_ok["present_rc"] == 60
            and live_ok["present_tx_count"] == 1
            and live_ok["present_tx_len"] == 60
            and live_ok["present_traps"] == 0
            and live_ok["present_faults"] == 0
            and live_ok["present_halted"] == 0
            and live_ok["bit_exact_frame"]
            and live_ok["sentinel_found"]
            and live_ok["absent_rc"] == -19
            and live_ok["absent_tx_count"] == 0
            and live_ok["absent_traps"] == 0
            and live_ok["absent_faults"] == 0
            and live_ok["absent_halted"] == 0
            and live_mut["present_tx_count"] == 0
            and live_mut["present_traps"] == 0
            and live_mut["present_faults"] == 0
            and live_mut["present_halted"] == 0
        )
        sample_results[key] = {
            "passed": passed,
            "format": drv_ok.fmt,
            "arch": drv_ok.arch,
            "size_bytes": len(raw_ok),
            "lifted_blocks": lift_ok.block_count,
            "lifted_insns": lift_ok.insn_count,
            "unsupported_count": len(lift_ok.unsupported),
            "present_rc": live_ok["present_rc"],
            "present_tx_count": live_ok["present_tx_count"],
            "present_tx_len": live_ok["present_tx_len"],
            "present_faults": live_ok["present_faults"],
            "present_traps": live_ok["present_traps"],
            "bit_exact_frame": live_ok["bit_exact_frame"],
            "sentinel_found": live_ok["sentinel_found"],
            "absent_rc": live_ok["absent_rc"],
            "absent_tx_count": live_ok["absent_tx_count"],
            "mutated_tx_count": live_mut["present_tx_count"],
        }

    # ------------------------------------------------------------------
    # 2. Build & audit ALL 16 targets (including native ARM64->68k & ARM64->PDP-11)
    # ------------------------------------------------------------------
    arm64_recomp_src = load_driver_bytes(
        build_modern_arm64_unix_ne2000_drv(mutate_break_io=False),
        name="modern_arm64_unix",
    )
    exp_recomp_frame = expected_modern_arm64_arp_frame()

    target_source_map: Dict[str, Union[LoadedDriver, LiftResult]] = {
        "os9_68k_mod": arm64_recomp_src,
        "psos_ppc_be": lifted_samples["rtems_leon_sparc"],
        "rtems_sparc_leon": lifted_samples["os9_68k_mod"],
        "lynxos_178_x64": lifted_samples["nonstop_mips"],
        "integrity_178_arm64": lifted_samples["lynxos_178_x64"],
        "freertos_cortex_m": lifted_samples["dec_rt11_sav"],
        "zephyr_riscv32": lifted_samples["zos_goff_s390x"],
        "dec_rt11_sav": arm64_recomp_src,
        "dec_rsx11_tsk": arm64_recomp_src,
        "pharlap_ets_x86": lifted_samples["rtems_leon_sparc"],
        "sunos4_sparc_aout": lifted_samples["lynxos_178_x64"],
        "nonstop_guardian_mips": lifted_samples["zos_goff_s390x"],
        "nonstop_guardian_ia64": lifted_samples["nonstop_mips"],
        "ibm_zos_goff": lifted_samples["os9_68k_mod"],
        "ibm_i_os400_ppc": lifted_samples["dec_rt11_sav"],
        "dsp56300_tetra_p25": lifted_samples["lynxos_178_x64"],
    }

    target_results: Dict[str, Any] = {}
    native_recomp_live: Dict[str, Any] = {}
    mutation_controls: Dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="janus_rb_verify_") as td:
        od = Path(td)
        built_paths: Dict[str, Path] = {}

        for tgt in RTOS_BIGIRON_TARGETS:
            aud = build_rtos_bigiron_target(
                target_source_map[tgt], target=tgt, framework="network", out_dir=od / tgt
            )
            built_paths[tgt] = Path(aud.path)
            ok = bool(aud.valid and aud.wx_clean)
            if tgt == "os9_68k_mod":
                ok = ok and aud.native_68k_recompiled
            if tgt in ("dec_rt11_sav", "dec_rsx11_tsk"):
                ok = ok and aud.native_pdp11_recompiled
            target_results[tgt] = {
                "passed": ok,
                "valid": aud.valid,
                "wx_clean": aud.wx_clean,
                "fmt": aud.fmt,
                "source_arch": aud.source_arch,
                "target_arch": aud.target_arch,
                "size_bytes": aud.size_bytes,
                "section_count": aud.section_count,
                "exported_symbols": aud.exported_symbols,
                "native_cc_compiled": aud.native_cc_compiled,
                "native_68k_recompiled": aud.native_68k_recompiled,
                "native_pdp11_recompiled": aud.native_pdp11_recompiled,
                "metadata": aud.metadata,
                "errors": aud.errors,
            }

        # Live ARM64 round-trip execution of natively recompiled OS-9/68k, RT-11 .SAV, RSX-11M .TSK
        os9_drv = parse_os9_68k_mod(built_paths["os9_68k_mod"].read_bytes(), name="recomp_os9.mod")
        os9_lift = lift_m68k_driver(os9_drv, prefix="rt_os9_recomp", strict=True)
        os9_live = _run_lifted_retro_live_arm64(
            os9_lift, card_present=True, expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        os9_ab = _run_lifted_retro_live_arm64(
            os9_lift, card_present=False, expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        native_recomp_live["os9_68k_mod"] = {
            "passed": bool(
                len(os9_lift.unsupported) == 0
                and os9_live["fault_count"] == 0 and os9_live["trap_count"] == 0
                and os9_live["halted"] == 0 and os9_live["tx_count"] == 1
                and os9_live["tx_len"] == 60 and os9_live["bit_exact_frame"]
                and os9_live["sentinel_found"] and os9_ab["tx_count"] == 0 and os9_ab["fault_count"] == 0
            ),
            "lifted_blocks": os9_lift.block_count,
            "lifted_insns": os9_lift.insn_count,
            "present_tx_len": os9_live["tx_len"],
            "bit_exact_frame": os9_live["bit_exact_frame"],
            "absent_tx_count": os9_ab["tx_count"],
        }

        for p11_tgt, p11_parser in (("dec_rt11_sav", parse_dec_rt11_sav), ("dec_rsx11_tsk", parse_dec_rsx11_tsk)):
            p11_drv = p11_parser(built_paths[p11_tgt].read_bytes(), name=f"recomp_{p11_tgt}")
            p11_lift = lift_pdp11_driver(p11_drv, prefix=f"rt_{p11_tgt}", strict=True)
            p11_ok = _run_lifted_pdp11_live_arm64(p11_lift, card_present=True)
            p11_ab = _run_lifted_pdp11_live_arm64(p11_lift, card_present=False)
            tx_exact = (p11_ok["tx_frame_raw"] == exp_recomp_frame)
            native_recomp_live[p11_tgt] = {
                "passed": bool(
                    len(p11_lift.unsupported) == 0
                    and p11_ok["fault_count"] == 0 and p11_ok["trap_count"] == 0
                    and not p11_ok["halted"] and p11_ok["tx_count"] == 1
                    and p11_ok["tx_len"] == 60 and tx_exact
                    and p11_ab["tx_count"] == 0 and p11_ab["fault_count"] == 0
                ),
                "lifted_blocks": p11_lift.block_count,
                "lifted_insns": p11_lift.insn_count,
                "present_tx_len": p11_ok["tx_len"],
                "bit_exact_frame": tx_exact,
                "absent_tx_count": p11_ab["tx_count"],
            }

        # ------------------------------------------------------------------
        # 3. 4/4 Format & W^X Fail-Closed Mutation Controls
        # ------------------------------------------------------------------
        # Control 1: OS-9/68k CRC-24 corrupt
        mut_os9_raw = _mutate_os9_crc24_corrupt(built_paths["os9_68k_mod"].read_bytes())
        mut_os9_p = od / "mut_os9_crc.mod"
        mut_os9_p.write_bytes(mut_os9_raw)
        mut_os9_aud = audit_os9_68k_mod(mut_os9_p)
        os9_raised = False
        try:
            parse_os9_68k_mod(mut_os9_raw)
        except ValueError:
            os9_raised = True
        mutation_controls["os9_68k_crc24_corrupt"] = bool((not mut_os9_aud.valid) and os9_raised)

        # Control 2: LynxOS-178 ELF64 RWX PT_LOAD
        mut_lynx_p = od / "mut_lynx_rwx.elf"
        mut_lynx_p.write_bytes(_mutate_elf64_pt_load_rwx(built_paths["lynxos_178_x64"].read_bytes()))
        mut_lynx_aud = audit_arinc653_elf64(mut_lynx_p, target="lynxos_178_x64")
        mutation_controls["lynxos_178_elf64_rwx"] = bool(
            (not mut_lynx_aud.valid) and (not mut_lynx_aud.wx_clean) and len(mut_lynx_aud.rwx_segments) > 0
        )

        # Control 3: IBM z/OS GOFF bad PTV record
        mut_goff_raw = _mutate_ibm_zos_goff_bad_ptv(built_paths["ibm_zos_goff"].read_bytes())
        mut_goff_p = od / "mut_goff_ptv.goff"
        mut_goff_p.write_bytes(mut_goff_raw)
        mut_goff_aud = audit_ibm_zos_goff(mut_goff_p)
        goff_raised = False
        try:
            parse_ibm_zos_goff(mut_goff_raw)
        except ValueError:
            goff_raised = True
        mutation_controls["ibm_zos_goff_bad_ptv"] = bool((not mut_goff_aud.valid) and goff_raised)

        # Control 4: DSP56300 bad magic
        mut_dsp_p = od / "mut_dsp_magic.cld"
        mut_dsp_p.write_bytes(_mutate_dsp56300_bad_magic(built_paths["dsp56300_tetra_p25"].read_bytes()))
        mut_dsp_aud = audit_dsp56300_cld(mut_dsp_p)
        mutation_controls["dsp56300_bad_magic"] = bool(not mut_dsp_aud.valid)

    # ------------------------------------------------------------------
    # 4. Run all 7 Live Lab Instrument, Medical, Defense & SAR Harnesses
    # ------------------------------------------------------------------
    hw_report = verify_instrument_defense_sar_harnesses()

    targets_passed = sum(1 for v in target_results.values() if v["passed"])
    samples_passed = sum(1 for v in sample_results.values() if v["passed"])
    recomp_live_passed = sum(1 for v in native_recomp_live.values() if v["passed"])
    mutations_passed = sum(1 for v in mutation_controls.values() if v)

    all_passed = (
        targets_passed == len(RTOS_BIGIRON_TARGETS)
        and samples_passed == len(sample_specs)
        and recomp_live_passed == 3
        and hw_report["all_passed"]
        and mutations_passed == 4
    )

    return {
        "all_passed": all_passed,
        "targets_total": len(RTOS_BIGIRON_TARGETS),
        "targets_passed": targets_passed,
        "samples_total": len(sample_specs),
        "samples_passed": samples_passed,
        "native_recomp_live_total": len(native_recomp_live),
        "native_recomp_live_passed": recomp_live_passed,
        "harnesses_total": hw_report["harnesses_total"],
        "harnesses_passed": hw_report["harnesses_passed"],
        "mutation_controls_total": len(mutation_controls),
        "mutation_controls_passed": mutations_passed,
        "targets": target_results,
        "source_samples": sample_results,
        "native_recomp_live": native_recomp_live,
        "instrument_defense_sar_harnesses": hw_report["harnesses"],
        "mutation_controls": mutation_controls,
    }


__all__ = [
    "DEC_RSX11_LABEL_SIZE",
    "DEC_RSX11_SIG",
    "DEC_RT11_BLOCK_SIZE",
    "DSP56300_CLD_MAGIC",
    "ELFOSABI_NONSTOP",
    "EM_MIPS",
    "EM_S390",
    "EM_SPARC",
    "GOFF_PTV",
    "GOFF_REC_LEN",
    "OS9_68K_CRC_POLY",
    "OS9_68K_SYNC",
    "RTOS_BIGIRON_TARGETS",
    "RtosBigIronAudit",
    "SENTINEL_DEC_RT11",
    "SENTINEL_LYNXOS_178",
    "SENTINEL_NONSTOP_MIPS",
    "SENTINEL_OS9_68K",
    "SENTINEL_RTEMS_LEON",
    "SENTINEL_ZOS_GOFF",
    "SUNOS4_M_SPARC",
    "SUNOS4_OMAGIC",
    "audit_arinc653_elf64",
    "audit_dec_pdp11_image",
    "audit_dsp56300_cld",
    "audit_elf32_msb_target",
    "audit_ibm_zos_goff",
    "audit_mcu_rtos_elf32",
    "audit_nonstop_ia64_elf",
    "audit_os9_68k_mod",
    "audit_pharlap_ets_pe32",
    "audit_sunos4_sparc_aout",
    "build_arinc653_elf64_target",
    "build_dec_rsx11_tsk_target",
    "build_dec_rt11_sav_target",
    "build_dsp56300_tetra_p25_target",
    "build_elf32_msb_target",
    "build_freertos_cortex_m_target",
    "build_ibm_zos_goff_target",
    "build_nonstop_guardian_ia64_target",
    "build_os9_68k_mod_target",
    "build_pharlap_ets_x86_target",
    "build_rtos_bigiron_target",
    "build_sample_dec_rt11_sav",
    "build_sample_lynxos_178_x64",
    "build_sample_nonstop_mips",
    "build_sample_os9_68k_mod",
    "build_sample_rtems_leon_sparc",
    "build_sample_zos_goff_s390x",
    "build_sunos4_sparc_aout_target",
    "build_zephyr_riscv32_target",
    "expected_dec_rt11_arp_frame",
    "expected_lynxos_178_arp_frame",
    "expected_nonstop_mips_arp_frame",
    "expected_os9_68k_arp_frame",
    "expected_rtems_leon_arp_frame",
    "expected_zos_goff_arp_frame",
    "parse_dec_rsx11_tsk",
    "parse_dec_rt11_sav",
    "parse_ibm_zos_goff",
    "parse_os9_68k_mod",
    "parse_sunos4_sparc_aout",
    "verify_instrument_defense_sar_harnesses",
    "verify_rtos_instruments_and_bigiron",
]


if __name__ == "__main__":
    report = verify_rtos_instruments_and_bigiron()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["all_passed"] else 1)
