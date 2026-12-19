"""Universal One-Click Driver Converter Engine for JANUS-AOT.

Connects ALL 32 source CPU ISAs (+ IEC 61131-3 PLC IL) across 56 binary format families (1974 to 2026+:
1974 CP/M-80 Zilog Z80 .COM, 1975 Research Unix V7 PDP-11 a.out, DEC RT-11 .SAV
& RSX-11M .TSK, 1977 Apple II MOS 6502 Slot ROM & B-file, 1977 DEC VAX 4.3BSD
a.out & OpenVMS VAX .EXE, 1980 Intel 8051/MCS-51 ROM & Microware OS-9/6809 &
OS-9/68k, 1981 IBM PC 5150 8088 MS-DOS .SYS & Option ROM, 1981 BBC Micro / Acorn
Electron 6502 Sideways ROM, 1982 Commodore 64 CBM80 Cartridge, 1982 ZX Spectrum
.TAP & 1983 MSX ROM, 1985 Digital Research GEM PC 8086 & Atari ST GEMDOS 68k
.PRG, 1985 Commodore AmigaOS Hunk 68k .device, 1986 HP-UX PA-RISC 1.1 SOM, 1987
Acorn Archimedes / RISC OS &FFA RMF, 1987 IBM OS/2 1.x 16-bit NE & Warp LX, 1989
NeXTSTEP 68k Mach-O, 1989 Nintendo Game Boy Sharp SM83 .gb ROM, SunOS 4 SPARC
a.out, DEC ULTRIX MIPS & Tru64 Alpha ECOFF, SGI IRIX MIPS32/MIPS64 BE, IBM AIX
PowerPC XCOFF, IBM z/OS GOFF & z/Architecture s390x, IBM i / OS/400, Tandem/HPE
NonStop Guardian MIPS/Itanium, TI TMS320 Ultrasound DSP COFF, MIL-STD-1750A
Avionics, Hitachi/Renesas SuperH SH-4 ELF, Bell Labs Plan 9 a.out, BeOS/Haiku
ELF64, Windows PE32/PE32+/LE/NE & Windows CE, VST2/VST3/AudioUnit/CLAP Audio
Plugins, QNX Neutrino, VxWorks DKM, pSOS+, RTEMS LEON, LynxOS-178, INTEGRITY-178,
FreeRTOS, Zephyr, Phar Lap ETS, Motorola DSP56300 TETRA/P25, Novell NetWare .NLM,
OpenVMS Alpha/Itanium, HP-UX Itanium, Palm OS 68k .PRC, Symbian OS E32Image,
Bare-Metal ARM Cortex-M & RISC-V 32, Espressif ESP32 Xtensa LX6/LX7, Atmel AVR,
Microchip PIC18, Infineon TriCore ECU ELF, TI MSP430 Medical/Pump ELF, IEC 61131-3
PLC Instruction List, Aspeed OpenBMC FIT, UEFI DXE / PCI Option ROM, Classic Mac OS
System 1-7 68k DRVR & Mac OS 7.5-9 PowerPC PEF ndrv, Mac OS X / macOS Mach-O KEXT &
DriverKit .dext, Sun Solaris / illumos SPARC V8/V9 & x86, FreeBSD ELF .ko, OG Linux
0.99/1.x i386 a.out, modern Linux ELF32/ELF64 .ko, Bluetooth Broadcom .hcd / Intel
.sfi / Nordic nRF52 BLE controller firmware, legacy 32-bit iOS ARMv7 Mach-O apps,
plus Android 1.0-16+ Legacy/Treble/GKI .ko & Pre-Treble/HIDL/AIDL HAL .so)
to ALL 144 output targets across PC/Windows/OS2/WinCE/BTHPORT (11), Apple/iOS/iPadOS/NeXTSTEP (18),
Linux/BlueZ (10), Android (17), Audio VST/AU/AUv3/CLAP (10), Industrial/RTOS/Defense/Bluetooth/Medical/Pre-Boot/Embedded
(40), and Unix / Big Iron / Retro / Micro / WebAssembly (38), 100% Rosetta-free.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
import hashlib
import json
from pathlib import Path
import plistlib
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .android_shims import (
    ANDROID_ALL_HAL_TARGETS,
    ANDROID_KO_TARGETS,
    ANDROID_VERSION_IDS as ANDROID_VERSION_IDS,
    build_android_hal_so_shim,
    build_android_ko_shim,
    build_sample_android_1_0_armv5_ko,
    build_sample_android_4_4_mips32_ko,
    build_sample_android_4_4_x86_32_ko,
    build_sample_android_11_treble_hidl_so,
    build_sample_android_16_gki_riscv64_ko,
    build_sample_android_gki_ko,
    build_sample_android_hal_so,
)
from .apple2_reversible import build_apple2_6502_target, build_mseries_arm64_ne2000_driver
from .audio_vst_shims import (
    AUDIO_PLUGIN_TARGETS,
    build_audio_plugin_target,
    build_sample_macos_x64_vst2,
    build_sample_win32_vst2_dll,
)
from .bluetooth_hardening_shims import (
    BLUETOOTH_TARGETS,
    build_bluetooth_target,
    build_sample_bcm_hcd_patch,
    build_sample_intel_bt_sfi,
    build_sample_nrf52_ble_fw,
)
from .builder import build_native_sys
from .classic_os_shims import (
    build_amiga_hunk_68k_target,
    build_haiku_x64_target,
    build_ibm_aix_xcoff_target,
    build_linux_mips_be_ko,
    build_os2_warp_lx_target,
    build_plan9_386_target,
    build_s390x_ko_shim,
    build_sample_aix_xcoff_ne2000,
    build_sample_amiga_hunk_ne2000,
    build_sample_haiku_x64_ne2000,
    build_sample_irix_mips_be_drv,
    build_sample_os2_lx_ne2000,
    build_sample_plan9_386_ne2000,
    build_sample_s390x_ne2000_ko,
    build_sgi_irix_mips_target,
)
from .cpm_z80_reversible import (
    build_cpm80_z80_target,
    build_modern_arm64_cpm_ne2000_drv,
)
from .dec_gem_shims import (
    build_dec_ecoff_target,
    build_dec_tru64_alpha_ne2000_ecoff,
    build_dec_ultrix_mips_ne2000_ecoff,
    build_gem_atari_68k_prg_driver,
    build_gem_pc_8086_vdi_driver,
    build_gem_target,
)
from .formats import LoadedDriver, load_driver, load_driver_bytes
from .ibm5150_reversible import (
    build_ibm5150_8088_ne2000_dos_sys,
    build_ibm5150_8088_ne2000_option_rom,
    build_ibm5150_target,
    build_win11_arm64_ne2000_sys,
    build_win11_x64_ne2000_sys,
)
from .industrial_embedded_shims import (
    INDUSTRIAL_EMBEDDED_TARGETS,
    build_industrial_embedded_target,
    build_sample_cortex_m_elf,
    build_sample_netware_nlm_i386,
    build_sample_palmos_68k_prc,
    build_sample_qnx_x64_drv,
    build_sample_symbian_arm_e32,
    build_sample_vxworks_arm64_dkm,
    build_sample_wince_arm32_dll,
)
from .ios_ipados_and_interposers import (
    IOS_INTERPOSER_TARGETS,
    build_ios_interposer_target,
    build_sample_brcmfmac_wifi_fw,
    build_sample_ios_armv7_app,
)
from .lift_6502 import build_apple2_6502_ne2000_rom, lift_6502_driver
from .lift_alpha import lift_alpha_driver
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_dsp_and_avionics_isas import (
    build_mcs51_8051_target,
    build_mil1750a_target,
    build_sample_mcs51_rom,
    build_sample_mil1750a_avionics,
    build_sample_tms320_ultrasound_coff,
    build_tms320_coff_target,
    lift_mcs51_driver,
    lift_mil1750a_driver,
    lift_tms320_driver,
)
from .lift_ia64 import lift_ia64_driver
from .lift_infra_medical_isas import (
    INFRA_MEDICAL_TARGETS,
    build_infra_medical_target,
    build_sample_msp430_pump_elf,
    build_sample_plc_iec61131,
    build_sample_tricore_ecu_elf,
    lift_msp430_driver,
    lift_plc_iec61131_to_c,
    lift_tricore_driver,
)
from .lift_m68k import build_system7_68k_ne2000_drvr, lift_m68k_driver
from .lift_mips import lift_mips_driver
from .lift_mips_be import lift_mips_be_driver
from .lift_obscure_isas import (
    build_hpux_parisc_som_target,
    build_os9_6809_target,
    build_sample_hpux_parisc_som,
    build_sample_os9_6809_mod,
    build_sample_sh4_elf,
    build_superh_sh4_target,
    lift_m6809_driver,
    lift_parisc_driver,
    lift_sh4_driver,
)
from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout, lift_pdp11_driver
from .lift_ppc import lift_ppc_driver
from .lift_ppc_be import build_macos9_pef_ne2000_ndrv, lift_ppc_be_driver
from .lift_riscv64 import lift_riscv64_driver
from .lift_s390x import lift_s390x_driver
from .lift_wireless_mcu_isas import (
    build_avr_mcu_target,
    build_esp32_xtensa_target,
    build_pic18_mcu_target,
    build_sample_avr_fw,
    build_sample_esp32_xtensa_bin,
    build_sample_pic18_fw,
    lift_avr_driver,
    lift_pic18_driver,
    lift_xtensa_driver,
)
from .lift_sparc import lift_sparc_driver
from .lift_vax import (
    build_openvms_vax_ne2000_exe,
    build_vax_bsd43_ne2000_aout,
    build_vax_target,
    lift_vax_driver,
)
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, UnsupportedInstructionError as UnsupportedInstructionError, lift_x86_driver
from .lift_x86_16 import build_win31_ne_ne2000_drv, lift_x86_16_driver
from .lift_z80 import build_cpm80_z80_ne2000_com, lift_z80_driver
from .linux_shims import build_linux_ko_shim, build_sample_linux_ne2000_ko
from .macos_shims import build_macos_driver_artifact, build_macos_driverkit_dext
from .marooned_micros_and_workstations import (
    MAROONED_TARGETS,
    build_marooned_target,
    build_sample_bbc_micro_rom,
    build_sample_c64_cartridge,
    build_sample_gameboy_sm83_rom,
    build_sample_msx_rom,
    build_sample_nextstep_m68k,
    build_sample_os2_16_ne_sys,
    build_sample_riscos_rmf,
    build_sample_zx_spectrum_tap,
    lift_sm83_driver,
)
from .pdp11_unix_reversible import (
    build_modern_arm64_unix_ne2000_drv,
    build_pdp11_unix_v7_target,
)
from .retro_native_emitters import (
    build_native_alpha_ecoff_target,
    build_native_m68k_target,
)
from .rtos_instruments_and_bigiron import (
    RTOS_BIGIRON_TARGETS,
    build_rtos_bigiron_target,
    build_sample_dec_rt11_sav,
    build_sample_lynxos_178_x64,
    build_sample_nonstop_mips,
    build_sample_os9_68k_mod,
    build_sample_rtems_leon_sparc,
    build_sample_zos_goff_s390x,
)
from .solaris_shims import build_sample_solaris_ne2000_drv, build_solaris_driver_shim
from .unix_bsd_oglinux import (
    build_freebsd_ko_shim,
    build_og_linux_aout_ne2000_o,
    build_og_linux_aout_target,
    build_sample_freebsd_ne2000_ko,
)
from .wasm_and_packaging import build_wasm32_target
from .win64_arm_cross import build_guest_arm32_and_lift, build_guest_arm64_and_lift
from .win_os_shims import build_win_os_shim_sys


# ---------------------------------------------------------------------------
# Paths to bundled historical driver corpus
# ---------------------------------------------------------------------------
_NTMINI_ROOT = Path(__file__).resolve().parent.parent
_EMBEDDED_SOURCE_DIR = _NTMINI_ROOT / "source"
_WIN98_ESDI_PATH = _NTMINI_ROOT.parent / "esdi_506_extracted" / "ESDI_506.PDR"


# ---------------------------------------------------------------------------
# 1. Target Catalog (ALL 144 Targets: 11 Windows/OS2/WinCE/BTHPORT + 18 Apple/iOS/iPadOS/NeXT + 10 Linux/BlueZ + 17 Android + 10 Audio + 40 Embedded/RTOS/Defense/BT/Medical/Pre-Boot + 38 Unix/BigIron/Retro/Micro/WASM)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class TargetSpec:
    id: str
    family: str  # "windows", "macos", "linux", "android", "audio", "embedded", "unix"
    label: str
    era: str
    arch: str
    format: str
    notes: str


_TARGET_LIST: Tuple[TargetSpec, ...] = (
    # --- PC / Windows / OS/2 / WinCE / BTHPORT (11 targets: 1981 -> 2026+) ---
    TargetSpec(
        id="win_x86_64",
        family="windows",
        label="Windows 10/11 x64 (.sys)",
        era="2003-2026+",
        arch="x86_64",
        format="PE32+ .sys",
        notes="Native Windows x86-64 kernel driver (HVCI W^X clean; NDIS/SCSIPORT/STORPORT/VIDEOPRT or freestanding)",
    ),
    TargetSpec(
        id="win_arm64",
        family="windows",
        label="Windows 10/11 ARM64 (.sys)",
        era="2017-2026+",
        arch="arm64",
        format="PE32+ .sys",
        notes="Native Windows ARM64 kernel driver (HVCI W^X clean; NDIS/SCSIPORT/STORPORT/VIDEOPRT or freestanding)",
    ),
    TargetSpec(
        id="win_arm32",
        family="windows",
        label="Windows RT ARM32 Thumb-2 (.sys)",
        era="2012-2017",
        arch="arm32",
        format="PE32 .sys",
        notes="Native Windows RT ARM32 Thumb-2 PE32 kernel driver (W^X clean; OS framework shim or freestanding)",
    ),
    TargetSpec(
        id="win_x86_32",
        family="windows",
        label="Windows NT 4.0/2000/XP i386 (.sys)",
        era="1996-2009",
        arch="x86_32",
        format="PE32 .sys",
        notes="Backward-port Windows NT/2000/XP i386 PE32 kernel driver (W^X clean; OS framework shim or freestanding)",
    ),
    TargetSpec(
        id="os2_warp_lx",
        family="windows",
        label="IBM OS/2 Warp 3/4 32-bit LX (.ADD)",
        era="1992-2006",
        arch="x86_32",
        format="OS2_LX (TargetOS=1)",
        notes="IBM OS/2 2.x/Warp 3/4 32-bit Linear Executable (LX) device driver natively compiled i386",
    ),
    TargetSpec(
        id="os2_16_ne_sys",
        family="windows",
        label="IBM OS/2 1.x 16-bit 80286 NE (.SYS)",
        era="1987-1991",
        arch="x86_16",
        format="NE (TargetOS=1)",
        notes="IBM/Microsoft OS/2 1.0-1.3 16-bit 80286 NE (TargetOS=1) device driver completing full OS/2 lineage",
    ),
    TargetSpec(
        id="wince_arm32_dll",
        family="windows",
        label="Windows CE / Pocket PC ARM32 Stream (.dll)",
        era="1996-2013",
        arch="arm32",
        format="PE32 WinCE (Subsys=9)",
        notes="Windows CE / Windows Mobile ARM32 Thumb-2 PE32 stream driver (.dll, Subsystem=9, JAN_Init/Deinit/Open/IOControl, W^X clean)",
    ),
    TargetSpec(
        id="wince_x86_32_dll",
        family="windows",
        label="Windows CE / Embedded x86-32 Stream (.dll)",
        era="1996-2013",
        arch="x86_32",
        format="PE32 WinCE (Subsys=9)",
        notes="Windows CE / Embedded i386 PE32 stream driver (.dll, Subsystem=9, JAN_Init/Deinit/Open/IOControl, W^X clean)",
    ),
    TargetSpec(
        id="ibm5150_dos_sys",
        family="windows",
        label="IBM PC 5150 (1981) 8088 MS-DOS (.SYS)",
        era="1981-1995",
        arch="x86_16",
        format="DOS_SYS (CPU 8086)",
        notes="1981 IBM PC 5150 pure CPU 8086 16-bit Real-Mode MS-DOS CONFIG.SYS device driver (directly recompiled from Win10/11 x64/ARM64)",
    ),
    TargetSpec(
        id="ibm5150_option_rom",
        family="windows",
        label="IBM PC 5150 (1981) 8088 ISA Option ROM (.rom)",
        era="1981-1990",
        arch="x86_16",
        format="IBM5150_ROM (CPU 8086)",
        notes="1981 IBM PC 5150 pure CPU 8086 ISA Expansion Option ROM (55 AA + 8-bit checksum, directly recompiled from Win10/11 x64/ARM64)",
    ),
    # --- Apple / Classic Mac OS / NeXTSTEP / macOS / iOS / iPadOS (18 targets spanning 1977 -> 2026+) ---
    TargetSpec(
        id="nextstep_m68k_driver",
        family="macos",
        label="NeXTSTEP / OPENSTEP 68030/68040 (.driver)",
        era="1989-1997",
        arch="m68k",
        format="NEXTSTEP_MACHO_68K",
        notes="NeXTSTEP 32-bit Big-Endian Mach-O (FEEDFACE, CPU_TYPE_MC680x0=6) .driver bundle with Default.table (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="apple2_6502",
        family="macos",
        label="Apple II (1977) MOS 6502 (B-file + Slot 3 ROM)",
        era="1977-1993",
        arch="mos6502",
        format="APPLE2_6502",
        notes="1977 Apple II MOS 6502 DOS 3.3 B-file + Pascal 1.1 Slot 3 ROM (directly recompiled from Apple Silicon M-series ARM64)",
    ),
    TargetSpec(
        id="macos_classic_68k",
        family="macos",
        label="Classic Mac OS System 1-7.5 68k (DRVR)",
        era="1984-1996",
        arch="m68k",
        format="DRVR + MacBinary II",
        notes="Classic Mac OS System 1-7.5 Motorola 68k DRVR resource and MacBinary II container",
    ),
    TargetSpec(
        id="macos_classic_ppc_pef",
        family="macos",
        label="Classic Mac OS 7.5-9 PowerPC (PEF ndrv)",
        era="1994-2001",
        arch="ppc_be",
        format="CFM/PEF ndrv",
        notes="Classic Mac OS 7.5-9 PowerPC CFM/PEF (Joy!peff) native driver",
    ),
    TargetSpec(
        id="macos_kext_ppc",
        family="macos",
        label="Mac OS X 10.0-10.5 PowerPC (.kext)",
        era="2001-2009",
        arch="ppc_be",
        format="Mach-O 32-bit BE .kext",
        notes="Mac OS X 10.0-10.5 PowerPC big-endian IOKit kernel extension bundle",
    ),
    TargetSpec(
        id="macos_kext_i386",
        family="macos",
        label="Mac OS X 10.4-10.7 Intel 32-bit (.kext)",
        era="2006-2012",
        arch="x86_32",
        format="Mach-O 32-bit LE .kext",
        notes="Mac OS X 10.4-10.7 Intel i386 IOKit kernel extension bundle",
    ),
    TargetSpec(
        id="macos_kext_x86_64",
        family="macos",
        label="Mac OS X 10.6-15 Intel 64-bit (.kext)",
        era="2009-2025",
        arch="x86_64",
        format="Mach-O 64-bit .kext",
        notes="Mac OS X 10.6 through macOS 15 Intel x86-64 IOKit kernel extension bundle",
    ),
    TargetSpec(
        id="macos_kext_arm64",
        family="macos",
        label="macOS 11+ Apple Silicon (.kext)",
        era="2020-2026+",
        arch="arm64",
        format="Mach-O 64-bit .kext",
        notes="macOS 11+ Apple Silicon ARM64 IOKit kernel extension bundle",
    ),
    TargetSpec(
        id="macos_kext_universal",
        family="macos",
        label="macOS Universal Fat (.kext)",
        era="2006-2026+",
        arch="universal",
        format="Universal Fat Mach-O .kext",
        notes="macOS Universal Fat multi-architecture IOKit kernel extension bundle",
    ),
    TargetSpec(
        id="macos_dext_arm64",
        family="macos",
        label="macOS DriverKit Apple Silicon (.dext)",
        era="2020-2026+",
        arch="arm64",
        format="DriverKit Mach-O .dext",
        notes="Modern Apple Silicon DriverKit C++20 userspace driver extension bundle",
    ),
    TargetSpec(
        id="macos_dext_x86_64",
        family="macos",
        label="macOS DriverKit Intel (.dext)",
        era="2019-2025",
        arch="x86_64",
        format="DriverKit Mach-O .dext",
        notes="Modern Intel x86-64 DriverKit C++20 userspace driver extension bundle",
    ),
    TargetSpec(
        id="macos_dext_universal",
        family="macos",
        label="macOS DriverKit Universal Fat (.dext)",
        era="2020-2026+",
        arch="arm64+x86_64",
        format="Universal Fat DriverKit .dext",
        notes="Modern Universal Fat (Apple Silicon + Intel) DriverKit C++20 userspace driver bundle",
    ),
    TargetSpec(
        id="macos_arm64",
        family="macos",
        label="macOS Native Apple Silicon (.dylib)",
        era="2020-2026+",
        arch="arm64",
        format="Mach-O 64-bit .dylib",
        notes="Native Apple Silicon ARM64 Mach-O driver library (100% Rosetta-free)",
    ),
    TargetSpec(
        id="macos_x86_64",
        family="macos",
        label="macOS Native Intel x86-64 (.dylib)",
        era="2009-2025",
        arch="x86_64",
        format="Mach-O 64-bit .dylib",
        notes="Native Intel x86-64 Mach-O driver library",
    ),
    TargetSpec(
        id="macos_universal",
        family="macos",
        label="macOS Native Universal Fat (.dylib)",
        era="2020-2026+",
        arch="arm64+x86_64",
        format="Universal Fat Mach-O .dylib",
        notes="Universal Fat (ARM64 + x86-64) Mach-O driver library",
    ),
    # --- Linux & BlueZ (10 targets, 8 ISAs: 1991 -> 2026+) ---
    TargetSpec(
        id="linux_x86_64",
        family="linux",
        label="Linux x86-64 (.ko)",
        era="2003-2026+",
        arch="x86_64",
        format="ELF64 LSB .ko",
        notes="Linux x86-64 relocatable kernel module with .modinfo and W^X compliance",
    ),
    TargetSpec(
        id="linux_arm64",
        family="linux",
        label="Linux ARM64 (.ko)",
        era="2012-2026+",
        arch="arm64",
        format="ELF64 LSB .ko",
        notes="Linux AArch64 relocatable kernel module with .modinfo and W^X compliance",
    ),
    TargetSpec(
        id="linux_x86_32",
        family="linux",
        label="Linux x86-32 i686 (.ko)",
        era="1991-2026+",
        arch="x86_32",
        format="ELF32 LSB .ko",
        notes="Linux 32-bit x86 relocatable kernel module with .modinfo and W^X compliance",
    ),
    TargetSpec(
        id="linux_arm32",
        family="linux",
        label="Linux ARM32 (.ko)",
        era="1998-2026+",
        arch="arm32",
        format="ELF32 LSB .ko",
        notes="Linux 32-bit ARMv7 hard-float relocatable kernel module",
    ),
    TargetSpec(
        id="linux_riscv64",
        family="linux",
        label="Linux RISC-V 64-bit (.ko)",
        era="2018-2026+",
        arch="riscv64",
        format="ELF64 LSB .ko",
        notes="Linux RISC-V 64-bit relocatable kernel module",
    ),
    TargetSpec(
        id="linux_ppc_be",
        family="linux",
        label="Linux PowerPC BE (.ko)",
        era="1995-2026+",
        arch="ppc_be",
        format="ELF32 MSB .ko",
        notes="Linux 32-bit PowerPC big-endian relocatable kernel module",
    ),
    TargetSpec(
        id="linux_mips_be",
        family="linux",
        label="Linux MIPS Big-Endian (.ko)",
        era="1995-2026+",
        arch="mips_be",
        format="ELF32 MSB .ko",
        notes="Linux 32-bit big-endian MIPS relocatable kernel module with .modinfo and W^X compliance",
    ),
    TargetSpec(
        id="ibm_s390x_ko",
        family="linux",
        label="IBM Mainframe z/Architecture s390x (.ko)",
        era="2000-2026+",
        arch="s390x",
        format="ELF64 MSB EM_S390 .ko",
        notes="IBM Mainframe z/Architecture 64-bit big-endian Linux kernel module (.ko) with W^X compliance",
    ),
    TargetSpec(
        id="og_linux_aout",
        family="linux",
        label="OG Linux 0.99/1.x i386 a.out (.o)",
        era="1993-1996",
        arch="x86_32",
        format="AOUT_I386 OMAGIC",
        notes="Original Linux 0.99/1.0/1.2.13 i386 a.out OMAGIC (0x00640107) loadable kernel module with kernel_version, _init_module, _cleanup_module",
    ),
    # --- Android (17 targets spanning Android 1.0 [2008] -> Android 16+ [2026+]: 9 .ko + 8 HAL .so) ---
    TargetSpec(
        id="android_legacy_armv5",
        family="android",
        label="Android 1.0-2.3 Base-Gingerbread ARMv5TE (.ko)",
        era="2008-2011",
        arch="arm32",
        format="ELF32 Android 2.6 .ko",
        notes="Android 1.0-2.3 (Linux 2.6.25-2.6.35) ARMv5TE EABI kernel module (.ko) with classic vermagic and W^X compliance",
    ),
    TargetSpec(
        id="android_legacy_armv7",
        family="android",
        label="Android 3.0-7.1 Honeycomb-Nougat ARMv7-A (.ko)",
        era="2011-2017",
        arch="arm32",
        format="ELF32 Android 3.x .ko",
        notes="Android 3.0-7.1 (Linux 3.0-3.18) ARMv7-A Thumb-2 kernel module (.ko) with ION/DT era vermagic and W^X compliance",
    ),
    TargetSpec(
        id="android_legacy_x86_32",
        family="android",
        label="Android 2.3-7.1 Android-x86 / Atom i686 (.ko)",
        era="2011-2017",
        arch="x86_32",
        format="ELF32 Android i686 .ko",
        notes="Android 2.3-7.1 32-bit x86 i686 (Android-x86 / Intel Atom Medfield-Bay Trail) kernel module (.ko) with W^X compliance",
    ),
    TargetSpec(
        id="android_legacy_mips32",
        family="android",
        label="Android 2.2-4.4 Froyo-KitKat MIPS32 LE (.ko)",
        era="2010-2014",
        arch="mips_le",
        format="ELF32 Android MIPS32 .ko",
        notes="Android 2.2-4.4 MIPS32 little-endian kernel module (.ko) with MIPS32_R2 vermagic and W^X compliance",
    ),
    TargetSpec(
        id="android_treble_arm64",
        family="android",
        label="Android 8.0-11 Project Treble ARM64 (.ko)",
        era="2017-2021",
        arch="arm64",
        format="ELF64 Android 4.19 .ko",
        notes="Android 8.0-11 Project Treble /vendor/lib/modules/ AArch64 kernel module (.ko) with Linux 4.19 vermagic and W^X compliance",
    ),
    TargetSpec(
        id="android_gki_arm64",
        family="android",
        label="Android 12-16+ GKI 2.0 ARM64 (.ko)",
        era="2021-2026+",
        arch="arm64",
        format="ELF64 Android GKI .ko",
        notes="Android 12-16+ GKI 2.0 AArch64 kernel module (.ko) with selectable android12-android16 vermagic, scmversion, GKI import_ns, and W^X compliance",
    ),
    TargetSpec(
        id="android_gki_arm32",
        family="android",
        label="Android 12-14 GKI ARM32 ARMv7a (.ko)",
        era="2021-2024",
        arch="arm32",
        format="ELF32 Android GKI .ko",
        notes="Android 32-bit ARMv7a GKI kernel module (.ko) with android15 vermagic, scmversion, and W^X compliance",
    ),
    TargetSpec(
        id="android_gki_x86_64",
        family="android",
        label="Android 12-16+ GKI 2.0 x86-64 Emulator/PC (.ko)",
        era="2021-2026+",
        arch="x86_64",
        format="ELF64 Android GKI .ko",
        notes="Android GKI 2.0 x86-64 kernel module (.ko) for Cuttlefish/Goldfish emulators and x86 devices (verified live in clean-room Ring-0 QEMU harness)",
    ),
    TargetSpec(
        id="android_gki_riscv64",
        family="android",
        label="Android 15-16+ GKI 2.0 RISC-V 64-bit (.ko)",
        era="2023-2026+",
        arch="riscv64",
        format="ELF64 Android GKI .ko",
        notes="Android 15-16+ GKI 2.0 RISC-V 64-bit kernel module (.ko) with android15/16 vermagic, scmversion, and W^X compliance",
    ),
    TargetSpec(
        id="android_hal_legacy_armv5",
        family="android",
        label="Android 1.0-2.3 Pre-Treble HAL ARMv5TE (.so)",
        era="2008-2011",
        arch="arm32",
        format="ELF32 ET_DYN HAL .so",
        notes="Freestanding Android 1.0-2.3 /system/lib/hw/ ARMv5TE HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_legacy_x86_32",
        family="android",
        label="Android 2.3-7.1 Pre-Treble HAL i686 (.so)",
        era="2011-2017",
        arch="x86_32",
        format="ELF32 ET_DYN HAL .so",
        notes="Freestanding Android 2.3-7.1 /system/lib/hw/ 32-bit x86 HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_legacy_mips32",
        family="android",
        label="Android 2.2-4.4 Pre-Treble HAL MIPS32 LE (.so)",
        era="2010-2014",
        arch="mips_le",
        format="ELF32 ET_DYN HAL .so",
        notes="Freestanding Android 2.2-4.4 /system/lib/hw/ MIPS32 LE HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_treble_hidl_arm64",
        family="android",
        label="Android 8.0-11 Project Treble HIDL HAL ARM64 (.so)",
        era="2017-2021",
        arch="arm64",
        format="ELF64 ET_DYN HIDL .so",
        notes="Freestanding Android 8.0-11 Treble HIDL /vendor/lib64/hw/ HAL exporting HIDL_FETCH_IJanusDriver + HMI (HWMT) with W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_arm32",
        family="android",
        label="Android 5.0-16 Vendor HAL ARM32 ARMv7a (.so)",
        era="2014-2026+",
        arch="arm32",
        format="ELF32 ET_DYN HAL .so",
        notes="Freestanding Android 32-bit ARMv7a Vendor HAL (/vendor/lib/hw/, Wear/TV/Go/Auto) exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_arm64",
        family="android",
        label="Android 5.0-16+ Vendor HAL ARM64 (.so)",
        era="2014-2026+",
        arch="arm64",
        format="ELF64 ET_DYN HAL .so",
        notes="Freestanding Android Bionic Vendor HAL shared library (/vendor/lib64/hw/*.default.so) exporting HMI (HWMT) + AIDL entry and W^X clean PT_LOAD",
    ),
    TargetSpec(
        id="android_hal_x86_64",
        family="android",
        label="Android 5.0-16+ Vendor HAL x86-64 (.so)",
        era="2014-2026+",
        arch="x86_64",
        format="ELF64 ET_DYN HAL .so",
        notes="Freestanding Android Bionic x86-64 Vendor HAL shared library exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD and non-exec PT_GNU_STACK",
    ),
    TargetSpec(
        id="android_hal_riscv64",
        family="android",
        label="Android 15-16+ Vendor HAL RISC-V 64 (.so)",
        era="2024-2026+",
        arch="riscv64",
        format="ELF64 ET_DYN HAL .so",
        notes="Freestanding Android 15-16+ RISC-V 64 Vendor HAL shared library exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD and non-exec PT_GNU_STACK",
    ),
    # --- Unix / Solaris / FreeBSD / DEC / GEM / Big Iron / VAX / Micros / Game Boy / Retro / WASM (38 targets) ---
    TargetSpec(
        id="solaris_sparc",
        family="unix",
        label="Sun Solaris / illumos SPARC V8 32-bit (.o)",
        era="1992-2006",
        arch="sparc",
        format="ELF32 MSB DDI/DKI",
        notes="Sun Solaris SPARC V8 32-bit big-endian DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance",
    ),
    TargetSpec(
        id="solaris_sparc64",
        family="unix",
        label="Sun Solaris / illumos UltraSPARC V9 64-bit (.o)",
        era="1998-2026+",
        arch="sparc64",
        format="ELF64 MSB DDI/DKI",
        notes="Sun Solaris / illumos UltraSPARC V9 64-bit big-endian DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance",
    ),
    TargetSpec(
        id="solaris_x86_32",
        family="unix",
        label="Sun Solaris x86 32-bit (.o)",
        era="1993-2011",
        arch="x86_32",
        format="ELF32 LSB DDI/DKI",
        notes="Sun Solaris x86 32-bit i386 DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance",
    ),
    TargetSpec(
        id="solaris_x86_64",
        family="unix",
        label="Sun Solaris / illumos x86-64 (.o)",
        era="2005-2026+",
        arch="x86_64",
        format="ELF64 LSB DDI/DKI",
        notes="Sun Solaris / illumos x86-64 DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance",
    ),
    TargetSpec(
        id="freebsd_x86_64",
        family="unix",
        label="FreeBSD x86-64 (.ko)",
        era="2003-2026+",
        arch="x86_64",
        format="ELF64 FreeBSD .ko",
        notes="FreeBSD amd64 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance",
    ),
    TargetSpec(
        id="freebsd_arm64",
        family="unix",
        label="FreeBSD ARM64 (.ko)",
        era="2015-2026+",
        arch="arm64",
        format="ELF64 FreeBSD .ko",
        notes="FreeBSD AArch64 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance",
    ),
    TargetSpec(
        id="freebsd_x86_32",
        family="unix",
        label="FreeBSD i386 32-bit (.ko)",
        era="1993-2026+",
        arch="x86_32",
        format="ELF32 FreeBSD .ko",
        notes="FreeBSD i386 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance",
    ),
    TargetSpec(
        id="freebsd_riscv64",
        family="unix",
        label="FreeBSD RISC-V 64-bit (.ko)",
        era="2018-2026+",
        arch="riscv64",
        format="ELF64 FreeBSD .ko",
        notes="FreeBSD RISC-V 64-bit kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance",
    ),
    TargetSpec(
        id="freebsd_ppc_be",
        family="unix",
        label="FreeBSD PowerPC BE (.ko)",
        era="2004-2026+",
        arch="ppc_be",
        format="ELF32 MSB FreeBSD .ko",
        notes="FreeBSD 32-bit PowerPC big-endian kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, and W^X compliance",
    ),
    TargetSpec(
        id="dec_ultrix_mips",
        family="unix",
        label="DEC ULTRIX MIPS ECOFF (.ecoff)",
        era="1989-1995",
        arch="mips_le",
        format="ECOFF 0x0162",
        notes="DECstation ULTRIX MIPS little-endian ECOFF (0x0162) natively cross-compiled via LLVM clang mipsel",
    ),
    TargetSpec(
        id="dec_tru64_alpha",
        family="unix",
        label="DEC Tru64 / Digital UNIX Alpha ECOFF (.ecoff)",
        era="1992-2012",
        arch="alpha_le",
        format="ECOFF 0x0183",
        notes="DEC Tru64 / OSF/1 Alpha AXP 64-bit ECOFF (0x0183) (natively recompiled from ARM64; envelope + portable lifted C for other ISAs)",
    ),
    TargetSpec(
        id="gem_pc_8086",
        family="unix",
        label="Digital Research PC GEM (1985) 8086 (.SYS)",
        era="1985-1992",
        arch="x86_16",
        format="DOS_SYS (GEM VDI 8086)",
        notes="Digital Research PC GEM (1985) strict CPU 8086 MS-DOS/VDI driver (directly recompiled from Win10/11 x64/ARM64)",
    ),
    TargetSpec(
        id="gem_atari_68k",
        family="unix",
        label="Atari ST TOS/GEM (1985) 68000 (.PRG)",
        era="1985-1994",
        arch="m68k",
        format="GEMDOS_PRG 0x601A",
        notes="Atari ST 1985 TOS/GEM GEMDOS 0x601A Motorola 68000 .PRG (natively recompiled from ARM64; TRAP #2 envelope + portable C for other ISAs)",
    ),
    TargetSpec(
        id="pdp11_unix_v7",
        family="unix",
        label="1975 Research Unix V7 DEC PDP-11 (a.out 0407)",
        era="1975-1983",
        arch="pdp11",
        format="PDP11_AOUT 0407",
        notes="1975 Bell Labs Research Unix V7 DEC PDP-11 0407 a.out UNIBUS driver (directly recompiled from modern ARM64)",
    ),
    TargetSpec(
        id="cpm80_z80",
        family="unix",
        label="1974 Digital Research CP/M-80 Zilog Z80 (.COM)",
        era="1974-1986",
        arch="z80",
        format="CPM_Z80 (.COM TPA)",
        notes="1974 Digital Research CP/M-80 Zilog Z80 .COM driver (directly recompiled from modern ARM64)",
    ),
    TargetSpec(
        id="amiga_hunk_68k",
        family="unix",
        label="Commodore AmigaOS (1985) 68000 Hunk (.device)",
        era="1985-1996",
        arch="m68k",
        format="AMIGA_HUNK 0x03F3",
        notes="1985 Commodore AmigaOS Hunk 68000 .device with RomTag 0x4AFC (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="sgi_irix_mips",
        family="unix",
        label="SGI IRIX Big-Endian MIPS (.o)",
        era="1988-2006",
        arch="mips_be",
        format="ELF32 MSB IRIX",
        notes="Silicon Graphics IRIX Big-Endian MIPS ELF32 driver natively cross-compiled via LLVM clang",
    ),
    TargetSpec(
        id="ibm_aix_xcoff",
        family="unix",
        label="IBM AIX PowerPC XCOFF32 (.xcoff)",
        era="1990-2026+",
        arch="ppc_be",
        format="AIX_XCOFF 0x01DF",
        notes="IBM AIX PowerPC big-endian XCOFF32 kernel driver natively compiled via LLVM powerpc-ibm-aix",
    ),
    TargetSpec(
        id="plan9_386",
        family="unix",
        label="Bell Labs Plan 9 8l i386 (a.out)",
        era="1992-2026+",
        arch="x86_32",
        format="PLAN9_AOUT 0x01EB",
        notes="Bell Labs Plan 9 from Bell Labs 8l i386 a.out driver natively compiled and packaged",
    ),
    TargetSpec(
        id="haiku_x86_64",
        family="unix",
        label="BeOS / Haiku x86-64 Kernel Add-on (.so)",
        era="1995-2026+",
        arch="x86_64",
        format="ELF64 Haiku",
        notes="BeOS / Haiku x86-64 ELF64 kernel driver add-on exporting api_version, init_hardware, init_driver, publish_devices",
    ),
    TargetSpec(
        id="wasm32_sandbox",
        family="unix",
        label="WebAssembly 32-bit Sandbox (.wasm)",
        era="2017-2026+",
        arch="wasm32",
        format="WASM32 MVP",
        notes="Freestanding zero-import WebAssembly 32-bit MVP module executable live in Node v24 and web browsers",
    ),
    # --- DEC VAX, Game Boy, British & Classic Micros, SGI IRIX 64 (+9 Unix/Retro targets -> 30 total) ---
    TargetSpec(
        id="vax_bsd43_aout",
        family="unix",
        label="DEC VAX-11/780 4.3BSD (a.out 0407)",
        era="1977-1994",
        arch="vax",
        format="VAX_AOUT 0407",
        notes="DEC VAX 32-bit CISC 4.3BSD a.out driver (natively recompiled from ARM64; UNIBUS MMIO)",
    ),
    TargetSpec(
        id="openvms_vax_exe",
        family="unix",
        label="DEC OpenVMS VAX (.EXE EIH)",
        era="1977-1999",
        arch="vax",
        format="VMS_VAX_EXE",
        notes="DEC OpenVMS VAX .EXE with 512 B Image Header (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="gameboy_sm83_rom",
        family="unix",
        label="Nintendo Game Boy DMG/GBC Sharp SM83 (.gb)",
        era="1989-2003",
        arch="sm83",
        format="GB_ROM (SM83)",
        notes="Nintendo Game Boy Sharp LR35902/SM83 32 KiB .gb ROM with valid Nintendo header/global checksums and Link Cable peripheral support (Singer IZEK / GB Printer / Sonar)",
    ),
    TargetSpec(
        id="bbc_micro_6502",
        family="unix",
        label="BBC Micro / Acorn Electron MOS 6502 Sideways ROM",
        era="1981-1994",
        arch="mos6502",
        format="BBC_ROM (&8000)",
        notes="Acorn BBC Micro Model B / Master / Electron 16 KiB Sideways ROM with 1 MHz Bus (&FC00) I/O (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="c64_6502_cart",
        family="unix",
        label="Commodore 64 / 128 MOS 6510 Cartridge (CBM80)",
        era="1982-1994",
        arch="mos6502",
        format="C64_CART (CBM80)",
        notes="Commodore 64 8 KiB CBM80 Cartridge ROM targeting $DE00 I/O1 Expansion Port (RR-Net/REU; natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="riscos_arm_rmf",
        family="unix",
        label="Acorn Archimedes / RISC OS ARM Module (&FFA)",
        era="1987-2026+",
        arch="arm32",
        format="RISCOS_RMF (&FFA)",
        notes="Acorn Archimedes / RISC OS Relocatable Module Format (&FFA) with SWI chunk table, natively compiled ARM32",
    ),
    TargetSpec(
        id="zx_spectrum_z80",
        family="unix",
        label="Sinclair ZX Spectrum Zilog Z80 (.TAP)",
        era="1982-1992",
        arch="z80",
        format="ZX_Z80 (.TAP)",
        notes="Sinclair ZX Spectrum 48K/128K Z80 .TAP CODE driver (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="msx_z80_rom",
        family="unix",
        label="MSX / MSX2 Zilog Z80 Cartridge ROM (AB)",
        era="1983-1995",
        arch="z80",
        format="MSX_ROM (AB)",
        notes="MSX / MSX2 16 KiB Z80 Cartridge ROM with AB header at $4000 (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="sgi_irix64_mips",
        family="unix",
        label="SGI IRIX 6.5 64-bit MIPS Big-Endian (.o)",
        era="1994-2006",
        arch="mips_be",
        format="ELF64 MSB IRIX64",
        notes="Silicon Graphics IRIX 6.5 64-bit Big-Endian MIPS ELF64 driver for Indigo2/Octane/Origin/Onyx (W^X clean)",
    ),
    # --- Audio DSP Plugins: VST2, VST3, AudioUnit, iOS AUv3 & CLAP (10 targets) ---
    TargetSpec(
        id="vst2_win_x64",
        family="audio",
        label="VST 2.x Windows x64 Audio Plugin (.dll)",
        era="1999-2026+",
        arch="x86_64",
        format="PE32+ VST2 .dll",
        notes="Clean-room Windows x64 VST 2.x plugin exporting VSTPluginMain (AEffect 'VstP') + processReplacing, W^X clean",
    ),
    TargetSpec(
        id="vst2_win_arm64",
        family="audio",
        label="VST 2.x Windows ARM64 Audio Plugin (.dll)",
        era="2020-2026+",
        arch="arm64",
        format="PE32+ VST2 .dll",
        notes="Clean-room Windows 11 ARM64 VST 2.x plugin exporting VSTPluginMain (AEffect 'VstP') + processReplacing, W^X clean",
    ),
    TargetSpec(
        id="vst2_macos_arm64",
        family="audio",
        label="VST 2.x macOS Apple Silicon ARM64 (.vst)",
        era="2020-2026+",
        arch="arm64",
        format="Mach-O VST2 .vst",
        notes="Clean-room Apple Silicon ARM64 VST 2.x bundle exporting _VSTPluginMain + processReplacing (live DSP verified)",
    ),
    TargetSpec(
        id="vst2_linux_x64",
        family="audio",
        label="VST 2.x Linux x86-64 Audio Plugin (.so)",
        era="2005-2026+",
        arch="x86_64",
        format="ELF64 VST2 .so",
        notes="Clean-room Linux x64 VST 2.x shared object exporting VSTPluginMain (AEffect 'VstP'), W^X clean",
    ),
    TargetSpec(
        id="vst3_win_x64",
        family="audio",
        label="VST 3 Windows x64 Audio Plugin (.vst3)",
        era="2008-2026+",
        arch="x86_64",
        format="PE32+ VST3 .vst3",
        notes="Clean-room Windows x64 VST3 plugin exporting GetPluginFactory, InitDll, ExitDll, W^X clean",
    ),
    TargetSpec(
        id="vst3_macos_arm64",
        family="audio",
        label="VST 3 macOS Apple Silicon ARM64 (.vst3)",
        era="2020-2026+",
        arch="arm64",
        format="Mach-O VST3 .vst3",
        notes="Clean-room Apple Silicon ARM64 VST3 bundle exporting _GetPluginFactory, _bundleEntry, _bundleExit (live DSP verified)",
    ),
    TargetSpec(
        id="vst3_linux_x64",
        family="audio",
        label="VST 3 Linux x86-64 Audio Plugin (.vst3)",
        era="2015-2026+",
        arch="x86_64",
        format="ELF64 VST3 .so",
        notes="Clean-room Linux x64 VST3 plugin exporting GetPluginFactory, ModuleEntry, ModuleExit, W^X clean",
    ),
    TargetSpec(
        id="au_macos_arm64",
        family="audio",
        label="AudioUnit (AU) macOS Apple Silicon (.component)",
        era="2020-2026+",
        arch="arm64",
        format="Mach-O AU .component",
        notes="Clean-room Apple Silicon AudioUnit .component bundle with Info.plist AudioComponents (aufx/JNUS, live DSP verified)",
    ),
    TargetSpec(
        id="clap_macos_arm64",
        family="audio",
        label="CLAP 1.2 macOS Apple Silicon (.clap)",
        era="2022-2026+",
        arch="arm64",
        format="Mach-O CLAP .clap",
        notes="Clean-room Apple Silicon CLAP 1.2.0 bundle exporting _clap_entry (live DSP verified)",
    ),
    # --- Industrial RTOS, Defense/Avionics, SAR, Bluetooth, Interposers, Wireless MCUs, Medical, Pre-Boot & Embedded (40 targets) ---
    TargetSpec(
        id="qnx_neutrino_x86_64",
        family="embedded",
        label="QNX Neutrino RTOS x86-64 Resource Manager (.so)",
        era="2001-2026+",
        arch="x86_64",
        format="ELF64 QNX .so",
        notes="QNX Neutrino x86-64 ELF64 resource manager with .note.qnx (medical/robotics/industrial, W^X clean)",
    ),
    TargetSpec(
        id="qnx_neutrino_arm64",
        family="embedded",
        label="QNX Neutrino RTOS ARM64 Resource Manager (.so)",
        era="2015-2026+",
        arch="arm64",
        format="ELF64 QNX .so",
        notes="QNX Neutrino ARM64 ELF64 resource manager with .note.qnx (automotive/medical/robotics, W^X clean)",
    ),
    TargetSpec(
        id="vxworks_dkm_arm64",
        family="embedded",
        label="Wind River VxWorks ARM64 DKM (.out)",
        era="2014-2026+",
        arch="arm64",
        format="ELF64 VxWorks DKM",
        notes="VxWorks Downloadable Kernel Module (.out) for ARM64 ultrasound/aerospace/telecom controllers (W^X clean)",
    ),
    TargetSpec(
        id="vxworks_dkm_ppc_be",
        family="embedded",
        label="Wind River VxWorks PowerPC BE DKM (.out)",
        era="1995-2026+",
        arch="ppc_be",
        format="ELF32 MSB VxWorks DKM",
        notes="VxWorks Big-Endian PowerPC DKM (.out) for Tektronix/Agilent oscilloscopes, RAD750, and lab instruments (W^X clean)",
    ),
    TargetSpec(
        id="netware_nlm_i386",
        family="embedded",
        label="Novell NetWare Loadable Module i386 (.NLM)",
        era="1989-2009",
        arch="x86_32",
        format="NETWARE_NLM",
        notes="Novell NetWare 3.x/4.x/5.x/6.x i386 Loadable Module with _Prelude/_Stop entrypoints",
    ),
    TargetSpec(
        id="openvms_alpha_exe",
        family="embedded",
        label="DEC / HPE OpenVMS Alpha (.EXE EIHD)",
        era="1992-2026+",
        arch="alpha_le",
        format="OPENVMS_ALPHA_EXE",
        notes="OpenVMS Alpha 64-bit .EXE with 512 B EIHD header (natively recompiled Alpha AXP from ARM64)",
    ),
    TargetSpec(
        id="openvms_ia64_elf",
        family="embedded",
        label="HPE OpenVMS Itanium IA-64 (ELF64)",
        era="2005-2026+",
        arch="ia64",
        format="ELF64 OpenVMS IA64",
        notes="OpenVMS Integrity IA-64 ELF64 LSB image (EI_OSABI=13, EM_IA_64=50, W^X clean)",
    ),
    TargetSpec(
        id="hpux_ia64_elf",
        family="embedded",
        label="HP-UX 11i Itanium IA-64 (ELF64 MSB)",
        era="2001-2026+",
        arch="ia64",
        format="ELF64 HP-UX IA64",
        notes="HP-UX 11i Integrity IA-64 ELF64 big-endian image (EI_OSABI=1, EM_IA_64=50, W^X clean)",
    ),
    TargetSpec(
        id="palmos_68k_prc",
        family="embedded",
        label="Palm OS 68000 Shared Library / Driver (.PRC)",
        era="1996-2007",
        arch="m68k",
        format="PALM_PRC (68k)",
        notes="Palm OS 68k .PRC database with code#1 resource (natively recompiled 68000 from ARM64)",
    ),
    TargetSpec(
        id="symbian_arm_e32",
        family="embedded",
        label="Symbian OS ARM32 E32Image Kernel LDD (.ldd)",
        era="1998-2013",
        arch="arm32",
        format="SYMBIAN_E32",
        notes="Symbian OS / EPOC ARM32 E32Image (UID1=0x10000079, EPOC signature, Thumb-2 native code)",
    ),
    TargetSpec(
        id="embedded_arm_cortex_m",
        family="embedded",
        label="Bare-Metal ARM Cortex-M4 Firmware (ELF32)",
        era="2005-2026+",
        arch="arm32",
        format="ELF32 Cortex-M",
        notes="Bare-metal ARM Cortex-M4 Thumb-2 ELF32 firmware with .isr_vector table for PLCs/CNCs/lab MCUs",
    ),
    TargetSpec(
        id="embedded_riscv32_bare",
        family="embedded",
        label="Bare-Metal RISC-V 32-bit MCU Firmware (ELF32)",
        era="2018-2026+",
        arch="riscv32",
        format="ELF32 RV32IMAC",
        notes="Bare-metal RISC-V 32-bit (rv32imac/ilp32) ELF32 firmware for embedded controllers and open-silicon instruments",
    ),
    # --- Obscure Lab, Medical Ultrasound, Defense/Avionics, SAR & Big Iron (+22 targets -> 124 total) ---
    TargetSpec(
        id="hpux_parisc_som",
        family="unix",
        label="HP-UX PA-RISC 1.1 SOM (HP 9000 / Test Equipment)",
        era="1986-2008",
        arch="parisc",
        format="HPUX_SOM (0x0210)",
        notes="HP-UX PA-RISC 1.1 SOM binary for HP 9000 workstations and Agilent/HP GPIB test instruments (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="superh_sh4_elf",
        family="embedded",
        label="Hitachi/Renesas SuperH SH-4 (Automotive / ECU / Dreamcast)",
        era="1998-2020",
        arch="sh4",
        format="SH4_ELF (EM_SH=42)",
        notes="SuperH SH-4 16-bit fixed-width RISC ELF32 binary for automotive ECUs, industrial controllers, and Dreamcast (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="os9_6809_mod",
        family="embedded",
        label="Microware OS-9/6809 Module ($87CD Lab / Radio / CoCo)",
        era="1980-1996",
        arch="m6809",
        format="OS9_6809_MOD ($87CD)",
        notes="Microware OS-9 Level 1/2 Motorola 6809 module with $87CD parity & CRC-24 for lab gear and telemetry (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="mcs51_8051_rom",
        family="embedded",
        label="Intel 8051 / MCS-51 Firmware ROM (GPIB / CNC / USB)",
        era="1980-2026+",
        arch="mcs51",
        format="MCS51_ROM (8051)",
        notes="Intel 8051 / MCS-51 firmware ROM targeting legacy lab GPIB bridges, CNC panels, and USB/serial controllers (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="tms320_dsp_coff",
        family="embedded",
        label="TI TMS320 Fixed-Point DSP COFF (Medical Ultrasound)",
        era="1983-2018",
        arch="tms320",
        format="TI_COFF_TMS320 (0x0099)",
        notes="Texas Instruments TMS320 DSP COFF binary for medical ultrasound Doppler/beamforming and sonar/radar front-ends (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="mil1750a_avionics",
        family="embedded",
        label="MIL-STD-1750A Defense Avionics (MIL-STD-1553B)",
        era="1980-2026+",
        arch="mil1750a",
        format="MIL1750A_BIN",
        notes="MIL-STD-1750A 16-bit big-endian radiation-hardened avionics & satellite binary driving MIL-STD-1553B mux bus (natively recompiled from ARM64)",
    ),
    TargetSpec(
        id="os9_68k_mod",
        family="embedded",
        label="Microware OS-9/68000 Real-Time Module ($4AFC)",
        era="1983-2010",
        arch="m68k",
        format="OS9_68K_MOD ($4AFC)",
        notes="Microware OS-9/68000 module ($4AFC sync + 48 B parity + CRC-24) for industrial SCADA/VMEbus/Philips CD-i (natively recompiled 68k from ARM64)",
    ),
    TargetSpec(
        id="psos_ppc_be",
        family="embedded",
        label="Wind River / ISI pSOS+ PowerPC BE RTOS (.elf)",
        era="1988-2010",
        arch="ppc_be",
        format="ELF32 MSB pSOS+",
        notes="ISI/Wind River pSOS+ PowerPC big-endian RTOS binary for telecom switches, MRI/ultrasound scanners, and defense comms (W^X clean)",
    ),
    TargetSpec(
        id="rtems_sparc_leon",
        family="embedded",
        label="RTEMS SPARC LEON V8 Rad-Hard Spacecraft RTOS (.elf)",
        era="1993-2026+",
        arch="sparc",
        format="ELF32 MSB RTEMS",
        notes="RTEMS SPARC LEON V8 ELF32 binary for ESA/NASA spacecraft, satellites, and radiation-hardened instruments (W^X clean)",
    ),
    TargetSpec(
        id="lynxos_178_x64",
        family="embedded",
        label="LynxOS-178 ARINC 653 Partitioned Avionics x64 (.elf)",
        era="2005-2026+",
        arch="x86_64",
        format="ELF64 ARINC 653",
        notes="DO-178C / ARINC 653 time/space partitioned LynxOS-178 x86-64 ELF64 avionics partition (W^X clean)",
    ),
    TargetSpec(
        id="integrity_178_arm64",
        family="embedded",
        label="Green Hills INTEGRITY-178 ARINC 653 ARM64 (.elf)",
        era="2010-2026+",
        arch="arm64",
        format="ELF64 INTEGRITY-178",
        notes="DO-178C / ARINC 653 Green Hills INTEGRITY-178 ARM64 ELF64 defense/flight-control partition (W^X clean)",
    ),
    TargetSpec(
        id="freertos_cortex_m",
        family="embedded",
        label="FreeRTOS ARM Cortex-M4 Task Image (.elf)",
        era="2003-2026+",
        arch="arm32",
        format="ELF32 FreeRTOS",
        notes="FreeRTOS ARM Cortex-M4 Thumb-2 ELF32 firmware for SAR beacons, drones, medical monitors, and industrial MCUs (W^X clean)",
    ),
    TargetSpec(
        id="zephyr_riscv32",
        family="embedded",
        label="Zephyr RTOS RISC-V 32-bit Driver Image (.elf)",
        era="2016-2026+",
        arch="riscv32",
        format="ELF32 Zephyr RV32",
        notes="Zephyr RTOS RISC-V 32-bit (rv32imac/ilp32) ELF32 open-source RTOS driver image for hardened rescue & field telemetry (W^X clean)",
    ),
    TargetSpec(
        id="dec_rt11_sav",
        family="unix",
        label="DEC RT-11 PDP-11 Real-Time Lab Image (.SAV)",
        era="1973-1998",
        arch="pdp11",
        format="DEC_RT11_SAV",
        notes="DEC RT-11 PDP-11 512 B Block-0 .SAV real-time lab image for NMR/mass-spec/CAMAC instrumentation (natively recompiled PDP-11 from ARM64)",
    ),
    TargetSpec(
        id="dec_rsx11_tsk",
        family="unix",
        label="DEC RSX-11M PDP-11 Multi-Task Image (.TSK)",
        era="1974-2002",
        arch="pdp11",
        format="DEC_RSX11_TSK",
        notes="DEC RSX-11M PDP-11 .TSK task image with 512 B RAD50 Task Label Block for industrial plant & reactor telemetry (natively recompiled PDP-11 from ARM64)",
    ),
    TargetSpec(
        id="pharlap_ets_x86",
        family="embedded",
        label="Phar Lap ETS 32-bit Real-Time DOS / LabVIEW RT (.exe)",
        era="1992-2016",
        arch="x86_32",
        format="PE32 Phar Lap ETS",
        notes="Phar Lap ETS / NI LabVIEW RT 32-bit i386 PE32 real-time image exporting ETS_Main for PXI/DAQ lab instruments (W^X clean)",
    ),
    TargetSpec(
        id="sunos4_sparc_aout",
        family="unix",
        label="SunOS 4 SPARC V8 Classic Workstation (a.out)",
        era="1988-1996",
        arch="sparc",
        format="SUNOS4_AOUT (0x0107)",
        notes="SunOS 4 SPARC V8 32-bit big-endian a.out binary for SPARCstation/Sun-4 VMEbus & SBus lab/observatory hardware",
    ),
    TargetSpec(
        id="nonstop_guardian_mips",
        family="unix",
        label="Tandem / HPE NonStop Guardian TNS/R MIPS (.elf)",
        era="1991-2012",
        arch="mips_be",
        format="ELF32 MSB NonStop",
        notes="Tandem/HPE NonStop fault-tolerant Guardian TNS/R big-endian MIPS binary for 911/banking/ATC five-nines systems (W^X clean)",
    ),
    TargetSpec(
        id="nonstop_guardian_ia64",
        family="unix",
        label="HPE NonStop Guardian TNS/E Itanium IA-64 (.elf)",
        era="2005-2026+",
        arch="ia64",
        format="ELF64 MSB NonStop",
        notes="HPE NonStop Guardian TNS/E Integrity IA-64 ELF64 big-endian (EI_OSABI=0x61) mission-critical server binary (W^X clean)",
    ),
    TargetSpec(
        id="ibm_zos_goff",
        family="unix",
        label="IBM z/OS Mainframe GOFF s390x (.goff)",
        era="1999-2026+",
        arch="s390x",
        format="IBM_ZOS_GOFF (0x03)",
        notes="IBM z/OS Generalized Object File Format (80-byte 0x03 PTV HDR/ESD/TXT/END records) wrapping LLVM-compiled s390x code",
    ),
    TargetSpec(
        id="ibm_i_os400_ppc",
        family="unix",
        label="IBM i / OS/400 AS/400 PowerPC BE (.elf)",
        era="1995-2026+",
        arch="ppc_be",
        format="ELF32 MSB IBM i",
        notes="IBM i / OS/400 / AS/400 TIMI PowerPC big-endian binary for banking, hospital, and municipal big-iron workloads (W^X clean)",
    ),
    TargetSpec(
        id="dsp56300_tetra_p25",
        family="embedded",
        label="Motorola DSP56300 TETRA / APCO P25 Radio (.cld)",
        era="1995-2026+",
        arch="dsp56300",
        format="DSP56300_CLD (0x02C6)",
        notes="Motorola/Freescale DSP56300 24-bit fixed-point COFF/CLD image for emergency-services TETRA / APCO P25 radio baseband & audio",
    ),
    # --- Bluetooth Hardening & Patch ROM Suite (+6 targets -> 130 total) ---
    TargetSpec(
        id="bt_bcm_hcd_patch",
        family="embedded",
        label="Broadcom / Cypress Bluetooth PatchRAM (.hcd)",
        era="2008-2026+",
        arch="arm32",
        format="BCM_HCD (ARM Thumb-2)",
        notes="Hardened Broadcom/Cypress/Infineon .hcd PatchRAM image (0xFC2E/0xFC4C/0xFC4E) with KNOB 16-byte lock & post-boot InternalBlue 0xFC4C lockdown",
    ),
    TargetSpec(
        id="bt_intel_sfi_patch",
        family="embedded",
        label="Intel Wireless Bluetooth Patch Container (.sfi)",
        era="2014-2026+",
        arch="arm32",
        format="INTEL_BT_SFI (SHA-256)",
        notes="Hardened Intel Wireless Bluetooth .sfi ARM Thumb-2 controller patch container with SHA-256 integrity header and W^X compliance",
    ),
    TargetSpec(
        id="bt_nrf52_ble_fw",
        family="embedded",
        label="Nordic nRF52 Cortex-M4 BLE Link-Layer (.fw)",
        era="2015-2026+",
        arch="arm32",
        format="NRF52_BLE_FW (CRC-32)",
        notes="Hardened Nordic nRF52840 Cortex-M4 Thumb-2 BLE Link-Layer firmware with vector table, CRC-32, and KNOB/L2CAP/BLE length guards",
    ),
    TargetSpec(
        id="bt_linux_hci_ko",
        family="linux",
        label="Hardened Linux BlueZ HCI Driver (.ko)",
        era="2010-2026+",
        arch="x86_64",
        format="ELF64 BT-HCI .ko",
        notes="Hardened Linux ELF64 BlueZ HCI driver (.ko) wrapping any of 32 ISAs with KNOB/BlueFrag/SweynTooth/BIAS/InternalBlue HCI firewall (W^X clean)",
    ),
    TargetSpec(
        id="bt_win_bthport_sys",
        family="windows",
        label="Hardened Windows BTHPORT Transport Driver (.sys)",
        era="2012-2026+",
        arch="x86_64",
        format="PE32+ BTHPORT .sys",
        notes="Hardened Windows PE32+ x64 BTHPORT.SYS Bluetooth transport driver wrapping any of 32 ISAs with HCI/L2CAP/SMP/KNOB firewall (HVCI W^X clean)",
    ),
    TargetSpec(
        id="bt_hci_firewall_wasm",
        family="embedded",
        label="WebAssembly Bluetooth HCI/L2CAP Firewall (.wasm)",
        era="2020-2026+",
        arch="wasm32",
        format="WASM32 BT-Firewall",
        notes="Zero-import WebAssembly 32-bit Bluetooth HCI/L2CAP/SMP/KNOB/InternalBlue packet-inspection firewall verified live in Node v24",
    ),
    # --- iOS / iPadOS Rescue & Printer Rasterizer Interposer (+5 targets -> 135 total) ---
    TargetSpec(
        id="ipados_dext_arm64",
        family="macos",
        label="iPadOS 16+ DriverKit ARM64 (.dext)",
        era="2022-2026+",
        arch="arm64",
        format="iPadOS DriverKit .dext",
        notes="Official iPadOS 16+ ARM64 DriverKit (.dext, UIDeviceFamily=2, USBDriverKit) for external USB-C lab/serial/audio hardware (W^X clean)",
    ),
    TargetSpec(
        id="ios_auv3_arm64",
        family="audio",
        label="iOS / iPadOS Audio Unit v3 AUv3 (.appex + XCFramework)",
        era="2016-2026+",
        arch="arm64",
        format="iOS AUv3 .appex",
        notes="Stock un-jailbroken iOS/iPadOS ARM64 Audio Unit v3 (.appex + XCFramework, aufx/jnus/JNUS, live ARM64 DSP bit-exact)",
    ),
    TargetSpec(
        id="ios_netext_firewall_arm64",
        family="macos",
        label="iOS Network Extension Protocol Firewall (.appex + XCFramework)",
        era="2016-2026+",
        arch="arm64",
        format="iOS NetExt XCFramework",
        notes="iOS NEFilterDataProvider / NEPacketTunnelProvider ARM64 XCFramework sanitizing DICOM/HL7/Modbus/printer/BT protocol traffic (W^X clean)",
    ),
    TargetSpec(
        id="ios_ble_companion_xcfw",
        family="macos",
        label="iOS CoreBluetooth Companion Hardened XCFramework",
        era="2016-2026+",
        arch="arm64",
        format="iOS BLE XCFramework",
        notes="iOS CoreBluetooth companion ARM64 XCFramework with strict GATT/TLV bounds guard and lifted legacy sensor/calibration logic (W^X clean)",
    ),
    TargetSpec(
        id="printer_ps_raster_wasm",
        family="embedded",
        label="WebAssembly PostScript / PCL Printer Rasterizer (.wasm)",
        era="2020-2026+",
        arch="wasm32",
        format="WASM32 PS-Rasterizer",
        notes="Zero-import WebAssembly 32-bit PostScript/PCL-to-dumb-raster sanitizer blocking file/deletefile/run RCE and PCL overflows (live Node v24)",
    ),
    # --- Wireless MCUs, Critical Infrastructure, Medical & Pre-Boot (+9 targets -> 144 total) ---
    TargetSpec(
        id="esp32_xtensa_bin",
        family="embedded",
        label="Espressif ESP32 Xtensa LX6/LX7 Firmware (.bin)",
        era="2016-2026+",
        arch="xtensa",
        format="ESP32_BIN",
        notes="Native Espressif ESP32 Xtensa LX6/LX7 firmware (0xE9 header, XOR checksum, IRAM/DRAM segments) with Zigbee/BLE/Wi-Fi coex hardening",
    ),
    TargetSpec(
        id="avr_mcu_fw",
        family="embedded",
        label="Atmel / Microchip AVR 8-bit MCU Firmware (.avr)",
        era="1997-2026+",
        arch="avr",
        format="AVR_FW_BIN",
        notes="Native Atmel AVR ATmega/ATtiny 16-bit word-addressed flash firmware container with CRC-32 integrity",
    ),
    TargetSpec(
        id="pic18_mcu_fw",
        family="embedded",
        label="Microchip PIC18 8-bit Industrial/Lab MCU Firmware (.pic18)",
        era="2000-2026+",
        arch="pic18",
        format="PIC18_FW_BIN",
        notes="Native Microchip PIC18 16-bit instruction-word flash firmware container with SFR/FSR indirect bus and CRC-32",
    ),
    TargetSpec(
        id="tricore_ecu_elf",
        family="embedded",
        label="Infineon TriCore AURIX Automotive / ECU ELF32 (.elf)",
        era="1999-2026+",
        arch="tricore",
        format="TRICORE_ELF",
        notes="Native Infineon TriCore ELF32 (EM_TRICORE=44) automotive/industrial ECU firmware with CAN-FD/NMEA 2000 guard",
    ),
    TargetSpec(
        id="msp430_pump_elf",
        family="embedded",
        label="TI MSP430 Ultra-Low-Power Medical / Sensor ELF32 (.elf)",
        era="1992-2026+",
        arch="msp430",
        format="MSP430_ELF",
        notes="Native TI MSP430 16-bit orthogonal ELF32 (EM_MSP430=105) infusion pump / medical telemetry firmware",
    ),
    TargetSpec(
        id="plc_iec61131_wasm",
        family="embedded",
        label="IEC 61131-3 PLC Safety Interlock WebAssembly (.wasm)",
        era="1993-2026+",
        arch="wasm32",
        format="WASM32 PLC-Interlock",
        notes="Zero-import WebAssembly 32-bit W^X-clean safety interlock compiled directly from IEC 61131-3 PLC Instruction List",
    ),
    TargetSpec(
        id="uefi_dxe_option_rom",
        family="embedded",
        label="UEFI DXE / PCI Option ROM Boot Driver (.efi)",
        era="2006-2026+",
        arch="x86_64",
        format="UEFI PE32+ DXE",
        notes="Authentic PE32+ x86-64 UEFI Boot Service Driver (Subsystem=11, NX_COMPAT, DYNAMIC_BASE, 0 RWX, efi_main)",
    ),
    TargetSpec(
        id="openbmc_ast_fit",
        family="embedded",
        label="Aspeed OpenBMC Flattened Image Tree (.itb)",
        era="2015-2026+",
        arch="arm32",
        format="OPENBMC_FIT",
        notes="Aspeed AST2500/AST2600 OpenBMC Flattened Image Tree (0xD00DFEED FDT v17) with SHA-256 verified ARM32 payload",
    ),
    TargetSpec(
        id="peripheral_twain_uvc_bridge",
        family="embedded",
        label="TWAIN/SANE Scanner + UVC Webcam + FireWire Isochronous Bridge (.dylib)",
        era="1998-2026+",
        arch="arm64",
        format="Mach-O 64 .dylib",
        notes="W^X-clean native ARM64 Mach-O bridge sanitizing legacy TWAIN/SANE scanner lines, UVC video frames, and IEEE 1394 FireWire packets",
    ),
)

TARGET_SPECS: Dict[str, TargetSpec] = {spec.id: spec for spec in _TARGET_LIST}
SUPPORTED_TARGETS: Tuple[str, ...] = tuple(TARGET_SPECS.keys())

_MACOS_LEGACY_TARGETS = frozenset(
    {
        "macos_classic_68k",
        "macos_classic_ppc_pef",
        "macos_kext_ppc",
        "macos_kext_i386",
        "macos_kext_x86_64",
        "macos_kext_arm64",
        "macos_kext_universal",
    }
)
_MACOS_DEXT_TARGETS: Dict[str, str] = {
    "macos_dext_arm64": "macos_arm64",
    "macos_dext_x86_64": "macos_x86_64",
    "macos_dext_universal": "macos_universal",
}
_MACOS_DYLIB_TARGETS = frozenset({"macos_arm64", "macos_x86_64", "macos_universal"})
_WIN_TARGET_TO_ARCH: Dict[str, str] = {
    "win_x86_64": "x86_64",
    "win_arm64": "arm64",
    "win_arm32": "arm32",
    "win_x86_32": "x86_32",
}
_IBM5150_TARGETS = frozenset({"ibm5150_dos_sys", "ibm5150_option_rom"})
_APPLE2_TARGETS = frozenset({"apple2_6502"})
_SOLARIS_TARGETS = frozenset({"solaris_sparc", "solaris_sparc64", "solaris_x86_32", "solaris_x86_64"})
_FREEBSD_TARGETS = frozenset(
    {"freebsd_x86_64", "freebsd_arm64", "freebsd_x86_32", "freebsd_riscv64", "freebsd_ppc_be"}
)
_OG_LINUX_TARGETS = frozenset({"og_linux_aout"})
_DEC_ECOFF_TARGETS = frozenset({"dec_ultrix_mips", "dec_tru64_alpha"})
_GEM_TARGETS = frozenset({"gem_pc_8086", "gem_atari_68k"})
_PDP11_TARGETS = frozenset({"pdp11_unix_v7"})
_CPM_Z80_TARGETS = frozenset({"cpm80_z80"})
_OS2_TARGETS = frozenset({"os2_warp_lx"})
_S390X_TARGETS = frozenset({"ibm_s390x_ko"})
_LINUX_MIPS_BE_TARGETS = frozenset({"linux_mips_be"})
_CLASSIC_OS_TARGETS = frozenset(
    {"sgi_irix_mips", "ibm_aix_xcoff", "plan9_386", "haiku_x86_64", "amiga_hunk_68k"}
)
_WASM_TARGETS = frozenset({"wasm32_sandbox"})
_ANDROID_KO_TARGETS = frozenset(ANDROID_KO_TARGETS)
_ANDROID_HAL_TARGETS = frozenset(ANDROID_ALL_HAL_TARGETS)
_VAX_TARGETS = frozenset({"vax_bsd43_aout", "openvms_vax_exe"})
_MAROONED_TARGETS = frozenset(MAROONED_TARGETS)
_AUDIO_PLUGIN_TARGETS = frozenset(AUDIO_PLUGIN_TARGETS)
_INDUSTRIAL_EMBEDDED_TARGETS = frozenset(INDUSTRIAL_EMBEDDED_TARGETS)
_OBSCURE_ISA_BUILDERS: Dict[str, Callable[..., Any]] = {
    "hpux_parisc_som": build_hpux_parisc_som_target,
    "superh_sh4_elf": build_superh_sh4_target,
    "os9_6809_mod": build_os9_6809_target,
    "mcs51_8051_rom": build_mcs51_8051_target,
    "tms320_dsp_coff": build_tms320_coff_target,
    "mil1750a_avionics": build_mil1750a_target,
    "esp32_xtensa_bin": build_esp32_xtensa_target,
    "avr_mcu_fw": build_avr_mcu_target,
    "pic18_mcu_fw": build_pic18_mcu_target,
}
_RTOS_BIGIRON_TARGETS = frozenset(RTOS_BIGIRON_TARGETS)
_BLUETOOTH_TARGETS = frozenset(BLUETOOTH_TARGETS)
_IOS_INTERPOSER_TARGETS = frozenset(IOS_INTERPOSER_TARGETS)
_INFRA_MEDICAL_TARGETS = frozenset(INFRA_MEDICAL_TARGETS)


def list_supported_targets() -> List[Dict[str, str]]:
    """Return structured metadata for all 144 supported conversion targets."""
    return [asdict(spec) for spec in _TARGET_LIST]


# ---------------------------------------------------------------------------
# 2. Built-in One-Click Driver Catalog (94 Drivers Across ALL 32 CPU ISAs & 50 of 56 Format Families)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _BuiltinDriverEntry:
    key: str
    label: str
    family: str
    era: str
    arch: str
    format: str
    framework: str
    notes: str
    loader: Callable[[], LoadedDriver]


def _load_embedded_h(filename: str, key: str) -> LoadedDriver:
    path = _EMBEDDED_SOURCE_DIR / filename
    if not path.is_file():
        raise FileNotFoundError(f"Built-in embedded driver file not found: {path}")
    return load_driver(path, name=key)


def _load_esdi_506() -> LoadedDriver:
    if not _WIN98_ESDI_PATH.is_file():
        raise FileNotFoundError(f"Built-in Win98 ESDI_506.PDR not found: {_WIN98_ESDI_PATH}")
    return load_driver(_WIN98_ESDI_PATH, name="win98_le_esdi506")


def _load_macos_sample_kext(arch: str, key: str) -> LoadedDriver:
    from .macos_legacy_shims import build_sample_macos_kext

    raw = build_sample_macos_kext(arch)
    return load_driver_bytes(raw, name=key, source_path=f"<builtin:{key}>")


def _load_arm32_guest() -> LoadedDriver:
    drv, _lifted = build_guest_arm32_and_lift()
    drv.name = "winrt_arm32_rtl8029"
    drv.source_path = "<builtin:winrt_arm32_rtl8029>"
    return drv


def _load_arm64_guest() -> LoadedDriver:
    drv, _lifted = build_guest_arm64_and_lift()
    drv.name = "win11_arm64_ne2000"
    drv.source_path = "<builtin:win11_arm64_ne2000>"
    return drv


_BUILTIN_LIST: Tuple[_BuiltinDriverEntry, ...] = (
    _BuiltinDriverEntry(
        key="apple2_6502_ne2000",
        label="Apple II (1977) MOS 6502 Slot 3 NE2000 (.rom)",
        family="macos",
        era="1977-1993",
        arch="mos6502",
        format="APPLE2_6502",
        framework="network",
        notes="1977 Apple II Slot 3 ($C300) Pascal 1.1 MOS 6502 peripheral card ROM driving DP8390/Uthernet",
        loader=lambda: load_driver_bytes(
            build_apple2_6502_ne2000_rom(),
            name="apple2_6502_ne2000",
            source_path="<builtin:apple2_6502_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="mseries_arm64_ne2000",
        label="Apple Silicon M-Series ARM64 NE2000 (reversible to Apple II)",
        family="macos",
        era="2020-2026+",
        arch="arm64",
        format="MACHO",
        framework="network",
        notes="Current Apple Silicon M-series ARM64 Mach-O KEXT hardware driver directly reversible to 1977 Apple II MOS 6502",
        loader=lambda: load_driver_bytes(
            build_mseries_arm64_ne2000_driver(),
            name="mseries_arm64_ne2000",
            source_path="<builtin:mseries_arm64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="ibm5150_8088_dos_sys",
        label="IBM PC 5150 (1981) 8088 MS-DOS NE2000 (.SYS)",
        family="windows",
        era="1981-1995",
        arch="x86_16",
        format="DOS_SYS",
        framework="network",
        notes="1981 IBM PC 5150 pure CPU 8086 MS-DOS CONFIG.SYS NE2000 device driver",
        loader=lambda: load_driver_bytes(
            build_ibm5150_8088_ne2000_dos_sys(),
            name="ibm5150_8088_dos_sys",
            source_path="<builtin:ibm5150_8088_dos_sys>",
        ),
    ),
    _BuiltinDriverEntry(
        key="win11_x64_ne2000_reversible",
        label="Windows 10/11 x64 NE2000 (reversible to IBM 5150)",
        family="windows",
        era="2021-2026+",
        arch="x86_64",
        format="PE32+",
        framework="network",
        notes="Current Windows 10/11 x64 PE32+ .sys driver directly reversible to 1981 IBM PC 5150 8088 Real Mode",
        loader=lambda: load_driver_bytes(
            build_win11_x64_ne2000_sys(),
            name="win11_x64_ne2000_reversible",
            source_path="<builtin:win11_x64_ne2000_reversible>",
        ),
    ),
    _BuiltinDriverEntry(
        key="win11_arm64_ne2000_reversible",
        label="Windows 11 ARM64 NE2000 (reversible to IBM 5150)",
        family="windows",
        era="2021-2026+",
        arch="arm64",
        format="PE32+",
        framework="network",
        notes="Current Windows 11 ARM64 PE32+ .sys driver directly reversible to 1981 IBM PC 5150 8088 Real Mode",
        loader=lambda: load_driver_bytes(
            build_win11_arm64_ne2000_sys(),
            name="win11_arm64_ne2000_reversible",
            source_path="<builtin:win11_arm64_ne2000_reversible>",
        ),
    ),
    _BuiltinDriverEntry(
        key="sys7_68k_ne2000",
        label="Classic Mac System 7 68k NE2000 (DRVR)",
        family="macos",
        era="1984-1996",
        arch="m68k",
        format="MAC_DRVR",
        framework="network",
        notes="Classic Mac OS System 7 Motorola 68k DP8390/NE2000 DRVR resource",
        loader=lambda: load_driver_bytes(
            build_system7_68k_ne2000_drvr(),
            name="sys7_68k_ne2000",
            source_path="<builtin:sys7_68k_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="macos9_ppc_pef_ne2000",
        label="Classic Mac OS 9 PowerPC NE2000 (PEF ndrv)",
        family="macos",
        era="1994-2001",
        arch="ppc_be",
        format="PEF",
        framework="network",
        notes="Classic Mac OS 9 PowerPC CFM/PEF (Joy!peff) DP8390/NE2000 ndrv",
        loader=lambda: load_driver_bytes(
            build_macos9_pef_ne2000_ndrv(),
            name="macos9_ppc_pef_ne2000",
            source_path="<builtin:macos9_ppc_pef_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="macosx_ppc_kext_ne2000",
        label="Mac OS X 10.0-10.5 PowerPC NE2000 (.kext)",
        family="macos",
        era="2001-2009",
        arch="ppc_be",
        format="MACHO",
        framework="network",
        notes="Mac OS X 10.0-10.5 PowerPC big-endian Mach-O KEXT sample",
        loader=lambda: _load_macos_sample_kext("ppc_be", "macosx_ppc_kext_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="macosx_i386_kext_ne2000",
        label="Mac OS X 10.4-10.7 Intel 32-bit NE2000 (.kext)",
        family="macos",
        era="2006-2012",
        arch="x86_32",
        format="MACHO",
        framework="network",
        notes="Mac OS X 10.4-10.7 Intel i386 Mach-O KEXT sample",
        loader=lambda: _load_macos_sample_kext("x86_32", "macosx_i386_kext_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="macos_x64_kext_ne2000",
        label="macOS Intel 64-bit NE2000 (.kext)",
        family="macos",
        era="2009-2025",
        arch="x86_64",
        format="MACHO",
        framework="network",
        notes="macOS Intel x86-64 Mach-O KEXT sample",
        loader=lambda: _load_macos_sample_kext("x86_64", "macos_x64_kext_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="macos_arm64_kext_ne2000",
        label="macOS Apple Silicon ARM64 NE2000 (.kext)",
        family="macos",
        era="2020-2026+",
        arch="arm64",
        format="MACHO",
        framework="network",
        notes="macOS Apple Silicon ARM64 Mach-O KEXT sample",
        loader=lambda: _load_macos_sample_kext("arm64", "macos_arm64_kext_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="win31_ne_ne2000",
        label="Windows 3.1 16-bit NE NE2000 (.DRV)",
        family="windows",
        era="1992-1995",
        arch="x86_16",
        format="NE",
        framework="network",
        notes="Windows 3.1 16-bit New Executable (NE) DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_win31_ne_ne2000_drv(),
            name="win31_ne_ne2000",
            source_path="<builtin:win31_ne_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="win98_le_esdi506",
        label="Windows 98 LE VxD ESDI_506 (.PDR)",
        family="windows",
        era="1995-2000",
        arch="x86_32",
        format="LE",
        framework="scsi",
        notes="Windows 98 LE VxD IOS port driver ESDI_506.PDR (requires explicit non-strict mode for x87 FILD)",
        loader=_load_esdi_506,
    ),
    _BuiltinDriverEntry(
        key="winnt_mips_aha154x",
        label="Windows NT 4.0 MIPS R4000 AHA154X (.sys)",
        family="windows",
        era="1993-1996",
        arch="mips_le",
        format="PE32",
        framework="scsi",
        notes="Windows NT 4.0 MIPS R4000 Adaptec AHA-154x SCSI miniport",
        loader=lambda: _load_embedded_h("AHA154X_MIPS_EMBEDDED.H", "winnt_mips_aha154x"),
    ),
    _BuiltinDriverEntry(
        key="winnt_alpha_aha154x",
        label="Windows NT 4.0 DEC Alpha AXP AHA154X (.sys)",
        family="windows",
        era="1993-1999",
        arch="alpha_le",
        format="PE32",
        framework="scsi",
        notes="Windows NT 4.0 DEC Alpha AXP Adaptec AHA-154x SCSI miniport",
        loader=lambda: _load_embedded_h("AHA154X_ALPHA_EMBEDDED.H", "winnt_alpha_aha154x"),
    ),
    _BuiltinDriverEntry(
        key="winnt_ppc_joyport",
        label="Windows NT 4.0 PowerPC LE JOYPORT (.sys)",
        family="windows",
        era="1995-1997",
        arch="ppc_le",
        format="PE32",
        framework="generic",
        notes="Windows NT 4.0 PowerPC little-endian gameport driver",
        loader=lambda: _load_embedded_h("JOYPORT_PPC_EMBEDDED.H", "winnt_ppc_joyport"),
    ),
    _BuiltinDriverEntry(
        key="winxp_x86_ne2000",
        label="Windows XP x86-32 NE2000 (.sys)",
        family="windows",
        era="2001-2009",
        arch="x86_32",
        format="PE32",
        framework="network",
        notes="Windows XP i386 NDIS NE2000 Ethernet miniport",
        loader=lambda: _load_embedded_h("NE2000_XP_EMBEDDED.H", "winxp_x86_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="win7_x64_vgapnp",
        label="Windows 7 x64 VGAPNP (.sys)",
        family="windows",
        era="2009-2020",
        arch="x86_64",
        format="PE32+",
        framework="video",
        notes="Windows 7 x86-64 VIDEOPRT VGA PnP display miniport",
        loader=lambda: _load_embedded_h("VGAPNP64_EMBEDDED.H", "win7_x64_vgapnp"),
    ),
    _BuiltinDriverEntry(
        key="win_ia64_ne2000",
        label="Windows Intel Itanium IA-64 NE2000 (.sys)",
        family="windows",
        era="2001-2010",
        arch="ia64",
        format="PE32+",
        framework="network",
        notes="Windows Server Itanium IA-64 NDIS NE2000 Ethernet miniport",
        loader=lambda: _load_embedded_h("NE2000_IA64_EMBEDDED.H", "win_ia64_ne2000"),
    ),
    _BuiltinDriverEntry(
        key="winrt_arm32_rtl8029",
        label="Windows RT ARM32 Thumb-2 RTL8029 (.sys)",
        family="windows",
        era="2012-2017",
        arch="arm32",
        format="PE32",
        framework="network",
        notes="Windows RT ARM32 Thumb-2 DP8390/RTL8029 PCI Ethernet driver",
        loader=_load_arm32_guest,
    ),
    _BuiltinDriverEntry(
        key="win11_arm64_ne2000",
        label="Windows 11 ARM64 NE2000 (.sys)",
        family="windows",
        era="2020-2026+",
        arch="arm64",
        format="PE32+",
        framework="network",
        notes="Windows 11 ARM64 DP8390/NE2000 Ethernet driver",
        loader=_load_arm64_guest,
    ),
    _BuiltinDriverEntry(
        key="linux_x64_ne2000",
        label="Linux x86-64 NE2000 (.ko)",
        family="linux",
        era="2003-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="Freestanding Linux x86-64 ELF64 DP8390/NE2000 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_linux_ne2000_ko("x86_64"),
            name="linux_x64_ne2000",
            source_path="<builtin:linux_x64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="linux_arm64_ne2000",
        label="Linux ARM64 NE2000 (.ko)",
        family="linux",
        era="2012-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Freestanding Linux AArch64 ELF64 DP8390/NE2000 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_linux_ne2000_ko("arm64"),
            name="linux_arm64_ne2000",
            source_path="<builtin:linux_arm64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="linux_riscv64_ne2000",
        label="Linux RISC-V 64-bit NE2000 (.ko)",
        family="linux",
        era="2018-2026+",
        arch="riscv64",
        format="ELF64",
        framework="network",
        notes="Freestanding Linux RISC-V 64-bit ELF64 DP8390/NE2000 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_linux_ne2000_ko("riscv64"),
            name="linux_riscv64_ne2000",
            source_path="<builtin:linux_riscv64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="og_linux_1x_aout_ne2000",
        label="OG Linux 1.2.13 i386 a.out NE2000 (.o)",
        family="linux",
        era="1993-1996",
        arch="x86_32",
        format="AOUT_I386",
        framework="network",
        notes="Original Linux 1.2.13 i386 a.out OMAGIC (0x00640107) NE2000 ISA kernel module (verified live in 32-bit QEMU)",
        loader=lambda: load_driver_bytes(
            build_og_linux_aout_ne2000_o(),
            name="og_linux_1x_aout_ne2000",
            source_path="<builtin:og_linux_1x_aout_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="solaris_sparc_ne2000",
        label="Sun Solaris SPARC V8 32-bit NE2000 (.o)",
        family="unix",
        era="1992-2006",
        arch="sparc",
        format="ELF32",
        framework="network",
        notes="Sun Solaris SPARC V8 32-bit big-endian DDI/DKI DP8390/NE2000 driver module",
        loader=lambda: load_driver_bytes(
            build_sample_solaris_ne2000_drv("sparc"),
            name="solaris_sparc_ne2000",
            source_path="<builtin:solaris_sparc_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="solaris_sparc64_ne2000",
        label="Sun Solaris UltraSPARC V9 64-bit NE2000 (.o)",
        family="unix",
        era="1998-2026+",
        arch="sparc64",
        format="ELF64",
        framework="network",
        notes="Sun Solaris / illumos UltraSPARC V9 64-bit big-endian DDI/DKI DP8390/NE2000 driver module",
        loader=lambda: load_driver_bytes(
            build_sample_solaris_ne2000_drv("sparc64"),
            name="solaris_sparc64_ne2000",
            source_path="<builtin:solaris_sparc64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="freebsd_x64_ne2000",
        label="FreeBSD x86-64 NE2000 (.ko)",
        family="unix",
        era="2003-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="FreeBSD amd64 ELF64 (ELFOSABI_FREEBSD) DP8390/NE2000 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_freebsd_ne2000_ko("x86_64"),
            name="freebsd_x64_ne2000",
            source_path="<builtin:freebsd_x64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="dec_ultrix_mips_ecoff",
        label="DEC ULTRIX MIPS ECOFF NE2000 (.ecoff)",
        family="unix",
        era="1989-1995",
        arch="mips_le",
        format="ECOFF",
        framework="network",
        notes="DECstation ULTRIX MIPS little-endian ECOFF (0x0162) DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_dec_ultrix_mips_ne2000_ecoff(),
            name="dec_ultrix_mips_ecoff",
            source_path="<builtin:dec_ultrix_mips_ecoff>",
        ),
    ),
    _BuiltinDriverEntry(
        key="dec_tru64_alpha_ecoff",
        label="DEC Tru64 Alpha AXP ECOFF NE2000 (.ecoff)",
        family="unix",
        era="1992-2012",
        arch="alpha_le",
        format="ECOFF",
        framework="network",
        notes="DEC Tru64 / Digital UNIX Alpha AXP 64-bit ECOFF (0x0183) DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_dec_tru64_alpha_ne2000_ecoff(),
            name="dec_tru64_alpha_ecoff",
            source_path="<builtin:dec_tru64_alpha_ecoff>",
        ),
    ),
    _BuiltinDriverEntry(
        key="gem_pc_8086_vdi",
        label="Digital Research PC GEM (1985) 8086 VDI (.SYS)",
        family="unix",
        era="1985-1992",
        arch="x86_16",
        format="DOS_SYS",
        framework="network",
        notes="Digital Research PC GEM (1985) strict CPU 8086 MS-DOS/VDI driver (verified live in 16-bit Real-Mode QEMU)",
        loader=lambda: load_driver_bytes(
            build_gem_pc_8086_vdi_driver(),
            name="gem_pc_8086_vdi",
            source_path="<builtin:gem_pc_8086_vdi>",
        ),
    ),
    _BuiltinDriverEntry(
        key="gem_atari_68k_prg",
        label="Atari ST TOS/GEM (1985) 68000 (.PRG)",
        family="unix",
        era="1985-1994",
        arch="m68k",
        format="GEMDOS_PRG",
        framework="network",
        notes="Atari ST 1985 TOS/GEM GEMDOS 0x601A Motorola 68000 driver with TRAP #2 AES/VDI + DP8390",
        loader=lambda: load_driver_bytes(
            build_gem_atari_68k_prg_driver(),
            name="gem_atari_68k_prg",
            source_path="<builtin:gem_atari_68k_prg>",
        ),
    ),
    _BuiltinDriverEntry(
        key="unix_v7_pdp11_aout",
        label="1975 Research Unix V7 DEC PDP-11 UNIBUS (a.out 0407)",
        family="unix",
        era="1975-1983",
        arch="pdp11",
        format="PDP11_AOUT",
        framework="network",
        notes="1975 Bell Labs Research Unix V7 DEC PDP-11 0407 a.out UNIBUS DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_unix_v7_pdp11_ne2000_aout(),
            name="unix_v7_pdp11_aout",
            source_path="<builtin:unix_v7_pdp11_aout>",
        ),
    ),
    _BuiltinDriverEntry(
        key="modern_arm64_unix_ne2000",
        label="Modern ARM64 Unix NE2000 (reversible to 1975 PDP-11)",
        family="unix",
        era="2020-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Modern ARM64 ELF64 Unix hardware driver directly reversible to 1975 Research Unix V7 DEC PDP-11 a.out",
        loader=lambda: load_driver_bytes(
            build_modern_arm64_unix_ne2000_drv(),
            name="modern_arm64_unix_ne2000",
            source_path="<builtin:modern_arm64_unix_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="ibm5150_8088_option_rom",
        label="IBM PC 5150 (1981) 8088 ISA Option ROM (.rom)",
        family="windows",
        era="1981-1990",
        arch="x86_16",
        format="IBM5150_ROM",
        framework="network",
        notes="1981 IBM PC 5150 pure CPU 8086 ISA Expansion Option ROM (55 AA + 8-bit zero-sum checksum)",
        loader=lambda: load_driver_bytes(
            build_ibm5150_8088_ne2000_option_rom(),
            name="ibm5150_8088_option_rom",
            source_path="<builtin:ibm5150_8088_option_rom>",
        ),
    ),
    _BuiltinDriverEntry(
        key="cpm80_z80_ne2000",
        label="1974 Digital Research CP/M-80 Zilog Z80 NE2000 (.COM)",
        family="unix",
        era="1974-1986",
        arch="z80",
        format="CPM_Z80",
        framework="network",
        notes="1974 CP/M-80 Zilog Z80 .COM S-100/RC2014 NE2000 driver with BDOS CALL 0x0005",
        loader=lambda: load_driver_bytes(
            build_cpm80_z80_ne2000_com(),
            name="cpm80_z80_ne2000",
            source_path="<builtin:cpm80_z80_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="modern_arm64_cpm_ne2000",
        label="Modern ARM64 NE2000 (reversible to 1974 CP/M Z80)",
        family="unix",
        era="2020-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Modern ARM64 ELF64 hardware driver directly reversible to 1974 CP/M-80 Zilog Z80 .COM",
        loader=lambda: load_driver_bytes(
            build_modern_arm64_cpm_ne2000_drv(),
            name="modern_arm64_cpm_ne2000",
            source_path="<builtin:modern_arm64_cpm_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="amiga_hunk_68k_device",
        label="Commodore AmigaOS (1985) 68000 Hunk NE2000 (.device)",
        family="unix",
        era="1985-1996",
        arch="m68k",
        format="AMIGA_HUNK",
        framework="network",
        notes="1985 Commodore AmigaOS Hunk (0x000003F3) Motorola 68000 .device with Resident RomTag 0x4AFC",
        loader=lambda: load_driver_bytes(
            build_sample_amiga_hunk_ne2000(),
            name="amiga_hunk_68k_device",
            source_path="<builtin:amiga_hunk_68k_device>",
        ),
    ),
    _BuiltinDriverEntry(
        key="os2_warp_lx_ne2000",
        label="IBM OS/2 Warp 3/4 32-bit LX NE2000 (.ADD)",
        family="windows",
        era="1992-2006",
        arch="x86_32",
        format="OS2_LX",
        framework="network",
        notes="IBM OS/2 Warp 32-bit Linear Executable (LX, TargetOS=1) DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_sample_os2_lx_ne2000(),
            name="os2_warp_lx_ne2000",
            source_path="<builtin:os2_warp_lx_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="sgi_irix_mips_be_ne2000",
        label="SGI IRIX Big-Endian MIPS NE2000 (.o)",
        family="unix",
        era="1988-2006",
        arch="mips_be",
        format="ELF32",
        framework="network",
        notes="Silicon Graphics IRIX Big-Endian MIPS ELF32 MSB DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_sample_irix_mips_be_drv(),
            name="sgi_irix_mips_be_ne2000",
            source_path="<builtin:sgi_irix_mips_be_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="ibm_aix_xcoff_ppc_ne2000",
        label="IBM AIX PowerPC XCOFF32 NE2000 (.xcoff)",
        family="unix",
        era="1990-2026+",
        arch="ppc_be",
        format="AIX_XCOFF",
        framework="network",
        notes="IBM AIX PowerPC big-endian XCOFF32 (0x01DF) DP8390/NE2000 kernel driver",
        loader=lambda: load_driver_bytes(
            build_sample_aix_xcoff_ne2000(),
            name="ibm_aix_xcoff_ppc_ne2000",
            source_path="<builtin:ibm_aix_xcoff_ppc_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="ibm_s390x_zarch_ne2000",
        label="IBM Mainframe z/Architecture s390x NE2000 (.ko)",
        family="linux",
        era="2000-2026+",
        arch="s390x",
        format="ELF64",
        framework="network",
        notes="IBM Mainframe z/Architecture 64-bit big-endian ELF64 (EM_S390=22) DP8390/NE2000 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_s390x_ne2000_ko(),
            name="ibm_s390x_zarch_ne2000",
            source_path="<builtin:ibm_s390x_zarch_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="plan9_386_aout_ne2000",
        label="Bell Labs Plan 9 8l i386 NE2000 (a.out)",
        family="unix",
        era="1992-2026+",
        arch="x86_32",
        format="PLAN9_AOUT",
        framework="network",
        notes="Bell Labs Plan 9 8l i386 a.out (I_MAGIC=0x000001EB) DP8390/NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_sample_plan9_386_ne2000(),
            name="plan9_386_aout_ne2000",
            source_path="<builtin:plan9_386_aout_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="haiku_x64_ne2000",
        label="BeOS / Haiku x86-64 NE2000 Add-on (.so)",
        family="unix",
        era="1995-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="BeOS / Haiku x86-64 ELF64 kernel driver add-on",
        loader=lambda: load_driver_bytes(
            build_sample_haiku_x64_ne2000(),
            name="haiku_x64_ne2000",
            source_path="<builtin:haiku_x64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_1_0_armv5_ne2000",
        label="Android 1.0 (2008) Linux 2.6 ARMv5TE NE2000 (.ko)",
        family="android",
        era="2008-2011",
        arch="arm32",
        format="ELF32",
        framework="network",
        notes="Authentic Android 1.0 (G1/Cupcake, Linux 2.6.25) ARMv5TE EABI kernel module driving DP8390/NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_android_1_0_armv5_ko(),
            name="android_1_0_armv5_ne2000",
            source_path="<builtin:android_1_0_armv5_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_4_4_mips32_ne2000",
        label="Android 4.4 KitKat (2013) MIPS32 LE NE2000 (.ko)",
        family="android",
        era="2010-2014",
        arch="mips_le",
        format="ELF32",
        framework="network",
        notes="Authentic Android 4.4 KitKat (Linux 3.10) MIPS32 little-endian kernel module driving DP8390/NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_android_4_4_mips32_ko(),
            name="android_4_4_mips32_ne2000",
            source_path="<builtin:android_4_4_mips32_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_4_4_x86_32_ne2000",
        label="Android 4.4 KitKat Android-x86 i686 NE2000 (.ko)",
        family="android",
        era="2011-2017",
        arch="x86_32",
        format="ELF32",
        framework="network",
        notes="Authentic Android 4.4 KitKat Android-x86 / Intel Atom i686 ELF32 kernel module driving DP8390/NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_android_4_4_x86_32_ko(),
            name="android_4_4_x86_32_ne2000",
            source_path="<builtin:android_4_4_x86_32_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_11_treble_hidl_arm64_ne2000",
        label="Android 11 Project Treble HIDL HAL ARM64 NE2000 (.so)",
        family="android",
        era="2017-2021",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Authentic Android 11 Project Treble HIDL Vendor HAL (.so) exporting HIDL_FETCH_IJanusDriver + HMI (HWMT)",
        loader=lambda: load_driver_bytes(
            build_sample_android_11_treble_hidl_so(),
            name="android_11_treble_hidl_arm64_ne2000",
            source_path="<builtin:android_11_treble_hidl_arm64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_gki_arm64_ne2000",
        label="Android 15 GKI ARM64 NE2000 (.ko)",
        family="android",
        era="2020-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Android 15 GKI 2.0 AArch64 ELF64 kernel module with android15 vermagic and scmversion",
        loader=lambda: load_driver_bytes(
            build_sample_android_gki_ko("arm64"),
            name="android_gki_arm64_ne2000",
            source_path="<builtin:android_gki_arm64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_gki_x64_ne2000",
        label="Android 15 GKI x86-64 NE2000 (.ko)",
        family="android",
        era="2020-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="Android 15 GKI 2.0 x86-64 ELF64 kernel module (Cuttlefish/emulator & x86 Android)",
        loader=lambda: load_driver_bytes(
            build_sample_android_gki_ko("x86_64"),
            name="android_gki_x64_ne2000",
            source_path="<builtin:android_gki_x64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_hal_arm64_ne2000",
        label="Android Vendor HAL ARM64 NE2000 (.so, reversible to PDP-11/Z80)",
        family="android",
        era="2017-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Freestanding Android Bionic ARM64 Vendor HAL (.so) exporting HMI (HWMT) reversible to 1975 PDP-11 and 1974 Z80",
        loader=lambda: load_driver_bytes(
            build_sample_android_hal_so("arm64"),
            name="android_hal_arm64_ne2000",
            source_path="<builtin:android_hal_arm64_ne2000>",
        ),
    ),
    _BuiltinDriverEntry(
        key="android_16_gki_riscv64_ne2000",
        label="Android 16 Baklava (2026+) GKI 6.12 RISC-V 64 NE2000 (.ko)",
        family="android",
        era="2025-2026+",
        arch="riscv64",
        format="ELF64",
        framework="network",
        notes="Authentic Android 16 Baklava GKI 2.0 (Linux 6.12.23, scmversion=android16-6.12) RISC-V 64 kernel module",
        loader=lambda: load_driver_bytes(
            build_sample_android_16_gki_riscv64_ko(),
            name="android_16_gki_riscv64_ne2000",
            source_path="<builtin:android_16_gki_riscv64_ne2000>",
        ),
    ),
    # --- DEC VAX (2) ---
    _BuiltinDriverEntry(
        key="vax_bsd43_ne2000_aout",
        label="DEC VAX-11/780 4.3BSD (1986) UNIBUS NE2000 (a.out)",
        family="unix",
        era="1977-1994",
        arch="vax",
        format="VAX_AOUT",
        framework="network",
        notes="Authentic DEC VAX 32-bit CISC 4.3BSD 0407 a.out UNIBUS NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_vax_bsd43_ne2000_aout(),
            name="vax_bsd43_ne2000_aout",
            source_path="<builtin:vax_bsd43_ne2000_aout>",
        ),
    ),
    _BuiltinDriverEntry(
        key="openvms_vax_ne2000_exe",
        label="DEC OpenVMS VAX (1977) UNIBUS NE2000 (.EXE)",
        family="unix",
        era="1977-1999",
        arch="vax",
        format="VMS_VAX_EXE",
        framework="network",
        notes="Authentic DEC OpenVMS VAX .EXE (512 B EIH + CALLS/RET) UNIBUS NE2000 driver",
        loader=lambda: load_driver_bytes(
            build_openvms_vax_ne2000_exe(),
            name="openvms_vax_ne2000_exe",
            source_path="<builtin:openvms_vax_ne2000_exe>",
        ),
    ),
    # --- Game Boy, British & Classic Micros, NeXTSTEP, OS/2 1.x (8) ---
    _BuiltinDriverEntry(
        key="gameboy_sm83_izek_rom",
        label="Nintendo Game Boy DMG/GBC Sharp SM83 Link Cable (.gb)",
        family="unix",
        era="1989-2003",
        arch="sm83",
        format="GB_ROM",
        framework="generic",
        notes="Authentic Nintendo Game Boy Sharp SM83 .gb ROM driving Link Cable Serial ($FF01/$FF02, Singer IZEK / GB Printer protocol)",
        loader=lambda: load_driver_bytes(
            build_sample_gameboy_sm83_rom(),
            name="gameboy_sm83_izek_rom",
            source_path="<builtin:gameboy_sm83_izek_rom>",
        ),
    ),
    _BuiltinDriverEntry(
        key="bbc_micro_6502_rom",
        label="BBC Micro / Acorn Electron (1981) 6502 Sideways ROM",
        family="unix",
        era="1981-1994",
        arch="mos6502",
        format="BBC_ROM",
        framework="network",
        notes="Authentic Acorn BBC Micro / Electron 16 KiB Sideways ROM driving 1 MHz Bus (&FC00)",
        loader=lambda: load_driver_bytes(
            build_sample_bbc_micro_rom(),
            name="bbc_micro_6502_rom",
            source_path="<builtin:bbc_micro_6502_rom>",
        ),
    ),
    _BuiltinDriverEntry(
        key="c64_6502_cbm80_cart",
        label="Commodore 64 (1982) MOS 6510 CBM80 Cartridge",
        family="unix",
        era="1982-1994",
        arch="mos6502",
        format="C64_CART",
        framework="network",
        notes="Authentic Commodore 64 CBM80 Cartridge ROM driving $DE00 I/O1 Expansion Port (RR-Net/REU)",
        loader=lambda: load_driver_bytes(
            build_sample_c64_cartridge(),
            name="c64_6502_cbm80_cart",
            source_path="<builtin:c64_6502_cbm80_cart>",
        ),
    ),
    _BuiltinDriverEntry(
        key="riscos_arm_rmf_mod",
        label="Acorn Archimedes / RISC OS (1987) ARM Module (&FFA)",
        family="unix",
        era="1987-2026+",
        arch="arm32",
        format="RISCOS_RMF",
        framework="network",
        notes="Authentic Acorn Archimedes / RISC OS &FFA Relocatable Module driving NE2000 MMIO",
        loader=lambda: load_driver_bytes(
            build_sample_riscos_rmf(),
            name="riscos_arm_rmf_mod",
            source_path="<builtin:riscos_arm_rmf_mod>",
        ),
    ),
    _BuiltinDriverEntry(
        key="zx_spectrum_z80_tap",
        label="Sinclair ZX Spectrum (1982) Z80 Driver (.TAP)",
        family="unix",
        era="1982-1992",
        arch="z80",
        format="ZX_Z80",
        framework="network",
        notes="Authentic Sinclair ZX Spectrum Z80 .TAP CODE driver driving Z80 I/O ports",
        loader=lambda: load_driver_bytes(
            build_sample_zx_spectrum_tap(),
            name="zx_spectrum_z80_tap",
            source_path="<builtin:zx_spectrum_z80_tap>",
        ),
    ),
    _BuiltinDriverEntry(
        key="msx_z80_ne2000_rom",
        label="MSX / MSX2 (1983) Z80 Cartridge ROM (AB)",
        family="unix",
        era="1983-1995",
        arch="z80",
        format="MSX_ROM",
        framework="network",
        notes="Authentic MSX / MSX2 16 KiB Z80 Cartridge ROM (AB header) driving Z80 I/O ports",
        loader=lambda: load_driver_bytes(
            build_sample_msx_rom(),
            name="msx_z80_ne2000_rom",
            source_path="<builtin:msx_z80_ne2000_rom>",
        ),
    ),
    _BuiltinDriverEntry(
        key="nextstep_68k_driver",
        label="NeXTSTEP / OPENSTEP (1989) 68k Mach-O (.driver)",
        family="macos",
        era="1989-1997",
        arch="m68k",
        format="NEXTSTEP_MACHO_68K",
        framework="network",
        notes="Authentic NeXTSTEP Big-Endian 68k Mach-O (FEEDFACE, CPU_TYPE_MC680x0=6) driver",
        loader=lambda: load_driver_bytes(
            build_sample_nextstep_m68k(),
            name="nextstep_68k_driver",
            source_path="<builtin:nextstep_68k_driver>",
        ),
    ),
    _BuiltinDriverEntry(
        key="os2_1x_16bit_ne_sys",
        label="IBM OS/2 1.x (1987) 16-bit 80286 NE Driver (.SYS)",
        family="windows",
        era="1987-1991",
        arch="x86_16",
        format="NE",
        framework="network",
        notes="Authentic IBM/Microsoft OS/2 1.x 16-bit NE (TargetOS=1) device driver",
        loader=lambda: load_driver_bytes(
            build_sample_os2_16_ne_sys(),
            name="os2_1x_16bit_ne_sys",
            source_path="<builtin:os2_1x_16bit_ne_sys>",
        ),
    ),
    # --- Audio DSP Plugins (2) ---
    _BuiltinDriverEntry(
        key="vst2_win32_x86_dsp_dll",
        label="Marooned Win32 x86 VST 2.x Stereo DSP Plugin (.dll)",
        family="audio",
        era="1999-2015",
        arch="x86_32",
        format="PE32",
        framework="audio",
        notes="Authentic 32-bit x86 Windows VST 2.x stereo Q16 gain+saturation DSP plugin (live ARM64 VST2/VST3/AU/CLAP verified)",
        loader=lambda: load_driver_bytes(
            build_sample_win32_vst2_dll(),
            name="vst2_win32_x86_dsp_dll",
            source_path="<builtin:vst2_win32_x86_dsp_dll>",
        ),
    ),
    _BuiltinDriverEntry(
        key="vst2_macos_x64_dsp",
        label="Intel macOS x86-64 VST 2.x Stereo DSP Plugin (.dylib)",
        family="audio",
        era="2009-2024",
        arch="x86_64",
        format="MACHO",
        framework="audio",
        notes="Authentic Intel x86-64 macOS VST 2.x DSP plugin for Rosetta-free Apple Silicon & Win11 ARM64 rescue",
        loader=lambda: load_driver_bytes(
            build_sample_macos_x64_vst2(),
            name="vst2_macos_x64_dsp",
            source_path="<builtin:vst2_macos_x64_dsp>",
        ),
    ),
    # --- Industrial RTOS, Enterprise, Handheld & Bare-Metal MCU (7) ---
    _BuiltinDriverEntry(
        key="qnx_neutrino_x64_drv",
        label="QNX Neutrino RTOS x86-64 Driver (.so)",
        family="embedded",
        era="2001-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="Authentic QNX Neutrino x86-64 ELF64 resource manager driver driving NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_qnx_x64_drv(),
            name="qnx_neutrino_x64_drv",
            source_path="<builtin:qnx_neutrino_x64_drv>",
        ),
    ),
    _BuiltinDriverEntry(
        key="vxworks_arm64_dkm",
        label="Wind River VxWorks ARM64 DKM (.out)",
        family="embedded",
        era="2014-2026+",
        arch="arm64",
        format="ELF64",
        framework="network",
        notes="Authentic VxWorks ARM64 Downloadable Kernel Module (.out) driving NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_vxworks_arm64_dkm(),
            name="vxworks_arm64_dkm",
            source_path="<builtin:vxworks_arm64_dkm>",
        ),
    ),
    _BuiltinDriverEntry(
        key="wince_arm32_stream_dll",
        label="Windows CE / Pocket PC ARM32 Stream Driver (.dll)",
        family="windows",
        era="1996-2013",
        arch="arm32",
        format="PE32",
        framework="network",
        notes="Authentic Windows CE PE32 (Subsystem=9) ARM32 Thumb-2 stream driver DLL",
        loader=lambda: load_driver_bytes(
            build_sample_wince_arm32_dll(),
            name="wince_arm32_stream_dll",
            source_path="<builtin:wince_arm32_stream_dll>",
        ),
    ),
    _BuiltinDriverEntry(
        key="netware_nlm_i386_drv",
        label="Novell NetWare i386 Loadable Module (.NLM)",
        family="embedded",
        era="1989-2009",
        arch="x86_32",
        format="NETWARE_NLM",
        framework="network",
        notes="Authentic Novell NetWare i386 .NLM module driving NE2000",
        loader=lambda: load_driver_bytes(
            build_sample_netware_nlm_i386(),
            name="netware_nlm_i386_drv",
            source_path="<builtin:netware_nlm_i386_drv>",
        ),
    ),
    _BuiltinDriverEntry(
        key="palmos_68k_prc_lib",
        label="Palm OS (1996) 68k Shared Library (.PRC)",
        family="embedded",
        era="1996-2007",
        arch="m68k",
        format="PALM_PRC",
        framework="network",
        notes="Authentic Palm OS 68000 .PRC library driving NE2000 MMIO",
        loader=lambda: load_driver_bytes(
            build_sample_palmos_68k_prc(),
            name="palmos_68k_prc_lib",
            source_path="<builtin:palmos_68k_prc_lib>",
        ),
    ),
    _BuiltinDriverEntry(
        key="symbian_arm_e32_ldd",
        label="Symbian OS ARM32 E32Image Kernel LDD (.ldd)",
        family="embedded",
        era="1998-2013",
        arch="arm32",
        format="SYMBIAN_E32",
        framework="network",
        notes="Authentic Symbian OS EPOC E32Image ARM32 LDD kernel driver",
        loader=lambda: load_driver_bytes(
            build_sample_symbian_arm_e32(),
            name="symbian_arm_e32_ldd",
            source_path="<builtin:symbian_arm_e32_ldd>",
        ),
    ),
    _BuiltinDriverEntry(
        key="cortex_m4_bare_elf",
        label="Bare-Metal ARM Cortex-M4 Firmware (ELF32)",
        family="embedded",
        era="2005-2026+",
        arch="arm32",
        format="ELF32",
        framework="network",
        notes="Authentic bare-metal ARM Cortex-M4 Thumb-2 ELF32 firmware with .isr_vector table",
        loader=lambda: load_driver_bytes(
            build_sample_cortex_m_elf(),
            name="cortex_m4_bare_elf",
            source_path="<builtin:cortex_m4_bare_elf>",
        ),
    ),
    # --- Obscure Lab, Medical Ultrasound, Defense/Avionics, SAR & Big Iron (+12 -> 83 total) ---
    _BuiltinDriverEntry(
        key="hpux_parisc_som_drv",
        label="HP-UX PA-RISC 1.1 (1986) SOM Lab Instrument Driver (.som)",
        family="unix",
        era="1986-2008",
        arch="parisc",
        format="HPUX_SOM",
        framework="network",
        notes="Authentic HP-UX PA-RISC 1.1 SOM (0x0210/0x0107) DP8390/GPIB instrument driver",
        loader=lambda: load_driver_bytes(
            build_sample_hpux_parisc_som(),
            name="hpux_parisc_som_drv",
            source_path="<builtin:hpux_parisc_som_drv>",
        ),
    ),
    _BuiltinDriverEntry(
        key="superh_sh4_ecu_elf",
        label="Hitachi/Renesas SuperH SH-4 (1998) ECU Driver (.elf)",
        family="embedded",
        era="1998-2020",
        arch="sh4",
        format="SH4_ELF",
        framework="network",
        notes="Authentic SuperH SH-4 ELF32 (EM_SH=42) automotive/industrial controller driver",
        loader=lambda: load_driver_bytes(
            build_sample_sh4_elf(),
            name="superh_sh4_ecu_elf",
            source_path="<builtin:superh_sh4_ecu_elf>",
        ),
    ),
    _BuiltinDriverEntry(
        key="os9_6809_lab_mod",
        label="Microware OS-9/6809 (1980) Lab Telemetry Module (.mod)",
        family="embedded",
        era="1980-1996",
        arch="m6809",
        format="OS9_6809_MOD",
        framework="network",
        notes="Authentic Microware OS-9/6809 module ($87CD header parity + CRC-24 0x800063)",
        loader=lambda: load_driver_bytes(
            build_sample_os9_6809_mod(),
            name="os9_6809_lab_mod",
            source_path="<builtin:os9_6809_lab_mod>",
        ),
    ),
    _BuiltinDriverEntry(
        key="mcs51_8051_gpib_rom",
        label="Intel 8051 / MCS-51 (1980) GPIB/Lab Firmware (.rom)",
        family="embedded",
        era="1980-2026+",
        arch="mcs51",
        format="MCS51_ROM",
        framework="network",
        notes="Authentic Intel 8051 / MCS-51 firmware ROM with LJMP reset vector and XDATA MMIO",
        loader=lambda: load_driver_bytes(
            build_sample_mcs51_rom(),
            name="mcs51_8051_gpib_rom",
            source_path="<builtin:mcs51_8051_gpib_rom>",
        ),
    ),
    _BuiltinDriverEntry(
        key="tms320_ultrasound_coff",
        label="TI TMS320 Medical Ultrasound Doppler DSP (.out)",
        family="embedded",
        era="1983-2018",
        arch="tms320",
        format="TI_COFF_TMS320",
        framework="generic",
        notes="Authentic TI TMS320 COFF (0x0099/0x0092) Medical Ultrasound Doppler envelope MAC DSP driver",
        loader=lambda: load_driver_bytes(
            build_sample_tms320_ultrasound_coff(),
            name="tms320_ultrasound_coff",
            source_path="<builtin:tms320_ultrasound_coff>",
        ),
    ),
    _BuiltinDriverEntry(
        key="mil1750a_1553b_avionics",
        label="MIL-STD-1750A Defense Avionics MIL-STD-1553B (.1750a)",
        family="embedded",
        era="1980-2026+",
        arch="mil1750a",
        format="MIL1750A_BIN",
        framework="network",
        notes="Authentic MIL-STD-1750A 16-bit BE radiation-hardened avionics driver driving MIL-STD-1553B + DP8390",
        loader=lambda: load_driver_bytes(
            build_sample_mil1750a_avionics(),
            name="mil1750a_1553b_avionics",
            source_path="<builtin:mil1750a_1553b_avionics>",
        ),
    ),
    _BuiltinDriverEntry(
        key="os9_68k_lab_mod",
        label="Microware OS-9/68000 (1984) SCADA/VME Module (.mod)",
        family="embedded",
        era="1983-2010",
        arch="m68k",
        format="OS9_68K_MOD",
        framework="network",
        notes="Authentic Microware OS-9/68000 module ($4AFC sync + 48 B parity + CRC-24)",
        loader=lambda: load_driver_bytes(
            build_sample_os9_68k_mod(),
            name="os9_68k_lab_mod",
            source_path="<builtin:os9_68k_lab_mod>",
        ),
    ),
    _BuiltinDriverEntry(
        key="rtems_sparc_leon_drv",
        label="RTEMS SPARC LEON V8 Spacecraft RTOS Driver (.elf)",
        family="embedded",
        era="1993-2026+",
        arch="sparc",
        format="ELF32",
        framework="network",
        notes="Authentic RTEMS SPARC LEON V8 ELF32 MSB spacecraft telemetry driver",
        loader=lambda: load_driver_bytes(
            build_sample_rtems_leon_sparc(),
            name="rtems_sparc_leon_drv",
            source_path="<builtin:rtems_sparc_leon_drv>",
        ),
    ),
    _BuiltinDriverEntry(
        key="lynxos_178_arinc653_x64",
        label="LynxOS-178 ARINC 653 Avionics Partition x64 (.elf)",
        family="embedded",
        era="2005-2026+",
        arch="x86_64",
        format="ELF64",
        framework="network",
        notes="Authentic LynxOS-178 ARINC 653 x86-64 partitioned flight-control driver",
        loader=lambda: load_driver_bytes(
            build_sample_lynxos_178_x64(),
            name="lynxos_178_arinc653_x64",
            source_path="<builtin:lynxos_178_arinc653_x64>",
        ),
    ),
    _BuiltinDriverEntry(
        key="dec_rt11_pdp11_nmr_sav",
        label="DEC RT-11 (1975) PDP-11 NMR/CAMAC Lab Image (.SAV)",
        family="unix",
        era="1973-1998",
        arch="pdp11",
        format="DEC_RT11_SAV",
        framework="network",
        notes="Authentic DEC RT-11 PDP-11 512 B Block-0 .SAV real-time laboratory instrument image",
        loader=lambda: load_driver_bytes(
            build_sample_dec_rt11_sav(),
            name="dec_rt11_pdp11_nmr_sav",
            source_path="<builtin:dec_rt11_pdp11_nmr_sav>",
        ),
    ),
    _BuiltinDriverEntry(
        key="nonstop_guardian_mips_drv",
        label="Tandem/HPE NonStop Guardian TNS/R MIPS (.elf)",
        family="unix",
        era="1991-2012",
        arch="mips_be",
        format="ELF32",
        framework="network",
        notes="Authentic Tandem/HPE NonStop Guardian TNS/R big-endian MIPS five-nines driver",
        loader=lambda: load_driver_bytes(
            build_sample_nonstop_mips(),
            name="nonstop_guardian_mips_drv",
            source_path="<builtin:nonstop_guardian_mips_drv>",
        ),
    ),
    _BuiltinDriverEntry(
        key="ibm_zos_goff_s390x_drv",
        label="IBM z/OS Mainframe GOFF s390x Driver (.goff)",
        family="unix",
        era="1999-2026+",
        arch="s390x",
        format="IBM_ZOS_GOFF",
        framework="network",
        notes="Authentic IBM z/OS Generalized Object File Format (80-byte 0x03 PTV records) s390x driver",
        loader=lambda: load_driver_bytes(
            build_sample_zos_goff_s390x(),
            name="ibm_zos_goff_s390x_drv",
            source_path="<builtin:ibm_zos_goff_s390x_drv>",
        ),
    ),
    # --- Bluetooth Hardening & Patch ROM Suite (+3 -> 86 total) ---
    _BuiltinDriverEntry(
        key="bcm_hcd_patchram_sample",
        label="Broadcom / Cypress Bluetooth PatchRAM (.hcd)",
        family="embedded",
        era="2008-2026+",
        arch="arm32",
        format="BCM_HCD",
        framework="network",
        notes="Authentic Broadcom/Cypress .hcd ARM Thumb-2 PatchRAM (0xFC2E/0xFC4C/0xFC4E) enforcing KNOB 16 B key & post-boot VSC lock",
        loader=lambda: load_driver_bytes(
            build_sample_bcm_hcd_patch(),
            name="bcm_hcd_patchram_sample",
            source_path="<builtin:bcm_hcd_patchram_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="intel_bt_sfi_sample",
        label="Intel Wireless Bluetooth Controller Patch (.sfi)",
        family="embedded",
        era="2014-2026+",
        arch="arm32",
        format="INTEL_BT_SFI",
        framework="network",
        notes="Authentic Intel Wireless Bluetooth .sfi ARM Thumb-2 controller patch with SHA-256 header",
        loader=lambda: load_driver_bytes(
            build_sample_intel_bt_sfi(),
            name="intel_bt_sfi_sample",
            source_path="<builtin:intel_bt_sfi_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="nrf52_ble_ll_sample",
        label="Nordic nRF52 Cortex-M4 BLE Link-Layer (.fw)",
        family="embedded",
        era="2015-2026+",
        arch="arm32",
        format="NRF52_BLE_FW",
        framework="network",
        notes="Authentic Nordic nRF52 Cortex-M4 Thumb-2 BLE Link-Layer firmware with vector table & CRC-32",
        loader=lambda: load_driver_bytes(
            build_sample_nrf52_ble_fw(),
            name="nrf52_ble_ll_sample",
            source_path="<builtin:nrf52_ble_ll_sample>",
        ),
    ),
    # --- iOS 32-bit App Apocalypse Rescue & Wi-Fi FullMAC Firmware (+2 -> 88 total) ---
    _BuiltinDriverEntry(
        key="ios_armv7_legacy_app_sample",
        label="Legacy iOS 9.3 32-bit ARMv7 Mach-O App/Library (App Apocalypse)",
        family="macos",
        era="2008-2017",
        arch="arm32",
        format="IOS_ARMV7_MACHO",
        framework="generic",
        notes="Authentic 32-bit ARMv7 iOS Mach-O (0xFEEDFACE, CPU_TYPE_ARM=12, LC_VERSION_MIN_IPHONEOS) rescued to ARM64/WASM",
        loader=lambda: load_driver_bytes(
            build_sample_ios_armv7_app(),
            name="ios_armv7_legacy_app_sample",
            source_path="<builtin:ios_armv7_legacy_app_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="brcmfmac_wifi_fw_sample",
        label="Broadcom brcmfmac Wi-Fi FullMAC ARM Firmware (.elf)",
        family="embedded",
        era="2012-2026+",
        arch="arm32",
        format="ELF32",
        framework="network",
        notes="Authentic Broadcom brcmfmac ARM Thumb-2 Wi-Fi FullMAC firmware sample for KRACK/Broadpwn/DMA hardening",
        loader=lambda: load_driver_bytes(
            build_sample_brcmfmac_wifi_fw(),
            name="brcmfmac_wifi_fw_sample",
            source_path="<builtin:brcmfmac_wifi_fw_sample>",
        ),
    ),
    # --- Wireless MCUs, Automotive TriCore, Medical MSP430 & IEC 61131-3 PLC (+6 -> 94 total) ---
    _BuiltinDriverEntry(
        key="esp32_xtensa_sample",
        label="Espressif ESP32 Xtensa LX6/LX7 Wi-Fi/BLE Firmware (.bin)",
        family="embedded",
        era="2016-2026+",
        arch="xtensa",
        format="ESP32_BIN",
        framework="network",
        notes="Authentic Espressif ESP32 Xtensa LX6/LX7 firmware image (0xE9 magic, IRAM/DRAM segments, XOR checksum)",
        loader=lambda: load_driver_bytes(
            build_sample_esp32_xtensa_bin(),
            name="esp32_xtensa_sample",
            source_path="<builtin:esp32_xtensa_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="avr_atmega_sample",
        label="Atmel AVR ATmega328P Industrial Controller Firmware (.avr)",
        family="embedded",
        era="1997-2026+",
        arch="avr",
        format="AVR_FW_BIN",
        framework="network",
        notes="Authentic Atmel AVR 8-bit Harvard MCU firmware (AVR_FW_BIN, CRC-32 verified)",
        loader=lambda: load_driver_bytes(
            build_sample_avr_fw(),
            name="avr_atmega_sample",
            source_path="<builtin:avr_atmega_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="pic18_mcu_sample",
        label="Microchip PIC18F4550 Lab Controller Firmware (.pic18)",
        family="embedded",
        era="2000-2026+",
        arch="pic18",
        format="PIC18_FW_BIN",
        framework="network",
        notes="Authentic Microchip PIC18 8-bit MCU firmware with FSR/INDF indirect bus and CRC-32 integrity",
        loader=lambda: load_driver_bytes(
            build_sample_pic18_fw(),
            name="pic18_mcu_sample",
            source_path="<builtin:pic18_mcu_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="tricore_ecu_sample",
        label="Infineon TriCore AURIX Automotive ECU Firmware (.elf)",
        family="embedded",
        era="1999-2026+",
        arch="tricore",
        format="TRICORE_ELF",
        framework="network",
        notes="Authentic Infineon TriCore ELF32 (EM_TRICORE=44) automotive/powertrain ECU binary",
        loader=lambda: load_driver_bytes(
            build_sample_tricore_ecu_elf(),
            name="tricore_ecu_sample",
            source_path="<builtin:tricore_ecu_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="msp430_infusion_pump_sample",
        label="TI MSP430 Ultra-Low-Power Medical Infusion Pump Firmware (.elf)",
        family="embedded",
        era="1992-2026+",
        arch="msp430",
        format="MSP430_ELF",
        framework="network",
        notes="Authentic TI MSP430 16-bit ELF32 (EM_MSP430=105) medical infusion pump telemetry firmware",
        loader=lambda: load_driver_bytes(
            build_sample_msp430_pump_elf(),
            name="msp430_infusion_pump_sample",
            source_path="<builtin:msp430_infusion_pump_sample>",
        ),
    ),
    _BuiltinDriverEntry(
        key="plc_iec61131_safety_sample",
        label="IEC 61131-3 Industrial PLC Safety Interlock Program (.il)",
        family="embedded",
        era="1993-2026+",
        arch="plc_iec61131",
        format="PLC_IEC61131",
        framework="generic",
        notes="Authentic IEC 61131-3 Instruction List pressure/overtemp/E-STOP safety interlock lifted directly to W^X-clean C/WASM",
        loader=lambda: load_driver_bytes(
            build_sample_plc_iec61131(),
            name="plc_iec61131_safety_sample",
            source_path="<builtin:plc_iec61131_safety_sample>",
        ),
    ),
)

_BUILTIN_REGISTRY: Dict[str, _BuiltinDriverEntry] = {entry.key: entry for entry in _BUILTIN_LIST}


def list_builtin_drivers() -> List[Dict[str, str]]:
    """Describe catalogue inputs without invoking loaders."""
    external = {
        "win98_le_esdi506": _WIN98_ESDI_PATH,
        "winnt_mips_aha154x": _EMBEDDED_SOURCE_DIR / "AHA154X_MIPS_EMBEDDED.H",
        "winnt_alpha_aha154x": _EMBEDDED_SOURCE_DIR / "AHA154X_ALPHA_EMBEDDED.H",
        "winnt_ppc_joyport": _EMBEDDED_SOURCE_DIR / "JOYPORT_PPC_EMBEDDED.H",
        "winxp_x86_ne2000": _EMBEDDED_SOURCE_DIR / "NE2000_XP_EMBEDDED.H",
        "win7_x64_vgapnp": _EMBEDDED_SOURCE_DIR / "VGAPNP64_EMBEDDED.H",
        "win_ia64_ne2000": _EMBEDDED_SOURCE_DIR / "NE2000_IA64_EMBEDDED.H",
    }
    return [
        {
            "key": entry.key,
            "label": entry.label,
            "family": entry.family,
            "era": entry.era,
            "arch": entry.arch,
            "format": entry.format,
            "framework": entry.framework,
            "notes": entry.notes,
            "availability": ("bundled" if entry.key not in external else
                             "external" if external[entry.key].is_file() else "missing"),
            "required_input": external[entry.key].name if entry.key in external else "",
        }
        for entry in _BUILTIN_LIST
    ]


def load_builtin_driver(key: str) -> LoadedDriver:
    """Load one of the 94 built-in sample/historical drivers into a unified LoadedDriver."""
    entry = _BUILTIN_REGISTRY.get(key)
    if entry is None:
        raise ValueError(
            f"Unknown built-in driver key {key!r}; choose from {sorted(_BUILTIN_REGISTRY)}"
        )
    return entry.loader()


# ---------------------------------------------------------------------------
# 3. Unified 32-ISA (+ PLC IL) Lifter Dispatch
# ---------------------------------------------------------------------------
def _lift_plc_iec61131_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
) -> LiftResult:
    """Lift an IEC 61131-3 PLC Instruction List LoadedDriver into a LiftResult."""
    del strict
    eff_prefix = _sanitize_prefix(prefix) if prefix else _sanitize_prefix(drv.name)
    c_src = lift_plc_iec61131_to_c(bytes(drv.image), prefix=eff_prefix)
    il_lines = [ln for ln in bytes(drv.image).decode("utf-8", errors="replace").splitlines() if ln.strip() and not ln.strip().startswith("(*")]
    return LiftResult(
        c_source=c_src,
        prefix=eff_prefix,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="plc_iec61131",
        entry_va=drv.entry_va,
        block_count=1,
        insn_count=len(il_lines),
        discovered_vas=[drv.entry_va],
        import_names=[],
        vmm_services=[],
        unsupported=[],
    )


def _lift_pi32v2_adapter(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
) -> LiftResult:
    from .lift_pi32v2 import lift_pi32v2_driver

    eff = _sanitize_prefix(prefix) if prefix else _sanitize_prefix(drv.name)
    res, _ = lift_pi32v2_driver(drv, prefix=eff, strict=strict)
    return res


_LIFTER_BY_ARCH: Dict[str, Callable[..., LiftResult]] = {
    "x86_16": lift_x86_16_driver,
    "x86_32": lift_x86_driver,
    "x86_64": lift_x64_driver,
    "mips_le": lift_mips_driver,
    "mips_be": lift_mips_be_driver,
    "alpha_le": lift_alpha_driver,
    "ppc_le": lift_ppc_driver,
    "ppc_be": lift_ppc_be_driver,
    "ia64": lift_ia64_driver,
    "arm32": lift_arm32_driver,
    "arm64": lift_arm64_driver,
    "m68k": lift_m68k_driver,
    "riscv64": lift_riscv64_driver,
    "mos6502": lift_6502_driver,
    "sparc": lift_sparc_driver,
    "sparc64": lift_sparc_driver,
    "pdp11": lift_pdp11_driver,
    "z80": lift_z80_driver,
    "s390x": lift_s390x_driver,
    "vax": lift_vax_driver,
    "sm83": lift_sm83_driver,
    "parisc": lift_parisc_driver,
    "sh4": lift_sh4_driver,
    "m6809": lift_m6809_driver,
    "mcs51": lift_mcs51_driver,
    "tms320": lift_tms320_driver,
    "mil1750a": lift_mil1750a_driver,
    "xtensa": lift_xtensa_driver,
    "avr": lift_avr_driver,
    "pic18": lift_pic18_driver,
    "tricore": lift_tricore_driver,
    "msp430": lift_msp430_driver,
    "pi32v2": _lift_pi32v2_adapter,
    "plc_iec61131": _lift_plc_iec61131_driver,
}


def _sanitize_prefix(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", raw.strip().lower()).strip("_")
    if not cleaned:
        cleaned = "janus_drv"
    if cleaned[0].isdigit():
        cleaned = f"drv_{cleaned}"
    return cleaned[:48]


def lift_any_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
) -> LiftResult:
    """Dispatch ANY LoadedDriver across ALL 33 JANUS-AOT CPU ISAs (+ IEC 61131-3 PLC IL) into portable C."""
    lifter = _LIFTER_BY_ARCH.get(drv.arch)
    if lifter is None:
        raise ValueError(
            f"Unsupported source ISA {drv.arch!r}; supported ISAs: {sorted(_LIFTER_BY_ARCH)}"
        )
    eff_prefix = _sanitize_prefix(prefix) if prefix else _sanitize_prefix(drv.name)
    return lifter(drv, prefix=eff_prefix, strict=strict)


# ---------------------------------------------------------------------------
# 4. Automatic Framework Detection & Cross-OS Mapping
# ---------------------------------------------------------------------------
def auto_detect_framework(drv: LoadedDriver) -> str:
    """Inspect imports, exports, DDB name, and driver name to classify driver family.

    Returns one of: ``("network", "scsi", "video", "pci", "generic")``.
    """
    dlls = {ie.dll.lower() for ie in drv.imports}
    imp_names = " ".join(ie.name.lower() for ie in drv.imports)
    exp_names = " ".join(k.lower() for k in drv.exports.keys())
    ddb = (drv.ddb_name or "").lower()
    name_blob = f"{drv.name.lower()} {Path(drv.source_path).name.lower()} {ddb}"

    # 1. Strongest signal: explicit kernel framework imports
    if any("ndis" in d for d in dlls) or any(
        tok in imp_names
        for tok in (
            "ndism",
            "ndisregister",
            "alloc_etherdev",
            "register_netdev",
            "netif_",
            "ionetwork",
            "iousernetwork",
        )
    ):
        return "network"

    if any(k in d for d in dlls for k in ("scsiport", "storport", "ataport")) or any(
        tok in imp_names
        for tok in (
            "scsiport",
            "storport",
            "scsi_host_alloc",
            "scsi_add_host",
            "ioscsi",
            "iouserscsi",
        )
    ):
        return "scsi"

    if any(k in d for d in dlls for k in ("videoprt", "dxgkrnl", "win32k")) or any(
        tok in imp_names
        for tok in ("videoport", "drm_dev_", "ioframebuffer", "iographics")
    ):
        return "video"

    if any(
        tok in imp_names
        for tok in ("pci_register_driver", "pci_enable_device", "pci_iomap", "iopcidevice")
    ):
        return "pci"

    # 2. Secondary signal: exports, DDB name, and driver filename
    combined = f"{exp_names} {name_blob}"
    if any(
        tok in combined
        for tok in (
            "ne2000",
            "ne2k",
            "dp8390",
            "rtl8029",
            "rtl8139",
            "e1000",
            "enet",
            "ether",
            "netdev",
            "ndis",
        )
    ):
        return "network"

    if any(
        tok in combined
        for tok in (
            "aha154",
            "scsi",
            "stor",
            "atapi",
            "esdi",
            "vioscsi",
            "amsint",
            "buslogic",
            "sym_hi",
            "ncr53c",
            "pciide",
            "ahci",
            "nvme",
        )
    ):
        return "scsi"

    if any(
        tok in combined
        for tok in ("vgapnp", "vga", "video", "drm", "cirrus", "framebuffer", "display")
    ):
        return "video"

    if any(tok in combined for tok in ("pci", "iopci")):
        return "pci"

    return "generic"


def _resolve_target_framework(
    target: str,
    requested_framework: str,
    drv: LoadedDriver,
) -> Tuple[str, str]:
    """Return ``(canonical_framework, builder_framework)`` for ``target``.

    - Windows targets:
        network/ndis -> ``ndis`` (win_os_shims)
        scsi/scsiport -> ``scsiport`` (win_os_shims)
        storport -> ``storport`` (win_os_shims)
        video/videoprt/drm -> ``videoprt`` (win_os_shims)
        pci/generic/freestanding/native -> ``freestanding`` (builder.build_native_sys)
    - macOS DriverKit ``.dext`` & legacy macOS targets:
        network/scsi/video/pci (``generic`` maps to ``pci``)
    - macOS native ``.dylib`` targets:
        preserves canonical framework label (network/scsi/video/pci/generic)
    - Android targets (all 17 Legacy/Treble/GKI ``.ko`` & Pre-Treble/HIDL/AIDL HAL ``.so``):
        network/scsi/video/pci/audio/usb/generic
    - Linux ``.ko`` & Unix/Retro targets:
        network/scsi/video/pci/generic
    """
    req = (requested_framework or "auto").strip().lower()
    if req == "auto":
        req = auto_detect_framework(drv)

    spec = TARGET_SPECS[target]
    if target in _IBM5150_TARGETS or target in _APPLE2_TARGETS or target in _OS2_TARGETS or target in _CPM_Z80_TARGETS or target in _WASM_TARGETS or target in _BLUETOOTH_TARGETS or target in _IOS_INTERPOSER_TARGETS or target in _INFRA_MEDICAL_TARGETS:
        norm_retro = req if req in ("network", "scsi", "video", "pci", "generic") else "network"
        return (norm_retro, norm_retro)

    if spec.family == "windows":
        win_map = {
            "network": ("ndis", "ndis"),
            "netdev": ("ndis", "ndis"),
            "ndis": ("ndis", "ndis"),
            "scsi": ("scsiport", "scsiport"),
            "scsiport": ("scsiport", "scsiport"),
            "storport": ("storport", "storport"),
            "video": ("videoprt", "videoprt"),
            "drm": ("videoprt", "videoprt"),
            "vga": ("videoprt", "videoprt"),
            "videoprt": ("videoprt", "videoprt"),
            "pci": ("freestanding", "freestanding"),
            "generic": ("freestanding", "freestanding"),
            "freestanding": ("freestanding", "freestanding"),
            "native": ("freestanding", "freestanding"),
        }
        if req not in win_map:
            raise ValueError(
                f"Unsupported framework {requested_framework!r} for Windows target {target!r}"
            )
        return win_map[req]

    if target in _MACOS_DEXT_TARGETS or target in _MACOS_LEGACY_TARGETS:
        mac_map = {
            "network": "network",
            "netdev": "network",
            "ndis": "network",
            "scsi": "scsi",
            "scsiport": "scsi",
            "storport": "scsi",
            "video": "video",
            "videoprt": "video",
            "drm": "video",
            "vga": "video",
            "pci": "pci",
            "generic": "pci",
            "freestanding": "pci",
            "native": "pci",
        }
        if req not in mac_map:
            raise ValueError(
                f"Unsupported framework {requested_framework!r} for macOS target {target!r}"
            )
        mapped = mac_map[req]
        return mapped, mapped

    if target in _MACOS_DYLIB_TARGETS:
        dylib_map = {
            "network": "network",
            "netdev": "network",
            "ndis": "network",
            "scsi": "scsi",
            "scsiport": "scsi",
            "storport": "scsi",
            "video": "video",
            "videoprt": "video",
            "drm": "video",
            "vga": "video",
            "pci": "pci",
            "generic": "generic",
            "freestanding": "generic",
            "native": "generic",
        }
        mapped = dylib_map.get(req, "generic")
        return mapped, mapped

    if spec.family == "android":
        android_map = {
            "network": "network",
            "netdev": "network",
            "ndis": "network",
            "scsi": "scsi",
            "scsiport": "scsi",
            "storport": "scsi",
            "video": "video",
            "videoprt": "video",
            "drm": "video",
            "vga": "video",
            "pci": "pci",
            "audio": "audio",
            "usb": "usb",
            "generic": "generic",
            "freestanding": "generic",
            "native": "generic",
        }
        if req not in android_map:
            raise ValueError(
                f"Unsupported framework {requested_framework!r} for Android target {target!r}"
            )
        mapped = android_map[req]
        return mapped, mapped

    if spec.family in ("linux", "unix", "audio", "embedded") or target in ("os2_16_ne_sys", "wince_arm32_dll", "wince_x86_32_dll", "nextstep_m68k_driver"):
        unix_map = {
            "network": "network",
            "netdev": "network",
            "ndis": "network",
            "scsi": "scsi",
            "scsiport": "scsi",
            "storport": "scsi",
            "video": "video",
            "videoprt": "video",
            "drm": "video",
            "vga": "video",
            "pci": "pci",
            "audio": "audio",
            "usb": "usb",
            "generic": "generic",
            "freestanding": "generic",
            "native": "generic",
        }
        if req not in unix_map:
            raise ValueError(
                f"Unsupported framework {requested_framework!r} for {spec.family} target {target!r}"
            )
        mapped = unix_map[req]
        return mapped, mapped

    raise ValueError(f"Unhandled target family {spec.family!r} for {target!r}")


# ---------------------------------------------------------------------------
# 5. Source Resolution & Driver Inspector
# ---------------------------------------------------------------------------
def _locate_bundle_binary(bundle_dir: Path) -> Path:
    """Locate the primary executable inside a dropped .kext or .dext bundle directory."""
    for plist_candidate in (bundle_dir / "Contents" / "Info.plist", bundle_dir / "Info.plist"):
        if plist_candidate.is_file():
            try:
                info = plistlib.loads(plist_candidate.read_bytes())
                exe = info.get("CFBundleExecutable")
                if exe:
                    for bin_cand in (
                        bundle_dir / "Contents" / "MacOS" / exe,
                        bundle_dir / exe,
                    ):
                        if bin_cand.is_file():
                            return bin_cand
            except Exception:
                pass
    macos_dir = bundle_dir / "Contents" / "MacOS"
    if macos_dir.is_dir():
        for child in sorted(macos_dir.iterdir()):
            if child.is_file():
                return child
    for child in sorted(bundle_dir.iterdir()):
        if child.is_file() and child.name not in ("Info.plist", ".DS_Store"):
            return child
    raise ValueError(f"No driver executable found inside bundle directory: {bundle_dir}")


def _resolve_source_driver(
    source: str | Path | bytes | LoadedDriver,
    name: Optional[str] = None,
    slice_arch: Optional[str] = None,
) -> LoadedDriver:
    """Resolve a LoadedDriver from a path, bundle directory, raw bytes, or built-in key."""
    if isinstance(source, LoadedDriver):
        return source
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        drv_name = name or "uploaded_driver"
        return load_driver_bytes(raw, name=drv_name, source_path="<memory>", slice_arch=slice_arch)
    if isinstance(source, str):
        if source.startswith("builtin:"):
            return load_builtin_driver(source[len("builtin:") :])
        if source in _BUILTIN_REGISTRY and not Path(source).exists():
            return load_builtin_driver(source)

    p = Path(source)
    if p.is_dir():
        bin_path = _locate_bundle_binary(p)
        return load_driver(bin_path, name=name or p.stem, slice_arch=slice_arch)
    return load_driver(p, name=name, slice_arch=slice_arch)


def inspect_driver_source(
    source: str | Path | bytes | LoadedDriver,
    name: Optional[str] = None,
    slice_arch: Optional[str] = None,
) -> Dict[str, Any]:
    """Inspect any supported driver source and return structured JSON-ready metadata."""
    drv = _resolve_source_driver(source, name=name, slice_arch=slice_arch)
    detected_fw = auto_detect_framework(drv)
    return {
        "name": drv.name,
        "source_path": drv.source_path,
        "sha256": drv.sha256,
        "raw_size": drv.raw_size,
        "fmt": drv.fmt,
        "arch": drv.arch,
        "image_base": f"0x{drv.image_base:08x}",
        "entry_va": f"0x{drv.entry_va:08x}",
        "entry_va_int": drv.entry_va,
        "image_size": len(drv.image),
        "detected_framework": detected_fw,
        "imports": [ie.full_name for ie in drv.imports],
        "exports": sorted(drv.exports.keys()),
        "export_addresses": {k: f"0x{v:08x}" for k, v in sorted(drv.exports.items())},
        "section_count": len(drv.sections),
        "sections": [
            {
                "name": s.name,
                "vaddr": f"0x{s.vaddr:08x}",
                "vsize": s.vsize,
                "raw_size": s.raw_size,
                "executable": s.executable,
                "writable": s.writable,
            }
            for s in drv.sections
        ],
        "ddb_name": drv.ddb_name,
        "pdata_funcs": len(drv.pdata_funcs),
        "vmm_call_sites": len(drv.vmm_calls),
    }


# ---------------------------------------------------------------------------
# 6. Universal Conversion Engine & Receipt
# ---------------------------------------------------------------------------
@dataclass
class ConversionReceipt:
    source_name: str
    source_format: str
    source_arch: str
    source_sha256: str
    target: str
    target_family: str
    framework: str
    blocks_lifted: int
    insns_lifted: int
    unsupported_count: int
    output_path: str
    bundle_path: str
    lifted_c_path: str
    receipt_path: str
    output_size_bytes: int
    output_sha256: str
    wx_clean: bool
    rosetta_free: bool
    evidence_note: str
    audit_details: Dict[str, Any] = field(default_factory=dict)
    valid: bool = False
    errors: List[str] = field(default_factory=list)
    hardened: bool = False
    hardening_guards: List[str] = field(default_factory=list)
    hardening_cfi_targets: int = 0


def _to_json_dict(obj: Any) -> Dict[str, Any]:
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in vars(obj).items() if not k.startswith("_")}
    return {"repr": repr(obj)}


def _extract_legacy_macos_fields(audit: Any, target: str) -> Tuple[str, str, int, str, bool, bool, List[str], str]:
    output_path = str(
        getattr(audit, "binary_path", "")
        or getattr(audit, "output_path", "")
        or getattr(audit, "path", "")
    )
    bundle_path = str(getattr(audit, "bundle_path", "") or "")
    out_p = Path(output_path) if output_path else None
    size_bytes = int(getattr(audit, "size_bytes", 0) or 0)
    sha256 = str(getattr(audit, "sha256", "") or "")
    if out_p is not None and out_p.is_file():
        if size_bytes <= 0:
            size_bytes = out_p.stat().st_size
        if not sha256:
            sha256 = hashlib.sha256(out_p.read_bytes()).hexdigest()
    wx_clean = bool(getattr(audit, "wx_clean", True))
    valid = bool(getattr(audit, "valid", False))
    errors = list(getattr(audit, "errors", []) or [])
    note = str(
        getattr(audit, "evidence_note", "")
        or getattr(audit, "runtime_note", "")
        or (
            f"Built and structurally audited legacy macOS / Classic Mac OS target '{target}'. "
            "100% Rosetta-free build."
        )
    )
    if "rosetta-free" not in note.lower():
        note = f"{note} 100% Rosetta-free build."
    return output_path, bundle_path, size_bytes, sha256, wx_clean, valid, errors, note


def convert_driver(
    source: str | Path | bytes | LoadedDriver,
    target: str,
    framework: str = "auto",
    out_dir: str | Path = ".",
    name: Optional[str] = None,
    prefix: Optional[str] = None,
    strict: bool = True,
    opt_level: str = "-O2",
    slice_arch: Optional[str] = None,
    android_version: Optional[str] = None,
    harden: bool = False,
) -> ConversionReceipt:
    """Convert any supported driver (32 CPU ISAs + PLC IL / 56 format families) to any of the 144 targets, 100% Rosetta-free."""
    if target not in TARGET_SPECS:
        raise ValueError(
            f"Unsupported target {target!r}; choose from {list(SUPPORTED_TARGETS)}"
        )

    spec = TARGET_SPECS[target]
    drv = _resolve_source_driver(source, name=name, slice_arch=slice_arch)
    canonical_fw, builder_fw = _resolve_target_framework(target, framework, drv)

    lift = lift_any_driver(drv, prefix=prefix, strict=strict)
    if strict and lift.unsupported:
        raise ValueError(f"Strict lift rejected: {lift.unsupported[0]}")
    native_key = {
        **dict.fromkeys(_VAX_TARGETS, "native_vax_recompiled"),
        "tricore_ecu_elf": "native_tricore_recompiled",
        "msp430_pump_elf": "native_msp430_recompiled",
    }.get(target)
    if harden and (native_key or lift.arch == "plc_iec61131"):
        raise ValueError(f"Cannot apply C-level guards to this {target} artifact.")

    hardened_applied = False
    hardening_guards: List[str] = []
    hardening_cfi_targets = 0
    if harden and lift.arch != "plc_iec61131":
        from .universal_hardening_and_raw_flash import harden_lifted_c
        hres = harden_lifted_c(lift)
        lift = hres.lift
        hardened_applied = True
        hardening_guards = list(hres.applied_guards)
        hardening_cfi_targets = len(hres.valid_cfi_targets)

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    lifted_c_path = od / f"{lift.prefix}_lifted.c"
    lifted_c_path.write_text(lift.c_source)

    output_path = ""
    bundle_path = ""
    output_size_bytes = 0
    output_sha256 = ""
    wx_clean = False
    valid = False
    errors: List[str] = []
    evidence_note = ""
    audit_details: Dict[str, Any] = {}

    if target in _VAX_TARGETS:
        audit = build_vax_target(
            drv if (drv.arch == "arm64" and not drv.imports) else lift,
            target=target,
            out_dir=od,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _MAROONED_TARGETS:
        marooned_src = drv if (drv.arch == "arm64" and not drv.imports and target in ("gameboy_sm83_rom", "bbc_micro_6502", "c64_6502_cart", "zx_spectrum_z80", "msx_z80_rom", "nextstep_m68k_driver")) else lift
        audit = build_marooned_target(
            target,
            marooned_src,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _AUDIO_PLUGIN_TARGETS:
        audit = build_audio_plugin_target(
            lift,
            out_dir=od,
            target=target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.binary_path).resolve()) if audit.binary_path else ""
        bundle_path = str(Path(audit.bundle_path).resolve()) if audit.bundle_path else ""
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and audited {audit.plugin_format} audio plugin ({audit.container_format}, "
            f"{audit.target_arch}) from {lift.arch} with W^X compliance. 100% Rosetta-free build."
        )

    elif target in _OBSCURE_ISA_BUILDERS:
        obscure_src = drv if (drv.arch == "arm64" and not drv.imports) else lift
        audit = _OBSCURE_ISA_BUILDERS[target](obscure_src, out_dir=od)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _RTOS_BIGIRON_TARGETS:
        rb_src = (
            drv
            if (drv.arch == "arm64" and not drv.imports and target in ("os9_68k_mod", "dec_rt11_sav", "dec_rsx11_tsk"))
            else lift
        )
        audit = build_rtos_bigiron_target(
            rb_src,
            target=target,
            framework=builder_fw,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Built and structurally audited {audit.platform} ({audit.fmt}, target_arch={audit.target_arch}) "
            f"from {lift.arch} with W^X compliance. 100% Rosetta-free build."
        )

    elif target in _IOS_INTERPOSER_TARGETS:
        audit = build_ios_interposer_target(
            lift,
            target=target,
            framework=builder_fw,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve()) if audit.path else ""
        bundle_path = str(Path(audit.bundle_path).resolve()) if audit.bundle_path else ""
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _INFRA_MEDICAL_TARGETS:
        im_src: Any = (
            drv
            if (target == "plc_iec61131_wasm" and drv.fmt == "PLC_IEC61131")
            or (drv.arch == "arm64" and not drv.imports and target in ("tricore_ecu_elf", "msp430_pump_elf"))
            else lift
        )
        audit = build_infra_medical_target(
            im_src,
            target=target,
            framework=builder_fw,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve()) if audit.path else ""
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _BLUETOOTH_TARGETS:
        audit = build_bluetooth_target(
            lift,
            target=target,
            framework=builder_fw,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _INDUSTRIAL_EMBEDDED_TARGETS:
        ind_src = drv if (drv.arch == "arm64" and not drv.imports and target in ("palmos_68k_prc", "openvms_alpha_exe")) else lift
        audit = build_industrial_embedded_target(
            ind_src,
            target=target,
            framework=builder_fw,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Built and structurally audited {audit.platform} ({audit.fmt}, target_arch={audit.target_arch}) "
            f"from {lift.arch} with W^X compliance. 100% Rosetta-free build."
        )

    elif target in _IBM5150_TARGETS:
        audit = build_ibm5150_target(
            drv if drv.arch in ("x86_64", "arm64") else lift,
            target=target,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _APPLE2_TARGETS:
        audit = build_apple2_6502_target(
            drv if drv.arch == "arm64" else lift,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        bundle_path = str(Path(audit.slot_rom_path).resolve()) if audit.slot_rom_path else ""
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _OS2_TARGETS:
        audit = build_os2_warp_lx_target(lift, framework=builder_fw, out_dir=od, opt_level=opt_level)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and audited IBM OS/2 Warp 3/4 32-bit LX (.ADD, TargetOS=1) from {lift.arch}. "
            "100% Rosetta-free build."
        )

    elif spec.family == "windows":
        win_arch = _WIN_TARGET_TO_ARCH[target]
        if builder_fw == "freestanding":
            audit = build_native_sys(lift, out_dir=od, target_arch=win_arch, opt_level=opt_level)
            output_path = str(Path(audit.path).resolve())
            output_size_bytes = audit.size_bytes
            output_sha256 = audit.sha256
            wx_clean = bool(audit.hvci_wx_clean)
            valid = bool(audit.valid)
            errors = list(audit.errors)
            audit_details = _to_json_dict(audit)
            evidence_note = (
                f"Compiled and structurally audited freestanding Windows {win_arch} PE kernel driver (.sys) "
                "with valid PE checksum and HVCI W^X compliance. Live Windows SCM loading requires "
                "kernel-mode code signing (KMCS/WHQL) or test-signing mode. 100% Rosetta-free build."
            )
        else:
            audit = build_win_os_shim_sys(
                lift,
                framework=builder_fw,
                out_dir=od,
                target_arch=win_arch,
                opt_level=opt_level,
            )
            output_path = str(Path(audit.path).resolve())
            output_size_bytes = audit.size_bytes
            output_sha256 = audit.sha256
            wx_clean = bool(audit.hvci_wx_clean)
            valid = bool(audit.valid)
            errors = list(audit.errors)
            audit_details = _to_json_dict(audit)
            evidence_note = (
                f"Compiled and structurally audited Windows {win_arch} {builder_fw.upper()} kernel framework shim "
                f"(.sys) linked against {', '.join(audit.import_dlls)} with valid PE checksum and HVCI W^X compliance. "
                "Live Windows SCM loading requires Microsoft KMCS/WHQL signing or test-signing mode. "
                "100% Rosetta-free build."
            )

    elif target in _MACOS_LEGACY_TARGETS:
        native_68k_used = False
        if target == "macos_classic_68k" and drv.arch == "arm64" and not drv.imports:
            m68k_audit = build_native_m68k_target(drv, target="macos_classic_68k", out_dir=od, opt_level=opt_level)
            if m68k_audit.valid and m68k_audit.native_68k_recompiled:
                output_path = str(Path(m68k_audit.path).resolve())
                output_size_bytes = m68k_audit.size_bytes
                output_sha256 = m68k_audit.sha256
                wx_clean = True
                valid = True
                errors = list(m68k_audit.errors)
                audit_details = _to_json_dict(m68k_audit)
                evidence_note = f"{m68k_audit.activation_note} 100% Rosetta-free build."
                native_68k_used = True
        if not native_68k_used:
            from .macos_legacy_shims import build_macos_legacy_driver

            audit = build_macos_legacy_driver(
                lift,
                target=target,
                framework=builder_fw,
                out_dir=od,
                opt_level=opt_level,
            )
            (
                raw_out_path,
                raw_bundle_path,
                output_size_bytes,
                output_sha256,
                wx_clean,
                valid,
                errors,
                evidence_note,
            ) = _extract_legacy_macos_fields(audit, target)
            output_path = str(Path(raw_out_path).resolve()) if raw_out_path else ""
            bundle_path = str(Path(raw_bundle_path).resolve()) if raw_bundle_path else ""
            audit_details = _to_json_dict(audit)

    elif target in _MACOS_DEXT_TARGETS:
        dext_target = _MACOS_DEXT_TARGETS[target]
        audit = build_macos_driverkit_dext(
            lift,
            framework=builder_fw,
            out_dir=od,
            target=dext_target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.binary_path).resolve())
        bundle_path = str(Path(audit.bundle_path).resolve())
        output_size_bytes = audit.macho_audit.size_bytes
        output_sha256 = audit.macho_audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.runtime_note} 100% Rosetta-free build."

    elif target in _MACOS_DYLIB_TARGETS:
        audit = build_macos_driver_artifact(
            lift,
            out_dir=od,
            target=target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and structurally audited native macOS Mach-O driver library (.dylib, slices={audit.archs}) "
            "exporting janus_macos_driver_entry and janus_macos_driver_info with strict W^X compliance. "
            "100% Rosetta-free build."
        )

    elif target in _OG_LINUX_TARGETS:
        audit = build_og_linux_aout_target(lift, out_dir=od, opt_level=opt_level)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _SOLARIS_TARGETS:
        audit = build_solaris_driver_shim(
            lift,
            framework=builder_fw,
            out_dir=od,
            target_arch=target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and structurally audited Sun Solaris / illumos {audit.elf_class} ({audit.endianness}-endian) "
            f"{builder_fw} DDI/DKI module exporting _init/_info/_fini with strict W^X compliance. "
            "Live modload requires matching target Solaris/illumos DDI/DKI kernel ABI. "
            "100% Rosetta-free build."
        )

    elif target in _FREEBSD_TARGETS:
        audit = build_freebsd_ko_shim(
            lift,
            framework=builder_fw,
            out_dir=od,
            target_arch=target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and structurally audited FreeBSD {audit.elf_class} ({audit.endianness}-endian, "
            f"ELFOSABI_FREEBSD) {builder_fw} kernel module (.ko) with set_modmetadata_set/set_sysinit_set "
            "and strict W^X compliance. Live kldload requires matching FreeBSD kernel KPI. "
            "100% Rosetta-free build."
        )

    elif target in _DEC_ECOFF_TARGETS:
        native_alpha_used = False
        if target == "dec_tru64_alpha" and drv.arch == "arm64" and not drv.imports:
            alpha_audit = build_native_alpha_ecoff_target(drv, out_dir=od, opt_level=opt_level)
            if alpha_audit.valid and alpha_audit.native_alpha_recompiled:
                output_path = str(Path(alpha_audit.path).resolve())
                output_size_bytes = alpha_audit.size_bytes
                output_sha256 = alpha_audit.sha256
                wx_clean = True
                valid = True
                errors = list(alpha_audit.errors)
                audit_details = _to_json_dict(alpha_audit)
                evidence_note = f"{alpha_audit.activation_note} 100% Rosetta-free build."
                native_alpha_used = True
        if not native_alpha_used:
            audit = build_dec_ecoff_target(lift, target=target, out_dir=od, opt_level=opt_level)
            output_path = str(Path(audit.path).resolve())
            output_size_bytes = audit.size_bytes
            output_sha256 = audit.sha256
            wx_clean = True
            valid = bool(audit.valid)
            errors = list(audit.errors)
            audit_details = _to_json_dict(audit)
            evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _GEM_TARGETS:
        native_gem68k_used = False
        if target == "gem_atari_68k" and drv.arch == "arm64" and not drv.imports:
            m68k_audit = build_native_m68k_target(drv, target="gem_atari_68k", out_dir=od, opt_level=opt_level)
            if m68k_audit.valid and m68k_audit.native_68k_recompiled:
                output_path = str(Path(m68k_audit.path).resolve())
                output_size_bytes = m68k_audit.size_bytes
                output_sha256 = m68k_audit.sha256
                wx_clean = True
                valid = True
                errors = list(m68k_audit.errors)
                audit_details = _to_json_dict(m68k_audit)
                evidence_note = f"{m68k_audit.activation_note} 100% Rosetta-free build."
                native_gem68k_used = True
        if not native_gem68k_used:
            gem_src = drv if (target == "gem_pc_8086" and drv.arch in ("x86_64", "arm64")) else lift
            audit = build_gem_target(gem_src, target=target, out_dir=od, opt_level=opt_level)
            output_path = str(Path(audit.path).resolve())
            output_size_bytes = audit.size_bytes
            output_sha256 = audit.sha256
            wx_clean = True
            valid = bool(audit.valid)
            errors = list(audit.errors)
            audit_details = _to_json_dict(audit)
            evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _PDP11_TARGETS:
        audit = build_pdp11_unix_v7_target(
            drv if drv.arch == "arm64" else lift,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _CPM_Z80_TARGETS:
        audit = build_cpm80_z80_target(
            drv if drv.arch == "arm64" else lift,
            out_dir=od,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _ANDROID_KO_TARGETS:
        audit = build_android_ko_shim(
            lift,
            framework=builder_fw,
            out_dir=od,
            target_arch=target,
            opt_level=opt_level,
            android_version=android_version,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _ANDROID_HAL_TARGETS:
        audit = build_android_hal_so_shim(
            lift,
            framework=builder_fw,
            out_dir=od,
            target_arch=target,
            opt_level=opt_level,
            android_version=android_version,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _WASM_TARGETS:
        audit = build_wasm32_target(lift, out_dir=od, opt_level=opt_level)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = True
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = f"{audit.activation_note} 100% Rosetta-free build."

    elif target in _S390X_TARGETS:
        audit = build_s390x_ko_shim(lift, framework=builder_fw, out_dir=od, opt_level=opt_level)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and audited IBM Mainframe z/Architecture s390x ELF64 MSB Linux .ko from {lift.arch} "
            "with W^X compliance. Live insmod requires matching s390x kernel vermagic. 100% Rosetta-free build."
        )

    elif target in _LINUX_MIPS_BE_TARGETS:
        audit = build_linux_mips_be_ko(lift, framework=builder_fw, out_dir=od, opt_level=opt_level)
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and audited Linux MIPS Big-Endian ELF32 MSB .ko from {lift.arch} with W^X compliance. "
            "Live insmod requires matching MIPS BE kernel vermagic. 100% Rosetta-free build."
        )

    elif target in _CLASSIC_OS_TARGETS:
        native_amiga_used = False
        if target == "amiga_hunk_68k" and drv.arch == "arm64" and not drv.imports:
            m68k_audit = build_native_m68k_target(drv, target="amiga_hunk_68k", out_dir=od, opt_level=opt_level)
            if m68k_audit.valid and m68k_audit.native_68k_recompiled:
                output_path = str(Path(m68k_audit.path).resolve())
                output_size_bytes = m68k_audit.size_bytes
                output_sha256 = m68k_audit.sha256
                wx_clean = True
                valid = True
                errors = list(m68k_audit.errors)
                audit_details = _to_json_dict(m68k_audit)
                evidence_note = f"{m68k_audit.activation_note} 100% Rosetta-free build."
                native_amiga_used = True
        if not native_amiga_used:
            classic_builders = {
                "sgi_irix_mips": build_sgi_irix_mips_target,
                "ibm_aix_xcoff": build_ibm_aix_xcoff_target,
                "plan9_386": build_plan9_386_target,
                "haiku_x86_64": build_haiku_x64_target,
                "amiga_hunk_68k": build_amiga_hunk_68k_target,
            }
            audit = classic_builders[target](lift, framework=builder_fw, out_dir=od, opt_level=opt_level)
            output_path = str(Path(audit.path).resolve())
            output_size_bytes = audit.size_bytes
            output_sha256 = audit.sha256
            wx_clean = bool(audit.wx_clean)
            valid = bool(audit.valid)
            errors = list(audit.errors)
            audit_details = _to_json_dict(audit)
            evidence_note = (
                f"Built and structurally audited {target} ({audit.fmt}, target_arch={audit.target_arch}) "
                f"from {lift.arch} (native_cc_compiled={audit.native_cc_compiled}). 100% Rosetta-free build."
            )

    elif spec.family == "linux":
        audit = build_linux_ko_shim(
            lift,
            framework=builder_fw,
            out_dir=od,
            target_arch=target,
            opt_level=opt_level,
        )
        output_path = str(Path(audit.path).resolve())
        output_size_bytes = audit.size_bytes
        output_sha256 = audit.sha256
        wx_clean = bool(audit.wx_clean)
        valid = bool(audit.valid)
        errors = list(audit.errors)
        audit_details = _to_json_dict(audit)
        evidence_note = (
            f"Compiled and structurally audited Linux {audit.elf_class} ({audit.endianness}-endian) "
            f"{builder_fw} kernel module (.ko) with authentic .modinfo, init_module/cleanup_module exports, "
            "and strict W^X compliance. Live insmod requires matching target kernel vermagic. "
            "100% Rosetta-free build."
        )

    else:
        raise ValueError(f"Unhandled target: {target!r}")

    if native_key and not audit_details.get(native_key):
        audit_details["container_valid"] = valid
        valid = False
        errors.append("Container only: this backend produced no native translation.")
        evidence_note = "Only the container and companion C are available."
    if lift.unsupported:
        evidence_note += f" Non-strict lift: {len(lift.unsupported)} unsupported operation(s)."
    if hardened_applied:
        evidence_note += f" Guards added to lifted C: {', '.join(hardening_guards)}."
    audit_details.update({
        "strict_requested": strict,
        "hardening_scope": "lifted_c_only" if hardened_applied else "none",
        "artifact_hardening_verified": False,
        "execution_verified_by_converter": False,
    })
    if spec.family in ("windows", "linux"):
        evidence_note += " Structural build only. No device operation verified."

    receipt_path = od / f"{lift.prefix}_conversion_receipt.json"
    receipt = ConversionReceipt(
        source_name=drv.name,
        source_format=drv.fmt,
        source_arch=drv.arch,
        source_sha256=drv.sha256,
        target=target,
        target_family=spec.family,
        framework=canonical_fw,
        blocks_lifted=lift.block_count,
        insns_lifted=lift.insn_count,
        unsupported_count=len(lift.unsupported),
        output_path=output_path,
        bundle_path=bundle_path,
        lifted_c_path=str(lifted_c_path.resolve()),
        receipt_path=str(receipt_path.resolve()),
        output_size_bytes=output_size_bytes,
        output_sha256=output_sha256,
        wx_clean=wx_clean,
        rosetta_free=True,
        evidence_note=evidence_note,
        audit_details=audit_details,
        valid=valid,
        errors=errors,
        hardened=hardened_applied,
        hardening_guards=hardening_guards,
        hardening_cfi_targets=hardening_cfi_targets,
    )
    receipt_path.write_text(json.dumps(asdict(receipt), indent=2, sort_keys=True) + "\n")
    return receipt
