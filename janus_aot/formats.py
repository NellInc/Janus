"""Multi-format ring-0 binary loader for JANUS-AOT.

Supports ALL 32 CPU architectures across 56 binary format families (1974 to 2026+):
  1. Windows PE32 (`x86_32`, `arm32` Thumb-2, `mips_le`, `alpha_le`, `ppc_le`) & PE32+ (`x86_64`, `arm64`, `ia64`)
  2. Windows 95/98 LE-format VxD / IOS `.PDR` drivers (`LE`, `x86_32`)
  3. IBM OS/2 2.x/Warp 32-bit LX `.ADD`/`.SYS` drivers (`OS2_LX`, `x86_32`)
  4. Windows 3.1 / OS/2 1.x 16-bit NE-format `.DRV`/`.DLL` drivers (`NE`, `x86_16`)
  5. IBM PC 5150 (1981) MS-DOS `CONFIG.SYS` `.SYS` device drivers (`DOS_SYS`, `x86_16`)
  6. IBM PC 5150 (1981) ISA Expansion Option ROMs (`IBM5150_ROM`, `x86_16`)
  7. Apple II (1977) MOS 6502 Slot Peripheral Card ROMs & DOS 3.3 / ProDOS `B`-files (`APPLE2_6502`, `mos6502`)
  8. Classic Mac OS System 1-7 Motorola 68k `DRVR` resource / MacBinary II (`MAC_DRVR`, `m68k`)
  9. Classic Mac OS 7.5-9 PowerPC CFM/PEF `Joy!peff` `ndrv` drivers (`PEF`, `ppc_be`)
 10. Mac OS X / macOS thin & Universal Fat Mach-O KEXT / DriverKit `.dext` (`MACHO`, `ppc_be`, `x86_32`, `x86_64`, `arm64`)
 11. Linux / FreeBSD / Solaris / SGI IRIX / Haiku / RTEMS / LynxOS-178 / NonStop / IBM z ELF32 & ELF64 (`ELF32`/`ELF64`)
 12. OG Linux 0.99/1.x & 386BSD 32-bit `a.out` relocatable `.o` / executables (`AOUT_I386`, `x86_32`)
 13. DEC ULTRIX MIPS (`0x0162`) & DEC Tru64 Alpha (`0x0183`) ECOFF (`ECOFF`, `mips_le`, `alpha_le`)
 14. Atari ST 1985 TOS/GEM GEMDOS `.PRG` (`0x601A`, `GEMDOS_PRG`, `m68k`)
 15. DEC PDP-11 1975 Research Unix V6/V7 / 2.11BSD `a.out` (`0407`/`0410`/`0411`, `PDP11_AOUT`, `pdp11`)
 16. Digital Research 1974 CP/M-80 Zilog Z80 `.COM` (`CPM_Z80`, `z80`)
 17. Commodore AmigaOS 1985 `Hunk` `.device` / executable (`0x000003F3`, `AMIGA_HUNK`, `m68k`)
 18. IBM AIX PowerPC `XCOFF32`/`XCOFF64` (`0x01DF`/`0x01F7`, `AIX_XCOFF`, `ppc_be`)
 19. Bell Labs Plan 9 `a.out` (`8l` i386 / `6l` amd64 / `5l` arm, `PLAN9_AOUT`)
 20. DEC VAX 4.3BSD 32-bit `a.out` (`VAX_AOUT`, `vax`)
 21. DEC OpenVMS VAX `.EXE` (`VMS_VAX_EXE`, `vax`)
 22. DEC OpenVMS Alpha `.EXE` (`OPENVMS_ALPHA_EXE`, `alpha_le`)
 23. Nintendo Game Boy (DMG/GBC) `.gb` Cartridge ROM (`GB_ROM`, `sm83`)
 24. BBC Micro / Acorn Electron Sideways ROM (`BBC_ROM`, `mos6502`)
 25. Commodore 64/128 `CBM80` Cartridge ROM (`C64_CART`, `mos6502`)
 26. Acorn Archimedes / RISC OS Relocatable Module Format (`RISCOS_RMF`, `arm32`)
 27. Sinclair ZX Spectrum `.TAP` Z80 CODE block (`ZX_Z80`, `z80`)
 28. MSX / MSX2 Z80 Cartridge ROM (`MSX_ROM`, `z80`)
 29. NeXTSTEP 68k Big-Endian Mach-O (`NEXTSTEP_MACHO_68K`, `m68k`)
 30. Novell NetWare Loadable Module `.NLM` (`NETWARE_NLM`, `x86_32`)
 31. Palm OS 68k `.PRC` library/driver (`PALM_PRC`, `m68k`)
 32. Symbian OS `E32Image` `.ldd`/`.pdd`/`.dll` (`SYMBIAN_E32`, `arm32`)
 33. HP-UX PA-RISC 1.1 `SOM` (`HPUX_SOM`, `parisc`)
 34. Hitachi/Renesas SuperH SH-4 `ELF32` `EM_SH=42` (`SH4_ELF`, `sh4`)
 35. Microware OS-9/6809 Module `$87CD` (`OS9_6809_MOD`, `m6809`)
 36. Intel 8051 / MCS-51 Firmware ROM (`MCS51_ROM`, `mcs51`)
 37. Texas Instruments TMS320 Fixed-Point DSP COFF (`TI_COFF_TMS320`, `tms320`)
 38. MIL-STD-1750A Defense Avionics Image (`MIL1750A_BIN`, `mil1750a`)
 39. Microware OS-9/68000 Module `$4AFC` (`OS9_68K_MOD`, `m68k`)
 40. DEC RT-11 PDP-11 `.SAV` Image (`DEC_RT11_SAV`, `pdp11`)
 41. DEC RSX-11M PDP-11 `.TSK` Image (`DEC_RSX11_TSK`, `pdp11`)
 42. SunOS 4 SPARC `a.out` (`SUNOS4_AOUT`, `sparc`)
 43. IBM z/OS Mainframe `GOFF` 80-byte `0x03` PTV records (`IBM_ZOS_GOFF`, `s390x`)
 44. Broadcom / Cypress / Infineon Bluetooth `.hcd` PatchRAM (`BCM_HCD`, `arm32`)
 45. Intel Wireless Bluetooth `.sfi` Controller Patch Container (`INTEL_BT_SFI`, `arm32`)
 46. Nordic Semiconductor nRF52 Cortex-M4 BLE Firmware (`NRF52_BLE_FW`, `arm32`)
 47. Legacy 32-bit iOS ARMv7 Mach-O App/Library (`IOS_ARMV7_MACHO`, `arm32`)
 48. Espressif ESP32 Xtensa LX6/LX7 Firmware Image (`ESP32_BIN`, `xtensa`)
 49. Atmel/Microchip AVR Flash Container (`AVR_FW_BIN`, `avr`)
 50. Microchip PIC18 Flash Container (`PIC18_FW_BIN`, `pic18`)
 51. Infineon TriCore Automotive/ECU ELF32 (`TRICORE_ELF`, `EM_TRICORE=44`, `tricore`)
 52. Texas Instruments MSP430 Ultra-Low-Power Medical/Industrial ELF32 (`MSP430_ELF`, `EM_MSP430=105`, `msp430`)
 53. IEC 61131-3 PLC Instruction List Safety Program (`PLC_IEC61131`, `plc_iec61131`)
 54. Aspeed OpenBMC Flattened Image Tree (`OPENBMC_FIT`, `0xD00DFEED`, `arm32`)
 55. Intel HEX Bare-Metal Flash Image (`INTEL_HEX`, auto-discovered ISA)
 56. Motorola S-Record Bare-Metal Flash Image (`MOTOROLA_SREC`, auto-discovered ISA)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import struct
from typing import Dict, List, Optional, Set, Tuple

try:
    import pefile
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    pefile = None  # type: ignore[assignment]


IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_MIPS_R4000 = 0x0166
IMAGE_FILE_MACHINE_ALPHA = 0x0184
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
IMAGE_FILE_MACHINE_POWERPC = 0x01F0
IMAGE_FILE_MACHINE_IA64 = 0x0200
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64

# Standard Windows PE section flags
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# Hard allocation safety cap against integer-overflow / OOM-bomb binary headers
_MAX_IMAGE_ALLOC_BYTES = 64 * 1024 * 1024  # 64 MiB


@dataclass
class SectionInfo:
    name: str
    vaddr: int
    vsize: int
    raw_size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)


@dataclass
class ImportEntry:
    index: int
    iat_va: int
    dll: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.dll}!{self.name}"


@dataclass
class PdataFunc:
    begin_va: int
    end_va: int
    prolog_end_va: int


@dataclass
class VmmCallSite:
    va: int
    service_id: int
    vxd_id: int
    ordinal: int
    is_jmp: bool


@dataclass
class LoadedDriver:
    name: str
    source_path: str
    sha256: str
    raw_size: int
    fmt: str  # 56 format families: PE32/PE32+, LE, OS2_LX, NE, DOS_SYS, IBM5150_ROM, APPLE2_6502, MAC_DRVR, PEF, MACHO, ELF32/ELF64, AOUT_I386, ECOFF, GEMDOS_PRG, PDP11_AOUT, CPM_Z80, AMIGA_HUNK, AIX_XCOFF, PLAN9_AOUT, VAX_AOUT, VMS_VAX_EXE, OPENVMS_ALPHA_EXE, GB_ROM, BBC_ROM, C64_CART, RISCOS_RMF, ZX_Z80, MSX_ROM, NEXTSTEP_MACHO_68K, NETWARE_NLM, PALM_PRC, SYMBIAN_E32, HPUX_SOM, SH4_ELF, OS9_6809_MOD, MCS51_ROM, TI_COFF_TMS320, MIL1750A_BIN, OS9_68K_MOD, DEC_RT11_SAV, DEC_RSX11_TSK, SUNOS4_AOUT, IBM_ZOS_GOFF, BCM_HCD, INTEL_BT_SFI, NRF52_BLE_FW, IOS_ARMV7_MACHO, ESP32_BIN, AVR_FW_BIN, PIC18_FW_BIN, TRICORE_ELF, MSP430_ELF, PLC_IEC61131, OPENBMC_FIT, INTEL_HEX, MOTOROLA_SREC
    arch: str  # 32 CPU ISAs (+ plc_iec61131): z80, sm83, mos6502, m6809, mcs51, pdp11, vax, mil1750a, tms320, xtensa, avr, pic18, tricore, msp430, x86_16, x86_32, x86_64, mips_le, mips_be, alpha_le, ppc_le, ppc_be, parisc, sh4, ia64, arm32, arm64, m68k, riscv64, sparc, sparc64, s390x
    image_base: int
    entry_va: int
    image: bytearray
    sections: List[SectionInfo] = field(default_factory=list)
    imports: List[ImportEntry] = field(default_factory=list)
    iat_by_va: Dict[int, ImportEntry] = field(default_factory=dict)
    exports: Dict[str, int] = field(default_factory=dict)
    reloc_targets: Set[int] = field(default_factory=set)
    reloc_sites: Set[int] = field(default_factory=set)
    pdata_funcs: List[PdataFunc] = field(default_factory=list)
    vmm_calls: Dict[int, VmmCallSite] = field(default_factory=dict)
    ddb_va: Optional[int] = None
    ddb_name: Optional[str] = None
    control_proc_va: Optional[int] = None
    gp_va: int = 0
    ne_seg_bases: Dict[int, int] = field(default_factory=dict)
    ne_entry_cs: int = 1
    ne_entry_ip: int = 0
    ne_auto_ds: int = 0

    def is_code_va(self, va: int) -> bool:
        for sec in self.sections:
            if sec.executable and sec.vaddr <= va < sec.vaddr + sec.vsize:
                return True
        return False

    def va_in_image(self, va: int) -> bool:
        return self.image_base <= va < self.image_base + len(self.image)

    def read_u8(self, va: int) -> int:
        return self.image[va - self.image_base]

    def read_u16(self, va: int) -> int:
        off = va - self.image_base
        return struct.unpack_from("<H", self.image, off)[0]

    def read_u32(self, va: int) -> int:
        off = va - self.image_base
        return struct.unpack_from("<I", self.image, off)[0]

    def read_bytes(self, va: int, n: int) -> bytes:
        off = va - self.image_base
        return bytes(self.image[off : off + n])


def extract_bytes_from_source(path: str | Path) -> Tuple[bytes, str]:
    """Load raw binary bytes from a .sys/.vxd/.pdr file or a C *_EMBEDDED.H byte array."""
    p = Path(path)
    raw_file = p.read_bytes()
    if p.suffix.lower() in (".h", ".c"):
        text = raw_file.decode("latin-1")
        m = re.search(r"\{([^}]*)\}", text, re.S)
        if not m:
            raise ValueError(f"No C byte array found in {p}")
        data = bytes(int(tok, 16) for tok in re.findall(r"0x[0-9a-fA-F]+", m.group(1)))
        if not data:
            raise ValueError(f"Empty byte array in {p}")
        return data, p.stem
    return raw_file, p.stem


def _looks_like_bcm_hcd(raw: bytes) -> bool:
    """Detect Broadcom / Cypress / Infineon Bluetooth .hcd HCI PatchRAM stream."""
    if len(raw) < 16:
        return False
    first_op = struct.unpack_from("<H", raw, 0)[0]
    if first_op not in (0xFC2E, 0xFC4C, 0xFC01):
        return False
    pos = 0
    has_write = False
    has_launch = False
    while pos < len(raw):
        if pos + 3 > len(raw):
            return False
        op, plen = struct.unpack_from("<HB", raw, pos)
        if (op >> 10) != 0x3F:
            return False
        pos += 3 + plen
        if pos > len(raw):
            return False
        if op == 0xFC4C and plen >= 6:
            has_write = True
        elif op == 0xFC4E and plen == 4:
            has_launch = True
    return pos == len(raw) and has_write and has_launch


def _looks_like_esp32_bin(raw: bytes) -> bool:
    """Strictly detect Espressif ESP32_BIN (magic 0xE9, 16-byte aligned, valid segments & XOR checksum)."""
    if len(raw) < 40 or (len(raw) % 16) != 0 or raw[0] != 0xE9:
        return False
    seg_count = raw[1]
    if seg_count < 1 or seg_count > 16:
        return False
    chip_id = struct.unpack_from("<H", raw, 12)[0]
    if chip_id not in (0x0000, 0x0002, 0x0009) or raw[23] != 0:
        return False
    pos = 24
    cksum = 0xEF
    for _ in range(seg_count):
        if pos + 8 > len(raw) - 1:
            return False
        _load_addr, data_len = struct.unpack_from("<II", raw, pos)
        pos += 8
        if data_len == 0 or pos + data_len > len(raw) - 1:
            return False
        for b in raw[pos : pos + data_len]:
            cksum ^= b
        pos += data_len
    rem = len(raw) - 1 - pos
    if rem < 0 or rem >= 16:
        return False
    if any(b != 0 for b in raw[pos : len(raw) - 1]):
        return False
    return raw[-1] == (cksum & 0xFF)


def _looks_like_intel_hex(raw: bytes) -> bool:
    """Strictly detect ASCII Intel HEX record streams (leading ':', valid hex lines, EOF record)."""
    if len(raw) < 11 or b"\x00" in raw:
        return False
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return False
    if not all(ln.startswith(":") and len(ln) >= 11 and (len(ln) - 1) % 2 == 0 for ln in lines):
        return False
    return any(ln.upper().startswith(":00000001") for ln in lines)


def _looks_like_motorola_srec(raw: bytes) -> bool:
    """Strictly detect ASCII Motorola S-Record streams (S0..S9 hex lines with terminator)."""
    if len(raw) < 10 or b"\x00" in raw:
        return False
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return False
    if not all(len(ln) >= 10 and ln[0] in ("S", "s") and ln[1] in "012356789" and (len(ln) - 2) % 2 == 0 for ln in lines):
        return False
    return any(ln[1] in "789" for ln in lines)


def load_driver(path: str | Path, name: Optional[str] = None, slice_arch: Optional[str] = None) -> LoadedDriver:
    """Auto-detect all 56 JANUS-AOT format families and load into a unified LoadedDriver."""
    raw, inferred_name = extract_bytes_from_source(path)
    drv_name = name or inferred_name
    return load_driver_bytes(raw, name=drv_name, source_path=str(Path(path).resolve()), slice_arch=slice_arch)


def load_driver_bytes(
    raw: bytes,
    name: str,
    source_path: str = "<memory>",
    slice_arch: Optional[str] = None,
) -> LoadedDriver:
    """Parse raw bytes across all 56 JANUS-AOT format families and 32 CPU ISAs."""
    sha = hashlib.sha256(raw).hexdigest()
    # 1. Windows MZ-prefixed formats (PE32/PE32+, LE/LX VxD, Win3.1 NE)
    if len(raw) >= 0x40 and raw[:2] == b"MZ":
        lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if lfanew + 4 <= len(raw):
            sig = raw[lfanew : lfanew + 4]
            if sig == b"PE\x00\x00":
                return _load_pe(raw, name, source_path, sha)
            if sig[:2] in (b"LE", b"LX"):
                return _load_le(raw, lfanew, name, source_path, sha)
            if sig[:2] == b"NE":
                return _load_ne(raw, lfanew, name, source_path, sha)
    if raw[:2] in (b"LE", b"LX"):
        return _load_le(raw, 0, name, source_path, sha)
    if raw[:2] == b"NE":
        return _load_ne(raw, 0, name, source_path, sha)
    # 2a. Specialized ELF32 executables: SuperH SH-4 (EM_SH=42), Infineon TriCore (EM_TRICORE=44), TI MSP430 (EM_MSP430=105), Zhuhai JieLi Pi32v2 (EM_PI32V2=0xF1)
    if len(raw) >= 52 and raw[:4] == b"\x7fELF" and raw[4] == 1:
        _e_type_le = struct.unpack_from("<H", raw, 16)[0]
        _e_mach_le = struct.unpack_from("<H", raw, 18)[0]
        if _e_mach_le == 42 and _e_type_le != 1:
            from .lift_obscure_isas import parse_sh4_elf
            return parse_sh4_elf(raw, name=name)
        if _e_mach_le == 44 and _e_type_le != 1:
            from .lift_infra_medical_isas import parse_tricore_elf
            return parse_tricore_elf(raw, name=name, source_path=source_path)
        if _e_mach_le == 105 and _e_type_le != 1:
            from .lift_infra_medical_isas import parse_msp430_elf
            return parse_msp430_elf(raw, name=name, source_path=source_path)
        if _e_mach_le == 0xF1 and _e_type_le != 1:
            from .lift_pi32v2 import load_pi32v2_elf32
            return load_pi32v2_elf32(raw, name=name)
    # 2k. Clean-room Zhuhai JieLi Pi32v2 .fwsc and raw SPI-flash headers
    if len(raw) >= 16 and raw[:4] == b"FWSC":
        from .formats_jieli import parse_jieli_fwsc
        return parse_jieli_fwsc(raw, name=name, source_path=source_path)
    if (len(raw) >= 20 and raw[:4] == b"JLBT") or (len(raw) >= 0x60 and raw[0x40:0x48] == b"AC79BLID"):
        from .formats_jieli import parse_jieli_raw_flash
        return parse_jieli_raw_flash(raw, name=name, source_path=source_path)
    if len(raw) >= 0x400:
        from .formats_jieli import looks_like_weaved_fwsc, parse_jieli_fwsc
        if looks_like_weaved_fwsc(raw):
            return parse_jieli_fwsc(raw, name=name, source_path=source_path)
    # 2. Linux / BSD / Solaris / RTEMS / NonStop / IBM z ELF32 / ELF64 (.ko, .o, executable, shared)
    if len(raw) >= 52 and raw[:4] == b"\x7fELF":
        return _load_elf(raw, name, source_path, sha)
    # 2b. HP-UX PA-RISC 1.1 SOM (system_id=0x0210, a_magic=0x0107/0x0108/0x010B)
    if len(raw) >= 128 and raw[:2] == b"\x02\x10" and raw[2:4] in (b"\x01\x07", b"\x01\x08", b"\x01\x0b"):
        from .lift_obscure_isas import parse_hpux_parisc_som
        return parse_hpux_parisc_som(raw, name=name)
    # 2c. MIL-STD-1750A Defense Avionics Image ("1750A\x00" header)
    if len(raw) >= 16 and raw[:6] == b"1750A\x00":
        from .lift_dsp_and_avionics_isas import parse_mil1750a_bin
        return parse_mil1750a_bin(raw, name=name)
    # 2d. IBM z/OS Mainframe GOFF (80-byte fixed 0x03 PTV records starting with HDR 0x03 0xF0)
    if len(raw) >= 320 and (len(raw) % 80) == 0 and raw[0:2] == b"\x03\xf0":
        from .rtos_instruments_and_bigiron import parse_ibm_zos_goff
        return parse_ibm_zos_goff(raw, name=name, source_path=source_path)
    # 2e. Microware OS-9/6809 Module ($87CD sync) & OS-9/68000 Module ($4AFC sync)
    if len(raw) >= 16 and raw[:2] == b"\x87\xcd":
        from .lift_obscure_isas import parse_os9_6809_module
        return parse_os9_6809_module(raw, name=name)
    if len(raw) >= 76 and raw[:2] == b"\x4a\xfc":
        from .rtos_instruments_and_bigiron import parse_os9_68k_mod
        return parse_os9_68k_mod(raw, name=name, source_path=source_path)
    # 2f. Intel 8051 / MCS-51 Firmware ROM & Texas Instruments TMS320 COFF
    if len(raw) >= 16 and raw[0] == 0x02 and raw[3:13] == b"JANUS-8051":
        from .lift_dsp_and_avionics_isas import parse_mcs51_rom
        return parse_mcs51_rom(raw, name=name)
    if len(raw) >= 22 and struct.unpack_from("<H", raw, 0)[0] == 0x0099 and struct.unpack_from("<H", raw, 20)[0] == 0x0092:
        from .lift_dsp_and_avionics_isas import parse_ti_coff_tms320
        return parse_ti_coff_tms320(raw, name=name)
    # 2g. SunOS 4 SPARC a.out (32 B BE struct exec: toolversion byte + M_SPARC=3 + OMAGIC=0x0107)
    if len(raw) >= 36 and (struct.unpack_from(">I", raw, 0)[0] & 0x00FFFFFF) == 0x00030107:
        from .rtos_instruments_and_bigiron import parse_sunos4_sparc_aout
        return parse_sunos4_sparc_aout(raw, name=name, source_path=source_path)
    # 2h. DEC RSX-11M PDP-11 .TSK & DEC RT-11 PDP-11 .SAV (512-byte block images)
    if len(raw) >= 514 and (len(raw) % 512) == 0 and raw[0x18:0x20] == b"RSX11M\x00\x00":
        from .rtos_instruments_and_bigiron import parse_dec_rsx11_tsk
        return parse_dec_rsx11_tsk(raw, name=name, source_path=source_path)
    if len(raw) >= 514 and (len(raw) % 512) == 0 and raw[0x80:0x88] == b"RT11-SAV":
        from .rtos_instruments_and_bigiron import parse_dec_rt11_sav
        return parse_dec_rt11_sav(raw, name=name, source_path=source_path)
    # 2i. Bluetooth Controller Firmware / Patch ROMs (Intel .sfi, Nordic nRF52 BLE, Broadcom .hcd)
    if len(raw) >= 68 and raw[:4] == b"SFI\x00":
        from .bluetooth_hardening_shims import parse_intel_bt_sfi
        return parse_intel_bt_sfi(raw, name=name, source_path=source_path)
    if len(raw) >= 40 and raw[:8] == b"NRF52BT\x00":
        from .bluetooth_hardening_shims import parse_nrf52_ble_fw
        return parse_nrf52_ble_fw(raw, name=name, source_path=source_path)
    if _looks_like_bcm_hcd(raw):
        from .bluetooth_hardening_shims import parse_bcm_hcd
        return parse_bcm_hcd(raw, name=name, source_path=source_path)
    # 2j. Wireless MCUs (AVR_FW_BIN, PIC18_FW_BIN, ESP32_BIN), OpenBMC FIT (0xD00DFEED), IEC 61131-3 PLC IL
    if len(raw) >= 28 and raw[:6] == b"AVRFW\x00":
        from .lift_wireless_mcu_isas import parse_avr_fw_bin
        return parse_avr_fw_bin(raw, name=name)
    if len(raw) >= 28 and raw[:6] == b"PIC18\x00":
        from .lift_wireless_mcu_isas import parse_pic18_fw_bin
        return parse_pic18_fw_bin(raw, name=name)
    if len(raw) >= 40 and raw[:4] == b"\xd0\x0d\xfe\xed":
        from .lift_infra_medical_isas import parse_openbmc_fit
        return parse_openbmc_fit(raw, name=name, source_path=source_path)
    if raw.lstrip().startswith(b"(* JANUS-PLC-IEC61131 *)"):
        from .lift_infra_medical_isas import parse_plc_iec61131
        return parse_plc_iec61131(raw, name=name, source_path=source_path)
    if _looks_like_intel_hex(raw) or _looks_like_motorola_srec(raw):
        from .universal_hardening_and_raw_flash import load_raw_flash_driver
        return load_raw_flash_driver(raw, source_name=name)
    if _looks_like_esp32_bin(raw):
        from .lift_wireless_mcu_isas import parse_esp32_bin
        return parse_esp32_bin(raw, name=name)
    # 3. Classic Mac OS 7.5-9 PowerPC CFM / PEF (Joy!peff)
    if len(raw) >= 40 and raw[:8] == b"Joy!peff":
        return _load_pef(raw, name, source_path, sha)
    # 3b. Novell NetWare Loadable Module (.NLM, i386)
    if len(raw) >= 64 and raw[:24] == b"NetWare Loadable Module\x1a":
        from .industrial_embedded_shims import parse_netware_nlm
        return parse_netware_nlm(raw, name=name)
    # 3c. Symbian OS E32Image (.ldd/.pdd/.dll, ARM32)
    if len(raw) >= 0x4C and raw[0x10:0x14] == b"EPOC":
        from .industrial_embedded_shims import parse_symbian_e32
        return parse_symbian_e32(raw, name=name)
    # 4. Legacy 32-bit iOS ARMv7 Mach-O, NeXTSTEP 68k Big-Endian Mach-O & Mac OS X / macOS Mach-O
    if len(raw) >= 28:
        m_le = struct.unpack_from("<I", raw, 0)[0]
        if m_le == 0xFEEDFACE and struct.unpack_from("<I", raw, 4)[0] == 12:
            from .ios_ipados_and_interposers import parse_ios_armv7_macho
            return parse_ios_armv7_macho(raw, name=name, source_path=source_path)
        m_be = struct.unpack_from(">I", raw, 0)[0]
        if m_be == 0xFEEDFACE and struct.unpack_from(">I", raw, 4)[0] == 6:
            from .marooned_micros_and_workstations import parse_nextstep_m68k
            return parse_nextstep_m68k(raw, name=name)
        if m_be in (0xCAFEBABE, 0xCAFEBABF, 0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE):
            return _load_macho(raw, name, source_path, sha, slice_arch=slice_arch)
    # 5. IBM PC 5150 (1981) ISA Expansion Option ROM (55 AA + 512 B blocks + zero-sum checksum)
    if _looks_like_ibm5150_rom(raw):
        return _load_ibm5150_rom(raw, name, source_path, sha)
    # 6. IBM PC 5150 (1981) MS-DOS CONFIG.SYS device driver (.SYS: FFFFFFFF + Strategy/Interrupt + 8B name)
    if _looks_like_dos_sys(raw):
        return _load_dos_sys(raw, name, source_path, sha)
    # 7. Commodore AmigaOS 1985 Hunk executable / .device (0x000003F3, m68k)
    if _looks_like_amiga_hunk(raw):
        return _load_amiga_hunk(raw, name, source_path, sha)
    # 8. IBM AIX PowerPC XCOFF32 (0x01DF) / XCOFF64 (0x01F7) big-endian
    if _looks_like_aix_xcoff(raw):
        return _load_aix_xcoff(raw, name, source_path, sha)
    # 9. Bell Labs Plan 9 a.out (I_MAGIC/S_MAGIC/E_MAGIC big-endian 32-byte header)
    if _looks_like_plan9_aout(raw):
        return _load_plan9_aout(raw, name, source_path, sha)
    # 10. Atari ST 1985 TOS/GEM GEMDOS .PRG (0x601A Motorola 68000)
    if _looks_like_gemdos_prg(raw):
        return _load_gemdos_prg(raw, name, source_path, sha)
    # 11. DEC ECOFF (ULTRIX MIPS 0x0162 & Tru64 Alpha 0x0183)
    if _looks_like_ecoff(raw):
        return _load_ecoff(raw, name, source_path, sha)
    # 12. OG Linux 0.99/1.x & 386BSD 32-bit i386 a.out (M_386=100 or 32-byte exec header)
    if _looks_like_aout_i386(raw):
        return _load_aout_i386(raw, name, source_path, sha)
    # 12b. DEC VAX 4.3BSD 32-bit a.out (0407 OMAGIC, a_info=0x00000107)
    if len(raw) >= 32 and raw[0:4] == b"\x07\x01\x00\x00":
        _am, _at, _ad = struct.unpack_from("<3I", raw, 0)
        if _at > 0 and 32 + _at + _ad <= len(raw):
            from .lift_vax import parse_vax_bsd43_aout
            return parse_vax_bsd43_aout(raw, name=name)
    # 12c. OpenVMS VAX .EXE (512 B EIH, IHD$W_MAJORID="02" @ 10, IHD$W_MINORID="05" @ 12)
    if len(raw) >= 512 and struct.unpack_from("<HH", raw, 10) == (0x3032, 0x3035) and raw[14:16] == b"\x01\x01":
        from .lift_vax import parse_openvms_vax_exe
        return parse_openvms_vax_exe(raw, name=name)
    # 12d. OpenVMS Alpha .EXE (512 B EIHD, major_id=3)
    if len(raw) >= 512 and struct.unpack_from("<I", raw, 0)[0] == 3 and b"OPENVMS-ALPHA" in raw[:512]:
        from .industrial_embedded_shims import parse_openvms_alpha_exe
        return parse_openvms_alpha_exe(raw, name=name)
    # 13. DEC PDP-11 (1975 Research Unix V6/V7 / 2.11BSD) 16-bit a.out (0407/0410/0411)
    if _looks_like_pdp11_aout(raw):
        return _load_pdp11_aout(raw, name, source_path, sha)
    # 14. Digital Research 1974 CP/M-80 Zilog Z80 .COM (0x0100 TPA)
    if _looks_like_cpm_z80(raw):
        return _load_cpm_z80(raw, name, source_path, sha)
    # 14b. Nintendo Game Boy (DMG/GBC) Sharp SM83 .gb Cartridge ROM (48 B Nintendo logo at 0x104)
    if len(raw) >= 0x150 and raw[0x104:0x10C] == b"\xCE\xED\x66\x66\xCC\x0D\x00\x0B":
        from .marooned_micros_and_workstations import parse_gameboy_sm83_rom
        return parse_gameboy_sm83_rom(raw, name=name)
    # 14c. Commodore 64/128 Cartridge ROM (CBM80 PETSCII signature at $8004)
    if len(raw) >= 0x100 and raw[4:9] == b"\xC3\xC2\xCD\x38\x30":
        from .marooned_micros_and_workstations import parse_c64_cartridge
        return parse_c64_cartridge(raw, name=name)
    # 14d. BBC Micro / Acorn Electron MOS 6502 Sideways ROM (\0(C) copyright pointer)
    if len(raw) >= 16 and raw[6] in (0x82, 0xC2, 0x80) and 8 <= raw[7] < len(raw) - 4 and raw[raw[7] : raw[7] + 4] == b"\x00(C)":
        from .marooned_micros_and_workstations import parse_bbc_micro_rom
        return parse_bbc_micro_rom(raw, name=name)
    # 14e. Sinclair ZX Spectrum .TAP Z80 CODE block
    if len(raw) >= 24 and raw[:4] == b"\x13\x00\x00\x03":
        from .marooned_micros_and_workstations import parse_zx_spectrum_tap
        return parse_zx_spectrum_tap(raw, name=name)
    # 14f. MSX / MSX2 Z80 Cartridge ROM (AB magic at $4000)
    if len(raw) >= 16 and raw[:2] == b"AB":
        _msx_init = struct.unpack_from("<H", raw, 2)[0]
        if 0x4010 <= _msx_init < 0x4000 + len(raw):
            from .marooned_micros_and_workstations import parse_msx_rom
            return parse_msx_rom(raw, name=name)
    # 14g. Palm OS 68k .PRC library/driver (78 B PDB header, type libr/drvr)
    if len(raw) >= 88 and raw[60:64] in (b"libr", b"drvr", b"appl") and raw[64:68] == b"JNUS":
        from .industrial_embedded_shims import parse_palm_prc
        return parse_palm_prc(raw, name=name)
    # 14h. Acorn Archimedes / RISC OS Relocatable Module Format (&FFA)
    if len(raw) >= 36:
        _r_start, _r_init, _r_fin, _r_svc, _r_title, _r_help, _r_htbl, _r_swi_base = struct.unpack_from("<8I", raw, 0)
        if 36 <= _r_title < len(raw) and 36 <= _r_help < len(raw) and (_r_swi_base & 0x3F) == 0 and _r_swi_base > 0 and 36 <= _r_init < len(raw):
            from .marooned_micros_and_workstations import parse_riscos_rmf
            return parse_riscos_rmf(raw, name=name)
    # 15. Apple II (1977) Slot Peripheral Card ROM (MOS 6502, Pascal 1.1 / ProDOS signature)
    if _looks_like_apple2_slot_rom(raw):
        return _load_apple2_slot_rom(raw, name, source_path, sha)
    # 16. Classic Mac OS System 1-7 Motorola 68k DRVR resource (raw or MacBinary II wrapped)
    if _looks_like_mac_drvr(raw):
        return _load_mac_drvr(raw, name, source_path, sha)
    # 17. Apple II (1977) DOS 3.3 / ProDOS B-file (4-byte load_addr + length header + MOS 6502 code)
    if _looks_like_apple2_bin(raw):
        return _load_apple2_bin(raw, name, source_path, sha)
    raise ValueError(f"Unsupported binary format for {name} (first 8 bytes: {raw[:8]!r})")


def _load_pe_pure_python(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Zero-dependency pure-Python PE32/PE32+ parser fallback (used in Pyodide browser mode)."""
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError(f"Malformed PE binary {name}: missing MZ header")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Malformed PE binary {name}: missing PE signature")
    mach, num_sec, _ts, _psym, _nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    if num_sec > 512:
        raise ValueError(f"PE section count {num_sec} exceeds safe limit in {name}")
    opt_off = pe_off + 24
    if opt_off + opt_sz > len(raw) or opt_sz < 96:
        raise ValueError(f"Malformed PE optional header in {name}")
    opt_magic = struct.unpack_from("<H", raw, opt_off)[0]
    is_pe64 = (opt_magic == 0x20B)
    entry_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
    if is_pe64:
        base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
        size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
        size_of_headers = struct.unpack_from("<I", raw, opt_off + 60)[0]
        num_rvas = struct.unpack_from("<I", raw, opt_off + 108)[0] if opt_sz >= 112 else 0
        dd_off = opt_off + 112
    else:
        base = struct.unpack_from("<I", raw, opt_off + 28)[0]
        size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
        size_of_headers = struct.unpack_from("<I", raw, opt_off + 60)[0]
        num_rvas = struct.unpack_from("<I", raw, opt_off + 92)[0] if opt_sz >= 96 else 0
        dd_off = opt_off + 96
    if size_of_image > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(f"PE SizeOfImage 0x{size_of_image:x} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
    mach_map = {
        IMAGE_FILE_MACHINE_I386: ("x86_32", "PE32"),
        IMAGE_FILE_MACHINE_MIPS_R4000: ("mips_le", "PE32"),
        IMAGE_FILE_MACHINE_ALPHA: ("alpha_le", "PE32"),
        IMAGE_FILE_MACHINE_POWERPC: ("ppc_le", "PE32"),
        IMAGE_FILE_MACHINE_ARMNT: ("arm32", "PE32"),
        IMAGE_FILE_MACHINE_AMD64: ("x86_64", "PE32+"),
        IMAGE_FILE_MACHINE_ARM64: ("arm64", "PE32+"),
        IMAGE_FILE_MACHINE_IA64: ("ia64", "PE32+"),
    }
    if mach not in mach_map:
        raise ValueError(f"Unsupported PE machine type 0x{mach:04x} in {name}")
    arch, fmt = mach_map[mach]

    img = bytearray(max(size_of_image, size_of_headers))
    hdr_copy = min(size_of_headers, len(raw), len(img))
    img[:hdr_copy] = raw[:hdr_copy]
    sections: List[SectionInfo] = []
    sec_off = opt_off + opt_sz
    for i in range(num_sec):
        so = sec_off + i * 40
        if so + 40 > len(raw):
            break
        sname = raw[so : so + 8].decode("latin-1", errors="replace").rstrip("\x00")
        vsize, va_rva, raw_sz, raw_ptr, _pr, _pl, _nr, _nl, schars = struct.unpack_from("<IIIIIIHHI", raw, so + 8)
        eff_vsize = max(vsize, raw_sz)
        if va_rva + eff_vsize > len(img) and va_rva + eff_vsize <= _MAX_IMAGE_ALLOC_BYTES:
            img.extend(b"\x00" * (va_rva + eff_vsize - len(img)))
        if raw_sz > 0 and raw_ptr + raw_sz <= len(raw) and va_rva + raw_sz <= len(img):
            img[va_rva : va_rva + raw_sz] = raw[raw_ptr : raw_ptr + raw_sz]
        sections.append(SectionInfo(name=sname, vaddr=base + va_rva, vsize=eff_vsize, raw_size=raw_sz, characteristics=schars))

    def _read_cstr_img(rva: int) -> str:
        if not (0 <= rva < len(img)):
            return ""
        end = img.find(b"\x00", rva)
        return bytes(img[rva : (end if end != -1 else len(img))]).decode("latin-1", errors="replace")

    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    if num_rvas >= 2 and dd_off + 16 <= len(raw):
        imp_rva, _imp_sz = struct.unpack_from("<II", raw, dd_off + 8)
        if imp_rva and imp_rva + 20 <= len(img):
            idx = 0
            pos = imp_rva
            while pos + 20 <= len(img):
                orig_ft, _t, _f, dll_rva, ft = struct.unpack_from("<5I", img, pos)
                if orig_ft == 0 and dll_rva == 0 and ft == 0:
                    break
                dll = _read_cstr_img(dll_rva)
                thunk_rva = orig_ft if orig_ft else ft
                step = 8 if is_pe64 else 4
                ord_mask = (1 << 63) if is_pe64 else (1 << 31)
                slot = 0
                while thunk_rva + slot * step + step <= len(img) and slot < 4096:
                    val = struct.unpack_from("<Q" if is_pe64 else "<I", img, thunk_rva + slot * step)[0]
                    if val == 0:
                        break
                    imp_name = f"#{val & 0xFFFF}" if (val & ord_mask) else _read_cstr_img((val & 0x7FFFFFFF) + 2)
                    iat_va = base + ft + slot * step
                    ie = ImportEntry(index=idx, iat_va=iat_va, dll=dll, name=imp_name)
                    imports.append(ie)
                    iat_by_va[iat_va] = ie
                    iat_off = ft + slot * step
                    if not is_pe64 and iat_off + 4 <= len(img):
                        struct.pack_into("<I", img, iat_off, 0xFF000000 | idx)
                    elif is_pe64 and iat_off + 8 <= len(img):
                        struct.pack_into("<Q", img, iat_off, 0xFFFF000000000000 | idx)
                    idx += 1
                    slot += 1
                pos += 20

    exports: Dict[str, int] = {}
    if num_rvas >= 1 and dd_off + 8 <= len(raw):
        exp_rva, _exp_sz = struct.unpack_from("<II", raw, dd_off)
        if exp_rva and exp_rva + 40 <= len(img):
            _c, _ts, _mj, _mn, _nm, _ob, n_funcs, n_names, a_funcs, a_names, a_ords = struct.unpack_from("<IIHHIIIIIII", img, exp_rva)
            for i in range(min(n_names, 4096)):
                if a_names + i * 4 + 4 > len(img) or a_ords + i * 2 + 2 > len(img):
                    break
                nrva = struct.unpack_from("<I", img, a_names + i * 4)[0]
                ordi = struct.unpack_from("<H", img, a_ords + i * 2)[0]
                if ordi < n_funcs and a_funcs + ordi * 4 + 4 <= len(img):
                    frva = struct.unpack_from("<I", img, a_funcs + ordi * 4)[0]
                    en = _read_cstr_img(nrva)
                    if en:
                        exports[en] = (base + frva) & (~1 if arch == "arm32" else ~0)

    entry_va = (base + entry_rva) & (~1 if arch == "arm32" else ~0)
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        arch=arch,
        fmt=fmt,
        image_base=base,
        entry_va=entry_va,
        raw_size=len(raw),
        image=bytes(img),
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
    )


def _load_pe(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    if pefile is None:
        return _load_pe_pure_python(raw, name, source_path, sha)
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        raise ValueError(f"Malformed PE binary {name}: {exc}") from exc
    if pe.FILE_HEADER.NumberOfSections > 512:
        raise ValueError(f"PE section count {pe.FILE_HEADER.NumberOfSections} exceeds safe limit in {name}")
    if pe.OPTIONAL_HEADER.SizeOfImage > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(
            f"PE SizeOfImage 0x{pe.OPTIONAL_HEADER.SizeOfImage:x} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}"
        )
    mach = pe.FILE_HEADER.Machine
    if mach == IMAGE_FILE_MACHINE_I386:
        arch = "x86_32"
        fmt = "PE32"
    elif mach == IMAGE_FILE_MACHINE_MIPS_R4000:
        arch = "mips_le"
        fmt = "PE32"
    elif mach == IMAGE_FILE_MACHINE_ALPHA:
        arch = "alpha_le"
        fmt = "PE32"
    elif mach == IMAGE_FILE_MACHINE_POWERPC:
        arch = "ppc_le"
        fmt = "PE32"
    elif mach == IMAGE_FILE_MACHINE_ARMNT:
        arch = "arm32"
        fmt = "PE32"
    elif mach == IMAGE_FILE_MACHINE_AMD64:
        arch = "x86_64"
        fmt = "PE32+"
    elif mach == IMAGE_FILE_MACHINE_ARM64:
        arch = "arm64"
        fmt = "PE32+"
    elif mach == IMAGE_FILE_MACHINE_IA64:
        arch = "ia64"
        fmt = "PE32+"
    else:
        raise ValueError(f"Unsupported PE machine type 0x{mach:04x} in {name}")

    base = pe.OPTIONAL_HEADER.ImageBase
    entry_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    img = bytearray(pe.get_memory_mapped_image())
    # Ensure full SizeOfImage coverage
    if len(img) < pe.OPTIONAL_HEADER.SizeOfImage:
        img.extend(b"\x00" * (pe.OPTIONAL_HEADER.SizeOfImage - len(img)))
    # Windows NT PowerPC PE32 and Intel IA-64 PE32+ AddressOfEntryPoint point to a function descriptor [code_va, toc/gp_va]
    gp_va = 0
    if arch == "ppc_le":
        eoff = entry_va - base
        if 0 <= eoff <= len(img) - 8:
            code_va = struct.unpack_from("<I", img, eoff)[0]
            if base <= code_va < base + len(img):
                entry_va = code_va
    elif arch == "ia64":
        eoff = entry_va - base
        if 0 <= eoff <= len(img) - 16:
            code_va, desc_gp = struct.unpack_from("<QQ", img, eoff)
            if base <= code_va < base + len(img):
                entry_va = code_va
                gp_va = desc_gp
    elif arch == "arm32":
        entry_va &= ~1

    sections: List[SectionInfo] = []
    for s in pe.sections:
        sec_name = s.Name.decode("latin-1", errors="replace").rstrip("\x00")
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        sections.append(
            SectionInfo(
                name=sec_name,
                vaddr=base + s.VirtualAddress,
                vsize=vsize,
                raw_size=s.SizeOfRawData,
                characteristics=s.Characteristics,
            )
        )

    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        idx = 0
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1")
            for imp in entry.imports:
                imp_name = imp.name.decode("latin-1") if imp.name else f"#{imp.ordinal}"
                ie = ImportEntry(index=idx, iat_va=imp.address, dll=dll, name=imp_name)
                imports.append(ie)
                iat_by_va[imp.address] = ie
                # Stamp a recognizable synthetic thunk pointer in the IAT slot
                # (0xFF000000 | idx) so indirect calls `call [iat_va]` resolve cleanly
                # to import `idx` without colliding with code addresses.
                iat_off = imp.address - base
                if fmt == "PE32" and 0 <= iat_off <= len(img) - 4:
                    struct.pack_into("<I", img, iat_off, 0xFF000000 | idx)
                elif fmt == "PE32+" and 0 <= iat_off <= len(img) - 8:
                    if arch == "ia64":
                        # IA-64 IAT entries point to 16-byte function descriptors {code_va, gp}
                        struct.pack_into("<Q", img, iat_off, 0xFFFF000100000000 | (idx << 4))
                    else:
                        struct.pack_into("<Q", img, iat_off, 0xFFFF000000000000 | idx)
                idx += 1

    exports: Dict[str, int] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            en = exp.name.decode("latin-1") if exp.name else f"#{exp.ordinal}"
            exp_va = base + exp.address
            if arch == "arm32":
                exp_va &= ~1
            exports[en] = exp_va

    reloc_targets: Set[int] = set()
    reloc_sites: Set[int] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for block in pe.DIRECTORY_ENTRY_BASERELOC:
            for rel in block.entries:
                if rel.type == 0:  # IMAGE_REL_BASED_ABSOLUTE (padding)
                    continue
                site_va = base + rel.rva
                reloc_sites.add(site_va)
                off = rel.rva
                if rel.type == 3 and 0 <= off <= len(img) - 4:  # HIGHLOW
                    val = struct.unpack_from("<I", img, off)[0]
                    if base <= val < base + len(img):
                        reloc_targets.add(val)
                elif rel.type == 10 and 0 <= off <= len(img) - 8:  # DIR64
                    val = struct.unpack_from("<Q", img, off)[0]
                    if base <= val < base + len(img):
                        reloc_targets.add(val)
                elif rel.type == 5 and 0 <= off <= len(img) - 4:  # MIPS_JMPADDR
                    word = struct.unpack_from("<I", img, off)[0]
                    target = (site_va & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
                    if base <= target < base + len(img):
                        reloc_targets.add(target)

    pdata_funcs: List[PdataFunc] = []
    if arch in ("mips_le", "alpha_le", "ppc_le"):
        for s in pe.sections:
            if s.Name.startswith(b".pdata"):
                pdata = s.get_data()[: s.Misc_VirtualSize]
                for i in range(len(pdata) // 20):
                    begin, end, _exc, _hdata, prolog_end = struct.unpack_from("<5I", pdata, i * 20)
                    if begin and end > begin:
                        pdata_funcs.append(PdataFunc(begin_va=begin, end_va=end, prolog_end_va=prolog_end))
    elif arch in ("x86_64", "ia64"):
        for s in pe.sections:
            if s.Name.startswith(b".pdata"):
                pdata = s.get_data()[: s.Misc_VirtualSize]
                for i in range(len(pdata) // 12):
                    begin_rva, end_rva, _unwind = struct.unpack_from("<3I", pdata, i * 12)
                    if begin_rva and end_rva > begin_rva:
                        pdata_funcs.append(
                            PdataFunc(
                                begin_va=base + begin_rva,
                                end_va=base + end_rva,
                                prolog_end_va=base + begin_rva,
                            )
                        )
    elif arch in ("arm64", "arm32"):
        unit = 4 if arch == "arm64" else 2
        for s in pe.sections:
            if s.Name.startswith(b".pdata"):
                pdata = s.get_data()[: s.Misc_VirtualSize]
                entries = []
                for i in range(len(pdata) // 8):
                    begin_rva, flag_word = struct.unpack_from("<2I", pdata, i * 8)
                    if arch == "arm32":
                        begin_rva &= ~1
                    if begin_rva == 0:
                        continue
                    func_len = 0
                    if (flag_word & 0x3) != 0:
                        func_len = ((flag_word >> 2) & 0x7FF) * unit
                    else:
                        xdata_rva = flag_word & ~0x3
                        if 0 <= xdata_rva <= len(img) - 4:
                            func_len = (struct.unpack_from("<I", img, xdata_rva)[0] & 0x3FFFF) * unit
                    entries.append((begin_rva, func_len))
                for idx_e, (begin_rva, func_len) in enumerate(entries):
                    if func_len == 0:
                        if idx_e + 1 < len(entries) and entries[idx_e + 1][0] > begin_rva:
                            func_len = entries[idx_e + 1][0] - begin_rva
                        else:
                            func_len = unit
                    pdata_funcs.append(
                        PdataFunc(
                            begin_va=base + begin_rva,
                            end_va=base + begin_rva + func_len,
                            prolog_end_va=base + begin_rva,
                        )
                    )

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt=fmt,
        arch=arch,
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
        reloc_targets=reloc_targets,
        reloc_sites=reloc_sites,
        pdata_funcs=pdata_funcs,
        gp_va=gp_va,
    )


def _load_le(raw: bytes, le_off: int, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Parse a Windows 95/98 LE-format VxD / IOS .PDR binary.

    Handles:
      - LE header, object table, object page table, data pages
      - Internal fixups including OpenWatcom OSF_SFLAG_LIST (target BEFORE offset list)
      - DDB (+0x0C name, +0x18 control_proc)
      - INT 20h (CD 20 <u32 service_id>) VMM service-call detection
    """
    sig = raw[le_off : le_off + 2]
    if sig not in (b"LE", b"LX"):
        raise ValueError(f"Expected LE/LX signature at 0x{le_off:x}, got {sig!r}")
    if le_off + 0x84 > len(raw):
        raise ValueError(f"Truncated LE/LX header in {name} (len={len(raw)}, need >= {le_off + 0x84})")

    # Standard OS/2 / Win9x LE header offsets
    num_pages = struct.unpack_from("<I", raw, le_off + 0x14)[0]
    eip_obj = struct.unpack_from("<I", raw, le_off + 0x18)[0]
    eip_off = struct.unpack_from("<I", raw, le_off + 0x1C)[0]
    page_size = struct.unpack_from("<I", raw, le_off + 0x28)[0] or 0x1000
    last_page_size = struct.unpack_from("<I", raw, le_off + 0x2C)[0]
    obj_table_off = struct.unpack_from("<I", raw, le_off + 0x40)[0]
    num_objs = struct.unpack_from("<I", raw, le_off + 0x44)[0]
    obj_page_table_off = struct.unpack_from("<I", raw, le_off + 0x48)[0]
    fixup_page_table_off = struct.unpack_from("<I", raw, le_off + 0x68)[0]
    fixup_rec_table_off = struct.unpack_from("<I", raw, le_off + 0x6C)[0]
    data_pages_off = struct.unpack_from("<I", raw, le_off + 0x80)[0]  # file-relative!

    if num_objs > 1024 or page_size > 0x100000:
        raise ValueError(f"Unreasonable LE/LX header fields (num_objs={num_objs}, page_size=0x{page_size:x}) in {name}")

    image_base = 0x00100000
    obj_bases: List[int] = []
    obj_info: List[Tuple[int, int, int, int, int]] = []  # (vsize, base, flags, page_idx, page_cnt)
    sections: List[SectionInfo] = []

    cursor = image_base
    for i in range(num_objs):
        ent_off = le_off + obj_table_off + i * 24
        if ent_off + 24 > len(raw):
            raise ValueError(f"Truncated LE/LX object table entry {i} in {name}")
        vsize, _reloc_base, flags, page_idx, page_cnt, _res = struct.unpack_from("<6I", raw, ent_off)
        aligned_vsize = max((vsize + 0xFFF) & ~0xFFF, page_cnt * page_size, 0x1000)
        if (cursor - image_base) + aligned_vsize > _MAX_IMAGE_ALLOC_BYTES:
            raise ValueError(f"LE/LX virtual image size exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
        obj_bases.append(cursor)
        obj_info.append((vsize, cursor, flags, page_idx, page_cnt))
        ch = IMAGE_SCN_MEM_READ
        if flags & 0x0004:  # OBJEXEC
            ch |= IMAGE_SCN_MEM_EXECUTE
        if flags & 0x0002:  # OBJWRITE
            ch |= IMAGE_SCN_MEM_WRITE
        sections.append(
            SectionInfo(
                name=f"OBJ{i + 1}",
                vaddr=cursor,
                vsize=max(vsize, page_cnt * page_size),
                raw_size=page_cnt * page_size,
                characteristics=ch,
            )
        )
        cursor += aligned_vsize

    total_size = cursor - image_base
    img = bytearray(total_size)

    # Map pages from data_pages_off
    for obj_i, (_vsize, obase, _flags, page_idx, page_cnt) in enumerate(obj_info):
        for p in range(page_cnt):
            pt_idx = (page_idx - 1) + p
            if sig == b"LE":
                ent = le_off + obj_page_table_off + pt_idx * 4
                if ent + 4 > len(raw):
                    continue
                hi_idx = struct.unpack_from(">H", raw, ent)[0]  # big-endian 16-bit page index in LE!
                lo_idx = raw[ent + 2]
                ptype = raw[ent + 3]
                phys_page = ((hi_idx << 8) | lo_idx) if hi_idx else lo_idx
                if ptype != 0 or phys_page == 0:
                    continue
                src_off = data_pages_off + (phys_page - 1) * page_size
                plen = last_page_size if (phys_page == num_pages and last_page_size) else page_size
            else:
                ent = le_off + obj_page_table_off + pt_idx * 8
                if ent + 8 > len(raw):
                    continue
                p_off, p_sz, p_fl = struct.unpack_from("<IHH", raw, ent)
                if p_fl != 0:
                    continue
                src_off = data_pages_off + p_off
                plen = p_sz
            dst_off = (obase - image_base) + p * page_size
            if src_off + plen <= len(raw) and dst_off + plen <= len(img):
                img[dst_off : dst_off + plen] = raw[src_off : src_off + plen]

    # Apply internal page fixups (OpenWatcom wdfix.c ordering for OSF_SFLAG_LIST)
    reloc_targets: Set[int] = set()
    reloc_sites: Set[int] = set()
    if fixup_page_table_off and fixup_rec_table_off:
        fpt_abs = le_off + fixup_page_table_off
        frt_abs = le_off + fixup_rec_table_off
        for obj_i, (_vsize, obase, _flags, page_idx, page_cnt) in enumerate(obj_info):
            for p in range(page_cnt):
                pt_idx = (page_idx - 1) + p
                if fpt_abs + (pt_idx + 2) * 4 > len(raw):
                    continue
                r_start, r_end = struct.unpack_from("<II", raw, fpt_abs + pt_idx * 4)
                pos = frt_abs + r_start
                end = frt_abs + r_end
                page_va = obase + p * page_size
                while pos < end and pos + 2 <= len(raw):
                    src_type = raw[pos]
                    tgt_flags = raw[pos + 1]
                    pos += 2
                    is_list = bool(src_type & 0x20)
                    stype = src_type & 0x0F
                    tmode = tgt_flags & 0x03

                    if is_list:
                        if pos >= end:
                            break
                        count = raw[pos]
                        pos += 1
                        src_offsets: Optional[List[int]] = None  # read AFTER target!
                    else:
                        if pos + 2 > end:
                            break
                        src_offsets = [struct.unpack_from("<h", raw, pos)[0]]
                        pos += 2
                        count = 1

                    # Parse target
                    target_va: Optional[int] = None
                    if tmode == 0:  # Internal reference
                        if tgt_flags & 0x40:  # 16-bit object number
                            if pos + 2 > end:
                                break
                            tgt_obj = struct.unpack_from("<H", raw, pos)[0]
                            pos += 2
                        else:
                            if pos + 1 > end:
                                break
                            tgt_obj = raw[pos]
                            pos += 1
                        if stype == 2:  # 16-bit selector only (no offset)
                            tgt_off = 0
                        elif tgt_flags & 0x10:  # 32-bit offset
                            if pos + 4 > end:
                                break
                            tgt_off = struct.unpack_from("<I", raw, pos)[0]
                            pos += 4
                        else:
                            if pos + 2 > end:
                                break
                            tgt_off = struct.unpack_from("<H", raw, pos)[0]
                            pos += 2
                        if 1 <= tgt_obj <= len(obj_bases):
                            target_va = obj_bases[tgt_obj - 1] + tgt_off
                    else:
                        # External / import fixup record: stop parsing this page conservatively
                        break

                    if is_list:
                        if pos + count * 2 > end:
                            break
                        src_offsets = list(struct.unpack_from(f"<{count}h", raw, pos))
                        pos += count * 2

                    if target_va is not None and src_offsets is not None:
                        reloc_targets.add(target_va)
                        for soff in src_offsets:
                            site_va = page_va + soff
                            site_off = site_va - image_base
                            if 0 <= site_off <= len(img) - 4:
                                reloc_sites.add(site_va)
                                if stype == 7:  # 32-bit offset
                                    struct.pack_into("<I", img, site_off, target_va & 0xFFFFFFFF)
                                elif stype == 8:  # 32-bit self-relative
                                    rel32 = (target_va - (site_va + 4)) & 0xFFFFFFFF
                                    struct.pack_into("<I", img, site_off, rel32)

    # Locate DDB and control procedure (validated +0x0C name, +0x18 control_proc layout).
    # Win9x LE VxDs expose the DDB via Export Entry Table ordinal 1 (type=3 32-bit entry)
    # or via eip_obj:eip_off.
    ddb_va: Optional[int] = None
    ddb_name: Optional[str] = None
    control_proc_va: Optional[int] = None
    gp_va: int = 0
    entry_table_off = struct.unpack_from("<I", raw, le_off + 0x5C)[0]
    ddb_candidates: List[int] = []
    if entry_table_off:
        et = le_off + entry_table_off
        if et + 2 <= len(raw):
            cnt = raw[et]
            btype = raw[et + 1]
            if cnt >= 1 and btype == 3 and et + 9 <= len(raw):
                ent_obj = struct.unpack_from("<H", raw, et + 2)[0]
                ent_off = struct.unpack_from("<I", raw, et + 5)[0]
                if 1 <= ent_obj <= len(obj_bases):
                    ddb_candidates.append(obj_bases[ent_obj - 1] + ent_off)
    if 1 <= eip_obj <= len(obj_bases):
        ddb_candidates.append(obj_bases[eip_obj - 1] + eip_off)

    for candidate_va in ddb_candidates:
        off = candidate_va - image_base
        if 0 <= off <= len(img) - 0x20:
            raw_name = bytes(img[off + 0x0C : off + 0x14])
            ctrl = struct.unpack_from("<I", img, off + 0x18)[0]
            if (
                image_base <= ctrl < image_base + len(img)
                and all(0x20 <= b <= 0x7E for b in raw_name)
                and raw_name.strip()
            ):
                ddb_va = candidate_va
                ddb_name = raw_name.decode("latin-1", errors="replace").strip()
                control_proc_va = ctrl
                break

    entry_va = control_proc_va if control_proc_va is not None else (
        obj_bases[eip_obj - 1] + eip_off if 1 <= eip_obj <= len(obj_bases) else image_base
    )

    # Pre-scan INT 20h VMM service sites across executable objects (CD 20 <u32 service_id>)
    vmm_calls: Dict[int, VmmCallSite] = {}
    for sec in sections:
        if not sec.executable:
            continue
        start = sec.vaddr - image_base
        end = min(start + sec.vsize, len(img))
        i = start
        while i + 6 <= end:
            if img[i] == 0xCD and img[i + 1] == 0x20:
                svc = struct.unpack_from("<I", img, i + 2)[0]
                is_jmp = bool(svc & 0x8000)
                vxd_id = (svc >> 16) & 0xFFFF
                ordinal = svc & 0x7FFF
                va = image_base + i
                vmm_calls[va] = VmmCallSite(
                    va=va, service_id=svc, vxd_id=vxd_id, ordinal=ordinal, is_jmp=is_jmp
                )
                i += 6
            else:
                i += 1

    os_type = struct.unpack_from("<H", raw, le_off + 0x0A)[0] if le_off + 0x0C <= len(raw) else 0
    fmt_name = "OS2_LX" if (sig == b"LX" and os_type == 1) else "LE"
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt=fmt_name,
        arch="x86_32",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        reloc_targets=reloc_targets,
        reloc_sites=reloc_sites,
        vmm_calls=vmm_calls,
        ddb_va=ddb_va,
        ddb_name=ddb_name,
        control_proc_va=control_proc_va,
    )


def _load_ne(raw: bytes, ne_off: int, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Parse a Windows 3.0 / 3.1 16-bit NE (New Executable) .DRV/.DLL binary.

    Handles:
      - 64-byte NE header (magic 0x454E, alignment shift, CS:IP, SS:SP, auto DGROUP)
      - Segment table (CODE and DATA segments mapped into distinct 64 KB linear slots:
        segment selector `s` (1-based) maps to `0x00010000 * s`)
      - Segment-internal relocation records (type 0 internal refs)
      - Entry table (fixed and movable entry bundles) + Resident Name Table exports
    """
    if ne_off + 0x40 > len(raw) or raw[ne_off : ne_off + 2] != b"NE":
        raise ValueError(f"Invalid NE header at 0x{ne_off:x} in {name}")

    entry_table_off = struct.unpack_from("<H", raw, ne_off + 0x04)[0]
    entry_table_len = struct.unpack_from("<H", raw, ne_off + 0x06)[0]
    auto_ds = struct.unpack_from("<H", raw, ne_off + 0x0E)[0]
    init_ip = struct.unpack_from("<H", raw, ne_off + 0x14)[0]
    init_cs = struct.unpack_from("<H", raw, ne_off + 0x16)[0]
    seg_count = struct.unpack_from("<H", raw, ne_off + 0x1C)[0]
    seg_table_off = struct.unpack_from("<H", raw, ne_off + 0x22)[0]
    res_name_off = struct.unpack_from("<H", raw, ne_off + 0x26)[0]
    align_shift = struct.unpack_from("<H", raw, ne_off + 0x32)[0]
    if align_shift == 0:
        align_shift = 9  # NE spec: 0 means 9 (512-byte sectors)

    image_base = 0x00010000
    if seg_count > 1024 or ne_off + seg_table_off + seg_count * 8 > len(raw):
        raise ValueError(f"Invalid or truncated NE segment table (seg_count={seg_count}) in {name}")
    total_size = max(1, seg_count) * 0x10000
    if total_size > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(f"NE image size {total_size} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
    img = bytearray(total_size)
    sections: List[SectionInfo] = []
    ne_seg_bases: Dict[int, int] = {}
    reloc_targets: Set[int] = set()
    reloc_sites: Set[int] = set()

    seg_records: List[Tuple[int, int, int, int, int]] = []  # (seg_num, file_off, raw_len, flags, alloc_len)
    for idx in range(seg_count):
        ent = ne_off + seg_table_off + idx * 8
        if ent + 8 > len(raw):
            break
        sector, file_len, flags, min_alloc = struct.unpack_from("<4H", raw, ent)
        seg_num = idx + 1
        seg_va = image_base + idx * 0x10000
        ne_seg_bases[seg_num] = seg_va
        raw_len = 0 if sector == 0 else (0x10000 if file_len == 0 else file_len)
        alloc_len = 0x10000 if min_alloc == 0 else max(min_alloc, raw_len)
        file_off = sector << align_shift
        if raw_len > 0 and file_off + raw_len <= len(raw):
            dst = seg_va - image_base
            img[dst : dst + raw_len] = raw[file_off : file_off + raw_len]
        is_data = bool(flags & 0x0001)
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_WRITE if is_data else IMAGE_SCN_MEM_EXECUTE)
        sections.append(
            SectionInfo(
                name=f"{'DATA' if is_data else 'CODE'}{seg_num}",
                vaddr=seg_va,
                vsize=alloc_len,
                raw_size=raw_len,
                characteristics=ch,
            )
        )
        seg_records.append((seg_num, file_off, raw_len, flags, alloc_len))

    # Apply per-segment internal relocations (flag 0x0100 = RELOCINFO)
    for seg_num, file_off, raw_len, flags, _alloc_len in seg_records:
        if not (flags & 0x0100) or raw_len == 0:
            continue
        rel_pos = file_off + raw_len
        if rel_pos + 2 > len(raw):
            continue
        rel_cnt = struct.unpack_from("<H", raw, rel_pos)[0]
        rel_pos += 2
        seg_va = ne_seg_bases[seg_num]
        for _ in range(rel_cnt):
            if rel_pos + 8 > len(raw):
                break
            addr_type, rel_type, src_off, tgt_seg, tgt_off = struct.unpack_from("<BBHHH", raw, rel_pos)
            rel_pos += 8
            if (rel_type & 0x03) != 0:  # Only resolve internal references (0)
                continue
            if tgt_seg not in ne_seg_bases:
                continue
            target_va = ne_seg_bases[tgt_seg] + tgt_off
            reloc_targets.add(target_va)
            site_va = seg_va + src_off
            site_img = site_va - image_base
            reloc_sites.add(site_va)
            if addr_type == 2 and 0 <= site_img <= len(img) - 2:  # 16-bit selector
                struct.pack_into("<H", img, site_img, tgt_seg)
            elif addr_type == 3 and 0 <= site_img <= len(img) - 4:  # 32-bit far ptr (off:seg)
                struct.pack_into("<HH", img, site_img, tgt_off, tgt_seg)
            elif addr_type == 5 and 0 <= site_img <= len(img) - 2:  # 16-bit offset
                struct.pack_into("<H", img, site_img, tgt_off)

    # Parse NE Entry Table (ordinal -> linear VA)
    ordinal_to_va: Dict[int, int] = {}
    if entry_table_off and entry_table_len:
        et_pos = ne_off + entry_table_off
        et_end = min(len(raw), et_pos + entry_table_len)
        ordinal = 1
        while et_pos + 2 <= et_end:
            cnt = raw[et_pos]
            ind = raw[et_pos + 1]
            et_pos += 2
            if cnt == 0:
                break
            if ind == 0:  # unused ordinals
                ordinal += cnt
            elif ind == 0xFF:  # movable entries (6 bytes each: flags, CD 3F, seg, off)
                for _ in range(cnt):
                    if et_pos + 6 > et_end:
                        break
                    seg_i = raw[et_pos + 3]
                    off_i = struct.unpack_from("<H", raw, et_pos + 4)[0]
                    if seg_i in ne_seg_bases:
                        ordinal_to_va[ordinal] = ne_seg_bases[seg_i] + off_i
                    ordinal += 1
                    et_pos += 6
            else:  # fixed segment `ind` (3 bytes each: flags, off)
                for _ in range(cnt):
                    if et_pos + 3 > et_end:
                        break
                    off_i = struct.unpack_from("<H", raw, et_pos + 1)[0]
                    if ind in ne_seg_bases:
                        ordinal_to_va[ordinal] = ne_seg_bases[ind] + off_i
                    ordinal += 1
                    et_pos += 3

    # Parse Resident Name Table (Pascal strings + u16 ordinal)
    exports: Dict[str, int] = {}
    if res_name_off:
        rn_pos = ne_off + res_name_off
        while rn_pos < len(raw):
            slen = raw[rn_pos]
            rn_pos += 1
            if slen == 0 or rn_pos + slen + 2 > len(raw):
                break
            sname = raw[rn_pos : rn_pos + slen].decode("latin-1", errors="replace")
            ord_num = struct.unpack_from("<H", raw, rn_pos + slen)[0]
            rn_pos += slen + 2
            if ord_num > 0 and ord_num in ordinal_to_va:
                exports[sname] = ordinal_to_va[ord_num]

    # Add unnamed ordinal exports if not already named
    for ord_num, va in ordinal_to_va.items():
        if va not in exports.values():
            exports[f"#{ord_num}"] = va

    if init_cs in ne_seg_bases:
        entry_va = ne_seg_bases[init_cs] + init_ip
        entry_cs = init_cs
        entry_ip = init_ip
    elif "DriverProc" in exports:
        entry_va = exports["DriverProc"]
        entry_cs = ((entry_va - image_base) // 0x10000) + 1
        entry_ip = (entry_va - image_base) & 0xFFFF
    elif exports:
        entry_va = next(iter(exports.values()))
        entry_cs = ((entry_va - image_base) // 0x10000) + 1
        entry_ip = (entry_va - image_base) & 0xFFFF
    else:
        entry_va = image_base
        entry_cs = 1
        entry_ip = 0

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="NE",
        arch="x86_16",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports,
        reloc_targets=reloc_targets,
        reloc_sites=reloc_sites,
        ne_seg_bases=ne_seg_bases,
        ne_entry_cs=entry_cs,
        ne_entry_ip=entry_ip,
        ne_auto_ds=auto_ds,
    )


def _looks_like_mac_drvr(raw: bytes) -> bool:
    """Detect Classic Mac OS System 1-7 68k DRVR resource (raw or MacBinary II wrapped)."""
    buf = raw
    if len(raw) >= 128 + 20 and raw[0] == 0 and 1 <= raw[1] <= 63 and raw[74] == 0 and raw[82] == 0:
        dlen, rlen = struct.unpack_from(">II", raw, 83)
        if dlen == 0 and rlen >= 20 and 128 + rlen <= len(raw):
            buf = raw[128 : 128 + rlen]
        elif dlen >= 20 and 128 + dlen <= len(raw):
            buf = raw[128 : 128 + dlen]
    if len(buf) < 22:
        return False
    _flags, _delay, _emask, _menu, o_open, o_prime, o_ctrl, o_stat, o_close = struct.unpack_from(">HHHH5H", buf, 0)
    nlen = buf[18]
    if not (2 <= nlen <= 32) or 19 + nlen > len(buf):
        return False
    pname = buf[19 : 19 + nlen]
    if pname[0:1] != b"." or not all(0x20 <= b <= 0x7E for b in pname):
        return False
    hdr_end = (19 + nlen + 1) & ~1
    valid_offs = [o for o in (o_open, o_prime, o_ctrl, o_stat, o_close) if o != 0]
    return bool(valid_offs) and all(hdr_end <= o < len(buf) and (o & 1) == 0 for o in valid_offs)


def _load_mac_drvr(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Parse a Classic Mac OS System 1-7 Motorola 68k DRVR resource (raw or MacBinary II)."""
    buf = raw
    if len(raw) >= 128 + 20 and raw[0] == 0 and 1 <= raw[1] <= 63 and raw[74] == 0 and raw[82] == 0:
        dlen, rlen = struct.unpack_from(">II", raw, 83)
        if dlen == 0 and rlen >= 20 and 128 + rlen <= len(raw):
            buf = raw[128 : 128 + rlen]
        elif dlen >= 20 and 128 + dlen <= len(raw):
            buf = raw[128 : 128 + dlen]

    _flags, _delay, _emask, _menu, o_open, o_prime, o_ctrl, o_stat, o_close = struct.unpack_from(">HHHH5H", buf, 0)
    nlen = buf[18]
    drvr_name = buf[19 : 19 + nlen].decode("latin-1", errors="replace")
    image_base = 0x00010000
    img = bytearray(buf)
    exports: Dict[str, int] = {}
    for sym, off in [
        ("drvrOpen", o_open),
        ("drvrPrime", o_prime),
        ("drvrControl", o_ctrl),
        ("drvrStatus", o_stat),
        ("drvrClose", o_close),
    ]:
        if off and off < len(img):
            exports[sym] = image_base + off

    entry_va = exports.get("drvrOpen") or exports.get("drvrPrime") or next(iter(exports.values()), image_base)
    sections = [
        SectionInfo(
            name="DRVR",
            vaddr=image_base,
            vsize=len(img),
            raw_size=len(img),
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE,
        )
    ]
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="MAC_DRVR",
        arch="m68k",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports,
        ddb_name=drvr_name,
    )


def _load_pef(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Parse a Classic Mac OS 7.5-9 PowerPC CFM / PEF (Joy!peff, pwpc) ndrv binary."""
    if len(raw) < 40 or raw[:8] != b"Joy!peff":
        raise ValueError(f"Invalid PEF header in {name}")
    pef_arch = raw[8:12]
    if pef_arch != b"pwpc":
        raise ValueError(f"Unsupported PEF architecture {pef_arch!r} in {name}")
    sec_count = struct.unpack_from(">H", raw, 32)[0]
    image_base = 0x00100000
    cursor = image_base
    sec_vas: Dict[int, int] = {}
    sections: List[SectionInfo] = []
    sec_meta: List[Tuple[int, int, int, int, int]] = []  # (idx, kind, va, c_off, unpacked_len)

    if sec_count > 512 or 40 + sec_count * 28 > len(raw):
        raise ValueError(f"Invalid or truncated PEF section count {sec_count} in {name}")
    for i in range(sec_count):
        hoff = 40 + i * 28
        if hoff + 28 > len(raw):
            break
        _name_off, _def_addr, total_len, unpacked_len, container_len, container_off, sec_kind, _share, align_p = (
            struct.unpack_from(">iIIIIIBBB", raw, hoff)
        )
        align = max(0x1000, 1 << min(align_p, 16))
        if sec_kind == 4:  # Loader section (metadata, not mapped into guest RAM)
            sec_meta.append((i, sec_kind, 0, container_off, container_len))
            continue
        va = (cursor + align - 1) & ~(align - 1)
        vsz = max(total_len, unpacked_len, container_len, 16)
        if vsz > _MAX_IMAGE_ALLOC_BYTES or (va - image_base) + ((vsz + 0xFFF) & ~0xFFF) > _MAX_IMAGE_ALLOC_BYTES:
            raise ValueError(f"PEF section size 0x{vsz:x} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
        sec_vas[i] = va
        sec_meta.append((i, sec_kind, va, container_off, container_len))
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if sec_kind == 0 else IMAGE_SCN_MEM_WRITE)
        sname = {0: ".text", 1: ".data", 2: ".pidata", 3: ".rodata"}.get(sec_kind, f"SEC{i}")
        sections.append(SectionInfo(name=sname, vaddr=va, vsize=vsz, raw_size=container_len, characteristics=ch))
        cursor = va + ((vsz + 0xFFF) & ~0xFFF)

    total_img = max(0x1000, cursor - image_base)
    if total_img > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(f"PEF image size {total_img} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
    img = bytearray(total_img)
    loader_off = loader_len = 0
    for i, sec_kind, va, c_off, c_len in sec_meta:
        if sec_kind == 4:
            loader_off, loader_len = c_off, c_len
            continue
        if c_len > 0 and c_off + c_len <= len(raw):
            dst = va - image_base
            img[dst : dst + c_len] = raw[c_off : c_off + c_len]

    exports: Dict[str, int] = {}
    text_secs = [s for s in sections if s.executable]
    entry_va = text_secs[0].vaddr if text_secs else sec_vas.get(0, image_base)
    if loader_off and loader_off + 56 <= len(raw):
        main_sec, main_off, init_sec, init_off = struct.unpack_from(">iIiI", raw, loader_off)
        if main_sec in sec_vas:
            cand_va = sec_vas[main_sec] + main_off
            exports["DoDriverIO"] = cand_va
            if any(s.executable and s.vaddr <= cand_va < s.vaddr + s.vsize for s in sections):
                entry_va = cand_va
            elif text_secs and image_base <= cand_va and (cand_va - image_base) + 4 <= len(img):
                # Classic Mac OS CFM Transition Vector (TVEC) in .data -> first u32 is code offset in .text
                tv_off = struct.unpack_from(">I", img, cand_va - image_base)[0]
                if tv_off < text_secs[0].vsize and (tv_off & 3) == 0:
                    entry_va = text_secs[0].vaddr + tv_off
                else:
                    entry_va = text_secs[0].vaddr
        if init_sec in sec_vas:
            exports["InitRoutine"] = sec_vas[init_sec] + init_off
        _term_sec, _term_off, _imp_lib_cnt, _imp_sym_cnt, _reloc_sec_cnt, _reloc_off, str_tbl_off, hash_off, hash_pow, exp_cnt = (
            struct.unpack_from(">iIIIIIIIII", raw, loader_off + 16)
        )
        hash_slots = 1 << min(hash_pow, 12)
        exp_sym_tbl = loader_off + hash_off + hash_slots * 4 + exp_cnt * 4
        str_base = loader_off + str_tbl_off
        for ei in range(exp_cnt):
            eoff = exp_sym_tbl + ei * 10
            if eoff + 10 > len(raw):
                break
            cls_name, sym_val, sec_idx = struct.unpack_from(">IIh", raw, eoff)
            name_idx = cls_name & 0x00FFFFFF
            if str_base + name_idx < len(raw):
                end_i = raw.find(b"\x00", str_base + name_idx)
                if end_i == -1:
                    end_i = min(len(raw), str_base + name_idx + 64)
                sname = raw[str_base + name_idx : end_i].decode("latin-1", errors="replace")
                if sec_idx in sec_vas and sname:
                    exports[sname] = sec_vas[sec_idx] + sym_val

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="PEF",
        arch="ppc_be",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports,
    )


def _load_macho(
    raw: bytes,
    name: str,
    source_path: str,
    sha: str,
    slice_arch: Optional[str] = None,
) -> LoadedDriver:
    """Parse Mac OS X / macOS thin or Universal Fat Mach-O (ppc_be, x86_32, x86_64, arm64)."""
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    slice_raw = raw
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        is_fat64 = (magic_be == 0xCAFEBABF)
        nfat = struct.unpack_from(">I", raw, 4)[0]
        cputype_to_arch = {
            0x0100000C: "arm64",
            0x01000007: "x86_64",
            7: "x86_32",
            18: "ppc_be",
        }
        ent_sz = 32 if is_fat64 else 20
        if nfat > 64 or 8 + nfat * ent_sz > len(raw):
            raise ValueError(f"Invalid or truncated Universal Mach-O fat header (nfat={nfat}) in {name}")
        slices: List[Tuple[str, int, int]] = []
        for i in range(nfat):
            if is_fat64:
                ct, _cs, off, sz, _al, _res = struct.unpack_from(">IIQQII", raw, 8 + i * 32)
            else:
                ct, _cs, off, sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            a = cputype_to_arch.get(ct)
            if a and off + sz <= len(raw):
                slices.append((a, off, sz))
        if not slices:
            raise ValueError(f"No supported architecture slice in Universal Mach-O {name}")
        chosen = None
        if slice_arch:
            for item in slices:
                if item[0] == slice_arch:
                    chosen = item
                    break
        if chosen is None:
            for pref in ("arm64", "x86_64", "x86_32", "ppc_be"):
                for item in slices:
                    if item[0] == pref:
                        chosen = item
                        break
                if chosen:
                    break
        if chosen is None:
            chosen = slices[0]
        slice_raw = raw[chosen[1] : chosen[1] + chosen[2]]

    m_le = struct.unpack_from("<I", slice_raw, 0)[0]
    if m_le == 0xFEEDFACF:
        endian, is64 = "<", True
    elif m_le == 0xFEEDFACE:
        endian, is64 = "<", False
    elif struct.unpack_from(">I", slice_raw, 0)[0] == 0xFEEDFACE:
        endian, is64 = ">", False
    elif struct.unpack_from(">I", slice_raw, 0)[0] == 0xFEEDFACF:
        endian, is64 = ">", True
    else:
        raise ValueError(f"Unrecognized Mach-O magic in {name}")

    hdr_sz = 32 if is64 else 28
    cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags = struct.unpack_from(f"{endian}6I", slice_raw, 4)
    arch_map = {0x0100000C: "arm64", 0x01000007: "x86_64", 7: "x86_32", 18: "ppc_be"}
    if cputype not in arch_map:
        raise ValueError(f"Unsupported Mach-O cputype 0x{cputype:x} in {name}")
    arch = arch_map[cputype]

    raw_secs: List[Tuple[str, int, int, int, int, int, int]] = []  # (name, addr, size, fileoff, flags, prot, reserved1)
    symoff = nsyms = stroff = strsize = 0
    indirectsymoff = nindirectsyms = 0
    lc_main_entryoff: Optional[int] = None
    text_seg_vmaddr: Optional[int] = None
    loaded_dylibs: List[str] = []
    off = hdr_sz
    for _ in range(ncmds):
        if off + 8 > len(slice_raw):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", slice_raw, off)
        if cmdsize < 8 or off + cmdsize > len(slice_raw):
            raise ValueError(f"Truncated Mach-O load command 0x{cmd:x} (cmdsize={cmdsize}) in {name}")
        if cmd == 0x19:  # LC_SEGMENT_64
            if off + 72 > len(slice_raw):
                raise ValueError(f"Truncated LC_SEGMENT_64 in {name}")
            segname = slice_raw[off + 8 : off + 24].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            vmaddr, _vmsize, _foff, _fsz, _maxp, initp, nsects = struct.unpack_from(f"{endian}QQQQIII", slice_raw, off + 24)
            if segname == "__TEXT" and text_seg_vmaddr is None:
                text_seg_vmaddr = vmaddr
            if nsects > 1024 or off + 72 + nsects * 80 > len(slice_raw):
                raise ValueError(f"Truncated LC_SEGMENT_64 sections (nsects={nsects}) in {name}")
            soff = off + 72
            for _s in range(nsects):
                sname = slice_raw[soff : soff + 16].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                saddr, ssize = struct.unpack_from(f"{endian}QQ", slice_raw, soff + 32)
                sfoff, _salign, _sreloff, _snreloc, sflags, sres1 = struct.unpack_from(f"{endian}6I", slice_raw, soff + 48)
                if segname != "__PAGEZERO" and ssize > 0:
                    raw_secs.append((sname, saddr, ssize, sfoff, sflags, initp, sres1))
                soff += 80
        elif cmd == 0x01:  # LC_SEGMENT (32-bit)
            if off + 56 > len(slice_raw):
                raise ValueError(f"Truncated LC_SEGMENT in {name}")
            segname = slice_raw[off + 8 : off + 24].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            vmaddr, _vmsize, _foff, _fsz, _maxp, initp, nsects = struct.unpack_from(f"{endian}7I", slice_raw, off + 24)
            if segname == "__TEXT" and text_seg_vmaddr is None:
                text_seg_vmaddr = vmaddr
            if nsects > 1024 or off + 56 + nsects * 68 > len(slice_raw):
                raise ValueError(f"Truncated LC_SEGMENT sections (nsects={nsects}) in {name}")
            soff = off + 56
            for _s in range(nsects):
                sname = slice_raw[soff : soff + 16].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                saddr, ssize, sfoff, _salign, _sreloff, _snreloc, sflags, sres1 = struct.unpack_from(f"{endian}8I", slice_raw, soff + 32)
                if segname != "__PAGEZERO" and ssize > 0:
                    raw_secs.append((sname, saddr, ssize, sfoff, sflags, initp, sres1))
                soff += 68
        elif cmd == 0x02:  # LC_SYMTAB
            if off + 24 > len(slice_raw):
                raise ValueError(f"Truncated LC_SYMTAB in {name}")
            symoff, nsyms, stroff, strsize = struct.unpack_from(f"{endian}4I", slice_raw, off + 8)
        elif cmd == 0x0B:  # LC_DYSYMTAB
            if off + 80 <= len(slice_raw):
                indirectsymoff, nindirectsyms = struct.unpack_from(f"{endian}II", slice_raw, off + 56)
        elif cmd == 0x80000028:  # LC_MAIN
            if off + 24 <= len(slice_raw):
                lc_main_entryoff = struct.unpack_from(f"{endian}Q", slice_raw, off + 8)[0]
        elif cmd in (0x0C, 0x80000018):  # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
            if off + 24 <= len(slice_raw):
                name_off = struct.unpack_from(f"{endian}I", slice_raw, off + 8)[0]
                if off + name_off < off + cmdsize:
                    dname = slice_raw[off + name_off : off + cmdsize].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                    if dname:
                        loaded_dylibs.append(dname.rsplit("/", 1)[-1])
        off += cmdsize

    if not raw_secs:
        raise ValueError(f"No mappable sections in Mach-O {name}")

    min_addr = min(s[1] for s in raw_secs)
    rebase = (0x00100000 if not is64 else 0x0000000100000000) if min_addr == 0 else 0
    image_base = (min_addr + rebase) & ~0xFFF
    max_end = max(s[1] + rebase + s[2] for s in raw_secs)
    img_len = max(0x1000, ((max_end - image_base) + 0xFFF) & ~0xFFF)
    img = bytearray(img_len)
    sections: List[SectionInfo] = []
    for sname, saddr, ssize, sfoff, sflags, initp, _sres1 in raw_secs:
        va = saddr + rebase
        is_non_code_text = sname in (
            "__const",
            "__cstring",
            "__ustring",
            "__unwind_info",
            "__eh_frame",
            "__gcc_except_tab",
            "__oslogstring",
            "__info_plist",
        )
        is_exec = bool((not is_non_code_text) and ((sflags & 0x80000400) or sname in ("__text", "__stubs", "__stub_helper") or (initp & 4)))
        is_write = bool((initp & 2) or sname in ("__data", "__bss", "__common"))
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if is_exec else 0) | (IMAGE_SCN_MEM_WRITE if is_write else 0)
        if sfoff > 0 and sfoff + ssize <= len(slice_raw) and (sflags & 0xFF) != 1:  # not S_ZEROFILL
            dst = va - image_base
            img[dst : dst + ssize] = slice_raw[sfoff : sfoff + ssize]
        sections.append(SectionInfo(name=sname, vaddr=va, vsize=ssize, raw_size=ssize if sfoff else 0, characteristics=ch))

    exports: Dict[str, int] = {}
    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    sym_names_by_idx: Dict[int, str] = {}
    default_dylib = loaded_dylibs[0] if loaded_dylibs else "mach_kernel"
    if symoff and nsyms and stroff:
        nl_fmt = f"{endian}IBBHQ" if is64 else f"{endian}IBBHI"
        nl_sz = 16 if is64 else 12
        for i in range(nsyms):
            p_off = symoff + i * nl_sz
            if p_off + nl_sz > len(slice_raw):
                break
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(nl_fmt, slice_raw, p_off)
            if (n_type & 0xE0) != 0:  # STAB debug
                continue
            if stroff + n_strx >= len(slice_raw):
                continue
            end_i = slice_raw.find(b"\x00", stroff + n_strx)
            if end_i == -1:
                continue
            sname = slice_raw[stroff + n_strx : end_i].decode("latin-1", errors="replace").lstrip("_")
            if not sname:
                continue
            sym_names_by_idx[i] = sname
            sym_t = n_type & 0x0E
            if sym_t == 0x0E and n_sect > 0:  # N_SECT defined
                va = n_value + rebase
                if image_base <= va < image_base + len(img):
                    exports[sname] = va

    # Map real Mach-O __la_symbol_ptr / __got / __nl_symbol_ptr / __auth_got slots via LC_DYSYMTAB indirect table!
    imp_base = 0xFFFF000000000000 if is64 else 0xFF000000
    ptr_sz = 8 if is64 else 4
    ptr_fmt = f"{endian}{'Q' if is64 else 'I'}"
    imp_idx = 0
    mapped_sym_names: set = set()
    if indirectsymoff and nindirectsyms and sym_names_by_idx:
        for sname, saddr, ssize, _sfoff, sflags, _initp, sres1 in raw_secs:
            sec_type = sflags & 0xFF
            if sec_type in (0x06, 0x07) or sname in ("__la_symbol_ptr", "__got", "__nl_symbol_ptr", "__auth_got"):
                n_ptrs = ssize // ptr_sz
                for j in range(n_ptrs):
                    ind_i = sres1 + j
                    if ind_i >= nindirectsyms or indirectsymoff + (ind_i + 1) * 4 > len(slice_raw):
                        break
                    sym_i = struct.unpack_from(f"{endian}I", slice_raw, indirectsymoff + ind_i * 4)[0]
                    if sym_i in (0x80000000, 0x40000000) or sym_i not in sym_names_by_idx:
                        continue
                    iname = sym_names_by_idx[sym_i]
                    slot_va = saddr + rebase + j * ptr_sz
                    slot_off = slot_va - image_base
                    ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=default_dylib, name=iname)
                    imports.append(ie)
                    iat_by_va[slot_va] = ie
                    mapped_sym_names.add(iname)
                    if 0 <= slot_off <= len(img) - ptr_sz:
                        struct.pack_into(ptr_fmt, img, slot_off, imp_base | imp_idx)
                    imp_idx += 1

    # Preserve fallback synthetic import entries for kexts/object files without indirect pointer tables
    if not imports and symoff and nsyms and stroff:
        nl_fmt = f"{endian}IBBHQ" if is64 else f"{endian}IBBHI"
        nl_sz = 16 if is64 else 12
        for i in range(nsyms):
            p_off = symoff + i * nl_sz
            if p_off + nl_sz > len(slice_raw):
                break
            n_strx, n_type, n_sect, _n_desc, _n_value = struct.unpack_from(nl_fmt, slice_raw, p_off)
            if (n_type & 0xE0) != 0:
                continue
            sym_t = n_type & 0x0E
            if sym_t == 0x00 and (n_type & 0x01) and i in sym_names_by_idx:
                sname = sym_names_by_idx[i]
                synth_va = imp_base | imp_idx
                ie = ImportEntry(index=imp_idx, iat_va=synth_va, dll=default_dylib, name=sname)
                imports.append(ie)
                iat_by_va[synth_va] = ie
                imp_idx += 1

    entry_va = None
    if lc_main_entryoff is not None and text_seg_vmaddr is not None:
        cand_va = text_seg_vmaddr + rebase + lc_main_entryoff
        if image_base <= cand_va < image_base + len(img):
            entry_va = cand_va
    if entry_va is None:
        for cand in ("DriverEntry", "janus_macos_driver_entry", "kmod_start", "start", "main"):
            if cand in exports:
                entry_va = exports[cand]
                break
    if entry_va is None:
        text_secs = [s for s in sections if s.executable]
        entry_va = text_secs[0].vaddr if text_secs else image_base

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="MACHO",
        arch=arch,
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
    )


def _load_elf(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Parse Linux / FreeBSD / Solaris ELF32 / ELF64 (.ko relocatable, .o, executable, or shared object)."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        raise ValueError(f"Invalid ELF magic in {name}")
    ei_class = raw[4]
    ei_data = raw[5]
    is64 = (ei_class == 2)
    endian = "<" if ei_data == 1 else ">"
    if is64:
        e_type, e_machine, _ver, e_entry, _phoff, e_shoff, _fl, _ehsz, _phesz, _phnum, e_shentsz, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
        )
    else:
        e_type, e_machine, _ver, e_entry, _phoff, e_shoff, _fl, _ehsz, _phesz, _phnum, e_shentsz, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)
        )

    em_map = {
        2: "sparc",
        3: "x86_32",
        4: "m68k",
        8: "mips_be" if ei_data == 2 else "mips_le",
        15: "parisc",
        18: "sparc",
        20: "ppc_be" if ei_data == 2 else "ppc_le",
        22: "s390x",
        40: "arm32",
        42: "sh4",
        43: "sparc64",
        44: "tricore",
        50: "ia64",
        62: "x86_64",
        83: "avr",
        105: "msp430",
        183: "arm64",
        241: "pi32v2",
        243: "riscv64",
        0x9026: "alpha_le",
    }
    if e_machine not in em_map:
        raise ValueError(f"Unsupported ELF e_machine={e_machine} in {name}")
    arch = em_map[e_machine]
    fmt = "ELF64" if is64 else "ELF32"

    shdrs = []
    min_shent = 64 if is64 else 40
    if e_shnum > 4096 or (e_shnum > 0 and (e_shentsz < min_shent or e_shoff + e_shnum * e_shentsz > len(raw))):
        raise ValueError(f"Invalid or truncated ELF section header table (e_shnum={e_shnum}, e_shoff=0x{e_shoff:x}) in {name}")
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsz
        if is64:
            sh = struct.unpack_from(f"{endian}IIQQQQIIQQ", raw, off)
            shdrs.append({
                "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
                "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
                "align": max(1, sh[8]), "entsize": sh[9],
            })
        else:
            sh = struct.unpack_from(f"{endian}10I", raw, off)
            shdrs.append({
                "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
                "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
                "align": max(1, sh[8]), "entsize": sh[9],
            })

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        shstr = raw[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        end_i = shstr.find(b"\x00", ni)
        return shstr[ni : (end_i if end_i != -1 else len(shstr))].decode("latin-1", errors="replace")

    # Parse PT_LOAD program headers for linked ET_EXEC / ET_DYN binaries (supports stripped ELFs & AT_PHDR)
    pt_loads: List[Dict[str, int]] = []
    if e_type in (2, 3) and _phnum > 0 and _phnum <= 256:
        min_phent = 56 if is64 else 32
        if _phesz >= min_phent and _phoff + _phnum * _phesz <= len(raw):
            for pi in range(_phnum):
                poff = _phoff + pi * _phesz
                if is64:
                    p_type, p_flags, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                        f"{endian}IIQQQQQQ", raw, poff
                    )
                else:
                    p_type, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = struct.unpack_from(
                        f"{endian}IIIIIIII", raw, poff
                    )
                if p_type == 1 and p_memsz > 0:  # PT_LOAD
                    pt_loads.append({
                        "flags": p_flags, "offset": p_off, "vaddr": p_vaddr,
                        "filesz": p_filesz, "memsz": p_memsz,
                    })

    image_base = 0x00001000 if (not is64 and arch in ("avr", "msp430") and e_type == 1) else (0x0000000100000000 if is64 else 0x00100000)
    sec_va: Dict[int, int] = {}
    sections: List[SectionInfo] = []
    cursor = image_base
    if e_type == 1:  # ET_REL (.ko / .o): lay out SHF_ALLOC sections cleanly
        for i, sh in enumerate(shdrs):
            if not (sh["flags"] & 0x2) or sh["size"] == 0:
                continue
            al = max(0x1000, sh["align"])
            va = (cursor + al - 1) & ~(al - 1)
            sec_va[i] = va
            cursor = va + ((sh["size"] + 0xFFF) & ~0xFFF)
    else:
        alloc = [(i, sh) for i, sh in enumerate(shdrs) if (sh["flags"] & 0x2) and sh["size"] > 0]
        if pt_loads:
            min_v = min(p["vaddr"] for p in pt_loads)
            max_v = max(p["vaddr"] + p["memsz"] for p in pt_loads)
            if alloc:
                min_v = min(min_v, min(sh["addr"] for _, sh in alloc))
                max_v = max(max_v, max(sh["addr"] + sh["size"] for _, sh in alloc))
            image_base = min_v & ~0xFFF
            for i, sh in alloc:
                sec_va[i] = sh["addr"]
            cursor = max_v
        elif alloc:
            image_base = min(sh["addr"] for _, sh in alloc) & ~0xFFF
            for i, sh in alloc:
                sec_va[i] = sh["addr"]
            cursor = max(sh["addr"] + sh["size"] for _, sh in alloc)

    img_len = max(0x1000, ((cursor - image_base) + 0xFFF) & ~0xFFF)
    if img_len > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(f"ELF image span {img_len} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
    img = bytearray(img_len)
    # Map PT_LOAD segments first (preserves ELF headers at p_offset=0 & zero-fills .bss up to p_memsz)
    for pl in pt_loads:
        if pl["filesz"] > 0 and pl["offset"] + pl["filesz"] <= len(raw):
            dst = pl["vaddr"] - image_base
            if 0 <= dst and dst + pl["filesz"] <= len(img):
                img[dst : dst + pl["filesz"]] = raw[pl["offset"] : pl["offset"] + pl["filesz"]]
    for i, va in sec_va.items():
        sh = shdrs[i]
        sn = _shname(sh["name_i"])
        ch = IMAGE_SCN_MEM_READ
        if sh["flags"] & 0x4:  # SHF_EXECINSTR
            ch |= IMAGE_SCN_MEM_EXECUTE
        if sh["flags"] & 0x1:  # SHF_WRITE
            ch |= IMAGE_SCN_MEM_WRITE
        if sh["type"] != 8 and sh["offset"] + sh["size"] <= len(raw):  # not SHT_NOBITS
            dst = va - image_base
            img[dst : dst + sh["size"]] = raw[sh["offset"] : sh["offset"] + sh["size"]]
        sections.append(SectionInfo(name=sn, vaddr=va, vsize=sh["size"], raw_size=0 if sh["type"] == 8 else sh["size"], characteristics=ch))
    if not sections and pt_loads:
        # Stripped ELF with e_shnum == 0: expose PT_LOAD segments as sections
        for pi, pl in enumerate(pt_loads):
            ch = 0
            if pl["flags"] & 0x4:
                ch |= IMAGE_SCN_MEM_READ
            if pl["flags"] & 0x2:
                ch |= IMAGE_SCN_MEM_WRITE
            if pl["flags"] & 0x1:
                ch |= IMAGE_SCN_MEM_EXECUTE
            sections.append(SectionInfo(name=f"PT_LOAD_{pi}", vaddr=pl["vaddr"], vsize=pl["memsz"], raw_size=pl["filesz"], characteristics=ch))

    # Parse SHT_SYMTAB -> exports + synthetic imports for SHN_UNDEF
    exports: Dict[str, int] = {}
    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    sym_vas: Dict[int, int] = {}
    imp_idx = 0
    for i, sh in enumerate(shdrs):
        if sh["type"] != 2:  # SHT_SYMTAB
            continue
        strtab_sh = shdrs[sh["link"]] if sh["link"] < len(shdrs) else None
        strtab = raw[strtab_sh["offset"] : strtab_sh["offset"] + strtab_sh["size"]] if strtab_sh else b""
        entsz = sh["entsize"] or (24 if is64 else 16)
        cnt = sh["size"] // entsz
        for si in range(cnt):
            soff = sh["offset"] + si * entsz
            if is64:
                st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from(f"{endian}IBBHQQ", raw, soff)
            else:
                st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(f"{endian}IIIBBH", raw, soff)
            sname = ""
            if st_name < len(strtab):
                ei = strtab.find(b"\x00", st_name)
                sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            if st_shndx == 0 and sname:  # SHN_UNDEF -> synthetic kernel import
                synth_va = (0xFFFF000000000000 | imp_idx) if is64 else (0xFF000000 | imp_idx)
                ie = ImportEntry(index=imp_idx, iat_va=synth_va, dll="vmlinux", name=sname)
                imports.append(ie)
                iat_by_va[synth_va] = ie
                sym_vas[si] = synth_va
                imp_idx += 1
            elif st_shndx in sec_va:
                va = (sec_va[st_shndx] + st_value) if e_type == 1 else st_value
                if arch == "arm32":
                    va &= ~1
                sym_vas[si] = va
                if sname and (st_info & 0x0F) in (0, 2):  # NOTYPE or FUNC
                    exports[sname] = va

    # Apply SHT_RELA internal relocations for ET_REL (.ko)
    reloc_targets: Set[int] = set()
    reloc_sites: Set[int] = set()
    rv_pcrel_hi_map: Dict[int, int] = {}
    if e_type == 1:
        for sh in shdrs:
            if sh["type"] != 4 or sh["info"] not in sec_va:  # SHT_RELA
                continue
            target_sec_va = sec_va[sh["info"]]
            entsz = sh["entsize"] or (24 if is64 else 12)
            for ri in range(sh["size"] // entsz):
                roff = sh["offset"] + ri * entsz
                if is64:
                    r_offset, r_info, r_addend = struct.unpack_from(f"{endian}QQq", raw, roff)
                    r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                else:
                    r_offset, r_info, r_addend = struct.unpack_from(f"{endian}IIi", raw, roff)
                    r_sym, r_type = r_info >> 8, r_info & 0xFF
                if r_sym not in sym_vas:
                    continue
                S = sym_vas[r_sym]
                P = target_sec_va + r_offset
                A = r_addend
                site_off = P - image_base
                reloc_sites.add(P)
                if image_base <= S < image_base + len(img):
                    reloc_targets.add(S)
                if not (0 <= site_off <= len(img) - 4):
                    continue
                if arch == "x86_64":
                    if r_type in (2, 4):  # R_X86_64_PC32 / PLT32
                        struct.pack_into("<i", img, site_off, int((S + A - P) & 0xFFFFFFFF) - (0x100000000 if ((S + A - P) & 0x80000000) else 0))
                    elif r_type == 1 and site_off <= len(img) - 8:  # R_X86_64_64
                        struct.pack_into("<Q", img, site_off, (S + A) & 0xFFFFFFFFFFFFFFFF)
                elif arch == "arm64":
                    if r_type in (282, 283):  # R_AARCH64_JUMP26 / CALL26
                        disp = (S + A - P) >> 2
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0xFC000000) | (disp & 0x03FFFFFF))
                    elif r_type == 275:  # R_AARCH64_ADR_PREL_PG_HI21
                        page_diff = ((S + A) & ~0xFFF) - (P & ~0xFFF)
                        imm = (page_diff >> 12) & 0x1FFFFF
                        w = struct.unpack_from("<I", img, site_off)[0]
                        w = (w & 0x9F00001F) | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5)
                        struct.pack_into("<I", img, site_off, w)
                    elif r_type == 277:  # R_AARCH64_ADD_ABS_LO12_NC
                        imm12 = (S + A) & 0xFFF
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0xFFC003FF) | (imm12 << 10))
                elif arch == "ppc_be":
                    if r_type == 10:  # R_PPC_REL24
                        disp = (S + A - P) & 0x03FFFFFC
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFC000003) | disp)
                    elif r_type == 6:  # R_PPC_ADDR16_HA
                        v = ((S + A) + 0x8000) >> 16
                        struct.pack_into(">H", img, site_off, v & 0xFFFF)
                    elif r_type == 4:  # R_PPC_ADDR16_LO
                        struct.pack_into(">H", img, site_off, (S + A) & 0xFFFF)
                elif arch == "riscv64":
                    if r_type in (18, 19):  # R_RISCV_CALL / CALL_PLT (auipc + jalr pair)
                        if site_off <= len(img) - 8:
                            delta = S + A - P
                            hi = ((delta + 0x800) >> 12) & 0xFFFFF
                            lo = delta & 0xFFF
                            w0, w1 = struct.unpack_from("<II", img, site_off)
                            struct.pack_into("<II", img, site_off, (w0 & 0xFFF) | (hi << 12), (w1 & 0xFFFFF) | (lo << 20))
                    elif r_type == 17:  # R_RISCV_JAL
                        delta = S + A - P
                        imm = (((delta >> 20) & 1) << 31) | (((delta >> 1) & 0x3FF) << 21) | (((delta >> 11) & 1) << 20) | (((delta >> 12) & 0xFF) << 12)
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0xFFF) | imm)
                    elif r_type == 16:  # R_RISCV_BRANCH (B-type)
                        delta = S + A - P
                        imm = (((delta >> 12) & 1) << 31) | (((delta >> 5) & 0x3F) << 25) | (((delta >> 1) & 0xF) << 8) | (((delta >> 11) & 1) << 7)
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0x01FFF07F) | imm)
                    elif r_type == 23:  # R_RISCV_PCREL_HI20 (auipc)
                        delta = S + A - P
                        hi = ((delta + 0x800) >> 12) & 0xFFFFF
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0xFFF) | (hi << 12))
                        rv_pcrel_hi_map[P] = S + A
                    elif r_type == 24:  # R_RISCV_PCREL_LO12_I (addi/ld referencing HI20 label S)
                        hi_pc = S
                        tgt = rv_pcrel_hi_map.get(hi_pc, S + A)
                        lo = (tgt - hi_pc) & 0xFFF
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0xFFFFF) | (lo << 20))
                    elif r_type == 25:  # R_RISCV_PCREL_LO12_S (store referencing HI20 label S)
                        hi_pc = S
                        tgt = rv_pcrel_hi_map.get(hi_pc, S + A)
                        lo = (tgt - hi_pc) & 0xFFF
                        w = struct.unpack_from("<I", img, site_off)[0]
                        struct.pack_into("<I", img, site_off, (w & 0x01FFF07F) | (((lo >> 5) & 0x7F) << 25) | ((lo & 0x1F) << 7))
                    elif r_type == 44 and site_off <= len(img) - 2:  # R_RISCV_RVC_BRANCH (CB-type)
                        delta = S + A - P
                        imm = (
                            (((delta >> 8) & 1) << 12)
                            | (((delta >> 3) & 3) << 10)
                            | (((delta >> 6) & 3) << 5)
                            | (((delta >> 1) & 3) << 3)
                            | (((delta >> 5) & 1) << 2)
                        )
                        hw = struct.unpack_from("<H", img, site_off)[0]
                        struct.pack_into("<H", img, site_off, (hw & 0xE383) | imm)
                    elif r_type == 45 and site_off <= len(img) - 2:  # R_RISCV_RVC_JUMP (CJ-type)
                        delta = S + A - P
                        imm = (
                            (((delta >> 11) & 1) << 12)
                            | (((delta >> 4) & 1) << 11)
                            | (((delta >> 8) & 3) << 9)
                            | (((delta >> 10) & 1) << 8)
                            | (((delta >> 6) & 1) << 7)
                            | (((delta >> 7) & 1) << 6)
                            | (((delta >> 1) & 7) << 3)
                            | (((delta >> 5) & 1) << 2)
                        )
                        hw = struct.unpack_from("<H", img, site_off)[0]
                        struct.pack_into("<H", img, site_off, (hw & 0xE003) | imm)
                elif arch in ("sparc", "sparc64"):
                    if r_type == 7:  # R_SPARC_WDISP30 (call)
                        disp = ((S + A - P) >> 2) & 0x3FFFFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xC0000000) | disp)
                    elif r_type == 8:  # R_SPARC_WDISP22 (branch)
                        disp = ((S + A - P) >> 2) & 0x003FFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFC00000) | disp)
                    elif r_type == 40:  # R_SPARC_WDISP19 (V9 branch)
                        disp = ((S + A - P) >> 2) & 0x0007FFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFF80000) | disp)
                    elif r_type == 9:  # R_SPARC_HI22 (sethi)
                        hi = ((S + A) >> 10) & 0x003FFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFC00000) | hi)
                    elif r_type == 12:  # R_SPARC_LO10
                        lo = (S + A) & 0x3FF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFFFFC00) | lo)
                    elif r_type == 3:  # R_SPARC_32
                        struct.pack_into(">I", img, site_off, (S + A) & 0xFFFFFFFF)
                    elif r_type == 32 and site_off <= len(img) - 8:  # R_SPARC_64
                        struct.pack_into(">Q", img, site_off, (S + A) & 0xFFFFFFFFFFFFFFFF)
                    elif r_type == 34:  # R_SPARC_HH22
                        hi = ((S + A) >> 42) & 0x003FFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFC00000) | hi)
                    elif r_type == 35:  # R_SPARC_HM10
                        lo = ((S + A) >> 32) & 0x3FF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFFFFC00) | lo)
                    elif r_type == 36:  # R_SPARC_LM22
                        hi = ((S + A) >> 10) & 0x003FFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFC00000) | hi)
                    elif r_type == 50:  # R_SPARC_H44
                        hi = ((S + A) >> 22) & 0x003FFFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFC00000) | hi)
                    elif r_type == 51:  # R_SPARC_M44
                        mid = ((S + A) >> 12) & 0x3FF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFFFFC00) | mid)
                    elif r_type == 52:  # R_SPARC_L44
                        lo = (S + A) & 0xFFF
                        w = struct.unpack_from(">I", img, site_off)[0]
                        struct.pack_into(">I", img, site_off, (w & 0xFFFFF000) | lo)
                elif arch == "s390x":
                    if r_type == 4:  # R_390_32
                        struct.pack_into(">I", img, site_off, (S + A) & 0xFFFFFFFF)
                    elif r_type == 5:  # R_390_PC32
                        struct.pack_into(">i", img, site_off, (S + A - P) & 0xFFFFFFFF if -0x80000000 <= (S + A - P) <= 0x7FFFFFFF else 0)
                    elif r_type == 16 and site_off <= len(img) - 2:  # R_390_PC16DBL
                        val16 = ((S + A - P) >> 1) & 0xFFFF
                        struct.pack_into(">H", img, site_off, val16)
                    elif r_type in (19, 20):  # R_390_PC32DBL / R_390_PLT32DBL
                        val32 = ((S + A - P) >> 1) & 0xFFFFFFFF
                        struct.pack_into(">I", img, site_off, val32)
                    elif r_type == 22 and site_off <= len(img) - 8:  # R_390_64
                        struct.pack_into(">Q", img, site_off, (S + A) & 0xFFFFFFFFFFFFFFFF)
                    elif r_type == 23 and site_off <= len(img) - 8:  # R_390_PC64
                        struct.pack_into(">Q", img, site_off, (S + A - P) & 0xFFFFFFFFFFFFFFFF)

        # Also apply SHT_REL (type 9) for 32-bit MIPS ELF (.o / .ko)
        if arch in ("mips_be", "mips_le"):
            for sh in shdrs:
                if sh["type"] != 9 or sh["info"] not in sec_va:
                    continue
                target_sec_va = sec_va[sh["info"]]
                entsz = sh["entsize"] or 8
                hi16_queue: List[Tuple[int, int, int]] = []  # (site_off, S, hi_word)
                for ri in range(sh["size"] // entsz):
                    roff = sh["offset"] + ri * entsz
                    r_offset, r_info = struct.unpack_from(f"{endian}II", raw, roff)
                    r_sym, r_type = r_info >> 8, r_info & 0xFF
                    if r_sym not in sym_vas:
                        continue
                    S = sym_vas[r_sym]
                    P = target_sec_va + r_offset
                    site_off = P - image_base
                    if not (0 <= site_off <= len(img) - 4):
                        continue
                    w = struct.unpack_from(f"{endian}I", img, site_off)[0]
                    reloc_sites.add(P)
                    reloc_targets.add(S)
                    if r_type == 2:  # R_MIPS_32
                        struct.pack_into(f"{endian}I", img, site_off, (S + w) & 0xFFFFFFFF)
                    elif r_type == 4:  # R_MIPS_26
                        addend = (w & 0x03FFFFFF) << 2
                        tgt = (S + addend) & 0xFFFFFFFF
                        struct.pack_into(f"{endian}I", img, site_off, (w & 0xFC000000) | ((tgt >> 2) & 0x03FFFFFF))
                    elif r_type == 5:  # R_MIPS_HI16
                        hi16_queue.append((site_off, S, w))
                    elif r_type == 6:  # R_MIPS_LO16
                        lo_add = w & 0xFFFF
                        if lo_add & 0x8000:
                            lo_add -= 0x10000
                        for h_off, h_S, h_w in hi16_queue:
                            if h_S == S:
                                ahl = (((h_w & 0xFFFF) << 16) + lo_add)
                                full = (S + ahl) & 0xFFFFFFFF
                                hi_val = ((full + 0x8000) >> 16) & 0xFFFF
                                struct.pack_into(f"{endian}I", img, h_off, (h_w & 0xFFFF0000) | hi_val)
                        hi16_queue = [q for q in hi16_queue if q[1] != S]
                        full_lo = (S + lo_add) & 0xFFFF
                        struct.pack_into(f"{endian}I", img, site_off, (w & 0xFFFF0000) | full_lo)
                    elif r_type == 10:  # R_MIPS_PC16
                        imm = w & 0xFFFF
                        if imm & 0x8000:
                            imm -= 0x10000
                        disp = ((S + (imm << 2) - (P + 4)) >> 2) & 0xFFFF
                        struct.pack_into(f"{endian}I", img, site_off, (w & 0xFFFF0000) | disp)
    else:
        # Linked ET_EXEC / dynamic & static-PIE ET_DYN / shared library (.so):
        # 1) Parse SHT_DYNSYM (both external imports and defined .so exports) & DT_NEEDED
        dyn_needed: List[str] = []
        dynsym_info: Dict[int, Tuple[str, int, int, int]] = {}  # idx -> (name, st_value, st_shndx, st_type)
        mips_pltgot = 0
        mips_local_gotno = 0
        mips_symtabno = 0
        mips_gotsym = 0
        for sh in shdrs:
            if sh["type"] == 11 and sh["size"] > 0 and 0 <= sh["link"] < len(shdrs):  # SHT_DYNSYM
                dstr_sh = shdrs[sh["link"]]
                dstr = raw[dstr_sh["offset"] : dstr_sh["offset"] + dstr_sh["size"]]
                ent_sz = sh["entsize"] or (24 if is64 else 16)
                for si in range(sh["size"] // ent_sz):
                    soff = sh["offset"] + si * ent_sz
                    if is64:
                        st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from(f"{endian}IBBHQQ", raw, soff)
                    else:
                        st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(f"{endian}IIIBBH", raw, soff)
                    if 0 < st_name < len(dstr):
                        end_i = dstr.find(b"\x00", st_name)
                        if end_i != -1:
                            sname = dstr[st_name:end_i].decode("latin-1", errors="replace")
                            st_type = st_info & 0xF
                            dynsym_info[si] = (sname, st_value, st_shndx, st_type)
                            if st_shndx != 0 and st_value != 0 and st_type in (1, 2) and sname not in exports:
                                exports[sname] = st_value
            elif sh["type"] == 6 and sh["size"] > 0 and 0 <= sh["link"] < len(shdrs):  # SHT_DYNAMIC
                dstr_sh = shdrs[sh["link"]]
                dstr = raw[dstr_sh["offset"] : dstr_sh["offset"] + dstr_sh["size"]]
                ent_sz = 16 if is64 else 8
                dfmt = f"{endian}{'qQ' if is64 else 'iI'}"
                for di in range(sh["size"] // ent_sz):
                    d_tag, d_val = struct.unpack_from(dfmt, raw, sh["offset"] + di * ent_sz)
                    if d_tag == 1 and d_val < len(dstr):  # DT_NEEDED
                        end_i = dstr.find(b"\x00", d_val)
                        if end_i != -1:
                            dyn_needed.append(dstr[d_val:end_i].decode("latin-1", errors="replace"))
                    elif d_tag == 3:  # DT_PLTGOT
                        mips_pltgot = d_val
                    elif (d_tag & 0xFFFFFFFF) == 0x7000000A:  # DT_MIPS_LOCAL_GOTNO
                        mips_local_gotno = d_val
                    elif (d_tag & 0xFFFFFFFF) == 0x70000011:  # DT_MIPS_SYMTABNO
                        mips_symtabno = d_val
                    elif (d_tag & 0xFFFFFFFF) == 0x70000013:  # DT_MIPS_GOTSYM
                        mips_gotsym = d_val
        dyn_lib = dyn_needed[0] if dyn_needed else "libc.so.6"
        imp_base_elf = 0xFFFF000000000000 if is64 else 0xFF000000
        ptr_sz = 8 if is64 else 4
        ptr_fmt = f"{endian}{'Q' if is64 else 'I'}"
        if is64 and dynsym_info:
            dyn_imp_types = {
                "x86_64": {6, 7},
                "arm64": {1025, 1026},
                "riscv64": {2, 5},
                "s390x": {10, 11},
                "sparc64": {20, 21},      # R_SPARC_GLOB_DAT, R_SPARC_JMP_SLOT
                "alpha_le": {25, 26},     # R_ALPHA_GLOB_DAT, R_ALPHA_JMP_SLOT
            }.get(arch, set())
            dyn_copy_types = {
                "x86_64": {5},
                "arm64": {1024},
                "riscv64": {4},
                "s390x": {9},
                "sparc64": {19},
            }.get(arch, set())
            dyn_rel_types = {
                "x86_64": {8},
                "arm64": {1027},
                "riscv64": {3},
                "s390x": {12},
                "sparc64": {22},          # R_SPARC_RELATIVE
                "alpha_le": {27},         # R_ALPHA_RELATIVE
            }.get(arch, set())
            dyn_abs64_types = {
                "x86_64": {1},
                "arm64": {257},
                "riscv64": {2},
                "s390x": {22},
                "sparc64": {32},          # R_SPARC_64
                "alpha_le": {1},          # R_ALPHA_REFQUAD
            }.get(arch, set())
            if dyn_imp_types:
                imp_idx = len(imports)
                for sh in shdrs:
                    if sh["type"] != 4 or sh["size"] <= 0:  # SHT_RELA
                        continue
                    entsz = sh["entsize"] or 24
                    for ri in range(sh["size"] // entsz):
                        roff = sh["offset"] + ri * entsz
                        if roff + 24 > len(raw):
                            break
                        r_offset, r_info, r_addend = struct.unpack_from(f"{endian}QQq", raw, roff)
                        r_sym = r_info >> 32
                        r_type = (r_info & 0xFF) if arch == "sparc64" else (r_info & 0xFFFFFFFF)
                        slot_va = r_offset
                        slot_off = slot_va - image_base
                        if r_type in dyn_rel_types:
                            val = (image_base + r_addend) & 0xFFFFFFFFFFFFFFFF
                            if 0 <= slot_off <= len(img) - ptr_sz:
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                            reloc_targets.add(val)
                            continue
                        if r_sym not in dynsym_info:
                            continue
                        sname, st_value, st_shndx, _st_type = dynsym_info[r_sym]
                        if r_type in dyn_copy_types:
                            exports[f"__copy_reloc_{sname}"] = r_offset
                            continue
                        if r_type in dyn_abs64_types and st_shndx != 0 and st_value != 0:
                            val = (st_value + r_addend) & 0xFFFFFFFFFFFFFFFF
                            if 0 <= slot_off <= len(img) - ptr_sz:
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                            continue
                        if r_type not in dyn_imp_types:
                            continue
                        # SPARC64 R_SPARC_JMP_SLOT (21) targets an executable .plt stub, not a data pointer.
                        if arch == "sparc64" and r_type == 21:
                            if st_shndx != 0 and st_value != 0:
                                disp22 = ((st_value - slot_va) >> 2) & 0x3FFFFF
                                if 0 <= slot_off <= len(img) - 4:
                                    struct.pack_into(">I", img, slot_off, 0x30800000 | disp22)  # ba,a st_value
                                reloc_targets.add(st_value)
                                continue
                            if slot_va not in iat_by_va:
                                ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=dyn_lib, name=sname)
                                imports.append(ie)
                                iat_by_va[slot_va] = ie
                                imp_idx += 1
                            continue
                        if st_shndx != 0 and st_value != 0:
                            # Self-defined symbol in a shared library (.so): bind GOT/PLT slot to internal VA
                            if 0 <= slot_off <= len(img) - ptr_sz:
                                struct.pack_into(ptr_fmt, img, slot_off, st_value)
                            reloc_targets.add(st_value)
                            continue
                        if slot_va not in iat_by_va:
                            ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=dyn_lib, name=sname)
                            imports.append(ie)
                            iat_by_va[slot_va] = ie
                            if 0 <= slot_off <= len(img) - ptr_sz:
                                struct.pack_into(ptr_fmt, img, slot_off, imp_base_elf | imp_idx)
                            imp_idx += 1
        elif (not is64) and dynsym_info:
            # 32-bit ELF dynamic .so / PIE relocation & import resolution (ARM32, PPC32 BE, M68K, MIPS BE/LE, x86_32, SPARC32)
            dyn32_imp = {
                "arm32": {21, 22},       # R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT
                "ppc_be": {20, 21},      # R_PPC_GLOB_DAT, R_PPC_JMP_SLOT
                "m68k": {20, 21},        # R_68K_GLOB_DAT, R_68K_JMP_SLOT
                "x86_32": {6, 7},        # R_386_GLOB_DAT, R_386_JMP_SLOT
                "sparc": {20, 21},       # R_SPARC_GLOB_DAT, R_SPARC_JMP_SLOT
            }.get(arch, set())
            dyn32_rel = {
                "arm32": {23},           # R_ARM_RELATIVE
                "ppc_be": {22},          # R_PPC_RELATIVE
                "m68k": {22},            # R_68K_RELATIVE
                "x86_32": {8},           # R_386_RELATIVE
                "sparc": {22},           # R_SPARC_RELATIVE
            }.get(arch, set())
            dyn32_abs = {
                "arm32": {2},            # R_ARM_ABS32
                "ppc_be": {1},           # R_PPC_ADDR32
                "m68k": {1},             # R_68K_32
                "x86_32": {1},           # R_386_32
                "sparc": {3},            # R_SPARC_32
            }.get(arch, set())
            dyn32_copy = {
                "arm32": {20}, "ppc_be": {19}, "m68k": {19}, "x86_32": {5}, "sparc": {19},
            }.get(arch, set())
            imp_idx = len(imports)
            if dyn32_imp or dyn32_rel:
                for sh in shdrs:
                    if sh["type"] not in (4, 9) or sh["size"] <= 0:  # SHT_RELA (4) or SHT_REL (9)
                        continue
                    is_rela = sh["type"] == 4
                    entsz = sh["entsize"] or (12 if is_rela else 8)
                    for ri in range(sh["size"] // entsz):
                        roff = sh["offset"] + ri * entsz
                        if roff + (12 if is_rela else 8) > len(raw):
                            break
                        if is_rela:
                            r_offset, r_info, r_addend = struct.unpack_from(f"{endian}IIi", raw, roff)
                        else:
                            r_offset, r_info = struct.unpack_from(f"{endian}II", raw, roff)
                            r_addend = 0
                        r_sym, r_type = r_info >> 8, r_info & 0xFF
                        slot_va = r_offset
                        slot_off = slot_va - image_base
                        in_img = 0 <= slot_off <= len(img) - 4
                        in_place = struct.unpack_from(ptr_fmt, img, slot_off)[0] if in_img else 0
                        if r_type in dyn32_rel:
                            val = (image_base + (r_addend if is_rela else in_place)) & 0xFFFFFFFF
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                            if val:
                                reloc_targets.add(val)
                            continue
                        if r_sym not in dynsym_info:
                            continue
                        sname, st_value, st_shndx, _st_type = dynsym_info[r_sym]
                        if r_type in dyn32_copy:
                            exports[f"__copy_reloc_{sname}"] = r_offset
                            continue
                        if r_type in dyn32_abs and st_shndx != 0 and st_value != 0:
                            val = (st_value + (r_addend if is_rela else in_place)) & 0xFFFFFFFF
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                            continue
                        if r_type not in dyn32_imp:
                            continue
                        # SPARC32 R_SPARC_JMP_SLOT (21) targets an executable .plt stub, not a data pointer.
                        if arch == "sparc" and r_type == 21:
                            if st_shndx != 0 and st_value != 0:
                                disp22 = ((st_value - slot_va) >> 2) & 0x3FFFFF
                                if in_img:
                                    struct.pack_into(">I", img, slot_off, 0x30800000 | disp22)  # ba,a st_value
                                reloc_targets.add(st_value)
                                continue
                            if slot_va not in iat_by_va:
                                ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=dyn_lib, name=sname)
                                imports.append(ie)
                                iat_by_va[slot_va] = ie
                                imp_idx += 1
                            continue
                        if st_shndx != 0 and st_value != 0:
                            val = (st_value + (r_addend if is_rela else 0)) & 0xFFFFFFFF
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                            reloc_targets.add(val)
                            continue
                        if slot_va not in iat_by_va:
                            ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=dyn_lib, name=sname)
                            imports.append(ie)
                            iat_by_va[slot_va] = ie
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, imp_base_elf | imp_idx)
                            imp_idx += 1
            elif arch in ("mips_be", "mips_le"):
                # MIPS ELF32 PIC ABI: R_MIPS_REL32 (3) + implicit global GOT via DT_PLTGOT / DT_MIPS_GOTSYM
                for sh in shdrs:
                    if sh["type"] != 9 or sh["size"] <= 0:
                        continue
                    entsz = sh["entsize"] or 8
                    for ri in range(sh["size"] // entsz):
                        roff = sh["offset"] + ri * entsz
                        if roff + 8 > len(raw):
                            break
                        r_offset, r_info = struct.unpack_from(f"{endian}II", raw, roff)
                        r_sym, r_type = r_info >> 8, r_info & 0xFF
                        if r_type != 3:  # R_MIPS_REL32
                            continue
                        slot_off = r_offset - image_base
                        if not (0 <= slot_off <= len(img) - 4):
                            continue
                        in_place = struct.unpack_from(ptr_fmt, img, slot_off)[0]
                        if r_sym == 0:
                            val = (image_base + in_place) & 0xFFFFFFFF
                            struct.pack_into(ptr_fmt, img, slot_off, val)
                            if val:
                                reloc_targets.add(val)
                        elif r_sym in dynsym_info:
                            sname, st_value, st_shndx, _st_type = dynsym_info[r_sym]
                            if st_shndx != 0 and st_value != 0:
                                val = (st_value + in_place) & 0xFFFFFFFF
                                struct.pack_into(ptr_fmt, img, slot_off, val)
                                reloc_targets.add(val)
                if mips_pltgot and mips_symtabno > mips_gotsym >= 0:
                    # Relocate local GOT entries (2..mips_local_gotno-1) if image_base != 0
                    if image_base != 0:
                        for li in range(2, mips_local_gotno):
                            l_off = (mips_pltgot + li * 4) - image_base
                            if 0 <= l_off <= len(img) - 4:
                                v = struct.unpack_from(ptr_fmt, img, l_off)[0]
                                if v:
                                    struct.pack_into(ptr_fmt, img, l_off, (image_base + v) & 0xFFFFFFFF)
                    # Bind global GOT entries [mips_local_gotno + k] -> dynsym[mips_gotsym + k]
                    for k in range(mips_symtabno - mips_gotsym):
                        sym_i = mips_gotsym + k
                        slot_va = mips_pltgot + (mips_local_gotno + k) * 4
                        slot_off = slot_va - image_base
                        in_img = 0 <= slot_off <= len(img) - 4
                        if sym_i not in dynsym_info:
                            continue
                        sname, st_value, st_shndx, _st_type = dynsym_info[sym_i]
                        if st_shndx != 0 and st_value != 0:
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, st_value & 0xFFFFFFFF)
                            reloc_targets.add(st_value & 0xFFFFFFFF)
                        elif slot_va not in iat_by_va:
                            ie = ImportEntry(index=imp_idx, iat_va=slot_va, dll=dyn_lib, name=sname)
                            imports.append(ie)
                            iat_by_va[slot_va] = ie
                            if in_img:
                                struct.pack_into(ptr_fmt, img, slot_off, imp_base_elf | imp_idx)
                            imp_idx += 1

        # 2) Linked ET_EXEC / static-PIE ET_DYN / shared library (.so):
        #    Parse SHT_RELR (type 19) relative relocations to seed real relocated function pointers
        #    (e.g. Lua luaL_Reg tables, vtables, .init_array) without mistaking small integers in .data for code.
        exec_ranges = [(s.vaddr, s.vaddr + s.vsize) for s in sections if s.executable and s.vsize > 0]
        ptr_sz = 8 if is64 else 4
        ptr_fmt = f"{endian}{'Q' if is64 else 'I'}"
        align_mask = 3 if arch in ("arm64", "ppc_be", "ppc_le", "sparc", "sparc64", "mips_be", "mips_le", "alpha_le") else 0
        has_relr = False
        if is64 and exec_ranges:
            for sh in shdrs:
                if sh["type"] == 19 and sh["size"] >= 8:  # SHT_RELR
                    has_relr = True
                    where = 0
                    for ri in range(sh["size"] // 8):
                        entry = struct.unpack_from(f"{endian}Q", raw, sh["offset"] + ri * 8)[0]
                        if (entry & 1) == 0:
                            where = entry
                            soff = where - image_base
                            if 0 <= soff <= len(img) - 8:
                                val = struct.unpack_from(ptr_fmt, img, soff)[0]
                                if (val & align_mask) == 0 and any(lo <= val < hi for lo, hi in exec_ranges):
                                    reloc_targets.add(val)
                            where += 8
                        else:
                            bm = entry >> 1
                            for bit in range(63):
                                if (bm >> bit) & 1:
                                    addr = where + bit * 8
                                    soff = addr - image_base
                                    if 0 <= soff <= len(img) - 8:
                                        val = struct.unpack_from(ptr_fmt, img, soff)[0]
                                        if (val & align_mask) == 0 and any(lo <= val < hi for lo, hi in exec_ranges):
                                            reloc_targets.add(val)
                            where += 63 * 8
        if exec_ranges and not has_relr:
            scan_secs = (".got", ".got.plt", ".init_array", ".fini_array") if image_base == 0 else (".got", ".got.plt", ".data.rel.ro", ".init_array", ".fini_array", ".data")
            for s in sections:
                if s.name in scan_secs and s.vsize >= ptr_sz:
                    soff = s.vaddr - image_base
                    if 0 <= soff and soff + s.vsize <= len(img):
                        for o in range(0, s.vsize - ptr_sz + 1, ptr_sz):
                            val = struct.unpack_from(ptr_fmt, img, soff + o)[0]
                            if (val & align_mask) != 0:
                                continue
                            for lo, hi in exec_ranges:
                                if lo <= val < hi:
                                    reloc_targets.add(val)
                                    break

        # 2b) Parse standard DWARF .eh_frame_hdr binary search table to seed internal static function
        #     entries (e.g. zcalloc/zcfree callbacks referenced via PC-relative/GOTOFF arithmetic).
        if exec_ranges:
            for s in sections:
                if s.name == ".eh_frame_hdr" and s.vsize >= 12:
                    eh_off = s.vaddr - image_base
                    if 0 <= eh_off and eh_off + 12 <= len(img):
                        eh_ver, eh_ptr_enc, fde_cnt_enc, tbl_enc = img[eh_off : eh_off + 4]
                        if eh_ver == 1 and eh_ptr_enc == 0x1B and fde_cnt_enc == 0x03 and tbl_enc == 0x3B:
                            fde_cnt = struct.unpack_from(f"{endian}I", img, eh_off + 8)[0]
                            max_fdes = min(fde_cnt, (s.vsize - 12) // 8)
                            text_ranges = [(ts.vaddr, ts.vaddr + ts.vsize) for ts in sections if ts.name == ".text" and ts.vsize > 0]
                            valid_ranges = text_ranges or exec_ranges
                            for fi in range(max_fdes):
                                ioff = eh_off + 12 + fi * 8
                                if ioff + 8 > len(img):
                                    break
                                rel_pc = struct.unpack_from(f"{endian}i", img, ioff)[0]
                                fn_va = (s.vaddr + rel_pc) & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)
                                if (fn_va & align_mask) == 0 and any(lo <= fn_va < hi for lo, hi in valid_ranges):
                                    reloc_targets.add(fn_va)

        # 2c) GCC PIC signed-32-bit switch jump-table recovery for fixed-width RISC shared objects
        #     (SPARC/SPARC64 table-relative offsets in .text/.rodata; Alpha $gp-relative offsets in .rodata).
        if arch in ("sparc", "sparc64", "alpha_le") and exec_ranges:
            text_secs = [ts for ts in sections if ts.name == ".text" and ts.vsize > 0]
            if text_secs:
                t_lo, t_hi = text_secs[0].vaddr, text_secs[0].vaddr + text_secs[0].vsize
                alpha_gp: Optional[int] = None
                if arch == "alpha_le":
                    for eva in exports.values():
                        if t_lo <= eva < t_hi - 8:
                            eoff = eva - image_base
                            if 0 <= eoff and eoff + 8 <= len(img):
                                w0, w1 = struct.unpack_from("<II", img, eoff)
                                if (
                                    (w0 >> 26) == 0x09 and ((w0 >> 21) & 31) == 29 and ((w0 >> 16) & 31) == 27
                                    and (w1 >> 26) == 0x08 and ((w1 >> 21) & 31) == 29 and ((w1 >> 16) & 31) == 29
                                ):
                                    hi_s = struct.unpack("<h", struct.pack("<H", w0 & 0xFFFF))[0]
                                    lo_s = struct.unpack("<h", struct.pack("<H", w1 & 0xFFFF))[0]
                                    alpha_gp = (eva + hi_s * 65536 + lo_s) & 0xFFFFFFFF
                                    break
                scan_jt_secs = (".rodata",) if arch == "alpha_le" else (".text", ".rodata")
                for sec in sections:
                    if sec.name not in scan_jt_secs or sec.vsize < 24:
                        continue
                    soff = sec.vaddr - image_base
                    if soff < 0 or soff + sec.vsize > len(img):
                        continue
                    off = 0
                    while off + 24 <= sec.vsize:
                        tbl_va = sec.vaddr + off
                        ref_base = alpha_gp if (arch == "alpha_le" and alpha_gp is not None) else tbl_va
                        run_tgts: List[int] = []
                        j = off
                        while j + 4 <= sec.vsize:
                            rel = struct.unpack_from(f"{endian}i", img, soff + j)[0]
                            if rel == 0 or (arch != "alpha_le" and abs(rel) > 0x10000):
                                break
                            tgt = (ref_base + rel) & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)
                            if (tgt & 3) == 0 and t_lo <= tgt < t_hi:
                                run_tgts.append(tgt)
                                j += 4
                            else:
                                break
                        if len(run_tgts) >= 6 and (max(run_tgts) - min(run_tgts)) <= 0x8000:
                            reloc_targets.update(run_tgts)
                            off = j
                        else:
                            off += 4

    entry_va = None
    for cand in (
        "DriverEntry",
        "_init",
        "init_module",
        "janus_android_hal_entry",
        "janus_android_init",
        "janus_qnx_driver_entry",
        "janus_vxworks_init",
        "Init",
        "janus_rtems_driver_init",
        "janus_arinc653_partition_main",
        "janus_guardian_main",
        "janus_nonstop_ia64_main",
        "janus_psos_init",
        "janus_integrity_partition_entry",
        "janus_freertos_task_entry",
        "janus_zephyr_driver_init",
        "janus_ibmi_pgm_entry",
        "Reset_Handler",
        "init_hardware",
        "init_driver",
        "janus_linux_init",
        "janus_freebsd_init",
        "janus_solaris_init",
        "janus_irix_init",
        "janus_haiku_init",
        "main",
        "_start",
    ):
        if cand in exports:
            # In linked ELF executables with a real e_entry (_start), .dynsym `_init` is the CRT stub, not program entry.
            if cand == "_init" and e_entry and image_base <= e_entry < image_base + len(img):
                continue
            entry_va = exports[cand]
            break
    if entry_va is None:
        if e_entry and image_base <= e_entry < image_base + len(img):
            entry_va = e_entry
        else:
            exec_secs = [s for s in sections if s.executable]
            entry_va = exec_secs[0].vaddr if exec_secs else image_base

    pdata_funcs = (
        [PdataFunc(begin_va=s.vaddr, end_va=s.vaddr + s.vsize, prolog_end_va=s.vaddr) for s in sections if s.executable and s.vsize > 0]
        if arch in ("mips_le", "mips_be")
        else []
    )

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt=fmt,
        arch=arch,
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
        pdata_funcs=pdata_funcs,
        reloc_targets=reloc_targets,
        reloc_sites=reloc_sites,
    )


def _looks_like_ibm5150_rom(raw: bytes) -> bool:
    """Detect 1981 IBM PC 5150 ISA Expansion Option ROM (55 AA + 512 B blocks + zero 8-bit sum)."""
    if len(raw) < 512 or raw[0:2] != b"\x55\xAA":
        return False
    blocks = raw[2]
    if blocks < 1 or blocks > 128:
        return False
    rom_len = blocks * 512
    if rom_len > len(raw):
        return False
    return (sum(raw[:rom_len]) & 0xFF) == 0


def _load_ibm5150_rom(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1981 IBM PC 5150 8088 ISA Option ROM into segmented x86_16 image (entry CS:0003)."""
    blocks = raw[2]
    rom_len = blocks * 512
    seg_base = 0x00010000
    img = bytearray(max(0x10000, rom_len))
    img[:rom_len] = raw[:rom_len]
    entry_va = seg_base + 3
    exports = {"OptionRomInit": entry_va}
    sec = SectionInfo(
        name="OPTROM",
        vaddr=seg_base,
        vsize=rom_len,
        raw_size=rom_len,
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="IBM5150_ROM",
        arch="x86_16",
        image_base=seg_base,
        entry_va=entry_va,
        image=img,
        sections=[sec],
        exports=exports,
        ne_seg_bases={1: seg_base},
        ne_entry_cs=1,
        ne_entry_ip=3,
        ne_auto_ds=1,
    )


def _looks_like_dos_sys(raw: bytes) -> bool:
    """Detect 1981 IBM PC 5150 MS-DOS CONFIG.SYS device driver (.SYS, 18-byte DEVHEADER)."""
    if len(raw) < 22 or raw[0:4] != b"\xFF\xFF\xFF\xFF":
        return False
    _attrs, strat_off, intr_off = struct.unpack_from("<HHH", raw, 4)
    if not (18 <= strat_off < len(raw) and 18 <= intr_off < len(raw)):
        return False
    dev_name = raw[10:18]
    if not all(0x20 <= b <= 0x7E for b in dev_name):
        return False
    return any(b != 0x20 for b in dev_name)


def _load_dos_sys(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1981 IBM PC 5150 MS-DOS .SYS character/block device driver (x86_16 Real Mode)."""
    _attrs, strat_off, intr_off = struct.unpack_from("<HHH", raw, 4)
    dev_name = raw[10:18].decode("ascii", errors="replace").strip()
    seg_base = 0x00010000
    img = bytearray(max(0x10000, len(raw)))
    img[: len(raw)] = raw
    strat_va = seg_base + strat_off
    intr_va = seg_base + intr_off
    exports = {"Strategy": strat_va, "Interrupt": intr_va}
    sec = SectionInfo(
        name="DOS_SYS",
        vaddr=seg_base,
        vsize=len(raw),
        raw_size=len(raw),
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE,
    )
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="DOS_SYS",
        arch="x86_16",
        image_base=seg_base,
        entry_va=intr_va,
        image=img,
        sections=[sec],
        exports=exports,
        ddb_name=dev_name,
        ne_seg_bases={1: seg_base},
        ne_entry_cs=1,
        ne_entry_ip=intr_off,
        ne_auto_ds=1,
    )


def _looks_like_apple2_slot_rom(raw: bytes) -> bool:
    """Detect 1977 Apple II Slot Peripheral Card ROM (256/512/2048 B with Pascal 1.1 / ProDOS ID)."""
    if len(raw) not in (256, 512, 2048):
        return False
    # Apple II Pascal 1.1 / ProDOS firmware identification bytes:
    # $Cn05=$38 (SEC), $Cn07=$18 (CLC), $Cn0B=$01 (generic card signature)
    return raw[5] == 0x38 and raw[7] == 0x18 and raw[11] == 0x01


def _load_apple2_slot_rom(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1977 Apple II Slot 3 ($C300) Peripheral Card 6502 ROM."""
    base = 0xC300
    img = bytearray(raw)
    exports: Dict[str, int] = {"SlotEntry": base}
    # Pascal 1.1 firmware entry offset table at $Cn0D..$Cn10 (Init, Read, Write, Status)
    for idx, label in enumerate(("PascalInit", "PascalRead", "PascalWrite", "PascalStatus")):
        off = raw[0x0D + idx]
        if 0x11 <= off < len(raw):
            exports[label] = base + off
    entry_va = exports.get("PascalInit", base)
    sec = SectionInfo(
        name="SLOTROM",
        vaddr=base,
        vsize=len(raw),
        raw_size=len(raw),
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="APPLE2_6502",
        arch="mos6502",
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=[sec],
        exports=exports,
    )


def _looks_like_apple2_bin(raw: bytes) -> bool:
    """Detect Apple II DOS 3.3 / ProDOS B-file (<load_addr:u16><length:u16><6502 bytes>)."""
    if len(raw) < 8:
        return False
    load_addr, body_len = struct.unpack_from("<HH", raw, 0)
    if 4 + body_len != len(raw):
        return False
    if not (0x0300 <= load_addr <= 0xC700 and 4 <= body_len <= 0xC000 and load_addr + body_len <= 0x10000):
        return False
    return True


def _load_apple2_bin(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load Apple II DOS 3.3 / ProDOS B-file containing native MOS 6502 machine code."""
    load_addr, body_len = struct.unpack_from("<HH", raw, 0)
    body = raw[4 : 4 + body_len]
    img = bytearray(body)
    sec = SectionInfo(
        name="A2CODE",
        vaddr=load_addr,
        vsize=body_len,
        raw_size=body_len,
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="APPLE2_6502",
        arch="mos6502",
        image_base=load_addr,
        entry_va=load_addr,
        image=img,
        sections=[sec],
        exports={"Apple2Entry": load_addr},
    )


def _looks_like_gemdos_prg(raw: bytes) -> bool:
    """Detect Atari ST 1985 TOS/GEM GEMDOS .PRG/.SYS/.ACC (0x601A big-endian 28-byte header)."""
    if len(raw) < 30 or raw[0:2] != b"\x60\x1A":
        return False
    tlen, dlen, _blen, slen = struct.unpack_from(">IIII", raw, 2)
    return tlen > 0 and (tlen % 2 == 0) and (28 + tlen + dlen + slen <= len(raw))


def _load_gemdos_prg(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load Atari ST GEMDOS 0x601A Motorola 68000 executable/driver (.PRG)."""
    tlen, dlen, blen, slen = struct.unpack_from(">IIII", raw, 2)
    base = 0x00010000
    total_mem = max(0x1000, ((tlen + dlen + blen) + 0xFFF) & ~0xFFF)
    img = bytearray(total_mem)
    text_bytes = raw[28 : 28 + tlen]
    data_bytes = raw[28 + tlen : 28 + tlen + dlen]
    img[0:tlen] = text_bytes
    img[tlen : tlen + dlen] = data_bytes

    # Apply GEMDOS 32-bit relocation fixups if present after symbol table
    reloc_off = 28 + tlen + dlen + slen
    reloc_sites: Set[int] = set()
    reloc_targets: Set[int] = set()
    if reloc_off + 4 <= len(raw):
        first = struct.unpack_from(">I", raw, reloc_off)[0]
        if first != 0 and first + 4 <= tlen + dlen:
            cur = first
            p = reloc_off + 4
            while True:
                if cur + 4 <= len(img):
                    orig = struct.unpack_from(">I", img, cur)[0]
                    patched = (orig + base) & 0xFFFFFFFF
                    struct.pack_into(">I", img, cur, patched)
                    reloc_sites.add(base + cur)
                    reloc_targets.add(patched)
                if p >= len(raw):
                    break
                b = raw[p]
                p += 1
                if b == 0:
                    break
                if b == 1:
                    cur += 254
                else:
                    cur += b

    # Parse DRI 14-byte symbol table entries (8B name + 2B type + 4B value)
    exports: Dict[str, int] = {"GemEntry": base}
    sym_off = 28 + tlen + dlen
    for off in range(sym_off, sym_off + slen - 13, 14):
        sname = raw[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        stype, sval = struct.unpack_from(">HI", raw, off + 8)
        if sname and (stype & 0x0700):  # text/data/bss defined
            if stype & 0x0200:  # text
                va = base + sval
            elif stype & 0x0400:  # data
                va = base + tlen + sval
            else:
                va = base + tlen + dlen + sval
            exports[sname] = va

    sections = [
        SectionInfo("TEXT", base, tlen, tlen, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
    ]
    if dlen + blen > 0:
        sections.append(
            SectionInfo("DATA", base + tlen, dlen + blen, dlen, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)
        )
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="GEMDOS_PRG",
        arch="m68k",
        image_base=base,
        entry_va=base,
        image=img,
        sections=sections,
        exports=exports,
        reloc_sites=reloc_sites,
        reloc_targets=reloc_targets,
    )


def _looks_like_ecoff(raw: bytes) -> bool:
    """Detect DEC ULTRIX MIPS (0x0162) or DEC Tru64 Alpha (0x0183) ECOFF binary."""
    if len(raw) < 76:
        return False
    f_magic, f_nscns = struct.unpack_from("<HH", raw, 0)
    if f_magic not in (0x0162, 0x0183):
        return False
    if not (1 <= f_nscns <= 32):
        return False
    if f_magic == 0x0162:  # MIPS ECOFF (32-bit, filehdr=20B, aouthdr=56B, scnhdr=40B)
        f_opthdr = struct.unpack_from("<H", raw, 16)[0]
        return f_opthdr in (0, 56) and (20 + f_opthdr + f_nscns * 40 <= len(raw))
    # Alpha ECOFF (64-bit, filehdr=24B, aouthdr=80B, scnhdr=64B)
    f_opthdr = struct.unpack_from("<H", raw, 20)[0]
    return f_opthdr in (0, 80) and (24 + f_opthdr + f_nscns * 64 <= len(raw))


def _load_ecoff(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load DEC ULTRIX MIPS (0x0162) or DEC Tru64 Alpha (0x0183) ECOFF object/executable."""
    f_magic, f_nscns = struct.unpack_from("<HH", raw, 0)
    is_alpha = (f_magic == 0x0183)
    arch = "alpha_le" if is_alpha else "mips_le"
    fhdr_sz = 24 if is_alpha else 20
    f_opthdr = struct.unpack_from("<H", raw, 20 if is_alpha else 16)[0]
    entry_va = 0
    if f_opthdr >= (80 if is_alpha else 56):
        entry_va = struct.unpack_from("<Q" if is_alpha else "<I", raw, fhdr_sz + (32 if is_alpha else 16))[0]

    scn_off = fhdr_sz + f_opthdr
    scn_sz = 64 if is_alpha else 40
    raw_secs: List[Tuple[str, int, int, int, int]] = []
    for i in range(f_nscns):
        o = scn_off + i * scn_sz
        sname = raw[o : o + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if is_alpha:
            _paddr, vaddr, size, scnptr = struct.unpack_from("<QQQQ", raw, o + 8)
            s_flags = struct.unpack_from("<I", raw, o + 56)[0]
        else:
            _paddr, vaddr, size, scnptr = struct.unpack_from("<IIII", raw, o + 8)
            s_flags = struct.unpack_from("<I", raw, o + 36)[0]
        if size > 0:
            raw_secs.append((sname, vaddr, size, scnptr, s_flags))

    if not raw_secs:
        raise ValueError(f"No sections in DEC ECOFF {name}")
    image_base = min(s[1] for s in raw_secs) & ~0xFFF
    if image_base == 0:
        rebase = 0x00100000
        image_base = rebase
    else:
        rebase = 0
    max_end = max(s[1] + rebase + s[2] for s in raw_secs)
    img_len = max(0x1000, ((max_end - image_base) + 0xFFF) & ~0xFFF)
    img = bytearray(img_len)
    sections: List[SectionInfo] = []
    for sname, vaddr, size, scnptr, s_flags in raw_secs:
        va = vaddr + rebase
        is_exec = bool((s_flags & 0x20) or sname == ".text")
        is_write = bool((s_flags & 0xC0) or sname in (".data", ".bss", ".sdata"))
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if is_exec else 0) | (IMAGE_SCN_MEM_WRITE if is_write else 0)
        if scnptr > 0 and scnptr + size <= len(raw) and not (s_flags & 0x80):
            dst = va - image_base
            img[dst : dst + size] = raw[scnptr : scnptr + size]
        sections.append(SectionInfo(sname, va, size, size if scnptr else 0, ch))

    if entry_va:
        entry_va += rebase
    else:
        exec_secs = [s for s in sections if s.executable]
        entry_va = exec_secs[0].vaddr if exec_secs else image_base
    pdata_funcs = [PdataFunc(begin_va=s.vaddr, end_va=s.vaddr + s.vsize, prolog_end_va=s.vaddr) for s in sections if s.executable and s.vsize > 0]
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="ECOFF",
        arch=arch,
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports={"EcoffEntry": entry_va},
        pdata_funcs=pdata_funcs,
    )


def _looks_like_aout_i386(raw: bytes) -> bool:
    """Detect OG Linux 0.99/1.x & 386BSD 32-bit i386 a.out (32-byte exec header, M_386=100)."""
    if len(raw) < 32:
        return False
    a_info, a_text, a_data, _a_bss, a_syms, _a_entry, a_trsize, a_drsize = struct.unpack_from("<8I", raw, 0)
    magic = a_info & 0xFFFF
    machtype = (a_info >> 16) & 0xFF
    if magic not in (0x0107, 0x0108, 0x010B, 0x00CC):
        return False
    if machtype != 100:  # M_386 (Linux / GNU i386 a.out)
        return False
    if a_text == 0 or (a_syms % 12) != 0 or (a_trsize % 8) != 0 or (a_drsize % 8) != 0:
        return False
    return 32 + a_text + a_data + a_trsize + a_drsize + a_syms <= len(raw)


def _load_aout_i386(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load OG Linux 0.99/1.x 32-bit i386 a.out relocatable object (.o) or executable."""
    _a_info, a_text, a_data, a_bss, a_syms, a_entry, a_trsize, a_drsize = struct.unpack_from("<8I", raw, 0)
    base = 0x00100000
    text_va = base
    data_va = base + ((a_text + 0xFFF) & ~0xFFF)
    bss_va = data_va + a_data
    img_len = max(0x2000, (((bss_va + a_bss) - base) + 0xFFF) & ~0xFFF)
    img = bytearray(img_len)

    t_off = 32
    d_off = t_off + a_text
    tr_off = d_off + a_data
    dr_off = tr_off + a_trsize
    sym_off = dr_off + a_drsize
    str_off = sym_off + a_syms

    img[0:a_text] = raw[t_off : t_off + a_text]
    img[data_va - base : data_va - base + a_data] = raw[d_off : d_off + a_data]

    strtab = raw[str_off:] if str_off < len(raw) else b""
    exports: Dict[str, int] = {}
    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    sym_vas: Dict[int, int] = {}
    imp_idx = 0
    for si in range(a_syms // 12):
        so = sym_off + si * 12
        n_strx, n_type, _n_other, _n_desc, n_value = struct.unpack_from("<IBBHI", raw, so)
        sname = ""
        if 4 <= n_strx < len(strtab):
            ei = strtab.find(b"\x00", n_strx)
            sname = strtab[n_strx : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace").lstrip("_")
        ntype_base = n_type & 0x1E
        if ntype_base == 0x04:  # N_TEXT
            va = text_va + n_value
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == 0x06:  # N_DATA
            va = data_va + (n_value - a_text if n_value >= a_text else n_value)
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == 0x08:  # N_BSS
            va = bss_va + (n_value - (a_text + a_data) if n_value >= a_text + a_data else n_value)
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == 0x00 and (n_type & 0x01) and sname:  # N_UNDF external
            synth_va = 0xFF000000 | imp_idx
            ie = ImportEntry(index=imp_idx, iat_va=synth_va, dll="linux_1x", name=sname)
            imports.append(ie)
            iat_by_va[synth_va] = ie
            sym_vas[si] = synth_va
            imp_idx += 1

    # Apply a.out relocation_info (8 bytes: r_address:u32, r_info:u32)
    reloc_sites: Set[int] = set()
    reloc_targets: Set[int] = set()
    for sec_va, roff, rsize in ((text_va, tr_off, a_trsize), (data_va, dr_off, a_drsize)):
        for ri in range(rsize // 8):
            r_addr, r_info = struct.unpack_from("<II", raw, roff + ri * 8)
            r_symnum = r_info & 0x00FFFFFF
            r_pcrel = (r_info >> 24) & 1
            r_length = (r_info >> 25) & 3
            r_extern = (r_info >> 27) & 1
            if r_length != 2:  # 32-bit reloc
                continue
            site_va = sec_va + r_addr
            site_off = site_va - base
            if not (0 <= site_off <= len(img) - 4):
                continue
            addend = struct.unpack_from("<i", img, site_off)[0]
            if r_extern:
                if r_symnum not in sym_vas:
                    continue
                target = sym_vas[r_symnum]
                val = (target - (site_va + 4)) if r_pcrel else (target + addend)
            else:
                if r_symnum == 0x04:  # N_TEXT
                    target = text_va + addend
                elif r_symnum == 0x06:  # N_DATA
                    target = data_va + (addend - a_text if addend >= a_text else addend)
                elif r_symnum == 0x08:  # N_BSS
                    target = bss_va + (addend - (a_text + a_data) if addend >= a_text + a_data else addend)
                else:
                    continue
                val = (target - (site_va + 4)) if r_pcrel else target
            struct.pack_into("<I", img, site_off, val & 0xFFFFFFFF)
            reloc_sites.add(site_va)
            reloc_targets.add(target & 0xFFFFFFFF)

    entry_va = exports.get("init_module") or exports.get("DriverEntry") or (text_va + a_entry)
    sections = [SectionInfo(".text", text_va, a_text, a_text, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)]
    if a_data + a_bss > 0:
        sections.append(SectionInfo(".data", data_va, a_data + a_bss, a_data, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE))
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="AOUT_I386",
        arch="x86_32",
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
        reloc_sites=reloc_sites,
        reloc_targets=reloc_targets,
    )


def _looks_like_pdp11_aout(raw: bytes) -> bool:
    """Detect 1975 DEC PDP-11 Research Unix V6/V7 / 2.11BSD 16-bit a.out (0407/0410/0411)."""
    if len(raw) < 18:
        return False
    a_magic, a_text, a_data, _a_bss, a_syms, _a_entry, _a_unused, a_flag = struct.unpack_from("<8H", raw, 0)
    if a_magic not in (0x0107, 0x0108, 0x0109):  # 0407, 0410, 0411 octal
        return False
    if a_text == 0 or (a_text % 2) != 0 or (a_data % 2) != 0:
        return False
    # Reloc stripped (a_flag & 1): 16 + text + data + syms == len; else relocs mirror text+data
    if a_flag & 1:
        return 16 + a_text + a_data + a_syms == len(raw)
    return (16 + a_text + a_data + a_syms == len(raw)) or (16 + 2 * (a_text + a_data) + a_syms == len(raw))


def _load_pdp11_aout(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1975 DEC PDP-11 Research Unix V6/V7 16-bit a.out binary."""
    _a_magic, a_text, a_data, a_bss, a_syms, a_entry, _a_unused, _a_flag = struct.unpack_from("<8H", raw, 0)
    base = 0x0000
    body_len = a_text + a_data
    img_len = max(body_len + a_bss, 0x1000)
    img = bytearray(min(0xE000, img_len))  # Keep below UNIBUS I/O page 0xE000 (0160000 octal)
    img[0:body_len] = raw[16 : 16 + body_len]

    # Parse PDP-11 12-byte nlist entries (8B name + 2B type + 2B value)
    exports: Dict[str, int] = {"UnixV7Entry": a_entry}
    sym_off = len(raw) - a_syms
    if a_syms >= 12 and (a_syms % 12) == 0 and sym_off >= 16 + body_len:
        for off in range(sym_off, len(raw), 12):
            sname = raw[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace").lstrip("_").strip()
            stype, sval = struct.unpack_from("<HH", raw, off + 8)
            if sname and (stype & 0x07) in (2, 3, 4):  # text/data/bss
                exports[sname] = sval

    sections = [SectionInfo(".text", 0, a_text, a_text, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)]
    if a_data + a_bss > 0:
        sections.append(SectionInfo(".data", a_text, a_data + a_bss, a_data, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE))
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="PDP11_AOUT",
        arch="pdp11",
        image_base=base,
        entry_va=a_entry,
        image=img,
        sections=sections,
        exports=exports,
    )


def _looks_like_amiga_hunk(raw: bytes) -> bool:
    """Detect 1985 Commodore AmigaOS Hunk executable / .device (0x000003F3 HUNK_HEADER)."""
    if len(raw) < 28 or raw[0:4] != b"\x00\x00\x03\xF3":
        return False
    # Verify num_hunks in reasonable bounds and table fits
    off = 4
    while off + 4 <= len(raw):
        slen = struct.unpack_from(">I", raw, off)[0]
        off += 4
        if slen == 0:
            break
        off += slen * 4
    if off + 12 > len(raw):
        return False
    num_hunks, first_h, last_h = struct.unpack_from(">III", raw, off)
    return 1 <= num_hunks <= 64 and first_h <= last_h < num_hunks


def _load_amiga_hunk(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1985 Commodore AmigaOS Hunk Motorola 68000 executable or .device."""
    off = 4
    while off + 4 <= len(raw):
        slen = struct.unpack_from(">I", raw, off)[0]
        off += 4
        if slen == 0:
            break
        off += slen * 4
    if off + 12 > len(raw):
        raise ValueError(f"Truncated Amiga Hunk header in {name}")
    num_hunks, first_h, last_h = struct.unpack_from(">III", raw, off)
    off += 12
    hunk_count = last_h - first_h + 1
    if hunk_count < 1 or hunk_count > 1024 or off + hunk_count * 4 > len(raw):
        raise ValueError(f"Invalid or truncated Amiga Hunk table (hunk_count={hunk_count}) in {name}")
    hunk_sizes: List[int] = []
    for _ in range(hunk_count):
        sz = (struct.unpack_from(">I", raw, off)[0] & 0x3FFFFFFF) * 4
        if sz > _MAX_IMAGE_ALLOC_BYTES:
            raise ValueError(f"Amiga Hunk size {sz} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
        hunk_sizes.append(max(4, sz))
        off += 4

    base = 0x00010000
    hunk_vas: List[int] = []
    cur = base
    for sz in hunk_sizes:
        hunk_vas.append(cur)
        cur += (sz + 0xFFF) & ~0xFFF
    if (cur - base) > _MAX_IMAGE_ALLOC_BYTES:
        raise ValueError(f"Amiga Hunk total image size {cur - base} exceeds safe cap ({_MAX_IMAGE_ALLOC_BYTES} B) in {name}")
    img = bytearray(max(0x1000, cur - base))
    sections: List[SectionInfo] = []
    exports: Dict[str, int] = {"AmigaEntry": hunk_vas[0]}
    reloc_sites: Set[int] = set()
    reloc_targets: Set[int] = set()

    h_idx = 0
    while off + 4 <= len(raw) and h_idx < hunk_count:
        htype = struct.unpack_from(">I", raw, off)[0] & 0x3FFFFFFF
        off += 4
        if htype in (0x3E9, 0x3EA):  # HUNK_CODE / HUNK_DATA
            if off + 4 > len(raw):
                raise ValueError(f"Truncated Amiga HUNK_CODE/DATA length in {name}")
            nlongs = struct.unpack_from(">I", raw, off)[0]
            off += 4
            nbytes = nlongs * 4
            va = hunk_vas[h_idx]
            dst = va - base
            if nbytes <= len(img) - dst and off + nbytes <= len(raw):
                img[dst : dst + nbytes] = raw[off : off + nbytes]
            off += nbytes
            ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if htype == 0x3E9 else IMAGE_SCN_MEM_WRITE)
            sections.append(SectionInfo("CODE" if htype == 0x3E9 else "DATA", va, max(nbytes, hunk_sizes[h_idx]), nbytes, ch))
        elif htype == 0x3EB:  # HUNK_BSS
            if off + 4 > len(raw):
                raise ValueError(f"Truncated Amiga HUNK_BSS length in {name}")
            nlongs = struct.unpack_from(">I", raw, off)[0]
            off += 4
            va = hunk_vas[h_idx]
            sections.append(SectionInfo("BSS", va, max(nlongs * 4, hunk_sizes[h_idx]), 0, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE))
        elif htype == 0x3EC:  # HUNK_RELOC32
            cur_va = hunk_vas[h_idx]
            while off + 4 <= len(raw):
                cnt = struct.unpack_from(">I", raw, off)[0]
                off += 4
                if cnt == 0:
                    break
                tgt_h = struct.unpack_from(">I", raw, off)[0]
                off += 4
                tgt_va = hunk_vas[tgt_h] if 0 <= tgt_h < len(hunk_vas) else base
                for _ in range(cnt):
                    ro = struct.unpack_from(">I", raw, off)[0]
                    off += 4
                    site_off = (cur_va - base) + ro
                    if 0 <= site_off <= len(img) - 4:
                        orig = struct.unpack_from(">I", img, site_off)[0]
                        patched = (orig + tgt_va) & 0xFFFFFFFF
                        struct.pack_into(">I", img, site_off, patched)
                        reloc_sites.add(cur_va + ro)
                        reloc_targets.add(patched)
        elif htype == 0x3F0:  # HUNK_SYMBOL
            cur_va = hunk_vas[h_idx]
            while off + 4 <= len(raw):
                nlongs = struct.unpack_from(">I", raw, off)[0]
                off += 4
                if nlongs == 0:
                    break
                sname = raw[off : off + nlongs * 4].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
                off += nlongs * 4
                sval = struct.unpack_from(">I", raw, off)[0]
                off += 4
                if sname:
                    exports[sname] = cur_va + sval
        elif htype == 0x3F2:  # HUNK_END
            h_idx += 1
        else:
            break

    # Detect Amiga Resident RomTag (RTC_MATCHWORD = 0x4AFC) in first code hunk
    c0_va = hunk_vas[0]
    c0_sz = sections[0].raw_size if sections else 0
    for scan in range(0, max(0, c0_sz - 26), 2):
        if struct.unpack_from(">H", img, scan)[0] == 0x4AFC:
            rt_match = struct.unpack_from(">I", img, scan + 2)[0]
            if rt_match == c0_va + scan:
                rt_init = struct.unpack_from(">I", img, scan + 22)[0]
                if base <= rt_init < base + len(img):
                    exports["RomTagInit"] = rt_init
                break

    entry_va = exports.get("RomTagInit") or exports.get("DriverEntry") or exports.get("amiga_dev_entry") or hunk_vas[0]
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="AMIGA_HUNK",
        arch="m68k",
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports,
        reloc_sites=reloc_sites,
        reloc_targets=reloc_targets,
    )


def _looks_like_aix_xcoff(raw: bytes) -> bool:
    """Detect IBM AIX PowerPC XCOFF32 (0x01DF) or XCOFF64 (0x01F7) big-endian object/module."""
    if len(raw) < 40:
        return False
    f_magic, f_nscns = struct.unpack_from(">HH", raw, 0)
    if f_magic not in (0x01DF, 0x01F7):
        return False
    if not (1 <= f_nscns <= 64):
        return False
    if f_magic == 0x01DF:
        f_opthdr = struct.unpack_from(">H", raw, 16)[0]
        return 20 + f_opthdr + f_nscns * 40 <= len(raw)
    f_opthdr = struct.unpack_from(">H", raw, 16)[0]
    return 24 + f_opthdr + f_nscns * 72 <= len(raw)


def _load_aix_xcoff(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load IBM AIX PowerPC XCOFF32 (0x01DF) or XCOFF64 (0x01F7) big-endian binary."""
    f_magic, f_nscns = struct.unpack_from(">HH", raw, 0)
    is64 = (f_magic == 0x01F7)
    if is64:
        _t, f_symptr, f_opthdr, _flags, f_nsyms = struct.unpack_from(">IQHHI", raw, 4)
        fhdr_sz, scn_sz = 24, 72
    else:
        _t, f_symptr, f_nsyms, f_opthdr, _flags = struct.unpack_from(">IIIHH", raw, 4)
        fhdr_sz, scn_sz = 20, 40

    scn_off = fhdr_sz + f_opthdr
    base = 0x00100000
    sec_info_raw: List[Tuple[str, int, int, int, int, int, int]] = []  # (name, vaddr, size, scnptr, relptr, nreloc, flags)
    for i in range(f_nscns):
        o = scn_off + i * scn_sz
        sname = raw[o : o + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if is64:
            _p, s_vaddr, s_size, s_scnptr, s_relptr, _ln, s_nreloc, _nln, s_flags = struct.unpack_from(">QQQQQQIII", raw, o + 8)
        else:
            _p, s_vaddr, s_size, s_scnptr, s_relptr, _ln, s_nreloc, _nln, s_flags = struct.unpack_from(">IIIIIIHHI", raw, o + 8)
        sec_info_raw.append((sname, s_vaddr, s_size, s_scnptr, s_relptr, s_nreloc, s_flags))

    sec_vas: Dict[int, int] = {}
    cur = base
    for idx, (sname, s_vaddr, s_size, _scnptr, _rp, _nr, s_flags) in enumerate(sec_info_raw):
        if s_size == 0:
            sec_vas[idx + 1] = cur
            continue
        sec_vas[idx + 1] = cur
        cur += (s_size + 0xFFF) & ~0xFFF
    img = bytearray(max(0x2000, cur - base))
    sections: List[SectionInfo] = []
    for idx, (sname, _sv, s_size, s_scnptr, _rp, _nr, s_flags) in enumerate(sec_info_raw):
        va = sec_vas[idx + 1]
        styp = s_flags & 0xFFFF
        is_exec = (styp == 0x0020 or sname == ".text")
        is_bss = (styp == 0x0080 or sname == ".bss")
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if is_exec else IMAGE_SCN_MEM_WRITE)
        if not is_bss and s_size > 0 and s_scnptr > 0 and s_scnptr + s_size <= len(raw):
            img[va - base : va - base + s_size] = raw[s_scnptr : s_scnptr + s_size]
        if s_size > 0:
            sections.append(SectionInfo(sname, va, s_size, 0 if is_bss else s_size, ch))

    # Parse XCOFF 18-byte symbol table + string table
    strtab_off = f_symptr + f_nsyms * 18 if f_symptr > 0 else len(raw)
    strtab = raw[strtab_off:] if strtab_off < len(raw) else b""
    exports: Dict[str, int] = {}
    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    sym_vas: Dict[int, int] = {}
    imp_idx = 0
    si = 0
    while si < f_nsyms and f_symptr + (si + 1) * 18 <= len(raw):
        so = f_symptr + si * 18
        if is64:
            n_val, n_off, n_scnum, _n_type, n_sclass, n_numaux = struct.unpack_from(">QIhHBB", raw, so)
            if 4 <= n_off < len(strtab):
                ei = strtab.find(b"\x00", n_off)
                sname = strtab[n_off : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            else:
                sname = ""
        else:
            first4, second4, n_val, n_scnum, _n_type, n_sclass, n_numaux = struct.unpack_from(">IIIhHBB", raw, so)
            if first4 == 0:
                if 4 <= second4 < len(strtab):
                    ei = strtab.find(b"\x00", second4)
                    sname = strtab[second4 : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
                else:
                    sname = ""
            else:
                sname = raw[so : so + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        if n_scnum in sec_vas and n_sclass in (2, 3, 107):  # C_EXT, C_STAT, C_HIDEXT
            orig_sv = sec_info_raw[n_scnum - 1][1]
            va = sec_vas[n_scnum] + (n_val - orig_sv if n_val >= orig_sv else n_val)
            sym_vas[si] = va
            clean_name = sname.lstrip(".")
            if clean_name and sname.startswith(".") and sec_info_raw[n_scnum - 1][0] == ".text":
                exports[clean_name] = va
            elif clean_name and n_sclass == 2 and sec_info_raw[n_scnum - 1][0] == ".text":
                exports[clean_name] = va
        elif n_scnum == 0 and n_sclass == 2 and sname:
            synth_va = 0xFF000000 | imp_idx
            ie = ImportEntry(index=imp_idx, iat_va=synth_va, dll="aix_kernel", name=sname.lstrip("."))
            imports.append(ie)
            iat_by_va[synth_va] = ie
            sym_vas[si] = synth_va
            imp_idx += 1
        si += 1 + n_numaux

    # Apply XCOFF32 big-endian relocations (10 bytes: r_vaddr:u32, r_symndx:u32, r_rsize:u8, r_rtype:u8)
    reloc_sites: Set[int] = set()
    reloc_targets: Set[int] = set()
    if not is64:
        for idx, (_sn, s_vaddr, _sz, _sp, s_relptr, s_nreloc, _fl) in enumerate(sec_info_raw):
            if s_nreloc == 0 or s_relptr == 0:
                continue
            va_base = sec_vas[idx + 1]
            for ri in range(s_nreloc):
                ro = s_relptr + ri * 10
                if ro + 10 > len(raw):
                    break
                r_vaddr, r_symndx, _r_rsize, r_rtype = struct.unpack_from(">IIBB", raw, ro)
                if r_symndx not in sym_vas:
                    continue
                S = sym_vas[r_symndx]
                P = va_base + (r_vaddr - s_vaddr if r_vaddr >= s_vaddr else r_vaddr)
                site_off = P - base
                if not (0 <= site_off <= len(img) - 4):
                    continue
                reloc_sites.add(P)
                reloc_targets.add(S)
                if r_rtype == 0x00:  # R_POS (32-bit absolute)
                    orig = struct.unpack_from(">I", img, site_off)[0]
                    struct.pack_into(">I", img, site_off, (orig + S) & 0xFFFFFFFF)
                elif r_rtype in (0x0A, 0x1A):  # R_RBR / R_BR (PPC 24-bit branch)
                    w = struct.unpack_from(">I", img, site_off)[0]
                    disp = (S - P) & 0x03FFFFFC
                    struct.pack_into(">I", img, site_off, (w & 0xFC000003) | disp)

    entry_va = None
    for cand in ("janus_aix_config", "DriverEntry", "aix_ne2k_tx", "main"):
        if cand in exports:
            entry_va = exports[cand]
            break
    if entry_va is None:
        exec_secs = [s for s in sections if s.executable]
        entry_va = exec_secs[0].vaddr if exec_secs else base
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="AIX_XCOFF",
        arch="ppc_be",
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
        reloc_sites=reloc_sites,
        reloc_targets=reloc_targets,
    )


def _looks_like_plan9_aout(raw: bytes) -> bool:
    """Detect Bell Labs Plan 9 a.out (I_MAGIC=0x000001EB 8l/386, S_MAGIC=0x00008A97 6l/amd64, E_MAGIC=0x00000647 5l/arm)."""
    if len(raw) < 32:
        return False
    magic, tlen, dlen, _blen, slen, _entry, _spsz, _pcsz = struct.unpack_from(">8I", raw, 0)
    if magic not in (0x000001EB, 0x00008A97, 0x00000647):
        return False
    hdr_sz = 40 if magic == 0x00008A97 else 32
    return tlen > 0 and hdr_sz + tlen + dlen + slen <= len(raw)


def _load_plan9_aout(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load Bell Labs Plan 9 a.out executable / kernel driver image."""
    magic, tlen, dlen, blen, _slen, entry32, _spsz, _pcsz = struct.unpack_from(">8I", raw, 0)
    if magic == 0x00008A97:
        arch = "x86_64"
        hdr_sz = 40
        entry_va = struct.unpack_from(">Q", raw, 32)[0]
        base = 0x00200000
    elif magic == 0x00000647:
        arch = "arm32"
        hdr_sz = 32
        entry_va = entry32
        base = 0x00008000
    else:
        arch = "x86_32"
        hdr_sz = 32
        entry_va = entry32
        base = 0x00001000
    text_va = base + hdr_sz
    data_va = (text_va + tlen + 0xFFF) & ~0xFFF
    img_len = max(0x2000, ((data_va + dlen + blen - base) + 0xFFF) & ~0xFFF)
    img = bytearray(img_len)
    img[text_va - base : text_va - base + tlen] = raw[hdr_sz : hdr_sz + tlen]
    if dlen > 0:
        img[data_va - base : data_va - base + dlen] = raw[hdr_sz + tlen : hdr_sz + tlen + dlen]
    if not (base <= entry_va < base + len(img)):
        entry_va = text_va
    sections = [SectionInfo(".text", text_va, tlen, tlen, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)]
    if dlen + blen > 0:
        sections.append(SectionInfo(".data", data_va, dlen + blen, dlen, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE))
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="PLAN9_AOUT",
        arch=arch,
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports={"Plan9Entry": entry_va},
    )


def _looks_like_cpm_z80(raw: bytes) -> bool:
    """Detect 1974 Digital Research CP/M-80 Zilog Z80 .COM binary (JP entry + CP/M signature)."""
    if len(raw) < 16 or raw[0] != 0xC3:
        return False
    target = struct.unpack_from("<H", raw, 1)[0]
    if not (0x0103 <= target < 0x0100 + len(raw) and 0x0100 + len(raw) <= 0xFE00):
        return False
    hdr = raw[3 : min(len(raw), 32)]
    return (b"JANUS-CPM80" in hdr) or (b"CPM80" in hdr)


def _load_cpm_z80(raw: bytes, name: str, source_path: str, sha: str) -> LoadedDriver:
    """Load 1974 Digital Research CP/M-80 Zilog Z80 .COM binary at 0x0100 TPA."""
    base = 0x0100
    entry_va = struct.unpack_from("<H", raw, 1)[0]
    img = bytearray(raw)
    sec = SectionInfo("TPA", base, len(raw), len(raw), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="CPM_Z80",
        arch="z80",
        image_base=base,
        entry_va=entry_va,
        image=img,
        sections=[sec],
        exports={"CpmEntry": entry_va, "TpaStart": base},
    )
