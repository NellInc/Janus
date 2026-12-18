"""Authoritative 33-ISA, 56-Format, and 144-Target Catalog for JANUS-AOT (Apache-2.0).

Single source of truth imported by cli.py, universal_converter.py,
scripts/build_catalog_manifest.py, and scripts/check_parity.py.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Tuple

from . import __version__

EM_PI32V2 = 0xF1  # 241: Zhuhai JieLi AC7911B / AC791N / Pi32v2 ELF32 little-endian


@dataclass(frozen=True)
class IsaSpec:
    key: str
    label: str
    bits: int
    endian: str
    era: str
    elf_e_machine: int | None
    lifter_module: str


# All 33 CPU ISAs supported by JANUS-AOT (+ IEC 61131-3 PLC IL = 34 total lifting targets)
ISAS: Tuple[IsaSpec, ...] = (
    IsaSpec("pdp11", "DEC PDP-11", 16, "little", "1970s", None, "lift_pdp11"),
    IsaSpec("z80", "Zilog Z80 / Intel 8080", 8, "little", "1970s", 220, "lift_z80"),
    IsaSpec("mos6502", "MOS 6502 / 65C02 / 65C816", 8, "little", "1970s", None, "lift_6502"),
    IsaSpec("vax", "DEC VAX-11", 32, "little", "1970s", 75, "lift_vax"),
    IsaSpec("m6809", "Motorola 6809 / Hitachi 6309", 8, "big", "1970s", None, "lift_obscure_isas"),
    IsaSpec("x86_16", "Intel 8086 / 286 Real & Protected Mode", 16, "little", "1970s", 3, "lift_x86_16"),
    IsaSpec("m68k", "Motorola 68000 / 68020 / 68040", 32, "big", "1970s", 4, "lift_m68k"),
    IsaSpec("mcs51", "Intel 8051 / MCS-51", 8, "little", "1980s", 165, "lift_dsp_and_avionics_isas"),
    IsaSpec("mil1750a", "MIL-STD-1750A Avionics", 16, "big", "1980s", None, "lift_dsp_and_avionics_isas"),
    IsaSpec("tms320", "Texas Instruments TMS320 DSP", 16, "little", "1980s", 140, "lift_dsp_and_avionics_isas"),
    IsaSpec("x86_32", "Intel / AMD IA-32 (i386 - Pentium 4)", 32, "little", "1980s", 3, "lift_x86"),
    IsaSpec("arm32", "ARMv4T - ARMv7-A / Thumb-2", 32, "little", "1980s", 40, "lift_arm32"),
    IsaSpec("mips_be", "MIPS I - MIPS64 Big-Endian", 32, "big", "1980s", 8, "lift_mips_be"),
    IsaSpec("mips_le", "MIPS I - MIPS32R2 / R5900 / Allegrex LE", 32, "little", "1980s", 8, "lift_mips"),
    IsaSpec("sparc", "Sun SPARC V7 / V8", 32, "big", "1980s", 2, "lift_sparc"),
    IsaSpec("parisc", "HP PA-RISC 1.1 / 2.0", 32, "big", "1980s", 15, "lift_obscure_isas"),
    IsaSpec("sm83", "Sharp SM83 (Game Boy LR35902)", 8, "little", "1980s", None, "lift_z80"),
    IsaSpec("alpha_le", "DEC Alpha AXP (21064 / 21164 / 21264)", 64, "little", "1990s", 36902, "lift_alpha"),
    IsaSpec("ppc_be", "IBM / Motorola PowerPC 32/64 Big-Endian", 32, "big", "1990s", 20, "lift_ppc_be"),
    IsaSpec("ppc_le", "PowerPC 604 / POWER8+ Little-Endian", 32, "little", "1990s", 20, "lift_ppc"),
    IsaSpec("sparc64", "Sun UltraSPARC V9 (64-bit)", 64, "big", "1990s", 43, "lift_sparc"),
    IsaSpec("sh4", "Hitachi / Renesas SuperH SH-2 / SH-4", 32, "little", "1990s", 42, "lift_obscure_isas"),
    IsaSpec("avr", "Atmel / Microchip AVR (ATmega)", 8, "little", "1990s", 83, "lift_wireless_mcu_isas"),
    IsaSpec("xtensa", "Tensilica / Cadence Xtensa LX6 / LX7", 32, "little", "1990s", 94, "lift_wireless_mcu_isas"),
    IsaSpec("tricore", "Infineon TriCore AURIX Automotive", 32, "little", "1990s", 44, "lift_infra_medical_isas"),
    IsaSpec("pic18", "Microchip PIC18 Industrial MCU", 8, "little", "2000s", 204, "lift_wireless_mcu_isas"),
    IsaSpec("msp430", "Texas Instruments MSP430 16-bit MCU", 16, "little", "2000s", 105, "lift_infra_medical_isas"),
    IsaSpec("s390x", "IBM z/Architecture (s390x 64-bit BE)", 64, "big", "2000s", 22, "lift_s390x"),
    IsaSpec("ia64", "Intel / HP Itanium (IA-64 EPIC)", 64, "little", "2000s", 50, "lift_ia64"),
    IsaSpec("x86_64", "AMD64 / Intel 64 (SSE4.2 / AVX2 / AVX-512)", 64, "little", "2000s", 62, "lift_x64"),
    IsaSpec("arm64", "ARMv8-A / ARMv9-A (AArch64 / Apple Silicon)", 64, "little", "2010s", 183, "lift_arm64"),
    IsaSpec("riscv64", "RISC-V RV32IMAC / RV64GC", 64, "little", "2010s", 243, "lift_riscv64"),
    IsaSpec("pi32v2", "Zhuhai JieLi Pi32v2 (AC7911B / AC791N 32-bit RISC+DSP)", 32, "little", "2020s", EM_PI32V2, "lift_pi32v2"),
)

ISA_KEYS: Tuple[str, ...] = tuple(spec.key for spec in ISAS)
ISA_BY_KEY: Dict[str, IsaSpec] = {spec.key: spec for spec in ISAS}
PLC_LANGUAGES: Tuple[str, ...] = ("plc_iec61131",)
FORMAT_COUNT = 56


def list_supported_isas() -> List[Dict[str, Any]]:
    """Return serializable metadata for all 33 JANUS-AOT CPU ISAs."""
    return [asdict(spec) for spec in ISAS]


def get_catalog_summary() -> Dict[str, Any]:
    """Return top-level version and count summary for CLI and parity checks."""
    from .universal_converter import list_builtin_drivers, list_supported_targets

    targets = list_supported_targets()
    builtins = list_builtin_drivers()
    return {
        "version": __version__,
        "isa_count": len(ISAS),
        "plc_language_count": len(PLC_LANGUAGES),
        "format_count": FORMAT_COUNT,
        "target_count": len(targets),
        "builtin_count": len(builtins),
        "isas": list_supported_isas(),
    }
