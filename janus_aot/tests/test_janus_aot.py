"""Comprehensive verification and mutation-sensitivity test suite for JANUS-AOT.

Covers:
  - Multi-format parsing across ALL 32 CPU architectures (+ IEC 61131-3 PLC IL) and 56 binary format families (1974 to 2026+):
    1974 CP/M-80 Zilog Z80 .COM, 1975 Research Unix V7 PDP-11 a.out, DEC RT-11 .SAV & RSX-11M .TSK,
    1977 Apple II MOS 6502 Slot ROM & B-file, 1977 DEC VAX 4.3BSD a.out & OpenVMS VAX .EXE,
    1980 Intel 8051/MCS-51 ROM & Microware OS-9/6809 & OS-9/68k, 1981 IBM PC 5150 8088 MS-DOS .SYS
    & Option ROM, 1985 Digital Research GEM (PC 8086 & Atari ST GEMDOS 68k .PRG), 1985 Commodore
    AmigaOS Hunk 68k .device, 1986 HP-UX PA-RISC 1.1 SOM, SuperH SH-4 ELF, TI TMS320 Ultrasound
    COFF, MIL-STD-1750A Avionics, SunOS 4 SPARC a.out, DEC ULTRIX MIPS & Tru64 Alpha ECOFF,
    SGI IRIX MIPS32/64 BE, IBM AIX PowerPC XCOFF, IBM OS/2 1.x NE & Warp LX, IBM z/OS GOFF &
    z/Architecture s390x, Bell Labs Plan 9 a.out, BeOS/Haiku ELF64, Windows PE32/PE32+/LE/NE,
    Classic Mac OS System 1-7 68k DRVR & Mac OS 7.5-9 PowerPC PEF ndrv, Mac OS X / macOS Mach-O
    KEXT/DriverKit, Sun Solaris SPARC V8/V9 & x86, FreeBSD .ko, OG Linux i386 a.out,
    and modern Linux ELF32/ELF64 .ko
  - 19-ISA core instruction certification (Rosetta 2 + Rosetta-free QEMU TCG, native ARM64,
    plus 16 native ARM64 -O2 semantic/differential suites including z80, mips_be, s390x) plus
    8 additional native ARM64 -O2 semantic certifiers (vax, sm83, parisc, sh4, m6809, mcs51,
    tms320, mil1750a, xtensa, avr, pic18, tricore, msp430 -> all 32 CPU ISAs certified), each paired with an assertion-guarded mutation control
  - 100% Rosetta-free operation under JANUS_NO_ROSETTA=1, native 68000 & Alpha AXP
    recompilers, 4 new real-world hardware classes (SB16, Intel e1000 live QEMU PCAP,
    USB UHCI, NVMe), live Ring-0 Linux-ABI & FreeBSD-ABI QEMU kernel boots, and
    WebAssembly 32-bit live Node v24 execution + DKMS/INF/FreeBSD install packages
  - All 144 output targets (incl. DEC VAX, Game Boy SM83, BBC Micro, Archimedes/RISC OS,
    C64, ZX Spectrum, MSX, NeXTSTEP 68k, OS/2 1.x, IRIX64, Audio VST2/VST3/AU/AUv3/CLAP,
    QNX, VxWorks, WinCE, NetWare NLM, OpenVMS/HP-UX, Palm OS, Symbian, Cortex-M/RV32,
    HP-UX PA-RISC SOM, SuperH SH-4, OS-9/6809 & 68k, Intel 8051, TI TMS320 Ultrasound,
    MIL-STD-1750A, pSOS+, RTEMS LEON, LynxOS-178, INTEGRITY-178, FreeRTOS, Zephyr,
    DEC RT-11/RSX-11M, Phar Lap ETS, SunOS 4, Tandem NonStop, IBM z/OS GOFF, IBM i/OS400,
    Motorola DSP56300 TETRA/P25, Broadcom .hcd / Intel .sfi / Nordic nRF52 / BlueZ HCI /
    Windows BTHPORT / WASM BT Firewall, iPadOS .dext / iOS AUv3 / NetExt / BLE XCFramework /
    WASM PostScript Rasterizer, ESP32 Xtensa / AVR / PIC18 / TriCore ECU / MSP430 Pump /
    IEC 61131-3 PLC WASM / UEFI DXE / OpenBMC FIT / TWAIN-UVC Bridge, and all 17 Android 1.0-16+
    targets across 21 Android releases) and 94 built-ins across all 32 CPU ISAs (+ PLC IL) and
    50 of 56 format families via Universal Converter + Web UI (plus universal `--harden` and `--raw-flash` Intel HEX / Motorola S-Record / EPROM discovery)
  - Cryptographic source-to-receipt verification of all 17 unmodified -O2 PE32+ .sys
    binaries and 51/51 real Google Colab QEMU hardware MMU W^X boots

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import base64
from pathlib import Path
import struct
import threading
import urllib.error
import urllib.request

import pefile
import pytest

from janus_aot.android_shims import verify_all_android_versions, verify_android_bilateral
from janus_aot.apple2_reversible import verify_mseries_apple2_reversibility
from janus_aot.audio_vst_shims import verify_audio_vst_bilateral
from janus_aot.bluetooth_hardening_shims import verify_bluetooth_hardening
from janus_aot.industrial_embedded_shims import verify_industrial_and_embedded
from janus_aot.ios_ipados_and_interposers import verify_ios_ipados_and_interposers
from janus_aot.lift_dsp_and_avionics_isas import verify_dsp_and_avionics_isas
from janus_aot.lift_infra_medical_isas import verify_infra_medical_and_preboot
from janus_aot.lift_obscure_isas import verify_obscure_isas_a
from janus_aot.lift_vax import verify_vax_reversible
from janus_aot.lift_wireless_mcu_isas import verify_wireless_mcu_isas
from janus_aot.universal_hardening_and_raw_flash import (
    encode_intel_hex,
    encode_motorola_srec,
    run_universal_hardening_and_raw_flash_verification,
)
from janus_aot.marooned_micros_and_workstations import verify_marooned_micros_and_workstations
from janus_aot.rtos_instruments_and_bigiron import verify_rtos_instruments_and_bigiron
from janus_aot.builder import audit_sys_binary, build_driver_target, build_native_sys
from janus_aot.certifier import (
    certify_6502_semantics,
    certify_arm32_semantics,
    certify_arm64_with_mutation_control,
    certify_m68k_semantics,
    certify_mips_be_isa_semantics,
    certify_pdp11_isa_semantics,
    certify_ppc_be_semantics,
    certify_risc_with_mutation_controls,
    certify_riscv64_semantics,
    certify_s390x_isa_semantics,
    certify_sparc32_semantics,
    certify_sparc64_semantics,
    certify_with_mutation_control,
    certify_x64_with_mutation_control,
    certify_x86_16_semantics,
    certify_z80_isa_semantics,
)
from janus_aot.classic_os_shims import verify_big_iron_and_classic_os
from janus_aot.converter_app import create_converter_server
from janus_aot.cpm_z80_reversible import verify_modern_cpm_z80_reversibility
from janus_aot.dec_gem_shims import verify_dec_and_gem
from janus_aot.hw_classes_and_live_ring0 import verify_hw_classes_and_live_ring0
from janus_aot.retro_native_emitters import verify_native_68k_and_alpha_recompilers
from janus_aot.wasm_and_packaging import verify_wasm_and_packaging
from janus_aot.formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
    load_driver,
    load_driver_bytes,
)
from janus_aot.ibm5150_reversible import verify_win11_ibm5150_reversibility
from janus_aot.lift_alpha import lift_alpha_driver
from janus_aot.lift_arm32 import lift_arm32_driver
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.lift_ia64 import lift_ia64_driver
from janus_aot.lift_m68k import build_system7_68k_ne2000_drvr, lift_m68k_driver
from janus_aot.lift_mips import lift_mips_driver
from janus_aot.lift_ppc import lift_ppc_driver
from janus_aot.lift_ppc_be import build_macos9_pef_ne2000_ndrv, lift_ppc_be_driver
from janus_aot.lift_riscv64 import lift_riscv64_driver
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.lift_x86 import lift_x86_driver
from janus_aot.lift_x86_16 import build_win31_ne_ne2000_drv, lift_x86_16_driver
from janus_aot.linux_shims import (
    LINUX_TARGETS,
    audit_linux_ko,
    build_linux_ko_shim,
    build_sample_linux_ne2000_ko,
)
from janus_aot.live_aha154x import run_live_aha154x_crossing
from janus_aot.live_ne2000 import (
    run_live_ne2000_crossing,
    run_live_ne2000_ia64_to_arm64,
    run_live_ne2000_x64_to_arm64,
)
from janus_aot.live_vxd import run_live_esdi506_vxd
from janus_aot.macos_legacy_shims import (
    MACOS_LEGACY_TARGETS,
    build_macos_legacy_driver,
    build_sample_macos_kext,
)
from janus_aot.macos_shims import (
    audit_macos_macho,
    build_macos_driver_artifact,
    build_macos_driverkit_dext,
    run_live_macos_universal_driver,
)
from janus_aot.pdp11_unix_reversible import verify_modern_pdp11_unix_reversibility
from janus_aot.rosetta_free_oracle import (
    certify_x64_qemu_tcg_rosetta_free,
    certify_x86_qemu_tcg_rosetta_free,
    rosetta_available,
    run_macos_x64_slice_rosetta_free,
)
from janus_aot.solaris_shims import verify_solaris_bilateral
from janus_aot.unix_bsd_oglinux import verify_freebsd_and_og_linux
from janus_aot.universal_converter import (
    convert_driver,
    list_builtin_drivers,
    list_supported_targets,
)
from janus_aot.win64_amsint import (
    AMSINT_NTOS_EXPORTS,
    audit_amsint_sys,
    build_amsint_sys,
)
from janus_aot.win64_arm_cross import (
    NE2000_ARM64_EXPECTED_MARKER,
    RTL8029_ARM32_EXPECTED_MARKER,
    build_guest_arm32_and_lift,
    build_guest_arm64_and_lift,
    build_ne2000_arm64_x64_sys,
    build_rtl8029_arm32_arm64_sys,
)
from janus_aot.win64_atapi import build_atapi_x64_sys
from janus_aot.win64_bridge import (
    audit_guest_sys,
    build_guest_x64_sys,
    verify_win64_bridge_under_rosetta,
)
from janus_aot.win64_kernel import DUAL_ISA_NTOS_EXPORTS, audit_dual_isa_sys
from janus_aot.win64_ne2000_ia64 import (
    NE2000_IA64_NTOS_EXPORTS,
    audit_ne2000_ia64_x64_sys,
    build_ne2000_ia64_x64_sys,
)
from janus_aot.win64_rtl8029 import (
    RTL8029_NTOS_EXPORTS,
    audit_rtl8029_sys,
    build_rtl8029_sys,
)
from janus_aot.win64_rtl8139 import (
    RTL8139_NTOS_EXPORTS,
    audit_rtl8139_sys,
    build_rtl8139_sys,
)
from janus_aot.win64_vga import (
    VGA_NTOS_EXPORTS,
    audit_vga_sys,
    audit_vga_x64_sys,
    build_vga_sys,
    build_vga_x64_sys,
)
from janus_aot.win64_vgaia64 import (
    VGAIA64_NTOS_EXPORTS,
    audit_vgaia64_arm64_sys,
    build_vgaia64_arm64_sys,
)
from janus_aot.win64_vgapnp64 import (
    VGAPNP64_NTOS_EXPORTS,
    audit_vgapnp64_arm64_sys,
    build_vgapnp64_arm64_sys,
)
from janus_aot.win64_vioscsi import (
    VIOSCSI_NTOS_EXPORTS,
    audit_vioscsi_sys,
    build_vioscsi_sys,
)
from janus_aot.win_os_shims import build_win_os_shim_sys
import json
import subprocess


def _restamp_pe_checksum(raw: bytearray) -> None:
    """Recompute and write a valid PE32+ CheckSum so non-checksum mutations stay isolated."""
    lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    struct.pack_into("<I", raw, lfanew + 24 + 0x40, 0)
    pe = pefile.PE(data=bytes(raw), fast_load=True)
    struct.pack_into("<I", raw, lfanew + 24 + 0x40, pe.generate_checksum() & 0xFFFFFFFF)


NTMINI_ROOT = Path(__file__).resolve().parents[2]
SRC = NTMINI_ROOT / "source"
NE2000_H = NTMINI_ROOT / "source" / "NE2000_XP_EMBEDDED.H"
AHA_X86_H = NTMINI_ROOT / "source" / "AHA154X_NT351_EMBEDDED.H"
BUSLOGIC_H = NTMINI_ROOT / "source" / "BUSLOGIC_NT351_EMBEDDED.H"
AHA_MIPS_H = NTMINI_ROOT / "source" / "AHA154X_MIPS_EMBEDDED.H"
AHA_ALPHA_H = NTMINI_ROOT / "source" / "AHA154X_ALPHA_EMBEDDED.H"
JOYPORT_PPC_H = NTMINI_ROOT / "source" / "JOYPORT_PPC_EMBEDDED.H"
ESDI506_PDR = NTMINI_ROOT.parent / "esdi_506_extracted" / "ESDI_506.PDR"
RECEIPTS_DIR = Path(__file__).resolve().parents[1] / "receipts"


def test_multiformat_parsing():
    ne2k = load_driver(NE2000_H)
    assert ne2k.fmt == "PE32" and ne2k.arch == "x86_32"
    assert len(ne2k.imports) == 31

    mips = load_driver(AHA_MIPS_H)
    assert mips.fmt == "PE32" and mips.arch == "mips_le"
    assert len(mips.pdata_funcs) == 24
    assert len(mips.imports) == 17

    vxd = load_driver(ESDI506_PDR)
    assert vxd.fmt == "LE" and vxd.arch == "x86_32"
    assert vxd.ddb_name == "ESDI_506"
    assert vxd.control_proc_va == 0x00100000
    assert len(vxd.vmm_calls) >= 100


def test_deterministic_strict_lifting():
    for path, pfx in [
        (NE2000_H, "ne2000_xp"),
        (AHA_X86_H, "aha154x_x86"),
        (BUSLOGIC_H, "buslogic_x86"),
        (AHA_MIPS_H, "aha154x_mips"),
    ]:
        drv = load_driver(path, name=pfx)
        lift_fn = lift_mips_driver if drv.arch == "mips_le" else lift_x86_driver
        r1 = lift_fn(drv, prefix=pfx, strict=True)
        r2 = lift_fn(drv, prefix=pfx, strict=True)
        assert r1.c_source == r2.c_source, f"Non-deterministic lifting for {pfx}"
        assert r1.unsupported == []
        assert r1.block_count > 100


def test_rosetta_differential_certifier_with_mutation_control():
    rep = certify_with_mutation_control(states_per_form=16)
    assert rep.forms_tested >= 300
    assert rep.forms_differ == 0, f"Diffs found: {rep.diffs[:5]}"
    assert rep.forms_identical == rep.forms_tested
    assert rep.mutation_caught is True, "Certifier failed to catch injected 1-bit CF defect!"


def test_hvci_wx_clean_pe32plus_builds_and_rwx_mutation_control(tmp_path: Path):
    for path, pfx, strict in [
        (NE2000_H, "ne2000_xp", True),
        (AHA_X86_H, "aha154x_x86", True),
        (AHA_MIPS_H, "aha154x_mips", True),
        (ESDI506_PDR, "esdi506_vxd", False),
    ]:
        drv = load_driver(path, name=pfx)
        lift = (
            lift_mips_driver(drv, prefix=pfx, strict=strict)
            if drv.arch == "mips_le"
            else lift_x86_driver(drv, prefix=pfx, strict=strict)
        )
        for arch in ("x86_64", "arm64"):
            opt = "-O1" if pfx == "esdi506_vxd" else "-O2"
            a = build_native_sys(lift, tmp_path, target_arch=arch, opt_level=opt)
            assert a.valid, a.errors
            assert a.hvci_wx_clean
            assert a.rwx_sections == []
            assert a.nx_compat
            assert a.dynamic_base
            assert a.checksum_valid
            assert a.pe32_plus
            assert a.subsystem == 1

    # Mutation-sensitivity control 1 (isolated): mark .text RWX and re-stamp checksum -> auditor rejects RWX!
    orig_sys = tmp_path / "ne2000_xp_aot_arm64.sys"
    mut_sys = tmp_path / "ne2000_xp_aot_arm64_MUTATED_RWX.sys"
    pe = pefile.PE(data=orig_sys.read_bytes(), fast_load=False)
    raw = bytearray(orig_sys.read_bytes())
    sec0 = pe.sections[0]
    ch_off = sec0.get_field_absolute_offset("Characteristics")
    new_ch = sec0.Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
    struct.pack_into("<I", raw, ch_off, new_ch)
    _restamp_pe_checksum(raw)
    mut_sys.write_bytes(raw)

    mut_audit = audit_sys_binary(mut_sys, expected_arch="arm64")
    assert mut_audit.valid is False
    assert mut_audit.checksum_valid is True
    assert mut_audit.hvci_wx_clean is False
    assert len(mut_audit.rwx_sections) >= 1

    # Mutation-sensitivity control 2: corrupt PE checksum -> auditor rejects checksum!
    mut_ck = tmp_path / "ne2000_xp_aot_arm64_MUTATED_CSUM.sys"
    raw_ck = bytearray(orig_sys.read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0xAA
    mut_ck.write_bytes(raw_ck)
    ck_audit = audit_sys_binary(mut_ck, expected_arch="arm64")
    assert ck_audit.valid is False
    assert ck_audit.checksum_valid is False


def test_live_ne2000_x86_to_arm64_and_mutation_control():
    res = run_live_ne2000_crossing(NE2000_H)
    assert res["exit_code"] == 0, res
    assert res["driver_entry_rc"] == 0
    assert res["init_rc"] == 0
    assert res["tx_count"] >= 1
    assert res["mac_matched"] is True
    assert res["sentinel_matched"] is True
    assert res["trap_count"] == 0
    assert res["par_mac"] == "52:54:00:12:34:56"

    # Mutation control: break CR.TXP -> must fail!
    mut = run_live_ne2000_crossing(NE2000_H, mutate_break_port_out=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_live_aha154x_x86_to_arm64_and_mutation_control():
    res = run_live_aha154x_crossing(AHA_X86_H)
    assert res["exit_code"] == 0, res
    assert res["find_rc"] == 1
    assert res["init_rc"] == 1
    assert res["completed_srb_status"] == 1
    assert res["sentinel_matched"] is True
    assert res["last_lba"] == 1
    assert res["trap_count"] == 0

    mut = run_live_aha154x_crossing(AHA_X86_H, mutate_break_dma=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_live_aha154x_mips_to_arm64_and_mutation_control():
    res = run_live_aha154x_crossing(AHA_MIPS_H)
    assert res["exit_code"] == 0, res
    assert res["src_arch"] == "mips_le"
    assert res["find_rc"] == 1
    assert res["init_rc"] == 1
    assert res["completed_srb_status"] == 1
    assert res["sentinel_matched"] is True
    assert res["last_lba"] == 1
    assert res["trap_count"] == 0

    mut = run_live_aha154x_crossing(AHA_MIPS_H, mutate_break_dma=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_live_esdi506_win98_le_vxd_to_arm64():
    res = run_live_esdi506_vxd(ESDI506_PDR)
    assert res["exit_code"] == 0, res
    assert res["ddb_name"] == "ESDI_506"
    assert res["blocks_executed"] > 0
    assert res["vmm_calls"] > 0
    assert res["trap_count"] == 0

    # Mutation control: disconnect INT 20h VMM callback -> must fail closed!
    mut = run_live_esdi506_vxd(ESDI506_PDR, mutate_break_vmm=True)
    assert mut["exit_code"] != 0
    assert mut["vmm_calls"] == 0


def test_guest_x64_sys_builds_determinism_and_mutations(tmp_path: Path):
    # Build targets across OS profiles at full -O2 and check bit-exact determinism
    d1 = tmp_path / "b1"
    d2 = tmp_path / "b2"
    a1 = build_guest_x64_sys("ne2000_xp", d1, os_profile="nt10_hvci", opt_level="-O2")
    a2 = build_guest_x64_sys("ne2000_xp", d2, os_profile="nt10_hvci", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.sha256 == a2.sha256, "Non-deterministic PE32+ .sys build"
    assert a1.checksum_valid is True
    assert a1.nx_compat is True
    assert a1.dynamic_base is True
    assert a1.rwx_sections == []
    assert a1.has_hw_port_io is True
    assert a1.marker_found is True
    assert a1.forbidden_imports == []
    assert set(a1.ntoskrnl_imports) == {
        "DbgPrint", "MmAllocateContiguousMemory", "MmFreeContiguousMemory", "MmGetPhysicalAddress"
    }

    m1 = build_guest_x64_sys("aha154x_mips", d1, os_profile="nt52", opt_level="-O2")
    assert m1.valid, m1.errors
    assert m1.os_version == "5.2"
    assert m1.dynamic_base is False
    assert m1.checksum_valid is True
    assert m1.rwx_sections == []
    assert m1.has_hw_port_io is True
    assert m1.marker_found is True

    # Also build DEC Alpha AXP 64-bit -> Windows x64 .sys and check determinism
    al1 = build_guest_x64_sys("aha154x_alpha", d1, os_profile="nt10_hvci", opt_level="-O2")
    al2 = build_guest_x64_sys("aha154x_alpha", d2, os_profile="nt10_hvci", opt_level="-O2")
    assert al1.valid and al2.valid, (al1.errors, al2.errors)
    assert al1.sha256 == al2.sha256, "Non-deterministic Alpha->x64 PE32+ .sys build"
    assert al1.checksum_valid is True and al1.nx_compat is True and al1.dynamic_base is True
    assert al1.rwx_sections == [] and al1.has_hw_port_io is True and al1.marker_found is True
    assert al1.forbidden_imports == []

    # Mutation control 1: corrupt PE CheckSum byte -> auditor MUST reject (MmLoadSystemImage guard)
    bad_csum = tmp_path / "bad_csum.sys"
    raw = bytearray(Path(a1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    ckoff = lfanew + 24 + 0x40
    raw[ckoff] ^= 0xFF
    bad_csum.write_bytes(raw)
    aud_bad = audit_guest_sys(bad_csum, "ne2000_xp", "nt10_hvci", b"JANUS-AOT-NE2000-X64-CROSSING!")
    assert aud_bad.valid is False
    assert aud_bad.checksum_valid is False

    # Mutation control 2 (isolated): overwrite marker bytes + re-stamp checksum -> rejects marker alone!
    bad_mark = tmp_path / "bad_marker.sys"
    raw2 = bytearray(Path(a1.path).read_bytes())
    idx = raw2.find(b"JANUS-AOT-NE2000-X64-CROSSING!")
    assert idx >= 0
    raw2[idx : idx + 5] = b"XXXXX"
    _restamp_pe_checksum(raw2)
    bad_mark.write_bytes(raw2)
    aud_mark = audit_guest_sys(bad_mark, "ne2000_xp", "nt10_hvci", b"JANUS-AOT-NE2000-X64-CROSSING!")
    assert aud_mark.valid is False
    assert aud_mark.checksum_valid is True
    assert aud_mark.marker_found is False

    # Mutation control 3 (isolated): mutate import name + re-stamp checksum -> rejects forbidden import!
    bad_imp = tmp_path / "bad_import.sys"
    raw3 = bytearray(Path(a1.path).read_bytes())
    iidx = raw3.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw3[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw3)
    bad_imp.write_bytes(raw3)
    aud_imp = audit_guest_sys(bad_imp, "ne2000_xp", "nt10_hvci", b"JANUS-AOT-NE2000-X64-CROSSING!")
    assert aud_imp.valid is False
    assert aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_win64_bridges_live_under_rosetta_x86_64():
    r_ne2k = verify_win64_bridge_under_rosetta("ne2000_xp")
    assert r_ne2k["exit_code"] == 0, r_ne2k
    assert r_ne2k["tx_sentinel_matched"] is True
    assert r_ne2k["dbgcon_sentinel_matched"] is True
    assert r_ne2k["par_mac"] == "52:54:00:12:34:56"

    r_mips = verify_win64_bridge_under_rosetta("aha154x_mips")
    assert r_mips["exit_code"] == 0, r_mips
    assert r_mips["dma_bytes"] == 512
    assert r_mips["dma_sentinel_in_0xE9"] is True
    assert r_mips["srb_success_in_0xE9"] is True

    r_alpha = verify_win64_bridge_under_rosetta("aha154x_alpha")
    assert r_alpha["exit_code"] == 0, r_alpha
    assert r_alpha["dma_bytes"] == 512
    assert r_alpha["dma_sentinel_in_0xE9"] is True
    assert r_alpha["srb_success_in_0xE9"] is True


def test_rtl8139_dual_isa_x64_and_arm64_sys_builds_and_determinism(tmp_path: Path):
    d1 = tmp_path / "r1"
    d2 = tmp_path / "r2"
    x1 = build_rtl8139_sys(d1, target_arch="x86_64", opt_level="-O2")
    x2 = build_rtl8139_sys(d2, target_arch="x86_64", opt_level="-O2")
    assert x1.valid and x2.valid, (x1.errors, x2.errors)
    assert x1.machine == 0x8664
    assert x1.subsystem == 1
    assert x1.sha256 == x2.sha256, "Non-deterministic RTL8139 x64 .sys build"
    assert x1.checksum_valid is True
    assert x1.nx_compat is True
    assert x1.dynamic_base is True
    assert x1.rwx_sections == []
    assert x1.marker_found is True
    assert len(x1.ntoskrnl_imports) > 0
    assert x1.forbidden_imports == []
    assert set(x1.ntoskrnl_imports) <= set(RTL8139_NTOS_EXPORTS)

    a1 = build_rtl8139_sys(d1, target_arch="arm64", opt_level="-O2")
    a2 = build_rtl8139_sys(d2, target_arch="arm64", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0xAA64
    assert a1.subsystem == 1
    assert a1.sha256 == a2.sha256, "Non-deterministic RTL8139 ARM64 .sys build"
    assert a1.checksum_valid is True
    assert a1.nx_compat is True
    assert a1.dynamic_base is True
    assert a1.rwx_sections == []
    assert a1.marker_found is True
    assert len(a1.ntoskrnl_imports) > 0
    assert a1.forbidden_imports == []
    assert set(a1.ntoskrnl_imports) <= set(RTL8139_NTOS_EXPORTS)

    # Mutation controls on standalone audit_rtl8139_sys (ARM64 .sys):
    # 1. Isolated RWX section mutation (checksum re-stamped)
    r_rwx = tmp_path / "rtl_arm64_rwx.sys"
    pe_a = pefile.PE(data=Path(a1.path).read_bytes(), fast_load=False)
    raw_rwx = bytearray(Path(a1.path).read_bytes())
    ch_off = pe_a.sections[0].get_field_absolute_offset("Characteristics")
    struct.pack_into("<I", raw_rwx, ch_off, pe_a.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    _restamp_pe_checksum(raw_rwx)
    r_rwx.write_bytes(raw_rwx)
    aud_rwx = audit_rtl8139_sys(r_rwx, target_arch="arm64")
    assert aud_rwx.valid is False
    assert aud_rwx.checksum_valid is True
    assert len(aud_rwx.rwx_sections) >= 1

    # 2. Checksum corruption mutation
    r_ck = tmp_path / "rtl_arm64_bad_csum.sys"
    raw_ck = bytearray(Path(a1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0x33
    r_ck.write_bytes(raw_ck)
    aud_ck = audit_rtl8139_sys(r_ck, target_arch="arm64")
    assert aud_ck.valid is False
    assert aud_ck.checksum_valid is False

    # 3. Isolated forbidden-import allowlist mutation (checksum re-stamped)
    r_imp = tmp_path / "rtl_arm64_bad_imp.sys"
    raw_imp = bytearray(Path(a1.path).read_bytes())
    iidx = raw_imp.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw_imp[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw_imp)
    r_imp.write_bytes(raw_imp)
    aud_imp = audit_rtl8139_sys(r_imp, target_arch="arm64")
    assert aud_imp.valid is False
    assert aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_atapi_x64_sys_build_determinism_and_checksum_mutation(tmp_path: Path):
    d1 = tmp_path / "a1"
    d2 = tmp_path / "a2"
    b1 = build_atapi_x64_sys(d1, os_profile="nt10_hvci", opt_level="-O2")
    b2 = build_atapi_x64_sys(d2, os_profile="nt10_hvci", opt_level="-O2")
    assert b1.valid and b2.valid, (b1.errors, b2.errors)
    assert b1.machine == 0x8664
    assert b1.sha256 == b2.sha256, "Non-deterministic ATAPI x64 .sys build"
    assert b1.checksum_valid is True
    assert b1.rwx_sections == []
    assert b1.has_hw_port_io is True
    assert b1.marker_found is True
    assert b1.forbidden_imports == []

    # Mutation control: flip 1 checksum byte -> auditor must fail closed
    mut_p = tmp_path / "atapi_bad_csum.sys"
    raw = bytearray(Path(b1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    raw[lfanew + 24 + 0x40] ^= 0x55
    mut_p.write_bytes(raw)
    aud = audit_guest_sys(mut_p, "atapi", "nt10_hvci", b"JANUS-AOT-ATAPI-WRITE-X64-CROSS!")
    assert aud.valid is False
    assert aud.checksum_valid is False


def test_cli_rejects_incompatible_build_win64_flags(tmp_path: Path):
    from janus_aot.cli import main

    assert main(["build-win64", "rtl8139", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "rtl8139", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "atapi", "--out-dir", str(tmp_path), "--arch", "arm64"]) == 2
    assert main(["build-win64", "atapi", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "ne2000_xp", "--out-dir", str(tmp_path), "--arch", "arm64"]) == 2
    assert main(["build-win64", "aha154x_mips", "--out-dir", str(tmp_path), "--arch", "both"]) == 2
    assert main(["build-win64", "aha154x_alpha", "--out-dir", str(tmp_path), "--arch", "arm64"]) == 2
    assert main(["build-win64", "amsint", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "amsint", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "vga", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "vga", "--out-dir", str(tmp_path), "--profile", "both"]) == 2
    assert main(["build-win64", "vga", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "vioscsi", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "vioscsi", "--out-dir", str(tmp_path), "--profile", "both"]) == 2
    assert main(["build-win64", "vioscsi", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "vgapnp64", "--out-dir", str(tmp_path), "--arch", "x86_64"]) == 2
    assert main(["build-win64", "vgapnp64", "--out-dir", str(tmp_path), "--arch", "both"]) == 2
    assert main(["build-win64", "vgapnp64", "--out-dir", str(tmp_path), "--arch", "arm64", "--profile", "nt52"]) == 2
    assert main(["build-win64", "vgapnp64", "--out-dir", str(tmp_path), "--arch", "arm64", "--profile", "both"]) == 2
    assert main(["build-win64", "vgapnp64", "--out-dir", str(tmp_path), "--arch", "arm64", "--verify-rosetta"]) == 2
    assert main(["build-win64", "vgaia64", "--out-dir", str(tmp_path), "--arch", "x86_64"]) == 2
    assert main(["build-win64", "vgaia64", "--out-dir", str(tmp_path), "--arch", "both"]) == 2
    assert main(["build-win64", "vgaia64", "--out-dir", str(tmp_path), "--arch", "arm64", "--profile", "nt52"]) == 2
    assert main(["build-win64", "vgaia64", "--out-dir", str(tmp_path), "--arch", "arm64", "--profile", "both"]) == 2
    assert main(["build-win64", "vgaia64", "--out-dir", str(tmp_path), "--arch", "arm64", "--verify-rosetta"]) == 2
    assert main(["build-win64", "ne2000_ia64", "--out-dir", str(tmp_path), "--arch", "arm64"]) == 2
    assert main(["build-win64", "ne2000_ia64", "--out-dir", str(tmp_path), "--arch", "both"]) == 2
    assert main(["build-win64", "ne2000_ia64", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "ne2000_ia64", "--out-dir", str(tmp_path), "--profile", "both"]) == 2
    assert main(["build-win64", "ne2000_ia64", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2
    assert main(["build-win64", "rtl8029", "--out-dir", str(tmp_path), "--profile", "nt52"]) == 2
    assert main(["build-win64", "rtl8029", "--out-dir", str(tmp_path), "--profile", "both"]) == 2
    assert main(["build-win64", "rtl8029", "--out-dir", str(tmp_path), "--verify-rosetta"]) == 2


def test_amsint_dual_isa_x64_and_arm64_sys_builds_determinism_and_mutations(tmp_path: Path):
    d1 = tmp_path / "m1"
    d2 = tmp_path / "m2"
    x1 = build_amsint_sys(d1, target_arch="x86_64", opt_level="-O2")
    x2 = build_amsint_sys(d2, target_arch="x86_64", opt_level="-O2")
    assert x1.valid and x2.valid, (x1.errors, x2.errors)
    assert x1.machine == 0x8664 and x1.subsystem == 1
    assert x1.sha256 == x2.sha256, "Non-deterministic AMSINT x64 .sys build"
    assert x1.checksum_valid is True and x1.nx_compat is True and x1.dynamic_base is True
    assert x1.rwx_sections == [] and x1.marker_found is True and x1.forbidden_imports == []
    assert set(x1.ntoskrnl_imports) <= set(AMSINT_NTOS_EXPORTS) and len(x1.ntoskrnl_imports) > 0

    a1 = build_amsint_sys(d1, target_arch="arm64", opt_level="-O2")
    a2 = build_amsint_sys(d2, target_arch="arm64", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0xAA64 and a1.subsystem == 1
    assert a1.sha256 == a2.sha256, "Non-deterministic AMSINT ARM64 .sys build"
    assert a1.checksum_valid is True and a1.nx_compat is True and a1.dynamic_base is True
    assert a1.rwx_sections == [] and a1.marker_found is True and a1.forbidden_imports == []
    assert set(a1.ntoskrnl_imports) <= set(AMSINT_NTOS_EXPORTS) and len(a1.ntoskrnl_imports) > 0

    # Isolated mutation controls on audit_amsint_sys (ARM64 .sys):
    # 1. RWX section mutation (checksum re-stamped)
    r_rwx = tmp_path / "amsint_arm64_rwx.sys"
    pe_a = pefile.PE(data=Path(a1.path).read_bytes(), fast_load=False)
    raw_rwx = bytearray(Path(a1.path).read_bytes())
    ch_off = pe_a.sections[0].get_field_absolute_offset("Characteristics")
    struct.pack_into("<I", raw_rwx, ch_off, pe_a.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    _restamp_pe_checksum(raw_rwx)
    r_rwx.write_bytes(raw_rwx)
    aud_rwx = audit_amsint_sys(r_rwx, target_arch="arm64")
    assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

    # 2. Checksum corruption mutation
    r_ck = tmp_path / "amsint_arm64_bad_csum.sys"
    raw_ck = bytearray(Path(a1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0x77
    r_ck.write_bytes(raw_ck)
    aud_ck = audit_amsint_sys(r_ck, target_arch="arm64")
    assert aud_ck.valid is False and aud_ck.checksum_valid is False

    # 3. Forbidden-import allowlist mutation (checksum re-stamped)
    r_imp = tmp_path / "amsint_arm64_bad_imp.sys"
    raw_imp = bytearray(Path(a1.path).read_bytes())
    iidx = raw_imp.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw_imp[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw_imp)
    r_imp.write_bytes(raw_imp)
    aud_imp = audit_amsint_sys(r_imp, target_arch="arm64")
    assert aud_imp.valid is False and aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_live_aha154x_alpha_to_arm64_and_mutation_control():
    res = run_live_aha154x_crossing(AHA_ALPHA_H)
    assert res["exit_code"] == 0, res
    assert res["src_arch"] == "alpha_le"
    assert res["find_rc"] == 1
    assert res["init_rc"] == 1
    assert res["completed_srb_status"] == 1
    assert res["sentinel_matched"] is True
    assert res["last_lba"] == 1
    assert res["trap_count"] == 0

    mut = run_live_aha154x_crossing(AHA_ALPHA_H, mutate_break_dma=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_corpus_wide_strict_lifting_31_drivers_across_all_6_isas():
    strict_corpus = [
        ("AHA154X_ALPHA_EMBEDDED.H", "alpha_le"),
        ("AHA154X_MIPS_EMBEDDED.H", "mips_le"),
        ("AHA154X_NT31_EMBEDDED.H", "x86_32"),
        ("AHA154X_NT351_EMBEDDED.H", "x86_32"),
        ("AHA154X_NT35_EMBEDDED.H", "x86_32"),
        ("AMSINT_EMBEDDED.H", "x86_32"),
        ("ATAPI_EMBEDDED.H", "x86_32"),
        ("BUSLOGIC_NT351_EMBEDDED.H", "x86_32"),
        ("ES1371MP_EMBEDDED.H", "x86_32"),
        ("HIDGAME64_EMBEDDED.H", "x86_64"),
        ("HIDGAME_EMBEDDED.H", "x86_32"),
        ("HIDPARSE64_EMBEDDED.H", "x86_64"),
        ("HIDPARSE_EMBEDDED.H", "x86_32"),
        ("JOYPORT_PPC_EMBEDDED.H", "ppc_le"),
        ("NCR53C9X_NT351_EMBEDDED.H", "x86_32"),
        ("NE2000_64_EMBEDDED.H", "x86_64"),
        ("NE2000_EMBEDDED.H", "x86_32"),
        ("NE2000_IA64_EMBEDDED.H", "ia64"),
        ("NE2000_NT35_EMBEDDED.H", "x86_32"),
        ("NE2000_X64_EMBEDDED.H", "x86_64"),
        ("NE2000_XP_EMBEDDED.H", "x86_32"),
        ("PCIIDE64_EMBEDDED.H", "x86_64"),
        ("PCIIDE_IA64_EMBEDDED.H", "ia64"),
        ("RTL8029_EMBEDDED.H", "x86_32"),
        ("RTL8139_EMBEDDED.H", "x86_32"),
        ("SYM_HI_EMBEDDED.H", "x86_32"),
        ("VGAPNP64_EMBEDDED.H", "x86_64"),
        ("VGA_EMBEDDED.H", "x86_32"),
        ("VGA_IA64_EMBEDDED.H", "ia64"),
        ("VIOSCSI_EMBEDDED_original.H", "x86_32"),
        ("VIOSCSI_EMBEDDED_v113.H", "x86_32"),
    ]
    lifters = {
        "x86_32": lift_x86_driver,
        "x86_64": lift_x64_driver,
        "mips_le": lift_mips_driver,
        "alpha_le": lift_alpha_driver,
        "ppc_le": lift_ppc_driver,
        "ia64": lift_ia64_driver,
    }
    unique_hashes = set()
    seen_arches = set()
    for fname, exp_arch in strict_corpus:
        drv = load_driver(NTMINI_ROOT / "source" / fname)
        assert drv.arch == exp_arch, f"{fname}: expected {exp_arch}, got {drv.arch}"
        unique_hashes.add(drv.sha256)
        seen_arches.add(drv.arch)
        res = lifters[exp_arch](drv, strict=True)
        assert res.unsupported == []
        assert res.block_count >= 1
    assert len(strict_corpus) == 31
    assert len(unique_hashes) == 30
    assert seen_arches == {"x86_32", "x86_64", "mips_le", "alpha_le", "ppc_le", "ia64"}


def test_alpha_and_ppc_pe32plus_hvci_builds_and_ppc_live_arm64(tmp_path: Path):
    # Cross-compile both 1996 DEC Alpha AXP and PowerPC drivers into HVCI-clean x86_64 & ARM64 .sys
    for path, pfx in [(AHA_ALPHA_H, "aha154x_alpha"), (JOYPORT_PPC_H, "joyport_ppc")]:
        drv = load_driver(path, name=pfx)
        lift = lift_alpha_driver(drv, prefix=pfx, strict=True) if drv.arch == "alpha_le" else lift_ppc_driver(drv, prefix=pfx, strict=True)
        for arch in ("x86_64", "arm64"):
            aud = build_native_sys(lift, tmp_path, target_arch=arch, opt_level="-O1")
            assert aud.valid, aud.errors
            assert aud.hvci_wx_clean is True
            assert aud.checksum_valid is True
            assert aud.dynamic_base is True
            assert aud.nx_compat is True
            assert aud.rwx_sections == []

    # Execute lifted PowerPC joyport.sys DriverEntry natively on Apple Silicon ARM64
    drv_p = load_driver(JOYPORT_PPC_H, name="joyport_ppc")
    lift_p = lift_ppc_driver(drv_p, prefix="joyport_ppc", strict=True)
    c_src = lift_p.c_source + r'''
#include <stdio.h>
#include <string.h>
int main(void) {
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_ppc_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    joyport_ppc_call(&cpu, JOYPORT_PPC_ENTRY_VA);
    printf("{\"rc\":\"0x%08x\",\"blocks\":%llu,\"traps\":%u}\n",
           cpu.gpr[3], (unsigned long long)cpu.block_count, bus.trap_count);
    return (cpu.gpr[3] == 0xC0000001u && cpu.block_count == 1u && bus.trap_count == 0u) ? 0 : 1;
}
'''
    cf = tmp_path / "live_ppc.c"
    bf = tmp_path / "live_ppc"
    cf.write_text(c_src)
    p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    r = subprocess.run([str(bf)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"rc": "0xc0000001", "blocks": 1, "traps": 0}


def test_committed_colab_qemu_wx_receipts_integrity(tmp_path: Path):
    ne2k_r = json.loads((RECEIPTS_DIR / "colab_ne2000_wx_receipt.json").read_text())
    assert ne2k_r["all_passed"] is True
    assert ne2k_r["colab_rc"] == 0
    for k in ("boot1", "boot2", "neg_no_nic"):
        assert ne2k_r[k]["hw_wx_mmu_verified"] is True
        joined = "\n".join(ne2k_r[k]["debugcon_lines"])
        assert "w_pf=0x0000000000000001 w_err=0x0000000000000003" in joined
        assert "x_pf=0x0000000000000001 x_err=0x0000000000000011" in joined
        assert "[UEFI-WX-MMU] driver_pf=0x0000000000000000" in joined
    for k in ("boot1", "boot2"):
        assert ne2k_r[k]["com1_has_janus"] is True
        assert ne2k_r[k]["sentinel_frame_count"] >= 1
        assert ne2k_r[k]["sentinel_count"] >= 1
    assert ne2k_r["neg_no_nic"]["sentinel_frame_count"] == 0
    assert ne2k_r["neg_no_nic"]["sentinel_count"] == 0

    mat_r = json.loads((RECEIPTS_DIR / "colab_matrix_wx_receipt.json").read_text())
    assert mat_r["all_passed"] is True
    assert mat_r["colab_rc"] == 0
    assert mat_r["ne2000_x64_passed"] is True
    assert mat_r["ne2000_x64"] == {k: v for k, v in ne2k_r.items() if k != "colab_rc"}
    assert mat_r["ne2000_ia64_x64_passed"] is True
    assert mat_r["ne2000_arm64_x64_passed"] is True
    assert mat_r["rtl_x64_passed"] is True
    assert mat_r["rtl_arm64_passed"] is True
    assert mat_r["rtl8029_x64_passed"] is True
    assert mat_r["rtl8029_arm64_passed"] is True
    assert mat_r["rtl8029_arm32_arm64_passed"] is True
    assert mat_r["atapi_x64_passed"] is True
    assert mat_r["amsint_x64_passed"] is True
    assert mat_r["amsint_arm64_passed"] is True
    assert mat_r["vga_x64_passed"] is True
    assert mat_r["vga_arm64_passed"] is True
    assert mat_r["vioscsi_x64_passed"] is True
    assert mat_r["vioscsi_arm64_passed"] is True
    assert mat_r["vgapnp64_arm64_passed"] is True
    assert mat_r["vgaia64_arm64_passed"] is True
    # x86-64 hardware MMU W^X + #PF proofs across all 24 non-NE2000 matrix x86-64 boots (+ 3 NE2000 boots above = 27 x86-64 boots)
    for drv_key in ("ne2000_ia64_x64", "ne2000_arm64_x64", "rtl8139_x64", "rtl8029_x64", "atapi_x64", "amsint_x64", "vga_x64", "vioscsi_x64"):
        for run_key in ("boot1", "boot2", "neg"):
            assert mat_r[drv_key][run_key]["hw_wx_mmu_verified"] is True
            joined = "\n".join(mat_r[drv_key][run_key]["lines"])
            assert "w_pf=0x0000000000000001 w_err=0x0000000000000003" in joined
            assert "x_pf=0x0000000000000001 x_err=0x0000000000000011" in joined
            assert "[UEFI-WX-MMU] driver_pf=0x0000000000000000" in joined
    # ARM64 EL1 Stage-1 hardware MMU W^X + Data/Instruction Abort proofs across all 24 ARM64 boots (total 51/51 boots)
    for drv_key in ("rtl8139_arm64", "rtl8029_arm64", "rtl8029_arm32_arm64", "amsint_arm64", "vga_arm64", "vioscsi_arm64", "vgapnp64_arm64", "vgaia64_arm64"):
        for run_key in ("boot1", "boot2", "neg"):
            assert mat_r[drv_key][run_key]["hw_wx_mmu_verified"] is True
            joined = "\n".join(mat_r[drv_key][run_key]["lines"])
            assert "w_pf=0x0000000000000001 w_ec=0x0000000000000025" in joined
            assert "x_pf=0x0000000000000001 x_ec=0x0000000000000021" in joined
            assert "[UEFI-WX-MMU-ARM64] driver_pf=0x0000000000000000" in joined
    for nic_key, exp_mac in [
        ("ne2000_ia64_x64", "52:54:00:12:34:56"),
        ("ne2000_arm64_x64", "52:54:00:a6:40:86"),
        ("rtl8139_x64", "52:54:00:aa:bb:cc"),
        ("rtl8139_arm64", "52:54:00:de:ad:be"),
        ("rtl8029_x64", "52:54:00:29:00:64"),
        ("rtl8029_arm64", "52:54:00:29:a6:40"),
        ("rtl8029_arm32_arm64", "52:54:00:a3:20:64"),
    ]:
        for run_key in ("boot1", "boot2"):
            assert mat_r[nic_key][run_key]["sentinel_count"] >= 1
            assert mat_r[nic_key][run_key]["first_len"] == 76
            assert mat_r[nic_key][run_key]["first_mac"] == exp_mac
            assert mat_r[nic_key][run_key]["first_eth"] == "0x0806"
        assert mat_r[nic_key]["neg"]["sentinel_count"] == 0
    neg_absence_markers = {
        "atapi_x64": "HwFindAdapter rc=0x00000000",
        "amsint_x64": "pci_found=0x00000000",
        "amsint_arm64": "pci_found=0x00000000",
        "vioscsi_x64": "pci_found=0x00000000",
        "vioscsi_arm64": "pci_found=0x00000000",
    }
    for stor_key, absence_marker in neg_absence_markers.items():
        for run_key in ("boot1", "boot2"):
            assert mat_r[stor_key][run_key]["lba7_pre_zero"] is True
            assert mat_r[stor_key][run_key]["read_lba1_matched"] is True
            assert mat_r[stor_key][run_key]["write_lba7_matched"] is True
        assert mat_r[stor_key]["neg"]["read_lba1_matched"] is False
        assert mat_r[stor_key]["neg"]["write_lba7_matched"] is False
        assert absence_marker in "\n".join(mat_r[stor_key]["neg"]["lines"])
    # VGA display miniport hardware DAC + VRAM crossing proofs and negative controls (x86-32->x64, x86-32->ARM64, x86-64->ARM64, IA-64->ARM64)
    vga_expected_vram = {
        "vga_x64": "vram=JANUS-AOT-VGA-VRAM-X64-CROSSING!",
        "vga_arm64": "vram=JANUS-AOT-VGA-VRAM-ARM64-OK!!!!!",
        "vgapnp64_arm64": "vram=JANUS-AOT-VGAPNP64-ARM64-OK!!!!!",
        "vgaia64_arm64": "vram=JANUS-AOT-VGAIA64-ARM64-OK!!!!!!",
    }
    for vga_key, exp_vram in vga_expected_vram.items():
        for run_key in ("boot1", "boot2"):
            assert mat_r[vga_key][run_key]["find_ok"] is True
            assert mat_r[vga_key][run_key]["dac_matched"] is True
            assert mat_r[vga_key][run_key]["vram_matched"] is True
            vjoined = "\n".join(mat_r[vga_key][run_key]["lines"])
            assert "init=0x00000001" in vjoined
            assert "modes=0x00000008" in vjoined
            assert "mlen=0x00000050" in vjoined
            assert "sm=0x00000000" in vjoined
            assert "clut=0x00000000" in vjoined
            assert "dac=152A330A3F1C31122D240937" in vjoined
            assert exp_vram in vjoined
            assert "traps=0x00000000" in vjoined
        assert mat_r[vga_key]["neg"]["find_ok"] is False
        assert mat_r[vga_key]["neg"]["find_dev_not_exist"] is True
        assert mat_r[vga_key]["neg"]["dac_matched"] is False
        assert mat_r[vga_key]["neg"]["vram_matched"] is False
        vneg = "\n".join(mat_r[vga_key]["neg"]["lines"])
        assert "de=0xC000000E" in vneg
        assert "find=0x00000037" in vneg

    # Cryptographic source-to-receipt lock: rebuild all 17 -O2 .sys binaries from live source
    # and assert bit-exact SHA-256 identity with the committed Google Colab QEMU receipts!
    rebuilt = {
        "ne2000_x64": build_guest_x64_sys("ne2000_xp", tmp_path / "r_nk", os_profile="nt10_hvci", opt_level="-O2"),
        "ne2000_ia64_x64": build_ne2000_ia64_x64_sys(tmp_path / "r_nia", opt_level="-O2"),
        "ne2000_arm64_x64": build_ne2000_arm64_x64_sys(tmp_path / "r_na64", opt_level="-O2"),
        "rtl8139_x64": build_rtl8139_sys(tmp_path / "r_rx", target_arch="x86_64", opt_level="-O2"),
        "rtl8139_arm64": build_rtl8139_sys(tmp_path / "r_ra", target_arch="arm64", opt_level="-O2"),
        "rtl8029_x64": build_rtl8029_sys(tmp_path / "r_r8x", target_arch="x86_64", opt_level="-O2"),
        "rtl8029_arm64": build_rtl8029_sys(tmp_path / "r_r8a", target_arch="arm64", opt_level="-O2"),
        "rtl8029_arm32_arm64": build_rtl8029_arm32_arm64_sys(tmp_path / "r_r32", opt_level="-O2"),
        "atapi_x64": build_atapi_x64_sys(tmp_path / "r_at", os_profile="nt10_hvci", opt_level="-O2"),
        "amsint_x64": build_amsint_sys(tmp_path / "r_ax", target_arch="x86_64", opt_level="-O2"),
        "amsint_arm64": build_amsint_sys(tmp_path / "r_aa", target_arch="arm64", opt_level="-O2"),
        "vga_x64": build_vga_x64_sys(tmp_path / "r_vg", opt_level="-O2"),
        "vga_arm64": build_vga_sys(tmp_path / "r_va", target_arch="arm64", opt_level="-O2"),
        "vioscsi_x64": build_vioscsi_sys(tmp_path / "r_sx", target_arch="x86_64", opt_level="-O2"),
        "vioscsi_arm64": build_vioscsi_sys(tmp_path / "r_sa", target_arch="arm64", opt_level="-O2"),
        "vgapnp64_arm64": build_vgapnp64_arm64_sys(tmp_path / "r_v64", opt_level="-O2"),
        "vgaia64_arm64": build_vgaia64_arm64_sys(tmp_path / "r_via", opt_level="-O2"),
    }
    expected_sizes = {
        "ne2000_x64": 206336,
        "ne2000_ia64_x64": 312320,
        "ne2000_arm64_x64": 33280,
        "rtl8139_x64": 261632,
        "rtl8139_arm64": 269312,
        "rtl8029_x64": 251904,
        "rtl8029_arm64": 260096,
        "rtl8029_arm32_arm64": 34816,
        "atapi_x64": 352256,
        "amsint_x64": 161280,
        "amsint_arm64": 167936,
        "vga_x64": 257536,
        "vga_arm64": 266752,
        "vioscsi_x64": 309248,
        "vioscsi_arm64": 316928,
        "vgapnp64_arm64": 263168,
        "vgaia64_arm64": 361984,
    }
    assert rebuilt["ne2000_x64"].sha256 == ne2k_r["sys_sha256"], "Stale colab_ne2000_wx_receipt.json!"
    for key, aud in rebuilt.items():
        assert aud.valid, (key, aud.errors)
        assert aud.size_bytes == expected_sizes[key], f"Unexpected size for {key}: {aud.size_bytes}"
        assert aud.sha256 == mat_r[key]["sys_sha256"], f"Stale colab_matrix_wx_receipt.json for {key}!"


def test_vga_dual_isa_x64_and_arm64_sys_builds_determinism_and_mutations(tmp_path: Path):
    v1 = build_vga_x64_sys(tmp_path / "v1", opt_level="-O2")
    v2 = build_vga_x64_sys(tmp_path / "v2", opt_level="-O2")
    assert v1.valid and v2.valid, (v1.errors, v2.errors)
    assert v1.machine == 0x8664 and v1.subsystem == 1
    assert v1.sha256 == v2.sha256, "Non-deterministic VGA x64 .sys build"
    assert v1.checksum_valid is True and v1.nx_compat is True and v1.dynamic_base is True
    assert v1.rwx_sections == [] and v1.marker_found is True and v1.forbidden_imports == []
    assert v1.size_bytes == 257536
    assert set(v1.ntoskrnl_imports) == set(VGA_NTOS_EXPORTS) and len(v1.ntoskrnl_imports) == 5

    a1 = build_vga_sys(tmp_path / "va1", target_arch="arm64", opt_level="-O2")
    a2 = build_vga_sys(tmp_path / "va2", target_arch="arm64", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0xAA64 and a1.subsystem == 1
    assert a1.sha256 == a2.sha256, "Non-deterministic VGA ARM64 .sys build"
    assert a1.checksum_valid is True and a1.nx_compat is True and a1.dynamic_base is True
    assert a1.rwx_sections == [] and a1.marker_found is True and a1.forbidden_imports == []
    assert a1.size_bytes == 266752
    assert set(a1.ntoskrnl_imports) == set(VGA_NTOS_EXPORTS) and len(a1.ntoskrnl_imports) == 5

    # Isolated RWX, checksum, and forbidden-import mutation controls on BOTH architectures
    for arch, aud_src, audit_fn in [
        ("x86_64", v1, lambda p: audit_vga_x64_sys(p)),
        ("arm64", a1, lambda p: audit_vga_sys(p, target_arch="arm64")),
    ]:
        r_rwx = tmp_path / f"vga_{arch}_rwx.sys"
        pe_v = pefile.PE(data=Path(aud_src.path).read_bytes(), fast_load=False)
        raw_rwx = bytearray(Path(aud_src.path).read_bytes())
        ch_off = pe_v.sections[0].get_field_absolute_offset("Characteristics")
        struct.pack_into("<I", raw_rwx, ch_off, pe_v.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        _restamp_pe_checksum(raw_rwx)
        r_rwx.write_bytes(raw_rwx)
        aud_rwx = audit_fn(r_rwx)
        assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

        r_ck = tmp_path / f"vga_{arch}_bad_csum.sys"
        raw_ck = bytearray(Path(aud_src.path).read_bytes())
        lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
        raw_ck[lfanew + 24 + 0x40] ^= 0x5A
        r_ck.write_bytes(raw_ck)
        aud_ck = audit_fn(r_ck)
        assert aud_ck.valid is False and aud_ck.checksum_valid is False

        r_imp = tmp_path / f"vga_{arch}_bad_imp.sys"
        raw_imp = bytearray(Path(aud_src.path).read_bytes())
        iidx = raw_imp.find(b"DbgPrint\x00")
        assert iidx >= 0
        raw_imp[iidx : iidx + 8] = b"DbgPrinx"
        _restamp_pe_checksum(raw_imp)
        r_imp.write_bytes(raw_imp)
        aud_imp = audit_fn(r_imp)
        assert aud_imp.valid is False and aud_imp.checksum_valid is True
        assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_vioscsi_dual_isa_x64_and_arm64_sys_builds_determinism_and_mutations(tmp_path: Path):
    x1 = build_vioscsi_sys(tmp_path / "sx1", target_arch="x86_64", opt_level="-O2")
    x2 = build_vioscsi_sys(tmp_path / "sx2", target_arch="x86_64", opt_level="-O2")
    assert x1.valid and x2.valid, (x1.errors, x2.errors)
    assert x1.machine == 0x8664 and x1.subsystem == 1
    assert x1.sha256 == x2.sha256, "Non-deterministic VIOSCSI x64 .sys build"
    assert x1.checksum_valid is True and x1.nx_compat is True and x1.dynamic_base is True
    assert x1.rwx_sections == [] and x1.marker_found is True and x1.forbidden_imports == []
    assert x1.size_bytes == 309248
    assert set(x1.ntoskrnl_imports) == set(VIOSCSI_NTOS_EXPORTS) and len(x1.ntoskrnl_imports) == 5

    a1 = build_vioscsi_sys(tmp_path / "sa1", target_arch="arm64", opt_level="-O2")
    a2 = build_vioscsi_sys(tmp_path / "sa2", target_arch="arm64", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0xAA64 and a1.subsystem == 1
    assert a1.sha256 == a2.sha256, "Non-deterministic VIOSCSI ARM64 .sys build"
    assert a1.checksum_valid is True and a1.nx_compat is True and a1.dynamic_base is True
    assert a1.rwx_sections == [] and a1.marker_found is True and a1.forbidden_imports == []
    assert a1.size_bytes == 316928
    assert set(a1.ntoskrnl_imports) == set(VIOSCSI_NTOS_EXPORTS) and len(a1.ntoskrnl_imports) == 5

    # Isolated RWX, checksum, and forbidden-import mutation controls on BOTH architectures
    for arch, aud_src in [("x86_64", x1), ("arm64", a1)]:
        r_rwx = tmp_path / f"vioscsi_{arch}_rwx.sys"
        pe_s = pefile.PE(data=Path(aud_src.path).read_bytes(), fast_load=False)
        raw_rwx = bytearray(Path(aud_src.path).read_bytes())
        ch_off = pe_s.sections[0].get_field_absolute_offset("Characteristics")
        struct.pack_into("<I", raw_rwx, ch_off, pe_s.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        _restamp_pe_checksum(raw_rwx)
        r_rwx.write_bytes(raw_rwx)
        aud_rwx = audit_vioscsi_sys(r_rwx, target_arch=arch)
        assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

        r_ck = tmp_path / f"vioscsi_{arch}_bad_csum.sys"
        raw_ck = bytearray(Path(aud_src.path).read_bytes())
        lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
        raw_ck[lfanew + 24 + 0x40] ^= 0xC3
        r_ck.write_bytes(raw_ck)
        aud_ck = audit_vioscsi_sys(r_ck, target_arch=arch)
        assert aud_ck.valid is False and aud_ck.checksum_valid is False

        r_imp = tmp_path / f"vioscsi_{arch}_bad_imp.sys"
        raw_imp = bytearray(Path(aud_src.path).read_bytes())
        iidx = raw_imp.find(b"DbgPrint\x00")
        assert iidx >= 0
        raw_imp[iidx : iidx + 8] = b"DbgPrinx"
        _restamp_pe_checksum(raw_imp)
        r_imp.write_bytes(raw_imp)
        aud_imp = audit_vioscsi_sys(r_imp, target_arch=arch)
        assert aud_imp.valid is False and aud_imp.checksum_valid is True
        assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_live_ne2000_x64_to_arm64_and_mutation_control():
    res = run_live_ne2000_x64_to_arm64(NTMINI_ROOT / "source" / "NE2000_X64_EMBEDDED.H")
    assert res["exit_code"] == 0, res
    assert res["src_arch"] == "x86_64"
    assert res["lifted_blocks"] == 852
    assert res["lifted_insns"] == 3647
    assert res["blocks_executed"] == 516424
    assert res["driver_entry_rc"] == 0
    assert res["init_rc"] == 0
    assert res["tx_count"] >= 1
    assert res["tx_len"] == 76
    assert res["mac_matched"] is True
    assert res["sentinel_matched"] is True
    assert res["trap_count"] == 0
    assert res["fault_count"] == 0
    assert res["par_mac"] == "52:54:00:12:34:56"

    mut = run_live_ne2000_x64_to_arm64(NTMINI_ROOT / "source" / "NE2000_X64_EMBEDDED.H", mutate_break_port_out=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_vgapnp64_x64_to_arm64_sys_build_determinism_and_mutations(tmp_path: Path):
    v1 = build_vgapnp64_arm64_sys(tmp_path / "v64_1", opt_level="-O2")
    v2 = build_vgapnp64_arm64_sys(tmp_path / "v64_2", opt_level="-O2")
    assert v1.valid and v2.valid, (v1.errors, v2.errors)
    assert v1.machine == 0xAA64 and v1.subsystem == 1
    assert v1.sha256 == v2.sha256, "Non-deterministic VGAPNP64 ARM64 .sys build"
    assert v1.checksum_valid is True and v1.nx_compat is True and v1.dynamic_base is True
    assert v1.rwx_sections == [] and v1.marker_found is True and v1.forbidden_imports == []
    assert v1.size_bytes == 263168
    assert set(v1.ntoskrnl_imports) == set(VGAPNP64_NTOS_EXPORTS) and len(v1.ntoskrnl_imports) == 5

    # 1. Isolated RWX section mutation (checksum re-stamped)
    r_rwx = tmp_path / "vgapnp64_rwx.sys"
    pe_v = pefile.PE(data=Path(v1.path).read_bytes(), fast_load=False)
    raw_rwx = bytearray(Path(v1.path).read_bytes())
    ch_off = pe_v.sections[0].get_field_absolute_offset("Characteristics")
    struct.pack_into("<I", raw_rwx, ch_off, pe_v.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    _restamp_pe_checksum(raw_rwx)
    r_rwx.write_bytes(raw_rwx)
    aud_rwx = audit_vgapnp64_arm64_sys(r_rwx)
    assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

    # 2. Isolated checksum corruption mutation
    r_ck = tmp_path / "vgapnp64_bad_csum.sys"
    raw_ck = bytearray(Path(v1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0x99
    r_ck.write_bytes(raw_ck)
    aud_ck = audit_vgapnp64_arm64_sys(r_ck)
    assert aud_ck.valid is False and aud_ck.checksum_valid is False

    # 3. Isolated forbidden-import mutation (checksum re-stamped)
    r_imp = tmp_path / "vgapnp64_bad_imp.sys"
    raw_imp = bytearray(Path(v1.path).read_bytes())
    iidx = raw_imp.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw_imp[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw_imp)
    r_imp.write_bytes(raw_imp)
    aud_imp = audit_vgapnp64_arm64_sys(r_imp)
    assert aud_imp.valid is False and aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_rosetta_x64_differential_certifier_with_mutation_control():
    rep = certify_x64_with_mutation_control(states_per_form=16)
    assert rep.forms_tested >= 340
    assert rep.forms_identical == rep.forms_tested, f"x86-64 diffs: {rep.diffs[:5]}"
    assert rep.forms_differ == 0
    assert rep.mutation_caught is True, "x86-64 certifier failed to catch injected 1-bit CF defect!"


def test_non_x86_4isa_semantic_certifier_with_mutation_controls():
    reps = certify_risc_with_mutation_controls()
    assert set(reps.keys()) == {"mips_le", "alpha_le", "ppc_le", "ia64"}
    assert reps["mips_le"].cases_tested == 10
    assert reps["alpha_le"].cases_tested == 8
    assert reps["ppc_le"].cases_tested == 5
    assert reps["ia64"].cases_tested == 8
    for arch, rep in reps.items():
        assert rep.cases_failed == 0, f"{arch} semantic failures: {rep.failures}"
        assert rep.cases_passed == rep.cases_tested
        assert rep.mutation_caught is True, f"{arch} semantic certifier failed to catch injected mutation!"


def test_live_ne2000_ia64_to_arm64_and_mutation_control():
    res = run_live_ne2000_ia64_to_arm64(NTMINI_ROOT / "source" / "NE2000_IA64_EMBEDDED.H")
    assert res["exit_code"] == 0, res
    assert res["src_arch"] == "ia64"
    assert res["lifted_blocks"] == 1146
    assert res["lifted_insns"] == 8535
    assert res["blocks_executed"] == 935858
    assert res["driver_entry_rc"] == 0
    assert res["init_rc"] == 0
    assert res["tx_count"] >= 1
    assert res["tx_len"] == 76
    assert res["mac_matched"] is True
    assert res["sentinel_matched"] is True
    assert res["trap_count"] == 0
    assert res["fault_count"] == 0
    assert res["par_mac"] == "52:54:00:12:34:56"

    mut = run_live_ne2000_ia64_to_arm64(NTMINI_ROOT / "source" / "NE2000_IA64_EMBEDDED.H", mutate_break_port_out=True)
    assert mut["exit_code"] != 0
    assert mut["sentinel_matched"] is False


def test_vgaia64_ia64_to_arm64_sys_build_determinism_and_mutations(tmp_path: Path):
    v1 = build_vgaia64_arm64_sys(tmp_path / "via_1", opt_level="-O2")
    v2 = build_vgaia64_arm64_sys(tmp_path / "via_2", opt_level="-O2")
    assert v1.valid and v2.valid, (v1.errors, v2.errors)
    assert v1.machine == 0xAA64 and v1.subsystem == 1
    assert v1.sha256 == v2.sha256, "Non-deterministic VGAIA64 ARM64 .sys build"
    assert v1.checksum_valid is True and v1.nx_compat is True and v1.dynamic_base is True
    assert v1.rwx_sections == [] and v1.marker_found is True and v1.forbidden_imports == []
    assert v1.size_bytes == 361984
    assert set(v1.ntoskrnl_imports) == set(VGAIA64_NTOS_EXPORTS) and len(v1.ntoskrnl_imports) == 5

    # 1. Isolated RWX section mutation (checksum re-stamped)
    r_rwx = tmp_path / "vgaia64_rwx.sys"
    pe_v = pefile.PE(data=Path(v1.path).read_bytes(), fast_load=False)
    raw_rwx = bytearray(Path(v1.path).read_bytes())
    ch_off = pe_v.sections[0].get_field_absolute_offset("Characteristics")
    struct.pack_into("<I", raw_rwx, ch_off, pe_v.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    _restamp_pe_checksum(raw_rwx)
    r_rwx.write_bytes(raw_rwx)
    aud_rwx = audit_vgaia64_arm64_sys(r_rwx)
    assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

    # 2. Isolated checksum corruption mutation
    r_ck = tmp_path / "vgaia64_bad_csum.sys"
    raw_ck = bytearray(Path(v1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0xA5
    r_ck.write_bytes(raw_ck)
    aud_ck = audit_vgaia64_arm64_sys(r_ck)
    assert aud_ck.valid is False and aud_ck.checksum_valid is False

    # 3. Isolated forbidden-import mutation (checksum re-stamped)
    r_imp = tmp_path / "vgaia64_bad_imp.sys"
    raw_imp = bytearray(Path(v1.path).read_bytes())
    iidx = raw_imp.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw_imp[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw_imp)
    r_imp.write_bytes(raw_imp)
    aud_imp = audit_vgaia64_arm64_sys(r_imp)
    assert aud_imp.valid is False and aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_ne2000_ia64_x64_sys_build_determinism_and_mutations(tmp_path: Path):
    b1 = build_ne2000_ia64_x64_sys(tmp_path / "nia_1", opt_level="-O2")
    b2 = build_ne2000_ia64_x64_sys(tmp_path / "nia_2", opt_level="-O2")
    assert b1.valid and b2.valid, (b1.errors, b2.errors)
    assert b1.machine == 0x8664 and b1.subsystem == 1
    assert b1.sha256 == b2.sha256, "Non-deterministic NE2000_IA64 x64 .sys build"
    assert b1.checksum_valid is True and b1.nx_compat is True and b1.dynamic_base is True
    assert b1.rwx_sections == [] and b1.marker_found is True and b1.forbidden_imports == []
    assert b1.size_bytes == 312320
    assert set(b1.ntoskrnl_imports) <= set(NE2000_IA64_NTOS_EXPORTS) and len(b1.ntoskrnl_imports) == 4

    # Isolated RWX, checksum, and forbidden-import mutation controls
    r_rwx = tmp_path / "ne2000_ia64_rwx.sys"
    pe_n = pefile.PE(data=Path(b1.path).read_bytes(), fast_load=False)
    raw_rwx = bytearray(Path(b1.path).read_bytes())
    ch_off = pe_n.sections[0].get_field_absolute_offset("Characteristics")
    struct.pack_into("<I", raw_rwx, ch_off, pe_n.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    _restamp_pe_checksum(raw_rwx)
    r_rwx.write_bytes(raw_rwx)
    aud_rwx = audit_ne2000_ia64_x64_sys(r_rwx)
    assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

    r_ck = tmp_path / "ne2000_ia64_bad_csum.sys"
    raw_ck = bytearray(Path(b1.path).read_bytes())
    lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
    raw_ck[lfanew + 24 + 0x40] ^= 0x3C
    r_ck.write_bytes(raw_ck)
    aud_ck = audit_ne2000_ia64_x64_sys(r_ck)
    assert aud_ck.valid is False and aud_ck.checksum_valid is False

    r_imp = tmp_path / "ne2000_ia64_bad_imp.sys"
    raw_imp = bytearray(Path(b1.path).read_bytes())
    iidx = raw_imp.find(b"DbgPrint\x00")
    assert iidx >= 0
    raw_imp[iidx : iidx + 8] = b"DbgPrinx"
    _restamp_pe_checksum(raw_imp)
    r_imp.write_bytes(raw_imp)
    aud_imp = audit_ne2000_ia64_x64_sys(r_imp)
    assert aud_imp.valid is False and aud_imp.checksum_valid is True
    assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_rtl8029_dual_isa_x64_and_arm64_sys_builds_determinism_and_mutations(tmp_path: Path):
    x1 = build_rtl8029_sys(tmp_path / "r8x1", target_arch="x86_64", opt_level="-O2")
    x2 = build_rtl8029_sys(tmp_path / "r8x2", target_arch="x86_64", opt_level="-O2")
    assert x1.valid and x2.valid, (x1.errors, x2.errors)
    assert x1.machine == 0x8664 and x1.subsystem == 1
    assert x1.sha256 == x2.sha256, "Non-deterministic RTL8029 x64 .sys build"
    assert x1.checksum_valid is True and x1.nx_compat is True and x1.dynamic_base is True
    assert x1.rwx_sections == [] and x1.marker_found is True and x1.forbidden_imports == []
    assert x1.size_bytes == 251904
    assert set(x1.ntoskrnl_imports) <= set(RTL8029_NTOS_EXPORTS) and len(x1.ntoskrnl_imports) > 0

    a1 = build_rtl8029_sys(tmp_path / "r8a1", target_arch="arm64", opt_level="-O2")
    a2 = build_rtl8029_sys(tmp_path / "r8a2", target_arch="arm64", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0xAA64 and a1.subsystem == 1
    assert a1.sha256 == a2.sha256, "Non-deterministic RTL8029 ARM64 .sys build"
    assert a1.checksum_valid is True and a1.nx_compat is True and a1.dynamic_base is True
    assert a1.rwx_sections == [] and a1.marker_found is True and a1.forbidden_imports == []
    assert a1.size_bytes == 260096
    assert set(a1.ntoskrnl_imports) <= set(RTL8029_NTOS_EXPORTS) and len(a1.ntoskrnl_imports) > 0

    for arch, aud_src in [("x86_64", x1), ("arm64", a1)]:
        r_rwx = tmp_path / f"rtl8029_{arch}_rwx.sys"
        pe_r = pefile.PE(data=Path(aud_src.path).read_bytes(), fast_load=False)
        raw_rwx = bytearray(Path(aud_src.path).read_bytes())
        ch_off = pe_r.sections[0].get_field_absolute_offset("Characteristics")
        struct.pack_into("<I", raw_rwx, ch_off, pe_r.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        _restamp_pe_checksum(raw_rwx)
        r_rwx.write_bytes(raw_rwx)
        aud_rwx = audit_rtl8029_sys(r_rwx, target_arch=arch)
        assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1

        r_ck = tmp_path / f"rtl8029_{arch}_bad_csum.sys"
        raw_ck = bytearray(Path(aud_src.path).read_bytes())
        lfanew = struct.unpack_from("<I", raw_ck, 0x3C)[0]
        raw_ck[lfanew + 24 + 0x40] ^= 0x69
        r_ck.write_bytes(raw_ck)
        aud_ck = audit_rtl8029_sys(r_ck, target_arch=arch)
        assert aud_ck.valid is False and aud_ck.checksum_valid is False

        r_imp = tmp_path / f"rtl8029_{arch}_bad_imp.sys"
        raw_imp = bytearray(Path(aud_src.path).read_bytes())
        iidx = raw_imp.find(b"DbgPrint\x00")
        assert iidx >= 0
        raw_imp[iidx : iidx + 8] = b"DbgPrinx"
        _restamp_pe_checksum(raw_imp)
        r_imp.write_bytes(raw_imp)
        aud_imp = audit_rtl8029_sys(r_imp, target_arch=arch)
        assert aud_imp.valid is False and aud_imp.checksum_valid is True
        assert "ntoskrnl.exe!DbgPrinx" in aud_imp.forbidden_imports


def test_arm64_native_differential_and_arm32_x86_16_certifiers():
    r_a64 = certify_arm64_with_mutation_control(states_per_form=16)
    assert r_a64.forms_tested >= 90
    assert r_a64.forms_differ == 0, r_a64.diffs
    assert r_a64.forms_identical == r_a64.forms_tested
    assert r_a64.mutation_caught is True

    r_a32 = certify_arm32_semantics(inject_mutation=False)
    m_a32 = certify_arm32_semantics(inject_mutation=True)
    assert r_a32.cases_tested == 8 and r_a32.cases_failed == 0, r_a32.failures
    assert m_a32.cases_failed > 0

    r_x16 = certify_x86_16_semantics(inject_mutation=False)
    m_x16 = certify_x86_16_semantics(inject_mutation=True)
    assert r_x16.cases_tested == 8 and r_x16.cases_failed == 0, r_x16.failures
    assert m_x16.cases_failed > 0


def test_arm64_arm32_and_win31_ne_strict_lifting_and_builds(tmp_path: Path):
    drv_a64, lift_a64 = build_guest_arm64_and_lift()
    assert drv_a64.fmt == "PE32+" and drv_a64.arch == "arm64"
    assert lift_a64.unsupported == [] and lift_a64.block_count >= 5

    drv_a32, lift_a32 = build_guest_arm32_and_lift()
    assert drv_a32.fmt == "PE32" and drv_a32.arch == "arm32"
    assert lift_a32.unsupported == [] and lift_a32.block_count >= 5

    raw_ne = build_win31_ne_ne2000_drv()
    drv_w31 = load_driver_bytes(raw_ne, name="ne2000_win31.drv")
    assert drv_w31.fmt == "NE" and drv_w31.arch == "x86_16"
    assert "DriverProc" in drv_w31.exports and "Ne2kSendFrame" in drv_w31.exports
    lift_w31 = lift_x86_16_driver(drv_w31, prefix="ne2k_w31", strict=True)
    assert lift_w31.unsupported == [] and lift_w31.block_count >= 10

    # Compile all 3 new source ISAs across ALL 6 output targets (including x86_32 backward-port & macOS Universal!)
    for lift in (lift_a64, lift_a32, lift_w31):
        for tgt in ("x86_64", "arm64", "x86_32", "macos_arm64", "macos_x86_64", "macos_universal"):
            au = build_driver_target(lift, tmp_path / f"t_{lift.arch}_{tgt}", target=tgt)
            assert au.valid, (lift.arch, tgt, au.errors)


def test_arm64_x64_and_arm32_arm64_sys_builds_determinism_and_mutations(tmp_path: Path):
    a1 = build_ne2000_arm64_x64_sys(tmp_path / "na1", opt_level="-O2")
    a2 = build_ne2000_arm64_x64_sys(tmp_path / "na2", opt_level="-O2")
    assert a1.valid and a2.valid, (a1.errors, a2.errors)
    assert a1.machine == 0x8664 and a1.subsystem == 1 and a1.sha256 == a2.sha256
    assert a1.size_bytes == 33280 and a1.rwx_sections == [] and a1.marker_found

    b1 = build_rtl8029_arm32_arm64_sys(tmp_path / "r32_1", opt_level="-O2")
    b2 = build_rtl8029_arm32_arm64_sys(tmp_path / "r32_2", opt_level="-O2")
    assert b1.valid and b2.valid, (b1.errors, b2.errors)
    assert b1.machine == 0xAA64 and b1.subsystem == 1 and b1.sha256 == b2.sha256
    assert b1.size_bytes == 34816 and b1.rwx_sections == [] and b1.marker_found

    for arch, aud_src, marker in [
        ("x86_64", a1, NE2000_ARM64_EXPECTED_MARKER),
        ("arm64", b1, RTL8029_ARM32_EXPECTED_MARKER),
    ]:
        r_rwx = tmp_path / f"armx_{arch}_rwx.sys"
        pe_x = pefile.PE(data=Path(aud_src.path).read_bytes(), fast_load=False)
        raw_rwx = bytearray(Path(aud_src.path).read_bytes())
        ch_off = pe_x.sections[0].get_field_absolute_offset("Characteristics")
        struct.pack_into("<I", raw_rwx, ch_off, pe_x.sections[0].Characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        _restamp_pe_checksum(raw_rwx)
        r_rwx.write_bytes(raw_rwx)
        aud_rwx = audit_dual_isa_sys(r_rwx, target_arch=arch, expected_marker=marker, allowed_exports=DUAL_ISA_NTOS_EXPORTS)
        assert aud_rwx.valid is False and aud_rwx.checksum_valid is True and len(aud_rwx.rwx_sections) >= 1


def test_windows_os_framework_shims_all_4_frameworks_and_32bit_backward_port(tmp_path: Path):
    l_x64 = lift_x64_driver(load_driver(SRC / "VGAPNP64_EMBEDDED.H"), prefix="vgapnp64_sh", strict=True)
    l_ia64 = lift_ia64_driver(load_driver(SRC / "NE2000_IA64_EMBEDDED.H"), prefix="ne2k_ia64_sh", strict=True)
    _, l_a64 = build_guest_arm64_and_lift()
    l_w31 = lift_x86_16_driver(load_driver_bytes(build_win31_ne_ne2000_drv(), name="ne2000_win31.drv"), prefix="ne2k_w31_sh", strict=True)

    matrix = [
        ("ndis", l_w31, "x86_64", "NDIS.SYS"),
        ("ndis", l_ia64, "x86_32", "NDIS.SYS"),
        ("ndis", l_a64, "x86_32", "NDIS.SYS"),
        ("videoprt", l_x64, "arm64", "VIDEOPRT.SYS"),
        ("videoprt", l_x64, "x86_32", "VIDEOPRT.SYS"),
        ("scsiport", l_a64, "x86_64", "SCSIPORT.SYS"),
        ("storport", l_a64, "arm64", "STORPORT.SYS"),
    ]
    for fw, lift, tgt, exp_dll in matrix:
        au = build_win_os_shim_sys(lift, framework=fw, out_dir=tmp_path / f"{fw}_{lift.arch}_{tgt}", target_arch=tgt)
        assert au.valid, (fw, lift.arch, tgt, au.errors)
        assert au.hvci_wx_clean is True and au.rwx_sections == [] and au.checksum_valid is True
        assert au.scm_requires_kmcs_signing is True
        assert exp_dll in au.import_dlls and "ntoskrnl.exe" in au.import_dlls
        assert au.pe_format == ("PE32" if tgt == "x86_32" else "PE32+")


def test_macos_universal_macho_driverkit_dext_and_live_arm64_x86_64_crossings(tmp_path: Path):
    # 1. Real Apple Xcode DriverKit (.dext) C++20+iig Universal shims across all 4 frameworks
    l_ne = lift_x86_driver(load_driver(SRC / "NE2000_XP_EMBEDDED.H"), prefix="ne2k_dk", strict=True)
    for fw in ("network", "scsi", "video", "pci"):
        dext = build_macos_driverkit_dext(l_ne, framework=fw, out_dir=tmp_path / f"dext_{fw}", target="macos_universal")
        assert dext.valid, (fw, dext.errors)
        assert dext.macho_audit.is_universal is True and dext.macho_audit.wx_clean is True
        assert set(dext.macho_audit.archs) == {"arm64", "x86_64"}
        assert 10 in dext.macho_audit.platforms  # PLATFORM_DRIVERKIT
        assert dext.activation_requires_apple_entitlements is True
        assert Path(dext.info_plist_path).exists() and Path(dext.entitlements_path).exists()

    # 2. Live Universal macOS (native Apple Silicon arm64 + Intel x86_64 Rosetta 2) bit-identical execution
    #    spanning ALL 9 source ISAs (including real Win3.1 NE, ARM32, ARM64, IA-64, x64, x86, MIPS, Alpha, PPC)
    _, l_a64 = build_guest_arm64_and_lift()
    _, l_a32 = build_guest_arm32_and_lift()
    l_w31 = lift_x86_16_driver(load_driver_bytes(build_win31_ne_ne2000_drv(), name="ne2000_win31.drv"), prefix="ne2k_w31_mac", strict=True)
    l_x64 = lift_x64_driver(load_driver(SRC / "VGAPNP64_EMBEDDED.H"), prefix="vgapnp64_mac", strict=True)
    l_ia64 = lift_ia64_driver(load_driver(SRC / "NE2000_IA64_EMBEDDED.H"), prefix="ne2k_ia64_mac", strict=True)
    l_mips = lift_mips_driver(load_driver(SRC / "AHA154X_MIPS_EMBEDDED.H"), prefix="aha_mips_mac", strict=True)
    l_alpha = lift_alpha_driver(load_driver(SRC / "AHA154X_ALPHA_EMBEDDED.H"), prefix="aha_alpha_mac", strict=True)
    l_ppc = lift_ppc_driver(load_driver(SRC / "JOYPORT_PPC_EMBEDDED.H"), prefix="joy_ppc_mac", strict=True)

    for lift in (l_w31, l_ne, l_x64, l_mips, l_alpha, l_ppc, l_ia64, l_a32, l_a64):
        res = run_live_macos_universal_driver(lift, out_dir=tmp_path / f"live_{lift.arch}")
        assert res.passed and res.bit_identical, (lift.arch, res.errors)
        assert res.macho_audit.is_universal and res.macho_audit.wx_clean
        assert res.arm64.host_arch == "arm64" and res.x86_64.host_arch == "x86_64"
    # Mutation control proves Universal arm64 vs x86_64 divergence is caught
    mut = run_live_macos_universal_driver(l_w31, out_dir=tmp_path / "live_w31_mut", mutate=True)
    assert mut.passed is False and mut.bit_identical is False


def test_12_isa_m68k_ppc_be_riscv64_certifiers_and_mutations():
    r_m68k = certify_m68k_semantics(inject_mutation=False)
    m_m68k = certify_m68k_semantics(inject_mutation=True)
    assert r_m68k.cases_tested == 6 and r_m68k.cases_failed == 0, r_m68k.failures
    assert m_m68k.cases_failed > 0

    r_ppc = certify_ppc_be_semantics(inject_mutation=False)
    m_ppc = certify_ppc_be_semantics(inject_mutation=True)
    assert r_ppc.cases_tested == 8 and r_ppc.cases_failed == 0, r_ppc.failures
    assert m_ppc.cases_failed > 0

    r_rv = certify_riscv64_semantics(inject_mutation=False)
    m_rv = certify_riscv64_semantics(inject_mutation=True)
    assert r_rv.cases_tested == 8 and r_rv.cases_failed == 0, r_rv.failures
    assert m_rv.cases_failed > 0


def test_rosetta_free_qemu_tcg_oracles_and_self_hosted_x64_mac(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    assert rosetta_available() is False

    r32 = certify_x86_qemu_tcg_rosetta_free(states_per_form=4)
    assert r32.forms_tested >= 50
    assert r32.forms_differ == 0, r32.diffs[:5]
    assert r32.forms_identical == r32.forms_tested
    assert r32.mutation_caught is True

    r64 = certify_x64_qemu_tcg_rosetta_free(states_per_form=4)
    assert r64.forms_tested >= 50
    assert r64.forms_differ == 0, r64.diffs[:5]
    assert r64.forms_identical == r64.forms_tested
    assert r64.mutation_caught is True

    # Self-hosted AOT execution of real Intel x86_64 Mach-O (both thin and Universal Fat)
    # natively on Apple Silicon ARM64 with zero Rosetta 2 usage.
    sample_c = tmp_path / "intel_mac_drv.c"
    sample_c.write_text(
        "#include <stdint.h>\n"
        "static const uint64_t k_tbl[4] = { 0x1001ull, 0x2002ull, 0x3003ull, 0x4004ull };\n"
        "__attribute__((noinline)) uint64_t helper_mix(uint64_t a, uint64_t b) {\n"
        "    return ((a ^ b) * 0x9E3779B185EBCA87ull) + k_tbl[(a + b) & 3ull];\n"
        "}\n"
        "uint64_t mac_x64_entry(uint64_t x, uint64_t y) {\n"
        "    return helper_mix(x + 7ull, y ^ 0x55AAull);\n"
        "}\n"
    )
    thin_x64 = tmp_path / "intel_x64.o"
    thin_a64 = tmp_path / "apple_a64.o"
    fat_univ = tmp_path / "univ.o"
    for arch, out_o in (("x86_64", thin_x64), ("arm64", thin_a64)):
        p = subprocess.run(
            ["clang", "-arch", arch, "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-c", str(sample_c), "-o", str(out_o)],
            capture_output=True, text=True,
        )
        assert p.returncode == 0, p.stderr
    p_lipo = subprocess.run(
        ["/usr/bin/lipo", "-create", str(thin_x64), str(thin_a64), "-output", str(fat_univ)],
        capture_output=True, text=True,
    )
    assert p_lipo.returncode == 0, p_lipo.stderr

    x_arg, y_arg = 0x12345678, 0x00ABCDEF
    a = (x_arg + 7) & 0xFFFFFFFFFFFFFFFF
    b = (y_arg ^ 0x55AA) & 0xFFFFFFFFFFFFFFFF
    tbl = (0x1001, 0x2002, 0x3003, 0x4004)
    expected = (((a ^ b) * 0x9E3779B185EBCA87) + tbl[(a + b) & 3]) & 0xFFFFFFFFFFFFFFFF

    for path in (thin_x64, fat_univ):
        res = run_macos_x64_slice_rosetta_free(path, entry_symbol="mac_x64_entry", args=(x_arg, y_arg))
        assert res.passed is True, res
        assert res.rosetta_used is False
        assert res.arch == "x86_64"
        assert res.faults == 0 and res.traps == 0
        assert res.guest_ret == expected


def test_windows_rt_arm32_output_target_and_os_shims(tmp_path: Path):
    l_x64 = lift_x64_driver(load_driver(SRC / "VGAPNP64_EMBEDDED.H"), prefix="vga64_rt", strict=True)
    l_m68k = lift_m68k_driver(
        load_driver_bytes(build_system7_68k_ne2000_drvr(), name="sys7_rt.drvr"),
        prefix="sys7_rt",
        strict=True,
    )
    l_rv = lift_riscv64_driver(
        load_driver_bytes(build_sample_linux_ne2000_ko("riscv64"), name="rv64_rt.ko"),
        prefix="rv64_rt",
        strict=True,
    )

    for lift in (l_x64, l_m68k, l_rv):
        au = build_native_sys(lift, tmp_path / f"free_{lift.arch}", target_arch="arm32", opt_level="-O2")
        assert au.valid, (lift.arch, au.errors)
        assert au.machine == 0x01C4
        assert au.hvci_wx_clean is True and au.rwx_sections == [] and au.checksum_valid is True

    for fw, lift, exp_dll in [
        ("ndis", l_m68k, "NDIS.SYS"),
        ("scsiport", l_rv, "SCSIPORT.SYS"),
        ("storport", l_rv, "STORPORT.SYS"),
        ("videoprt", l_x64, "VIDEOPRT.SYS"),
    ]:
        sh = build_win_os_shim_sys(lift, framework=fw, out_dir=tmp_path / f"shim_{fw}", target_arch="arm32")
        assert sh.valid, (fw, sh.errors)
        assert sh.machine == 0x01C4 and sh.pe_format == "PE32"
        assert sh.hvci_wx_clean is True and sh.rwx_sections == [] and sh.checksum_valid is True
        assert exp_dll in sh.import_dlls and "ntoskrnl.exe" in sh.import_dlls


def test_linux_elf_ko_shims_all_6_arches_and_rwx_mutation(tmp_path: Path):
    l_m68k = lift_m68k_driver(
        load_driver_bytes(build_system7_68k_ne2000_drvr(), name="sys7_lin.drvr"),
        prefix="sys7_lin",
        strict=True,
    )
    l_rv = lift_riscv64_driver(
        load_driver_bytes(build_sample_linux_ne2000_ko("riscv64"), name="rv64_lin.ko"),
        prefix="rv64_lin",
        strict=True,
    )

    # All 6 Linux target ISAs x frameworks
    fw_cycle = ("network", "scsi", "video", "pci", "generic", "network")
    first_ko_path = None
    for idx, tgt in enumerate(LINUX_TARGETS):
        fw = fw_cycle[idx]
        lift = l_m68k if idx % 2 == 0 else l_rv
        aud = build_linux_ko_shim(lift, framework=fw, out_dir=tmp_path / f"{tgt}_{fw}", target_arch=tgt)
        assert aud.valid, (tgt, fw, aud.errors)
        assert aud.wx_clean is True and aud.rwx_sections == []
        assert aud.has_init_module is True and aud.has_cleanup_module is True
        assert aud.insmod_requires_matching_kernel_vermagic is True
        assert "license" in aud.modinfo and "vermagic" in aud.modinfo
        if first_ko_path is None:
            first_ko_path = Path(aud.path)

    # Isolated RWX mutation sensitivity control on ELF64 .ko (flip SHF_WRITE on executable .text)
    raw = bytearray(first_ko_path.read_bytes())
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", raw, 58)
    mutated_any = False
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_flags = struct.unpack_from("<Q", raw, off + 8)[0]
        if (sh_flags & 0x4) and not (sh_flags & 0x1):  # SHF_EXECINSTR & ~SHF_WRITE
            struct.pack_into("<Q", raw, off + 8, sh_flags | 0x1)
            mutated_any = True
            break
    assert mutated_any is True
    mut_path = tmp_path / "mutated_rwx.ko"
    mut_path.write_bytes(raw)
    mut_aud = audit_linux_ko(mut_path, framework="network", source_arch="m68k", target_arch="linux_x86_64")
    assert mut_aud.valid is False and mut_aud.wx_clean is False and len(mut_aud.rwx_sections) >= 1


def test_classic_mac_system7_os9_pef_and_osx_kext_shims_and_mac_to_win_linux(tmp_path: Path):
    l_ne = lift_x86_driver(load_driver(SRC / "NE2000_XP_EMBEDDED.H"), prefix="ne2k_leg", strict=True)
    for tgt in MACOS_LEGACY_TARGETS:
        au = build_macos_legacy_driver(l_ne, target=tgt, framework="network", out_dir=tmp_path / tgt)
        assert au.valid, (tgt, au.errors)
        assert au.wx_clean is True
        assert Path(au.path).is_file()
        assert Path(au.c_source_path).is_file()
        if tgt == "macos_classic_68k":
            assert Path(au.bundle_path).is_file()  # MacBinary II .drvr.bin
            drv_rt = load_driver_bytes(Path(au.path).read_bytes(), name="rt_68k.drvr")
            assert drv_rt.fmt == "MAC_DRVR" and drv_rt.arch == "m68k"
        elif tgt == "macos_classic_ppc_pef":
            drv_rt = load_driver_bytes(Path(au.path).read_bytes(), name="rt_pef.ndrv")
            assert drv_rt.fmt == "PEF" and drv_rt.arch == "ppc_be"
        else:
            assert au.info_plist_path is not None and Path(au.info_plist_path).is_file()
            drv_rt = load_driver_bytes(Path(au.path).read_bytes(), name=f"rt_{tgt}")
            assert drv_rt.fmt == "MACHO"

    # Mac -> Windows (all 4 Windows ISAs) & Mac -> Linux round-trip across ALL Apple eras
    sys7_raw = build_system7_68k_ne2000_drvr()
    os9_raw = build_macos9_pef_ne2000_ndrv()
    mac_sources = [
        ("sys7_68k.drvr", sys7_raw, "MAC_DRVR", "m68k", "win_arm64"),
        ("macos9_pef.ndrv", os9_raw, "PEF", "ppc_be", "linux_x86_64"),
        ("osx_ppc.kext", build_sample_macos_kext("ppc_be"), "MACHO", "ppc_be", "win_x86_64"),
        ("osx_i386.kext", build_sample_macos_kext("x86_32"), "MACHO", "x86_32", "win_arm32"),
        ("macos_x64.kext", build_sample_macos_kext("x86_64"), "MACHO", "x86_64", "linux_arm64"),
        ("macos_arm64.kext", build_sample_macos_kext("arm64"), "MACHO", "arm64", "win_x86_32"),
    ]
    for nm, raw_bytes, exp_fmt, exp_arch, dst_tgt in mac_sources:
        rec = convert_driver(raw_bytes, target=dst_tgt, out_dir=tmp_path / f"mac2_{nm}_{dst_tgt}", name=nm)
        assert rec.valid, (nm, dst_tgt, rec.errors)
        assert rec.source_format == exp_fmt and rec.source_arch == exp_arch
        assert rec.wx_clean is True and rec.rosetta_free is True


def test_universal_one_click_converter_and_web_ui_end_to_end(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    targets = list_supported_targets()
    builtins = list_builtin_drivers()
    assert len(targets) == 144
    assert len(builtins) == 94
    assert len({b["arch"] for b in builtins if b["arch"] != "plc_iec61131"}) == 32

    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_work", quiet=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. GET / returns clean UI HTML with zero em/en dashes
        with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "JANUS-AOT" in html
            assert "\u2014" not in html and "\u2013" not in html

        # 2. GET /api/catalog returns 144 targets, 94 builtins & 21 android_versions
        with urllib.request.urlopen(f"{base}/api/catalog", timeout=10) as resp:
            cat = json.loads(resp.read().decode("utf-8"))
            assert len(cat["targets"]) == 144
            assert len(cat["builtins"]) == 94
            assert len(cat["android_versions"]) == 21

        # 3. POST /api/inspect with base64-uploaded Classic Mac System 7 68k DRVR
        raw_sys7 = build_system7_68k_ne2000_drvr()
        req_ins = urllib.request.Request(
            f"{base}/api/inspect",
            data=json.dumps({
                "filename": "sys7_upload.drvr",
                "data_b64": base64.b64encode(raw_sys7).decode("ascii"),
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_ins, timeout=15) as resp:
            ins = json.loads(resp.read().decode("utf-8"))
            assert ins["fmt"] == "MAC_DRVR" and ins["arch"] == "m68k"

        # 4. POST /api/convert (System 7 68k -> Windows 11 ARM64 .sys) + download binary
        req_conv = urllib.request.Request(
            f"{base}/api/convert",
            data=json.dumps({
                "builtin": "sys7_68k_ne2000",
                "target": "win_arm64",
                "framework": "auto",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_conv, timeout=60) as resp:
            conv = json.loads(resp.read().decode("utf-8"))
            assert conv["valid"] is True and conv["wx_clean"] is True and conv["rosetta_free"] is True
            assert conv["source_arch"] == "m68k" and conv["target"] == "win_arm64"
            dl_url = conv["download_url"]
        with urllib.request.urlopen(f"{base}{dl_url}", timeout=15) as resp:
            blob = resp.read()
            assert len(blob) == conv["output_size_bytes"] and blob[:2] == b"MZ"
        assert conv["install_package_kind"] == "windows_inf"
        assert conv["install_package_url"].startswith("/api/download/")

        # 4b. POST /api/test_run (1975 PDP-11 live WebAssembly sandbox + side-by-side disasm)
        req_tr = urllib.request.Request(
            f"{base}/api/test_run",
            data=json.dumps({"builtin": "unix_v7_pdp11_aout"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_tr, timeout=45) as resp:
            tr = json.loads(resp.read().decode("utf-8"))
            assert tr["passed"] is True and tr["detected_sentinel"] == "JANUS-UNIX-V7-PDP11-1975!"
            assert len(tr["side_by_side"]) >= 15

        # 4c. POST /api/convert_batch (one-click multi-target .zip export)
        req_bt = urllib.request.Request(
            f"{base}/api/convert_batch",
            data=json.dumps({
                "builtin": "unix_v7_pdp11_aout",
                "targets": ["win_arm64", "linux_arm64", "wasm32_sandbox"],
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_bt, timeout=90) as resp:
            bt = json.loads(resp.read().decode("utf-8"))
            assert bt["all_valid"] is True and len(bt["results"]) == 3
            assert bt["download_url"].startswith("/api/download/")

        # 5. Security controls: path traversal rejected (404) & raw server path rejected (400)
        with pytest.raises(urllib.error.HTTPError) as exc_dl:
            urllib.request.urlopen(f"{base}/api/download/..%2F..%2Fetc%2Fpasswd", timeout=10)
        assert exc_dl.value.code == 404

        req_bad = urllib.request.Request(
            f"{base}/api/convert",
            data=json.dumps({"path": "/etc/passwd", "target": "win_arm64"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_bad:
            urllib.request.urlopen(req_bad, timeout=10)
        assert exc_bad.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


def test_mos6502_differential_certifier_and_mutation_control():
    r = certify_6502_semantics(inject_mutation=False)
    m = certify_6502_semantics(inject_mutation=True)
    assert r.cases_tested == 8 and r.cases_failed == 0, r.failures
    assert m.cases_failed > 0


def test_mseries_arm64_to_apple2_6502_full_bidirectional_reversibility(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_mseries_apple2_reversibility()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled"] is True
    assert rep["leg1_forward_mseries_to_apple2"]["native_6502_recompiled"] is True
    assert rep["leg1_forward_mseries_to_apple2"]["fits_64kb_ram"] is True
    assert rep["leg1_forward_mseries_to_apple2"]["pascal_sig_valid"] is True
    assert rep["leg1_forward_mseries_to_apple2"]["live_6502_sentinel_found"] is True
    assert rep["leg1_forward_mseries_to_apple2"]["absent_card_tx_frames"] == 0
    assert rep["leg1_forward_mseries_to_apple2"]["mutation_break_io_tx_frames"] == 0
    assert rep["leg2_roundtrip_apple2_to_mseries"]["bit_exact_roundtrip_frame"] is True
    assert rep["leg3_reverse_1977_rom_to_mseries_live"]["passed"] is True
    assert rep["leg3_reverse_1977_rom_to_mseries_live"]["sentinel_found"] is True
    assert rep["leg4_reverse_1977_rom_to_mseries_kext_dext"]["passed"] is True


def test_win11_x64_arm64_to_ibm5150_8088_live_qemu_reversibility(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_win11_ibm5150_reversibility()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled"] is True
    assert rep["leg1_win11_x64_to_1981_dos_sys"]["native_8088_recompiled"] is True
    assert rep["leg1_win11_x64_to_1981_dos_sys"]["cpu_8086_strict"] is True
    assert rep["leg1_win11_x64_to_1981_dos_sys"]["qemu_live"]["sentinel_found"] is True
    assert rep["leg1_win11_x64_to_1981_dos_sys"]["qemu_absent_nic"]["arp_frame_count"] == 0
    assert rep["leg1_win11_x64_to_1981_dos_sys"]["qemu_mutation_break_io"]["arp_frame_count"] == 0
    assert rep["leg2_roundtrip_1981_sys_to_win11"]["passed"] is True
    assert rep["leg3_win11_arm64_to_1981_option_rom"]["qemu_live"]["sentinel_found"] is True
    assert rep["leg4_1981_authentic_to_win11"]["passed"] is True


def test_solaris_sparc_v8_v9_x86_bilateral_and_certifiers(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    c8 = certify_sparc32_semantics(inject_mutation=False)
    m8 = certify_sparc32_semantics(inject_mutation=True)
    assert c8.cases_tested == 8 and c8.cases_failed == 0, c8.failures
    assert m8.cases_failed > 0

    c9 = certify_sparc64_semantics(inject_mutation=False)
    m9 = certify_sparc64_semantics(inject_mutation=True)
    assert c9.cases_tested == 8 and c9.cases_failed == 0, c9.failures
    assert m9.cases_failed > 0

    rep = verify_solaris_bilateral()
    assert rep["all_passed"] is True, rep
    assert rep["live_dp8390_sparc_v8"]["present_passed"] is True
    assert rep["live_dp8390_sparc_v8"]["absent_guard_passed"] is True
    assert rep["live_dp8390_sparc_v9"]["present_passed"] is True
    assert rep["live_dp8390_sparc_v9"]["absent_guard_passed"] is True
    assert len(rep["rwx_mutation_caught"]) == 4 and all(rep["rwx_mutation_caught"].values())

    # One-click converter across Solaris SPARC64 <-> Windows ARM64 & Linux ARM64
    r_win = convert_driver("solaris_sparc64_ne2000", target="win_arm64", out_dir=tmp_path / "s64_win")
    assert r_win.valid and r_win.wx_clean and r_win.source_arch == "sparc64"
    r_sol = convert_driver("linux_arm64_ne2000", target="solaris_sparc64", out_dir=tmp_path / "lin_s64")
    assert r_sol.valid and r_sol.wx_clean and r_sol.target == "solaris_sparc64"


def test_freebsd_5isa_ko_and_og_linux_aout_live_qemu_i386(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_freebsd_and_og_linux()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled_env"] is True
    assert rep["part3_freebsd_suite"]["passed"] is True
    assert rep["part3_freebsd_suite"]["rwx_mutation_rejected"] is True
    assert rep["part1_og_linux_live_and_forward"]["passed"] is True
    assert rep["part1_og_linux_live_and_forward"]["qemu_live_nic"]["sentinel_found"] is True
    assert rep["part1_og_linux_live_and_forward"]["qemu_absent_nic"]["arp_frame_count"] == 0
    assert rep["part1_og_linux_live_and_forward"]["qemu_mutated_tx"]["arp_frame_count"] == 0
    assert rep["part2_modern_to_og_linux_aout"]["passed"] is True

    # One-click converter: OG Linux 1.2.13 a.out -> FreeBSD ARM64 & FreeBSD x64 -> OG Linux a.out
    r_fbsd = convert_driver("og_linux_1x_aout_ne2000", target="freebsd_arm64", out_dir=tmp_path / "og_fbsd")
    assert r_fbsd.valid and r_fbsd.wx_clean and r_fbsd.source_format == "AOUT_I386"
    r_og = convert_driver("freebsd_x64_ne2000", target="og_linux_aout", out_dir=tmp_path / "fbsd_og")
    assert r_og.valid and r_og.target == "og_linux_aout"


def test_dec_ultrix_tru64_ecoff_and_gem_pc_atari_bilateral(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_dec_and_gem()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled"] is True
    assert rep["dec_ultrix_mips"]["passed"] is True
    assert rep["dec_tru64_alpha"]["passed"] is True
    assert rep["gem_pc_8086"]["passed"] is True
    assert rep["gem_atari_68k"]["passed"] is True

    # One-click converter: DEC ULTRIX ECOFF -> Solaris x86_64, Atari GEM .PRG -> Win11 ARM64, Win11 x64 -> PC GEM 8086
    r1 = convert_driver("dec_ultrix_mips_ecoff", target="solaris_x86_64", out_dir=tmp_path / "dec_sol")
    assert r1.valid and r1.source_format == "ECOFF" and r1.source_arch == "mips_le"
    r2 = convert_driver("gem_atari_68k_prg", target="win_arm64", out_dir=tmp_path / "gem_win")
    assert r2.valid and r2.source_format == "GEMDOS_PRG" and r2.source_arch == "m68k"
    r3 = convert_driver("win11_x64_ne2000_reversible", target="gem_pc_8086", out_dir=tmp_path / "win_gem")
    assert r3.valid and r3.target == "gem_pc_8086"


def test_1975_unix_v7_pdp11_reversible_and_certifier(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    c = certify_pdp11_isa_semantics(inject_mutation=False)
    m = certify_pdp11_isa_semantics(inject_mutation=True)
    assert c.cases_tested == 8 and c.cases_failed == 0, c.failures
    assert m.cases_failed > 0

    rep = verify_modern_pdp11_unix_reversibility()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled"] is True
    assert rep["leg1_forward_modern_arm64_to_pdp11_v7"]["native_pdp11_recompiled"] is True
    assert rep["leg1_forward_modern_arm64_to_pdp11_v7"]["fits_56kb_unibus_ram"] is True
    assert rep["leg1_forward_modern_arm64_to_pdp11_v7"]["live_pdp11_sentinel_found"] is True
    assert rep["leg2_roundtrip_pdp11_v7_to_modern_arm64"]["bit_exact_roundtrip_frame"] is True
    assert rep["leg3_reverse_1975_v7_to_modern_oses"]["passed"] is True
    assert rep["leg4_pdp11_semantic_certifier"]["passed"] is True

    # One-click converter: Modern ARM64 -> 1975 PDP-11 a.out AND 1975 PDP-11 a.out -> macOS ARM64 DriverKit .dext
    r_back = convert_driver("modern_arm64_unix_ne2000", target="pdp11_unix_v7", out_dir=tmp_path / "arm_pdp11")
    assert r_back.valid and r_back.target == "pdp11_unix_v7"
    r_fwd = convert_driver("unix_v7_pdp11_aout", target="macos_dext_arm64", out_dir=tmp_path / "pdp11_dext")
    assert r_fwd.valid and r_fwd.wx_clean and r_fwd.source_format == "PDP11_AOUT" and r_fwd.source_arch == "pdp11"


def test_1974_cpm80_z80_reversible_and_certifier(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    c = certify_z80_isa_semantics(inject_mutation=False)
    m = certify_z80_isa_semantics(inject_mutation=True)
    assert c.cases_tested == 8 and c.cases_failed == 0, c.failures
    assert m.cases_failed > 0

    rep = verify_modern_cpm_z80_reversibility()
    assert rep["all_passed"] is True, rep
    assert rep["rosetta_disabled"] is True

    r_back = convert_driver("modern_arm64_cpm_ne2000", target="cpm80_z80", out_dir=tmp_path / "arm_z80")
    assert r_back.valid and r_back.audit_details.get("native_z80_recompiled") is True
    r_fwd = convert_driver("cpm80_z80_ne2000", target="wasm32_sandbox", out_dir=tmp_path / "z80_wasm")
    assert r_fwd.valid and r_fwd.source_format == "CPM_Z80" and r_fwd.source_arch == "z80"


def test_big_iron_s390x_mips_be_irix_aix_os2_plan9_haiku_amiga(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    cs = certify_s390x_isa_semantics(inject_mutation=False)
    ms = certify_s390x_isa_semantics(inject_mutation=True)
    assert cs.cases_tested == 8 and cs.cases_failed == 0, cs.failures
    assert ms.cases_failed > 0

    cm = certify_mips_be_isa_semantics(inject_mutation=False)
    mm = certify_mips_be_isa_semantics(inject_mutation=True)
    assert cm.cases_tested == 8 and cm.cases_failed == 0, cm.failures
    assert mm.cases_failed > 0

    rep = verify_big_iron_and_classic_os()
    assert rep["all_passed"] is True, rep

    for src, tgt in [
        ("ibm_s390x_zarch_ne2000", "ibm_aix_xcoff"),
        ("ibm_aix_xcoff_ppc_ne2000", "sgi_irix_mips"),
        ("sgi_irix_mips_be_ne2000", "os2_warp_lx"),
        ("os2_warp_lx_ne2000", "plan9_386"),
        ("plan9_386_aout_ne2000", "haiku_x86_64"),
        ("haiku_x64_ne2000", "ibm_s390x_ko"),
        ("amiga_hunk_68k_device", "linux_mips_be"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid, (src, tgt, rec.errors)


def test_native_m68k_and_alpha_axp_recompilers_closing_cc_gaps(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_native_68k_and_alpha_recompilers()
    assert rep["all_passed"] is True, rep

    # Confirm one-click converter routes clean ARM64 drivers directly to native 68k and native Alpha AXP!
    for tgt, key in [
        ("macos_classic_68k", "native_68k_recompiled"),
        ("gem_atari_68k", "native_68k_recompiled"),
        ("amiga_hunk_68k", "native_68k_recompiled"),
        ("dec_tru64_alpha", "native_alpha_recompiled"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"nat_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)


def test_new_hw_classes_live_ring0_qemu_and_wasm32_packaging(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    hw_rep = verify_hw_classes_and_live_ring0()
    assert hw_rep["all_passed"] is True, hw_rep
    wasm_rep = verify_wasm_and_packaging()
    assert wasm_rep["all_passed"] is True, wasm_rep


def test_android_gki_ko_and_vendor_hal_bilateral_and_ring0_qemu(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_android_bilateral()
    assert rep["all_passed"] is True, rep

    # Verify one-click converter across Android GKI .ko, Android Vendor HAL .so, Kleaf/Soong install packages, and vintage targets
    r_gki = convert_driver("unix_v7_pdp11_aout", target="android_gki_arm64", out_dir=tmp_path / "pdp_gki")
    assert r_gki.valid and r_gki.wx_clean and r_gki.target == "android_gki_arm64"

    r_hal = convert_driver("cpm80_z80_ne2000", target="android_hal_arm64", out_dir=tmp_path / "z80_hal")
    assert r_hal.valid and r_hal.wx_clean and r_hal.audit_details.get("has_hal_hmi_hwmt") is True

    r_rev = convert_driver("android_hal_arm64_ne2000", target="pdp11_unix_v7", out_dir=tmp_path / "hal_pdp11")
    assert r_rev.valid and r_rev.audit_details.get("native_pdp11_recompiled") is True

    r_win = convert_driver("android_gki_arm64_ne2000", target="win_arm64", out_dir=tmp_path / "gki_win")
    assert r_win.valid and r_win.wx_clean

    # Verify Android Kleaf & Soong installable .zip packages
    from janus_aot.universal_converter import lift_any_driver, load_builtin_driver
    from janus_aot.wasm_and_packaging import generate_install_package

    l_pdp = lift_any_driver(load_builtin_driver("unix_v7_pdp11_aout"), strict=True)
    p_kleaf = generate_install_package(l_pdp, target="android_gki_arm64", out_dir=tmp_path / "pkg_kleaf")
    assert p_kleaf.valid and p_kleaf.package_kind == "android_gki_kleaf" and "BUILD.bazel" in p_kleaf.files
    p_soong = generate_install_package(l_pdp, target="android_hal_arm64", out_dir=tmp_path / "pkg_soong")
    assert p_soong.valid and p_soong.package_kind == "android_hal_soong" and "Android.bp" in p_soong.files


def test_all_android_versions_1_0_through_16_bilateral_and_packaging(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_all_android_versions()
    assert rep["all_passed"] is True, rep

    # Android 1.0 (2008 ARMv5TE) -> Android 16 (2026+ GKI 6.12 RISC-V 64) and back via universal converter
    r_1_to_16 = convert_driver(
        "android_1_0_armv5_ne2000",
        target="android_gki_riscv64",
        out_dir=tmp_path / "a1_to_a16",
        android_version="16",
    )
    assert r_1_to_16.valid and r_1_to_16.wx_clean
    assert r_1_to_16.audit_details.get("android_version") == "16"
    assert r_1_to_16.audit_details.get("modinfo", {}).get("scmversion") == "android16-6.12"

    r_16_to_1 = convert_driver(
        "android_16_gki_riscv64_ne2000",
        target="android_legacy_armv5",
        out_dir=tmp_path / "a16_to_a1",
        android_version="1.0",
    )
    assert r_16_to_1.valid and r_16_to_1.wx_clean
    assert r_16_to_1.audit_details.get("android_version") == "1.0"
    assert "2.6.25-android1.0" in r_16_to_1.audit_details.get("modinfo", {}).get("vermagic", "")

    r_hidl = convert_driver(
        "android_4_4_mips32_ne2000",
        target="android_hal_treble_hidl_arm64",
        out_dir=tmp_path / "a44_to_hidl",
    )
    assert r_hidl.valid and r_hidl.wx_clean and r_hidl.audit_details.get("has_treble_hidl_fetch") is True

    # Verify all-era Android installable packages (Legacy .ko, Legacy HAL Android.mk, Treble .ko, Treble HIDL Soong)
    from janus_aot.universal_converter import lift_any_driver, load_builtin_driver
    from janus_aot.wasm_and_packaging import generate_install_package

    l_a1 = lift_any_driver(load_builtin_driver("android_1_0_armv5_ne2000"), strict=True)
    p_leg_ko = generate_install_package(l_a1, target="android_legacy_armv5", out_dir=tmp_path / "pkg_leg_ko")
    assert p_leg_ko.valid and p_leg_ko.package_kind == "android_legacy_kbuild" and "Makefile" in p_leg_ko.files
    p_leg_hal = generate_install_package(l_a1, target="android_hal_legacy_armv5", out_dir=tmp_path / "pkg_leg_hal")
    assert p_leg_hal.valid and p_leg_hal.package_kind == "android_hal_legacy_mk" and "Android.mk" in p_leg_hal.files
    p_trb_ko = generate_install_package(l_a1, target="android_treble_arm64", out_dir=tmp_path / "pkg_trb_ko")
    assert p_trb_ko.valid and p_trb_ko.package_kind == "android_treble_kbuild" and "Kbuild" in p_trb_ko.files
    p_trb_hal = generate_install_package(l_a1, target="android_hal_treble_hidl_arm64", out_dir=tmp_path / "pkg_trb_hal")
    assert p_trb_hal.valid and p_trb_hal.package_kind == "android_hal_soong" and "Android.bp" in p_trb_hal.files


def test_dec_vax_isa20_43bsd_openvms_and_native_recompiler(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_vax_reversible()
    assert rep["all_passed"] is True, rep

    r_to_vax = convert_driver("modern_arm64_unix_ne2000", target="vax_bsd43_aout", out_dir=tmp_path / "arm_vax")
    assert r_to_vax.valid and r_to_vax.audit_details.get("native_vax_recompiled") is True
    r_vax_to_win = convert_driver("vax_bsd43_ne2000_aout", target="win_arm64", out_dir=tmp_path / "vax_win")
    assert r_vax_to_win.valid and r_vax_to_win.wx_clean and r_vax_to_win.source_arch == "vax"
    r_vms_to_wasm = convert_driver("openvms_vax_ne2000_exe", target="wasm32_sandbox", out_dir=tmp_path / "vms_wasm")
    assert r_vms_to_wasm.valid and r_vms_to_wasm.source_format == "VMS_VAX_EXE"


def test_marooned_micros_gameboy_sm83_bbc_c64_riscos_zx_msx_nextstep_os2_irix64(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_marooned_micros_and_workstations()
    assert rep["all_passed"] is True, rep

    # Cross-era conversions including Game Boy SM83 -> Android 16 & WASM, ARM64 -> BBC/C64/Game Boy/NeXTSTEP
    r_gb_to_a16 = convert_driver("gameboy_sm83_izek_rom", target="android_gki_arm64", out_dir=tmp_path / "gb_a16", android_version="16")
    assert r_gb_to_a16.valid and r_gb_to_a16.wx_clean and r_gb_to_a16.source_arch == "sm83"
    r_gb_to_wasm = convert_driver("gameboy_sm83_izek_rom", target="wasm32_sandbox", out_dir=tmp_path / "gb_wasm")
    assert r_gb_to_wasm.valid and r_gb_to_wasm.source_format == "GB_ROM"
    r_arm_to_bbc = convert_driver("modern_arm64_unix_ne2000", target="bbc_micro_6502", out_dir=tmp_path / "arm_bbc")
    assert r_arm_to_bbc.valid and r_arm_to_bbc.audit_details.get("native_6502_recompiled") is True
    r_arm_to_c64 = convert_driver("modern_arm64_unix_ne2000", target="c64_6502_cart", out_dir=tmp_path / "arm_c64")
    assert r_arm_to_c64.valid and r_arm_to_c64.audit_details.get("native_6502_recompiled") is True
    r_arm_to_next = convert_driver("modern_arm64_unix_ne2000", target="nextstep_m68k_driver", out_dir=tmp_path / "arm_next")
    assert r_arm_to_next.valid and r_arm_to_next.audit_details.get("native_68k_recompiled") is True
    r_os2_to_irix64 = convert_driver("os2_1x_16bit_ne_sys", target="sgi_irix64_mips", out_dir=tmp_path / "os2_irix64")
    assert r_os2_to_irix64.valid and r_os2_to_irix64.wx_clean


def test_audio_vst2_vst3_au_clap_live_arm64_dsp_and_mutations(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_audio_vst_bilateral()
    assert rep["all_passed"] is True, rep

    r_vst = convert_driver("vst2_win32_x86_dsp_dll", target="vst3_macos_arm64", out_dir=tmp_path / "win32_vst3")
    assert r_vst.valid and r_vst.wx_clean and r_vst.target_family == "audio"
    r_clap = convert_driver("vst2_macos_x64_dsp", target="clap_macos_arm64", out_dir=tmp_path / "x64_clap")
    assert r_clap.valid and r_clap.wx_clean


def test_industrial_rtos_qnx_vxworks_wince_netware_openvms_hpux_palm_symbian_mcu(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_industrial_and_embedded()
    assert rep["all_passed"] is True, rep

    for src, tgt in [
        ("qnx_neutrino_x64_drv", "vxworks_dkm_ppc_be"),
        ("vxworks_arm64_dkm", "qnx_neutrino_arm64"),
        ("wince_arm32_stream_dll", "win_arm64"),
        ("netware_nlm_i386_drv", "hpux_ia64_elf"),
        ("palmos_68k_prc_lib", "symbian_arm_e32"),
        ("symbian_arm_e32_ldd", "embedded_arm_cortex_m"),
        ("cortex_m4_bare_elf", "embedded_riscv32_bare"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean, (src, tgt, rec.errors)


def test_obscure_isas_parisc_sh4_m6809_certifiers_and_native_recomp(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_obscure_isas_a()
    assert rep["all_passed"] is True, rep

    for src, tgt, exp_arch in [
        ("hpux_parisc_som_drv", "win_arm64", "parisc"),
        ("superh_sh4_ecu_elf", "android_gki_arm64", "sh4"),
        ("os9_6809_lab_mod", "wasm32_sandbox", "m6809"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_arch == exp_arch, (src, tgt, rec.errors)

    for tgt, key in [
        ("hpux_parisc_som", "native_parisc_recompiled"),
        ("superh_sh4_elf", "native_sh4_recompiled"),
        ("os9_6809_mod", "native_m6809_recompiled"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"arm_to_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)


def test_dsp_and_avionics_isas_mcs51_tms320_mil1750a_and_native_recomp(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_dsp_and_avionics_isas()
    assert rep["all_passed"] is True, rep

    for src, tgt, exp_arch in [
        ("mcs51_8051_gpib_rom", "linux_arm64", "mcs51"),
        ("tms320_ultrasound_coff", "macos_arm64", "tms320"),
        ("mil1750a_1553b_avionics", "wasm32_sandbox", "mil1750a"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_arch == exp_arch, (src, tgt, rec.errors)

    for tgt, key in [
        ("mcs51_8051_rom", "native_mcs51_recompiled"),
        ("tms320_dsp_coff", "native_tms320_recompiled"),
        ("mil1750a_avionics", "native_mil1750a_recompiled"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"arm_to_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)


def test_rtos_instruments_defense_sar_and_bigiron_16_targets_7_harnesses(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_rtos_instruments_and_bigiron()
    assert rep["all_passed"] is True, rep
    assert rep["targets_passed"] == 16 and rep["samples_passed"] == 6
    assert rep["native_recomp_live_passed"] == 3
    assert rep["harnesses_passed"] == 7 and rep["mutation_controls_passed"] == 4

    for src, tgt in [
        ("os9_68k_lab_mod", "rtems_sparc_leon"),
        ("rtems_sparc_leon_drv", "lynxos_178_x64"),
        ("lynxos_178_arinc653_x64", "integrity_178_arm64"),
        ("dec_rt11_pdp11_nmr_sav", "freertos_cortex_m"),
        ("nonstop_guardian_mips_drv", "ibm_zos_goff"),
        ("ibm_zos_goff_s390x_drv", "dsp56300_tetra_p25"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean, (src, tgt, rec.errors)

    for tgt, key in [
        ("os9_68k_mod", "native_68k_recompiled"),
        ("dec_rt11_sav", "native_pdp11_recompiled"),
        ("dec_rsx11_tsk", "native_pdp11_recompiled"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"arm_to_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)

    # Confirm formats.load_driver_bytes auto-sniffs SUNOS4_AOUT & DEC_RSX11_TSK outputs cleanly
    r_sun4 = convert_driver("lynxos_178_arinc653_x64", target="sunos4_sparc_aout", out_dir=tmp_path / "lynx_to_sunos4")
    assert r_sun4.valid and r_sun4.wx_clean
    d_sun4 = load_driver_bytes(Path(r_sun4.output_path).read_bytes(), name="sunos4_rt.aout")
    assert d_sun4.fmt == "SUNOS4_AOUT" and d_sun4.arch == "sparc"


def test_bluetooth_hardening_patch_roms_host_drivers_and_7_security_harnesses(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_bluetooth_hardening()
    assert rep["all_passed"] is True, rep
    c = rep["counts"]
    assert c["samples_passed"] == 3 and c["targets_valid"] == 6 and c["cross_isa_valid"] == 4
    assert c["harnesses_passed"] == 7 and c["mutations_rejected"] == 5

    # One-click converter across all 3 Bluetooth firmware formats & host targets
    for src, tgt, exp_fmt in [
        ("bcm_hcd_patchram_sample", "bt_linux_hci_ko", "BCM_HCD"),
        ("intel_bt_sfi_sample", "bt_win_bthport_sys", "INTEL_BT_SFI"),
        ("nrf52_ble_ll_sample", "bt_hci_firewall_wasm", "NRF52_BLE_FW"),
        ("unix_v7_pdp11_aout", "bt_bcm_hcd_patch", "PDP11_AOUT"),
        ("bcm_hcd_patchram_sample", "bt_intel_sfi_patch", "BCM_HCD"),
        ("intel_bt_sfi_sample", "bt_nrf52_ble_fw", "INTEL_BT_SFI"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_format == exp_fmt, (src, tgt, rec.errors)


def test_pass21_patchram_ota_hook_bus_interposers_and_ios_ipados_rescue(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_ios_ipados_and_interposers()
    assert rep["all_passed"] is True, rep
    c = rep["counts"]
    assert c["samples_passed"] == 2 and c["targets_valid"] == 5 and c["cross_isa_valid"] == 3
    assert c["harnesses_passed"] == 7 and c["mutations_rejected"] == 4
    assert rep["harnesses"]["patchram_ota_rom_hook_live"]["passed"] is True

    # One-click converter across 32-bit iOS ARMv7 rescue, iPadOS .dext, iOS AUv3, NetExt, BLE XCFramework & Printer WASM
    for src, tgt, exp_fmt in [
        ("ios_armv7_legacy_app_sample", "ipados_dext_arm64", "IOS_ARMV7_MACHO"),
        ("vst2_win32_x86_dsp_dll", "ios_auv3_arm64", "PE32"),
        ("brcmfmac_wifi_fw_sample", "ios_netext_firewall_arm64", "ELF32"),
        ("nrf52_ble_ll_sample", "ios_ble_companion_xcfw", "NRF52_BLE_FW"),
        ("ios_armv7_legacy_app_sample", "printer_ps_raster_wasm", "IOS_ARMV7_MACHO"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_format == exp_fmt, (src, tgt, rec.errors)


def test_pass22_wireless_mcu_isas_and_5_radio_harnesses(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_wireless_mcu_isas()
    assert rep["all_passed"] is True, rep

    # Cross-ISA lifting of all 3 wireless MCU ISAs (#28-#30) + live Node.js WASM sandbox + native ARM64 recompilation targets
    from janus_aot.universal_converter import lift_any_driver, load_builtin_driver
    from janus_aot.wasm_and_packaging import run_live_driver_sandbox

    for src, tgt, exp_fmt, exp_arch in [
        ("esp32_xtensa_sample", "macos_arm64", "ESP32_BIN", "xtensa"),
        ("avr_atmega_sample", "wasm32_sandbox", "AVR_FW_BIN", "avr"),
        ("pic18_mcu_sample", "linux_arm64", "PIC18_FW_BIN", "pic18"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_format == exp_fmt and rec.source_arch == exp_arch, (src, tgt, rec.errors)
        sb = run_live_driver_sandbox(lift_any_driver(load_builtin_driver(src), strict=True), out_dir=tmp_path / f"sb_{src}")
        assert sb["passed"] is True and sb["tx_len"] == 60 and sb["fault_count"] == 0, (src, sb)

    for tgt, key, exp_fmt in [
        ("esp32_xtensa_bin", "native_xtensa_recompiled", "ESP32_BIN"),
        ("avr_mcu_fw", "native_avr_recompiled", "AVR_FW_BIN"),
        ("pic18_mcu_fw", "native_pic18_recompiled", "PIC18_FW_BIN"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"arm_to_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)
        re_drv = load_driver_bytes(Path(rec.output_path).read_bytes(), name=f"rt_{tgt}")
        assert re_drv.fmt == exp_fmt


def test_pass23_infra_medical_tricore_msp430_plc_uefi_openbmc_and_5_harnesses(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = verify_infra_medical_and_preboot()
    assert rep["all_passed"] is True, rep

    # Cross-ISA lifting of TriCore (#31), MSP430 (#32), and IEC 61131-3 PLC IL + all 6 targets
    for src, tgt, exp_fmt in [
        ("tricore_ecu_sample", "win_arm64", "TRICORE_ELF"),
        ("msp430_infusion_pump_sample", "solaris_sparc64", "MSP430_ELF"),
        ("plc_iec61131_safety_sample", "plc_iec61131_wasm", "PLC_IEC61131"),
        ("tricore_ecu_sample", "uefi_dxe_option_rom", "TRICORE_ELF"),
        ("msp430_infusion_pump_sample", "openbmc_ast_fit", "MSP430_ELF"),
        ("esp32_xtensa_sample", "peripheral_twain_uvc_bridge", "ESP32_BIN"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"{src}_to_{tgt}")
        assert rec.valid and rec.wx_clean and rec.source_format == exp_fmt, (src, tgt, rec.errors)

    # Confirm formats.load_driver_bytes auto-sniffs generated TRICORE_ELF, MSP430_ELF, OPENBMC_FIT & UEFI PE32+
    for tgt, exp_fmt, key in [
        ("tricore_ecu_elf", "TRICORE_ELF", "native_tricore_recompiled"),
        ("msp430_pump_elf", "MSP430_ELF", "native_msp430_recompiled"),
    ]:
        rec = convert_driver("modern_arm64_unix_ne2000", target=tgt, out_dir=tmp_path / f"arm_to_{tgt}")
        assert rec.valid and rec.audit_details.get(key) is True, (tgt, rec.audit_details)
        re_drv = load_driver_bytes(Path(rec.output_path).read_bytes(), name=f"rt_{tgt}")
        assert re_drv.fmt == exp_fmt

    r_fit = convert_driver("msp430_infusion_pump_sample", target="openbmc_ast_fit", out_dir=tmp_path / "rt_fit")
    assert r_fit.valid and load_driver_bytes(Path(r_fit.output_path).read_bytes(), name="rt.itb").fmt == "OPENBMC_FIT"

    # Confirm both new CPU ISAs (#31 TriCore, #32 MSP430) execute live in Node.js WebAssembly sandbox
    from janus_aot.universal_converter import lift_any_driver, load_builtin_driver
    from janus_aot.wasm_and_packaging import run_live_driver_sandbox

    for src in ("tricore_ecu_sample", "msp430_infusion_pump_sample"):
        sb = run_live_driver_sandbox(lift_any_driver(load_builtin_driver(src), strict=True), out_dir=tmp_path / f"sb_{src}")
        assert sb["passed"] is True and sb["tx_len"] == 60 and sb["fault_count"] == 0, (src, sb)


def test_pass24_universal_harden_and_raw_flash_auto_discovery(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    rep = run_universal_hardening_and_raw_flash_verification()
    assert rep["all_passed"] is True, rep
    assert rep["part_a_hardening"]["all_passed"] is True
    assert rep["part_b_raw_flash"]["all_passed"] is True

    # Auto-sniff Intel HEX & Motorola S-Record directly through formats.load_driver_bytes
    from janus_aot.lift_m68k import build_system7_68k_ne2000_drvr
    from janus_aot.lift_wireless_mcu_isas import build_sample_avr_fw, parse_avr_fw_bin

    avr_drv = parse_avr_fw_bin(build_sample_avr_fw())
    ihex_raw = encode_intel_hex(avr_drv.image_base, bytes(avr_drv.image), start_addr=avr_drv.entry_va)
    loaded_ihex = load_driver_bytes(ihex_raw, name="sample_avr.hex")
    assert loaded_ihex.fmt == "INTEL_HEX" and loaded_ihex.arch == "avr"

    m68k_drv = load_driver_bytes(build_system7_68k_ne2000_drvr(), name="sys7.drvr")
    srec_raw = encode_motorola_srec(m68k_drv.image_base, bytes(m68k_drv.image), start_addr=m68k_drv.entry_va, header="JANUS68K")
    loaded_srec = load_driver_bytes(srec_raw, name="sample_68k.srec")
    assert loaded_srec.fmt == "MOTOROLA_SREC" and loaded_srec.arch == "m68k"

    # Universal --harden across diverse ISAs (incl. Pass 22 Xtensa, Pass 23 TriCore/MSP430, and bus/param edge cases s390x/sparc/sparc64/z80/x86_16)
    for src, tgt in [
        ("macosx_i386_kext_ne2000", "macos_arm64"),
        ("modern_arm64_unix_ne2000", "wasm32_sandbox"),
        ("apple2_6502_ne2000", "linux_arm64"),
        ("esp32_xtensa_sample", "macos_arm64"),
        ("tricore_ecu_sample", "win_arm64"),
        ("msp430_infusion_pump_sample", "wasm32_sandbox"),
        ("ibm_s390x_zarch_ne2000", "wasm32_sandbox"),
        ("solaris_sparc_ne2000", "wasm32_sandbox"),
        ("solaris_sparc64_ne2000", "wasm32_sandbox"),
        ("cpm80_z80_ne2000", "wasm32_sandbox"),
        ("ibm5150_8088_dos_sys", "wasm32_sandbox"),
    ]:
        rec = convert_driver(src, target=tgt, out_dir=tmp_path / f"harden_{src}_{tgt}", harden=True)
        assert rec.valid and rec.wx_clean and rec.hardened is True, (src, tgt, rec.errors)
        assert rec.hardening_cfi_targets >= 1
        assert "stack_canary" in rec.hardening_guards and "cfi_allowlist" in rec.hardening_guards
        lifted_c = Path(rec.lifted_c_path).read_text()
        assert lifted_c.count("janus_harden_cfi_valid(") >= 2, (src, "CFI guard not called in dispatcher")

    # CLI inspect-raw-flash & convert --harden
    from janus_aot.cli import main as cli_main

    hex_path = tmp_path / "cli_avr.hex"
    hex_path.write_bytes(ihex_raw)
    assert cli_main(["inspect-raw-flash", str(hex_path)]) == 0
    assert cli_main(["convert", str(hex_path), "--to", "wasm32_sandbox", "--out-dir", str(tmp_path / "cli_out"), "--harden"]) == 0

    # Web UI /api/convert with harden=true
    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_harden", quiet=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/convert",
            data=json.dumps({"builtin": "msp430_infusion_pump_sample", "target": "macos_arm64", "harden": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            conv = json.loads(resp.read().decode("utf-8"))
            assert conv["valid"] is True and conv["wx_clean"] is True and conv["hardened"] is True
            assert conv["hardening_cfi_targets"] >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_pass25_wild_binary_13isa_llvm23_and_qemu_firmware(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.wild_binary_stress_and_gap_closure import verify_wild_binary_stress

    rep = verify_wild_binary_stress()
    assert rep["all_passed"] is True, rep
    p1 = rep["part1_llvm23_wild_corpus"]
    assert p1["passed"] is True
    assert p1["isas_passed"] == 13 and p1["isa_count"] == 13
    assert p1["all_mutations_passed"] is True and len(p1["mutation_controls"]) >= 4
    p2 = rep["part2_wild_qemu_firmware_audit"]
    assert p2["passed"] is True


def test_pass26_live_edk2_uefi_dual_isa_and_6os_install_packages(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.stock_kernel_and_vm_validation import verify_stock_kernel_and_vm_validation

    rep = verify_stock_kernel_and_vm_validation()
    assert rep["all_passed"] is True, rep
    edk2 = rep["live_edk2_uefi"]
    assert edk2["all_passed"] is True
    assert edk2["edk2_live_boots"]["x86_64"]["passed"] is True
    assert edk2["edk2_live_boots"]["arm64"]["passed"] is True
    assert edk2["live_mutation_control"]["passed"] is True
    assert rep["os_install_packages"]["all_passed"] is True


def test_pass27_56_parser_security_fuzzer_and_5_live_host_proxies(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.parser_fuzzer_and_host_proxies import verify_parser_fuzzer_and_host_proxies

    rep = verify_parser_fuzzer_and_host_proxies()
    assert rep["all_passed"] is True, rep
    pf = rep["part1_parser_fuzzer"]
    assert pf["seed_formats_covered"] == 56
    assert pf["raw_parsers_clean"] is True, pf.get("raw_crashes")
    assert pf["raw_non_value_error_count"] == 0
    assert pf["oom_count"] == 0
    assert pf["safe_wrapper_normalized_all"] is True
    px = rep["part2_host_interposer_proxies"]
    assert px["passed"] is True
    assert len(px["protocols"]) == 5 and all(v["passed"] for v in px["protocols"].values())
    assert px["total_upstream_exploit_bytes_leaked"] == 0
    assert px["mutation_control_catches_fail_open"] is True


def test_pass28_standalone_packaging_raw_flash_ui_and_harden_diff(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    import tomllib

    pkg_dir = Path(__file__).resolve().parent.parent
    pyproject = pkg_dir / "pyproject.toml"
    rel_notes = pkg_dir / "RELEASE_NOTES.md"
    assert pyproject.is_file() and rel_notes.is_file()
    meta = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert meta["project"]["name"] == "janus-aot"
    assert meta["project"]["scripts"]["janus-aot"] == "janus_aot.cli:main"

    # Web UI /api/inspect_raw_flash + /api/convert --harden Guard Diff preview
    from janus_aot.lift_wireless_mcu_isas import build_sample_avr_fw, parse_avr_fw_bin

    avr_drv = parse_avr_fw_bin(build_sample_avr_fw())
    ihex_raw = encode_intel_hex(avr_drv.image_base, bytes(avr_drv.image), start_addr=avr_drv.entry_va)

    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_p28", quiet=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. HTML includes Raw-Flash Auto-Discover button & --harden Guard Diff panel with zero em/en dashes
        with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            assert "raw-flash-btn" in html and "harden-diff-details" in html
            assert "\u2014" not in html and "\u2013" not in html

        # 2. POST /api/inspect_raw_flash detects AVR Intel HEX cleanly
        req_rf = urllib.request.Request(
            f"{base}/api/inspect_raw_flash",
            data=json.dumps({
                "filename": "avr_sample.hex",
                "data_b64": base64.b64encode(ihex_raw).decode("ascii"),
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_rf, timeout=15) as resp:
            rf = json.loads(resp.read().decode("utf-8"))
            assert rf["container"] == "INTEL_HEX" and rf["detected_arch"] == "avr" and rf["confidence"] >= 0.5

        # 3. POST /api/convert with harden=true returns non-empty unified --harden Guard Diff preview
        req_hd = urllib.request.Request(
            f"{base}/api/convert",
            data=json.dumps({
                "builtin": "unix_v7_pdp11_aout",
                "target": "wasm32_sandbox",
                "harden": True,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_hd, timeout=60) as resp:
            hd = json.loads(resp.read().decode("utf-8"))
            assert hd["valid"] is True and hd["hardened"] is True
            diff_txt = hd.get("hardening_diff_preview", "")
            assert "+++ hardened_lifted.c (--harden)" in diff_txt
            assert "janus_harden_cfi_valid(" in diff_txt

        # 4. Live CLI `proxy --stdio` NDJSON check (benign allowed + exploit blocked)
        import os as _os
        import subprocess as _sp
        import sys as _sys

        env = dict(_os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(pkg_dir.parent)
        ndjson_in = (
            json.dumps({"payload_hex": b"%!PS-Adobe-3.0\nshowpage\n".hex()}) + "\n"
            + json.dumps({"payload_hex": b"%!PS-Adobe-3.0\n(/etc/passwd) deletefile\n".hex()}) + "\n"
        )
        pr = _sp.run(
            [_sys.executable, "-B", "-m", "janus_aot.cli", "proxy", "--protocol", "printer_ps_pcl", "--stdio"],
            input=ndjson_in,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        out_lines = [json.loads(ln) for ln in pr.stdout.splitlines() if ln.strip()]
        assert len(out_lines) == 2
        assert out_lines[0]["allowed"] is True
        assert out_lines[1]["allowed"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_pass29_fp_simd_callgraph_and_wild_firmware(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.fp_simd_and_callgraph_depth import verify_pass29_depth

    rep = verify_pass29_depth()
    assert rep["passed"] is True, rep
    fp = rep["fp_simd_corpus"]
    assert fp["passed"] is True and fp["target_passed"] == 5 and fp["mutation_control_caught"] is True
    cg = rep["callgraph_jump_tables"]
    assert cg["passed"] is True and cg["target_passed"] == 3 and cg["mutation_control_caught"] is True
    fw = rep["wild_firmware_closure"]
    assert fw["passed"] is True and fw["exact_100_count"] == 6
    assert fw["s390_ccw_coverage_pct"] >= 99.95
    assert fw["hppa_firmware_coverage_pct"] >= 99.50


def test_pass30_stock_linux_ko_and_io_bridges(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.stock_linux_ko_and_io_bridges import verify_pass30_stock_linux_and_bridges

    rep = verify_pass30_stock_linux_and_bridges()
    assert rep["passed"] is True, rep
    lk = rep["stock_linux_ko_boot"]
    assert lk["passed"] is True and lk["mutation_control_caught"] is True
    assert lk["baseline_boot"]["markers"]["insmod_ok"] is True
    assert lk["baseline_boot"]["markers"]["pdp11_ok"] is True
    assert lk["baseline_boot"]["markers"]["apple2_ok"] is True
    assert lk["baseline_boot"]["markers"]["budget_trap_ok"] is True
    assert lk["baseline_boot"]["markers"]["rmmod_ok"] is True
    io = rep["io_bridges_and_deployment"]
    assert io["passed"] is True
    assert io["pty_serial_bridge"]["passed"] is True
    assert io["usbip_v1_interposer"]["passed"] is True
    assert io["pcap_exploit_capture"]["passed"] is True
    assert io["service_templates"]["passed"] is True


def test_pass31_packaging_web_ui_js_syntax_and_proxy_service(tmp_path: Path, monkeypatch):
    """Verify packaging metadata (full wheel+venv install in test_fast_smoke.py), Web UI JS syntax, /api/proxy_service, and CLI --pcap-out."""
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    import shutil as _sh
    import struct as _st
    import subprocess as _sp
    import sys as _sys

    pkg_dir = Path(__file__).resolve().parent.parent
    pyproject_txt = (pkg_dir / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.2.0"' in pyproject_txt
    assert 'license = "Apache-2.0"' in pyproject_txt

    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_p31", quiet=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            assert "Host Interposer" in html
            assert "\u2014" not in html and "\u2013" not in html
            if _sh.which("node"):
                s_idx = html.index("<script>") + len("<script>")
                e_idx = html.index("</script>", s_idx)
                js_file = tmp_path / "p31_ui.js"
                js_file.write_text(html[s_idx:e_idx], encoding="utf-8")
                chk = _sp.run(["node", "--check", str(js_file)], capture_output=True, text=True, timeout=10)
                assert chk.returncode == 0, chk.stderr

        req = urllib.request.Request(
            f"{base}/api/proxy_service",
            data=json.dumps({"protocol": "bt_hci", "os": "macos"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            svc = json.loads(resp.read().decode("utf-8"))
            assert svc["service_kind"] == "launchd"
            assert "org.janus-aot.proxy.bt-hci" in svc["content"]
    finally:
        srv.shutdown()
        srv.server_close()

    # Verify CLI proxy --proto --pcap-out in stdio mode writes valid Libpcap (0xA1B2C3D4) for blocked exploit
    pcap_out = tmp_path / "cli_blocked.pcap"
    import os as _os

    env = dict(_os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(pkg_dir.parent)
    ndjson_in = json.dumps({"payload_hex": b"%!PS-Adobe-3.0\n(/etc/passwd) deletefile\n".hex()}) + "\n"
    pr = _sp.run(
        [
            _sys.executable, "-B", "-m", "janus_aot.cli", "proxy",
            "--proto", "printer_ps_pcl", "--pcap-out", str(pcap_out), "--stdio",
        ],
        input=ndjson_in,
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=True,
    )
    res_line = json.loads(pr.stdout.strip())
    assert res_line["allowed"] is False
    assert pcap_out.is_file()
    pcap_raw = pcap_out.read_bytes()
    assert len(pcap_raw) > 80 and _st.unpack_from("<I", pcap_raw, 0)[0] == 0xA1B2C3D4


def test_pass32_benchmarks_technical_report_and_cli_wiring(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.benchmark_and_repro import verify_pass32_benchmarks_and_repro
    from janus_aot.cli import main as cli_main

    pkg_dir = Path(__file__).resolve().parent.parent
    tech_rep = pkg_dir / "TECHNICAL_REPORT.md"
    assert tech_rep.is_file()
    tr_txt = tech_rep.read_text(encoding="utf-8")
    assert "JANUS-AOT Technical Report (v1.2.0)" in tr_txt
    assert "\u2014" not in tr_txt and "\u2013" not in tr_txt

    rep = verify_pass32_benchmarks_and_repro()
    assert rep["passed"] is True and rep["markdown_ok"] is True

    unit_out = tmp_path / "scada.service"
    assert cli_main(["proxy-install", "--protocol", "scada_modbus", "--os", "linux", "--out", str(unit_out)]) == 0
    assert "NoNewPrivileges=yes" in unit_out.read_text(encoding="utf-8")
    assert cli_main(["benchmark", "--markdown"]) == 0


def test_pass33_userland_recompiler_macos_and_linux_arm64(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.userland_recompiler import verify_pass33_userland_recompiler

    rep = verify_pass33_userland_recompiler()
    assert rep["passed"] is True, rep
    mac = rep["macos_x64_to_arm64"]
    assert mac["passed"] is True and mac["hardened_passed"] is True and mac["mutation_control_caught"] is True
    assert mac["callback_count"] >= 20
    lin = rep["linux_x64_to_arm64"]
    assert lin["passed"] is True and lin["output_e_machine"] == 183 and lin["hardened"] is True
    assert lin["mutation_control_caught"] is True


def test_pass34_userland_cpp_avx2_x87_tls_and_sharded_codec(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.userland_scale_and_depth import verify_pass34_userland_scale_and_depth

    rep = verify_pass34_userland_scale_and_depth()
    assert rep["passed"] is True, rep
    cpp = rep["cpp_avx2_x87_tls"]
    assert cpp["passed"] is True and cpp["plain_passed"] is True and cpp["hardened_passed"] is True
    assert cpp["mutation_control_caught"] is True
    assert cpp["has_avx2_insns"] is True and cpp["has_x87_insns"] is True
    assert cpp["has_tls_guard"] is True and cpp["has_cpp_new_delete"] is True
    cod = rep["codec_sharded_parallel"]
    assert cod["passed"] is True and cod["monolithic_passed"] is True and cod["sharded_passed"] is True
    assert cod["hardened_passed"] is True and cod["hardened_sharded_passed"] is True
    assert cod["mutation_control_caught"] is True and cod["shard_count"] >= 3


def test_pass35_fallback_interpreter_and_userland_benchmarks(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.fallback_interp_and_userland_bench import verify_pass35_fallback_and_benchmarks

    rep = verify_pass35_fallback_and_benchmarks()
    assert rep["passed"] is True, rep
    fb = rep["fallback_interpreter"]
    assert fb["passed"] is True and fb["strict_mode_failed_closed"] is True
    assert fb["fallback_dynamic_stub_passed"] is True and fb["sharded_fallback_passed"] is True
    assert fb["harden_fallback_conflict_rejected"] is True and fb["budget_tripwire_caught"] is True
    bm = rep["userland_throughput_benchmark"]
    assert bm["passed"] is True and bm["bit_exact"] is True and bm["shard_count"] >= 3


def test_pass36_wild_macos_userland_rescue(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.wild_userland_rescue import verify_pass36_wild_macos_userland_rescue

    rep = verify_pass36_wild_macos_userland_rescue()
    assert rep["passed"] is True, rep
    assert rep["utilities_passed"] == 6 and rep["utilities_total"] == 6
    assert rep["cksum_input_mutation_caught"] is True


def test_pass37_web_ui_userland_recompiler_endpoint(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    import shutil as _sh
    import subprocess as _sp

    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_p37", quiet=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. HTML includes Userland App Recompiler panel, zero dashes, and valid inline JS syntax
        with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            assert "Userland App Recompiler" in html and "userland-run-btn" in html
            assert "\u2014" not in html and "\u2013" not in html
            if _sh.which("node"):
                s_idx = html.index("<script>") + len("<script>")
                e_idx = html.index("</script>", s_idx)
                js_file = tmp_path / "p37_ui.js"
                js_file.write_text(html[s_idx:e_idx], encoding="utf-8")
                chk = _sp.run(["node", "--check", str(js_file)], capture_output=True, text=True, timeout=10)
                assert chk.returncode == 0, chk.stderr

        # 2. Live POST /api/recomp_userland with wild /usr/bin/rev + --harden -> verified ARM64 + download
        req_rev = urllib.request.Request(
            f"{base}/api/recomp_userland",
            data=json.dumps({
                "demo": "wild_rev",
                "target_os": "macos_arm64",
                "harden": True,
                "sharded": False,
                "fallback_interp": False,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_rev, timeout=60) as resp:
            r_rev = json.loads(resp.read().decode("utf-8"))
            assert r_rev["passed"] is True and r_rev["hardened"] is True
            assert r_rev["live_run_rc"] == 0
            assert r_rev["live_run_stdout"] == "eucseR 46MRA dnalresU TOA-SUNAJ"
            assert r_rev["download_url"].startswith("/api/download/")
            dl_url = r_rev["download_url"]
        with urllib.request.urlopen(f"{base}{dl_url}", timeout=10) as resp:
            blob = resp.read()
            assert len(blob) == r_rev["output_size"] and blob[:4] == b"\xcf\xfa\xed\xfe"

        # 3. Live POST /api/recomp_userland with Windows PE32+ demo -> win_arm64 W^X-clean .exe
        req_win = urllib.request.Request(
            f"{base}/api/recomp_userland",
            data=json.dumps({
                "demo": "demo_win64_pe",
                "target_os": "win_arm64",
                "harden": True,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_win, timeout=60) as resp:
            r_win = json.loads(resp.read().decode("utf-8"))
            assert r_win["passed"] is True and r_win["pe_audit"]["machine"] == "0xaa64"
            assert r_win["pe_audit"]["wx_clean"] is True

        # 4. Fail-closed conflict check: harden=True + fallback_interp=True MUST return HTTP 400
        req_conflict = urllib.request.Request(
            f"{base}/api/recomp_userland",
            data=json.dumps({
                "demo": "wild_rev",
                "target_os": "macos_arm64",
                "harden": True,
                "fallback_interp": True,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_cf:
            urllib.request.urlopen(req_conflict, timeout=15)
        assert exc_cf.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


def test_pass38_windows_pe_userland_recompiler(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.cli import main as cli_main
    from janus_aot.win_userland_recompiler import (
        build_demo_win64_pe_bytes,
        verify_pass38_windows_pe_userland,
    )

    rep = verify_pass38_windows_pe_userland()
    assert rep["passed"] is True, rep
    w64 = rep["win64_pe32plus"]
    assert w64["passed"] is True and w64["plain_passed"] is True and w64["hardened_passed"] is True
    assert w64["mutation_control_caught"] is True and w64["win_arm64_pe_valid"] is True
    assert w64["pe_rwx_mutation_caught"] is True
    w32 = rep["win32_pe32_marshaled"]
    assert w32["passed"] is True and w32["plain_passed"] is True and w32["hardened_passed"] is True
    assert w32["mutation_control_caught"] is True and w32["win_arm64_pe_valid"] is True

    # CLI recomp-userland --to win_arm64 on real PE32+ .exe
    pe_in = tmp_path / "cli_win64.exe"
    pe_in.write_bytes(build_demo_win64_pe_bytes())
    assert cli_main(["recomp-userland", str(pe_in), "--to", "win_arm64", "--out-dir", str(tmp_path / "cli_w_out"), "--harden"]) == 0
    assert (tmp_path / "cli_w_out" / "cli_win64_win_arm64.exe").is_file()


def test_pass39_release_packaging_docker_and_ci(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.cli import main as cli_main
    from janus_aot.release_packager import verify_pass39_release_packaging

    rep = verify_pass39_release_packaging()
    assert rep["passed"] is True, rep
    assert rep["warning_free_build"] is True and rep["venv_install_verified"] is True
    assert rep["installed_version_matches"] is True and rep["version"] == "1.2.0"
    assert rep["dockerfile_valid"] is True and rep["ci_workflow_valid"] is True
    assert rep["oss_docs_present"] is True
    assert rep["sha256sums_verified"] is True and rep["sha256_tamper_control_caught"] is True

    # CLI package-release subcommand smoke
    dist_out = tmp_path / "cli_release"
    assert cli_main(["package-release", "--out-dir", str(dist_out), "--verify"]) == 0
    assert (dist_out / "SHA256SUMS.txt").is_file()
    assert (dist_out / "release_manifest.json").is_file()


def test_pass40_multithreaded_pthreads_and_atomics(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.userland_mt_and_atomics import verify_pass40_multithreaded_pthreads_and_atomics

    rep = verify_pass40_multithreaded_pthreads_and_atomics()
    assert rep["passed"] is True, rep
    mac = rep["macos_mt"]
    assert mac["plain_passed"] is True and mac["hardened_passed"] is True and mac["hardened_sharded_passed"] is True
    assert mac["lock_acquire_sites"] >= 2
    assert mac["binary_mutation_caught"] is True and mac["nolock_race_mutation_caught"] is True
    lin = rep["linux_arm64_mt"]
    assert lin["passed"] is True and lin["output_e_machine"] == 183


def test_pass41_shared_library_rescue_dylib_dll_so(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    import subprocess as _sp
    from janus_aot.cli import main as cli_main
    from janus_aot.userland_lib_and_linux_rescue import (
        MACOS_DYLIB_C,
        verify_pass41_shared_libs_and_linux_rescue,
    )
    from janus_aot.wild_binary_stress_and_gap_closure import _find_host_arm64_clang

    rep = verify_pass41_shared_libs_and_linux_rescue()
    assert rep["passed"] is True, rep
    assert rep["macos_x64_dylib_to_arm64_ctypes"]["passed"] is True
    assert rep["win64_dll_to_macos_arm64_ctypes"]["passed"] is True
    assert rep["linux_x64_so_to_linux_arm64_dlopen"]["passed"] is True
    assert rep["linux_x64_so_to_linux_arm64_dlopen"]["output_e_machine"] == 183

    # CLI recomp-lib smoke on a compiled x86_64 .dylib
    cc = _find_host_arm64_clang()
    src_c = tmp_path / "cli_lib.c"
    src_c.write_text(MACOS_DYLIB_C, encoding="utf-8")
    x64_dl = tmp_path / "libcli_x64.dylib"
    _sp.run([cc, "-arch", "x86_64", "-dynamiclib", "-O2", str(src_c), "-o", str(x64_dl)], check=True, timeout=60)
    out_d = tmp_path / "cli_lib_out"
    assert cli_main(["recomp-lib", str(x64_dl), "--to", "macos_arm64", "--out-dir", str(out_d), "--harden"]) == 0
    assert (out_d / "liblibcli_x64_arm64.dylib").is_file()


def test_pass42_binary_triage_web_ui_and_oss_hygiene(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    import shutil as _sh
    import subprocess as _sp
    from janus_aot.binary_triage import verify_pass42_binary_triage_and_oss_hygiene
    from janus_aot.cli import main as cli_main

    rep = verify_pass42_binary_triage_and_oss_hygiene()
    assert rep["passed"] is True, rep
    assert rep["missing_thunk_mutation_caught"] is True
    assert rep["packed_entropy_mutation_caught"] is True
    assert all(v["valid"] for v in rep["oss_hygiene_files"].values())

    # CLI triage smoke on wild /usr/bin/rev
    assert cli_main(["triage", "/usr/bin/rev"]) == 0

    # Web UI POST /api/triage + node --check JS syntax
    srv = create_converter_server(host="127.0.0.1", port=0, work_dir=tmp_path / "ui_p42", quiet=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            assert "userland-triage-btn" in html and "userland-triage-area" in html
            assert "\u2014" not in html and "\u2013" not in html
            if _sh.which("node"):
                s_idx = html.index("<script>") + len("<script>")
                e_idx = html.index("</script>", s_idx)
                js_file = tmp_path / "p42_ui.js"
                js_file.write_text(html[s_idx:e_idx], encoding="utf-8")
                chk = _sp.run(["node", "--check", str(js_file)], capture_output=True, text=True, timeout=10)
                assert chk.returncode == 0, chk.stderr

        req_tr = urllib.request.Request(
            f"{base}/api/triage",
            data=json.dumps({"demo": "wild_rev"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_tr, timeout=15) as resp:
            tr = json.loads(resp.read().decode("utf-8"))
            assert tr["verdict"] == "READY" and tr["coverage_pct"] == 100.0 and tr["imports_missing"] == []
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


def test_pass43_heavyweight_wild_macos_utilities(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.heavyweight_wild_rescue import verify_pass43_heavyweight_wild_rescue

    rep = verify_pass43_heavyweight_wild_rescue()
    assert rep["passed"] is True, rep
    assert rep["utilities_passed"] == 9 and rep["utilities_total"] == 9
    assert rep["total_lifted_insns"] >= 25000
    assert rep["bc_mutation_caught"] is True and rep["sed_mutation_caught"] is True


def test_pass44_docker_live_build_and_standalone_export(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.cli import main as cli_main
    from janus_aot.release_packager import verify_pass44_docker_and_standalone_release

    rep = verify_pass44_docker_and_standalone_release()
    assert rep["passed"] is True, rep
    assert rep["standalone_export"]["passed"] is True
    assert rep["release_bundle"]["passed"] is True and rep["release_bundle"]["version"] == "1.2.0"
    dk = rep["docker_live_verification"]
    assert dk["built"] is True and dk["cli_catalog_ok"] is True and dk["wasm_test_run_ok"] is True

    # CLI export-standalone smoke
    exp_out = tmp_path / "standalone_cli_out"
    assert cli_main(["export-standalone", "--out-dir", str(exp_out)]) == 0
    assert (exp_out / "Dockerfile").is_file()
    assert (exp_out / ".github" / "workflows" / "janus-aot.yml").is_file()
    assert (exp_out / "LICENSE").is_file()


def test_pass45_wild_compression_and_chained_dlopen(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.wild_compression_and_chained_dlopen import verify_pass45_wild_compression_and_chained_dlopen

    rep = verify_pass45_wild_compression_and_chained_dlopen()
    assert rep["passed"] is True, rep
    assert rep["wild_passed"] == 7 and rep["wild_total"] == 7
    assert rep["bzip2_tamper_caught"] is True
    assert rep["grep_mutation_caught"] is True
    ch = rep["chained_dlopen_plugin"]
    assert ch["passed"] is True and ch["host_hardened"] is True and ch["plugin_hardened"] is True
    assert ch["plugin_mutation_caught"] is True


def test_pass46_wild_linux_and_signals_setjmp_rescue(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.wild_linux_elf_and_signals_rescue import verify_pass46_wild_linux_and_signals_setjmp_rescue

    rep = verify_pass46_wild_linux_and_signals_setjmp_rescue()
    assert rep["passed"] is True, rep
    assert rep["wild_linux_passed"] == 6 and rep["wild_linux_total"] == 6
    assert rep["wild_linux_bzip2_tamper_caught"] is True
    assert rep["wild_linux_xxd_mutation_caught"] is True
    sj = rep["sigjmp_and_signals"]
    assert sj["passed"] is True and sj["hardened"] is True and sj["mutation_caught"] is True
    assert "ACC=1157 USR1=2 USR2=10" in sj["stdout"]
    mac = rep["wild_macos_new"]
    assert mac["diff"]["passed"] is True and mac["diff"]["hardened"] is True and mac["diff"]["mutation_caught"] is True
    assert mac["gzip"]["passed"] is True and mac["gzip"]["hardened"] is True and mac["gzip"]["tamper_caught"] is True


def test_pass47_heavyweight_shared_libs_and_full_crt_win64(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.heavyweight_and_32bit_rescue import verify_pass47_heavyweight_and_win64_crt_rescue

    rep = verify_pass47_heavyweight_and_win64_crt_rescue()
    assert rep["passed"] is True, rep
    lua = rep["liblua54"]
    assert lua["passed"] is True and lua["hardened"] is True and lua["sharded"] is True
    assert lua["insns"] >= 35000 and lua["exports"] >= 150 and lua["output_elf_machine"] == 183
    assert lua["mutation_caught"] is True
    jq = rep["libjq"]
    assert jq["passed"] is True and jq["hardened"] is True and jq["sharded"] is True
    assert jq["insns"] >= 50000 and jq["exports"] >= 170 and jq["output_elf_machine"] == 183
    assert jq["mutation_caught"] is True
    w64 = rep["full_crt_win64_pe"]
    assert w64["passed"] is True and w64["hardened"] is True and w64["imports"] >= 30
    assert w64["mutation_caught"] is True and w64["win_arm64_wx_clean"] is True


def test_pass47b_wild_32bit_linux_and_full_crt_win32(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.heavyweight_and_32bit_rescue import verify_pass47b_wild_32bit_userland_rescue

    rep = verify_pass47b_wild_32bit_userland_rescue()
    assert rep["passed"] is True, rep
    assert rep["wild_linux_i386_passed"] == 5 and rep["wild_linux_i386_total"] == 5
    assert rep["wild_linux_i386_total_insns"] >= 35000
    assert rep["bzip2_tamper_caught"] is True and rep["xxd_mutation_caught"] is True
    w32 = rep["full_crt_win32_pe"]
    assert w32["passed"] is True and w32["hardened"] is True and w32["imports"] >= 30
    assert w32["mutation_caught"] is True


def test_pass48_libzstd_140k_and_sdl2_retro_demo(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.heavyweight_codec_and_sdl2_rescue import verify_pass48_libzstd_140k_and_sdl2

    rep = verify_pass48_libzstd_140k_and_sdl2()
    assert rep["passed"] is True, rep
    zstd = rep["libzstd_140k"]
    assert zstd["passed"] is True and zstd["hardened"] is True and zstd["sharded"] is True
    assert zstd["insns"] >= 140000 and zstd["exports"] >= 180 and zstd["version_number"] == 10600
    assert zstd["roundtrip_ok"] is True and zstd["level6_ok"] is True
    assert zstd["frame_tamper_caught"] is True and zstd["plaintext_mutation_caught"] is True
    sdl = rep["sdl2_retro_demo"]
    assert sdl["passed"] is True and sdl["hardened"] is True
    assert sdl["ppm_valid"] is True and sdl["mutation_caught"] is True


def test_pass49_libsqlite3_299k_libpng_and_doom(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.mega_scale_and_doom_rescue import verify_pass49_libsqlite3_libpng_and_doom

    rep = verify_pass49_libsqlite3_libpng_and_doom()
    assert rep["passed"] is True, rep
    sq = rep["libsqlite3_299k"]
    assert sq["passed"] is True and sq["hardened"] is True and sq["sharded"] is True
    assert sq["insns"] >= 290000 and sq["exports"] >= 330 and sq["version_number"] == 3048000
    assert sq["cte_sum_value"] == 710 and sq["mutation_caught"] is True and sq["syntax_error_caught"] is True
    png = rep["libpng16_30k"]
    assert png["passed"] is True and png["hardened"] is True and png["sharded"] is True
    assert png["insns"] >= 30000 and png["version_number"] == 10659
    assert png["roundtrip_ok"] is True and png["chunk_tamper_caught"] is True
    doom = rep["doomgeneric_65k"]
    assert doom["passed"] is True and doom["hardened"] is True and doom["sharded"] is True
    assert doom["insns"] >= 65000 and doom["ppm_bit_exact"] is True and doom["keystroke_mutation_caught"] is True


def test_pass50_second_reality_1993_and_mda_jx10_vst2(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.demoscene_and_vst2_synth_rescue import verify_pass50_second_reality_and_mda_jx10

    rep = verify_pass50_second_reality_and_mda_jx10()
    assert rep["passed"] is True, rep
    sr = rep["second_reality_1993"]
    assert sr["passed"] is True and sr["hardened"] is True and sr["sharded"] is True
    assert sr["insns"] >= 12000 and sr["scenes_bit_exact"] == 6 and sr["mutation_caught"] is True
    jx = rep["mda_jx10_vst2_1999"]
    assert jx["passed"] is True and jx["hardened"] is True
    assert jx["insns"] >= 3700 and jx["mono_bit_exact"] is True and jx["poly_rms_match"] is True and jx["mutation_caught"] is True


def test_pass51_farbrausch_ktg_and_v2_synth(monkeypatch):
    monkeypatch.setenv("JANUS_NO_ROSETTA", "1")
    from janus_aot.kkrieger_farbrausch_rescue import verify_pass51_farbrausch_ktg_and_v2

    rep = verify_pass51_farbrausch_ktg_and_v2()
    assert rep["passed"] is True, rep
    assert rep["hardened"] is True and rep["sharded"] is True
    assert rep["insns"] >= 13000
    assert rep["ktg_modes_bit_exact"] == 4 and rep["ktg_mutation_caught"] is True
    assert rep["v2_all_bit_exact"] is True and rep["v2_mutation_caught"] is True
