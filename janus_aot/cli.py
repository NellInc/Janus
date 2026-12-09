"""Command-line interface for JANUS-AOT (32 ISAs, 56 formats, 144 targets, Rosetta-free).

Usage:
  python3.14 -m janus_aot.cli inspect <driver_path_or_builtin>
  python3.14 -m janus_aot.cli inspect-raw-flash <flash_path> [--arch <hint_arch>] [--base <hex_base>]
  python3.14 -m janus_aot.cli lift <driver_path> --out <out.c> [--prefix <pfx>] [--harden]
  python3.14 -m janus_aot.cli convert <driver_path_or_builtin> --to <target> --out-dir <dir> [--framework auto] [--android-version <ver>] [--harden]
  python3.14 -m janus_aot.cli test-run <driver_path_or_builtin>
  python3.14 -m janus_aot.cli proxy --protocol bt_hci|dicom_hl7_medical|scada_modbus|usb_hid|printer_ps_pcl [--listen 127.0.0.1:8899 --upstream 127.0.0.1:9900 | --stdio]
  python3.14 -m janus_aot.cli verify-reversible [--which apple2|ibm5150|pdp11|cpm_z80|solaris|freebsd_oglinux|dec_gem|big_iron|native_68k_alpha|hw_ring0|wasm_pkg|android|android_all|vax|marooned_micros|audio_vst|industrial_embedded|obscure_isas|dsp_avionics|rtos_bigiron|bluetooth|ios_interposers|wireless_mcu|infra_medical|harden_raw_flash|wild_binary|stock_vm|fuzz_proxies|both|all]
  python3.14 -m janus_aot.cli ui [--host 127.0.0.1] [--port 8765] [--open]
  python3.14 -m janus_aot.cli build <driver_path> --out-dir <dir> [--arch x86_64|arm64|arm32|x86_32|macos_arm64|macos_x86_64|macos_universal|linux_x86_64|linux_arm64|both|all]
  python3.14 -m janus_aot.cli build-win-shim <driver_path> --framework ndis|scsiport|storport|videoprt --out-dir <dir> [--arch x86_64|arm64|arm32|x86_32|all]
  python3.14 -m janus_aot.cli build-macos-dext <driver_path> --framework network|scsi|video|pci --out-dir <dir> [--target macos_arm64|macos_x86_64|macos_universal]
  python3.14 -m janus_aot.cli build-macos-legacy <driver_path> --target macos_classic_68k|macos_classic_ppc_pef|macos_kext_ppc|macos_kext_i386|macos_kext_x86_64|macos_kext_arm64|macos_kext_universal --out-dir <dir>
  python3.14 -m janus_aot.cli build-linux-ko <driver_path> --framework network|scsi|video|pci|generic --out-dir <dir> [--arch linux_x86_64|linux_arm64|linux_x86_32|linux_arm32|linux_riscv64|linux_ppc_be|all]
  python3.14 -m janus_aot.cli build-win64 <ne2000_xp|ne2000_ia64|ne2000_arm64|aha154x_mips|aha154x_alpha|rtl8139|rtl8029|rtl8029_arm32|atapi|amsint|vga|vioscsi|vgapnp64|vgaia64> --out-dir <dir> [--profile nt52|nt10_hvci|both] [--arch x86_64|arm64|both] [--verify-rosetta]
  python3.14 -m janus_aot.cli certify [--arch x86_32|x86_64|arm64|arm32|x86_16|m68k|ppc_be|riscv64|mos6502|sparc|sparc64|pdp11|z80|mips_be|s390x|risc|ia64|all] [--states 16] [--rosetta-free]
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .builder import build_driver_target
from .certifier import (
    certify_6502_semantics,
    certify_all_19_isas,
    certify_arm32_semantics,
    certify_arm64_with_mutation_control,
    certify_ia64_semantics,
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
from .formats import load_driver
from .linux_shims import build_linux_ko_shim
from .macos_legacy_shims import build_macos_legacy_driver
from .macos_shims import build_macos_driverkit_dext
from .universal_converter import (
    SUPPORTED_TARGETS,
    convert_driver,
    inspect_driver_source,
    lift_any_driver,
    list_builtin_drivers,
    list_supported_targets,
)
from .win64_amsint import build_amsint_sys
from .win64_arm_cross import build_ne2000_arm64_x64_sys, build_rtl8029_arm32_arm64_sys
from .win64_atapi import build_atapi_x64_sys
from .win64_bridge import build_guest_x64_sys, verify_win64_bridge_under_rosetta
from .win64_ne2000_ia64 import build_ne2000_ia64_x64_sys
from .win64_rtl8029 import build_rtl8029_sys
from .win64_rtl8139 import build_rtl8139_sys
from .win64_vga import build_vga_sys
from .win64_vgaia64 import build_vgaia64_arm64_sys
from .win64_vgapnp64 import build_vgapnp64_arm64_sys
from .win64_vioscsi import build_vioscsi_sys
from .win_os_shims import build_win_os_shim_sys


def _lift_by_arch(driver, prefix: str | None, strict: bool):
    return lift_any_driver(driver, prefix=prefix, strict=strict)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="janus-aot", description="JANUS-AOT clean-room universal driver converter (32 ISAs, 56 formats, 144 targets, Rosetta-free)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect any of 56 JANUS-AOT binary format families")
    p_ins.add_argument("driver")

    p_irf = sub.add_parser("inspect-raw-flash", help="Auto-discover ISA, endianness, load address, and entry point from Intel HEX, Motorola S-Record, or headerless EPROM .bin")
    p_irf.add_argument("flash_path")
    p_irf.add_argument("--arch", dest="hint_arch", default=None, help="Optional ISA hint")
    p_irf.add_argument("--base", dest="hint_base", default=None, help="Optional load base address (e.g. 0x8000)")

    p_lift = sub.add_parser("lift", help="Lift driver (any of 32 CPU ISAs + PLC IL) to portable C")
    p_lift.add_argument("driver")
    p_lift.add_argument("--out", required=True)
    p_lift.add_argument("--prefix", default=None)
    p_lift.add_argument("--non-strict", action="store_true")
    p_lift.add_argument("--harden", action="store_true", help="Inject universal stack canaries, CFI allowlist, MMIO bounds, and loop-budget tripwire")

    p_conv = sub.add_parser("convert", help="One-click universal conversion from any source driver/builtin to any of 144 targets")
    p_conv.add_argument("source", help="Driver path or built-in key (see 'catalog')")
    p_conv.add_argument("--to", dest="target", choices=SUPPORTED_TARGETS, required=True)
    p_conv.add_argument("--framework", default="auto")
    p_conv.add_argument("--android-version", dest="android_version", default=None, help="Optional Android release version (1.0 through 16) for Android targets")
    p_conv.add_argument("--out-dir", required=True)
    p_conv.add_argument("--prefix", default=None)
    p_conv.add_argument("--non-strict", action="store_true")
    p_conv.add_argument("--harden", action="store_true", help="Apply universal --harden auto-hardening lifter pass (stack canaries, CFI, MMIO bounds, loop budget)")

    p_tr = sub.add_parser("test-run", help="Compile source driver to wasm32 and run live inside Node WebAssembly sandbox")
    p_tr.add_argument("source", help="Driver path or built-in key")
    p_tr.add_argument("--non-strict", action="store_true")

    p_cat = sub.add_parser("catalog", help="List all 144 supported targets and 94 built-in cross-era showcase drivers")

    p_vrev = sub.add_parser("verify-reversible", help="Run live bilateral, reversible, VAX, Game Boy/Micros, VST/Audio, Industrial/RTOS, Obscure Lab/DSP/Avionics/SAR/Big Iron, Bluetooth, PatchRAM/Interposers/iOS, Wireless MCU, Infra/Medical/Pre-Boot, Universal Harden/Raw-Flash, Wild-Binary, EDK2 UEFI/OS Packages, Parser Fuzz/Proxies, Android (1.0-16+), ring-0 QEMU, and WASM verification suites")
    p_vrev.add_argument(
        "--which",
        choices=("apple2", "ibm5150", "pdp11", "cpm_z80", "solaris", "freebsd_oglinux", "dec_gem", "big_iron", "native_68k_alpha", "hw_ring0", "wasm_pkg", "android", "android_all", "vax", "marooned_micros", "audio_vst", "industrial_embedded", "obscure_isas", "dsp_avionics", "rtos_bigiron", "bluetooth", "ios_interposers", "wireless_mcu", "infra_medical", "harden_raw_flash", "wild_binary", "stock_vm", "fuzz_proxies", "both", "all"),
        default="both",
    )

    p_prx = sub.add_parser("proxy", help="Run host-side security interposer proxy (TCP or stdio NDJSON) for legacy protocols")
    p_prx.add_argument("--protocol", choices=("bt_hci", "dicom_hl7_medical", "scada_modbus", "usb_hid", "printer_ps_pcl"), required=True)
    p_prx.add_argument("--listen", default="127.0.0.1:8899", help="Listen host:port for TCP proxy mode")
    p_prx.add_argument("--upstream", default="127.0.0.1:9900", help="Upstream legacy device host:port for TCP proxy mode")
    p_prx.add_argument("--audit-log", dest="audit_log", default=None, help="Optional JSONL security audit log path")
    p_prx.add_argument("--stdio", action="store_true", help="Run in NDJSON stdin/stdout filter mode")

    p_ui = sub.add_parser("ui", help="Launch local one-click Universal Driver Converter Web UI")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument("--open", action="store_true")

    p_bld = sub.add_parser("build", help="Lift and compile static PE32/PE32+ .sys, macOS Mach-O, or Linux .ko artifact")
    p_bld.add_argument("driver")
    p_bld.add_argument("--out-dir", required=True)
    p_bld.add_argument(
        "--arch",
        choices=(
            "x86_64", "arm64", "arm32", "x86_32",
            "macos_arm64", "macos_x86_64", "macos_universal",
            "linux_x86_64", "linux_arm64", "linux_x86_32", "linux_arm32", "linux_riscv64", "linux_ppc_be",
            "both", "all",
        ),
        default="both",
    )
    p_bld.add_argument("--prefix", default=None)
    p_bld.add_argument("--non-strict", action="store_true")

    p_wshim = sub.add_parser("build-win-shim", help="Build Windows OS framework shim .sys (NDIS/SCSIPORT/STORPORT/VIDEOPRT)")
    p_wshim.add_argument("driver")
    p_wshim.add_argument("--framework", choices=("ndis", "scsiport", "storport", "videoprt"), required=True)
    p_wshim.add_argument("--out-dir", required=True)
    p_wshim.add_argument("--arch", choices=("x86_64", "arm64", "arm32", "x86_32", "all"), default="x86_64")
    p_wshim.add_argument("--prefix", default=None)
    p_wshim.add_argument("--non-strict", action="store_true")

    p_dext = sub.add_parser("build-macos-dext", help="Build macOS DriverKit (.dext) C++20 shim bundle")
    p_dext.add_argument("driver")
    p_dext.add_argument("--framework", choices=("network", "scsi", "video", "pci"), required=True)
    p_dext.add_argument("--out-dir", required=True)
    p_dext.add_argument("--target", choices=("macos_arm64", "macos_x86_64", "macos_universal"), default="macos_universal")
    p_dext.add_argument("--prefix", default=None)
    p_dext.add_argument("--non-strict", action="store_true")

    p_mleg = sub.add_parser("build-macos-legacy", help="Build Classic Mac OS (System 7 68k DRVR, Mac OS 9 PEF) or Mac OS X/macOS KEXT")
    p_mleg.add_argument("driver")
    p_mleg.add_argument(
        "--target",
        choices=(
            "macos_classic_68k", "macos_classic_ppc_pef",
            "macos_kext_ppc", "macos_kext_i386", "macos_kext_x86_64", "macos_kext_arm64", "macos_kext_universal",
        ),
        required=True,
    )
    p_mleg.add_argument("--framework", choices=("network", "scsi", "video", "pci"), default="pci")
    p_mleg.add_argument("--out-dir", required=True)
    p_mleg.add_argument("--prefix", default=None)
    p_mleg.add_argument("--non-strict", action="store_true")

    p_lko = sub.add_parser("build-linux-ko", help="Build Linux ELF kernel module (.ko) across 6 ISAs")
    p_lko.add_argument("driver")
    p_lko.add_argument("--framework", choices=("network", "scsi", "video", "pci", "generic"), default="pci")
    p_lko.add_argument("--out-dir", required=True)
    p_lko.add_argument(
        "--arch",
        choices=("linux_x86_64", "linux_arm64", "linux_x86_32", "linux_arm32", "linux_riscv64", "linux_ppc_be", "all"),
        default="linux_x86_64",
    )
    p_lko.add_argument("--prefix", default=None)
    p_lko.add_argument("--non-strict", action="store_true")

    p_cert = sub.add_parser("certify", help="Run 19-ISA hardware-faithful differential & semantic instruction certifiers")
    p_cert.add_argument(
        "--arch",
        choices=("x86_32", "x86_64", "arm64", "arm32", "x86_16", "m68k", "ppc_be", "riscv64", "mos6502", "sparc", "sparc64", "pdp11", "z80", "mips_be", "s390x", "risc", "ia64", "all"),
        default="x86_32",
    )
    p_cert.add_argument("--states", type=int, default=16)
    p_cert.add_argument("--rosetta-free", action="store_true", help="Force Rosetta-free QEMU TCG x86 oracles")

    p_w64 = sub.add_parser("build-win64", help="Build guest-ready Windows x64/ARM64 .sys linked with ntoskrnl.lib")
    p_w64.add_argument(
        "target",
        choices=(
            "ne2000_xp", "ne2000_ia64", "ne2000_arm64",
            "aha154x_mips", "aha154x_alpha",
            "rtl8139", "rtl8029", "rtl8029_arm32",
            "atapi", "amsint", "vga", "vioscsi", "vgapnp64", "vgaia64",
        ),
    )
    p_w64.add_argument("--out-dir", required=True)
    p_w64.add_argument("--profile", choices=("nt52", "nt10_hvci", "both"), default=None)
    p_w64.add_argument("--arch", choices=("x86_64", "arm64", "both"), default="x86_64")
    p_w64.add_argument("--verify-rosetta", action="store_true")

    p_pb = sub.add_parser("build-pathb", help="Lift a legacy driver into a Ring-3 Path B zero-signing cross-ISA bundle for Windows 11 x64 or ARM64")
    p_pb.add_argument("--source", required=True, help="Path to source driver binary or built-in driver key")
    p_pb.add_argument("--target", choices=("win11-x64", "win11-arm64"), default="win11-x64")
    p_pb.add_argument("--out-dir", required=True)
    p_pb.add_argument("--non-strict", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "inspect":
        print(json.dumps(inspect_driver_source(args.driver), indent=2))
        return 0

    if args.cmd == "inspect-raw-flash":
        from .universal_hardening_and_raw_flash import discover_raw_flash
        raw_bytes = Path(args.flash_path).read_bytes()
        hint_base = int(args.hint_base, 0) if args.hint_base else None
        disc = discover_raw_flash(raw_bytes, hint_arch=args.hint_arch, hint_base=hint_base)
        print(json.dumps(asdict(disc), indent=2))
        return 0 if disc.detected_arch != "unknown" else 1

    if args.cmd == "catalog":
        print(json.dumps({"targets": list_supported_targets(), "builtins": list_builtin_drivers()}, indent=2))
        return 0

    if args.cmd == "test-run":
        import tempfile
        from .universal_converter import _resolve_source_driver
        from .wasm_and_packaging import run_live_driver_sandbox

        drv = _resolve_source_driver(args.source)
        lifted = lift_any_driver(drv, strict=(not args.non_strict))
        with tempfile.TemporaryDirectory(prefix="janus_cli_sandbox_") as td:
            res = run_live_driver_sandbox(lifted, out_dir=td)
        print(json.dumps(res, indent=2))
        return 0 if res.get("passed") else 1

    if args.cmd == "verify-reversible":
        out_rev = {}
        if args.which in ("apple2", "both", "all"):
            from .apple2_reversible import verify_mseries_apple2_reversibility
            out_rev["apple2"] = verify_mseries_apple2_reversibility()
        if args.which in ("ibm5150", "both", "all"):
            from .ibm5150_reversible import verify_win11_ibm5150_reversibility
            out_rev["ibm5150"] = verify_win11_ibm5150_reversibility()
        if args.which in ("pdp11", "all"):
            from .pdp11_unix_reversible import verify_modern_pdp11_unix_reversibility
            out_rev["pdp11"] = verify_modern_pdp11_unix_reversibility()
        if args.which in ("cpm_z80", "all"):
            from .cpm_z80_reversible import verify_modern_cpm_z80_reversibility
            out_rev["cpm_z80"] = verify_modern_cpm_z80_reversibility()
        if args.which in ("solaris", "all"):
            from .solaris_shims import verify_solaris_bilateral
            out_rev["solaris"] = verify_solaris_bilateral()
        if args.which in ("freebsd_oglinux", "all"):
            from .unix_bsd_oglinux import verify_freebsd_and_og_linux
            out_rev["freebsd_oglinux"] = verify_freebsd_and_og_linux()
        if args.which in ("dec_gem", "all"):
            from .dec_gem_shims import verify_dec_and_gem
            out_rev["dec_gem"] = verify_dec_and_gem()
        if args.which in ("big_iron", "all"):
            from .classic_os_shims import verify_big_iron_and_classic_os
            out_rev["big_iron"] = verify_big_iron_and_classic_os()
        if args.which in ("native_68k_alpha", "all"):
            from .retro_native_emitters import verify_native_68k_and_alpha_recompilers
            out_rev["native_68k_alpha"] = verify_native_68k_and_alpha_recompilers()
        if args.which in ("hw_ring0", "all"):
            from .hw_classes_and_live_ring0 import verify_hw_classes_and_live_ring0
            out_rev["hw_ring0"] = verify_hw_classes_and_live_ring0()
        if args.which in ("wasm_pkg", "all"):
            from .wasm_and_packaging import verify_wasm_and_packaging
            out_rev["wasm_pkg"] = verify_wasm_and_packaging()
        if args.which in ("android", "all"):
            from .android_shims import verify_android_bilateral
            out_rev["android"] = verify_android_bilateral()
        if args.which in ("android_all", "all"):
            from .android_shims import verify_all_android_versions
            out_rev["android_all"] = verify_all_android_versions()
        if args.which in ("vax", "all"):
            from .lift_vax import verify_vax_reversible
            out_rev["vax"] = verify_vax_reversible()
        if args.which in ("marooned_micros", "all"):
            from .marooned_micros_and_workstations import verify_marooned_micros_and_workstations
            out_rev["marooned_micros"] = verify_marooned_micros_and_workstations()
        if args.which in ("audio_vst", "all"):
            from .audio_vst_shims import verify_audio_vst_bilateral
            out_rev["audio_vst"] = verify_audio_vst_bilateral()
        if args.which in ("industrial_embedded", "all"):
            from .industrial_embedded_shims import verify_industrial_and_embedded
            out_rev["industrial_embedded"] = verify_industrial_and_embedded()
        if args.which in ("obscure_isas", "all"):
            from .lift_obscure_isas import verify_obscure_isas_a
            out_rev["obscure_isas"] = verify_obscure_isas_a()
        if args.which in ("dsp_avionics", "all"):
            from .lift_dsp_and_avionics_isas import verify_dsp_and_avionics_isas
            out_rev["dsp_avionics"] = verify_dsp_and_avionics_isas()
        if args.which in ("rtos_bigiron", "all"):
            from .rtos_instruments_and_bigiron import verify_rtos_instruments_and_bigiron
            out_rev["rtos_bigiron"] = verify_rtos_instruments_and_bigiron()
        if args.which in ("bluetooth", "all"):
            from .bluetooth_hardening_shims import verify_bluetooth_hardening
            out_rev["bluetooth"] = verify_bluetooth_hardening()
        if args.which in ("ios_interposers", "all"):
            from .ios_ipados_and_interposers import verify_ios_ipados_and_interposers
            out_rev["ios_interposers"] = verify_ios_ipados_and_interposers()
        if args.which in ("wireless_mcu", "all"):
            from .lift_wireless_mcu_isas import verify_wireless_mcu_isas
            out_rev["wireless_mcu"] = verify_wireless_mcu_isas()
        if args.which in ("infra_medical", "all"):
            from .lift_infra_medical_isas import verify_infra_medical_and_preboot
            out_rev["infra_medical"] = verify_infra_medical_and_preboot()
        if args.which in ("harden_raw_flash", "all"):
            from .universal_hardening_and_raw_flash import run_universal_hardening_and_raw_flash_verification
            out_rev["harden_raw_flash"] = run_universal_hardening_and_raw_flash_verification()
        if args.which in ("wild_binary", "all"):
            from .wild_binary_stress_and_gap_closure import verify_wild_binary_stress
            out_rev["wild_binary"] = verify_wild_binary_stress()
        if args.which in ("stock_vm", "all"):
            from .stock_kernel_and_vm_validation import verify_stock_kernel_and_vm_validation
            out_rev["stock_vm"] = verify_stock_kernel_and_vm_validation()
        if args.which in ("fuzz_proxies", "all"):
            from .parser_fuzzer_and_host_proxies import verify_parser_fuzzer_and_host_proxies
            out_rev["fuzz_proxies"] = verify_parser_fuzzer_and_host_proxies()
        all_ok = all(bool(v.get("all_passed")) for v in out_rev.values())
        out_rev["all_passed"] = all_ok
        print(json.dumps(out_rev, indent=2))
        return 0 if all_ok else 1

    if args.cmd == "proxy":
        from .parser_fuzzer_and_host_proxies import run_stdio_interposer, serve_interposer_proxy
        if args.stdio:
            results = run_stdio_interposer(args.protocol, sys.stdin, audit_log_path=args.audit_log)
            for item in results:
                print(json.dumps(item, sort_keys=True))
            return 0
        lh, lp = args.listen.rsplit(":", 1)
        uh, up = args.upstream.rsplit(":", 1)
        serve_interposer_proxy(args.protocol, lh, int(lp), uh, int(up), audit_log_path=args.audit_log)
        return 0

    if args.cmd == "convert":
        rec = convert_driver(
            args.source,
            target=args.target,
            framework=args.framework,
            out_dir=args.out_dir,
            prefix=args.prefix,
            strict=(not args.non_strict),
            android_version=args.android_version,
            harden=bool(args.harden),
        )
        print(json.dumps(asdict(rec), indent=2))
        return 0 if rec.valid else 1

    if args.cmd == "ui":
        from .converter_app import serve_converter_ui
        serve_converter_ui(host=args.host, port=args.port, open_browser=args.open)
        return 0

    if args.cmd == "lift":
        d = load_driver(args.driver)
        strict = not args.non_strict
        res = _lift_by_arch(d, prefix=args.prefix, strict=strict)
        hardened = False
        cfi_targets = 0
        if args.harden and res.arch != "plc_iec61131":
            from .universal_hardening_and_raw_flash import harden_lifted_c
            hres = harden_lifted_c(res)
            res = hres.lift
            hardened = True
            cfi_targets = len(hres.valid_cfi_targets)
        Path(args.out).write_text(res.c_source)
        print(json.dumps({
            "driver": res.driver_name,
            "arch": res.arch,
            "input_sha256": res.input_sha256,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "imports": len(res.import_names),
            "unsupported": len(res.unsupported),
            "hardened": hardened,
            "cfi_targets": cfi_targets,
            "out": str(Path(args.out).resolve()),
        }, indent=2))
        return 0

    if args.cmd == "build":
        d = load_driver(args.driver)
        strict = not args.non_strict
        res = _lift_by_arch(d, prefix=args.prefix, strict=strict)
        if args.arch == "both":
            arches = ("x86_64", "arm64")
        elif args.arch == "all":
            arches = ("x86_64", "arm64", "arm32", "x86_32", "macos_arm64", "macos_x86_64", "macos_universal", "linux_x86_64", "linux_arm64")
        else:
            arches = (args.arch,)
        audits = [asdict(build_driver_target(res, args.out_dir, target=a)) for a in arches]
        print(json.dumps({"driver": res.driver_name, "input_sha256": res.input_sha256, "audits": audits}, indent=2))
        return 0 if all(a["valid"] for a in audits) else 1

    if args.cmd == "build-win-shim":
        d = load_driver(args.driver)
        res = _lift_by_arch(d, prefix=args.prefix, strict=(not args.non_strict))
        arches = ("x86_64", "arm64", "arm32", "x86_32") if args.arch == "all" else (args.arch,)
        audits = [asdict(build_win_os_shim_sys(res, framework=args.framework, out_dir=args.out_dir, target_arch=a)) for a in arches]
        print(json.dumps({"driver": res.driver_name, "framework": args.framework, "audits": audits}, indent=2))
        return 0 if all(a["valid"] for a in audits) else 1

    if args.cmd == "build-macos-dext":
        d = load_driver(args.driver)
        res = _lift_by_arch(d, prefix=args.prefix, strict=(not args.non_strict))
        au = build_macos_driverkit_dext(res, framework=args.framework, out_dir=args.out_dir, target=args.target)
        print(json.dumps(asdict(au), indent=2))
        return 0 if au.valid else 1

    if args.cmd == "build-macos-legacy":
        d = load_driver(args.driver)
        res = _lift_by_arch(d, prefix=args.prefix, strict=(not args.non_strict))
        au = build_macos_legacy_driver(res, target=args.target, framework=args.framework, out_dir=args.out_dir)
        print(json.dumps(asdict(au), indent=2))
        return 0 if au.valid else 1

    if args.cmd == "build-linux-ko":
        d = load_driver(args.driver)
        res = _lift_by_arch(d, prefix=args.prefix, strict=(not args.non_strict))
        arches = ("linux_x86_64", "linux_arm64", "linux_x86_32", "linux_arm32", "linux_riscv64", "linux_ppc_be") if args.arch == "all" else (args.arch,)
        audits = [asdict(build_linux_ko_shim(res, framework=args.framework, out_dir=args.out_dir, target_arch=a)) for a in arches]
        print(json.dumps({"driver": res.driver_name, "framework": args.framework, "audits": audits}, indent=2))
        return 0 if all(a["valid"] for a in audits) else 1

    if args.cmd == "certify":
        if args.arch == "x86_32":
            if args.rosetta_free:
                from .rosetta_free_oracle import certify_x86_qemu_tcg_rosetta_free
                rep = certify_x86_qemu_tcg_rosetta_free(states_per_form=min(args.states, 8))
            else:
                rep = certify_with_mutation_control(states_per_form=args.states)
            print(json.dumps(asdict(rep), indent=2))
            return 0 if (rep.forms_differ == 0 and rep.mutation_caught) else 1
        if args.arch == "x86_64":
            if args.rosetta_free:
                from .rosetta_free_oracle import certify_x64_qemu_tcg_rosetta_free
                rep = certify_x64_qemu_tcg_rosetta_free(states_per_form=min(args.states, 8))
            else:
                rep = certify_x64_with_mutation_control(states_per_form=args.states)
            print(json.dumps(asdict(rep), indent=2))
            return 0 if (rep.forms_differ == 0 and rep.mutation_caught) else 1
        if args.arch == "arm64":
            rep = certify_arm64_with_mutation_control(states_per_form=args.states)
            print(json.dumps(asdict(rep), indent=2))
            return 0 if (rep.forms_differ == 0 and rep.mutation_caught) else 1
        if args.arch in ("ia64", "arm32", "x86_16", "m68k", "ppc_be", "riscv64", "mos6502", "sparc", "sparc64", "pdp11", "z80", "mips_be", "s390x"):
            fn_map = {
                "ia64": certify_ia64_semantics,
                "arm32": certify_arm32_semantics,
                "x86_16": certify_x86_16_semantics,
                "m68k": certify_m68k_semantics,
                "ppc_be": certify_ppc_be_semantics,
                "riscv64": certify_riscv64_semantics,
                "mos6502": certify_6502_semantics,
                "sparc": certify_sparc32_semantics,
                "sparc64": certify_sparc64_semantics,
                "pdp11": certify_pdp11_isa_semantics,
                "z80": certify_z80_isa_semantics,
                "mips_be": certify_mips_be_isa_semantics,
                "s390x": certify_s390x_isa_semantics,
            }
            rep = fn_map[args.arch](inject_mutation=False)
            mut = fn_map[args.arch](inject_mutation=True)
            rep.mutation_caught = (mut.cases_failed > 0)
            print(json.dumps(asdict(rep), indent=2))
            return 0 if (rep.cases_failed == 0 and rep.mutation_caught) else 1
        if args.arch == "risc":
            reps = certify_risc_with_mutation_controls()
            print(json.dumps({k: asdict(v) for k, v in reps.items()}, indent=2))
            ok = all(v.cases_failed == 0 and v.mutation_caught for v in reps.values())
            return 0 if ok else 1
        out = certify_all_19_isas(states_per_form=args.states, rosetta_free=args.rosetta_free)
        print(json.dumps(out, indent=2))
        return 0 if out["all_passed"] else 1

    if args.cmd == "build-win64":
        if args.target in ("vgapnp64", "vgaia64", "rtl8029_arm32"):
            if args.profile is not None and args.profile != "nt10_hvci":
                print(f"error: {args.target} only supports --profile nt10_hvci", file=sys.stderr)
                return 2
            if args.verify_rosetta:
                print("error: --verify-rosetta is only supported for ne2000_xp, aha154x_mips, and aha154x_alpha", file=sys.stderr)
                return 2
            if args.arch != "arm64":
                print(f"error: {args.target} only supports --arch arm64", file=sys.stderr)
                return 2
            fn_a64 = {
                "vgapnp64": build_vgapnp64_arm64_sys,
                "vgaia64": build_vgaia64_arm64_sys,
                "rtl8029_arm32": build_rtl8029_arm32_arm64_sys,
            }[args.target]
            audits = [asdict(fn_a64(args.out_dir))]
            print(json.dumps({"target": args.target, "audits": audits}, indent=2))
            return 0 if all(a["valid"] for a in audits) else 1

        if args.target in ("ne2000_ia64", "ne2000_arm64"):
            if args.profile is not None and args.profile != "nt10_hvci":
                print(f"error: {args.target} only supports --profile nt10_hvci", file=sys.stderr)
                return 2
            if args.verify_rosetta:
                print("error: --verify-rosetta is only supported for ne2000_xp, aha154x_mips, and aha154x_alpha", file=sys.stderr)
                return 2
            if args.arch != "x86_64":
                print(f"error: {args.target} only supports --arch x86_64", file=sys.stderr)
                return 2
            fn_x64 = build_ne2000_ia64_x64_sys if args.target == "ne2000_ia64" else build_ne2000_arm64_x64_sys
            audits = [asdict(fn_x64(args.out_dir))]
            print(json.dumps({"target": args.target, "audits": audits}, indent=2))
            return 0 if all(a["valid"] for a in audits) else 1

        if args.target in ("rtl8139", "rtl8029", "amsint", "vga", "vioscsi"):
            if args.profile is not None and args.profile != "nt10_hvci":
                print(f"error: {args.target} only supports --profile nt10_hvci", file=sys.stderr)
                return 2
            if args.verify_rosetta:
                print("error: --verify-rosetta is only supported for ne2000_xp, aha154x_mips, and aha154x_alpha", file=sys.stderr)
                return 2
            arches = ("x86_64", "arm64") if args.arch == "both" else (args.arch,)
            builders = {
                "rtl8139": build_rtl8139_sys,
                "rtl8029": build_rtl8029_sys,
                "amsint": build_amsint_sys,
                "vga": build_vga_sys,
                "vioscsi": build_vioscsi_sys,
            }
            audits = [asdict(builders[args.target](args.out_dir, target_arch=a)) for a in arches]
            out: dict = {"target": args.target, "audits": audits}
            print(json.dumps(out, indent=2))
            return 0 if all(a["valid"] for a in audits) else 1

        if args.arch != "x86_64":
            print(f"error: target {args.target} only supports --arch x86_64", file=sys.stderr)
            return 2

        eff_profile = args.profile or "both"
        profs = ("nt52", "nt10_hvci") if eff_profile == "both" else (eff_profile,)
        if args.target == "atapi":
            if args.verify_rosetta:
                print("error: --verify-rosetta is only supported for ne2000_xp, aha154x_mips, and aha154x_alpha", file=sys.stderr)
                return 2
            audits = [asdict(build_atapi_x64_sys(args.out_dir, os_profile=p)) for p in profs]
            out = {"target": args.target, "audits": audits}
            print(json.dumps(out, indent=2))
            return 0 if all(a["valid"] for a in audits) else 1

        audits = [asdict(build_guest_x64_sys(args.target, args.out_dir, os_profile=p)) for p in profs]
        out = {"target": args.target, "audits": audits}
        if args.verify_rosetta:
            out["rosetta_bridge"] = verify_win64_bridge_under_rosetta(args.target)
        print(json.dumps(out, indent=2))
        ok = all(a["valid"] for a in audits) and (not args.verify_rosetta or out["rosetta_bridge"]["exit_code"] == 0)
        return 0 if ok else 1

    if args.cmd == "build-pathb":
        import hashlib
        from .universal_converter import _resolve_source_driver
        drv = _resolve_source_driver(args.source)
        lifted = lift_any_driver(drv, strict=(not args.non_strict))
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(drv.name).stem
        c_path = out_dir / f"{stem}_lifted_{args.target.replace('-', '_')}_pathb.c"
        c_path.write_text(lifted.c_source, encoding="utf-8")
        target_arch = "amd64" if args.target == "win11-x64" else "arm64"
        manifest = {
            "schema": "janus.aot.pathb_bundle.v1",
            "source_name": drv.name,
            "source_arch": drv.arch,
            "source_format": drv.fmt,
            "target": args.target,
            "target_arch": target_arch,
            "execution_ring": "ring3_user_mode_nt_executive_over_inbox_winusb_cross_isa_aot",
            "foreign_driver_ran_in_ring0": False,
            "lifted_blocks": lifted.block_count,
            "lifted_insns": lifted.insn_count,
            "unsupported_insns": len(getattr(lifted, "unsupported", [])),
            "c_file": c_path.name,
            "c_sha256": hashlib.sha256(c_path.read_bytes()).hexdigest(),
            "credits": {
                "hardware_credit": False,
                "signing_credit": False,
                "legal_credit": False,
                "publication_credit": False,
            },
        }
        m_path = out_dir / f"{stem}_pathb_manifest.json"
        m_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return 0 if manifest["unsupported_insns"] == 0 else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
