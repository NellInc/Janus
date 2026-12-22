"""Command-line interface for JANUS-AOT (33 ISAs, 56 formats, 144 targets, Rosetta-free).

Usage:
  python3.14 -m janus_aot.cli inspect <driver_path_or_builtin>
  python3.14 -m janus_aot.cli inspect-raw-flash <flash_path> [--arch <hint_arch>] [--base <hex_base>]
  python3.14 -m janus_aot.cli lift <driver_path> --out <out.c> [--prefix <pfx>] [--harden]
  python3.14 -m janus_aot.cli convert <driver_path_or_builtin> --to <target> --out-dir <dir> [--framework auto] [--android-version <ver>] [--harden]
  python3.14 -m janus_aot.cli test-run <driver_path_or_builtin>
  python3.14 -m janus_aot.cli proxy --protocol|--proto bt_hci|dicom_hl7_medical|scada_modbus|usb_hid|printer_ps_pcl [--listen 127.0.0.1:8899 --upstream 127.0.0.1:9900 | --stdio] [--pcap-out <file>] [--bt-policy <peers.json>]
  python3.14 -m janus_aot.cli proxy-install --protocol|--proto bt_hci|dicom_hl7_medical|scada_modbus|usb_hid|printer_ps_pcl --os macos|linux [--bt-policy <peers.json>] [--out <file>]
  python3.14 -m janus_aot.cli recomp-userland <binary_path> --to macos_arm64|linux_arm64|win_arm64 --out-dir <dir> [--harden] [--sharded] [--blocks-per-shard 48] [--fallback-interp]
  python3.14 -m janus_aot.cli recomp-lib <lib_path> --to macos_arm64|linux_arm64 --out-dir <dir> [--harden] [--exports sym1,sym2]
  python3.14 -m janus_aot.cli triage <binary_path>
  python3.14 -m janus_aot.cli package-release --out-dir <dir> [--verify]
  python3.14 -m janus_aot.cli export-standalone --out-dir <dir>
  python3.14 -m janus_aot.cli benchmark [--markdown]
  python3.14 -m janus_aot.cli verify-reversible [--which apple2|ibm5150|pdp11|cpm_z80|solaris|freebsd_oglinux|dec_gem|big_iron|native_68k_alpha|hw_ring0|wasm_pkg|android|android_all|vax|marooned_micros|audio_vst|industrial_embedded|obscure_isas|dsp_avionics|rtos_bigiron|bluetooth|bt_hid_pqc|ios_interposers|wireless_mcu|infra_medical|harden_raw_flash|wild_binary|stock_vm|fuzz_proxies|fp_depth|stock_linux_ko|bench|userland_recomp|userland_scale|fallback_bench|wild_userland|win_userland|release_pkg|userland_mt|userland_lib|triage|heavyweight_wild|docker_release|wild_dlopen|wild_linux_signals|heavyweight_win64|wild_32bit|codec_sdl2|mega_doom|demoscene_vst2|farbrausch_kkrieger|both|all]
  python3.14 -m janus_aot.cli ui [--host 127.0.0.1] [--port 8765] [--open]
  python3.14 -m janus_aot.cli build <driver_path> --out-dir <dir> [--arch x86_64|arm64|arm32|x86_32|macos_arm64|macos_x86_64|macos_universal|linux_x86_64|linux_arm64|linux_x86_32|linux_arm32|linux_riscv64|linux_ppc_be|both|all]
  python3.14 -m janus_aot.cli build-win-shim <driver_path> --framework ndis|scsiport|storport|videoprt --out-dir <dir> [--arch x86_64|arm64|arm32|x86_32|all]
  python3.14 -m janus_aot.cli build-macos-dext <driver_path> --framework network|scsi|video|pci --out-dir <dir> [--target macos_arm64|macos_x86_64|macos_universal]
  python3.14 -m janus_aot.cli build-macos-legacy <driver_path> --target macos_classic_68k|macos_classic_ppc_pef|macos_kext_ppc|macos_kext_i386|macos_kext_x86_64|macos_kext_arm64|macos_kext_universal --out-dir <dir>
  python3.14 -m janus_aot.cli build-linux-ko <driver_path> --framework network|scsi|video|pci|generic --out-dir <dir> [--arch linux_x86_64|linux_arm64|linux_x86_32|linux_arm32|linux_riscv64|linux_ppc_be|all]
  python3.14 -m janus_aot.cli build-win64 <ne2000_xp|ne2000_ia64|ne2000_arm64|aha154x_mips|aha154x_alpha|rtl8139|rtl8029|rtl8029_arm32|atapi|amsint|vga|vioscsi|vgapnp64|vgaia64> --out-dir <dir> [--profile nt52|nt10_hvci|both] [--arch x86_64|arm64|both] [--verify-rosetta]
  python3.14 -m janus_aot.cli build-wasm-demo <doomgeneric_freedoom|alpine_libpng16|second_reality|farbrausch_ktg_v2> --out <out.wasm> [--out-wad-gz <out.wad.gz>] [--work-dir <dir>] [--shards 8]
  python3.14 -m janus_aot.cli certify [--arch x86_32|x86_64|arm64|arm32|x86_16|m68k|ppc_be|riscv64|mos6502|sparc|sparc64|pdp11|z80|mips_be|s390x|risc|ia64|all] [--states 16] [--rosetta-free]
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from . import certifier as c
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
from .linux_shims import LINUX_TARGETS, build_linux_ko_shim
from .macos_legacy_shims import build_macos_legacy_driver
from .macos_shims import MACOS_TARGETS, build_macos_driverkit_dext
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


# Targets accepted by builder.build_driver_target. Other converter backends
# (e.g. MIPS big-endian) are separate commands, outside the .ko shim registry.
WINDOWS_TARGETS = ("x86_64", "arm64", "arm32", "x86_32")
BUILD_TARGETS = (*WINDOWS_TARGETS, *MACOS_TARGETS, *LINUX_TARGETS)


def _build_selected(args) -> int:
    linux = args.cmd == "build-linux-ko"
    if args.arch == "all":
        targets = LINUX_TARGETS if linux else BUILD_TARGETS
    elif args.arch == "both":
        targets = ("x86_64", "arm64")
    else:
        targets = (args.arch,)
    report = {"driver": args.driver, "audits": [], "results": []}
    if linux:
        report["framework"] = args.framework
    try:
        source = load_driver(args.driver)
        lifted = _lift_by_arch(source, prefix=args.prefix, strict=not args.non_strict)
    except Exception as exc:
        reason = f"Source preparation failed: {type(exc).__name__}: {exc}"
        report["results"] = [dict(target=t, status="skipped", reason=reason) for t in targets]
    else:
        report["driver"] = lifted.driver_name
        if not linux:
            report["input_sha256"] = lifted.input_sha256
        for target in targets:
            try:
                audit = (build_linux_ko_shim(lifted, framework=args.framework, out_dir=args.out_dir,
                                             target_arch=target) if linux else
                         build_driver_target(lifted, args.out_dir, target=target))
                data = asdict(audit)
                report["audits"].append(data)
                if data.get("valid") is True:
                    result = dict(target=target, status="passed")
                else:
                    reason = "; ".join(map(str, data.get("errors") or [])) or "Artifact audit failed"
                    result = dict(target=target, status="failed", reason=reason)
            except (FileNotFoundError, NotImplementedError) as exc:
                result = dict(target=target, status="skipped", reason=f"{type(exc).__name__}: {exc}")
            except Exception as exc:
                result = dict(target=target, status="failed", reason=f"{type(exc).__name__}: {exc}")
            report["results"].append(result)
    report["complete"] = bool(targets) and all(r["status"] == "passed" for r in report["results"])
    print(json.dumps(report, indent=2))
    return 0 if report["complete"] else 1


def _lift_by_arch(driver, prefix: str | None, strict: bool):
    return lift_any_driver(driver, prefix=prefix, strict=strict)


def _import_release_packager(command: str):
    import importlib

    target = f"{__package__}.release_packager" if __package__ else "release_packager"
    try:
        return importlib.import_module(".release_packager", __package__)
    except ModuleNotFoundError as exc:
        if exc.name in {target, "janus_aot.release_packager", "release_packager"}:
            raise RuntimeError(
                f"'{command}' requires janus_aot.release_packager, which is only shipped "
                "in the standalone janus-aot packaging checkout (not this Janus checkout)"
            ) from None
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="janus-aot", description="JANUS-AOT clean-room universal driver converter (33 ISAs, 56 formats, 144 targets, Rosetta-free)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect any of 56 JANUS-AOT binary format families")
    p_ins.add_argument("driver")

    p_irf = sub.add_parser("inspect-raw-flash", help="Auto-discover ISA, endianness, load address, and entry point from Intel HEX, Motorola S-Record, or headerless EPROM .bin")
    p_irf.add_argument("flash_path")
    p_irf.add_argument("--arch", dest="hint_arch", default=None, help="Optional ISA hint")
    p_irf.add_argument("--base", dest="hint_base", default=None, help="Optional load base address (e.g. 0x8000)")

    p_lift = sub.add_parser("lift", help="Lift driver (any of 33 CPU ISAs + PLC IL) to portable C or direct LLVM IR")
    p_lift.add_argument("driver")
    p_lift.add_argument("--out", required=True)
    p_lift.add_argument("--prefix", default=None)
    p_lift.add_argument("--non-strict", action="store_true")
    p_lift.add_argument("--harden", action="store_true", help="Inject universal stack canaries, CFI allowlist, MMIO bounds, and loop-budget tripwire")
    p_lift.add_argument("--backend", choices=("c11", "llvm-ir"), default="c11", help="Code generation backend (portable c11 or direct llvm-ir)")

    p_trn = sub.add_parser("translate", help="Cross-OS native userland translator (Linux ELF64, Windows PE, macOS Mach-O -> macOS ARM64 / Linux ELF64 / Win ARM64 / WASM)")
    p_trn.add_argument("binary_path", help="Input userland ELF64, PE32/PE32+, or Mach-O executable")
    p_trn.add_argument("--to", dest="target", choices=("macos-arm64", "linux-x86_64", "linux-arm64", "win-arm64", "wasm"), required=True)
    p_trn.add_argument("--out", required=True, help="Output executable or .wasm path")
    p_trn.add_argument("--harden", action="store_true", help="Apply universal --harden containment guards")
    p_trn.add_argument("--backend", choices=("c11", "llvm-ir"), default="c11", help="Code generation backend (c11 or direct llvm-ir)")
    p_trn.add_argument("--verify", action="store_true", help="Execute translated output live and verify exit code 0")
    p_trn.add_argument("--with-deps", dest="with_deps", action="append", default=None, help="Directory to search for transitive .so/.dylib dependencies via linker_closure")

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

    sub.add_parser("catalog", help="List all 144 supported targets and 94 built-in cross-era showcase drivers")

    p_vrev = sub.add_parser("verify-reversible", help="Run live bilateral, reversible, VAX, Game Boy/Micros, VST/Audio, Industrial/RTOS, Obscure Lab/DSP/Avionics/SAR/Big Iron, Bluetooth, PatchRAM/Interposers/iOS, Wireless MCU, Infra/Medical/Pre-Boot, Universal Harden/Raw-Flash, Wild-Binary, EDK2 UEFI/OS Packages, Parser Fuzz/Proxies, Android (1.0-16+), ring-0 QEMU, and WASM verification suites")
    p_vrev.add_argument(
        "--which",
        choices=("apple2", "ibm5150", "pdp11", "cpm_z80", "solaris", "freebsd_oglinux", "dec_gem", "big_iron", "native_68k_alpha", "hw_ring0", "wasm_pkg", "android", "android_all", "vax", "marooned_micros", "audio_vst", "industrial_embedded", "obscure_isas", "dsp_avionics", "rtos_bigiron", "bluetooth", "bt_hid_pqc", "ios_interposers", "wireless_mcu", "infra_medical", "harden_raw_flash", "wild_binary", "stock_vm", "fuzz_proxies", "fp_depth", "stock_linux_ko", "bench", "userland_recomp", "userland_scale", "fallback_bench", "wild_userland", "win_userland", "release_pkg", "userland_mt", "userland_lib", "triage", "heavyweight_wild", "docker_release", "wild_dlopen", "wild_linux_signals", "heavyweight_win64", "wild_32bit", "codec_sdl2", "mega_doom", "demoscene_vst2", "farbrausch_kkrieger", "both", "all"),
        default="both",
    )

    p_prx = sub.add_parser("proxy", help="Run host-side security interposer proxy (TCP or stdio NDJSON) for legacy protocols")
    p_prx.add_argument("--protocol", "--proto", dest="protocol", choices=("bt_hci", "dicom_hl7_medical", "scada_modbus", "usb_hid", "printer_ps_pcl"), required=True)
    p_prx.add_argument("--listen", default="127.0.0.1:8899", help="Listen host:port for TCP proxy mode")
    p_prx.add_argument("--upstream", default="127.0.0.1:9900", help="Upstream legacy device host:port for TCP proxy mode")
    p_prx.add_argument("--audit-log", dest="audit_log", default=None, help="Optional JSONL security audit log path")
    p_prx.add_argument("--pcap-out", dest="pcap_out", default=None, help="Optional Wireshark Libpcap (.pcap) path for blocked exploit captures")
    p_prx.add_argument("--bt-policy", dest="bt_policy", default=None, help="Optional JSON Bluetooth HID profile-pinning, keystroke guard & Zero-Trust policy (bt_hci only)")
    p_prx.add_argument("--stdio", action="store_true", help="Run in NDJSON stdin/stdout filter mode")

    p_pins = sub.add_parser("proxy-install", help="Generate hardened macOS launchd (.plist) or Linux systemd (.service) unit for janus-aot proxy")
    p_pins.add_argument("--protocol", "--proto", dest="protocol", choices=("bt_hci", "dicom_hl7_medical", "scada_modbus", "usb_hid", "printer_ps_pcl"), required=True)
    p_pins.add_argument("--os", dest="target_os", choices=("macos", "linux"), required=True)
    p_pins.add_argument("--listen", default="127.0.0.1:9443")
    p_pins.add_argument("--upstream", default="127.0.0.1:9444")
    p_pins.add_argument("--bt-policy", dest="bt_policy", default=None, help="Optional Bluetooth Zero-Trust/HID policy JSON path to embed (bt_hci only)")
    p_pins.add_argument("--out", default=None, help="Optional output file path (prints to stdout if omitted)")

    p_ru = sub.add_parser("recomp-userland", help="Recompile x86_64 Mach-O, Linux ELF64, or Windows PE32/PE32+ userland CLI/library to native ARM64")
    p_ru.add_argument("binary_path", help="Path to input x86_64 Mach-O, ELF64, or Windows PE32/PE32+ binary")
    p_ru.add_argument("--to", dest="target_os", choices=("macos_arm64", "linux_arm64", "win_arm64"), default="macos_arm64")
    p_ru.add_argument("--out-dir", required=True)
    p_ru.add_argument("--harden", action="store_true", help="Apply universal --harden safety pass")
    p_ru.add_argument("--sharded", action="store_true", help="Emit sharded multi-file C units and compile in parallel")
    p_ru.add_argument("--blocks-per-shard", dest="blocks_per_shard", type=int, default=48)
    p_ru.add_argument("--fallback-interp", dest="fallback_interp", action="store_true", help="Opt-in clean-room x86-64 fallback interpreter for unknown indirect targets")

    p_pkg = sub.add_parser("package-release", help="Build warning-free PEP 517 wheel + sdist, SHA256SUMS.txt, and release_manifest.json")
    p_pkg.add_argument("--out-dir", required=True)
    p_pkg.add_argument("--verify", action="store_true", help="Verify wheel install and CLI execution inside a clean isolated venv")

    p_exp = sub.add_parser("export-standalone", help="Export a clean launch-ready standalone janus-aot repository directory (local only, no publish)")
    p_exp.add_argument("--out-dir", required=True)

    p_rlib = sub.add_parser("recomp-lib", help="Recompile x86_64 .dylib, .so, or Windows PE32+ .dll into a native ARM64 shared library")
    p_rlib.add_argument("lib_path", help="Path to input x86_64 .dylib, .so, or .dll")
    p_rlib.add_argument("--to", dest="target_os", choices=("macos_arm64", "linux_arm64"), default="macos_arm64")
    p_rlib.add_argument("--out-dir", required=True)
    p_rlib.add_argument("--harden", action="store_true", help="Apply universal --harden safety pass")
    p_rlib.add_argument("--sharded", action="store_true", help="Emit sharded multi-file C units and compile in parallel")
    p_rlib.add_argument("--blocks-per-shard", dest="blocks_per_shard", type=int, default=256)
    p_rlib.add_argument("--exports", default=None, help="Optional comma-separated list of exported symbols to lift")

    p_tri = sub.add_parser("triage", help="Fast binary rescue triage (<1s): opcode coverage percentage, missing import thunks, and packer/JIT heuristics")
    p_tri.add_argument("binary_path", help="Path to input binary")

    p_bench = sub.add_parser("benchmark", help="Run deterministic JANUS-AOT benchmark suite (lifter speed, --harden overhead, proxy latency, wild firmware)")
    p_bench.add_argument("--markdown", action="store_true", help="Print Markdown benchmark tables instead of JSON")

    p_ui = sub.add_parser("ui", help="Launch local one-click Universal Driver Converter Web UI")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument("--open", action="store_true")
    p_ui.add_argument("--allow-lan", dest="allow_lan", action="store_true")
    p_ui.add_argument("--bearer-token", dest="bearer_token", default=None)
    p_ui.add_argument("--public-host", dest="public_host", default=None)
    p_ui.add_argument("--max-upload-mb", dest="max_upload_mb", type=int, default=32)

    p_batch = sub.add_parser("batch", help="Execute deterministic multi-target lifting from a schema_version: 1 YAML/JSON manifest")
    p_batch.add_argument("manifest", help="Path to YAML or JSON batch manifest")
    p_batch.add_argument("--report-json", dest="report_json", default=None)
    p_batch.add_argument("--report-html", dest="report_html", default=None)
    p_batch.add_argument("--out-dir", dest="out_dir", default=None)

    sub.add_parser("plugins", help="List discovered external lifter and shim plugins via importlib.metadata entry points")

    p_bld = sub.add_parser("build", help="Lift and compile static PE32/PE32+ .sys, macOS Mach-O, or Linux .ko artifact")
    p_bld.add_argument("driver")
    p_bld.add_argument("--out-dir", required=True)
    p_bld.add_argument("--arch", choices=(*BUILD_TARGETS, "both", "all"), default="both")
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

    p_lko = sub.add_parser("build-linux-ko", help="Build Linux ELF kernel module (.ko) for a registered architecture")
    p_lko.add_argument("driver")
    p_lko.add_argument("--framework", choices=("network", "scsi", "video", "pci", "generic"), default="pci")
    p_lko.add_argument("--out-dir", required=True)
    p_lko.add_argument("--arch", choices=(*LINUX_TARGETS, "all"), default="linux_x86_64")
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

    p_wd = sub.add_parser("build-wasm-demo", help="Reproducibly lift & compile zero-import browser WebAssembly showcase modules")
    p_wd.add_argument(
        "demo",
        choices=(
            "doomgeneric_freedoom", "alpine_libpng16", "second_reality", "farbrausch_ktg_v2",
            "tobu_gameboy_sm83", "neogeo_skylance_m68k", "directx_9_10_11_12_webgl2",
            "gba_arkanoid_arm32", "ps2_cubes_r5900", "ps3_rsxkit_ppc64",
            "ps4_orbis_gnm_3d", "ps5_prospero_rdna2_3d",
        ),
    )
    p_wd.add_argument("--out", required=True, help="Output .wasm file path")
    p_wd.add_argument("--out-wad-gz", dest="out_wad_gz", default=None, help="Optional trimmed E1M1 .wad.gz path (doomgeneric_freedoom)")
    p_wd.add_argument("--rom-path", dest="rom_path", default=None, help="Input ROM/ELF/repo path (tobu_gameboy_sm83, neogeo_skylance_m68k, gba_arkanoid_arm32, ps2_cubes_r5900, ps3_rsxkit_ppc64, ps4_orbis_gnm_3d, ps5_prospero_rdna2_3d)")
    p_wd.add_argument("--out-gfx-gz", dest="out_gfx_gz", default=None, help="Optional packed graphics .bin.gz path (neogeo_skylance_m68k)")
    p_wd.add_argument("--work-dir", dest="work_dir", default=None, help="Optional persistent build scratch directory")
    p_wd.add_argument("--shards", type=int, default=8, help="Parallel wasm32 C translation unit shard count")

    p_rw = sub.add_parser("recomp-wasm", help="Lift any of 33 CPU ISAs (file or built-in) and compile verified zero-import or WASI WebAssembly (.wasm)")
    p_rw.add_argument("binary_path", help="Input guest binary path or built-in showcase name (e.g. unix_v7_pdp11_aout)")
    p_rw.add_argument("--out", required=True, help="Output .wasm path")
    p_rw.add_argument("--prefix", default=None, help="Optional C symbol prefix")
    p_rw.add_argument("--mode", choices=("auto", "sandbox", "posix", "vfb", "vfb_audio", "sdl_vfb", "glide", "dx_webgl2"), default="auto", help="WASM runtime shim (auto, sandbox, posix+VFS, vfb, vfb_audio, sdl_vfb, glide, or dx_webgl2)")
    p_rw.add_argument("--target", choices=("zero-import", "wasi", "wasip2"), default="zero-import", help="WebAssembly target ABI (zero-import, wasi Preview 1, or wasip2 WIT)")
    p_rw.add_argument("--backend", choices=("auto", "clang", "direct-wasm", "llvm-ir"), default="auto", help="WASM emitter backend (auto, clang, direct-wasm, or direct llvm-ir)")
    p_rw.add_argument("--harden", action="store_true", help="Apply universal --harden containment")
    p_rw.add_argument("--non-strict", action="store_true", help="Allow partial lifting on unsupported opcodes")
    p_rw.add_argument("--wasm-size-opt", dest="wasm_size_opt", action="store_true", help="Apply -Oz size convergence")
    p_rw.add_argument("--wasm-simd128", dest="wasm_simd128", action="store_true", help="Enable WebAssembly SIMD128 (-msimd128)")
    p_rw.add_argument("--wasm-threads", dest="wasm_threads", action="store_true", help="Enable WebAssembly SharedArrayBuffer Threads & Atomics (-matomics -mbulk-memory)")
    p_rw.add_argument("--no-opt-hot-loops", dest="no_opt_hot_loops", action="store_true", help="Disable Pass (e)/(f)/(g) dead-flag, reg-cache, self-loop, and gate-fusion passes")
    p_rw.add_argument("--emit-sourcemap", dest="emit_sourcemap", action="store_true", help="Emit SourceMap v3 (.wasm.map) and guest-VA mapping bundle")
    p_rw.add_argument("--emit-html", dest="emit_html", default=None, help="Emit a self-contained single-file HTML5 player embedding the compiled .wasm")
    p_rw.add_argument("--verify", action="store_true", help="Instantiate and execute emitted .wasm live in Node.js")

    p_dec = sub.add_parser("decompile", help="Structured C11 decompiler, dominator/loop CFG recovery, and Graphviz DOT / Mermaid exporter")
    p_dec.add_argument("binary_path", help="Input guest binary path")
    p_dec.add_argument("--format", choices=("c", "dot", "mermaid", "json"), default="c", help="Output format")
    p_dec.add_argument("--out", default=None, help="Optional output file path (prints to stdout if omitted)")
    p_dec.add_argument("--non-strict", action="store_true", help="Allow partial lifting on unsupported opcodes")

    p_dif = sub.add_parser("diff", help="Semantic binary diffing (function/CFG fingerprints, instruction/block deltas, security posture deltas)")
    p_dif.add_argument("binary_a", help="Baseline binary path")
    p_dif.add_argument("binary_b", help="Comparison binary path")
    p_dif.add_argument("--out", default=None, help="Optional JSON output path")

    p_aud = sub.add_parser("audit", help="Static binary security auditor (NX, W^X, PIE, RELRO, Canary, CFI, dangerous imports, entropy, --harden delta, SARIF/SBOM/SLSA)")
    p_aud.add_argument("binary_path", help="Input binary path")
    p_aud.add_argument("--sarif", default=None, help="Write SARIF 2.1.0 JSON report to path")
    p_aud.add_argument("--sbom-spdx", dest="sbom_spdx", default=None, help="Write SPDX 2.3 JSON SBOM to path")
    p_aud.add_argument("--sbom-cdx", dest="sbom_cdx", default=None, help="Write CycloneDX 1.5 JSON SBOM to path")
    p_aud.add_argument("--provenance", default=None, help="Write in-toto SLSA v1.0 provenance JSON to path")

    p_cap = sub.add_parser("capsule", help="Portable cross-runtime JNST v2 checkpoint capsules (inspect, verify, prove-handoff)")
    p_cap.add_argument("action", choices=("inspect", "verify", "prove-handoff"), help="Capsule subcommand")
    p_cap.add_argument("capsule_path", nargs="?", default=None, help="Path to .jnst capsule file (for inspect/verify)")
    p_cap.add_argument("--expected-image-sha256", dest="expected_image_sha256", default=None, help="Optional expected guest image SHA-256")
    p_cap.add_argument("--receipt", default=None, help="Optional JSON receipt output path for prove-handoff")

    p_dbg = sub.add_parser("debug", help="Deterministic lifted guest debugger with GDB RSP TCP server and VS Code DAP stdio server")
    p_dbg.add_argument("binary_path", help="Input guest binary path")
    p_dbg.add_argument("--gdb", action="store_true", help="Start GDB Remote Serial Protocol (RSP) TCP server")
    p_dbg.add_argument("--dap", action="store_true", help="Start Debug Adapter Protocol (DAP) stdio JSON-RPC server")
    p_dbg.add_argument("--host", default="127.0.0.1", help="GDB RSP bind host")
    p_dbg.add_argument("--port", type=int, default=1234, help="GDB RSP bind port (0 for ephemeral)")

    sub.add_parser("mcp", help="Run Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 stdio server")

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
        from .catalog import get_catalog_summary
        summary = get_catalog_summary()
        summary["targets"] = list_supported_targets()
        summary["builtins"] = list_builtin_drivers()
        print(json.dumps(summary, indent=2))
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
        if args.which in ("bt_hid_pqc", "all"):
            from .bt_hid_pqc_firewall import verify_bt_hid_pqc_suite
            out_rev["bt_hid_pqc"] = verify_bt_hid_pqc_suite()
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
        if args.which in ("fp_depth", "all"):
            from .fp_simd_and_callgraph_depth import verify_pass29_depth
            out_rev["fp_depth"] = verify_pass29_depth()
        if args.which in ("stock_linux_ko", "all"):
            from .stock_linux_ko_and_io_bridges import verify_pass30_stock_linux_and_bridges
            out_rev["stock_linux_ko"] = verify_pass30_stock_linux_and_bridges()
        if args.which in ("bench", "all"):
            from .benchmark_and_repro import verify_pass32_benchmarks_and_repro
            out_rev["bench"] = verify_pass32_benchmarks_and_repro()
        if args.which in ("userland_recomp", "all"):
            from .userland_recompiler import verify_pass33_userland_recompiler
            out_rev["userland_recomp"] = verify_pass33_userland_recompiler()
        if args.which in ("userland_scale", "all"):
            from .userland_scale_and_depth import verify_pass34_userland_scale_and_depth
            out_rev["userland_scale"] = verify_pass34_userland_scale_and_depth()
        if args.which in ("fallback_bench", "all"):
            from .fallback_interp_and_userland_bench import verify_pass35_fallback_and_benchmarks
            out_rev["fallback_bench"] = verify_pass35_fallback_and_benchmarks()
        if args.which in ("wild_userland", "all"):
            from .wild_userland_rescue import verify_pass36_wild_macos_userland_rescue
            out_rev["wild_userland"] = verify_pass36_wild_macos_userland_rescue()
        if args.which in ("win_userland", "all"):
            from .win_userland_recompiler import verify_pass38_windows_pe_userland
            out_rev["win_userland"] = verify_pass38_windows_pe_userland()
        if args.which in ("release_pkg", "all"):
            from .release_packager import verify_pass39_release_packaging
            out_rev["release_pkg"] = verify_pass39_release_packaging()
        if args.which in ("userland_mt", "all"):
            from .userland_mt_and_atomics import verify_pass40_multithreaded_pthreads_and_atomics
            out_rev["userland_mt"] = verify_pass40_multithreaded_pthreads_and_atomics()
        if args.which in ("userland_lib", "all"):
            from .userland_lib_and_linux_rescue import verify_pass41_shared_libs_and_linux_rescue
            out_rev["userland_lib"] = verify_pass41_shared_libs_and_linux_rescue()
        if args.which in ("triage", "all"):
            from .binary_triage import verify_pass42_binary_triage_and_oss_hygiene
            out_rev["triage"] = verify_pass42_binary_triage_and_oss_hygiene()
        if args.which in ("heavyweight_wild", "all"):
            from .heavyweight_wild_rescue import verify_pass43_heavyweight_wild_rescue
            out_rev["heavyweight_wild"] = verify_pass43_heavyweight_wild_rescue()
        if args.which in ("docker_release", "all"):
            from .release_packager import verify_pass44_docker_and_standalone_release
            out_rev["docker_release"] = verify_pass44_docker_and_standalone_release()
        if args.which in ("wild_dlopen", "all"):
            from .wild_compression_and_chained_dlopen import verify_pass45_wild_compression_and_chained_dlopen
            out_rev["wild_dlopen"] = verify_pass45_wild_compression_and_chained_dlopen()
        if args.which in ("wild_linux_signals", "all"):
            from .wild_linux_elf_and_signals_rescue import verify_pass46_wild_linux_and_signals_setjmp_rescue
            out_rev["wild_linux_signals"] = verify_pass46_wild_linux_and_signals_setjmp_rescue()
        if args.which in ("heavyweight_win64", "all"):
            from .heavyweight_and_32bit_rescue import verify_pass47_heavyweight_and_win64_crt_rescue
            out_rev["heavyweight_win64"] = verify_pass47_heavyweight_and_win64_crt_rescue()
        if args.which in ("wild_32bit", "all"):
            from .heavyweight_and_32bit_rescue import verify_pass47b_wild_32bit_userland_rescue
            out_rev["wild_32bit"] = verify_pass47b_wild_32bit_userland_rescue()
        if args.which in ("codec_sdl2", "all"):
            from .heavyweight_codec_and_sdl2_rescue import verify_pass48_libzstd_140k_and_sdl2
            out_rev["codec_sdl2"] = verify_pass48_libzstd_140k_and_sdl2()
        if args.which in ("mega_doom", "all"):
            from .mega_scale_and_doom_rescue import verify_pass49_libsqlite3_libpng_and_doom
            out_rev["mega_doom"] = verify_pass49_libsqlite3_libpng_and_doom()
        if args.which in ("demoscene_vst2", "all"):
            from .demoscene_and_vst2_synth_rescue import verify_pass50_second_reality_and_mda_jx10
            out_rev["demoscene_vst2"] = verify_pass50_second_reality_and_mda_jx10()
        if args.which in ("farbrausch_kkrieger", "all"):
            from .kkrieger_farbrausch_rescue import verify_pass51_farbrausch_ktg_and_v2
            out_rev["farbrausch_kkrieger"] = verify_pass51_farbrausch_ktg_and_v2()
        all_ok = all(bool(v.get("all_passed", v.get("passed"))) for v in out_rev.values())
        out_rev["all_passed"] = all_ok
        print(json.dumps(out_rev, indent=2))
        return 0 if all_ok else 1

    if args.cmd == "proxy-install":
        from .stock_linux_ko_and_io_bridges import generate_launchd_plist, generate_systemd_unit
        try:
            if args.target_os == "macos":
                txt = generate_launchd_plist(
                    protocol=args.protocol,
                    listen_addr=args.listen,
                    upstream_addr=args.upstream,
                    bt_policy_path=args.bt_policy,
                )
            else:
                txt = generate_systemd_unit(
                    protocol=args.protocol,
                    listen_addr=args.listen,
                    upstream_addr=args.upstream,
                    bt_policy_path=args.bt_policy,
                )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.out:
            Path(args.out).write_text(txt, encoding="utf-8")
            print(json.dumps({"written": str(Path(args.out).resolve()), "os": args.target_os, "protocol": args.protocol}, indent=2))
        else:
            sys.stdout.write(txt)
        return 0

    if args.cmd == "recomp-wasm":
        from .recomp_wasm import recomp_binary_to_wasm
        rep = recomp_binary_to_wasm(
            args.binary_path,
            args.out,
            harden=bool(args.harden),
            strict=(not bool(args.non_strict)),
            size_opt=bool(args.wasm_size_opt),
            verify_node=bool(args.verify),
            prefix=args.prefix,
            mode=str(args.mode),
            target=str(args.target),
            backend=str(args.backend),
            opt_hot_loops=(not bool(args.no_opt_hot_loops)),
            enable_simd128=bool(args.wasm_simd128),
            enable_threads=bool(args.wasm_threads),
            emit_sourcemap=bool(args.emit_sourcemap),
            emit_html=args.emit_html,
        )
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("passed") else 1

    if args.cmd == "recomp-userland":
        bp = Path(args.binary_path)
        raw = bp.read_bytes()
        try:
            if len(raw) >= 2 and raw[:2] == b"MZ":
                if args.sharded or args.fallback_interp:
                    raise ValueError("Windows PE userland recompilation does not support --sharded or --fallback-interp yet")
                from .win_userland_recompiler import recompile_windows_userland_pe
                res = recompile_windows_userland_pe(
                    raw,
                    name=bp.stem,
                    target_os=args.target_os,
                    out_dir=args.out_dir,
                    harden=bool(args.harden),
                )
            elif len(raw) >= 20 and raw[:4] == b"\x7fELF" and raw[4] == 1:
                if args.target_os == "win_arm64":
                    raise ValueError("Target --to win_arm64 requires a Windows PE32/PE32+ (.exe/.dll) input binary")
                from .elf32_userland_recompiler import recompile_userland_elf32
                res = recompile_userland_elf32(
                    raw,
                    name=bp.stem,
                    target_os=args.target_os,
                    out_dir=args.out_dir,
                    harden=bool(args.harden),
                )
            else:
                if args.target_os == "win_arm64":
                    raise ValueError("Target --to win_arm64 requires a Windows PE32/PE32+ (.exe/.dll) input binary")
                from .userland_recompiler import recompile_userland_binary
                res = recompile_userland_binary(
                    raw,
                    name=bp.stem,
                    target_os=args.target_os,
                    out_dir=args.out_dir,
                    harden=bool(args.harden),
                    sharded=bool(args.sharded),
                    blocks_per_shard=int(args.blocks_per_shard),
                    fallback_interp=bool(args.fallback_interp),
                )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(asdict(res), indent=2))
        return 0 if res.passed else 1

    if args.cmd == "package-release":
        try:
            rp = _import_release_packager("package-release")
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        rep = rp.build_release_bundle(args.out_dir, verify_venv=bool(args.verify))
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("passed") else 1

    if args.cmd == "export-standalone":
        try:
            rp = _import_release_packager("export-standalone")
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        rep = rp.export_standalone_repo(args.out_dir)
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("passed") else 1

    if args.cmd == "recomp-lib":
        from .userland_lib_and_linux_rescue import recompile_userland_library
        lp = Path(args.lib_path)
        exp_list = [s.strip() for s in args.exports.split(",") if s.strip()] if args.exports else None
        try:
            res = recompile_userland_library(
                lp.read_bytes(),
                name=lp.stem,
                target_os=args.target_os,
                out_dir=args.out_dir,
                harden=bool(args.harden),
                sharded=bool(args.sharded),
                blocks_per_shard=int(args.blocks_per_shard),
                exports=exp_list,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(asdict(res), indent=2))
        return 0 if res.passed else 1

    if args.cmd == "triage":
        from .binary_triage import triage_binary_path
        rep = triage_binary_path(args.binary_path)
        print(json.dumps(asdict(rep), indent=2))
        return 0

    if args.cmd == "benchmark":
        from .benchmark_and_repro import render_benchmark_markdown, run_reproducible_benchmarks
        rep = run_reproducible_benchmarks()
        if args.markdown:
            sys.stdout.write(render_benchmark_markdown(rep))
        else:
            print(json.dumps(rep, indent=2))
        return 0 if rep.get("passed") else 1

    if args.cmd == "proxy":
        from .parser_fuzzer_and_host_proxies import run_stdio_interposer, serve_interposer_proxy
        bt_fw = None
        if args.bt_policy is not None:
            if args.protocol != "bt_hci":
                print("error: --bt-policy is only valid with --protocol bt_hci", file=sys.stderr)
                return 2
            from .bt_hid_pqc_firewall import load_bt_zero_trust_policy
            try:
                bt_fw = load_bt_zero_trust_policy(args.bt_policy)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(f"error: invalid --bt-policy file: {exc}", file=sys.stderr)
                return 2
        if args.stdio:
            results = run_stdio_interposer(
                args.protocol,
                sys.stdin,
                audit_log_path=args.audit_log,
                pcap_path=args.pcap_out,
                bt_firewall=bt_fw,
            )
            for item in results:
                print(json.dumps(item, sort_keys=True))
            return 0
        lh, lp = args.listen.rsplit(":", 1)
        uh, up = args.upstream.rsplit(":", 1)
        serve_interposer_proxy(
            args.protocol,
            lh,
            int(lp),
            uh,
            int(up),
            audit_log_path=args.audit_log,
            pcap_path=args.pcap_out,
            bt_firewall=bt_fw,
        )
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
        from .universal_converter import load_builtin_driver
        d = load_driver(args.driver) if Path(args.driver).is_file() else load_builtin_driver(args.driver)
        if getattr(args, "backend", "c11") == "llvm-ir":
            from .llvm_ir_emit import lift_any_to_llvm_ir
            ir_res = lift_any_to_llvm_ir(d, prefix=args.prefix or "janus_ll", harden=bool(args.harden))
            Path(args.out).write_text(ir_res.ir_source, encoding="utf-8")
            print(json.dumps({
                "driver": d.name,
                "arch": ir_res.arch,
                "backend": "llvm-ir",
                "input_sha256": ir_res.input_sha256,
                "blocks": ir_res.block_count,
                "insns": ir_res.insn_count,
                "vector_ops_emitted": ir_res.vector_ops_emitted,
                "hardened": ir_res.harden,
                "cfi_targets": len(ir_res.cfi_targets),
                "out": str(Path(args.out).resolve()),
            }, indent=2))
            return 0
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
            "backend": "c11",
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

    if args.cmd == "translate":
        from .translator import translate_userland_binary
        tres = translate_userland_binary(
            args.binary_path,
            target=args.target,
            out_path=args.out,
            harden=bool(args.harden),
            backend=str(args.backend),
            verify=bool(args.verify),
            with_deps_dirs=args.with_deps,
        )
        print(json.dumps(tres.to_dict(), indent=2))
        return 0 if tres.passed else 1

    if args.cmd in ("build", "build-linux-ko"):
        return _build_selected(args)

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
            from .certifier import mutation_detected
            rep.mutation_caught = mutation_detected(rep, mut)
            print(json.dumps(asdict(rep), indent=2))
            return 0 if (rep.cases_failed == 0 and rep.mutation_caught) else 1
        if args.arch == "risc":
            reps = certify_risc_with_mutation_controls()
            print(json.dumps({k: asdict(v) for k, v in reps.items()}, indent=2))
            ok = c.risc_suite_passed(reps)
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

    if args.cmd == "batch":
        from .batch import run_batch_manifest
        summary = run_batch_manifest(
            Path(args.manifest),
            report_json=Path(args.report_json) if args.report_json else None,
            report_html=Path(args.report_html) if args.report_html else None,
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["all_passed"] else 1

    if args.cmd == "plugins":
        from .plugins import discover_plugins
        rep = discover_plugins()
        print(json.dumps({
            "lifters": {k: {"name": v.name, "abi": v.abi_version} for k, v in rep.lifters.items()},
            "shims": {k: {"name": v.name, "abi": v.abi_version} for k, v in rep.shims.items()},
            "warnings": rep.warnings,
        }, indent=2))
        return 0

    if args.cmd == "build-wasm-demo":
        from .wasm_demo_builders import build_wasm_demo
        res = build_wasm_demo(
            args.demo,
            args.out,
            out_wad_gz=args.out_wad_gz,
            rom_path=args.rom_path,
            out_gfx_gz=args.out_gfx_gz,
            work_dir=args.work_dir,
            n_shards=int(args.shards),
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "decompile":
        from .decompiler import decompile_binary_bytes
        bp = Path(args.binary_path)
        dres = decompile_binary_bytes(bp.read_bytes(), name=bp.name, strict=(not bool(args.non_strict)))
        if args.format == "c":
            out_txt = dres.pseudo_c
        elif args.format == "dot":
            out_txt = dres.dot_cfg
        elif args.format == "mermaid":
            out_txt = dres.mermaid_cfg
        else:
            out_txt = json.dumps(dres.to_dict(), indent=2) + "\n"
        if args.out:
            Path(args.out).write_text(out_txt, encoding="utf-8")
            print(json.dumps({"out": str(Path(args.out).resolve()), "format": args.format, "functions": dres.function_count, "blocks": dres.block_count, "loops": dres.loop_count}, indent=2))
        else:
            sys.stdout.write(out_txt)
        return 0

    if args.cmd == "diff":
        from .decompiler import diff_binaries
        drep = diff_binaries(args.binary_a, args.binary_b)
        txt = json.dumps(drep, indent=2) + "\n"
        if args.out:
            Path(args.out).write_text(txt, encoding="utf-8")
        print(txt, end="")
        return 0

    if args.cmd == "audit":
        from .security_audit import audit_binary_file, to_cyclonedx_15, to_sarif_210, to_slsa_provenance_v1, to_spdx_23
        rep = audit_binary_file(args.binary_path)
        written = {}
        if args.sarif:
            p = Path(args.sarif)
            p.write_text(json.dumps(to_sarif_210(rep), indent=2) + "\n", encoding="utf-8")
            written["sarif"] = str(p.resolve())
        if args.sbom_spdx:
            p = Path(args.sbom_spdx)
            p.write_text(json.dumps(to_spdx_23(rep), indent=2) + "\n", encoding="utf-8")
            written["sbom_spdx"] = str(p.resolve())
        if args.sbom_cdx:
            p = Path(args.sbom_cdx)
            p.write_text(json.dumps(to_cyclonedx_15(rep), indent=2) + "\n", encoding="utf-8")
            written["sbom_cdx"] = str(p.resolve())
        if args.provenance:
            p = Path(args.provenance)
            p.write_text(json.dumps(to_slsa_provenance_v1(rep), indent=2) + "\n", encoding="utf-8")
            written["provenance"] = str(p.resolve())
        if written:
            rep["written_artifacts"] = written
        print(json.dumps(rep, indent=2))
        return 0

    if args.cmd == "capsule":
        from .capsule import prove_native_to_wasm_capsule_handoff, verify_capsule_file
        if args.action in ("inspect", "verify"):
            if not args.capsule_path:
                print("error: capsule_path required for inspect/verify", file=sys.stderr)
                return 2
            rep = verify_capsule_file(args.capsule_path, expected_image_sha256=args.expected_image_sha256)
            print(json.dumps(rep, indent=2))
            return 0 if rep.get("verified") else 1
        rec = Path(args.receipt) if args.receipt else None
        rep = prove_native_to_wasm_capsule_handoff(receipt_path=rec)
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("passed") else 1

    if args.cmd == "debug":
        from .debugger import DapAdapter, GdbRspServer, load_debug_session
        sess = load_debug_session(args.binary_path)
        if args.dap:
            DapAdapter(sess).serve_streams(sys.stdin.buffer, sys.stdout.buffer)
            return 0
        if args.gdb:
            srv = GdbRspServer(sess, host=args.host, port=int(args.port))
            try:
                print(json.dumps({"protocol": "gdb-rsp", "host": args.host, "port": srv.port, "arch": sess.arch, "entry_va": f"0x{sess.pc:x}"}), flush=True)
                srv.serve_one(timeout=60.0)
            finally:
                srv.close()
            return 0
        print(json.dumps({"arch": sess.arch, "pc": f"0x{sess.pc:x}", "insns": len(sess.insns), "regs": sess.regs}, indent=2))
        return 0

    if args.cmd == "mcp":
        from .mcp_server import JanusMcpServer
        JanusMcpServer().serve_stdio()
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
