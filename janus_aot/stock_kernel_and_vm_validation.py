"""JANUS-AOT Pass 26: Live Upstream TianoCore EDK2/OVMF UEFI Firmware Execution
and Complete Target-OS Install Package & Toolchain Validation Suite.

Implements two clean-room, Apache-2.0, 100% Rosetta-free validation suites:

  Part 1 (`verify_live_edk2_uefi_boot`):
    - Lifts two historical drivers (`unix_v7_pdp11_aout` from 1975 Unix V7 PDP-11
      and `apple2_6502_ne2000` from 1977 Apple II MOS 6502) via `load_builtin_driver`
      + `lift_any_driver(strict=True)` + `harden_lifted_c` (`--harden`).
    - Compiles each hardened guest driver into an isolated freestanding object file
      so each retains its own CFI allowlist, stack canary, MMIO window, and loop
      budget state, and links them with a freestanding UEFI Application entrypoint
      into authentic PE32+ UEFI Applications (`Subsystem=10`, `NX_COMPAT`,
      `DYNAMIC_BASE`, valid PE CheckSum, 0 RWX sections):
        * `EFI/BOOT/BOOTX64.EFI` (x86-64, `Machine=0x8664`)
        * `EFI/BOOT/BOOTAA64.EFI` (ARM64, `Machine=0xAA64`)
    - Boots REAL unmodified upstream TianoCore EDK2/OVMF UEFI firmware installed
      locally (`/opt/homebrew/share/qemu/edk2-x86_64-code.fd` under
      `qemu-system-x86_64 -machine q35` and `/opt/homebrew/share/qemu/edk2-aarch64-code.fd`
      under `qemu-system-aarch64 -machine virt -cpu cortex-a57`, headless TCG).
    - Executes both lifted drivers in BOTH present-card and absent-card (floating
      0xFF bus) modes, emitting structured ASCII telemetry via UEFI
      `SystemTable->ConOut->OutputString` (UTF-16LE) and direct x86 COM1 (`0x3F8`),
      then shuts down cleanly via `RuntimeServices->ResetSystem(EfiResetShutdown)`.
    - Runs a live EDK2 mutation control flipping a sentinel byte inside the lifted
      PDP-11 image, booting real EDK2/OVMF, and confirming the serial validator
      fails closed on the mutated output.

  Part 2 (`verify_os_install_packages`):
    - Generates and validates target-ready install `.zip` bundles across all 6
      major OS ecosystems via `convert_driver` + `generate_install_package`:
        1. Linux DKMS (`linux_x86_64`, `linux_arm64`): `dkms.conf`, `Makefile`,
           `bash -n` on `install_dkms.sh`, `clang -fsyntax-only` on packaged DKMS
           C (with minimal kernel header stubs), and `.ko` W^X audit.
        2. Windows `.inf` + `pnputil` (`win_x86_64`, `win_arm64`): `.inf` required
           sections, `.sys` PE32+ HVCI W^X audit, and `install_windows.ps1` checks.
        3. FreeBSD `bsd.kmod.mk` (`freebsd_x86_64`, `freebsd_arm64`): `Makefile`,
           `bash -n` on `install_freebsd.sh`, and `.ko` `ELFOSABI_FREEBSD` W^X audit.
        4. Solaris / illumos DDI (`solaris_sparc64`): `Makefile`, `bash -n` on
           `install_solaris.sh`, and ELF64 MSB W^X audit.
        5. Android GKI Kleaf/Bazel (`android_gki_arm64`) + Vendor HAL Soong
           (`android_hal_arm64`): `BUILD.bazel`, `Kbuild`, `Android.bp`, VINTF XML
           parsing (`xml.etree.ElementTree`), `bash -n` on ADB scripts, and `.ko`/`.so`
           W^X audits.
        6. macOS DriverKit `.dext` (`macos_dext_arm64`) + WebAssembly Runner
           (`wasm32_sandbox`): `Info.plist` (`plistlib`) + Mach-O W^X audit for
           `.dext`, plus LIVE `node run_node.mjs` execution of the extracted WASM
           install bundle.
    - Runs mutation controls verifying that corrupted `.inf`, `dkms.conf`, and
      `vintf_manifest.xml` packages fail closed.

Clean-room Apache-2.0 implementation. 100% Rosetta-free, zero Modal.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET
import zipfile

import pefile

from .android_shims import audit_android_driver
from .builder import audit_sys_binary
from .lift_6502 import APPLE2_ARP_SENTINEL
from .lift_pdp11 import UNIX_V7_ARP_SENTINEL
from .lift_x86 import LiftResult
from .linux_shims import audit_linux_ko
from .macos_shims import audit_macos_macho
from .solaris_shims import audit_solaris_module
from .unix_bsd_oglinux import audit_freebsd_ko
from .universal_converter import convert_driver, lift_any_driver, load_builtin_driver
from .universal_hardening_and_raw_flash import HardeningPolicy, harden_lifted_c
from .wasm_and_packaging import audit_wasm_module, generate_install_package
from .win_os_shims import audit_win_os_shim_sys


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_SUBSYSTEM_EFI_APPLICATION = 10
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

EDK2_X86_64_CODE_PATH = Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd")
EDK2_AARCH64_CODE_PATH = Path("/opt/homebrew/share/qemu/edk2-aarch64-code.fd")

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

EVIDENCE_BOUNDARY: Dict[str, Any] = {
    "live_verified_on_this_host": [
        (
            "Real unmodified upstream TianoCore EDK2/OVMF x86-64 UEFI firmware "
            "(/opt/homebrew/share/qemu/edk2-x86_64-code.fd) running under "
            "qemu-system-x86_64 (TCG, 100% Rosetta-free) booting EFI/BOOT/BOOTX64.EFI "
            "and executing hardened lifted 1975 Unix V7 PDP-11 and 1977 Apple II 6502 "
            "drivers in present-card and absent-card modes."
        ),
        (
            "Real unmodified upstream TianoCore EDK2 ARM64 UEFI firmware "
            "(/opt/homebrew/share/qemu/edk2-aarch64-code.fd) running under "
            "qemu-system-aarch64 (virt, cortex-a57, TCG, 100% Rosetta-free) booting "
            "EFI/BOOT/BOOTAA64.EFI and executing the same hardened lifted drivers."
        ),
        (
            "Live EDK2/OVMF mutation control confirming a 1-byte sentinel flip inside "
            "the lifted PDP-11 driver image propagates through real TianoCore firmware "
            "serial output and causes the live validator to fail closed."
        ),
        (
            "Live Node.js execution of the extracted wasm32_sandbox install package "
            "(node run_node.mjs) verifying out-of-the-box execution of the packaged "
            "WebAssembly module and ARP sentinel output."
        ),
        (
            "Structural, shell syntax (bash -n), XML (ElementTree), plist (plistlib), "
            "C syntax (clang -fsyntax-only against kernel header stubs), and binary "
            "W^X / PE32+ / ELF / Mach-O audits across all 6 OS install ecosystems "
            "plus fail-closed package mutation controls."
        ),
    ],
    "requires_external_target_os_environment": [
        (
            "Production Linux DKMS, FreeBSD kldload, Solaris add_drv, and Android GKI "
            "insmod activation require compilation or linkage against the exact target "
            "running kernel headers / vermagic / KMI symbol CRCs."
        ),
        (
            "Production Windows kernel loading (pnputil / SCM) requires WHQL / KMCS "
            "attestation signing or local testsigning mode with a trusted test certificate."
        ),
        (
            "Production macOS DriverKit (.dext) activation requires Apple Developer "
            "DriverKit code signing and approved com.apple.developer.driverkit entitlements."
        ),
    ],
    "rosetta_free": True,
    "modal_used": False,
}


# ---------------------------------------------------------------------------
# Toolchain Discovery Helpers
# ---------------------------------------------------------------------------

def _find_llvm_clang() -> str:
    for cand in (
        Path("/opt/homebrew/opt/llvm/bin/clang"),
        Path("/usr/local/opt/llvm/bin/clang"),
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No LLVM clang found at /opt/homebrew/opt/llvm/bin/clang or on PATH")


def _find_lld_link() -> str:
    for cand in (
        Path("/opt/homebrew/bin/lld-link"),
        Path("/opt/homebrew/opt/lld/bin/lld-link"),
        Path("/opt/homebrew/opt/llvm/bin/lld-link"),
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("lld-link")
    if found:
        return found
    raise RuntimeError("No lld-link found at /opt/homebrew/bin/lld-link or on PATH")


def _find_qemu(arch: str) -> str:
    binary = "qemu-system-x86_64" if arch == "x86_64" else "qemu-system-aarch64"
    cand = Path("/opt/homebrew/bin") / binary
    if cand.is_file():
        return str(cand)
    found = shutil.which(binary)
    if found:
        return found
    raise RuntimeError(f"QEMU binary {binary!r} not found")


def _find_edk2_firmware(arch: str) -> Path:
    fw = EDK2_X86_64_CODE_PATH if arch == "x86_64" else EDK2_AARCH64_CODE_PATH
    if not fw.is_file():
        raise RuntimeError(f"TianoCore EDK2 firmware not found at {fw}")
    return fw


def _find_node() -> str:
    for cand in (Path("/opt/homebrew/bin/node"), Path("/usr/local/bin/node")):
        if cand.is_file():
            return str(cand)
    found = shutil.which("node")
    if found:
        return found
    raise RuntimeError("No node runtime found on PATH")


def _find_bash() -> str:
    for cand in (Path("/bin/bash"), Path("/opt/homebrew/bin/bash")):
        if cand.is_file():
            return str(cand)
    found = shutil.which("bash")
    if found:
        return found
    raise RuntimeError("No bash shell found")


def _run_cmd(
    cmd: Sequence[str],
    label: str,
    *,
    cwd: Optional[Path] = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\n"
            f"STDERR:\n{proc.stderr}"
        )
    return proc


# ---------------------------------------------------------------------------
# Part 1: Live Real TianoCore EDK2/OVMF UEFI Firmware Execution
# ---------------------------------------------------------------------------

@dataclass
class UefiAppAudit:
    path: str
    target_arch: str
    machine: str
    pe_magic: str
    subsystem: int
    checksum_valid: bool
    nx_compat: bool
    dynamic_base: bool
    wx_clean: bool
    rwx_sections: List[str]
    section_count: int
    entry_rva: str
    exported_symbols: List[str]
    size_bytes: int
    sha256: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def audit_uefi_application(efi_path: str | Path, expected_arch: str = "x86_64") -> UefiAppAudit:
    """Audit a PE32+ UEFI Application (.efi, Subsystem=10, W^X clean, valid checksum)."""
    p = Path(efi_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    expected_machine = (
        IMAGE_FILE_MACHINE_AMD64 if expected_arch == "x86_64" else IMAGE_FILE_MACHINE_ARM64
    )

    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return UefiAppAudit(
            path=str(p),
            target_arch=expected_arch,
            machine="0x0000",
            pe_magic="0x0000",
            subsystem=0,
            checksum_valid=False,
            nx_compat=False,
            dynamic_base=False,
            wx_clean=False,
            rwx_sections=[],
            section_count=0,
            entry_rva="0x0",
            exported_symbols=[],
            size_bytes=len(raw),
            sha256=sha,
            valid=False,
            errors=[f"PE32+ parse failed: {exc}"],
        )

    mach = int(pe.FILE_HEADER.Machine)
    magic = int(pe.OPTIONAL_HEADER.Magic)
    subsys = int(pe.OPTIONAL_HEADER.Subsystem)
    dll_chars = int(pe.OPTIONAL_HEADER.DllCharacteristics)
    entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)

    if mach != expected_machine:
        errors.append(f"Machine 0x{mach:04x} != expected 0x{expected_machine:04x} ({expected_arch})")
    if magic != 0x20B:
        errors.append(f"OptionalHeader.Magic 0x{magic:04x} != PE32+ (0x020b)")
    if subsys != IMAGE_SUBSYSTEM_EFI_APPLICATION:
        errors.append(
            f"Subsystem {subsys} != IMAGE_SUBSYSTEM_EFI_APPLICATION ({IMAGE_SUBSYSTEM_EFI_APPLICATION})"
        )
    if entry_rva == 0:
        errors.append("AddressOfEntryPoint is 0")

    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE32+ CheckSum verification failed")

    nx_compat = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    dyn_base = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    if not nx_compat:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT")
    if not dyn_base:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE")

    rwx_sections = [
        s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE)
        and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx_sections:
        errors.append(f"UEFI W^X violation: RWX sections present: {rwx_sections}")

    exported: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exported.append(exp.name.decode("latin-1", errors="replace"))
    if "efi_main" not in exported:
        errors.append("Missing required UEFI export 'efi_main'")

    return UefiAppAudit(
        path=str(p),
        target_arch=expected_arch,
        machine=f"0x{mach:04x}",
        pe_magic=f"0x{magic:04x}",
        subsystem=subsys,
        checksum_valid=csum_ok,
        nx_compat=nx_compat,
        dynamic_base=dyn_base,
        wx_clean=(len(rwx_sections) == 0),
        rwx_sections=rwx_sections,
        section_count=len(pe.sections),
        entry_rva=f"0x{entry_rva:x}",
        exported_symbols=sorted(exported),
        size_bytes=len(raw),
        sha256=sha,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _dp8390_guest_unit_c(
    lift: LiftResult,
    *,
    fn_name: str,
    mmio_window_base: int,
    mmio_window_size: int,
    mmio_reg_base: int,
    stack_base: int,
    stack_size: int,
    scratch_base: int,
    scratch_size: int,
    cpu_type: str,
    extra_cpu_init: str,
    import_sig: str,
    import_body: str,
    ret_extract_c: str,
) -> str:
    """Wrap one hardened lifted guest driver in an isolated freestanding C translation unit."""
    pfx = lift.prefix
    upfx = pfx.upper()
    mmio_min = mmio_window_base
    mmio_max = mmio_window_base + mmio_window_size - 1
    return f'''/* JANUS-AOT Freestanding UEFI Guest Translation Unit ({lift.driver_name} / {lift.arch}) */
#define JANUS_NO_MUSTTAIL 1
{lift.c_source}

typedef struct janus_uefi_dp8390 {{
    int      present;
    uint8_t  cr;
    uint8_t  pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6];
    uint8_t  mar[8];
    uint8_t  sram[65536];
    uint8_t  tx_frame[256];
    uint32_t tx_len;
    uint32_t tx_count;
}} janus_uefi_dp8390_t;

static janus_uefi_dp8390_t g_uefi_nic;
static uint8_t g_uefi_img_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_uefi_stack_ram[0x4000];
static uint8_t g_uefi_scratch_ram[0x4000];
static janus_bus_t g_uefi_bus;
static {cpu_type} g_uefi_cpu;

static void _uefi_zero(void *ptr, size_t n) {{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}}

static void _uefi_dp8390_init(janus_uefi_dp8390_t *hw, int present) {{
    _uefi_zero(hw, sizeof(*hw));
    hw->present = present ? 1 : 0;
    hw->cr = 0x21u;
    hw->isr = present ? 0x00u : 0xFFu;
}}

static uint32_t _uefi_dp8390_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)bus;
    (void)width;
    if (!g_uefi_nic.present) {{
        return 0xFFu;
    }}
    if (addr < {mmio_reg_base:#x}u || addr > ({mmio_reg_base:#x}u + 0x0Fu)) {{
        return 0xFFu;
    }}
    uint32_t off = addr - {mmio_reg_base:#x}u;
    int page = (g_uefi_nic.cr >> 6) & 3;
    if (off == 0x0Fu && g_uefi_nic.rbcr > 0u) {{
        uint8_t b0 = g_uefi_nic.sram[g_uefi_nic.rsar & 0xFFFFu];
        g_uefi_nic.rsar = (uint16_t)(g_uefi_nic.rsar + 1u);
        g_uefi_nic.rbcr = (uint16_t)(g_uefi_nic.rbcr - 1u);
        if (g_uefi_nic.rbcr == 0u) g_uefi_nic.isr |= 0x40u;
        return (uint32_t)b0;
    }}
    if (off == 0x00u) return g_uefi_nic.cr;
    if (page == 0) {{
        switch (off) {{
            case 0x03u: return g_uefi_nic.bnry;
            case 0x04u: return 0x01u;
            case 0x07u: return g_uefi_nic.isr;
            case 0x08u: return (uint32_t)(g_uefi_nic.rsar & 0xFFu);
            case 0x09u: return (uint32_t)(g_uefi_nic.rsar >> 8);
            case 0x0Cu: return 0x01u;
            default: return 0u;
        }}
    }} else if (page == 1) {{
        if (off >= 0x01u && off <= 0x06u) return g_uefi_nic.par[off - 1u];
        if (off == 0x07u) return g_uefi_nic.curr;
        if (off >= 0x08u && off <= 0x0Fu) return g_uefi_nic.mar[off - 8u];
    }}
    return 0u;
}}

static void _uefi_dp8390_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)bus;
    (void)width;
    if (!g_uefi_nic.present) {{
        return;
    }}
    if (addr < {mmio_reg_base:#x}u || addr > ({mmio_reg_base:#x}u + 0x0Fu)) {{
        return;
    }}
    uint32_t off = addr - {mmio_reg_base:#x}u;
    int page = (g_uefi_nic.cr >> 6) & 3;
    if (off == 0x0Fu && g_uefi_nic.rbcr > 0u) {{
        g_uefi_nic.sram[g_uefi_nic.rsar & 0xFFFFu] = (uint8_t)(val & 0xFFu);
        g_uefi_nic.rsar = (uint16_t)(g_uefi_nic.rsar + 1u);
        g_uefi_nic.rbcr = (uint16_t)(g_uefi_nic.rbcr - 1u);
        if (g_uefi_nic.rbcr == 0u) g_uefi_nic.isr |= 0x40u;
        return;
    }}
    if (off == 0x00u) {{
        uint8_t v = (uint8_t)val;
        g_uefi_nic.cr = v;
        if (v & 0x01u) g_uefi_nic.isr |= 0x80u;
        if (v & 0x02u) g_uefi_nic.isr &= (uint8_t)~0x80u;
        if (v & 0x04u) {{
            uint32_t start_addr = ((uint32_t)g_uefi_nic.tpsr) << 8;
            uint32_t len = (uint32_t)g_uefi_nic.tbcr;
            if (len > sizeof(g_uefi_nic.tx_frame)) len = (uint32_t)sizeof(g_uefi_nic.tx_frame);
            if (len > 0u && start_addr + len <= sizeof(g_uefi_nic.sram)) {{
                for (uint32_t i = 0; i < len; ++i) {{
                    g_uefi_nic.tx_frame[i] = g_uefi_nic.sram[start_addr + i];
                }}
                g_uefi_nic.tx_len = len;
                g_uefi_nic.tx_count++;
            }}
            g_uefi_nic.cr &= (uint8_t)~0x04u;
            g_uefi_nic.isr |= 0x02u;
        }}
        return;
    }}
    if (page == 0) {{
        switch (off) {{
            case 0x01u: g_uefi_nic.pstart = (uint8_t)val; break;
            case 0x02u: g_uefi_nic.pstop  = (uint8_t)val; break;
            case 0x03u: g_uefi_nic.bnry   = (uint8_t)val; break;
            case 0x04u: g_uefi_nic.tpsr   = (uint8_t)val; break;
            case 0x05u: g_uefi_nic.tbcr   = (uint16_t)((g_uefi_nic.tbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x06u: g_uefi_nic.tbcr   = (uint16_t)((g_uefi_nic.tbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x07u: g_uefi_nic.isr   &= (uint8_t)~val; break;
            case 0x08u: g_uefi_nic.rsar   = (uint16_t)((g_uefi_nic.rsar & 0xFF00u) | (val & 0xFFu)); break;
            case 0x09u: g_uefi_nic.rsar   = (uint16_t)((g_uefi_nic.rsar & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0Au: g_uefi_nic.rbcr   = (uint16_t)((g_uefi_nic.rbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x0Bu: g_uefi_nic.rbcr   = (uint16_t)((g_uefi_nic.rbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0Cu: g_uefi_nic.rcr    = (uint8_t)val; break;
            case 0x0Du: g_uefi_nic.tcr    = (uint8_t)val; break;
            case 0x0Eu: g_uefi_nic.dcr    = (uint8_t)val; break;
            case 0x0Fu: g_uefi_nic.imr    = (uint8_t)val; break;
            default: break;
        }}
    }} else if (page == 1) {{
        if (off >= 0x01u && off <= 0x06u) g_uefi_nic.par[off - 1u] = (uint8_t)val;
        else if (off == 0x07u) g_uefi_nic.curr = (uint8_t)val;
        else if (off >= 0x08u && off <= 0x0Fu) g_uefi_nic.mar[off - 8u] = (uint8_t)val;
    }}
}}

static void _uefi_on_import({import_sig}) {{
    {import_body}
}}

int32_t {fn_name}(int card_present, uint8_t *out_frame, uint32_t *out_len, int32_t *out_harden_err) {{
    _uefi_dp8390_init(&g_uefi_nic, card_present);
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) {{
        g_uefi_img_ram[i] = {pfx}_image_bytes[i];
    }}
    _uefi_zero(g_uefi_stack_ram, sizeof(g_uefi_stack_ram));
    _uefi_zero(g_uefi_scratch_ram, sizeof(g_uefi_scratch_ram));
    _uefi_zero(&g_uefi_bus, sizeof(g_uefi_bus));
    _uefi_zero(&g_uefi_cpu, sizeof(g_uefi_cpu));

    janus_harden_reset();
    janus_harden_set_mmio_window({mmio_min:#x}ULL, {mmio_max:#x}ULL);

    g_uefi_bus.user_ctx = &g_uefi_nic;
    g_uefi_bus.mmio_read = _uefi_dp8390_read;
    g_uefi_bus.mmio_write = _uefi_dp8390_write;
    janus_bus_map(&g_uefi_bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_uefi_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_uefi_bus, {stack_base:#x}u, {stack_size:#x}u, g_uefi_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_uefi_bus, {scratch_base:#x}u, {scratch_size:#x}u, g_uefi_scratch_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_uefi_bus, {mmio_window_base:#x}u, {mmio_window_size:#x}u, (uint8_t *)0, JANUS_MEM_MMIO);

    g_uefi_cpu.bus = &g_uefi_bus;
    g_uefi_cpu.on_import = _uefi_on_import;
{extra_cpu_init}
    {pfx}_call(&g_uefi_cpu, {upfx}_ENTRY_VA);

    if (out_harden_err) {{
        *out_harden_err = (int32_t)janus_harden_last_error();
    }}
    if (out_len) {{
        *out_len = g_uefi_nic.tx_len;
    }}
    if (out_frame && g_uefi_nic.tx_len > 0u) {{
        uint32_t n = g_uefi_nic.tx_len;
        if (n > 256u) n = 256u;
        for (uint32_t i = 0; i < n; ++i) out_frame[i] = g_uefi_nic.tx_frame[i];
    }}
{ret_extract_c}
}}
'''


def _uefi_main_c() -> str:
    """Return the clean-room freestanding UEFI Application entrypoint C source."""
    return r'''/* JANUS-AOT Clean-Room Freestanding UEFI Application Harness (x86-64 & ARM64)
 * Executes hardened lifted 1975 Unix V7 PDP-11 and 1977 Apple II 6502 drivers
 * live inside upstream TianoCore EDK2/OVMF UEFI firmware.
 */
#include <stdint.h>
#include <stddef.h>

extern int32_t janus_uefi_run_pdp11(
    int card_present, uint8_t *out_frame, uint32_t *out_len, int32_t *out_harden_err);
extern int32_t janus_uefi_run_6502(
    int card_present, uint8_t *out_frame, uint32_t *out_len, int32_t *out_harden_err);

/* Freestanding memory primitives so lld-link /NODEFAULTLIB needs zero CRT */
void *memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) d[i] = v;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

/* Minimal UEFI 2.x ABI definitions (identical 64-bit layout on x86-64 & AArch64) */
typedef uint64_t EFI_STATUS;
typedef uint16_t CHAR16;

typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    EFI_STATUS (*Reset)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, uint8_t ExtendedVerification);
    EFI_STATUS (*OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, const CHAR16 *String);
};

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void *GetTime;
    void *SetTime;
    void *GetWakeupTime;
    void *SetWakeupTime;
    void *SetVirtualAddressMap;
    void *ConvertPointer;
    void *GetVariable;
    void *GetNextVariableName;
    void *SetVariable;
    void *GetNextHighMonotonicCount;
    void (*ResetSystem)(uint32_t ResetType, EFI_STATUS ResetStatus, size_t DataSize, void *ResetData);
} EFI_RUNTIME_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    CHAR16 *FirmwareVendor;
    uint32_t FirmwareRevision;
    void *ConsoleInHandle;
    void *ConIn;
    void *ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
    void *StandardErrorHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
    EFI_RUNTIME_SERVICES *RuntimeServices;
    void *BootServices;
} EFI_SYSTEM_TABLE;

#if defined(__x86_64__)
static inline void _x86_outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t _x86_inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void _x86_outw(uint16_t port, uint16_t val) {
    __asm__ volatile ("outw %0, %1" : : "a"(val), "Nd"(port));
}
static void _com1_write_char(char c) {
    for (uint32_t spin = 0; spin < 100000u; ++spin) {
        if (_x86_inb(0x3FDu) & 0x20u) break;
    }
    _x86_outb(0x3F8u, (uint8_t)c);
}
static void _com1_write_line(const char *s) {
    for (size_t i = 0; s[i] != '\0'; ++i) {
        _com1_write_char(s[i]);
    }
    _com1_write_char('\r');
    _com1_write_char('\n');
}
#endif

static CHAR16 g_ucs2_buf[256];
static char g_line_buf[256];
static uint8_t g_pdp_frame[256];
static uint8_t g_a2_frame[256];

static void _uefi_conout_line(EFI_SYSTEM_TABLE *st, const char *s) {
    if (st && st->ConOut && st->ConOut->OutputString) {
        size_t o = 0;
        for (size_t i = 0; s[i] != '\0' && o < 252; ++i) {
            g_ucs2_buf[o++] = (CHAR16)(uint8_t)s[i];
        }
        g_ucs2_buf[o++] = (CHAR16)'\r';
        g_ucs2_buf[o++] = (CHAR16)'\n';
        g_ucs2_buf[o] = 0u;
        st->ConOut->OutputString(st->ConOut, g_ucs2_buf);
    }
#if defined(__x86_64__)
    _com1_write_line(s);
#endif
}

static size_t _append_str(char *dst, size_t pos, size_t cap, const char *src) {
    for (size_t i = 0; src[i] != '\0' && pos + 1 < cap; ++i) {
        dst[pos++] = src[i];
    }
    dst[pos] = '\0';
    return pos;
}

static size_t _append_i32(char *dst, size_t pos, size_t cap, int32_t v) {
    char tmp[16];
    uint32_t u;
    if (v < 0) {
        if (pos + 1 < cap) dst[pos++] = '-';
        u = (uint32_t)(-(int64_t)v);
    } else {
        u = (uint32_t)v;
    }
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u > 0u && n < sizeof(tmp));
    while (n > 0u && pos + 1 < cap) {
        dst[pos++] = tmp[--n];
    }
    dst[pos] = '\0';
    return pos;
}

static size_t _append_sentinel(
    char *dst, size_t pos, size_t cap,
    const uint8_t *frame, uint32_t tx_len, uint32_t start_off
) {
    if (!frame || tx_len <= start_off) {
        return _append_str(dst, pos, cap, "NONE");
    }
    uint32_t i = start_off;
    while (i < tx_len && frame[i] == 0u) ++i;
    uint32_t emitted = 0u;
    for (; i < tx_len && pos + 1 < cap; ++i) {
        uint8_t b = frame[i];
        if (b >= 32u && b <= 126u) {
            dst[pos++] = (char)b;
            emitted++;
        } else {
            break;
        }
    }
    if (emitted == 0u) {
        return _append_str(dst, pos, cap, "NONE");
    }
    dst[pos] = '\0';
    return pos;
}

static void _emit_present_line(
    EFI_SYSTEM_TABLE *st,
    const char *tag,
    int32_t rc,
    uint32_t tx_len,
    int32_t harden_err,
    const uint8_t *frame,
    uint32_t sentinel_off
) {
    size_t pos = 0;
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), tag);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), ": rc=");
    pos = _append_i32(g_line_buf, pos, sizeof(g_line_buf), rc);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), " tx_len=");
    pos = _append_i32(g_line_buf, pos, sizeof(g_line_buf), (int32_t)tx_len);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), " harden_err=");
    pos = _append_i32(g_line_buf, pos, sizeof(g_line_buf), harden_err);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), " sentinel=");
    pos = _append_sentinel(g_line_buf, pos, sizeof(g_line_buf), frame, tx_len, sentinel_off);
    _uefi_conout_line(st, g_line_buf);
}

static void _emit_absent_line(
    EFI_SYSTEM_TABLE *st,
    const char *tag,
    int32_t rc,
    uint32_t tx_len
) {
    size_t pos = 0;
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), tag);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), ": rc=");
    pos = _append_i32(g_line_buf, pos, sizeof(g_line_buf), rc);
    pos = _append_str(g_line_buf, pos, sizeof(g_line_buf), " tx_len=");
    pos = _append_i32(g_line_buf, pos, sizeof(g_line_buf), (int32_t)tx_len);
    _uefi_conout_line(st, g_line_buf);
}

__declspec(dllexport) EFI_STATUS efi_main(void *ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    uint32_t pdp_len = 0u, pdp_abs_len = 0u;
    uint32_t a2_len = 0u, a2_abs_len = 0u;
    int32_t pdp_herr = 0, pdp_abs_herr = 0;
    int32_t a2_herr = 0, a2_abs_herr = 0;

    _uefi_conout_line(SystemTable, "JANUS_EDK2_LIVE_START");

    int32_t pdp_rc = janus_uefi_run_pdp11(1, g_pdp_frame, &pdp_len, &pdp_herr);
    _emit_present_line(
        SystemTable, "JANUS_EDK2_PDP11_PRESENT",
        pdp_rc, pdp_len, pdp_herr, g_pdp_frame, 35u
    );

    int32_t pdp_abs_rc = janus_uefi_run_pdp11(0, (uint8_t *)0, &pdp_abs_len, &pdp_abs_herr);
    _emit_absent_line(SystemTable, "JANUS_EDK2_PDP11_ABSENT", pdp_abs_rc, pdp_abs_len);

    int32_t a2_rc = janus_uefi_run_6502(1, g_a2_frame, &a2_len, &a2_herr);
    _emit_present_line(
        SystemTable, "JANUS_EDK2_6502_PRESENT",
        a2_rc, a2_len, a2_herr, g_a2_frame, 36u
    );

    int32_t a2_abs_rc = janus_uefi_run_6502(0, (uint8_t *)0, &a2_abs_len, &a2_abs_herr);
    _emit_absent_line(SystemTable, "JANUS_EDK2_6502_ABSENT", a2_abs_rc, a2_abs_len);

    _uefi_conout_line(SystemTable, "JANUS_EDK2_LIVE_DONE");

    /* Clean UEFI RuntimeServices shutdown (EfiResetShutdown = 2) */
    if (SystemTable && SystemTable->RuntimeServices && SystemTable->RuntimeServices->ResetSystem) {
        SystemTable->RuntimeServices->ResetSystem(2u, 0ULL, 0u, (void *)0);
    }

#if defined(__x86_64__)
    /* Fallback QEMU ACPI PM shutdown */
    _x86_outw(0x604u, 0x2000u);
    _x86_outw(0xB004u, 0x2000u);
    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
#elif defined(__aarch64__)
    /* Fallback ARM64 PSCI SYSTEM_OFF (0x84000008) */
    register uint64_t x0 __asm__("x0") = 0x84000008ULL;
    __asm__ volatile ("hvc #0" : "+r"(x0));
    for (;;) {
        __asm__ volatile ("wfi");
    }
#endif
    return 0ULL;
}
'''


def _mutate_pdp11_sentinel_in_c(c_source: str) -> str:
    """Flip the ASCII byte '5' (0x35) to 'X' (0x58) inside the lifted PDP-11 image array."""
    needle = "0x31, 0x39, 0x37, 0x35, 0x21"  # "1975!"
    replacement = "0x31, 0x39, 0x37, 0x58, 0x21"  # "197X!"
    if needle in c_source:
        return c_source.replace(needle, replacement, 1)
    # Fallback regex in case line break splits the 5 bytes
    pattern = re.compile(
        r"0x31\s*,\s*0x39\s*,\s*0x37\s*,\s*0x35\s*,\s*0x21",
        flags=re.S,
    )
    mutated, count = pattern.subn(
        lambda m: m.group(0).replace("0x35", "0x58"),
        c_source,
        count=1,
    )
    if count != 1:
        raise RuntimeError("Could not locate '1975!' sentinel byte sequence in lifted PDP-11 C")
    return mutated


def build_uefi_live_validation_efi(
    pdp11_lift: LiftResult,
    apple2_lift: LiftResult,
    out_dir: Path,
    *,
    target_arch: str = "x86_64",
    mutate_pdp11_sentinel: bool = False,
) -> Tuple[Path, UefiAppAudit]:
    """Compile and link a freestanding PE32+ UEFI Application (.efi) for x86_64 or arm64."""
    if target_arch not in ("x86_64", "arm64"):
        raise ValueError(f"Unsupported UEFI target_arch {target_arch!r}; expected 'x86_64' or 'arm64'")

    out_dir.mkdir(parents=True, exist_ok=True)
    pdp_c = _dp8390_guest_unit_c(
        pdp11_lift,
        fn_name="janus_uefi_run_pdp11",
        mmio_window_base=0x0000E000,
        mmio_window_size=0x00002000,
        mmio_reg_base=0x0000E300,
        stack_base=0x0000C000,
        stack_size=0x00001800,
        scratch_base=0x00008000,
        scratch_size=0x00004000,
        cpu_type="janus_pdp11_cpu_t",
        extra_cpu_init="    g_uefi_cpu.r[6] = 0xD000u;",
        import_sig="janus_pdp11_cpu_t *c, uint32_t import_id, const char *name",
        import_body="(void)import_id; (void)name; c->r[0] = 0u;",
        ret_extract_c=(
            "    int32_t raw_rc = (int32_t)(int16_t)g_uefi_cpu.r[0];\n"
            "    return (raw_rc < 0) ? -19 : raw_rc;"
        ),
    )
    if mutate_pdp11_sentinel:
        pdp_c = _mutate_pdp11_sentinel_in_c(pdp_c)

    a2_c = _dp8390_guest_unit_c(
        apple2_lift,
        fn_name="janus_uefi_run_6502",
        mmio_window_base=0x0000C000,
        mmio_window_size=0x00000300,
        mmio_reg_base=0x0000C0B0,
        stack_base=0x00000000,
        stack_size=0x00000300,
        scratch_base=0x00004000,
        scratch_size=0x00004000,
        cpu_type="janus_6502_cpu_t",
        extra_cpu_init="    g_uefi_cpu.sp = 0xFDu;",
        import_sig="janus_6502_cpu_t *c, uint32_t import_id, const char *name",
        import_body="(void)import_id; (void)name; c->a = 0u;",
        ret_extract_c=(
            "    if (g_uefi_cpu.a == 0xFFu || (g_uefi_cpu.p & 1u) != 0u) return -19;\n"
            "    return (int32_t)(uint32_t)g_uefi_cpu.a;"
        ),
    )
    main_c = _uefi_main_c()

    pdp_path = out_dir / "pdp11_guest.c"
    a2_path = out_dir / "apple2_guest.c"
    main_path = out_dir / "uefi_main.c"
    pdp_obj = out_dir / "pdp11_guest.obj"
    a2_obj = out_dir / "apple2_guest.obj"
    main_obj = out_dir / "uefi_main.obj"

    efi_name = "BOOTX64.EFI" if target_arch == "x86_64" else "BOOTAA64.EFI"
    efi_path = out_dir / efi_name

    pdp_path.write_text(pdp_c, encoding="utf-8")
    a2_path.write_text(a2_c, encoding="utf-8")
    main_path.write_text(main_c, encoding="utf-8")

    clang = _find_llvm_clang()
    lld_link = _find_lld_link()

    if target_arch == "x86_64":
        triple = "x86_64-pc-windows-msvc"
        arch_flags = ["-mno-red-zone", "-mno-stack-arg-probe"]
        lld_mach = "/machine:x64"
    else:
        triple = "aarch64-pc-windows-msvc"
        arch_flags = ["-mno-stack-arg-probe"]
        lld_mach = "/machine:arm64"

    common_cflags = [
        clang,
        "-x",
        "c",
        f"--target={triple}",
        "-O2",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
        *arch_flags,
    ]

    for src_p, obj_p, label in (
        (pdp_path, pdp_obj, f"UEFI clang pdp11 ({target_arch})"),
        (a2_path, a2_obj, f"UEFI clang 6502 ({target_arch})"),
        (main_path, main_obj, f"UEFI clang main ({target_arch})"),
    ):
        _run_cmd([*common_cflags, "-c", str(src_p), "-o", str(obj_p)], label)

    _run_cmd(
        [
            lld_link,
            lld_mach,
            "/SUBSYSTEM:EFI_APPLICATION",
            "/ENTRY:efi_main",
            "/NODEFAULTLIB",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/OPT:REF",
            "/TIMESTAMP:0",
            "/BREPRO",
            "/EXPORT:efi_main",
            f"/OUT:{efi_path}",
            str(main_obj),
            str(pdp_obj),
            str(a2_obj),
        ],
        f"UEFI lld-link ({target_arch})",
    )

    # Stamp authentic PE32+ CheckSum into OptionalHeader (+0x40)
    ba = bytearray(efi_path.read_bytes())
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, 0)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    csum = pe_tmp.generate_checksum() & 0xFFFFFFFF
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, csum)
    efi_path.write_bytes(bytes(ba))

    audit = audit_uefi_application(efi_path, expected_arch=target_arch)
    return efi_path, audit


def validate_edk2_serial_log(
    serial_text: str,
    *,
    expected_pdp11_sentinel: str,
    expected_6502_sentinel: str,
) -> Dict[str, Any]:
    """Parse and strictly validate live TianoCore EDK2 serial telemetry."""
    cleaned = ANSI_ESCAPE_RE.sub("", serial_text).replace("\r", "")
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]

    expected_lines = {
        "start": "JANUS_EDK2_LIVE_START",
        "pdp11_present": (
            f"JANUS_EDK2_PDP11_PRESENT: rc=60 tx_len=60 harden_err=0 "
            f"sentinel={expected_pdp11_sentinel}"
        ),
        "pdp11_absent": "JANUS_EDK2_PDP11_ABSENT: rc=-19 tx_len=0",
        "6502_present": (
            f"JANUS_EDK2_6502_PRESENT: rc=60 tx_len=60 harden_err=0 "
            f"sentinel={expected_6502_sentinel}"
        ),
        "6502_absent": "JANUS_EDK2_6502_ABSENT: rc=-19 tx_len=0",
        "done": "JANUS_EDK2_LIVE_DONE",
    }

    observed_markers: List[str] = []
    seen_set = set()
    for ln in lines:
        if "JANUS_EDK2_" in ln:
            idx = ln.find("JANUS_EDK2_")
            marker = ln[idx:].strip()
            if marker not in seen_set:
                seen_set.add(marker)
                observed_markers.append(marker)

    errors: List[str] = []
    for key, exp in expected_lines.items():
        if exp not in seen_set:
            errors.append(f"Missing expected EDK2 marker ({key}): {exp!r}")

    return {
        "valid": len(errors) == 0,
        "observed_markers": observed_markers,
        "expected_markers": list(expected_lines.values()),
        "errors": errors,
    }


def run_live_edk2_qemu(
    efi_path: Path,
    work_dir: Path,
    *,
    target_arch: str = "x86_64",
    timeout_seconds: int = 30,
) -> Dict[str, Any]:
    """Boot a PE32+ .efi application inside real upstream TianoCore EDK2 under QEMU TCG."""
    qemu = _find_qemu(target_arch)
    edk2_fw = _find_edk2_firmware(target_arch)

    esp_dir = work_dir / f"esp_{target_arch}"
    boot_dir = esp_dir / "EFI" / "BOOT"
    boot_dir.mkdir(parents=True, exist_ok=True)
    efi_name = "BOOTX64.EFI" if target_arch == "x86_64" else "BOOTAA64.EFI"
    staged_efi = boot_dir / efi_name
    shutil.copyfile(efi_path, staged_efi)
    # Fallback UEFI Shell startup script in case BDS drops to shell
    (esp_dir / "startup.nsh").write_text(f"\\EFI\\BOOT\\{efi_name}\r\n", encoding="ascii")

    serial_log = work_dir / f"serial_{target_arch}.log"
    if serial_log.exists():
        serial_log.unlink()

    if target_arch == "x86_64":
        cmd = [
            qemu,
            "-machine",
            "q35",
            "-m",
            "256M",
            "-net",
            "none",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={edk2_fw}",
            "-drive",
            f"format=raw,file=fat:rw:{esp_dir}",
            "-serial",
            f"file:{serial_log}",
        ]
    else:
        cmd = [
            qemu,
            "-machine",
            "virt",
            "-cpu",
            "cortex-a57",
            "-m",
            "256M",
            "-net",
            "none",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={edk2_fw}",
            "-drive",
            f"if=none,id=esp0,format=raw,file=fat:rw:{esp_dir}",
            "-device",
            "virtio-blk-pci,drive=esp0",
            "-serial",
            f"file:{serial_log}",
        ]

    t0 = time.monotonic()
    timed_out = False
    returncode = 0
    stderr_text = ""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        returncode = proc.returncode
        stderr_text = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = -1
        stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    elapsed = round(time.monotonic() - t0, 3)

    serial_text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.is_file() else ""
    return {
        "target_arch": target_arch,
        "qemu_binary": qemu,
        "edk2_firmware": str(edk2_fw),
        "edk2_firmware_sha256": hashlib.sha256(edk2_fw.read_bytes()).hexdigest(),
        "efi_boot_path": f"EFI/BOOT/{efi_name}",
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": elapsed,
        "serial_bytes": len(serial_text.encode("utf-8")),
        "serial_text": serial_text,
        "stderr": stderr_text.strip()[:500],
    }


def verify_live_edk2_uefi_boot() -> Dict[str, Any]:
    """Build and live-boot real TianoCore EDK2/OVMF UEFI apps (x86-64 + ARM64 + mutation control)."""
    pdp_drv = load_builtin_driver("unix_v7_pdp11_aout")
    a2_drv = load_builtin_driver("apple2_6502_ne2000")

    pdp_raw_lift = lift_any_driver(pdp_drv, prefix="pdp11_v7", strict=True)
    a2_raw_lift = lift_any_driver(a2_drv, prefix="apple2_6502", strict=True)

    pdp_hardened = harden_lifted_c(pdp_raw_lift, HardeningPolicy())
    a2_hardened = harden_lifted_c(a2_raw_lift, HardeningPolicy())

    exp_pdp_sentinel = UNIX_V7_ARP_SENTINEL.decode("ascii")
    exp_a2_sentinel = APPLE2_ARP_SENTINEL.decode("ascii")

    arch_results: Dict[str, Dict[str, Any]] = {}
    mutation_result: Dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="janus_edk2_live_") as td:
        root = Path(td)

        for arch in ("x86_64", "arm64"):
            build_dir = root / f"build_{arch}"
            efi_path, efi_audit = build_uefi_live_validation_efi(
                pdp_hardened.lift,
                a2_hardened.lift,
                build_dir,
                target_arch=arch,
                mutate_pdp11_sentinel=False,
            )
            boot = run_live_edk2_qemu(efi_path, root / f"run_{arch}", target_arch=arch, timeout_seconds=30)
            serial_val = validate_edk2_serial_log(
                boot["serial_text"],
                expected_pdp11_sentinel=exp_pdp_sentinel,
                expected_6502_sentinel=exp_a2_sentinel,
            )
            passed = bool(
                efi_audit.valid
                and (not boot["timed_out"])
                and boot["returncode"] == 0
                and serial_val["valid"]
            )
            arch_results[arch] = {
                "passed": passed,
                "efi_audit": asdict(efi_audit),
                "qemu_binary": boot["qemu_binary"],
                "edk2_firmware": boot["edk2_firmware"],
                "edk2_firmware_sha256": boot["edk2_firmware_sha256"],
                "efi_boot_path": boot["efi_boot_path"],
                "returncode": boot["returncode"],
                "timed_out": boot["timed_out"],
                "elapsed_seconds": boot["elapsed_seconds"],
                "serial_bytes": boot["serial_bytes"],
                "observed_markers": serial_val["observed_markers"],
                "validation_errors": serial_val["errors"],
            }

        # Live Mutation Control in Real x86-64 EDK2/OVMF:
        # Flip '5' -> 'X' in the lifted PDP-11 driver's ARP sentinel bytes.
        mut_dir = root / "build_x86_64_mutated"
        mut_efi, mut_audit = build_uefi_live_validation_efi(
            pdp_hardened.lift,
            a2_hardened.lift,
            mut_dir,
            target_arch="x86_64",
            mutate_pdp11_sentinel=True,
        )
        mut_boot = run_live_edk2_qemu(
            mut_efi, root / "run_x86_64_mutated", target_arch="x86_64", timeout_seconds=30
        )
        mut_val = validate_edk2_serial_log(
            mut_boot["serial_text"],
            expected_pdp11_sentinel=exp_pdp_sentinel,
            expected_6502_sentinel=exp_a2_sentinel,
        )
        mutated_sentinel_observed = any(
            "JANUS-UNIX-V7-PDP11-197X!" in m for m in mut_val["observed_markers"]
        )
        mutation_caught = bool(
            mut_audit.valid
            and (not mut_boot["timed_out"])
            and mut_boot["returncode"] == 0
            and ("JANUS_EDK2_LIVE_START" in mut_val["observed_markers"])
            and ("JANUS_EDK2_LIVE_DONE" in mut_val["observed_markers"])
            and mutated_sentinel_observed
            and (not mut_val["valid"])
            and any("pdp11_present" in e for e in mut_val["errors"])
        )
        mutation_result = {
            "passed": mutation_caught,
            "mutated_sentinel_observed": mutated_sentinel_observed,
            "validator_failed_closed": not mut_val["valid"],
            "elapsed_seconds": mut_boot["elapsed_seconds"],
            "observed_markers": mut_val["observed_markers"],
            "validation_errors": mut_val["errors"],
        }

    all_passed = (
        all(r["passed"] for r in arch_results.values())
        and bool(mutation_result.get("passed", False))
    )

    return {
        "all_passed": all_passed,
        "hardening_applied": {
            "pdp11_guards": pdp_hardened.applied_guards,
            "pdp11_cfi_targets": len(pdp_hardened.valid_cfi_targets),
            "pdp11_instrumented_blocks": pdp_hardened.instrumented_blocks,
            "6502_guards": a2_hardened.applied_guards,
            "6502_cfi_targets": len(a2_hardened.valid_cfi_targets),
            "6502_instrumented_blocks": a2_hardened.instrumented_blocks,
        },
        "expected_sentinels": {
            "unix_v7_pdp11_aout": exp_pdp_sentinel,
            "apple2_6502_ne2000": exp_a2_sentinel,
        },
        "edk2_live_boots": arch_results,
        "live_mutation_control": mutation_result,
    }


# ---------------------------------------------------------------------------
# Part 2: Complete Target-OS Install Package & Toolchain Validation
# ---------------------------------------------------------------------------

def _check_bash_syntax(script_path: Path) -> Tuple[bool, str]:
    bash = _find_bash()
    proc = subprocess.run([bash, "-n", str(script_path)], capture_output=True, text=True, timeout=15)
    return (proc.returncode == 0), (proc.stderr.strip() or proc.stdout.strip())


def _create_linux_stub_headers(stub_root: Path) -> None:
    """Create minimal clean-room <linux/*.h> syntax stubs for host clang -fsyntax-only."""
    linux_dir = stub_root / "linux"
    linux_dir.mkdir(parents=True, exist_ok=True)
    (linux_dir / "types.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n",
        encoding="utf-8",
    )
    (linux_dir / "init.h").write_text(
        "#pragma once\n"
        "#define __init\n"
        "#define __exit\n",
        encoding="utf-8",
    )
    (linux_dir / "kernel.h").write_text(
        "#pragma once\n"
        "#define KERN_INFO \"\"\n"
        "static inline int pr_info(const char *fmt, ...) { (void)fmt; return 0; }\n"
        "static inline int printk(const char *fmt, ...) { (void)fmt; return 0; }\n",
        encoding="utf-8",
    )
    (linux_dir / "io.h").write_text("#pragma once\n", encoding="utf-8")
    (linux_dir / "module.h").write_text(
        "#pragma once\n"
        "#define module_init(fn) typedef int _janus_init_t\n"
        "#define module_exit(fn) typedef int _janus_exit_t\n"
        "#define MODULE_LICENSE(x) static const char _janus_lic[] = (x)\n"
        "#define MODULE_AUTHOR(x) static const char _janus_auth[] = (x)\n"
        "#define MODULE_DESCRIPTION(x) static const char _janus_desc[] = (x)\n"
        "#define MODULE_VERSION(x) static const char _janus_ver[] = (x)\n"
        "#define MODULE_IMPORT_NS(x) typedef int _janus_ns_t\n",
        encoding="utf-8",
    )


def _syntax_check_linux_kernel_c(c_path: Path, stub_root: Path) -> Tuple[bool, str]:
    clang = _find_llvm_clang()
    cmd = [
        clang,
        "-fsyntax-only",
        "-std=gnu11",
        "-I",
        str(stub_root),
        "-DJANUS_NO_MUSTTAIL=1",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
        str(c_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return (proc.returncode == 0), (proc.stderr.strip() or proc.stdout.strip())


def validate_linux_dkms_dir(extract_dir: Path, *, target: str, stub_root: Path) -> Dict[str, Any]:
    """Validate an extracted Linux DKMS install bundle directory."""
    errors: List[str] = []
    dkms_conf = extract_dir / "dkms.conf"
    makefile = extract_dir / "Makefile"
    install_sh = extract_dir / "install_dkms.sh"

    if not dkms_conf.is_file():
        errors.append("Missing dkms.conf")
    else:
        txt = dkms_conf.read_text(encoding="utf-8", errors="replace")
        for req in ("PACKAGE_NAME=", "PACKAGE_VERSION=", "BUILT_MODULE_NAME[0]=", "AUTOINSTALL="):
            if req not in txt:
                errors.append(f"dkms.conf missing required directive {req!r}")

    if not makefile.is_file():
        errors.append("Missing Makefile")
    else:
        mk = makefile.read_text(encoding="utf-8", errors="replace")
        if "obj-m" not in mk:
            errors.append("Makefile missing 'obj-m'")

    bash_ok = False
    if not install_sh.is_file():
        errors.append("Missing install_dkms.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(install_sh)
        if not bash_ok:
            errors.append(f"install_dkms.sh failed bash -n: {bash_err}")

    c_files = sorted(extract_dir.glob("*_dkms.c"))
    c_syntax_ok = False
    if not c_files:
        errors.append("Missing *_dkms.c source file")
    else:
        c_syntax_ok, c_err = _syntax_check_linux_kernel_c(c_files[0], stub_root)
        if not c_syntax_ok:
            errors.append(f"{c_files[0].name} failed clang -fsyntax-only: {c_err[:300]}")

    ko_files = sorted(extract_dir.glob("*.ko"))
    ko_wx_clean = False
    ko_valid = False
    if not ko_files:
        errors.append("Missing compiled .ko artifact in bundle")
    else:
        ko_audit = audit_linux_ko(ko_files[0], target_arch=target)
        ko_wx_clean = ko_audit.wx_clean
        ko_valid = ko_audit.valid
        if not ko_audit.valid:
            errors.extend(f"ko audit: {e}" for e in ko_audit.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "bash_syntax_ok": bash_ok,
        "c_syntax_ok": c_syntax_ok,
        "ko_valid": ko_valid,
        "ko_wx_clean": ko_wx_clean,
        "errors": errors,
    }


def validate_windows_inf_dir(extract_dir: Path, *, target: str, framework: str = "ndis") -> Dict[str, Any]:
    """Validate an extracted Windows .inf + .sys + install_windows.ps1 bundle directory."""
    errors: List[str] = []
    inf_files = sorted(extract_dir.glob("*.inf"))
    sys_files = sorted(extract_dir.glob("*.sys"))
    ps1_file = extract_dir / "install_windows.ps1"

    nt_arch = "NTamd64" if target == "win_x86_64" else "NTarm64"
    win_arch = "x86_64" if target == "win_x86_64" else "arm64"

    if not inf_files:
        errors.append("Missing .inf file")
    else:
        inf_txt = inf_files[0].read_text(encoding="utf-8", errors="replace")
        for sec in (
            "[Version]",
            "[Manufacturer]",
            "[SourceDisksNames]",
            "[DestinationDirs]",
            f"[Models.{nt_arch}]",
            ".Services]",
        ):
            if sec not in inf_txt:
                errors.append(f"{inf_files[0].name} missing required INF section {sec!r}")

    ps1_ok = False
    if not ps1_file.is_file():
        errors.append("Missing install_windows.ps1")
    else:
        ps1_txt = ps1_file.read_text(encoding="utf-8", errors="replace")
        has_pnp = "pnputil /add-driver" in ps1_txt
        has_ts = "testsigning" in ps1_txt
        balanced_braces = ps1_txt.count("{") == ps1_txt.count("}")
        ps1_ok = has_pnp and has_ts and balanced_braces
        if not has_pnp:
            errors.append("install_windows.ps1 missing pnputil /add-driver")
        if not has_ts:
            errors.append("install_windows.ps1 missing testsigning check")
        if not balanced_braces:
            errors.append("install_windows.ps1 has unbalanced braces")

    sys_valid = False
    sys_wx_clean = False
    if not sys_files:
        errors.append("Missing compiled .sys binary in bundle")
    else:
        if framework == "freestanding":
            sa = audit_sys_binary(sys_files[0], expected_arch=win_arch)
        else:
            sa = audit_win_os_shim_sys(
                sys_files[0], framework=framework, source_arch="pdp11", target_arch=win_arch
            )
        sys_valid = bool(sa.valid)
        sys_wx_clean = bool(sa.hvci_wx_clean)
        if not sa.valid:
            errors.extend(f"sys audit: {e}" for e in sa.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "ps1_structural_ok": ps1_ok,
        "sys_valid": sys_valid,
        "sys_hvci_wx_clean": sys_wx_clean,
        "errors": errors,
    }


def validate_freebsd_kmod_dir(extract_dir: Path, *, target: str) -> Dict[str, Any]:
    """Validate an extracted FreeBSD bsd.kmod.mk bundle directory."""
    errors: List[str] = []
    makefile = extract_dir / "Makefile"
    install_sh = extract_dir / "install_freebsd.sh"
    ko_files = sorted(extract_dir.glob("*.ko"))

    if not makefile.is_file():
        errors.append("Missing Makefile")
    else:
        mk = makefile.read_text(encoding="utf-8", errors="replace")
        for tok in ("KMOD=", "SRCS=", ".include <bsd.kmod.mk>"):
            if tok not in mk:
                errors.append(f"FreeBSD Makefile missing {tok!r}")

    bash_ok = False
    if not install_sh.is_file():
        errors.append("Missing install_freebsd.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(install_sh)
        if not bash_ok:
            errors.append(f"install_freebsd.sh failed bash -n: {bash_err}")

    ko_valid = False
    ko_wx_clean = False
    osabi_freebsd = False
    if not ko_files:
        errors.append("Missing compiled FreeBSD .ko in bundle")
    else:
        fa = audit_freebsd_ko(ko_files[0], target_arch=target)
        ko_valid = bool(fa.valid)
        ko_wx_clean = bool(fa.wx_clean)
        osabi_freebsd = (fa.ei_osabi == 9)
        if not osabi_freebsd:
            errors.append(f"FreeBSD .ko EI_OSABI={fa.ei_osabi} != ELFOSABI_FREEBSD (9)")
        if not fa.valid:
            errors.extend(f"freebsd ko audit: {e}" for e in fa.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "bash_syntax_ok": bash_ok,
        "ko_valid": ko_valid,
        "ko_wx_clean": ko_wx_clean,
        "elfosabi_freebsd": osabi_freebsd,
        "errors": errors,
    }


def validate_solaris_ddi_dir(extract_dir: Path, *, target: str = "solaris_sparc64") -> Dict[str, Any]:
    """Validate an extracted Solaris / illumos DDI/DKI bundle directory."""
    errors: List[str] = []
    makefile = extract_dir / "Makefile"
    install_sh = extract_dir / "install_solaris.sh"

    if not makefile.is_file():
        errors.append("Missing Makefile")
    else:
        mk = makefile.read_text(encoding="utf-8", errors="replace")
        if "-D_KERNEL" not in mk or "ld -r" not in mk:
            errors.append("Solaris Makefile missing -D_KERNEL or relocatable ld -r rule")

    bash_ok = False
    if not install_sh.is_file():
        errors.append("Missing install_solaris.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(install_sh)
        if not bash_ok:
            errors.append(f"install_solaris.sh failed bash -n: {bash_err}")

    mod_files = [
        p for p in sorted(extract_dir.glob("*.o"))
        if p.is_file()
    ]
    mod_valid = False
    mod_wx_clean = False
    elf64_msb = False
    if not mod_files:
        errors.append("Missing compiled Solaris ELF module (.o) in bundle")
    else:
        sa = audit_solaris_module(mod_files[0], target_arch=target)
        mod_valid = bool(sa.valid)
        mod_wx_clean = bool(sa.wx_clean)
        elf64_msb = (sa.elf_class == "ELF64" and sa.endianness == "big")
        if not elf64_msb:
            errors.append(f"Solaris module expected ELF64 big-endian, got {sa.elf_class} {sa.endianness}")
        if not sa.valid:
            errors.extend(f"solaris audit: {e}" for e in sa.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "bash_syntax_ok": bash_ok,
        "mod_valid": mod_valid,
        "mod_wx_clean": mod_wx_clean,
        "elf64_msb": elf64_msb,
        "errors": errors,
    }


def validate_android_gki_dir(extract_dir: Path, *, target: str = "android_gki_arm64") -> Dict[str, Any]:
    """Validate an extracted Android GKI 2.0 Kleaf/Bazel install bundle directory."""
    errors: List[str] = []
    bazel = extract_dir / "BUILD.bazel"
    kbuild = extract_dir / "Kbuild"
    adb_sh = extract_dir / "push_and_insmod_adb.sh"
    ko_files = sorted(extract_dir.glob("*.ko"))

    if not bazel.is_file():
        errors.append("Missing BUILD.bazel")
    else:
        bt = bazel.read_text(encoding="utf-8", errors="replace")
        for tok in ("ddk_module(", "kernel_build =", "kleaf:kernel.bzl"):
            if tok not in bt:
                errors.append(f"BUILD.bazel missing {tok!r}")

    if not kbuild.is_file():
        errors.append("Missing Kbuild")
    else:
        kt = kbuild.read_text(encoding="utf-8", errors="replace")
        if "obj-m" not in kt:
            errors.append("Kbuild missing 'obj-m'")

    bash_ok = False
    if not adb_sh.is_file():
        errors.append("Missing push_and_insmod_adb.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(adb_sh)
        if not bash_ok:
            errors.append(f"push_and_insmod_adb.sh failed bash -n: {bash_err}")

    ko_valid = False
    ko_wx_clean = False
    if not ko_files:
        errors.append("Missing compiled Android GKI .ko in bundle")
    else:
        aa = audit_android_driver(ko_files[0], target=target, framework="network")
        ko_valid = bool(aa.valid)
        ko_wx_clean = bool(aa.wx_clean)
        if not aa.valid:
            errors.extend(f"android gki audit: {e}" for e in aa.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "bash_syntax_ok": bash_ok,
        "ko_valid": ko_valid,
        "ko_wx_clean": ko_wx_clean,
        "errors": errors,
    }


def validate_android_hal_dir(extract_dir: Path, *, target: str = "android_hal_arm64") -> Dict[str, Any]:
    """Validate an extracted Android Vendor HAL Soong + VINTF XML install bundle directory."""
    errors: List[str] = []
    bp = extract_dir / "Android.bp"
    vintf = extract_dir / "vintf_manifest.xml"
    adb_sh = extract_dir / "push_hal_adb.sh"
    so_files = sorted(extract_dir.glob("*.so"))

    if not bp.is_file():
        errors.append("Missing Android.bp")
    else:
        bpt = bp.read_text(encoding="utf-8", errors="replace")
        for tok in ("cc_library_shared", "vendor: true", 'relative_install_path: "hw"'):
            if tok not in bpt:
                errors.append(f"Android.bp missing {tok!r}")

    vintf_xml_ok = False
    if not vintf.is_file():
        errors.append("Missing vintf_manifest.xml")
    else:
        try:
            root_el = ET.fromstring(vintf.read_text(encoding="utf-8", errors="replace"))
            hal_el = root_el.find("hal")
            iface_el = hal_el.find("interface") if hal_el is not None else None
            if root_el.tag != "manifest" or hal_el is None or iface_el is None:
                errors.append("vintf_manifest.xml missing <manifest>/<hal>/<interface> structure")
            else:
                vintf_xml_ok = True
        except ET.ParseError as exc:
            errors.append(f"vintf_manifest.xml XML parse error: {exc}")

    bash_ok = False
    if not adb_sh.is_file():
        errors.append("Missing push_hal_adb.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(adb_sh)
        if not bash_ok:
            errors.append(f"push_hal_adb.sh failed bash -n: {bash_err}")

    so_valid = False
    so_wx_clean = False
    if not so_files:
        errors.append("Missing compiled Android HAL .so in bundle")
    else:
        aa = audit_android_driver(so_files[0], target=target, framework="network")
        so_valid = bool(aa.valid)
        so_wx_clean = bool(aa.wx_clean)
        if not aa.valid:
            errors.extend(f"android hal audit: {e}" for e in aa.errors)

    return {
        "valid": len(errors) == 0,
        "target": target,
        "vintf_xml_ok": vintf_xml_ok,
        "bash_syntax_ok": bash_ok,
        "so_valid": so_valid,
        "so_wx_clean": so_wx_clean,
        "errors": errors,
    }


def validate_macos_dext_dir(extract_dir: Path) -> Dict[str, Any]:
    """Validate an extracted macOS DriverKit .dext bundle (Info.plist + Mach-O W^X)."""
    errors: List[str] = []
    helper_sh = extract_dir / "run_helper.sh"
    bash_ok = False
    if not helper_sh.is_file():
        errors.append("Missing run_helper.sh")
    else:
        bash_ok, bash_err = _check_bash_syntax(helper_sh)
        if not bash_ok:
            errors.append(f"run_helper.sh failed bash -n: {bash_err}")

    dext_dirs = sorted(p for p in extract_dir.iterdir() if p.is_dir() and p.name.endswith(".dext"))
    plist_ok = False
    macho_valid = False
    macho_wx_clean = False
    bundle_id = ""
    if not dext_dirs:
        errors.append("Missing .dext bundle directory in extracted package")
    else:
        dext = dext_dirs[0]
        plist_path = dext / "Info.plist"
        if not plist_path.is_file():
            plist_path = dext / "Contents" / "Info.plist"
        if not plist_path.is_file():
            errors.append(f"Missing Info.plist inside {dext.name}")
        else:
            try:
                pl = plistlib.loads(plist_path.read_bytes())
                bundle_id = str(pl.get("CFBundleIdentifier", ""))
                exe_name = str(pl.get("CFBundleExecutable", ""))
                has_pers = isinstance(pl.get("IOKitPersonalities"), dict) and len(pl["IOKitPersonalities"]) > 0
                if not bundle_id or not exe_name or not has_pers:
                    errors.append("Info.plist missing CFBundleIdentifier, CFBundleExecutable, or IOKitPersonalities")
                else:
                    plist_ok = True
                    exe_cand = dext / exe_name
                    if not exe_cand.is_file():
                        exe_cand = dext / "Contents" / "MacOS" / exe_name
                    if not exe_cand.is_file():
                        errors.append(f"DriverKit executable {exe_name!r} missing inside {dext.name}")
                    else:
                        ma = audit_macos_macho(exe_cand, expected_archs=["arm64"])
                        macho_valid = bool(ma.valid)
                        macho_wx_clean = bool(ma.wx_clean)
                        if not ma.valid:
                            errors.extend(f"dext macho audit: {e}" for e in ma.errors)
            except Exception as exc:
                errors.append(f"Info.plist parse error: {exc}")

    return {
        "valid": len(errors) == 0,
        "target": "macos_dext_arm64",
        "bundle_id": bundle_id,
        "plist_ok": plist_ok,
        "bash_syntax_ok": bash_ok,
        "macho_valid": macho_valid,
        "macho_wx_clean": macho_wx_clean,
        "errors": errors,
    }


def validate_wasm_runner_dir(
    extract_dir: Path,
    *,
    expected_sentinel: str,
) -> Dict[str, Any]:
    """Validate extracted wasm32_sandbox bundle and execute bundled run_node.mjs LIVE in Node."""
    errors: List[str] = []
    run_mjs = extract_dir / "run_node.mjs"
    index_html = extract_dir / "index.html"
    wasm_files = sorted(extract_dir.glob("*.wasm"))

    if not index_html.is_file():
        errors.append("Missing index.html")
    if not run_mjs.is_file():
        errors.append("Missing run_node.mjs")

    wasm_valid = False
    if not wasm_files:
        errors.append("Missing .wasm module in bundle")
    else:
        wa = audit_wasm_module(wasm_files[0], source_arch="pdp11")
        wasm_valid = bool(wa.valid)
        if not wa.valid:
            errors.extend(f"wasm audit: {e}" for e in wa.errors)

    node_live_ok = False
    node_payload: Dict[str, Any] = {}
    if run_mjs.is_file() and wasm_files:
        node = _find_node()
        proc = subprocess.run(
            [node, str(run_mjs)],
            cwd=str(extract_dir),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0:
            errors.append(f"node run_node.mjs failed (rc={proc.returncode}): {proc.stderr.strip()}")
        else:
            try:
                node_payload = json.loads(proc.stdout.strip())
                guest_ret = int(node_payload.get("guest_ret", -1))
                tx_len = int(node_payload.get("tx_len", -1))
                tx_ascii = str(node_payload.get("tx_ascii", ""))
                if guest_ret != 60 or tx_len != 60 or expected_sentinel not in tx_ascii:
                    errors.append(
                        f"WASM bundle live output mismatch: guest_ret={guest_ret} tx_len={tx_len} "
                        f"expected_sentinel={expected_sentinel!r}"
                    )
                else:
                    node_live_ok = True
            except Exception as exc:
                errors.append(f"Failed parsing node run_node.mjs JSON output: {exc}")

    return {
        "valid": len(errors) == 0,
        "target": "wasm32_sandbox",
        "wasm_valid": wasm_valid,
        "node_live_ok": node_live_ok,
        "guest_ret": node_payload.get("guest_ret"),
        "tx_len": node_payload.get("tx_len"),
        "sentinel_matched": expected_sentinel in str(node_payload.get("tx_ascii", "")),
        "errors": errors,
    }


def verify_os_install_packages() -> Dict[str, Any]:
    """End-to-end validation of generated install packages across all 6 OS ecosystems + mutations."""
    pdp_drv = load_builtin_driver("unix_v7_pdp11_aout")
    pdp_lift = lift_any_driver(pdp_drv, prefix="pdp11_v7", strict=True)
    expected_pdp_sentinel = UNIX_V7_ARP_SENTINEL.decode("ascii")

    ecosystem_results: Dict[str, Dict[str, Any]] = {}
    mutation_results: Dict[str, Dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="janus_os_pkg_val_") as td:
        root = Path(td)
        stub_root = root / "linux_stubs"
        _create_linux_stub_headers(stub_root)

        def _convert_pack_extract(
            target: str,
            *,
            use_bundle_dir: bool = False,
        ) -> Tuple[Path, Any, Any]:
            conv_dir = root / f"conv_{target}"
            pkg_dir = root / f"pkg_{target}"
            ext_dir = root / f"ext_{target}"
            receipt = convert_driver(
                "unix_v7_pdp11_aout",
                target=target,
                framework="network",
                out_dir=conv_dir,
                prefix="pdp11_v7",
                strict=True,
                harden=False,
            )
            art_src = receipt.bundle_path if (use_bundle_dir and receipt.bundle_path) else receipt.output_path
            pkg_audit = generate_install_package(
                pdp_lift,
                target=target,
                framework=receipt.framework,
                artifact_path=art_src,
                out_dir=pkg_dir,
                receipt_dict=asdict(receipt),
            )
            ext_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(pkg_audit.zip_path, "r") as zf:
                zf.extractall(ext_dir)
            return ext_dir, receipt, pkg_audit

        # 1. Linux DKMS (linux_x86_64 & linux_arm64)
        linux_checks: Dict[str, Any] = {}
        linux_x64_ext: Optional[Path] = None
        for lt in ("linux_x86_64", "linux_arm64"):
            ext_dir, rec, pkg = _convert_pack_extract(lt)
            if lt == "linux_x86_64":
                linux_x64_ext = ext_dir
            val = validate_linux_dkms_dir(ext_dir, target=lt, stub_root=stub_root)
            linux_checks[lt] = {
                "passed": bool(rec.valid and pkg.valid and val["valid"]),
                "package_sha256": pkg.sha256,
                "package_files": pkg.files,
                **val,
            }
        ecosystem_results["linux_dkms"] = {
            "passed": all(v["passed"] for v in linux_checks.values()),
            "targets": linux_checks,
        }

        # 2. Windows .inf + pnputil (win_x86_64 & win_arm64)
        win_checks: Dict[str, Any] = {}
        win_x64_ext: Optional[Path] = None
        for wt in ("win_x86_64", "win_arm64"):
            ext_dir, rec, pkg = _convert_pack_extract(wt)
            if wt == "win_x86_64":
                win_x64_ext = ext_dir
            val = validate_windows_inf_dir(ext_dir, target=wt, framework=rec.framework)
            win_checks[wt] = {
                "passed": bool(rec.valid and pkg.valid and val["valid"]),
                "package_sha256": pkg.sha256,
                "package_files": pkg.files,
                **val,
            }
        ecosystem_results["windows_inf"] = {
            "passed": all(v["passed"] for v in win_checks.values()),
            "targets": win_checks,
        }

        # 3. FreeBSD bsd.kmod.mk (freebsd_x86_64 & freebsd_arm64)
        fbsd_checks: Dict[str, Any] = {}
        for ft in ("freebsd_x86_64", "freebsd_arm64"):
            ext_dir, rec, pkg = _convert_pack_extract(ft)
            val = validate_freebsd_kmod_dir(ext_dir, target=ft)
            fbsd_checks[ft] = {
                "passed": bool(rec.valid and pkg.valid and val["valid"]),
                "package_sha256": pkg.sha256,
                "package_files": pkg.files,
                **val,
            }
        ecosystem_results["freebsd_kmod"] = {
            "passed": all(v["passed"] for v in fbsd_checks.values()),
            "targets": fbsd_checks,
        }

        # 4. Solaris / illumos DDI (solaris_sparc64)
        sol_ext, sol_rec, sol_pkg = _convert_pack_extract("solaris_sparc64")
        sol_val = validate_solaris_ddi_dir(sol_ext, target="solaris_sparc64")
        ecosystem_results["solaris_ddi"] = {
            "passed": bool(sol_rec.valid and sol_pkg.valid and sol_val["valid"]),
            "package_sha256": sol_pkg.sha256,
            "package_files": sol_pkg.files,
            **sol_val,
        }

        # 5. Android GKI Kleaf/Bazel + Vendor HAL Soong (android_gki_arm64 + android_hal_arm64)
        gki_ext, gki_rec, gki_pkg = _convert_pack_extract("android_gki_arm64")
        gki_val = validate_android_gki_dir(gki_ext, target="android_gki_arm64")
        hal_ext, hal_rec, hal_pkg = _convert_pack_extract("android_hal_arm64")
        hal_val = validate_android_hal_dir(hal_ext, target="android_hal_arm64")
        ecosystem_results["android_gki_and_hal"] = {
            "passed": bool(
                gki_rec.valid and gki_pkg.valid and gki_val["valid"]
                and hal_rec.valid and hal_pkg.valid and hal_val["valid"]
            ),
            "targets": {
                "android_gki_arm64": {
                    "passed": bool(gki_rec.valid and gki_pkg.valid and gki_val["valid"]),
                    "package_sha256": gki_pkg.sha256,
                    "package_files": gki_pkg.files,
                    **gki_val,
                },
                "android_hal_arm64": {
                    "passed": bool(hal_rec.valid and hal_pkg.valid and hal_val["valid"]),
                    "package_sha256": hal_pkg.sha256,
                    "package_files": hal_pkg.files,
                    **hal_val,
                },
            },
        }

        # 6. macOS DriverKit .dext + WebAssembly Runner (live node execution)
        dext_ext, dext_rec, dext_pkg = _convert_pack_extract("macos_dext_arm64", use_bundle_dir=True)
        dext_val = validate_macos_dext_dir(dext_ext)
        wasm_ext, wasm_rec, wasm_pkg = _convert_pack_extract("wasm32_sandbox")
        wasm_val = validate_wasm_runner_dir(wasm_ext, expected_sentinel=expected_pdp_sentinel)
        ecosystem_results["macos_dext_and_wasm_runner"] = {
            "passed": bool(
                dext_rec.valid and dext_pkg.valid and dext_val["valid"]
                and wasm_rec.valid and wasm_pkg.valid and wasm_val["valid"]
            ),
            "targets": {
                "macos_dext_arm64": {
                    "passed": bool(dext_rec.valid and dext_pkg.valid and dext_val["valid"]),
                    "package_sha256": dext_pkg.sha256,
                    "package_files": dext_pkg.files,
                    **dext_val,
                },
                "wasm32_sandbox": {
                    "passed": bool(wasm_rec.valid and wasm_pkg.valid and wasm_val["valid"]),
                    "package_sha256": wasm_pkg.sha256,
                    "package_files": wasm_pkg.files,
                    **wasm_val,
                },
            },
        }

        # Mutation Controls (corrupted .inf, dkms.conf, and vintf_manifest.xml must fail closed)
        # M1: Corrupt Windows .inf
        assert win_x64_ext is not None
        mut_win = root / "mut_win_inf"
        shutil.copytree(win_x64_ext, mut_win)
        inf_p = sorted(mut_win.glob("*.inf"))[0]
        inf_p.write_text("[Version]\r\nSignature=\"$WINDOWS NT$\"\r\n", encoding="utf-8")
        mut_win_val = validate_windows_inf_dir(mut_win, target="win_x86_64", framework="ndis")
        mutation_results["corrupted_windows_inf"] = {
            "passed": (not mut_win_val["valid"]) and any("[Manufacturer]" in e for e in mut_win_val["errors"]),
            "errors": mut_win_val["errors"],
        }

        # M2: Corrupt Linux dkms.conf
        assert linux_x64_ext is not None
        mut_dkms = root / "mut_linux_dkms"
        shutil.copytree(linux_x64_ext, mut_dkms)
        (mut_dkms / "dkms.conf").write_text('PACKAGE_NAME="broken"\n', encoding="utf-8")
        mut_dkms_val = validate_linux_dkms_dir(mut_dkms, target="linux_x86_64", stub_root=stub_root)
        mutation_results["corrupted_dkms_conf"] = {
            "passed": (not mut_dkms_val["valid"]) and any("BUILT_MODULE_NAME" in e for e in mut_dkms_val["errors"]),
            "errors": mut_dkms_val["errors"],
        }

        # M3: Corrupt Android VINTF XML
        mut_vintf = root / "mut_android_vintf"
        shutil.copytree(hal_ext, mut_vintf)
        (mut_vintf / "vintf_manifest.xml").write_text("<manifest><hal format=\"aidl\"><unclosed>", encoding="utf-8")
        mut_vintf_val = validate_android_hal_dir(mut_vintf, target="android_hal_arm64")
        mutation_results["corrupted_vintf_xml"] = {
            "passed": (not mut_vintf_val["valid"]) and any("XML parse error" in e for e in mut_vintf_val["errors"]),
            "errors": mut_vintf_val["errors"],
        }

    all_passed = (
        all(r["passed"] for r in ecosystem_results.values())
        and all(r["passed"] for r in mutation_results.values())
    )

    return {
        "all_passed": all_passed,
        "ecosystems": ecosystem_results,
        "mutation_controls": mutation_results,
    }


# ---------------------------------------------------------------------------
# Unified Pass 26 Verification Entrypoint
# ---------------------------------------------------------------------------

def verify_stock_kernel_and_vm_validation() -> Dict[str, Any]:
    """Run both Pass 26 validation suites (Live EDK2 UEFI + All-6 OS Install Packages)."""
    edk2_res = verify_live_edk2_uefi_boot()
    pkg_res = verify_os_install_packages()
    all_passed = bool(edk2_res["all_passed"] and pkg_res["all_passed"])
    return {
        "all_passed": all_passed,
        "pass": "JANUS-AOT Pass 26: Live TianoCore EDK2 UEFI & Target-OS Package Validation",
        "live_edk2_uefi": edk2_res,
        "os_install_packages": pkg_res,
        "evidence_boundary": EVIDENCE_BOUNDARY,
    }


__all__ = [
    "EVIDENCE_BOUNDARY",
    "UefiAppAudit",
    "audit_uefi_application",
    "build_uefi_live_validation_efi",
    "validate_edk2_serial_log",
    "run_live_edk2_qemu",
    "verify_live_edk2_uefi_boot",
    "validate_linux_dkms_dir",
    "validate_windows_inf_dir",
    "validate_freebsd_kmod_dir",
    "validate_solaris_ddi_dir",
    "validate_android_gki_dir",
    "validate_android_hal_dir",
    "validate_macos_dext_dir",
    "validate_wasm_runner_dir",
    "verify_os_install_packages",
    "verify_stock_kernel_and_vm_validation",
]


if __name__ == "__main__":
    result = verify_stock_kernel_and_vm_validation()
    print(json.dumps(result, indent=2))
    if not result["all_passed"]:
        raise SystemExit(1)
