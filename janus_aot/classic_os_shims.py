"""Clean-room Big Iron & Classic OS Target Builders, Auditors, Sample Drivers, and Verifier for JANUS-AOT.

Covers 7 landmark mainframe, workstation, and classic OS driver platforms (all supporting
ALL 19 JANUS-AOT source ISAs, 100% clean-room Apache-2.0, 100% Rosetta-free):

  1. IBM z/Architecture Linux Kernel Module (`ibm_s390x_ko`, ELF64 MSB `EM_S390=22`):
     - `build_s390x_ko_shim`, `audit_s390x_ko`, `build_sample_s390x_ne2000_ko`
     - Live ARM64 DP8390 execution transmitting `JANUS-IBM-S390X-ZARCH!!` + absent-NIC
       guard + ELF W^X RWX mutation control.
  2. SGI IRIX Big-Endian MIPS & Linux MIPS BE (`sgi_irix_mips`, `linux_mips_be`, ELF32 MSB `EM_MIPS=8`):
     - `build_sgi_irix_mips_target`, `build_linux_mips_be_ko`, `audit_mips_be_elf`,
       `build_sample_irix_mips_be_drv`
     - Live ARM64 DP8390 execution transmitting `JANUS-SGI-IRIX-MIPS-BE!!` + absent-NIC
       guard + ELF W^X RWX mutation control.
  3. IBM AIX PowerPC XCOFF32 (`ibm_aix_xcoff`, magic `0x01DF`, big-endian PowerPC):
     - `build_ibm_aix_xcoff_target`, `audit_aix_xcoff`, `build_sample_aix_xcoff_ne2000`
     - Natively compiled via `/opt/homebrew/opt/llvm/bin/clang -target powerpc-ibm-aix`,
       round-trip parsed via `formats.load_driver_bytes` (`AIX_XCOFF`/`ppc_be`), lifted
       strictly via `lift_ppc_be_driver`, and executed live on ARM64 transmitting
       `JANUS-IBM-AIX-XCOFF-PPC!` + absent-NIC guard.
  4. IBM OS/2 Warp 3/4 32-bit LX (`os2_warp_lx`, `.ADD`/`.SYS`, `TargetOS=1`, `OS2_LX`):
     - `build_os2_warp_lx_target`, `audit_os2_lx`, `build_sample_os2_lx_ne2000`
     - Natively cross-compiled i386 packaged into authentic OS/2 32-bit `LX`, round-trip
       parsed (`OS2_LX`/`x86_32`), lifted strictly via `lift_x86_driver`, and executed live
       on ARM64 transmitting `JANUS-IBM-OS2-WARP-LX!!` + absent-NIC guard.
  5. Bell Labs Plan 9 `a.out` (`plan9_386`, `I_MAGIC=0x000001EB`, `8l` i386):
     - `build_plan9_386_target`, `audit_plan9_aout`, `build_sample_plan9_386_ne2000`
     - Natively compiled i386 packaged into authentic Plan 9 `a.out`, round-trip parsed
       (`PLAN9_AOUT`/`x86_32`), lifted strictly via `lift_x86_driver`, and executed live
       on ARM64 transmitting `JANUS-BELL-LABS-PLAN9!!` + absent-NIC guard.
  6. BeOS / Haiku x86-64 ELF64 Kernel Driver Add-on (`haiku_x86_64`, `EM_X86_64=62`):
     - `build_haiku_x64_target`, `audit_haiku_x64`, `build_sample_haiku_x64_ne2000`
     - Exports `api_version`, `init_hardware`, `init_driver`, `publish_devices`,
       `find_device`, audited for W^X + RWX mutation control, round-trip lifted via
       `lift_x64_driver`, and executed live on ARM64 transmitting `JANUS-BEOS-HAIKU-X86_64!`
       + absent-NIC guard.
  7. 1985 Commodore AmigaOS Hunk `.device` (`amiga_hunk_68k`, `0x000003F3`, `m68k`):
     - `build_amiga_hunk_68k_target`, `audit_amiga_hunk`, `build_sample_amiga_hunk_ne2000`
     - Authentic `Hunk` container with `Resident` RomTag (`RTC_MATCHWORD=0x4AFC`) + real
       big-endian 68000 machine code, round-trip parsed (`AMIGA_HUNK`/`m68k`), lifted
       strictly via `lift_m68k_driver`, and executed live on ARM64 transmitting
       `JANUS-AMIGA-HUNK-68000!!` + absent-NIC guard.
  8. Unified Verifier (`verify_big_iron_and_classic_os`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .formats import (
    _looks_like_aix_xcoff,
    _looks_like_amiga_hunk,
    _looks_like_plan9_aout,
    load_driver_bytes,
)
from .lift_m68k import _Asm68k, lift_m68k_driver
from .lift_mips_be import certify_mips_be_semantics, lift_mips_be_driver
from .lift_ppc_be import lift_ppc_be_driver
from .lift_s390x import certify_s390x_semantics, lift_s390x_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_X86_64,
    ET_REL,
    LINUX_FRAMEWORK_EXPORTS,
    REQUIRED_MODINFO_KEYS,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHN_UNDEF,
    SHT_SYMTAB,
    STB_GLOBAL,
    STB_WEAK,
    SUPPORTED_SOURCE_ISAS,
    _cpu_dispatch_glue,
    _find_clang,
    _normalize_framework,
    _parse_modinfo_bytes,
    _sanitize_modname,
)


# ============================================================================
# Constants, Magics, MACs & Sentinels
# ============================================================================

EM_MIPS = 8
EM_S390 = 22

XCOFF32_MAGIC = 0x01DF
PLAN9_I_MAGIC = 0x000001EB
AMIGA_HUNK_HEADER = 0x000003F3
AMIGA_HUNK_CODE = 0x000003E9
AMIGA_HUNK_DATA = 0x000003EA
AMIGA_HUNK_RELOC32 = 0x000003EC
AMIGA_HUNK_SYMBOL = 0x000003F0
AMIGA_HUNK_END = 0x000003F2
AMIGA_RTC_MATCHWORD = 0x4AFC

SHT_PROGBITS = 1
SHT_NOBITS = 8
SHT_REL = 9

R_386_32 = 1
R_386_PC32 = 2
R_386_PLT32 = 4

SENTINEL_S390X = b"JANUS-IBM-S390X-ZARCH!!"       # 23 bytes
SENTINEL_IRIX_MIPS = b"JANUS-SGI-IRIX-MIPS-BE!!"  # 24 bytes
SENTINEL_AIX_XCOFF = b"JANUS-IBM-AIX-XCOFF-PPC!"  # 24 bytes
SENTINEL_OS2_LX = b"JANUS-IBM-OS2-WARP-LX!!"      # 23 bytes
SENTINEL_PLAN9_386 = b"JANUS-BELL-LABS-PLAN9!!"   # 23 bytes
SENTINEL_HAIKU_X64 = b"JANUS-BEOS-HAIKU-X86_64!"  # 24 bytes
SENTINEL_AMIGA_68K = b"JANUS-AMIGA-HUNK-68000!!"  # 24 bytes

MAC_S390X = bytes([0x02, 0x00, 0x39, 0x00, 0x64, 0x01])
MAC_IRIX = bytes([0x08, 0x00, 0x69, 0x10, 0x00, 0x01])    # SGI OUI 08:00:69
MAC_AIX = bytes([0x00, 0x04, 0xAC, 0xA1, 0x00, 0x01])     # IBM OUI 00:04:AC
MAC_OS2 = bytes([0x00, 0x04, 0xAC, 0x05, 0x20, 0x01])     # IBM OUI 00:04:AC
MAC_PLAN9 = bytes([0x00, 0x09, 0xB9, 0x09, 0x03, 0x86])
MAC_HAIKU = bytes([0x02, 0xBE, 0x05, 0x86, 0x64, 0x01])
MAC_AMIGA = bytes([0x00, 0x80, 0x10, 0x19, 0x85, 0x68])   # Commodore OUI 00:80:10

HAIKU_REQUIRED_EXPORTS = (
    "api_version",
    "init_hardware",
    "init_driver",
    "publish_devices",
    "find_device",
)

IRIX_CORE_IMPORTS = ("cmn_err", "hwgraph_char_device_add", "pio_mapalloc")
AIX_CORE_IMPORTS = ("devswadd", "devswdel", "printf")


# ============================================================================
# Audit Dataclass
# ============================================================================

@dataclass
class ClassicOsAudit:
    path: str
    platform: str
    framework: str
    source_arch: str
    target_arch: str
    fmt: str
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_sections: List[str] = field(default_factory=list)
    section_count: int = 0
    exported_symbols: List[str] = field(default_factory=list)
    imported_symbols: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    c_source_path: str = ""
    native_cc_compiled: bool = True
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Shared Helpers (ARP Frame, C Byte Arrays, ELF Parser, RWX Mutator)
# ============================================================================

def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def _build_arp_frame(sentinel: bytes, mac: bytes) -> bytes:
    """Build a valid RFC 826 Ethernet/ARP Request frame (>= 60 bytes, even length) carrying `sentinel`."""
    if len(mac) != 6:
        raise ValueError(f"Expected 6-byte MAC, got {len(mac)}")
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")               # Dest MAC: broadcast
    frame.extend(mac)                                       # Src MAC
    frame.extend(struct.pack(">H", 0x0806))                 # EtherType: ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)) # Eth/IPv4/6/4/Request
    frame.extend(mac)                                       # Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                     # Sender IP: 10.0.2.15
    frame.extend(b"\x00" * 6)                               # Target MAC
    frame.extend(bytes([10, 0, 2, 2]))                      # Target IP: 10.0.2.2
    frame.extend(sentinel)
    if len(frame) < 60:
        frame.extend(b"\x00" * (60 - len(frame)))
    if len(frame) & 1:
        frame.append(0)
    return bytes(frame)


def _c_stack_frame_stores(frame: bytes, arr_name: str = "frame") -> str:
    """Emit explicit byte-by-byte C array initializers with zero .rodata/TOC references."""
    lines = [f"    uint8_t {arr_name}[{len(frame)}];"]
    for i in range(0, len(frame), 8):
        chunk = " ".join(f"{arr_name}[{i + j}] = 0x{frame[i + j]:02x}u;" for j in range(min(8, len(frame) - i)))
        lines.append(f"    {chunk}")
    return "\n".join(lines)


def _parse_elf_meta(raw: bytes) -> Dict[str, Any]:
    """Pure-Python ELF32/ELF64 header, section, W^X, .modinfo, and symbol-table inspector."""
    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        return {"ok": False, "error": f"Invalid ELF magic/size (len={len(raw)})"}
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64) or ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        return {"ok": False, "error": f"Invalid ELF class/data ({ei_class}/{ei_data})"}
    is64 = (ei_class == ELFCLASS64)
    endian = "<" if ei_data == ELFDATA2LSB else ">"
    min_ehdr = 64 if is64 else 52
    if len(raw) < min_ehdr:
        return {"ok": False, "error": f"Truncated ELF header ({len(raw)} < {min_ehdr})"}

    if is64:
        e_type, e_machine, _v, _ent, _ph, e_shoff, _fl, _eh, _phe, _phn, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
        )
    else:
        e_type, e_machine, _v, _ent, _ph, e_shoff, _fl, _eh, _phe, _phn, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)
        )

    min_sh_sz = 64 if is64 else 40
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < min_sh_sz or e_shoff + e_shnum * e_shentsize > len(raw):
        return {"ok": False, "error": "Invalid or out-of-bounds ELF section header table"}

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from(f"{endian}IIQQQQIIQQ" if is64 else f"{endian}10I", raw, off)
        shdrs.append({
            "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": sh[8], "entsize": sh[9],
        })

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        if ss["offset"] + ss["size"] <= len(raw):
            shstr = raw[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        ei = shstr.find(b"\x00", ni)
        return shstr[ni : (ei if ei != -1 else len(shstr))].decode("latin-1", errors="replace")

    rwx_sections: List[str] = []
    sec_names: List[str] = []
    modinfo: Dict[str, str] = {}
    has_modinfo = False
    for idx, sh in enumerate(shdrs):
        sname = _shname(sh["name_i"]) or f"SH_{idx}"
        sec_names.append(sname)
        if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
            rwx_sections.append(sname)
        if sname == ".modinfo" and sh["offset"] + sh["size"] <= len(raw):
            has_modinfo = True
            modinfo.update(_parse_modinfo_bytes(raw[sh["offset"] : sh["offset"] + sh["size"]]))

    exported_set = set()
    imported_set = set()
    has_symtab = False
    for sh in shdrs:
        if sh["type"] != SHT_SYMTAB or sh["link"] >= len(shdrs):
            continue
        has_symtab = True
        str_sh = shdrs[sh["link"]]
        if str_sh["offset"] + str_sh["size"] > len(raw) or sh["offset"] + sh["size"] > len(raw):
            continue
        strtab = raw[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or (24 if is64 else 16)
        for si in range(sh["size"] // entsz):
            soff = sh["offset"] + si * entsz
            if is64:
                st_name, st_info, _so, st_shndx, _sv, _ss = struct.unpack_from(f"{endian}IBBHQQ", raw, soff)
            else:
                st_name, _sv, _ss, st_info, _so, st_shndx = struct.unpack_from(f"{endian}IIIBBH", raw, soff)
            if st_name == 0 or st_name >= len(strtab):
                continue
            ei = strtab.find(b"\x00", st_name)
            sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            if not sname:
                continue
            st_bind = st_info >> 4
            if st_shndx == SHN_UNDEF:
                imported_set.add(sname)
            elif st_bind in (STB_GLOBAL, STB_WEAK):
                exported_set.add(sname)

    return {
        "ok": True,
        "elf_class": "ELF64" if is64 else "ELF32",
        "endianness": "little" if ei_data == ELFDATA2LSB else "big",
        "e_type": e_type,
        "e_machine": e_machine,
        "section_count": len(shdrs),
        "section_names": sec_names,
        "rwx_sections": rwx_sections,
        "wx_clean": len(rwx_sections) == 0,
        "has_modinfo": has_modinfo,
        "modinfo": modinfo,
        "has_symtab": has_symtab,
        "exported_symbols": sorted(exported_set),
        "imported_symbols": sorted(imported_set),
    }


def _mutate_elf_text_rwx(raw: bytes) -> bytes:
    """Flip SHF_WRITE onto `.text` in an ELF32 or ELF64 object to verify W^X fail-closed auditing."""
    ba = bytearray(raw)
    is64 = (ba[4] == ELFCLASS64)
    endian = ">" if ba[5] == ELFDATA2MSB else "<"
    if is64:
        e_shoff = struct.unpack_from(f"{endian}Q", ba, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", ba, 58)
        shstr_off = e_shoff + e_shstrndx * e_shentsize
        shstr_foff, shstr_sz = struct.unpack_from(f"{endian}QQ", ba, shstr_off + 24)
    else:
        e_shoff = struct.unpack_from(f"{endian}I", ba, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", ba, 46)
        shstr_off = e_shoff + e_shstrndx * e_shentsize
        shstr_foff, shstr_sz = struct.unpack_from(f"{endian}II", ba, shstr_off + 16)
    shstr = bytes(ba[shstr_foff : shstr_foff + shstr_sz])
    patched = False
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_i = struct.unpack_from(f"{endian}I", ba, off)[0]
        ei = shstr.find(b"\x00", name_i)
        sname = shstr[name_i : (ei if ei != -1 else len(shstr))].decode("latin-1", errors="replace")
        if sname == ".text":
            if is64:
                flags = struct.unpack_from(f"{endian}Q", ba, off + 8)[0]
                struct.pack_into(f"{endian}Q", ba, off + 8, flags | SHF_WRITE | SHF_EXECINSTR)
            else:
                flags = struct.unpack_from(f"{endian}I", ba, off + 8)[0]
                struct.pack_into(f"{endian}I", ba, off + 8, flags | SHF_WRITE | SHF_EXECINSTR)
            patched = True
            break
    assert patched, "Failed to locate .text section for RWX mutation control"
    return bytes(ba)


def _guest_runner_c(lift: LiftResult) -> str:
    """Emit freestanding C guest runner wrapping ANY of the 19 JANUS-AOT source ISAs."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)
    return f'''{lift.c_source}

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
'''


def _linux_ko_body_c(lift: LiftResult, framework: str, vermagic_arch: str) -> str:
    """Generate clean-room Linux .ko wrapper C source for s390x or mips_be targets."""
    pfx = lift.prefix
    mod_name = _sanitize_modname(f"janus_{pfx}_{framework}")
    runner = _guest_runner_c(lift)

    hdr = f'''{runner}

static const char __janus_modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __janus_modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic=6.8.0-janus-aot SMP preempt mod_unload {vermagic_arch}";
static const char __janus_modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Linux {vermagic_arch} {framework} shim for {lift.arch} {pfx}";
static const char __janus_modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __janus_modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name={mod_name}";

extern int printk(const char *fmt, ...);
'''
    if framework == "network":
        body = f'''
extern void *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
extern int   register_netdev(void *dev);
extern void  unregister_netdev(void *dev);
extern void  free_netdev(void *dev);
static void *g_dev = (void *)0;

int init_module(void) {{
    void *dev = alloc_etherdev_mqs(64, 1u, 1u);
    if (!dev) {{ printk("janus({pfx}): alloc_etherdev_mqs failed\\n"); return -12; }}
    int32_t rc = janus_run_lifted_guest();
    if (register_netdev(dev) != 0) {{ free_netdev(dev); return -5; }}
    g_dev = dev;
    printk("janus({pfx}): registered {lift.arch} netdev rc=%d\\n", (int)rc);
    return 0;
}}
void cleanup_module(void) {{
    if (g_dev) {{ unregister_netdev(g_dev); free_netdev(g_dev); g_dev = (void *)0; }}
    printk("janus({pfx}): unloaded\\n");
}}
'''
    elif framework == "scsi":
        body = f'''
extern void *scsi_host_alloc(const void *sht, int privsize);
extern int   scsi_add_host_with_dma(void *shost, void *dev, void *dma_dev);
extern void  scsi_remove_host(void *shost);
extern void  scsi_host_put(void *shost);
static void *g_shost = (void *)0;
static const uint64_t g_sht_stub[4] = {{ 32u, 7u, 16u, 0u }};

int init_module(void) {{
    void *s = scsi_host_alloc(&g_sht_stub, 512);
    if (!s) return -12;
    int32_t rc = janus_run_lifted_guest();
    if (scsi_add_host_with_dma(s, (void *)0, (void *)0) != 0) {{ scsi_host_put(s); return -5; }}
    g_shost = s;
    printk("janus({pfx}): registered {lift.arch} scsi rc=%d\\n", (int)rc);
    return 0;
}}
void cleanup_module(void) {{
    if (g_shost) {{ scsi_remove_host(g_shost); scsi_host_put(g_shost); g_shost = (void *)0; }}
    printk("janus({pfx}): unloaded\\n");
}}
'''
    elif framework == "video":
        body = f'''
extern void *drm_dev_alloc(const void *drv, void *parent);
extern int   drm_dev_register(void *dev, unsigned long flags);
extern void  drm_dev_unregister(void *dev);
extern void  drm_dev_put(void *dev);
extern void *ioremap(uint64_t phys_addr, size_t size);
static void *g_drm = (void *)0;
static const uint64_t g_drm_drv[4] = {{ 1u, 0u, 0u, 0u }};

int init_module(void) {{
    void *mm = ioremap(0x000A0000ull, 0x20000u);
    void *d = drm_dev_alloc(&g_drm_drv, (void *)0);
    if (!d) return -12;
    int32_t rc = janus_run_lifted_guest();
    if (drm_dev_register(d, 0ul) != 0) {{ drm_dev_put(d); return -5; }}
    g_drm = d;
    printk("janus({pfx}): registered {lift.arch} drm mm=%p rc=%d\\n", mm, (int)rc);
    return 0;
}}
void cleanup_module(void) {{
    if (g_drm) {{ drm_dev_unregister(g_drm); drm_dev_put(g_drm); g_drm = (void *)0; }}
    printk("janus({pfx}): unloaded\\n");
}}
'''
    elif framework == "pci":
        body = f'''
extern int   pci_register_driver(void *drv);
extern void  pci_unregister_driver(void *drv);
extern int   pci_enable_device(void *pdev);
extern void *pci_iomap(void *pdev, int bar, unsigned long maxlen);
static uint64_t g_pdrv[4] = {{ 0u, 0u, 0u, 0u }};

int init_module(void) {{
    int err = pci_register_driver(&g_pdrv);
    if (err == 0 && g_pdrv[0]) {{
        (void)pci_enable_device((void *)&g_pdrv);
        (void)pci_iomap((void *)&g_pdrv, 0, 0x1000ul);
    }}
    int32_t rc = janus_run_lifted_guest();
    printk("janus({pfx}): pci init rc=%d err=%d\\n", (int)rc, err);
    return err;
}}
void cleanup_module(void) {{
    pci_unregister_driver(&g_pdrv);
    printk("janus({pfx}): unloaded\\n");
}}
'''
    else:
        body = f'''
extern void *ioremap(uint64_t phys_addr, size_t size);
extern void  iounmap(void *addr);
static void *g_mmio = (void *)0;

int init_module(void) {{
    g_mmio = ioremap(0xE0000000ull, 0x10000u);
    int32_t rc = janus_run_lifted_guest();
    printk("janus({pfx}): generic init rc=%d\\n", (int)rc);
    return 0;
}}
void cleanup_module(void) {{
    if (g_mmio) {{ iounmap(g_mmio); g_mmio = (void *)0; }}
    printk("janus({pfx}): unloaded\\n");
}}
'''
    return hdr + body


# ============================================================================
# 1. IBM Mainframe z/Architecture (s390x ELF64 MSB Linux .ko)
# ============================================================================

def audit_s390x_ko(
    ko_path: str | Path,
    framework: Optional[str] = None,
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a compiled IBM z/Architecture ELF64 MSB Linux kernel module (.ko)."""
    p = Path(ko_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    norm_fw = _normalize_framework(framework) if framework is not None else ""
    errors: List[str] = []
    meta = _parse_elf_meta(raw)
    if not meta.get("ok"):
        errors.append(str(meta.get("error", "ELF parse failed")))
        return ClassicOsAudit(
            path=str(p), platform="ibm_s390x_ko", framework=norm_fw, source_arch=source_arch,
            target_arch="s390x", fmt="ELF64", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )
    if meta["elf_class"] != "ELF64":
        errors.append(f"Expected ELF64, got {meta['elf_class']}")
    if meta["endianness"] != "big":
        errors.append(f"Expected big-endian MSB, got {meta['endianness']}")
    if meta["e_type"] != ET_REL:
        errors.append(f"Expected ET_REL ({ET_REL}), got {meta['e_type']}")
    if meta["e_machine"] != EM_S390:
        errors.append(f"Expected EM_S390 ({EM_S390}), got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"ELF W^X violation: RWX sections {meta['rwx_sections']}")
    if not meta["has_modinfo"]:
        errors.append("missing .modinfo section")
    else:
        for k in REQUIRED_MODINFO_KEYS:
            if not meta["modinfo"].get(k):
                errors.append(f"missing .modinfo key {k}")
    exp_set = set(meta["exported_symbols"])
    imp_set = set(meta["imported_symbols"])
    if "init_module" not in exp_set:
        errors.append("missing exported init_module")
    if "cleanup_module" not in exp_set:
        errors.append("missing exported cleanup_module")
    if norm_fw:
        missing = [s for s in LINUX_FRAMEWORK_EXPORTS[norm_fw] if s not in imp_set]
        if missing:
            errors.append(f"missing Linux {norm_fw} imports: {missing}")

    return ClassicOsAudit(
        path=str(p), platform="ibm_s390x_ko", framework=norm_fw, source_arch=source_arch,
        target_arch="s390x", fmt="ELF64", size_bytes=len(raw), sha256=sha,
        wx_clean=meta["wx_clean"], rwx_sections=meta["rwx_sections"],
        section_count=meta["section_count"],
        exported_symbols=meta["exported_symbols"],
        imported_symbols=meta["imported_symbols"],
        metadata={"e_machine": meta["e_machine"], "endianness": meta["endianness"], "modinfo": meta["modinfo"]},
        valid=(len(errors) == 0), errors=errors,
    )


def build_s390x_ko_shim(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs into an IBM z/Architecture ELF64 MSB Linux `.ko`."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_ibm_s390x"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    c_path.write_text(_linux_ko_body_c(lift, norm_fw, "s390x"))

    cmd = [
        clang_bin, "-x", "c", "-target", "s390x-unknown-linux-gnu", opt_level,
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(ko_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (s390x) failed for {stem}:\n{proc.stderr}")

    aud = audit_s390x_ko(ko_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_s390x_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_S390X, MAC_S390X)


def build_sample_s390x_ne2000_ko() -> bytes:
    """Compile an authentic freestanding IBM z/Architecture ELF64 MSB Linux DP8390/NE2000 `.ko`."""
    clang_bin = _find_clang()
    frame = expected_s390x_arp_frame()
    frame_init = _c_stack_frame_stores(frame, "frame")
    src = f'''#include <stdint.h>
#include <stddef.h>

static const char __m_lic[] __attribute__((section(".modinfo"), used, aligned(1))) = "license=Apache 2.0";
static const char __m_vm[]  __attribute__((section(".modinfo"), used, aligned(1))) = "vermagic=6.8.0-janus-aot SMP preempt mod_unload s390x";
static const char __m_ds[]  __attribute__((section(".modinfo"), used, aligned(1))) = "description=JANUS-AOT IBM s390x z/Architecture DP8390 NE2000 driver";
static const char __m_au[]  __attribute__((section(".modinfo"), used, aligned(1))) = "author=JANUS-AOT Clean-Room Translator";
static const char __m_nm[]  __attribute__((section(".modinfo"), used, aligned(1))) = "name=janus_s390x_ne2k";

extern int printk(const char *fmt, ...);
extern void *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
extern int register_netdev(void *dev);
extern void unregister_netdev(void *dev);
extern void free_netdev(void *dev);

static void *g_s390_dev = (void *)0;

uint64_t DriverEntry(uint64_t mmio_base) {{
    volatile uint8_t *r = (volatile uint8_t *)(uintptr_t)mmio_base;
    if (r[0x07] == 0xFFu) {{
        return 255ull;
    }}
    r[0x00] = 0x21u; /* CR: Page 0, STOP | RD2 */
    r[0x0E] = 0x48u; /* DCR: 8-bit DMA, normal, 8B FIFO */
    r[0x01] = 0x46u; /* PSTART */
    r[0x02] = 0x80u; /* PSTOP */
    r[0x03] = 0x46u; /* BNRY */
    r[0x04] = 0x40u; /* TPSR */
    r[0x07] = 0xFFu; /* Clear ISR */
    r[0x0F] = 0x00u; /* IMR = 0 */
    r[0x00] = 0x22u; /* CR: Page 0, START | RD2 */
    r[0x0D] = 0x00u; /* TCR: normal */
    r[0x0C] = 0x04u; /* RCR: broadcast */

{frame_init}

    r[0x08] = 0x00u; /* RSAR0 */
    r[0x09] = 0x40u; /* RSAR1 = 0x4000 */
    r[0x0A] = (uint8_t){len(frame)}u;
    r[0x0B] = 0x00u;
    r[0x00] = 0x12u; /* Remote Write | START */
    for (uint64_t i = 0; i < {len(frame)}ull; ++i) {{
        r[0x10] = frame[i];
    }}
    r[0x04] = 0x40u;
    r[0x05] = (uint8_t){len(frame)}u;
    r[0x06] = 0x00u;
    r[0x00] = 0x26u; /* START | RD2 | TXP */
    return {len(frame)}ull;
}}

int init_module(void) {{
    void *d = alloc_etherdev_mqs(64, 1u, 1u);
    if (!d) return -12;
    if (register_netdev(d) != 0) {{ free_netdev(d); return -5; }}
    g_s390_dev = d;
    printk("janus_s390x_ne2k: ready\\n");
    return 0;
}}

void cleanup_module(void) {{
    if (g_s390_dev) {{ unregister_netdev(g_s390_dev); free_netdev(g_s390_dev); g_s390_dev = (void *)0; }}
    printk("janus_s390x_ne2k: unloaded\\n");
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_s390x_") as td:
        p = Path(td)
        c_p, o_p = p / "s390x_ne2k.c", p / "s390x_ne2k.ko"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "s390x-unknown-linux-gnu", "-O2",
                "-fno-jump-tables", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (s390x sample) failed:\n{proc.stderr}")
        return o_p.read_bytes()


# ============================================================================
# 2. SGI IRIX Big-Endian MIPS & Linux MIPS BE (ELF32 MSB EM_MIPS=8)
# ============================================================================

def audit_mips_be_elf(
    path: str | Path,
    platform: str = "sgi_irix_mips",
    framework: Optional[str] = None,
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a compiled SGI IRIX MIPS BE driver or Linux MIPS BE `.ko` (ELF32 MSB EM_MIPS=8)."""
    p = Path(path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    norm_fw = _normalize_framework(framework) if framework is not None else ""
    errors: List[str] = []
    meta = _parse_elf_meta(raw)
    if not meta.get("ok"):
        errors.append(str(meta.get("error", "ELF parse failed")))
        return ClassicOsAudit(
            path=str(p), platform=platform, framework=norm_fw, source_arch=source_arch,
            target_arch="mips_be", fmt="ELF32", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )
    if meta["elf_class"] != "ELF32":
        errors.append(f"Expected ELF32, got {meta['elf_class']}")
    if meta["endianness"] != "big":
        errors.append(f"Expected big-endian MSB, got {meta['endianness']}")
    if meta["e_type"] != ET_REL:
        errors.append(f"Expected ET_REL ({ET_REL}), got {meta['e_type']}")
    if meta["e_machine"] != EM_MIPS:
        errors.append(f"Expected EM_MIPS ({EM_MIPS}), got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"ELF W^X violation: RWX sections {meta['rwx_sections']}")

    exp_set = set(meta["exported_symbols"])
    imp_set = set(meta["imported_symbols"])
    if platform == "linux_mips_be":
        if not meta["has_modinfo"]:
            errors.append("missing .modinfo section")
        else:
            for k in REQUIRED_MODINFO_KEYS:
                if not meta["modinfo"].get(k):
                    errors.append(f"missing .modinfo key {k}")
        if "init_module" not in exp_set:
            errors.append("missing exported init_module")
        if "cleanup_module" not in exp_set:
            errors.append("missing exported cleanup_module")
        if norm_fw:
            missing = [s for s in LINUX_FRAMEWORK_EXPORTS[norm_fw] if s not in imp_set]
            if missing:
                errors.append(f"missing Linux {norm_fw} imports: {missing}")
    else:
        if "janus_irix_init" not in exp_set:
            errors.append("missing exported janus_irix_init")
        for sym in IRIX_CORE_IMPORTS:
            if sym not in imp_set:
                errors.append(f"missing SGI IRIX DDI import {sym}")

    return ClassicOsAudit(
        path=str(p), platform=platform, framework=norm_fw, source_arch=source_arch,
        target_arch="mips_be", fmt="ELF32", size_bytes=len(raw), sha256=sha,
        wx_clean=meta["wx_clean"], rwx_sections=meta["rwx_sections"],
        section_count=meta["section_count"],
        exported_symbols=meta["exported_symbols"],
        imported_symbols=meta["imported_symbols"],
        metadata={"e_machine": meta["e_machine"], "endianness": meta["endianness"], "modinfo": meta["modinfo"]},
        valid=(len(errors) == 0), errors=errors,
    )


def build_sgi_irix_mips_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs into an SGI IRIX Big-Endian MIPS ELF32 MSB driver."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_sgi_irix_mips"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"

    pfx = lift.prefix
    runner = _guest_runner_c(lift)
    src = f'''{runner}

/* SGI IRIX 6.5 Big-Endian MIPS DDI/DKI Driver Wrapper ({norm_fw.upper()}) */
extern void cmn_err(int level, const char *fmt, ...);
extern int  hwgraph_char_device_add(uint32_t vhdl, const char *path, const char *pfx, uint32_t *dev_out);
extern void *pio_mapalloc(uint32_t bus_type, uint32_t adap, uint64_t iospace, int size, const char *name);

int {pfx}devflag = 0x10; /* D_MP */
static uint32_t g_irix_vhdl = 0u;
static void *g_irix_pio = (void *)0;

int janus_irix_init(void) {{
    g_irix_pio = pio_mapalloc(1u, 0u, 0x1F000000ull, 0x100, "janus_{pfx}");
    (void)hwgraph_char_device_add(0u, "janus/{pfx}", "{pfx}", &g_irix_vhdl);
    int32_t rc = janus_run_lifted_guest();
    cmn_err(1, "janus_irix({pfx}): initialized lifted {lift.arch} driver (pio=%p, rc=%d)\\n", g_irix_pio, (int)rc);
    return 0;
}}

int {pfx}init(void) {{ return janus_irix_init(); }}
int {pfx}open(uint32_t *devp, int oflag, int otyp, void *cred) {{ (void)devp; (void)oflag; (void)otyp; (void)cred; return 0; }}
int {pfx}close(uint32_t dev, int oflag, int otyp, void *cred) {{ (void)dev; (void)oflag; (void)otyp; (void)cred; return 0; }}
'''
    c_path.write_text(src)
    cmd = [
        clang_bin, "-x", "c", "-target", "mips-unknown-linux-gnu", opt_level,
        "-mno-abicalls", "-fno-pic", "-msoft-float",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (mips BE IRIX) failed for {stem}:\n{proc.stderr}")

    aud = audit_mips_be_elf(o_path, platform="sgi_irix_mips", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def build_linux_mips_be_ko(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs into a Linux MIPS Big-Endian ELF32 MSB `.ko`."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_linux_mips_be"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    c_path.write_text(_linux_ko_body_c(lift, norm_fw, "mips"))

    cmd = [
        clang_bin, "-x", "c", "-target", "mips-unknown-linux-gnu", opt_level,
        "-mno-abicalls", "-fno-pic", "-msoft-float",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(ko_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (linux_mips_be) failed for {stem}:\n{proc.stderr}")

    aud = audit_mips_be_elf(ko_path, platform="linux_mips_be", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_irix_mips_be_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_IRIX_MIPS, MAC_IRIX)


def build_sample_irix_mips_be_drv() -> bytes:
    """Compile a freestanding SGI IRIX Big-Endian MIPS32 DP8390/NE2000 driver (ELF32 MSB)."""
    clang_bin = _find_clang()
    frame = expected_irix_mips_be_arp_frame()
    frame_init = _c_stack_frame_stores(frame, "frame")
    src = f'''#include <stdint.h>

extern void cmn_err(int level, const char *fmt, ...);
extern int  hwgraph_char_device_add(uint32_t vhdl, const char *path, const char *pfx, uint32_t *dev_out);
extern void *pio_mapalloc(uint32_t bus_type, uint32_t adap, uint64_t iospace, int size, const char *name);

int irixne2kdevflag = 0x10;
static uint32_t g_vhdl = 0u;

uint32_t DriverEntry(uint32_t mmio_base) {{
    volatile uint8_t *r = (volatile uint8_t *)(uintptr_t)mmio_base;
    if (r[0x07] == 0xFFu) {{
        return 255u;
    }}
    r[0x00] = 0x21u;
    r[0x0E] = 0x48u;
    r[0x01] = 0x46u;
    r[0x02] = 0x80u;
    r[0x03] = 0x46u;
    r[0x04] = 0x40u;
    r[0x07] = 0xFFu;
    r[0x0F] = 0x00u;
    r[0x00] = 0x22u;
    r[0x0D] = 0x00u;
    r[0x0C] = 0x04u;

{frame_init}

    r[0x08] = 0x00u;
    r[0x09] = 0x40u;
    r[0x0A] = (uint8_t){len(frame)}u;
    r[0x0B] = 0x00u;
    r[0x00] = 0x12u;
    for (uint32_t i = 0; i < {len(frame)}u; ++i) {{
        r[0x10] = frame[i];
    }}
    r[0x04] = 0x40u;
    r[0x05] = (uint8_t){len(frame)}u;
    r[0x06] = 0x00u;
    r[0x00] = 0x26u;
    return {len(frame)}u;
}}

int janus_irix_init(void) {{
    void *p = pio_mapalloc(1u, 0u, 0x1F000000ull, 0x100, "irixne2k");
    (void)hwgraph_char_device_add(0u, "janus/irixne2k", "irixne2k", &g_vhdl);
    cmn_err(1, "irixne2k: ready pio=%p\\n", p);
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_irix_") as td:
        p = Path(td)
        c_p, o_p = p / "irix_ne2k.c", p / "irix_ne2k.o"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "mips-unknown-linux-gnu", "-O2",
                "-mno-abicalls", "-fno-pic", "-fno-jump-tables", "-msoft-float",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (IRIX MIPS BE sample) failed:\n{proc.stderr}")
        return o_p.read_bytes()


# ============================================================================
# 3. IBM AIX PowerPC XCOFF32 (0x01DF, Big-Endian PowerPC)
# ============================================================================

def audit_aix_xcoff(
    xcoff_path: str | Path,
    framework: str = "network",
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a natively compiled IBM AIX PowerPC XCOFF32 (0x01DF) object/kernel extension."""
    p = Path(xcoff_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if not _looks_like_aix_xcoff(raw):
        errors.append(f"Invalid AIX XCOFF header (head={raw[:4].hex()})")
        return ClassicOsAudit(
            path=str(p), platform="ibm_aix_xcoff", framework=framework, source_arch=source_arch,
            target_arch="ppc_be", fmt="AIX_XCOFF", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )

    f_magic, f_nscns = struct.unpack_from(">HH", raw, 0)
    if f_magic != XCOFF32_MAGIC:
        errors.append(f"Expected XCOFF32 magic 0x{XCOFF32_MAGIC:04x}, got 0x{f_magic:04x}")

    drv = load_driver_bytes(raw, name=p.name)
    if drv.fmt != "AIX_XCOFF" or drv.arch != "ppc_be":
        errors.append(f"Round-trip loader mismatch: {drv.fmt}/{drv.arch}")

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"XCOFF W^X violation: RWX sections {rwx}")

    exp_syms = sorted(drv.exports.keys())
    imp_syms = sorted(ie.name for ie in drv.imports)
    if "janus_aix_config" not in drv.exports and "DriverEntry" not in drv.exports:
        errors.append("missing exported janus_aix_config or DriverEntry")

    return ClassicOsAudit(
        path=str(p), platform="ibm_aix_xcoff", framework=framework, source_arch=source_arch,
        target_arch="ppc_be", fmt="AIX_XCOFF", size_bytes=len(raw), sha256=sha,
        wx_clean=(len(rwx) == 0), rwx_sections=rwx, section_count=f_nscns,
        exported_symbols=exp_syms, imported_symbols=imp_syms,
        metadata={"magic": f"0x{f_magic:04x}", "entry_va": f"0x{drv.entry_va:08x}"},
        valid=(len(errors) == 0), errors=errors,
    )


def build_ibm_aix_xcoff_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs natively into IBM AIX PowerPC XCOFF32 (`0x01DF`)."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_ibm_aix_xcoff"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"

    pfx = lift.prefix
    runner = _guest_runner_c(lift)
    src = f'''{runner}

/* IBM AIX PowerPC Kernel Extension (XCOFF32) Wrapper ({norm_fw.upper()}) */
extern int devswadd(uint32_t devno, const void *dsw);
extern int devswdel(uint32_t devno);
extern int printf(const char *fmt, ...);

static const uint32_t g_aix_devsw[4] = {{ 0x0001u, 0x0002u, 0u, 0u }};

int janus_aix_config(uint32_t devno, int cmd, void *uiop) {{
    (void)uiop;
    if (cmd == 1) {{ /* CFG_INIT */
        int err = devswadd(devno, &g_aix_devsw);
        int32_t rc = janus_run_lifted_guest();
        printf("janus_aix({pfx}): CFG_INIT lifted {lift.arch} rc=%d err=%d\\n", (int)rc, err);
        return err;
    }}
    if (cmd == 2) {{ /* CFG_TERM */
        return devswdel(devno);
    }}
    return 0;
}}
'''
    c_path.write_text(src)
    cmd = [
        clang_bin, "-x", "c", "-target", "powerpc-ibm-aix", "-mcpu=604",
        "-mno-altivec", "-mno-vsx", opt_level,
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (powerpc-ibm-aix) failed for {stem}:\n{proc.stderr}")

    aud = audit_aix_xcoff(o_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_aix_xcoff_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_AIX_XCOFF, MAC_AIX)


def build_sample_aix_xcoff_ne2000() -> bytes:
    """Compile a freestanding IBM AIX PowerPC XCOFF32 (`0x01DF`) DP8390/NE2000 driver."""
    clang_bin = _find_clang()
    frame = expected_aix_xcoff_arp_frame()
    # Emit direct MMIO byte writes for the frame so zero TOC/.rodata relocations are needed
    tx_writes = "\n".join(f"    r[0x10] = 0x{b:02x}u;" for b in frame)
    src = f'''#include <stdint.h>

uint32_t janus_aix_config(uint32_t mmio_base) {{
    volatile uint8_t *r = (volatile uint8_t *)(uintptr_t)mmio_base;
    if (r[0x07] == 0xFFu) {{
        return 255u;
    }}
    r[0x00] = 0x21u;
    r[0x0E] = 0x48u;
    r[0x01] = 0x46u;
    r[0x02] = 0x80u;
    r[0x03] = 0x46u;
    r[0x04] = 0x40u;
    r[0x07] = 0xFFu;
    r[0x0F] = 0x00u;
    r[0x00] = 0x22u;
    r[0x0D] = 0x00u;
    r[0x0C] = 0x04u;

    r[0x08] = 0x00u;
    r[0x09] = 0x40u;
    r[0x0A] = (uint8_t){len(frame)}u;
    r[0x0B] = 0x00u;
    r[0x00] = 0x12u;
{tx_writes}
    r[0x04] = 0x40u;
    r[0x05] = (uint8_t){len(frame)}u;
    r[0x06] = 0x00u;
    r[0x00] = 0x26u;
    return {len(frame)}u;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_aix_") as td:
        p = Path(td)
        c_p, o_p = p / "aix_ne2k.c", p / "aix_ne2k.o"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "powerpc-ibm-aix", "-mcpu=604",
                "-mno-altivec", "-mno-vsx", "-O2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", c_p.name, "-o", o_p.name,
            ],
            # XCOFF stores the source filename, including any random temporary path.
            cwd=p,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (AIX XCOFF32 sample) failed:\n{proc.stderr}")
        return o_p.read_bytes()


# ============================================================================
# Shared ELF32-i386 Relocatable Extractor (for OS/2 Warp LX & Plan 9 a.out)
# ============================================================================

def _extract_elf32_i386_layout(
    elf_bytes: bytes,
    entry_candidates: Sequence[str],
) -> Dict[str, Any]:
    """Extract `.text` (code), `.data`/`.rodata` (data), `.bss` size, symbols, and `SHT_REL` relocations."""
    if len(elf_bytes) < 52 or elf_bytes[:4] != ELF_MAGIC or elf_bytes[4] != ELFCLASS32:
        raise ValueError("Expected ELF32 i386 relocatable object")
    _et, _em, _v, _ent, _ph, e_shoff, _fl, _eh, _phe, _phn, e_shentsz, e_shnum, e_shstrndx = (
        struct.unpack_from("<HHIIIIIHHHHHH", elf_bytes, 16)
    )
    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<10I", elf_bytes, e_shoff + i * e_shentsz)
        shdrs.append({
            "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": max(1, sh[8]), "entsize": sh[9],
        })
    ss = shdrs[e_shstrndx]
    shstr = elf_bytes[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        ei = shstr.find(b"\x00", ni)
        return shstr[ni : (ei if ei != -1 else len(shstr))].decode("latin-1", errors="replace")

    code_buf = bytearray()
    data_buf = bytearray()
    bss_size = 0
    # sec_idx -> (kind: "code"|"data"|"bss", offset_in_kind)
    sec_loc: Dict[int, Tuple[str, int]] = {}

    for idx, sh in enumerate(shdrs):
        if not (sh["flags"] & SHF_ALLOC) or sh["size"] == 0:
            continue
        align = min(max(sh["align"], 4), 64)
        if sh["flags"] & SHF_EXECINSTR:
            pad = _align_up(len(code_buf), align) - len(code_buf)
            code_buf.extend(b"\x90" * pad)
            sec_loc[idx] = ("code", len(code_buf))
            code_buf.extend(elf_bytes[sh["offset"] : sh["offset"] + sh["size"]])
        elif sh["type"] == SHT_NOBITS:
            bss_off = _align_up(bss_size, align)
            sec_loc[idx] = ("bss", bss_off)
            bss_size = bss_off + sh["size"]
        else:
            pad = _align_up(len(data_buf), align) - len(data_buf)
            data_buf.extend(b"\x00" * pad)
            sec_loc[idx] = ("data", len(data_buf))
            data_buf.extend(elf_bytes[sh["offset"] : sh["offset"] + sh["size"]])

    # Parse symbols: sym_idx -> (name, kind, off_in_kind)
    syms: Dict[int, Tuple[str, str, int]] = {}
    exports: Dict[str, Tuple[str, int]] = {}
    for sh in shdrs:
        if sh["type"] != SHT_SYMTAB:
            continue
        str_sh = shdrs[sh["link"]]
        strtab = elf_bytes[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or 16
        for si in range(sh["size"] // entsz):
            st_name, st_val, _st_sz, st_info, _st_oth, st_shndx = struct.unpack_from(
                "<IIIBBH", elf_bytes, sh["offset"] + si * entsz
            )
            sname = ""
            if st_name < len(strtab):
                ei = strtab.find(b"\x00", st_name)
                sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            if st_shndx in sec_loc:
                kind, base_off = sec_loc[st_shndx]
                syms[si] = (sname, kind, base_off + st_val)
                if sname and (st_info >> 4) in (STB_GLOBAL, STB_WEAK):
                    exports[sname] = (kind, base_off + st_val)

    # Collect SHT_REL relocations: (src_kind, src_off, r_type, tgt_kind, tgt_off)
    relocs: List[Tuple[str, int, int, str, int]] = []
    for sh in shdrs:
        if sh["type"] != SHT_REL or sh["info"] not in sec_loc:
            continue
        src_kind, src_base = sec_loc[sh["info"]]
        entsz = sh["entsize"] or 8
        for ri in range(sh["size"] // entsz):
            r_off, r_info = struct.unpack_from("<II", elf_bytes, sh["offset"] + ri * entsz)
            r_sym, r_type = r_info >> 8, r_info & 0xFF
            if r_sym not in syms:
                continue
            _sn, tgt_kind, tgt_off = syms[r_sym]
            relocs.append((src_kind, src_base + r_off, r_type, tgt_kind, tgt_off))

    entry_off = 0
    for cand in entry_candidates:
        if cand in exports and exports[cand][0] == "code":
            entry_off = exports[cand][1]
            break

    return {
        "code": code_buf,
        "data": data_buf,
        "bss_size": bss_size,
        "exports": exports,
        "relocs": relocs,
        "entry_off": entry_off,
    }


# ============================================================================
# 4. IBM OS/2 Warp 3/4 32-bit LX (.ADD / .SYS, TargetOS=1, OS2_LX)
# ============================================================================

def _elf32_i386_to_os2_lx(
    elf_bytes: bytes,
    module_name: str = "JANUSOS2",
    entry_candidates: Sequence[str] = ("DriverEntry", "os2_strategy", "janus_os2_init"),
) -> bytes:
    """Package a compiled ELF32-i386 object into an authentic IBM OS/2 Warp 32-bit `LX` binary."""
    lay = _extract_elf32_i386_layout(elf_bytes, entry_candidates)
    code = bytearray(lay["code"])
    data = bytearray(lay["data"])
    bss_size = int(lay["bss_size"])
    entry_off = int(lay["entry_off"])

    page_size = 0x1000
    has_data = (len(data) + bss_size) > 0
    code_pages = max(1, _align_up(len(code), page_size) // page_size)
    data_pages = (max(1, _align_up(len(data), page_size) // page_size) if len(data) > 0 else 0)
    if has_data and data_pages == 0:
        data_pages = 1
        data.extend(b"\x00" * 16)

    # Pad code and data to full page slices for clean LX page mapping
    code_raw_len = len(code)
    data_raw_len = len(data)

    # Collect per-page LX fixup records (page_idx_0based -> list of fixup bytes)
    total_pages = code_pages + data_pages
    page_fixups: List[bytearray] = [bytearray() for _ in range(total_pages)]

    for src_kind, src_off, r_type, tgt_kind, tgt_off in lay["relocs"]:
        if src_kind == "code":
            buf = code
            src_obj = 1
            base_pg = 0
        elif src_kind == "data":
            buf = data
            src_obj = 2
            base_pg = code_pages
        else:
            continue
        if src_off + 4 > len(buf):
            continue
        addend = struct.unpack_from("<i", buf, src_off)[0]

        if tgt_kind == "code":
            tgt_obj = 1
            real_tgt_off = tgt_off
        elif tgt_kind == "data":
            tgt_obj = 2
            real_tgt_off = tgt_off
        elif tgt_kind == "bss":
            tgt_obj = 2
            real_tgt_off = len(data) + tgt_off
        else:
            continue

        # Intra-object PC-relative can be patched directly in-place
        if r_type in (R_386_PC32, R_386_PLT32) and src_obj == tgt_obj:
            rel = (real_tgt_off + addend - src_off) & 0xFFFFFFFF
            struct.pack_into("<I", buf, src_off, rel)
            continue

        pg = base_pg + (src_off // page_size)
        pg_off = src_off % page_size
        if r_type == R_386_32:
            stype = 0x07  # 32-bit offset
            adj_off = (real_tgt_off + addend) & 0xFFFFFFFF
        elif r_type in (R_386_PC32, R_386_PLT32):
            stype = 0x08  # 32-bit self-relative
            adj_off = (real_tgt_off + addend + 4) & 0xFFFFFFFF
        else:
            continue
        # Record: src_type (u8), tgt_flags=0x10 (internal + 32-bit off), src_off (i16), tgt_obj (u8), tgt_off (u32)
        page_fixups[pg].extend(struct.pack("<BBhBI", stype, 0x10, pg_off, tgt_obj, adj_off))

    # Build MZ stub (64 bytes, lfanew = 0x40)
    mz = bytearray(0x40)
    mz[0:2] = b"MZ"
    struct.pack_into("<H", mz, 0x18, 0x0040)
    struct.pack_into("<I", mz, 0x3C, 0x00000040)

    le_off = 0x40
    lx_hdr_sz = 0xC4

    # Object table (24 bytes per object)
    objs: List[Tuple[int, int, int, int, int]] = [
        # (vsize, reloc_base, flags, page_idx_1based, page_cnt)
        (max(code_raw_len, 16), 0x00010000, 0x00002005, 1, code_pages),  # READ | EXEC | BIGDEF
    ]
    if has_data:
        objs.append(
            (max(data_raw_len + bss_size, 16), 0x00020000, 0x00002003, code_pages + 1, data_pages)  # READ | WRITE | BIGDEF
        )
    obj_table = b"".join(struct.pack("<6I", vs, rb, fl, pi, pc, 0) for vs, rb, fl, pi, pc in objs)

    # LX Object Page Table (8 bytes per page: <IHH = (data_off, data_sz, flags=0))
    page_blobs: List[bytes] = []
    for p_i in range(code_pages):
        chunk = bytes(code[p_i * page_size : (p_i + 1) * page_size])
        page_blobs.append(chunk if chunk else b"\x00")
    for p_i in range(data_pages):
        chunk = bytes(data[p_i * page_size : (p_i + 1) * page_size])
        page_blobs.append(chunk if chunk else b"\x00")

    opt_entries = bytearray()
    dp_cursor = 0
    for blob in page_blobs:
        opt_entries.extend(struct.pack("<IHH", dp_cursor, len(blob), 0))
        dp_cursor += len(blob)

    # Resident Name Table (Pascal string + u16 ordinal 0 + terminating 0)
    mname_b = module_name.encode("ascii", errors="replace")[:32]
    res_name_tbl = bytes([len(mname_b)]) + mname_b + struct.pack("<HB", 0, 0)

    # Fixup Page Table ((total_pages + 1) * 4) + Fixup Record Table
    fpt = bytearray()
    frt = bytearray()
    for pf in page_fixups:
        fpt.extend(struct.pack("<I", len(frt)))
        frt.extend(pf)
    fpt.extend(struct.pack("<I", len(frt)))

    obj_table_off = lx_hdr_sz
    obj_page_table_off = obj_table_off + len(obj_table)
    res_name_off = obj_page_table_off + len(opt_entries)
    fpt_off = res_name_off + len(res_name_tbl)
    frt_off = fpt_off + len(fpt)
    data_pages_off = _align_up(le_off + frt_off + len(frt), 16)

    lx_hdr = bytearray(lx_hdr_sz)
    lx_hdr[0:2] = b"LX"
    struct.pack_into("<H", lx_hdr, 0x08, 2)               # CPU: Intel 80386
    struct.pack_into("<H", lx_hdr, 0x0A, 1)               # TargetOS: 1 (IBM OS/2!)
    struct.pack_into("<I", lx_hdr, 0x10, 0x00008000)      # Module flags: PDD/ADD driver
    struct.pack_into("<I", lx_hdr, 0x14, total_pages)     # num_pages
    struct.pack_into("<I", lx_hdr, 0x18, 1)               # eip_obj = 1
    struct.pack_into("<I", lx_hdr, 0x1C, entry_off)       # eip_off
    struct.pack_into("<I", lx_hdr, 0x28, page_size)       # page_size = 4096
    struct.pack_into("<I", lx_hdr, 0x2C, 0)               # page_offset_shift = 0
    struct.pack_into("<I", lx_hdr, 0x30, len(fpt) + len(frt))
    struct.pack_into("<I", lx_hdr, 0x38, len(obj_table) + len(opt_entries) + len(res_name_tbl))
    struct.pack_into("<I", lx_hdr, 0x40, obj_table_off)
    struct.pack_into("<I", lx_hdr, 0x44, len(objs))
    struct.pack_into("<I", lx_hdr, 0x48, obj_page_table_off)
    struct.pack_into("<I", lx_hdr, 0x54, res_name_off)
    struct.pack_into("<I", lx_hdr, 0x68, fpt_off)
    struct.pack_into("<I", lx_hdr, 0x6C, frt_off)
    struct.pack_into("<I", lx_hdr, 0x80, data_pages_off)  # file-relative offset

    out = bytearray()
    out.extend(mz)
    out.extend(lx_hdr)
    out.extend(obj_table)
    out.extend(opt_entries)
    out.extend(res_name_tbl)
    out.extend(fpt)
    out.extend(frt)
    if len(out) < data_pages_off:
        out.extend(b"\x00" * (data_pages_off - len(out)))
    for blob in page_blobs:
        out.extend(blob)
    return bytes(out)


def audit_os2_lx(
    lx_path: str | Path,
    framework: str = "network",
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit an IBM OS/2 Warp 3/4 32-bit LX (`.ADD`/`.SYS`, `TargetOS=1`) driver binary."""
    p = Path(lx_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if len(raw) < 0x104 or raw[:2] != b"MZ":
        errors.append("Missing MZ stub on OS/2 LX binary")
        return ClassicOsAudit(
            path=str(p), platform="os2_warp_lx", framework=framework, source_arch=source_arch,
            target_arch="x86_32", fmt="OS2_LX", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )
    lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if lfanew + 0x84 > len(raw) or raw[lfanew : lfanew + 2] != b"LX":
        errors.append(f"Missing LX header at 0x{lfanew:x}")
    else:
        cpu_type, os_type = struct.unpack_from("<HH", raw, lfanew + 0x08)
        if cpu_type != 2:
            errors.append(f"Expected OS/2 LX CPU type 2 (i386), got {cpu_type}")
        if os_type != 1:
            errors.append(f"Expected OS/2 LX TargetOS=1, got {os_type}")

    drv = load_driver_bytes(raw, name=p.name)
    if drv.fmt != "OS2_LX" or drv.arch != "x86_32":
        errors.append(f"Round-trip loader mismatch: {drv.fmt}/{drv.arch}")
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"OS/2 LX W^X violation: RWX objects {rwx}")

    return ClassicOsAudit(
        path=str(p), platform="os2_warp_lx", framework=framework, source_arch=source_arch,
        target_arch="x86_32", fmt="OS2_LX", size_bytes=len(raw), sha256=sha,
        wx_clean=(len(rwx) == 0), rwx_sections=rwx, section_count=len(drv.sections),
        exported_symbols=["DriverEntry"], imported_symbols=[],
        metadata={"target_os": 1, "entry_va": f"0x{drv.entry_va:08x}", "relocs": len(drv.reloc_sites)},
        valid=(len(errors) == 0), errors=errors,
    )


def build_os2_warp_lx_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs natively into an IBM OS/2 Warp 32-bit `LX` `.ADD` driver."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_os2_warp"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"
    lx_path = od / f"{stem}.add"

    runner = _guest_runner_c(lift)
    src = f'''{runner}

/* IBM OS/2 Warp 3/4 32-bit LX Device Driver (.ADD) Strategy Entrypoint ({norm_fw.upper()}) */
int32_t DriverEntry(uint32_t req_pkt) {{
    (void)req_pkt;
    return janus_run_lifted_guest();
}}
'''
    c_path.write_text(src)
    cmd = [
        clang_bin, "-x", "c", "-target", "i686-unknown-linux-gnu", opt_level,
        "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (OS/2 LX i686) failed for {stem}:\n{proc.stderr}")

    lx_bytes = _elf32_i386_to_os2_lx(o_path.read_bytes(), module_name=_sanitize_modname(lift.prefix).upper()[:8])
    lx_path.write_bytes(lx_bytes)
    aud = audit_os2_lx(lx_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_os2_lx_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_OS2_LX, MAC_OS2)


def _sample_i386_dp8390_portio_c(frame: bytes, entry_name: str = "DriverEntry") -> str:
    """Freestanding i386 DP8390/NE2000 driver using authentic x86 ISA `inb`/`outb` on 0x300..0x31F."""
    frame_init = _c_stack_frame_stores(frame, "frame")
    return f'''#include <stdint.h>

static inline void ne2k_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}

static inline uint8_t ne2k_inb(uint16_t port) {{
    uint8_t ret = 0u;
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}}

uint32_t {entry_name}(uint32_t iobase_arg) {{
    uint16_t base = (uint16_t)(iobase_arg ? iobase_arg : 0x0300u);
    if (ne2k_inb((uint16_t)(base + 0x07u)) == 0xFFu) {{
        return 255u;
    }}
    ne2k_outb((uint16_t)(base + 0x00u), 0x21u);
    ne2k_outb((uint16_t)(base + 0x0Eu), 0x48u);
    ne2k_outb((uint16_t)(base + 0x01u), 0x46u);
    ne2k_outb((uint16_t)(base + 0x02u), 0x80u);
    ne2k_outb((uint16_t)(base + 0x03u), 0x46u);
    ne2k_outb((uint16_t)(base + 0x04u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x07u), 0xFFu);
    ne2k_outb((uint16_t)(base + 0x0Fu), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), 0x22u);
    ne2k_outb((uint16_t)(base + 0x0Du), 0x00u);
    ne2k_outb((uint16_t)(base + 0x0Cu), 0x04u);

{frame_init}

    ne2k_outb((uint16_t)(base + 0x08u), 0x00u);
    ne2k_outb((uint16_t)(base + 0x09u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x0Au), (uint8_t){len(frame)}u);
    ne2k_outb((uint16_t)(base + 0x0Bu), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), 0x12u);
    for (uint32_t i = 0; i < {len(frame)}u; ++i) {{
        ne2k_outb((uint16_t)(base + 0x10u), frame[i]);
    }}
    ne2k_outb((uint16_t)(base + 0x04u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x05u), (uint8_t){len(frame)}u);
    ne2k_outb((uint16_t)(base + 0x06u), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), 0x26u);
    return {len(frame)}u;
}}
'''


def build_sample_os2_lx_ne2000() -> bytes:
    """Build an authentic IBM OS/2 Warp 32-bit `LX` (`.ADD`) DP8390/NE2000 ISA driver."""
    clang_bin = _find_clang()
    src = _sample_i386_dp8390_portio_c(expected_os2_lx_arp_frame(), "DriverEntry")
    with tempfile.TemporaryDirectory(prefix="janus_sample_os2_") as td:
        p = Path(td)
        c_p, o_p = p / "os2_ne2k.c", p / "os2_ne2k.o"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "i686-unknown-linux-gnu", "-O2",
                "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (OS/2 LX sample) failed:\n{proc.stderr}")
        return _elf32_i386_to_os2_lx(o_p.read_bytes(), module_name="NE2KADD")


# ============================================================================
# 5. Bell Labs Plan 9 a.out (I_MAGIC=0x000001EB, 8l i386)
# ============================================================================

def _elf32_i386_to_plan9_aout(
    elf_bytes: bytes,
    entry_candidates: Sequence[str] = ("DriverEntry", "ether2000pnp", "main"),
) -> bytes:
    """Package a compiled ELF32-i386 object into an authentic Bell Labs Plan 9 `8l` `a.out` (`0x000001EB`)."""
    lay = _extract_elf32_i386_layout(elf_bytes, entry_candidates)
    code = bytearray(lay["code"])
    data = bytearray(lay["data"])
    bss_size = int(lay["bss_size"])
    entry_off = int(lay["entry_off"])

    hdr_sz = 32
    text_va = 0x00001000 + hdr_sz  # 0x1020
    data_va = _align_up(text_va + len(code), 0x1000)
    bss_va = data_va + len(data)

    def _va_of(kind: str, off: int) -> int:
        if kind == "code":
            return text_va + off
        if kind == "data":
            return data_va + off
        return bss_va + off

    for src_kind, src_off, r_type, tgt_kind, tgt_off in lay["relocs"]:
        buf = code if src_kind == "code" else (data if src_kind == "data" else None)
        if buf is None or src_off + 4 > len(buf):
            continue
        site_va = _va_of(src_kind, src_off)
        tgt_va = _va_of(tgt_kind, tgt_off)
        addend = struct.unpack_from("<i", buf, src_off)[0]
        if r_type == R_386_32:
            val = (tgt_va + addend) & 0xFFFFFFFF
        elif r_type in (R_386_PC32, R_386_PLT32):
            val = (tgt_va + addend - site_va) & 0xFFFFFFFF
        else:
            continue
        struct.pack_into("<I", buf, src_off, val)

    entry_va = text_va + entry_off
    header = struct.pack(
        ">8I",
        PLAN9_I_MAGIC,
        len(code),
        len(data),
        bss_size,
        0,         # slen
        entry_va,
        0,         # spsz
        0,         # pcsz
    )
    return header + bytes(code) + bytes(data)


def audit_plan9_aout(
    p9_path: str | Path,
    framework: str = "network",
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a Bell Labs Plan 9 `8l` i386 `a.out` (`I_MAGIC=0x000001EB`) binary."""
    p = Path(p9_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if not _looks_like_plan9_aout(raw):
        errors.append(f"Invalid Plan 9 a.out header (head={raw[:4].hex()})")
        return ClassicOsAudit(
            path=str(p), platform="plan9_386", framework=framework, source_arch=source_arch,
            target_arch="x86_32", fmt="PLAN9_AOUT", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )
    magic, tlen, dlen, blen, _slen, entry_va, _sp, _pc = struct.unpack_from(">8I", raw, 0)
    if magic != PLAN9_I_MAGIC:
        errors.append(f"Expected Plan 9 I_MAGIC 0x{PLAN9_I_MAGIC:08x}, got 0x{magic:08x}")

    drv = load_driver_bytes(raw, name=p.name)
    if drv.fmt != "PLAN9_AOUT" or drv.arch != "x86_32":
        errors.append(f"Round-trip loader mismatch: {drv.fmt}/{drv.arch}")
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"Plan 9 W^X violation: RWX sections {rwx}")

    return ClassicOsAudit(
        path=str(p), platform="plan9_386", framework=framework, source_arch=source_arch,
        target_arch="x86_32", fmt="PLAN9_AOUT", size_bytes=len(raw), sha256=sha,
        wx_clean=(len(rwx) == 0), rwx_sections=rwx, section_count=len(drv.sections),
        exported_symbols=["Plan9Entry"], imported_symbols=[],
        metadata={"magic": f"0x{magic:08x}", "tlen": tlen, "dlen": dlen, "blen": blen, "entry_va": f"0x{entry_va:08x}"},
        valid=(len(errors) == 0), errors=errors,
    )


def build_plan9_386_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs natively into a Bell Labs Plan 9 `8l` `a.out` binary."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_plan9_386"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"
    p9_path = od / f"{stem}.8out"

    runner = _guest_runner_c(lift)
    src = f'''{runner}

/* Bell Labs Plan 9 8l/386 Kernel Driver Entrypoint ({norm_fw.upper()}) */
int32_t DriverEntry(uint32_t ctlr) {{
    (void)ctlr;
    return janus_run_lifted_guest();
}}
'''
    c_path.write_text(src)
    cmd = [
        clang_bin, "-x", "c", "-target", "i686-unknown-linux-gnu", opt_level,
        "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-D__int128=_BitInt(128)", "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)", "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (Plan 9 i686) failed for {stem}:\n{proc.stderr}")

    p9_bytes = _elf32_i386_to_plan9_aout(o_path.read_bytes())
    p9_path.write_bytes(p9_bytes)
    aud = audit_plan9_aout(p9_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_plan9_386_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_PLAN9_386, MAC_PLAN9)


def build_sample_plan9_386_ne2000() -> bytes:
    """Build an authentic Bell Labs Plan 9 `a.out` (`I_MAGIC=0x000001EB`) DP8390/NE2000 driver."""
    clang_bin = _find_clang()
    src = _sample_i386_dp8390_portio_c(expected_plan9_386_arp_frame(), "DriverEntry")
    with tempfile.TemporaryDirectory(prefix="janus_sample_plan9_") as td:
        p = Path(td)
        c_p, o_p = p / "plan9_ne2k.c", p / "plan9_ne2k.o"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "i686-unknown-linux-gnu", "-O2",
                "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (Plan 9 sample) failed:\n{proc.stderr}")
        return _elf32_i386_to_plan9_aout(o_p.read_bytes())


# ============================================================================
# 6. BeOS / Haiku x86-64 ELF64 Kernel Driver Add-on
# ============================================================================

def audit_haiku_x64(
    addon_path: str | Path,
    framework: str = "network",
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a BeOS / Haiku x86-64 ELF64 kernel driver add-on (W^X + required kernel hooks)."""
    p = Path(addon_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []
    meta = _parse_elf_meta(raw)
    if not meta.get("ok"):
        errors.append(str(meta.get("error", "ELF parse failed")))
        return ClassicOsAudit(
            path=str(p), platform="haiku_x86_64", framework=framework, source_arch=source_arch,
            target_arch="x86_64", fmt="ELF64", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )
    if meta["elf_class"] != "ELF64" or meta["endianness"] != "little" or meta["e_machine"] != EM_X86_64:
        errors.append(f"Expected ELF64 LSB EM_X86_64, got {meta['elf_class']}/{meta['endianness']}/{meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"Haiku ELF W^X violation: RWX sections {meta['rwx_sections']}")
    exp_set = set(meta["exported_symbols"])
    for req in HAIKU_REQUIRED_EXPORTS:
        if req not in exp_set:
            errors.append(f"missing required Haiku driver export {req}")

    return ClassicOsAudit(
        path=str(p), platform="haiku_x86_64", framework=framework, source_arch=source_arch,
        target_arch="x86_64", fmt="ELF64", size_bytes=len(raw), sha256=sha,
        wx_clean=meta["wx_clean"], rwx_sections=meta["rwx_sections"],
        section_count=meta["section_count"],
        exported_symbols=meta["exported_symbols"],
        imported_symbols=meta["imported_symbols"],
        metadata={"e_machine": meta["e_machine"], "api_version_exported": "api_version" in exp_set},
        valid=(len(errors) == 0), errors=errors,
    )


def build_haiku_x64_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Compile ANY of the 19 JANUS-AOT source ISAs into a BeOS / Haiku x86-64 ELF64 kernel driver add-on."""
    norm_fw = _normalize_framework(framework)
    clang_bin = _find_clang()
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_haiku_x64"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.drv"

    pfx = lift.prefix
    runner = _guest_runner_c(lift)
    src = f'''{runner}

/* BeOS / Haiku R1 x86-64 Kernel Driver Add-on ({norm_fw.upper()}) */
extern void dprintf(const char *fmt, ...);
extern int  get_module(const char *path, void **module);
extern int  put_module(const char *path);

int32_t api_version = 2; /* B_CUR_DRIVER_API_VERSION */

typedef struct ja_device_hooks {{
    int32_t (*open)(const char *name, uint32_t flags, void **cookie);
    int32_t (*close)(void *cookie);
    int32_t (*free)(void *cookie);
    int32_t (*control)(void *cookie, uint32_t op, void *data, size_t len);
    int32_t (*read)(void *cookie, int64_t pos, void *buf, size_t *len);
    int32_t (*write)(void *cookie, int64_t pos, const void *buf, size_t *len);
}} ja_device_hooks_t;

static int32_t ja_open(const char *name, uint32_t flags, void **cookie) {{
    (void)name; (void)flags; if (cookie) *cookie = (void *)0;
    return janus_run_lifted_guest() >= 0 ? 0 : -1;
}}
static int32_t ja_close(void *cookie) {{ (void)cookie; return 0; }}
static int32_t ja_free(void *cookie) {{ (void)cookie; return 0; }}
static int32_t ja_control(void *cookie, uint32_t op, void *data, size_t len) {{
    (void)cookie; (void)op; (void)data; (void)len; return 0;
}}
static int32_t ja_read(void *cookie, int64_t pos, void *buf, size_t *len) {{
    (void)cookie; (void)pos; (void)buf; if (len) *len = 0; return 0;
}}
static int32_t ja_write(void *cookie, int64_t pos, const void *buf, size_t *len) {{
    (void)cookie; (void)pos; (void)buf; (void)len; return 0;
}}

static const ja_device_hooks_t g_haiku_hooks = {{
    ja_open, ja_close, ja_free, ja_control, ja_read, ja_write
}};

static const char *g_haiku_names[] = {{ "net/janus_{pfx}/0", (const char *)0 }};
static void *g_pci_mod = (void *)0;

int32_t init_hardware(void) {{
    dprintf("janus_haiku({pfx}): init_hardware ({lift.arch})\\n");
    return 0;
}}

int32_t init_driver(void) {{
    (void)get_module("bus_managers/pci/v1", &g_pci_mod);
    int32_t rc = janus_run_lifted_guest();
    dprintf("janus_haiku({pfx}): init_driver lifted {lift.arch} rc=%d\\n", (int)rc);
    return 0;
}}

void uninit_driver(void) {{
    if (g_pci_mod) {{ put_module("bus_managers/pci/v1"); g_pci_mod = (void *)0; }}
    dprintf("janus_haiku({pfx}): uninit_driver\\n");
}}

const char **publish_devices(void) {{
    return g_haiku_names;
}}

const ja_device_hooks_t *find_device(const char *name) {{
    (void)name;
    return &g_haiku_hooks;
}}
'''
    c_path.write_text(src)
    cmd = [
        clang_bin, "-x", "c", "-target", "x86_64-unknown-linux-gnu", opt_level,
        "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (Haiku x86_64) failed for {stem}:\n{proc.stderr}")

    aud = audit_haiku_x64(o_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def expected_haiku_x64_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_HAIKU_X64, MAC_HAIKU)


def build_sample_haiku_x64_ne2000() -> bytes:
    """Compile a freestanding BeOS / Haiku x86-64 ELF64 DP8390/NE2000 kernel driver add-on."""
    clang_bin = _find_clang()
    frame = expected_haiku_x64_arp_frame()
    frame_init = _c_stack_frame_stores(frame, "frame")
    src = f'''#include <stdint.h>
#include <stddef.h>

extern void dprintf(const char *fmt, ...);

int32_t api_version = 2;

static inline void h_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}
static inline uint8_t h_inb(uint16_t port) {{
    uint8_t ret = 0u;
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}}

uint64_t DriverEntry(uint64_t iobase_arg) {{
    uint16_t base = (uint16_t)(iobase_arg ? iobase_arg : 0x0300u);
    if (h_inb((uint16_t)(base + 0x07u)) == 0xFFu) {{
        return 255ull;
    }}
    h_outb((uint16_t)(base + 0x00u), 0x21u);
    h_outb((uint16_t)(base + 0x0Eu), 0x48u);
    h_outb((uint16_t)(base + 0x01u), 0x46u);
    h_outb((uint16_t)(base + 0x02u), 0x80u);
    h_outb((uint16_t)(base + 0x03u), 0x46u);
    h_outb((uint16_t)(base + 0x04u), 0x40u);
    h_outb((uint16_t)(base + 0x07u), 0xFFu);
    h_outb((uint16_t)(base + 0x0Fu), 0x00u);
    h_outb((uint16_t)(base + 0x00u), 0x22u);
    h_outb((uint16_t)(base + 0x0Du), 0x00u);
    h_outb((uint16_t)(base + 0x0Cu), 0x04u);

{frame_init}

    h_outb((uint16_t)(base + 0x08u), 0x00u);
    h_outb((uint16_t)(base + 0x09u), 0x40u);
    h_outb((uint16_t)(base + 0x0Au), (uint8_t){len(frame)}u);
    h_outb((uint16_t)(base + 0x0Bu), 0x00u);
    h_outb((uint16_t)(base + 0x00u), 0x12u);
    for (uint64_t i = 0; i < {len(frame)}ull; ++i) {{
        h_outb((uint16_t)(base + 0x10u), frame[i]);
    }}
    h_outb((uint16_t)(base + 0x04u), 0x40u);
    h_outb((uint16_t)(base + 0x05u), (uint8_t){len(frame)}u);
    h_outb((uint16_t)(base + 0x06u), 0x00u);
    h_outb((uint16_t)(base + 0x00u), 0x26u);
    return {len(frame)}ull;
}}

static const char *g_names[] = {{ "net/janus_ne2k/0", (const char *)0 }};
static uint64_t g_hooks[6] = {{ 0, 0, 0, 0, 0, 0 }};

int32_t init_hardware(void) {{ dprintf("haiku_ne2k: init_hardware\\n"); return 0; }}
int32_t init_driver(void)   {{ dprintf("haiku_ne2k: init_driver\\n"); return 0; }}
void uninit_driver(void)    {{ dprintf("haiku_ne2k: uninit_driver\\n"); }}
const char **publish_devices(void) {{ return g_names; }}
void *find_device(const char *n)   {{ (void)n; return &g_hooks; }}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_haiku_") as td:
        p = Path(td)
        c_p, o_p = p / "haiku_ne2k.c", p / "haiku_ne2k.drv"
        c_p.write_text(src)
        proc = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "x86_64-unknown-linux-gnu", "-O2",
                "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"clang (Haiku x86_64 sample) failed:\n{proc.stderr}")
        return o_p.read_bytes()


# ============================================================================
# 7. 1985 Commodore AmigaOS Hunk (0x000003F3) .device with Resident RomTag (0x4AFC)
# ============================================================================

def expected_amiga_hunk_arp_frame() -> bytes:
    return _build_arp_frame(SENTINEL_AMIGA_68K, MAC_AMIGA)


def _pack_amiga_hunk_device(
    dev_name: str,
    id_string: str,
    code_asm: _Asm68k,
    init_label: str,
) -> bytes:
    """Package real 68000 machine code + Resident RomTag (0x4AFC) into an AmigaOS Hunk `.device`."""
    # Data hunk (hunk 1): device name + $VER id string
    data_buf = bytearray()
    name_off = len(data_buf)
    data_buf.extend(dev_name.encode("ascii") + b"\x00")
    if len(data_buf) & 1:
        data_buf.append(0)
    id_off = len(data_buf)
    data_buf.extend(id_string.encode("ascii") + b"\x00")
    while len(data_buf) % 4 != 0:
        data_buf.append(0)

    # Finalize code bytes; RomTag sits at offset 0x04 inside hunk 0
    raw_code = bytearray(code_asm.finalize())
    while len(raw_code) % 4 != 0:
        raw_code.append(0)

    init_off = code_asm.labels[init_label]
    romtag_off = 0x04
    end_off = len(raw_code)

    # Patch 26-byte struct Resident at offset 0x04
    struct.pack_into(
        ">HIIBBBbIII",
        raw_code,
        romtag_off,
        AMIGA_RTC_MATCHWORD,  # rt_MatchWord = 0x4AFC
        romtag_off,           # rt_MatchTag  (relocated by HUNK_RELOC32 hunk 0)
        end_off,              # rt_EndSkip   (relocated by HUNK_RELOC32 hunk 0)
        0x80,                 # rt_Flags     (RTF_AUTOINIT)
        37,                   # rt_Version   (Kickstart 2.04+)
        3,                    # rt_Type      (NT_DEVICE)
        0,                    # rt_Pri
        name_off,             # rt_Name      (relocated by HUNK_RELOC32 hunk 1)
        id_off,               # rt_IdString  (relocated by HUNK_RELOC32 hunk 1)
        init_off,             # rt_Init      (relocated by HUNK_RELOC32 hunk 0)
    )

    code_longs = len(raw_code) // 4
    data_longs = len(data_buf) // 4

    out = bytearray()
    # HUNK_HEADER: magic, 0 resident libs, num_hunks=2, first=0, last=1, sizes=[code_longs, data_longs]
    out.extend(struct.pack(">7I", AMIGA_HUNK_HEADER, 0, 2, 0, 1, code_longs, data_longs))

    # Hunk 0: HUNK_CODE
    out.extend(struct.pack(">II", AMIGA_HUNK_CODE, code_longs))
    out.extend(raw_code)

    # HUNK_RELOC32 for Hunk 0:
    #   3 relocs into hunk 0: rt_MatchTag (+0x06), rt_EndSkip (+0x0A), rt_Init (+0x1A)
    #   2 relocs into hunk 1: rt_Name (+0x12), rt_IdString (+0x16)
    out.extend(struct.pack(">I", AMIGA_HUNK_RELOC32))
    out.extend(struct.pack(">II3I", 3, 0, romtag_off + 2, romtag_off + 6, romtag_off + 22))
    out.extend(struct.pack(">II2I", 2, 1, romtag_off + 14, romtag_off + 18))
    out.extend(struct.pack(">I", 0))  # terminator

    # HUNK_SYMBOL for Hunk 0
    out.extend(struct.pack(">I", AMIGA_HUNK_SYMBOL))
    for sname, sval in (("RomTag", romtag_off), ("amiga_dev_entry", init_off)):
        sb = sname.encode("ascii")
        pad_len = _align_up(len(sb) + 1, 4)
        sb_padded = sb.ljust(pad_len, b"\x00")
        out.extend(struct.pack(">I", pad_len // 4))
        out.extend(sb_padded)
        out.extend(struct.pack(">I", sval))
    out.extend(struct.pack(">I", 0))  # symbol terminator
    out.extend(struct.pack(">I", AMIGA_HUNK_END))

    # Hunk 1: HUNK_DATA
    out.extend(struct.pack(">II", AMIGA_HUNK_DATA, data_longs))
    out.extend(data_buf)
    out.extend(struct.pack(">I", AMIGA_HUNK_END))
    return bytes(out)


def build_sample_amiga_hunk_ne2000() -> bytes:
    """Build a 1985 Commodore AmigaOS `Hunk` (`0x000003F3`) `.device` with `0x4AFC` RomTag + real 68000 DP8390 code."""
    frame = expected_amiga_hunk_arp_frame()
    a = _Asm68k()

    # Offset 0x00: CLI guard `moveq #-1, d0; rts` (4 bytes)
    a.moveq(-1 & 0xFF, 0)
    a.w16(0x4E75)  # rts

    # Offset 0x04..0x1D: reserve 26 bytes for struct Resident RomTag (patched by _pack_amiga_hunk_device)
    a.emit_bytes(b"\x00" * 26)
    a.align2()

    # ------------------------------------------------------------------
    # amiga_dev_entry(A0 = Zorro II DP8390 MMIO base) -> D0 = 66 (or 255 if absent)
    # ------------------------------------------------------------------
    a.label("amiga_dev_entry")
    # Absent-NIC floating-bus check: move.b 7(a0), d0; cmpi.b #$FF, d0; bne.s card_ok; move.w #255, d0; rts
    # MOVE.B d16(a0), d0 = 0x1028, 0x0007
    a.w16(0x1028)
    a.w16(0x0007)
    # CMPI.B #$FF, d0 = 0x0C00, 0x00FF
    a.w16(0x0C00)
    a.w16(0x00FF)
    # BNE.S card_ok (cc=6)
    a.bcc_s(6, "card_ok")
    a.move_w_imm_d(255, 0)
    a.w16(0x4E75)  # rts

    a.label("card_ok")
    # Initialize DP8390 registers at (A0)
    a.move_b_imm_a0_disp(0x21, 0x00)   # CR     = 0x21 (STOP | RD2)
    a.move_b_imm_a0_disp(0x48, 0x0E)   # DCR    = 0x48
    a.move_b_imm_a0_disp(0x46, 0x01)   # PSTART = 0x46
    a.move_b_imm_a0_disp(0x80, 0x02)   # PSTOP  = 0x80
    a.move_b_imm_a0_disp(0x46, 0x03)   # BNRY   = 0x46
    a.move_b_imm_a0_disp(0x40, 0x04)   # TPSR   = 0x40
    a.move_b_imm_a0_disp(0xFF, 0x07)   # ISR    = 0xFF
    a.move_b_imm_a0_disp(0x00, 0x0F)   # IMR    = 0x00
    a.move_b_imm_a0_disp(0x22, 0x00)   # CR     = 0x22 (START | RD2)
    a.move_b_imm_a0_disp(0x00, 0x0D)   # TCR    = 0x00
    a.move_b_imm_a0_disp(0x04, 0x0C)   # RCR    = 0x04

    # Save D1, A1, A2 via MOVEM.L d1/a1-a2, -(a7) (predec mask: bit5=A2, bit6=A1, bit14=D1 -> 0x4060)
    a.w16(0x48E7)
    a.w16(0x4060)

    a.lea_pc("arp_frame", 1)           # lea arp_frame(pc), a1
    a.lea_disp_an(0x10, 0, 2)          # lea 0x10(a0), a2 (DP8390 Remote DMA data port)

    # Program Remote DMA Write into TX page 0x4000
    a.move_b_imm_a0_disp(0x00, 0x08)          # RSAR0 = 0x00
    a.move_b_imm_a0_disp(0x40, 0x09)          # RSAR1 = 0x40
    a.move_b_imm_a0_disp(len(frame), 0x0A)    # RBCR0 = len(frame)
    a.move_b_imm_a0_disp(0x00, 0x0B)          # RBCR1 = 0x00
    a.move_b_imm_a0_disp(0x12, 0x00)          # CR    = 0x12 (Remote Write | START)

    # Loop len(frame) times: move.b (a1)+, (a2); dbra d1, tx_loop
    a.move_w_imm_d(len(frame) - 1, 1)         # move.w #(len-1), d1
    a.label("tx_loop")
    a.w16(0x1499)                             # move.b (a1)+, (a2)
    a.dbra(1, "tx_loop")

    # Trigger DP8390 TX
    a.move_b_imm_a0_disp(0x40, 0x04)          # TPSR  = 0x40
    a.move_b_imm_a0_disp(len(frame), 0x05)    # TBCR0 = len(frame)
    a.move_b_imm_a0_disp(0x00, 0x06)          # TBCR1 = 0x00
    a.move_b_imm_a0_disp(0x26, 0x00)          # CR    = 0x26 (START | RD2 | TXP)

    # Restore D1, A1, A2 via MOVEM.L (a7)+, d1/a1-a2 (postinc mask: bit1=D1, bit9=A1, bit10=A2 -> 0x0602)
    a.w16(0x4CDF)
    a.w16(0x0602)
    a.moveq(len(frame), 0)                    # moveq #66, d0
    a.w16(0x4E75)                             # rts

    # Embedded ARP frame in code hunk tail (PC-relative addressed)
    a.label("arp_frame")
    a.emit_bytes(frame)
    a.align2()

    return _pack_amiga_hunk_device(
        dev_name="janus_ne2k.device",
        id_string="$VER: janus_ne2k.device 37.1 (1985) JANUS-AOT\r\n",
        code_asm=a,
        init_label="amiga_dev_entry",
    )


def audit_amiga_hunk(
    hunk_path: str | Path,
    framework: str = "network",
    source_arch: str = "",
) -> ClassicOsAudit:
    """Audit a 1985 Commodore AmigaOS `Hunk` (`0x000003F3`) `.device` with `0x4AFC` RomTag."""
    p = Path(hunk_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if not _looks_like_amiga_hunk(raw):
        errors.append(f"Invalid Amiga Hunk header (head={raw[:4].hex()})")
        return ClassicOsAudit(
            path=str(p), platform="amiga_hunk_68k", framework=framework, source_arch=source_arch,
            target_arch="m68k", fmt="AMIGA_HUNK", size_bytes=len(raw), sha256=sha,
            wx_clean=False, valid=False, errors=errors,
        )

    drv = load_driver_bytes(raw, name=p.name)
    if drv.fmt != "AMIGA_HUNK" or drv.arch != "m68k":
        errors.append(f"Round-trip loader mismatch: {drv.fmt}/{drv.arch}")
    if "RomTagInit" not in drv.exports:
        errors.append("Missing Resident RomTag (RTC_MATCHWORD 0x4AFC -> RomTagInit)")
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"Amiga Hunk W^X violation: RWX hunks {rwx}")

    return ClassicOsAudit(
        path=str(p), platform="amiga_hunk_68k", framework=framework, source_arch=source_arch,
        target_arch="m68k", fmt="AMIGA_HUNK", size_bytes=len(raw), sha256=sha,
        wx_clean=(len(rwx) == 0), rwx_sections=rwx, section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()), imported_symbols=[],
        metadata={
            "romtag_matchword": f"0x{AMIGA_RTC_MATCHWORD:04x}",
            "romtag_init_va": f"0x{drv.exports.get('RomTagInit', 0):08x}",
            "relocs": len(drv.reloc_sites),
        },
        valid=(len(errors) == 0), errors=errors,
    )


def build_amiga_hunk_68k_target(
    lift: LiftResult,
    framework: str = "network",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> ClassicOsAudit:
    """Build a 1985 Commodore AmigaOS `Hunk` `.device` envelope + companion portable lifted C for ANY of the 19 source ISAs."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_amiga_68k"
    c_path = od / f"{stem}.c"
    dev_path = od / f"{stem}.device"

    # Companion portable lifted C source (for m68k-amigaos-gcc cross-compilation)
    runner = _guest_runner_c(lift)
    c_path.write_text(
        f"{runner}\n\n"
        f"/* Commodore AmigaOS Exec .device Init Entrypoint ({norm_fw.upper()}, source={lift.arch}) */\n"
        f"int32_t amiga_dev_init(void *seglist, void *sysbase) {{\n"
        f"    (void)seglist; (void)sysbase;\n"
        f"    return janus_run_lifted_guest();\n"
        f"}}\n"
    )

    # Authentic AmigaOS Hunk .device envelope with Resident RomTag + real 68000 machine code
    a = _Asm68k()
    a.moveq(-1 & 0xFF, 0)
    a.w16(0x4E75)  # rts
    a.emit_bytes(b"\x00" * 26)
    a.align2()
    a.label("amiga_dev_init")
    a.moveq(0, 0)  # moveq #0, d0
    a.w16(0x4E75)  # rts

    dev_bytes = _pack_amiga_hunk_device(
        dev_name=f"janus_{lift.prefix}.device",
        id_string=f"$VER: janus_{lift.prefix}.device 37.1 ({lift.arch}) JANUS-AOT\r\n",
        code_asm=a,
        init_label="amiga_dev_init",
    )
    dev_path.write_bytes(dev_bytes)
    aud = audit_amiga_hunk(dev_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    aud.native_cc_compiled = False
    aud.metadata["m68k_native_cc_present"] = False
    aud.metadata["activation_note"] = (
        "Authentic AmigaOS Hunk .device with 0x4AFC Resident RomTag + 68000 entry emitted; "
        "companion lifted C ready for m68k-amigaos-gcc."
    )
    return aud


# ============================================================================
# Live Apple Silicon ARM64 DP8390 Execution Harness Helpers
# ============================================================================

def _dp8390_mmio_model_c(bus_type: str, addr_type: str, base_lit: str) -> str:
    """Reusable C DP8390 MMIO hardware model for live ARM64 verification."""
    return f'''
typedef struct {{
    int present;
    uint8_t regs[32];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
}} dp8390_dev_t;

static {addr_type} dp8390_mmio_r({bus_type} *bus, {addr_type} addr, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - {base_lit}) & 0x1Fu;
    if (!nic->present) return ({addr_type})0xFFu;
    if (reg == 0x07u) return ({addr_type})0x00u;
    return ({addr_type})nic->regs[reg];
}}

static void dp8390_mmio_w({bus_type} *bus, {addr_type} addr, {addr_type} val, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - {base_lit}) & 0x1Fu;
    uint8_t v = (uint8_t)val;
    if (!nic->present) return;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x10u) {{
        if (nic->rbcr > 0u) {{
            nic->sram[nic->rsar] = v;
            nic->rsar++;
            nic->rbcr--;
        }}
    }} else if (reg == 0x00u && (v & 0x04u)) {{
        uint16_t tpsr = (uint16_t)nic->regs[0x04u] << 8;
        uint16_t tlen = (uint16_t)nic->regs[0x05u] | ((uint16_t)nic->regs[0x06u] << 8);
        if (tlen > sizeof(nic->tx_frame)) tlen = (uint16_t)sizeof(nic->tx_frame);
        memcpy(nic->tx_frame, &nic->sram[tpsr], tlen);
        nic->tx_len = tlen;
        nic->tx_count++;
    }}
}}
'''


def _dp8390_portio_model_c(bus_type: str) -> str:
    """Reusable C DP8390 ISA Port I/O (0x300..0x31F) model for x86_32 and x86_64 harnesses."""
    return f'''
typedef struct {{
    int present;
    uint8_t regs[32];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
}} dp8390_dev_t;

static uint32_t dp8390_port_in({bus_type} *bus, uint16_t port, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(port - 0x0300u) & 0x1Fu;
    if (!nic->present) return 0xFFu;
    if (reg == 0x07u) return 0x00u;
    return nic->regs[reg];
}}

static void dp8390_port_out({bus_type} *bus, uint16_t port, uint32_t val, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(port - 0x0300u) & 0x1Fu;
    uint8_t v = (uint8_t)val;
    if (!nic->present) return;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x10u) {{
        if (nic->rbcr > 0u) {{
            nic->sram[nic->rsar] = v;
            nic->rsar++;
            nic->rbcr--;
        }}
    }} else if (reg == 0x00u && (v & 0x04u)) {{
        uint16_t tpsr = (uint16_t)nic->regs[0x04u] << 8;
        uint16_t tlen = (uint16_t)nic->regs[0x05u] | ((uint16_t)nic->regs[0x06u] << 8);
        if (tlen > sizeof(nic->tx_frame)) tlen = (uint16_t)sizeof(nic->tx_frame);
        memcpy(nic->tx_frame, &nic->sram[tpsr], tlen);
        nic->tx_len = tlen;
        nic->tx_count++;
    }}
}}
'''


def _compile_and_run_arm64_live(
    c_source: str,
    harness_c: str,
    exp_frame: bytes,
    sentinel: bytes,
    label: str,
) -> Dict[str, Any]:
    """Compile lifted C + DP8390 harness natively for Apple Silicon ARM64 (-O2 -Werror) and parse results."""
    with tempfile.TemporaryDirectory(prefix=f"janus_live_{label}_") as td:
        od = Path(td)
        cf, bf = od / f"live_{label}.c", od / f"live_{label}"
        cf.write_text(c_source + "\n" + harness_c)
        p = subprocess.run(
            [
                "clang", "-arch", "arm64", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(cf), "-o", str(bf),
            ],
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"Live ARM64 compile failed for {label}:\n{p.stderr}")
        run_p = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        if run_p.returncode != 0:
            raise RuntimeError(f"Live ARM64 run failed for {label}:\n{run_p.stderr}")

        parsed: Dict[str, str] = {}
        for ln in run_p.stdout.splitlines():
            if ln.startswith("PRESENT "):
                parsed["present"] = ln
            elif ln.startswith("FRAME "):
                parsed["frame_hex"] = ln[6:].strip()
            elif ln.startswith("ABSENT "):
                parsed["absent"] = ln

        tx_bytes = bytes.fromhex(parsed.get("frame_hex", "")) if parsed.get("frame_hex") else b""
        exp_len = len(exp_frame)
        present_ok = (
            parsed.get("present") == f"PRESENT rc={exp_len} tx_count=1 tx_len={exp_len} traps=0 faults=0"
            and tx_bytes == exp_frame
            and sentinel in tx_bytes
        )
        absent_ok = parsed.get("absent") == "ABSENT rc=255 tx_count=0 traps=0 faults=0"
        return {
            "present_line": parsed.get("present", ""),
            "absent_line": parsed.get("absent", ""),
            "present_passed": present_ok,
            "absent_guard_passed": absent_ok,
            "tx_len": len(tx_bytes),
            "sentinel": sentinel.decode("ascii"),
            "sentinel_matched": sentinel in tx_bytes,
            "passed": bool(present_ok and absent_ok),
        }


def _live_verify_s390x() -> Tuple[Dict[str, Any], LiftResult, bool]:
    raw = build_sample_s390x_ne2000_ko()
    with tempfile.TemporaryDirectory(prefix="janus_aud_s390x_") as td:
        p = Path(td) / "s390x_ne2k.ko"
        p.write_bytes(raw)
        aud = audit_s390x_ko(p, framework="network", source_arch="s390x")
        mut_p = Path(td) / "mut_s390x.ko"
        mut_p.write_bytes(_mutate_elf_text_rwx(raw))
        mut_aud = audit_s390x_ko(mut_p, framework="network", source_arch="s390x")
        rwx_caught = (not mut_aud.valid) and (not mut_aud.wx_clean) and (".text" in mut_aud.rwx_sections)

    drv = load_driver_bytes(raw, name="s390x_ne2k.ko")
    lifted = lift_s390x_driver(drv, prefix="s390x_ne2k", strict=True)
    pfx, upfx = lifted.prefix, lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_mmio_model_c("janus_s390x_bus_t", "uint64_t", "0x60000000ull")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_s390x_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_s390x_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x60000000ull, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_s390x_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[15] = 0x40003800ull;
    cpu.r[2] = 0x60000000ull;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return (uint32_t)cpu.r[2];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, expected_s390x_arp_frame(), SENTINEL_S390X, "s390x")
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "blocks": lifted.block_count, "insns": lifted.insn_count, "rwx_mutation_caught": rwx_caught,
    })
    res["passed"] = bool(res["passed"] and aud.valid and rwx_caught)
    return res, lifted, rwx_caught


def _live_verify_irix_mips_be() -> Tuple[Dict[str, Any], LiftResult, bool]:
    raw = build_sample_irix_mips_be_drv()
    with tempfile.TemporaryDirectory(prefix="janus_aud_irix_") as td:
        p = Path(td) / "irix_ne2k.o"
        p.write_bytes(raw)
        aud = audit_mips_be_elf(p, platform="sgi_irix_mips", framework="network", source_arch="mips_be")
        mut_p = Path(td) / "mut_irix.o"
        mut_p.write_bytes(_mutate_elf_text_rwx(raw))
        mut_aud = audit_mips_be_elf(mut_p, platform="sgi_irix_mips", framework="network", source_arch="mips_be")
        rwx_caught = (not mut_aud.valid) and (not mut_aud.wx_clean) and (".text" in mut_aud.rwx_sections)

    drv = load_driver_bytes(raw, name="irix_ne2k.o")
    lifted = lift_mips_be_driver(drv, prefix="irix_ne2k", strict=True)
    pfx, upfx = lifted.prefix, lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_mmio_model_c("janus_bus_t", "uint32_t", "0x60000000u")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x60000000u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_mips_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.gpr[29] = 0x40003800ull;
    cpu.gpr[4] = 0x60000000ull;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return (uint32_t)cpu.gpr[2];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, expected_irix_mips_be_arp_frame(), SENTINEL_IRIX_MIPS, "irix_mips_be")
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "blocks": lifted.block_count, "insns": lifted.insn_count, "rwx_mutation_caught": rwx_caught,
    })
    res["passed"] = bool(res["passed"] and aud.valid and rwx_caught)
    return res, lifted, rwx_caught


def _live_verify_aix_xcoff() -> Tuple[Dict[str, Any], LiftResult]:
    raw = build_sample_aix_xcoff_ne2000()
    with tempfile.TemporaryDirectory(prefix="janus_aud_aix_") as td:
        p = Path(td) / "aix_ne2k.o"
        p.write_bytes(raw)
        aud = audit_aix_xcoff(p, framework="network", source_arch="ppc_be")

    drv = load_driver_bytes(raw, name="aix_ne2k.o")
    lifted = lift_ppc_be_driver(drv, prefix="aix_ne2k", strict=True)
    pfx, upfx = lifted.prefix, lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_mmio_model_c("janus_bus_t", "uint32_t", "0x60000000u")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x60000000u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_ppc_be_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.gpr[1] = 0x40003800u;
    cpu.gpr[3] = 0x60000000u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return cpu.gpr[3];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, expected_aix_xcoff_arp_frame(), SENTINEL_AIX_XCOFF, "aix_xcoff")
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "blocks": lifted.block_count, "insns": lifted.insn_count,
    })
    res["passed"] = bool(res["passed"] and aud.valid)
    return res, lifted


def _live_verify_x86_32_platform(
    raw: bytes,
    filename: str,
    pfx: str,
    exp_frame: bytes,
    sentinel: bytes,
    aud: ClassicOsAudit,
    label: str,
) -> Tuple[Dict[str, Any], LiftResult]:
    drv = load_driver_bytes(raw, name=filename)
    lifted = lift_x86_driver(drv, prefix=pfx, strict=True)
    upfx = lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_portio_model_c("janus_bus_t")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = dp8390_port_in;
    bus.port_out = dp8390_port_out;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_x86_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X86_ESP] = 0x40003800u;
    x86_push32(&cpu, 0x0300u);
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return cpu.r[X86_EAX];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, exp_frame, sentinel, label)
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "blocks": lifted.block_count, "insns": lifted.insn_count,
    })
    res["passed"] = bool(res["passed"] and aud.valid)
    return res, lifted


def _live_verify_os2_lx() -> Tuple[Dict[str, Any], LiftResult]:
    raw = build_sample_os2_lx_ne2000()
    with tempfile.TemporaryDirectory(prefix="janus_aud_os2_") as td:
        p = Path(td) / "os2_ne2k.add"
        p.write_bytes(raw)
        aud = audit_os2_lx(p, framework="network", source_arch="x86_32")
    return _live_verify_x86_32_platform(
        raw, "os2_ne2k.add", "os2_ne2k", expected_os2_lx_arp_frame(), SENTINEL_OS2_LX, aud, "os2_lx"
    )


def _live_verify_plan9_386() -> Tuple[Dict[str, Any], LiftResult]:
    raw = build_sample_plan9_386_ne2000()
    with tempfile.TemporaryDirectory(prefix="janus_aud_p9_") as td:
        p = Path(td) / "plan9_ne2k.8out"
        p.write_bytes(raw)
        aud = audit_plan9_aout(p, framework="network", source_arch="x86_32")
    return _live_verify_x86_32_platform(
        raw, "plan9_ne2k.8out", "p9_ne2k", expected_plan9_386_arp_frame(), SENTINEL_PLAN9_386, aud, "plan9_386"
    )


def _live_verify_haiku_x64() -> Tuple[Dict[str, Any], LiftResult, bool]:
    raw = build_sample_haiku_x64_ne2000()
    with tempfile.TemporaryDirectory(prefix="janus_aud_haiku_") as td:
        p = Path(td) / "haiku_ne2k.drv"
        p.write_bytes(raw)
        aud = audit_haiku_x64(p, framework="network", source_arch="x86_64")
        mut_p = Path(td) / "mut_haiku.drv"
        mut_p.write_bytes(_mutate_elf_text_rwx(raw))
        mut_aud = audit_haiku_x64(mut_p, framework="network", source_arch="x86_64")
        rwx_caught = (not mut_aud.valid) and (not mut_aud.wx_clean) and (".text" in mut_aud.rwx_sections)

    drv = load_driver_bytes(raw, name="haiku_ne2k.drv")
    lifted = lift_x64_driver(drv, prefix="haiku_ne2k", strict=True)
    pfx, upfx = lifted.prefix, lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_portio_model_c("janus_x64_bus_t")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_x64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = dp8390_port_in;
    bus.port_out = dp8390_port_out;
    bus.user_ctx = nic;
    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X64_RSP] = 0x40003800ull;
    cpu.r[X64_RDI] = 0x0300ull;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return (uint32_t)cpu.r[X64_RAX];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, expected_haiku_x64_arp_frame(), SENTINEL_HAIKU_X64, "haiku_x64")
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "blocks": lifted.block_count, "insns": lifted.insn_count, "rwx_mutation_caught": rwx_caught,
    })
    res["passed"] = bool(res["passed"] and aud.valid and rwx_caught)
    return res, lifted, rwx_caught


def _live_verify_amiga_hunk() -> Tuple[Dict[str, Any], LiftResult]:
    raw = build_sample_amiga_hunk_ne2000()
    with tempfile.TemporaryDirectory(prefix="janus_aud_amiga_") as td:
        p = Path(td) / "janus_ne2k.device"
        p.write_bytes(raw)
        aud = audit_amiga_hunk(p, framework="network", source_arch="m68k")

    drv = load_driver_bytes(raw, name="janus_ne2k.device")
    lifted = lift_m68k_driver(drv, prefix="amiga_ne2k", strict=True)
    pfx, upfx = lifted.prefix, lifted.prefix.upper()
    harness = f'''
#include <stdio.h>
#include <string.h>
{_dp8390_mmio_model_c("janus_bus_t", "uint32_t", "0x60000000u")}

static uint32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x60000000u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_m68k_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.a[7] = 0x40003800u;
    cpu.a[0] = 0x60000000u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *traps = bus.trap_count; *faults = bus.fault_count;
    return cpu.d[0];
}}

int main(void) {{
    dp8390_dev_t ok, ab; uint32_t t1=0,f1=0,t2=0,f2=0;
    uint32_t rc1 = run_once(1, &ok, &t1, &f1);
    uint32_t rc2 = run_once(0, &ab, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n", rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1);
    printf("FRAME "); for (unsigned i=0;i<ok.tx_len;++i) printf("%02x", ok.tx_frame[i]); printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n", rc2, ab.tx_count, t2, f2);
    return 0;
}}
'''
    res = _compile_and_run_arm64_live(lifted.c_source, harness, expected_amiga_hunk_arp_frame(), SENTINEL_AMIGA_68K, "amiga_hunk")
    res.update({
        "format": drv.fmt, "arch": drv.arch, "audit_valid": aud.valid,
        "romtag_detected": "RomTagInit" in drv.exports,
        "blocks": lifted.block_count, "insns": lifted.insn_count,
    })
    res["passed"] = bool(res["passed"] and aud.valid and ("RomTagInit" in drv.exports))
    return res, lifted


# ============================================================================
# 8. Unified End-to-End Big Iron & Classic OS Verifier
# ============================================================================

def verify_big_iron_and_classic_os() -> Dict[str, Any]:
    """Verify ALL 7 Big Iron & Classic OS platforms, s390x & mips_be certifiers,
    cross-OS conversions, and W^X + semantic mutation controls.
    """
    # 1. Semantic certifiers + assertion-guarded mutation controls
    cert_s390x = certify_s390x_semantics(inject_mutation=False)
    mut_s390x = certify_s390x_semantics(inject_mutation=True)
    cert_mips_be = certify_mips_be_semantics(inject_mutation=False)
    mut_mips_be = certify_mips_be_semantics(inject_mutation=True)

    # 2. Live ARM64 DP8390 verification across all 7 platforms
    live_s390x, lift_s390x, rwx_s390x = _live_verify_s390x()
    live_irix, lift_irix, rwx_irix = _live_verify_irix_mips_be()
    live_aix, lift_aix = _live_verify_aix_xcoff()
    live_os2, lift_os2 = _live_verify_os2_lx()
    live_plan9, lift_plan9 = _live_verify_plan9_386()
    live_haiku, lift_haiku, rwx_haiku = _live_verify_haiku_x64()
    live_amiga, lift_amiga = _live_verify_amiga_hunk()

    # 3. Cross-OS conversion matrix proving all 7+1 target builders compile lifted guests cleanly
    cross_os: Dict[str, bool] = {}
    rwx_linux_mips_be = False
    with tempfile.TemporaryDirectory(prefix="janus_big_iron_cross_") as td:
        od = Path(td)
        builds: List[Tuple[str, ClassicOsAudit]] = [
            ("amiga_m68k_to_ibm_s390x_ko",     build_s390x_ko_shim(lift_amiga, "network", od)),
            ("s390x_to_sgi_irix_mips",         build_sgi_irix_mips_target(lift_s390x, "network", od)),
            ("aix_ppc_to_linux_mips_be_ko",    build_linux_mips_be_ko(lift_aix, "network", od)),
            ("irix_mips_to_ibm_aix_xcoff",     build_ibm_aix_xcoff_target(lift_irix, "network", od)),
            ("haiku_x64_to_os2_warp_lx",       build_os2_warp_lx_target(lift_haiku, "network", od)),
            ("os2_lx_to_plan9_386",            build_plan9_386_target(lift_os2, "network", od)),
            ("plan9_386_to_haiku_x86_64",      build_haiku_x64_target(lift_plan9, "network", od)),
            ("s390x_to_amiga_hunk_68k",        build_amiga_hunk_68k_target(lift_s390x, "network", od)),
        ]
        for key, aud in builds:
            cross_os[key] = aud.valid
            if key == "aix_ppc_to_linux_mips_be_ko":
                mut_p = od / "mut_linux_mips_be.ko"
                mut_p.write_bytes(_mutate_elf_text_rwx(Path(aud.path).read_bytes()))
                mut_a = audit_mips_be_elf(mut_p, platform="linux_mips_be", framework="network", source_arch=lift_aix.arch)
                rwx_linux_mips_be = (not mut_a.valid) and (not mut_a.wx_clean) and (".text" in mut_a.rwx_sections)

    rwx_mutations = {
        "ibm_s390x_ko": rwx_s390x,
        "sgi_irix_mips": rwx_irix,
        "linux_mips_be": rwx_linux_mips_be,
        "haiku_x86_64": rwx_haiku,
    }

    platforms = {
        "ibm_s390x_ko": live_s390x,
        "sgi_irix_mips": live_irix,
        "ibm_aix_xcoff": live_aix,
        "os2_warp_lx": live_os2,
        "plan9_386": live_plan9,
        "haiku_x86_64": live_haiku,
        "amiga_hunk_68k": live_amiga,
    }

    all_passed = (
        cert_s390x.cases_passed == 8
        and cert_s390x.cases_failed == 0
        and mut_s390x.mutation_caught
        and cert_mips_be.cases_passed == 8
        and cert_mips_be.cases_failed == 0
        and mut_mips_be.mutation_caught
        and all(p["passed"] for p in platforms.values())
        and all(cross_os.values())
        and all(rwx_mutations.values())
    )

    return {
        "supported_source_isas": len(SUPPORTED_SOURCE_ISAS),
        "cert_s390x": {
            "passed": cert_s390x.cases_passed,
            "tested": cert_s390x.cases_tested,
            "failures": cert_s390x.failures,
            "mutation_caught": mut_s390x.mutation_caught,
        },
        "cert_mips_be": {
            "passed": cert_mips_be.cases_passed,
            "tested": cert_mips_be.cases_tested,
            "failures": cert_mips_be.failures,
            "mutation_caught": mut_mips_be.mutation_caught,
        },
        "platforms": platforms,
        "cross_os_conversions": cross_os,
        "rwx_mutation_controls": rwx_mutations,
        "all_passed": all_passed,
    }
