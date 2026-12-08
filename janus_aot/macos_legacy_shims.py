"""Clean-room Classic Mac OS (68k DRVR & PowerPC PEF) and Mac OS X / macOS KEXT Shim Suite for JANUS-AOT.

Spans 40+ years of Apple kernel and device-driver ABIs across ALL 19 JANUS-AOT source ISAs
(`x86_16`, `x86_32`, `x86_64`, `mips_le`, `mips_be`, `alpha_le`, `ppc_le`, `ppc_be`, `ia64`,
`arm32`, `arm64`, `m68k`, `riscv64`, `mos6502`, `sparc`, `sparc64`, `pdp11`, `z80`, `s390x`) and ALL 7 historical Mac OS targets:

  1. `macos_classic_68k`     : Classic Mac OS System 1-7.5 (1984-1995) Motorola 68k `DRVR`
                               resource + MacBinary II (`.drvr.bin`, valid CRC-16/XMODEM)
                               + portable lifted C translation unit (`<prefix>_m68k.c`)
  2. `macos_classic_ppc_pef` : Classic Mac OS 7.5-9 (1995-2001) PowerPC CFM/PEF (`Joy!peff`,
                               `pwpc`) `ndrv` exporting `DoDriverIO`
  3. `macos_kext_ppc`        : Mac OS X 10.0 Cheetah - 10.5 Leopard (2001-2007) 32-bit
                               Big-Endian PowerPC Mach-O (`0xFEEDFACE`, `CPU_TYPE_POWERPC=18`)
                               `.kext` bundle with W^X-clean `__TEXT`/`__DATA` segments
  4. `macos_kext_i386`       : Mac OS X 10.4 Tiger - 10.7 Lion (2006-2012) 32-bit Intel i386
                               Mach-O (`0xFEEDFACE`, `CPU_TYPE_I386=7`) `.kext` bundle
  5. `macos_kext_x86_64`     : Mac OS X 10.6 Snow Leopard - macOS 15 Intel 64-bit
                               `MH_KEXT_BUNDLE` (`.kext`)
  6. `macos_kext_arm64`      : macOS 11 Big Sur - macOS 15+ Apple Silicon ARM64
                               `MH_KEXT_BUNDLE` (`.kext`)
  7. `macos_kext_universal`  : macOS 11+ Universal Fat (`x86_64` + `arm64`) `MH_KEXT_BUNDLE`
                               (`.kext`) combined via `lipo`

Also includes:
  - `build_sample_macos_kext(arch)` compiling genuine freestanding Mac OS X / macOS
    DP8390/NE2000 Mach-O KEXT drivers for `ppc_be`, `x86_32`, `x86_64`, and `arm64`,
    enabling Mac -> Windows and Mac -> Linux cross-OS driver translation.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from .formats import load_driver_bytes
from .lift_ppc_be import package_ppc_code_as_pef
from .lift_x86 import LiftResult
from .macos_shims import (
    CPU_TYPE_ARM64,
    CPU_TYPE_X86_64,
    FAT_MAGIC,
    FAT_MAGIC_64,
    LC_SEGMENT_64,
    MH_MAGIC_64,
    MH_OBJECT,
    SUPPORTED_SOURCE_ISAS,
    VM_PROT_EXECUTE,
    VM_PROT_READ,
    VM_PROT_WRITE,
    _isa_runtime_spec,
    _sanitize_ident,
    _sanitize_slug,
    audit_macos_macho,
)


# ---------------------------------------------------------------------------
# Mach-O, Classic Mac OS, and Target Constants
# ---------------------------------------------------------------------------
MH_MAGIC = 0xFEEDFACE
MH_KEXT_BUNDLE = 0xB

CPU_TYPE_I386 = 7
CPU_TYPE_POWERPC = 18
CPU_SUBTYPE_POWERPC_ALL = 0

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

N_EXT = 0x01
N_SECT = 0x0E

CLANG_LLVM_BIN = "/opt/homebrew/opt/llvm/bin/clang"

MACOS_LEGACY_TARGETS = (
    "macos_classic_68k",
    "macos_classic_ppc_pef",
    "macos_kext_ppc",
    "macos_kext_i386",
    "macos_kext_x86_64",
    "macos_kext_arm64",
    "macos_kext_universal",
)

MACOS_LEGACY_FRAMEWORKS = ("pci", "network", "scsi", "video", "generic")

_FRAMEWORK_ALIASES: Dict[str, str] = {
    "netdev": "network",
    "ndis": "network",
    "ethernet": "network",
    "scsiport": "scsi",
    "storport": "scsi",
    "drm": "video",
    "vga": "video",
    "videoprt": "video",
    "graphics": "video",
}

_TARGET_ERAS: Dict[str, str] = {
    "macos_classic_68k": "Classic Mac OS System 1-7.5 (1984-1995)",
    "macos_classic_ppc_pef": "Classic Mac OS 7.5-9 (1995-2001)",
    "macos_kext_ppc": "Mac OS X 10.0 Cheetah - 10.5 Leopard PowerPC (2001-2007)",
    "macos_kext_i386": "Mac OS X 10.4 Tiger - 10.7 Lion Intel 32-bit (2006-2012)",
    "macos_kext_x86_64": "Mac OS X 10.6 Snow Leopard - macOS 15 Intel 64-bit (2009-present)",
    "macos_kext_arm64": "macOS 11 Big Sur - macOS 15+ Apple Silicon ARM64 (2020-present)",
    "macos_kext_universal": "macOS 11+ Universal Fat x86_64 + ARM64 (2020-present)",
}


# ---------------------------------------------------------------------------
# Result Dataclass
# ---------------------------------------------------------------------------
@dataclass
class MacosLegacyAudit:
    path: str
    bundle_path: str
    era: str
    target: str
    source_arch: str
    framework: str
    format: str  # "MAC_DRVR", "PEF", "MACHO_KEXT"
    archs: List[str]
    size_bytes: int
    sha256: str
    wx_clean: bool
    info_plist_path: Optional[str]
    c_source_path: str
    m68k_native_cc_present: bool = False
    activation_note: str = ""
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------
def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _normalize_framework(framework: str) -> str:
    fw = _FRAMEWORK_ALIASES.get(framework.lower(), framework.lower())
    if fw not in MACOS_LEGACY_FRAMEWORKS:
        raise ValueError(
            f"Unsupported macOS legacy framework {framework!r}; expected one of {MACOS_LEGACY_FRAMEWORKS}"
        )
    return fw


def _find_llvm_clang() -> str:
    if Path(CLANG_LLVM_BIN).is_file():
        return CLANG_LLVM_BIN
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError(f"LLVM clang not found at {CLANG_LLVM_BIN} or on PATH")


def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def _crc16_xmodem(data: bytes) -> int:
    """Compute MacBinary II CRC-16/XMODEM (poly 0x1021, init 0x0000, MSB-first)."""
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


# ---------------------------------------------------------------------------
# Freestanding Runtime Helpers (32-bit PPC / i386 / kernel C without libc)
# ---------------------------------------------------------------------------
_FREESTANDING_RT_HELPERS_C = r'''
/* Clean-room freestanding memory & 64/128-bit arithmetic helpers (zero libc/libgcc dependency) */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

#if defined(__powerpc__) || defined(__i386__)
static uint64_t _ja_u64_divmod(uint64_t n, uint64_t d, uint64_t *rem_out) {
    uint64_t q = 0ull, r = 0ull;
    if (d == 0ull) {
        if (rem_out) *rem_out = 0ull;
        return 0ull;
    }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1ull);
        if (r >= d) {
            r -= d;
            q |= (1ull << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

uint64_t __udivdi3(uint64_t n, uint64_t d) {
    return _ja_u64_divmod(n, d, (uint64_t *)0);
}

uint64_t __umoddi3(uint64_t n, uint64_t d) {
    uint64_t r = 0ull;
    (void)_ja_u64_divmod(n, d, &r);
    return r;
}

int64_t __divdi3(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = _ja_u64_divmod(un, ud, (uint64_t *)0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}

int64_t __moddi3(int64_t n, int64_t d) {
    int neg = (n < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t r = 0ull;
    (void)_ja_u64_divmod(un, ud, &r);
    return neg ? (int64_t)(0ull - r) : (int64_t)r;
}

uint64_t __ashldi3(uint64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return 0ull;
    uint32_t lo = (uint32_t)a;
    uint32_t hi = (uint32_t)(a >> 32);
    if (b >= 32) {
        return ((uint64_t)(lo << (b - 32))) << 32;
    }
    uint32_t nh = (hi << b) | (lo >> (32 - b));
    uint32_t nl = lo << b;
    return (((uint64_t)nh) << 32) | (uint64_t)nl;
}

uint64_t __lshrdi3(uint64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return 0ull;
    uint32_t lo = (uint32_t)a;
    uint32_t hi = (uint32_t)(a >> 32);
    if (b >= 32) {
        return (uint64_t)(hi >> (b - 32));
    }
    uint32_t nl = (lo >> b) | (hi << (32 - b));
    uint32_t nh = hi >> b;
    return (((uint64_t)nh) << 32) | (uint64_t)nl;
}

int64_t __ashrdi3(int64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return (a < 0) ? -1ll : 0ll;
    uint32_t lo = (uint32_t)(uint64_t)a;
    int32_t hi = (int32_t)((uint64_t)a >> 32);
    if (b >= 32) {
        int32_t nl = hi >> (b - 32);
        return (int64_t)nl;
    }
    uint32_t nl = (lo >> b) | (((uint32_t)hi) << (32 - b));
    int32_t nh = hi >> b;
    return (int64_t)((((uint64_t)(uint32_t)nh) << 32) | (uint64_t)nl);
}

#if defined(__BITINT_MAXWIDTH__) && (__BITINT_MAXWIDTH__ >= 128)
typedef unsigned _BitInt(128) _ja_u128_t;
typedef signed _BitInt(128) _ja_s128_t;

static _ja_u128_t _ja_u128_divmod(_ja_u128_t n, _ja_u128_t d, _ja_u128_t *rem_out) {
    _ja_u128_t q = 0u, r = 0u;
    if (d == 0u) {
        if (rem_out) *rem_out = 0u;
        return 0u;
    }
    for (int i = 127; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) {
            r -= d;
            q |= ((_ja_u128_t)1u << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

_ja_u128_t __udivti3(_ja_u128_t n, _ja_u128_t d) {
    return _ja_u128_divmod(n, d, (_ja_u128_t *)0);
}

_ja_u128_t __umodti3(_ja_u128_t n, _ja_u128_t d) {
    _ja_u128_t r = 0u;
    (void)_ja_u128_divmod(n, d, &r);
    return r;
}

_ja_s128_t __divti3(_ja_s128_t n, _ja_s128_t d) {
    int neg = (n < 0) ^ (d < 0);
    _ja_u128_t un = (n < 0) ? (0u - (_ja_u128_t)n) : (_ja_u128_t)n;
    _ja_u128_t ud = (d < 0) ? (0u - (_ja_u128_t)d) : (_ja_u128_t)d;
    _ja_u128_t q = _ja_u128_divmod(un, ud, (_ja_u128_t *)0);
    return neg ? (_ja_s128_t)(0u - q) : (_ja_s128_t)q;
}

_ja_s128_t __modti3(_ja_s128_t n, _ja_s128_t d) {
    int neg = (n < 0);
    _ja_u128_t un = (n < 0) ? (0u - (_ja_u128_t)n) : (_ja_u128_t)n;
    _ja_u128_t ud = (d < 0) ? (0u - (_ja_u128_t)d) : (_ja_u128_t)d;
    _ja_u128_t r = 0u;
    (void)_ja_u128_divmod(un, ud, &r);
    return neg ? (_ja_s128_t)(0u - r) : (_ja_s128_t)r;
}
#endif
#endif
'''


def _build_freestanding_guest_core_c(lift: LiftResult, target: str, framework: str) -> str:
    """Emit freestanding C guest execution core supporting all 19 JANUS-AOT source ISAs."""
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)

    return f'''{lift.c_source}

{_FREESTANDING_RT_HELPERS_C}

/* ============================================================================
 * JANUS-AOT Legacy Mac OS / Mac OS X / macOS Freestanding Guest Harness
 * Target: {target} | Era: {_TARGET_ERAS[target]}
 * Source ISA: {lift.arch} | Driver: {lift.driver_name} | Framework: {framework}
 * ============================================================================ */
typedef struct janus_legacy_exec_ctx {{
    void *host_ctx;
    uint32_t import_traps;
}} janus_legacy_exec_ctx_t;

static janus_legacy_exec_ctx_t *g_ctx = (janus_legacy_exec_ctx_t *)0;

static void _janus_legacy_on_import({spec["import_sig"]}) {{
    (void)import_id;
    if (g_ctx) g_ctx->import_traps++;
    {spec["import_body"]}
}}

static uint8_t {pfx}_legacy_ram[{upfx}_IMAGE_SIZE];
static uint8_t {pfx}_legacy_stack[0x10000];
static uint8_t {pfx}_legacy_scratch[0x4000];

static int32_t janus_run_lifted_guest(void *host_ctx) {{
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) {{
        {pfx}_legacy_ram[i] = {pfx}_image_bytes[i];
    }}
    for (size_t i = 0; i < sizeof({pfx}_legacy_stack); ++i) {{
        {pfx}_legacy_stack[i] = 0u;
    }}
    for (size_t i = 0; i < sizeof({pfx}_legacy_scratch); ++i) {{
        {pfx}_legacy_scratch[i] = 0u;
    }}

    janus_legacy_exec_ctx_t local_ctx;
    local_ctx.host_ctx = host_ctx;
    local_ctx.import_traps = 0u;
    g_ctx = &local_ctx;

    {spec["bus_type"]} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    bus.user_ctx = host_ctx;
    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, {pfx}_legacy_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, {pfx}_legacy_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof({pfx}_legacy_scratch), {pfx}_legacy_scratch, JANUS_MEM_RAM);

    {spec["cpu_type"]} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.on_import = _janus_legacy_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    g_ctx = (janus_legacy_exec_ctx_t *)0;
    return {spec["ret_expr"]};
}}
'''


def _classic_68k_wrapper_c(lift: LiftResult, framework: str, drvr_name: str) -> str:
    core = _build_freestanding_guest_core_c(lift, "macos_classic_68k", framework)
    return core + f'''
/* Classic Mac OS System 1-7.5 68k Device Manager DRVR entry points ("{drvr_name}") */
static int32_t g_janus_drvr_opened = 0;

int16_t drvrOpen(void *pb, void *dce) {{
    (void)dce;
    g_janus_drvr_opened = 1;
    (void)janus_run_lifted_guest(pb);
    return 0; /* noErr */
}}

int16_t drvrPrime(void *pb, void *dce) {{
    (void)dce;
    return (int16_t)(janus_run_lifted_guest(pb) & 0xFFFF);
}}

int16_t drvrControl(void *pb, void *dce) {{
    (void)pb;
    (void)dce;
    return 0; /* noErr */
}}

int16_t drvrStatus(void *pb, void *dce) {{
    (void)pb;
    (void)dce;
    return g_janus_drvr_opened ? 0 : -18;
}}

int16_t drvrClose(void *pb, void *dce) {{
    (void)pb;
    (void)dce;
    g_janus_drvr_opened = 0;
    return 0; /* noErr */
}}
'''


def _classic_ppc_pef_wrapper_c(lift: LiftResult, framework: str) -> str:
    core = _build_freestanding_guest_core_c(lift, "macos_classic_ppc_pef", framework)
    return core + f'''
/* Classic Mac OS 7.5-9 PowerPC CFM/PEF Native Driver (ndrv) DoDriverIO entry point */
static uint32_t g_janus_ndrv_state = 0u;

int32_t DoDriverIO(
    uint32_t address_space_id,
    void *io_command_id,
    void *io_command_contents,
    uint32_t io_command_code,
    uint32_t io_command_kind
) {{
    (void)address_space_id;
    (void)io_command_id;
    (void)io_command_kind;
    if (io_command_code == 6u) {{ /* kFinalizeCommand */
        g_janus_ndrv_state = 0u;
        return 0;
    }}
    g_janus_ndrv_state = 1u;
    return janus_run_lifted_guest(io_command_contents);
}}
'''


def _macos_kext_wrapper_c(lift: LiftResult, target: str, framework: str, bundle_id: str) -> str:
    core = _build_freestanding_guest_core_c(lift, target, framework)
    return core + f'''
/* Mac OS X / macOS Mach-O KEXT kmod_info_t & kmod_start / kmod_stop entry points */
typedef int32_t kern_return_t;

typedef struct janus_kmod_info {{
    struct janus_kmod_info *next;
    int32_t info_version;
    uint32_t id;
    char name[64];
    char version[64];
    int32_t reference_count;
    void *reference_list;
    uintptr_t address;
    uintptr_t size;
    uintptr_t hdr_size;
    kern_return_t (*start)(struct janus_kmod_info *ki, void *d);
    kern_return_t (*stop)(struct janus_kmod_info *ki, void *d);
}} janus_kmod_info_t;

static volatile int32_t g_janus_kext_last_rc = 0;

__attribute__((visibility("default"), used))
kern_return_t kmod_start(janus_kmod_info_t *ki, void *d) {{
    (void)ki;
    g_janus_kext_last_rc = janus_run_lifted_guest(d);
    return 0; /* KERN_SUCCESS */
}}

__attribute__((visibility("default"), used))
kern_return_t kmod_stop(janus_kmod_info_t *ki, void *d) {{
    (void)ki;
    (void)d;
    g_janus_kext_last_rc = 0;
    return 0; /* KERN_SUCCESS */
}}

__attribute__((visibility("default"), used))
janus_kmod_info_t kmod_info = {{
    (janus_kmod_info_t *)0,
    1,
    0u,
    "{bundle_id[:63]}",
    "1.0.0",
    -1,
    (void *)0,
    0u,
    0u,
    0u,
    kmod_start,
    kmod_stop,
}};
'''


# ---------------------------------------------------------------------------
# 1. Classic Mac OS System 1-7.5 Motorola 68k DRVR + MacBinary II Emitter
# ---------------------------------------------------------------------------
def _build_classic_68k_drvr_binary(
    drvr_name: str,
    driver_label: str,
    source_arch: str,
    framework: str,
) -> bytes:
    """Emit a valid Classic Mac OS System 1-7 68000 `DRVR` resource binary.

    Layout:
      - 18-byte `DRVR` header (`drvrFlags=0x4F00`, 5 entry offsets)
      - Pascal driver name (`".Janus<Name>"`, len 2..32) padded to even boundary >= 0x20
      - Real big-endian Motorola 68000 entry stubs (`drvrOpen`, `drvrPrime`,
        `drvrControl`, `drvrStatus`, `drvrClose`) dispatching to a common 68k handler
      - Even-aligned ASCII provenance metadata tail
    """
    pname = drvr_name.encode("ascii", errors="replace")[:31]
    if not pname.startswith(b"."):
        pname = b"." + pname[:30]
    if len(pname) < 2:
        pname = b".Janus"

    buf = bytearray()
    buf.extend(b"\x00" * 18)  # 18-byte DRVR header placeholder
    buf.append(len(pname))
    buf.extend(pname)
    if len(buf) & 1:
        buf.append(0)
    while len(buf) < 0x20:
        buf.extend(b"\x00\x00")

    def _emit_w16(val: int) -> None:
        buf.extend(struct.pack(">H", val & 0xFFFF))

    offsets: Dict[str, int] = {}
    bsr_patches: List[int] = []  # offset of rel8 byte inside BSR.S

    # Emit 5 authentic 68000 entry stubs:
    #   moveq #<sel>, d0   (0x7000 | sel)
    #   bsr.s janus_common (0x6100 | disp8)
    #   rts                (0x4E75)
    for sel, sym in enumerate(("drvrOpen", "drvrPrime", "drvrControl", "drvrStatus", "drvrClose")):
        offsets[sym] = len(buf)
        _emit_w16(0x7000 | (sel & 0xFF))  # moveq #sel, d0
        bsr_off = len(buf)
        _emit_w16(0x6100)                 # bsr.s <common>
        bsr_patches.append(bsr_off)
        _emit_w16(0x4E75)                 # rts

    # Shared 68000 dispatch epilogue:
    #   tst.l d0      (0x4A80)
    #   moveq #0, d0  (0x7000) -> noErr
    #   rts           (0x4E75)
    common_off = len(buf)
    _emit_w16(0x4A80)  # tst.l d0
    _emit_w16(0x7000)  # moveq #0, d0 (noErr)
    _emit_w16(0x4E75)  # rts

    for bsr_off in bsr_patches:
        delta = common_off - (bsr_off + 2)
        if not (1 <= delta <= 127):
            raise ValueError(f"68k bsr.s displacement out of range: {delta}")
        buf[bsr_off + 1] = delta & 0xFF

    # Metadata tail (even-aligned)
    meta = f"JANUS-AOT 68K DRVR|{driver_label}|{source_arch}|{framework}\x00".encode("ascii", errors="replace")
    buf.extend(meta)
    if len(buf) & 1:
        buf.append(0)

    # Stamp 18-byte Classic Mac OS DRVR header
    struct.pack_into(
        ">HHHH5H",
        buf,
        0,
        0x4F00,                   # drvrFlags: dNeedLock | dStat | dCtl | dWrit | dRead
        0x0000,                   # drvrDelay
        0x0000,                   # drvrEMask
        0x0000,                   # drvrMenu
        offsets["drvrOpen"],      # drvrOpen
        offsets["drvrPrime"],     # drvrPrime
        offsets["drvrControl"],   # drvrControl
        offsets["drvrStatus"],    # drvrStatus
        offsets["drvrClose"],     # drvrClose
    )
    return bytes(buf)


def _wrap_macbinary_ii(filename: str, resource_fork: bytes, file_type: bytes = b"DRVR", creator: bytes = b"JNUS") -> bytes:
    """Wrap a Classic Mac OS resource fork into a deterministic MacBinary II (.bin) container."""
    fname_bytes = filename.encode("ascii", errors="replace")[:63]
    if not fname_bytes:
        fname_bytes = b"driver.drvr"

    hdr = bytearray(128)
    hdr[0] = 0                              # Old version number (must be 0)
    hdr[1] = len(fname_bytes)               # Filename length (1..63)
    hdr[2 : 2 + len(fname_bytes)] = fname_bytes
    hdr[65:69] = file_type[:4].ljust(4, b" ")
    hdr[69:73] = creator[:4].ljust(4, b" ")
    hdr[73] = 0                             # Finder flags hi
    hdr[74] = 0                             # Zero fill (required)
    hdr[82] = 0                             # Zero fill (required)
    struct.pack_into(">II", hdr, 83, 0, len(resource_fork))  # data_len=0, rsrc_len=len
    hdr[122] = 129                          # MacBinary II version (129)
    hdr[123] = 129                          # Minimum MacBinary II version (129)
    crc = _crc16_xmodem(bytes(hdr[:124]))
    struct.pack_into(">H", hdr, 124, crc)   # CRC-16/XMODEM over bytes 0..123
    hdr[126] = 0
    hdr[127] = 0

    pad_len = (-len(resource_fork)) % 128
    return bytes(hdr) + resource_fork + (b"\x00" * pad_len)


# ---------------------------------------------------------------------------
# 2. ELF32 Big-Endian PowerPC Extractor & 32-bit Big-Endian Mach-O Packager
# ---------------------------------------------------------------------------
def _extract_relocated_elf32_ppc_sections(
    obj_bytes: bytes,
    code_va: int,
    data_va_align: int = 0x1000,
    required_symbols: Tuple[str, ...] = (),
) -> Tuple[bytes, bytes, int, Dict[str, Tuple[str, int]]]:
    """Extract and relocate Big-Endian ELF32 PowerPC `.text` and `.rodata`/`.data`/`.bss`.

    Returns `(code_bytes, data_bytes, data_va, symbols)` where `symbols[name] = (kind, va)`
    with `kind` in `("code", "data")`.
    """
    if len(obj_bytes) < 52 or obj_bytes[:4] != b"\x7fELF" or obj_bytes[4] != 1 or obj_bytes[5] != 2:
        raise ValueError("Expected Big-Endian ELF32 PowerPC object")

    _e_type, e_machine, _ver, _e_entry, _phoff, e_shoff, _fl, _ehsz, _phesz, _phnum, e_shentsz, e_shnum, _e_shstrndx = (
        struct.unpack_from(">HHIIIIIHHHHHH", obj_bytes, 16)
    )
    if e_machine != 20:
        raise ValueError(f"Expected EM_PPC (20), got {e_machine}")

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        sh = struct.unpack_from(">10I", obj_bytes, e_shoff + i * e_shentsz)
        shdrs.append({
            "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": max(1, sh[8]), "entsize": sh[9],
        })

    code_buf = bytearray()
    data_buf = bytearray()
    sec_loc: Dict[int, Tuple[str, int]] = {}  # shndx -> ("code"|"data", offset_within_buf)

    for i, sh in enumerate(shdrs):
        if not (sh["flags"] & 0x2) or sh["size"] == 0:  # SHF_ALLOC
            continue
        is_exec = bool(sh["flags"] & 0x4)  # SHF_EXECINSTR
        al = max(4, sh["align"])
        raw_sec = b"\x00" * sh["size"] if sh["type"] == 8 else obj_bytes[sh["offset"] : sh["offset"] + sh["size"]]
        if is_exec:
            off = _align_up(len(code_buf), al)
            if off > len(code_buf):
                code_buf.extend(b"\x00" * (off - len(code_buf)))
            sec_loc[i] = ("code", off)
            code_buf.extend(raw_sec)
        else:
            off = _align_up(len(data_buf), al)
            if off > len(data_buf):
                data_buf.extend(b"\x00" * (off - len(data_buf)))
            sec_loc[i] = ("data", off)
            data_buf.extend(raw_sec)

    code_vsz = max(len(code_buf), 16)
    data_va = code_va + _align_up(code_vsz, data_va_align)

    def _sec_info(shndx: int) -> Optional[Tuple[str, int]]:
        if shndx not in sec_loc:
            return None
        kind, off = sec_loc[shndx]
        return kind, (code_va if kind == "code" else data_va) + off

    sym_vas: Dict[int, int] = {}
    sym_names_by_idx: Dict[int, str] = {}
    exported_syms: Dict[str, Tuple[str, int]] = {}

    for sh in shdrs:
        if sh["type"] != 2:  # SHT_SYMTAB
            continue
        str_sh = shdrs[sh["link"]]
        strtab = obj_bytes[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or 16
        for si in range(sh["size"] // entsz):
            st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                ">IIIBBH", obj_bytes, sh["offset"] + si * entsz
            )
            sname = ""
            if st_name < len(strtab):
                ei = strtab.find(b"\x00", st_name)
                sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            sym_names_by_idx[si] = sname
            sinfo = _sec_info(st_shndx)
            if sinfo is not None:
                kind, base_va = sinfo
                va = base_va + st_value
                sym_vas[si] = va
                st_bind = st_info >> 4
                if sname and (st_bind in (1, 2) or sname in required_symbols):
                    exported_syms[sname] = (kind, va)

    for req in required_symbols:
        if req not in exported_syms:
            raise RuntimeError(f"Required symbol {req!r} not found in compiled PowerPC ELF object")

    # Apply SHT_RELA internal relocations
    for sh in shdrs:
        if sh["type"] != 4 or sh["info"] not in sec_loc:  # SHT_RELA
            continue
        tgt_kind, tgt_base_off = sec_loc[sh["info"]]
        tgt_buf = code_buf if tgt_kind == "code" else data_buf
        tgt_sec_va = (code_va if tgt_kind == "code" else data_va) + tgt_base_off
        entsz = sh["entsize"] or 12
        for ri in range(sh["size"] // entsz):
            r_offset, r_info, r_addend = struct.unpack_from(">IIi", obj_bytes, sh["offset"] + ri * entsz)
            r_sym = r_info >> 8
            r_type = r_info & 0xFF
            if r_sym not in sym_vas:
                missing_name = sym_names_by_idx.get(r_sym, f"sym#{r_sym}")
                raise RuntimeError(
                    f"Unresolved external PowerPC relocation symbol {missing_name!r} (idx={r_sym}, type={r_type})"
                )
            S = sym_vas[r_sym]
            P = tgt_sec_va + r_offset
            A = r_addend
            buf_off = tgt_base_off + r_offset
            if r_type == 1:  # R_PPC_ADDR32
                struct.pack_into(">I", tgt_buf, buf_off, (S + A) & 0xFFFFFFFF)
            elif r_type == 4:  # R_PPC_ADDR16_LO
                struct.pack_into(">H", tgt_buf, buf_off, (S + A) & 0xFFFF)
            elif r_type == 5:  # R_PPC_ADDR16_HI
                struct.pack_into(">H", tgt_buf, buf_off, ((S + A) >> 16) & 0xFFFF)
            elif r_type == 6:  # R_PPC_ADDR16_HA
                struct.pack_into(">H", tgt_buf, buf_off, (((S + A) + 0x8000) >> 16) & 0xFFFF)
            elif r_type == 10:  # R_PPC_REL24
                disp = (S + A - P) & 0x03FFFFFC
                w = struct.unpack_from(">I", tgt_buf, buf_off)[0]
                struct.pack_into(">I", tgt_buf, buf_off, (w & 0xFC000003) | disp)
            elif r_type == 11:  # R_PPC_REL14
                disp = (S + A - P) & 0x0000FFFC
                w = struct.unpack_from(">I", tgt_buf, buf_off)[0]
                struct.pack_into(">I", tgt_buf, buf_off, (w & 0xFFFF0003) | disp)
            elif r_type == 26:  # R_PPC_REL32
                struct.pack_into(">I", tgt_buf, buf_off, (S + A - P) & 0xFFFFFFFF)
            else:
                raise RuntimeError(f"Unsupported PowerPC ELF relocation type {r_type}")

    return bytes(code_buf), bytes(data_buf), data_va, exported_syms


def _package_ppc_be_macho32(
    code: bytes,
    data: bytes,
    code_va: int,
    data_va: int,
    exports: Dict[str, Tuple[str, int]],
    file_type: int = MH_OBJECT,
) -> bytes:
    """Package big-endian PowerPC 32-bit code & data into a W^X-clean 32-bit Big-Endian Mach-O.

    Emits:
      - 28-byte big-endian `mach_header` (`0xFEEDFACE`, `CPU_TYPE_POWERPC=18`, `file_type`)
      - `LC_SEGMENT` `"__TEXT"` (`maxprot=5`, `initprot=5`, R-X) containing `"__text"`
      - `LC_SEGMENT` `"__DATA"` (`maxprot=3`, `initprot=3`, RW-) containing `"__data"` (if data non-empty)
      - `LC_SYMTAB` with 12-byte big-endian `nlist` entries (`_<name>`) and string table
    """
    has_data = len(data) > 0
    # Load command sizes:
    # LC_SEGMENT (56 bytes) + 1 section (68 bytes) = 124 bytes
    # LC_SYMTAB = 24 bytes
    seg_cmd_size = 56 + 68
    symtab_cmd_size = 24
    ncmds = (2 if has_data else 1) + 1
    sizeofcmds = seg_cmd_size * (2 if has_data else 1) + symtab_cmd_size
    hdr_end = 28 + sizeofcmds

    text_fileoff = _align_up(hdr_end, 16)
    data_fileoff = _align_up(text_fileoff + len(code), 16)
    symoff = _align_up(data_fileoff + (len(data) if has_data else 0), 4)

    # Build Mach-O symbol table + string table (leading '_' per Darwin ABI)
    strtab = bytearray(b"\x00")
    nlist_buf = bytearray()
    ordered_exports = sorted(exports.items(), key=lambda kv: kv[0])
    for sym_name, (kind, va) in ordered_exports:
        if kind == "data" and not has_data:
            continue
        mach_name = (sym_name if sym_name.startswith("_") else f"_{sym_name}").encode("latin-1")
        strx = len(strtab)
        strtab.extend(mach_name + b"\x00")
        n_sect = 1 if kind == "code" else 2
        n_type = N_SECT | N_EXT
        nlist_buf.extend(struct.pack(">IBBHI", strx, n_type, n_sect, 0, va & 0xFFFFFFFF))

    while len(strtab) % 4:
        strtab.append(0)
    nsyms = len(nlist_buf) // 12
    stroff = symoff + len(nlist_buf)
    total_size = stroff + len(strtab)

    # mach_header (28 bytes, big-endian)
    mach_hdr = struct.pack(
        ">7I",
        MH_MAGIC,
        CPU_TYPE_POWERPC,
        CPU_SUBTYPE_POWERPC_ALL,
        file_type,
        ncmds,
        sizeofcmds,
        0,
    )

    def _pack_seg_and_sect(
        segname: bytes,
        sectname: bytes,
        vmaddr: int,
        size: int,
        fileoff: int,
        prot: int,
        align_pow: int,
        sflags: int,
    ) -> bytes:
        seg_hdr = struct.pack(
            ">II16s8I",
            LC_SEGMENT,
            seg_cmd_size,
            segname.ljust(16, b"\x00")[:16],
            vmaddr & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            fileoff & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            prot,
            prot,
            1,  # nsects
            0,  # flags
        )
        sect_hdr = struct.pack(
            ">16s16s9I",
            sectname.ljust(16, b"\x00")[:16],
            segname.ljust(16, b"\x00")[:16],
            vmaddr & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            fileoff & 0xFFFFFFFF,
            align_pow,
            0,  # reloff
            0,  # nreloc
            sflags,
            0,  # reserved1
            0,  # reserved2
        )
        return seg_hdr + sect_hdr

    cmds = bytearray()
    cmds.extend(
        _pack_seg_and_sect(
            b"__TEXT",
            b"__text",
            code_va,
            len(code),
            text_fileoff,
            VM_PROT_READ | VM_PROT_EXECUTE,
            2,  # 2^2 = 4-byte alignment
            S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        )
    )
    if has_data:
        cmds.extend(
            _pack_seg_and_sect(
                b"__DATA",
                b"__data",
                data_va,
                len(data),
                data_fileoff,
                VM_PROT_READ | VM_PROT_WRITE,
                4,  # 2^4 = 16-byte alignment
                0,
            )
        )
    cmds.extend(struct.pack(">6I", LC_SYMTAB, symtab_cmd_size, symoff, nsyms, stroff, len(strtab)))
    assert len(cmds) == sizeofcmds

    out = bytearray(total_size)
    out[0:28] = mach_hdr
    out[28 : 28 + sizeofcmds] = cmds
    out[text_fileoff : text_fileoff + len(code)] = code
    if has_data:
        out[data_fileoff : data_fileoff + len(data)] = data
    out[symoff : symoff + len(nlist_buf)] = nlist_buf
    out[stroff : stroff + len(strtab)] = strtab
    return bytes(out)


# ---------------------------------------------------------------------------
# 3. Pure-Python 32-bit Mach-O Auditor (Big-Endian PPC & Little-Endian i386)
# ---------------------------------------------------------------------------
def _audit_macho32_wx(
    raw: bytes,
    expected_endian: str,
    expected_cputype: int,
) -> Tuple[bool, List[str]]:
    """Audit a 32-bit Mach-O (`0xFEEDFACE`, BE PPC or LE i386) for structure and W^X compliance."""
    errors: List[str] = []
    if len(raw) < 28:
        return False, [f"32-bit Mach-O truncated ({len(raw)} < 28 bytes)"]

    magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags = struct.unpack_from(
        f"{expected_endian}7I", raw, 0
    )
    if magic != MH_MAGIC:
        errors.append(f"32-bit Mach-O magic 0x{magic:08x} != 0x{MH_MAGIC:08x}")
    if cputype != expected_cputype:
        errors.append(f"32-bit Mach-O cputype {cputype} != expected {expected_cputype}")
    if 28 + sizeofcmds > len(raw):
        errors.append(f"Load commands exceed file size: 28 + {sizeofcmds} > {len(raw)}")
        return False, errors

    pos = 28
    end = 28 + sizeofcmds
    seg_count = 0
    rwx_violations: List[str] = []

    for idx in range(ncmds):
        if pos + 8 > end:
            errors.append(f"Load command {idx} truncated")
            break
        cmd, cmdsize = struct.unpack_from(f"{expected_endian}II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            errors.append(f"Invalid load command {idx} size {cmdsize}")
            break
        if cmd == LC_SEGMENT:
            if cmdsize < 56:
                errors.append(f"LC_SEGMENT {idx} too small ({cmdsize} < 56)")
            else:
                segname_raw = raw[pos + 8 : pos + 24]
                segname = segname_raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                _vm, _vs, _fo, _fs, _maxp, initp, nsects, _fl = struct.unpack_from(
                    f"{expected_endian}8I", raw, pos + 24
                )
                seg_count += 1
                # Named segments (and all non-MH_OBJECT segments) must never be RWX.
                # An anonymous MH_OBJECT container segment (segname == "") holds all
                # sections in one relocatable wrapper; audit every section inside it.
                if filetype != MH_OBJECT or segname != "":
                    if (initp & VM_PROT_WRITE) and (initp & VM_PROT_EXECUTE):
                        rwx_violations.append(f"segment:{segname or '<anon>'}")
                else:
                    soff = pos + 56
                    for _s in range(nsects):
                        if soff + 68 > pos + cmdsize:
                            break
                        sname = raw[soff : soff + 16].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                        sseg = raw[soff + 16 : soff + 32].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                        sflags = struct.unpack_from(f"{expected_endian}I", raw, soff + 56)[0]
                        is_exec_sec = bool(sflags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
                        if sseg == "__DATA" and is_exec_sec:
                            rwx_violations.append(f"section:{sseg},{sname}")
                        soff += 68
        pos += cmdsize

    if seg_count == 0:
        errors.append("No LC_SEGMENT load commands found in 32-bit Mach-O")
    if rwx_violations:
        errors.append(f"W^X violation in 32-bit Mach-O: {rwx_violations}")

    wx_clean = seg_count > 0 and len(rwx_violations) == 0
    return wx_clean, errors


# ---------------------------------------------------------------------------
# 4. KEXT Bundle Info.plist Generator
# ---------------------------------------------------------------------------
def _kext_info_plist_bytes(
    bundle_name: str,
    bundle_id: str,
    framework: str,
    target: str,
    source_arch: str,
) -> bytes:
    """Emit a genuine Mac OS X / macOS KEXT `Contents/Info.plist`."""
    is_legacy_32 = target in ("macos_kext_ppc", "macos_kext_i386")
    kpi_ver = "8.0" if target == "macos_kext_ppc" else ("10.0" if target == "macos_kext_i386" else "20.0")

    os_bundle_libs: Dict[str, str] = {
        "com.apple.kpi.bsd": kpi_ver,
        "com.apple.kpi.iokit": kpi_ver,
        "com.apple.kpi.libkern": kpi_ver,
        "com.apple.kpi.mach": kpi_ver,
    }

    if framework == "network":
        os_bundle_libs["com.apple.iokit.IOPCIFamily"] = "1.0" if is_legacy_32 else "2.9"
        os_bundle_libs["com.apple.iokit.IONetworkingFamily"] = "1.5" if is_legacy_32 else "3.4"
        personality: Dict[str, Any] = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": bundle_name,
            "IOProviderClass": "IOPCIDevice",
            "IOPCIMatch": "0x802910ec 0x813910ec",
        }
    elif framework == "scsi":
        os_bundle_libs["com.apple.iokit.IOPCIFamily"] = "1.0" if is_legacy_32 else "2.9"
        os_bundle_libs["com.apple.iokit.IOSCSIArchitectureModelFamily"] = "1.4" if is_legacy_32 else "4.0"
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": bundle_name,
            "IOProviderClass": "IOPCIDevice",
            "IOPCIMatch": "0x20201022",
        }
    elif framework == "video":
        os_bundle_libs["com.apple.iokit.IOPCIFamily"] = "1.0" if is_legacy_32 else "2.9"
        os_bundle_libs["com.apple.iokit.IOGraphicsFamily"] = "1.4" if is_legacy_32 else "5.0"
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": bundle_name,
            "IOProviderClass": "IOPCIDevice",
            "IOPCIClassMatch": "0x03000000&0xff000000",
        }
    elif framework == "pci":
        os_bundle_libs["com.apple.iokit.IOPCIFamily"] = "1.0" if is_legacy_32 else "2.9"
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": bundle_name,
            "IOProviderClass": "IOPCIDevice",
            "IOPCIMatch": "0x802910ec",
        }
    else:  # generic
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": bundle_name,
            "IOProviderClass": "IOResources",
            "IOResourceMatch": "IOKit",
        }

    plist_obj: Dict[str, Any] = {
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": bundle_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": bundle_name,
        "CFBundlePackageType": "KEXT",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleSignature": "????",
        "CFBundleVersion": "1.0.0",
        "IOKitPersonalities": {
            bundle_name: personality,
        },
        "OSBundleLibraries": os_bundle_libs,
        "OSBundleRequired": "Network-Root" if framework == "network" else "Local-Root",
        "NSHumanReadableCopyright": (
            f"JANUS-AOT clean-room {target} KEXT ({source_arch} -> {framework}, Apache-2.0)"
        ),
    }
    return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML, sort_keys=True)


# ---------------------------------------------------------------------------
# 5. Main Builder: build_macos_legacy_driver
# ---------------------------------------------------------------------------
def build_macos_legacy_driver(
    lift: LiftResult,
    target: str,
    framework: str = "pci",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> MacosLegacyAudit:
    """Build & audit a Classic Mac OS or Mac OS X / macOS KEXT driver across all 19 ISAs and 7 targets."""
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(
            f"Unsupported source ISA {lift.arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}"
        )
    if target not in MACOS_LEGACY_TARGETS:
        raise ValueError(
            f"Unsupported macOS legacy target {target!r}; expected one of {MACOS_LEGACY_TARGETS}"
        )
    norm_fw = _normalize_framework(framework)
    era = _TARGET_ERAS[target]

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    pfx = lift.prefix
    errors: List[str] = []

    # ------------------------------------------------------------------
    # Target 1: Classic Mac OS System 1-7.5 68k DRVR + MacBinary II
    # ------------------------------------------------------------------
    if target == "macos_classic_68k":
        drvr_ident = _sanitize_ident(lift.driver_name, prefix="Janus")[:30]
        drvr_pascal_name = f".{drvr_ident}"
        c_path = od / f"{pfx}_m68k.c"
        drvr_path = od / f"{pfx}.drvr"
        macbin_path = od / f"{pfx}.drvr.bin"

        c_path.write_text(_classic_68k_wrapper_c(lift, norm_fw, drvr_pascal_name))
        drvr_bytes = _build_classic_68k_drvr_binary(
            drvr_name=drvr_pascal_name,
            driver_label=lift.driver_name,
            source_arch=lift.arch,
            framework=norm_fw,
        )
        drvr_path.write_bytes(drvr_bytes)

        macbin_bytes = _wrap_macbinary_ii(
            filename=drvr_path.name,
            resource_fork=drvr_bytes,
            file_type=b"DRVR",
            creator=b"JNUS",
        )
        macbin_path.write_bytes(macbin_bytes)

        m68k_cc = shutil.which("m68k-elf-gcc")
        m68k_present = bool(m68k_cc)

        # Round-trip verify BOTH raw .drvr and MacBinary II .drvr.bin
        for label, payload in (("raw .drvr", drvr_bytes), ("MacBinary II .drvr.bin", macbin_bytes)):
            try:
                parsed = load_driver_bytes(payload, name=f"{pfx}_{label}")
                if parsed.fmt != "MAC_DRVR":
                    errors.append(f"{label} round-trip fmt={parsed.fmt!r} != 'MAC_DRVR'")
                if parsed.arch != "m68k":
                    errors.append(f"{label} round-trip arch={parsed.arch!r} != 'm68k'")
                for req_sym in ("drvrOpen", "drvrPrime", "drvrControl", "drvrStatus", "drvrClose"):
                    if req_sym not in parsed.exports:
                        errors.append(f"{label} missing DRVR export {req_sym!r}")
                if parsed.ddb_name != drvr_pascal_name:
                    errors.append(f"{label} driver name {parsed.ddb_name!r} != {drvr_pascal_name!r}")
            except Exception as exc:
                errors.append(f"{label} round-trip load_driver_bytes failed: {exc}")

        # Verify MacBinary II CRC-16/XMODEM
        expected_crc = _crc16_xmodem(macbin_bytes[:124])
        stored_crc = struct.unpack_from(">H", macbin_bytes, 124)[0]
        if expected_crc != stored_crc:
            errors.append(f"MacBinary II CRC-16 mismatch: 0x{stored_crc:04x} != 0x{expected_crc:04x}")

        if m68k_present:
            note = (
                f"System 7 68k DRVR resource ({drvr_path.name}) and MacBinary II envelope "
                f"({macbin_path.name}) emitted and round-trip verified; m68k-elf-gcc detected at {m68k_cc}. "
                f"Classic 68k Mac OS predates hardware MMU W^X page separation; DRVR contains no self-modifying code."
            )
        else:
            note = (
                "System 7 68k DRVR header/entry stubs and MacBinary II envelope are emitted natively "
                "and round-trip verified, while compiling the full lifted guest C body "
                f"({c_path.name}) to Motorola 68000 machine code requires MPW, Think C, or m68k-elf-gcc "
                "(not installed on this host). Classic 68k Mac OS predates hardware MMU W^X page separation; "
                "emitted DRVR contains no self-modifying code."
            )

        return MacosLegacyAudit(
            path=str(drvr_path),
            bundle_path=str(macbin_path),
            era=era,
            target=target,
            source_arch=lift.arch,
            framework=norm_fw,
            format="MAC_DRVR",
            archs=["m68k"],
            size_bytes=len(drvr_bytes),
            sha256=hashlib.sha256(drvr_bytes).hexdigest(),
            wx_clean=True,
            info_plist_path=None,
            c_source_path=str(c_path),
            m68k_native_cc_present=m68k_present,
            activation_note=note,
            valid=(len(errors) == 0),
            errors=errors,
        )

    # ------------------------------------------------------------------
    # Target 2: Classic Mac OS 7.5-9 PowerPC CFM/PEF (`Joy!peff`, `pwpc`)
    # ------------------------------------------------------------------
    if target == "macos_classic_ppc_pef":
        clang_bin = _find_llvm_clang()
        c_path = od / f"{pfx}_macos_classic_ppc_pef.c"
        pef_path = od / f"{pfx}.ndrv"
        c_path.write_text(_classic_ppc_pef_wrapper_c(lift, norm_fw))

        with tempfile.TemporaryDirectory(prefix="janus_pef_ppc_") as td:
            obj_path = Path(td) / f"{pfx}_ppc.o"
            cmd = [
                clang_bin,
                "-target", "powerpc-unknown-linux-gnu",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-pic",
                "-fno-pie",
                "-fno-ident",
                "-fno-stack-protector",
                "-msoft-float",
                "-D__int128=_BitInt(128)",
                "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)",
                "-DJANUS_NO_MUSTTAIL",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                opt_level,
                "-c",
                str(c_path),
                "-o",
                str(obj_path),
            ]
            _run_tool(cmd, "clang PowerPC PEF compile")
            obj_bytes = obj_path.read_bytes()

        pef_code_va = 0x00100000
        code_bytes, data_bytes, _data_va, syms = _extract_relocated_elf32_ppc_sections(
            obj_bytes,
            code_va=pef_code_va,
            data_va_align=0x1000,
            required_symbols=("DoDriverIO",),
        )
        entry_off = syms["DoDriverIO"][1] - pef_code_va
        pef_bytes = package_ppc_code_as_pef(
            code=code_bytes,
            data=data_bytes,
            entry_offset=entry_off,
            export_name="DoDriverIO",
        )
        pef_path.write_bytes(pef_bytes)

        # Round-trip verify via formats.load_driver_bytes
        wx_clean = False
        try:
            parsed = load_driver_bytes(pef_bytes, name=pfx)
            if parsed.fmt != "PEF":
                errors.append(f"PEF round-trip fmt={parsed.fmt!r} != 'PEF'")
            if parsed.arch != "ppc_be":
                errors.append(f"PEF round-trip arch={parsed.arch!r} != 'ppc_be'")
            if "DoDriverIO" not in parsed.exports:
                errors.append("PEF round-trip missing 'DoDriverIO' export")
            rwx_secs = [s.name for s in parsed.sections if s.executable and s.writable]
            if rwx_secs:
                errors.append(f"PEF W^X violation in sections: {rwx_secs}")
            wx_clean = len(parsed.sections) > 0 and len(rwx_secs) == 0
        except Exception as exc:
            errors.append(f"PEF round-trip load_driver_bytes failed: {exc}")

        return MacosLegacyAudit(
            path=str(pef_path),
            bundle_path=str(pef_path),
            era=era,
            target=target,
            source_arch=lift.arch,
            framework=norm_fw,
            format="PEF",
            archs=["ppc_be"],
            size_bytes=len(pef_bytes),
            sha256=hashlib.sha256(pef_bytes).hexdigest(),
            wx_clean=wx_clean,
            info_plist_path=None,
            c_source_path=str(c_path),
            m68k_native_cc_present=False,
            activation_note=(
                "Genuine Classic Mac OS 7.5-9 Joy!peff (pwpc) PEF ndrv compiled from the full lifted "
                "guest C translation unit with separated R-X Code and RW- Data sections exporting DoDriverIO. "
                "Install into the Classic Mac OS Extensions folder or PCI Name Registry ndrv property."
            ),
            valid=(len(errors) == 0 and wx_clean),
            errors=errors,
        )

    # ------------------------------------------------------------------
    # Targets 3-7: Mac OS X / macOS .kext Bundles
    # ------------------------------------------------------------------
    bundle_name = _sanitize_ident(f"{lift.driver_name}_{norm_fw}", prefix="Janus")
    bundle_slug = _sanitize_slug(f"{lift.driver_name}-{norm_fw}-{target}")
    bundle_id = f"org.janus-aot.kext.{bundle_slug}"

    kext_dir = od / f"{bundle_name}_{target}.kext"
    contents_dir = kext_dir / "Contents"
    macos_dir = contents_dir / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)

    binary_path = macos_dir / bundle_name
    plist_path = contents_dir / "Info.plist"
    c_path = od / f"{pfx}_{target}.c"

    c_path.write_text(_macos_kext_wrapper_c(lift, target, norm_fw, bundle_id))
    plist_path.write_bytes(_kext_info_plist_bytes(bundle_name, bundle_id, norm_fw, target, lift.arch))

    # Target 3: Mac OS X 10.0-10.5 PowerPC 32-bit Big-Endian Mach-O KEXT
    if target == "macos_kext_ppc":
        clang_bin = _find_llvm_clang()
        with tempfile.TemporaryDirectory(prefix="janus_kext_ppc_") as td:
            obj_path = Path(td) / f"{pfx}_kext_ppc.o"
            cmd = [
                clang_bin,
                "-target", "powerpc-unknown-linux-gnu",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-pic",
                "-fno-pie",
                "-fno-ident",
                "-fno-stack-protector",
                "-msoft-float",
                "-D__int128=_BitInt(128)",
                "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)",
                "-DJANUS_NO_MUSTTAIL",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                opt_level,
                "-c",
                str(c_path),
                "-o",
                str(obj_path),
            ]
            _run_tool(cmd, "clang PowerPC KEXT compile")
            obj_bytes = obj_path.read_bytes()

        code_va = 0x00100000
        code_bytes, data_bytes, data_va, syms = _extract_relocated_elf32_ppc_sections(
            obj_bytes,
            code_va=code_va,
            data_va_align=0x1000,
            required_symbols=("kmod_start", "kmod_stop"),
        )
        macho_exports = {k: v for k, v in syms.items() if k in ("kmod_start", "kmod_stop", "kmod_info")}
        macho_bytes = _package_ppc_be_macho32(
            code=code_bytes,
            data=data_bytes,
            code_va=code_va,
            data_va=data_va,
            exports=macho_exports,
            file_type=MH_OBJECT,
        )
        binary_path.write_bytes(macho_bytes)

        wx_clean, m_errs = _audit_macho32_wx(macho_bytes, expected_endian=">", expected_cputype=CPU_TYPE_POWERPC)
        errors.extend(m_errs)

        try:
            parsed = load_driver_bytes(macho_bytes, name=bundle_name)
            if parsed.fmt != "MACHO":
                errors.append(f"PPC KEXT round-trip fmt={parsed.fmt!r} != 'MACHO'")
            if parsed.arch != "ppc_be":
                errors.append(f"PPC KEXT round-trip arch={parsed.arch!r} != 'ppc_be'")
            for req_sym in ("kmod_start", "kmod_stop"):
                if req_sym not in parsed.exports:
                    errors.append(f"PPC KEXT round-trip missing {req_sym!r} export")
        except Exception as exc:
            errors.append(f"PPC KEXT round-trip load_driver_bytes failed: {exc}")

        return MacosLegacyAudit(
            path=str(binary_path),
            bundle_path=str(kext_dir),
            era=era,
            target=target,
            source_arch=lift.arch,
            framework=norm_fw,
            format="MACHO_KEXT",
            archs=["ppc_be"],
            size_bytes=len(macho_bytes),
            sha256=hashlib.sha256(macho_bytes).hexdigest(),
            wx_clean=wx_clean,
            info_plist_path=str(plist_path),
            c_source_path=str(c_path),
            m68k_native_cc_present=False,
            activation_note=(
                "Genuine 32-bit Big-Endian PowerPC Mach-O (0xFEEDFACE, CPU_TYPE_POWERPC=18) KEXT bundle "
                "with W^X-clean __TEXT (R-X) and __DATA (RW-) segments and kmod_start/kmod_stop exports. "
                "Deploy to /System/Library/Extensions on Mac OS X 10.0-10.5 PowerPC via kextload."
            ),
            valid=(len(errors) == 0 and wx_clean),
            errors=errors,
        )

    # Target 4: Mac OS X 10.4-10.7 Intel 32-bit i386 Mach-O KEXT
    if target == "macos_kext_i386":
        clang_bin = _find_llvm_clang()
        cmd = [
            clang_bin,
            "-target", "i386-apple-darwin10",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            opt_level,
            "-c",
            str(c_path),
            "-o",
            str(binary_path),
        ]
        _run_tool(cmd, "clang Intel i386 KEXT compile")
        macho_bytes = binary_path.read_bytes()

        wx_clean, m_errs = _audit_macho32_wx(macho_bytes, expected_endian="<", expected_cputype=CPU_TYPE_I386)
        errors.extend(m_errs)

        try:
            parsed = load_driver_bytes(macho_bytes, name=bundle_name)
            if parsed.fmt != "MACHO":
                errors.append(f"i386 KEXT round-trip fmt={parsed.fmt!r} != 'MACHO'")
            if parsed.arch != "x86_32":
                errors.append(f"i386 KEXT round-trip arch={parsed.arch!r} != 'x86_32'")
            for req_sym in ("kmod_start", "kmod_stop"):
                if req_sym not in parsed.exports:
                    errors.append(f"i386 KEXT round-trip missing {req_sym!r} export")
        except Exception as exc:
            errors.append(f"i386 KEXT round-trip load_driver_bytes failed: {exc}")

        return MacosLegacyAudit(
            path=str(binary_path),
            bundle_path=str(kext_dir),
            era=era,
            target=target,
            source_arch=lift.arch,
            framework=norm_fw,
            format="MACHO_KEXT",
            archs=["x86_32"],
            size_bytes=len(macho_bytes),
            sha256=hashlib.sha256(macho_bytes).hexdigest(),
            wx_clean=wx_clean,
            info_plist_path=str(plist_path),
            c_source_path=str(c_path),
            m68k_native_cc_present=False,
            activation_note=(
                "Genuine 32-bit Intel i386 Mach-O (0xFEEDFACE, CPU_TYPE_I386=7, MH_OBJECT) KEXT bundle "
                "compiled directly with clang -target i386-apple-darwin10 and exporting kmod_start/kmod_stop. "
                "Deploy via kextload on Mac OS X 10.4 Tiger - 10.7 Lion (32-bit kernel)."
            ),
            valid=(len(errors) == 0 and wx_clean),
            errors=errors,
        )

    # Targets 5, 6, 7: Mac OS X 10.6 - macOS 15+ x86_64, arm64, Universal Fat MH_KEXT_BUNDLE
    target_archs = {
        "macos_kext_x86_64": ["x86_64"],
        "macos_kext_arm64": ["arm64"],
        "macos_kext_universal": ["arm64", "x86_64"],
    }[target]

    thin_paths: List[Path] = []
    with tempfile.TemporaryDirectory(prefix="janus_kext_64_") as td:
        for arch in target_archs:
            thin_out = binary_path if len(target_archs) == 1 else (Path(td) / f"{bundle_name}_{arch}")
            cmd = [
                "xcrun",
                "--sdk",
                "macosx",
                "clang",
                "-arch",
                arch,
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-mkernel",
                "-nostdlib",
                "-Xlinker",
                "-kext",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                opt_level,
                str(c_path),
                "-o",
                str(thin_out),
            ]
            _run_tool(cmd, f"xcrun clang macOS KEXT ({arch})")
            thin_paths.append(thin_out)

        if len(thin_paths) > 1:
            _run_tool(
                ["/usr/bin/lipo", "-create", *[str(tp) for tp in thin_paths], "-output", str(binary_path)],
                "lipo Universal macOS KEXT",
            )

    macho_bytes = binary_path.read_bytes()
    macho_audit = audit_macos_macho(
        binary_path,
        expected_archs=target_archs,
        expected_file_type=MH_KEXT_BUNDLE,
    )
    errors.extend(macho_audit.errors)

    # Round-trip verify EVERY slice via formats.load_driver_bytes
    for arch in target_archs:
        try:
            parsed = load_driver_bytes(macho_bytes, name=f"{bundle_name}_{arch}", slice_arch=arch)
            if parsed.fmt != "MACHO":
                errors.append(f"{arch} KEXT round-trip fmt={parsed.fmt!r} != 'MACHO'")
            if parsed.arch != arch:
                errors.append(f"{arch} KEXT round-trip arch={parsed.arch!r} != {arch!r}")
            for req_sym in ("kmod_start", "kmod_stop"):
                if req_sym not in parsed.exports:
                    errors.append(f"{arch} KEXT round-trip missing {req_sym!r} export")
        except Exception as exc:
            errors.append(f"{arch} KEXT round-trip load_driver_bytes failed: {exc}")

    return MacosLegacyAudit(
        path=str(binary_path),
        bundle_path=str(kext_dir),
        era=era,
        target=target,
        source_arch=lift.arch,
        framework=norm_fw,
        format="MACHO_KEXT",
        archs=list(macho_audit.archs),
        size_bytes=len(macho_bytes),
        sha256=macho_audit.sha256,
        wx_clean=macho_audit.wx_clean,
        info_plist_path=str(plist_path),
        c_source_path=str(c_path),
        m68k_native_cc_present=False,
        activation_note=(
            f"Genuine Apple MH_KEXT_BUNDLE ({', '.join(macho_audit.archs)}) compiled and linked via "
            "xcrun clang -mkernel -nostdlib -Xlinker -kext with W^X-clean segments and kmod_start/kmod_stop exports. "
            "Live kmutil/kextload activation on modern macOS requires Apple Developer kext code signing "
            "(and Reduced Security on Apple Silicon; DriverKit .dext is preferred on macOS 11+)."
        ),
        valid=(len(errors) == 0 and macho_audit.valid),
        errors=errors,
    )


# ---------------------------------------------------------------------------
# 6. Sample Freestanding Mac OS X / macOS DP8390/NE2000 Mach-O KEXT Builder
# ---------------------------------------------------------------------------
_SAMPLE_MACOS_KEXT_C = r'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Clean-Room Sample Mac OS X / macOS DP8390/NE2000 Mach-O KEXT
 * Real DP8390 register initialization + 60-byte Ethernet/ARP frame TX.
 * Designed for freestanding compilation and strict JANUS-AOT lifting across
 * ppc_be, x86_32, x86_64, and arm64 (Mac -> Windows & Mac -> Linux crossing).
 * ============================================================================ */

#define NE2K_IOBASE   0x0300u
#define NE2K_CR       0x00u
#define NE2K_PSTART   0x01u
#define NE2K_PSTOP    0x02u
#define NE2K_BNRY     0x03u
#define NE2K_TPSR     0x04u
#define NE2K_TBCR0    0x05u
#define NE2K_TBCR1    0x06u
#define NE2K_ISR      0x07u
#define NE2K_RSAR0    0x08u
#define NE2K_RSAR1    0x09u
#define NE2K_RBCR0    0x0Au
#define NE2K_RBCR1    0x0Bu
#define NE2K_RCR      0x0Cu
#define NE2K_TCR      0x0Du
#define NE2K_DCR      0x0Eu
#define NE2K_IMR      0x0Fu
#define NE2K_DATA     0x10u

static inline void ne2k_wr(volatile uint8_t *mmio, uint32_t reg, uint8_t val) {
#if defined(__x86_64__) || defined(__i386__)
    (void)mmio;
    uint16_t port = (uint16_t)(NE2K_IOBASE + reg);
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
    mmio[reg] = val;
#if defined(__powerpc__)
    __asm__ __volatile__("eieio" ::: "memory");
#endif
#endif
}

static inline uint8_t ne2k_rd(volatile uint8_t *mmio, uint32_t reg) {
#if defined(__x86_64__) || defined(__i386__)
    (void)mmio;
    uint8_t ret = 0u;
    uint16_t port = (uint16_t)(NE2K_IOBASE + reg);
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
#else
    uint8_t ret = mmio[reg];
#if defined(__powerpc__)
    __asm__ __volatile__("eieio" ::: "memory");
#endif
    return ret;
#endif
}

__attribute__((visibility("default"), used))
int32_t kmod_start(void *ki, void *d) {
    (void)ki;
    volatile uint8_t *nic = (d != (void *)0)
        ? (volatile uint8_t *)d
        : (volatile uint8_t *)(uintptr_t)0xE0000000u;

    /* 1. DP8390 Page 0 stop & reset configuration */
    ne2k_wr(nic, NE2K_CR, 0x21u);     /* Page 0, Abort DMA, STOP */
    ne2k_wr(nic, NE2K_DCR, 0x48u);    /* 8-bit DMA, normal mode, 8-byte FIFO */
    ne2k_wr(nic, NE2K_RBCR0, 0x00u);
    ne2k_wr(nic, NE2K_RBCR1, 0x00u);
    ne2k_wr(nic, NE2K_RCR, 0x20u);    /* Monitor mode during init */
    ne2k_wr(nic, NE2K_TCR, 0x02u);    /* Internal loopback during init */
    ne2k_wr(nic, NE2K_PSTART, 0x46u);
    ne2k_wr(nic, NE2K_PSTOP, 0x80u);
    ne2k_wr(nic, NE2K_BNRY, 0x46u);
    ne2k_wr(nic, NE2K_ISR, 0xFFu);    /* Clear pending interrupts */
    ne2k_wr(nic, NE2K_IMR, 0x00u);    /* Polled mode */

    /* 2. Page 1 station MAC PAR0..PAR5 (52:54:00:0A:00:10) and CURR */
    volatile uint8_t mac[6];
    mac[0] = 0x52u; mac[1] = 0x54u; mac[2] = 0x00u;
    mac[3] = 0x0Au; mac[4] = 0x00u; mac[5] = 0x10u;

    ne2k_wr(nic, NE2K_CR, 0x61u);     /* Page 1, Abort DMA, STOP */
    for (uint32_t i = 0u; i < 6u; ++i) {
        ne2k_wr(nic, 0x01u + i, mac[i]);
    }
    ne2k_wr(nic, 0x07u, 0x47u);       /* CURR = PSTART + 1 */

    /* 3. Back to Page 0, START normal operation */
    ne2k_wr(nic, NE2K_CR, 0x22u);     /* Page 0, Abort DMA, START */
    ne2k_wr(nic, NE2K_TCR, 0x00u);    /* Normal TX */
    ne2k_wr(nic, NE2K_RCR, 0x04u);    /* Accept broadcast */

    /* 4. Build 60-byte Ethernet/ARP broadcast request frame on stack (zero cross-section relocs) */
    volatile uint8_t frame[60];
    for (uint32_t i = 0u; i < 60u; ++i) {
        frame[i] = 0u;
    }
    for (uint32_t i = 0u; i < 6u; ++i) {
        frame[i] = 0xFFu;             /* Dest MAC: broadcast */
        frame[6u + i] = mac[i];       /* Src MAC */
        frame[22u + i] = mac[i];      /* ARP Sender MAC */
    }
    frame[12] = 0x08u; frame[13] = 0x06u; /* EtherType: ARP (0x0806) */
    frame[14] = 0x00u; frame[15] = 0x01u; /* HTYPE = Ethernet (1) */
    frame[16] = 0x08u; frame[17] = 0x00u; /* PTYPE = IPv4 (0x0800) */
    frame[18] = 0x06u; frame[19] = 0x04u; /* HLEN = 6, PLEN = 4 */
    frame[20] = 0x00u; frame[21] = 0x01u; /* OPER = ARP Request (1) */
    frame[28] = 10u; frame[29] = 0u; frame[30] = 2u; frame[31] = 15u; /* SPA: 10.0.2.15 */
    frame[38] = 10u; frame[39] = 0u; frame[40] = 2u; frame[41] = 2u;  /* TPA: 10.0.2.2 */

    /* 5. Remote DMA Write of 60-byte ARP frame to NIC SRAM 0x4000 */
    ne2k_wr(nic, NE2K_ISR, 0x40u);    /* Clear RDC */
    ne2k_wr(nic, NE2K_RBCR0, 60u);
    ne2k_wr(nic, NE2K_RBCR1, 0u);
    ne2k_wr(nic, NE2K_RSAR0, 0x00u);
    ne2k_wr(nic, NE2K_RSAR1, 0x40u);
    ne2k_wr(nic, NE2K_CR, 0x12u);     /* Page 0, Remote Write, START */
    for (uint32_t i = 0u; i < 60u; ++i) {
        ne2k_wr(nic, NE2K_DATA, frame[i]);
    }

    /* 6. Trigger DP8390 Packet Transmit and poll ISR for PTX (0x02) */
    ne2k_wr(nic, NE2K_TPSR, 0x40u);
    ne2k_wr(nic, NE2K_TBCR0, 60u);
    ne2k_wr(nic, NE2K_TBCR1, 0u);
    ne2k_wr(nic, NE2K_CR, 0x26u);     /* Page 0, Abort DMA, TXP, START */

    for (uint32_t poll = 0u; poll < 256u; ++poll) {
        uint8_t isr = ne2k_rd(nic, NE2K_ISR);
        if (isr == 0xFFu) {
            return 0;
        }
        if ((isr & 0x02u) != 0u) {
            ne2k_wr(nic, NE2K_ISR, 0x02u); /* ACK PTX */
            return 60;
        }
    }
    return 0;
}

__attribute__((visibility("default"), used))
int32_t kmod_stop(void *ki, void *d) {
    (void)ki;
    volatile uint8_t *nic = (d != (void *)0)
        ? (volatile uint8_t *)d
        : (volatile uint8_t *)(uintptr_t)0xE0000000u;
    ne2k_wr(nic, NE2K_CR, 0x21u);     /* STOP | RD2 */
    return 0;
}
'''


def build_sample_macos_kext(arch: str = "x86_64") -> bytes:
    """Compile a real freestanding Mac OS X / macOS DP8390/NE2000 Mach-O KEXT binary.

    Supported `arch` values: `"ppc_be"`, `"x86_32"`, `"x86_64"`, `"arm64"`.
    Emits a clean Mach-O binary (`kmod_start` + `kmod_stop`) that loads via
    `formats.load_driver_bytes` and lifts cleanly with zero unsupported instructions.
    """
    if arch not in ("ppc_be", "x86_32", "x86_64", "arm64"):
        raise ValueError(
            f"Unsupported sample macOS KEXT arch {arch!r}; expected one of ('ppc_be', 'x86_32', 'x86_64', 'arm64')"
        )

    with tempfile.TemporaryDirectory(prefix=f"janus_sample_kext_{arch}_") as td:
        c_path = Path(td) / f"ne2000_macos_kext_{arch}.c"
        c_path.write_text(_SAMPLE_MACOS_KEXT_C)

        if arch == "ppc_be":
            clang_bin = _find_llvm_clang()
            obj_path = Path(td) / "ne2000_ppc.o"
            cmd = [
                clang_bin,
                "-target", "powerpc-unknown-linux-gnu",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-builtin-memset",
                "-fno-builtin-memcpy",
                "-fno-pic",
                "-fno-pie",
                "-fno-ident",
                "-fno-stack-protector",
                "-msoft-float",
                "-O2",
                "-c",
                str(c_path),
                "-o",
                str(obj_path),
            ]
            _run_tool(cmd, "clang sample PowerPC KEXT")
            obj_bytes = obj_path.read_bytes()
            code_va = 0x00100000
            code_bytes, data_bytes, data_va, syms = _extract_relocated_elf32_ppc_sections(
                obj_bytes,
                code_va=code_va,
                data_va_align=0x1000,
                required_symbols=("kmod_start", "kmod_stop"),
            )
            macho_exports = {k: v for k, v in syms.items() if k in ("kmod_start", "kmod_stop")}
            return _package_ppc_be_macho32(
                code=code_bytes,
                data=data_bytes,
                code_va=code_va,
                data_va=data_va,
                exports=macho_exports,
                file_type=MH_OBJECT,
            )

        if arch == "x86_32":
            clang_bin = _find_llvm_clang()
            out_path = Path(td) / "ne2000_i386.kext"
            cmd = [
                clang_bin,
                "-target", "i386-apple-darwin10",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-builtin-memset",
                "-fno-builtin-memcpy",
                "-fno-pic",
                "-fno-stack-protector",
                "-mno-mmx",
                "-mno-sse",
                "-mno-sse2",
                "-O2",
                "-c",
                str(c_path),
                "-o",
                str(out_path),
            ]
            _run_tool(cmd, "clang sample Intel i386 KEXT")
            return out_path.read_bytes()

        # x86_64 or arm64: genuine Apple MH_KEXT_BUNDLE
        out_path = Path(td) / f"ne2000_{arch}.kext"
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-arch",
            arch,
            "-ffreestanding",
            "-fno-builtin",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            "-fno-stack-protector",
            "-mkernel",
            "-nostdlib",
            "-Xlinker",
            "-kext",
            "-O2",
        ]
        if arch == "x86_64":
            cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif arch == "arm64":
            cmd += ["-mgeneral-regs-only", "-mbranch-protection=none"]
        cmd += [str(c_path), "-o", str(out_path)]
        _run_tool(cmd, f"xcrun clang sample macOS KEXT ({arch})")
        return out_path.read_bytes()
