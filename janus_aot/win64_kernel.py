"""Shared dual-ISA (Windows x86-64 and ARM64) freestanding kernel runtime and PE32+ build/audit core.

Single source of truth for:
  - Freestanding C kernel runtime (`WIN_DUAL_ISA_RUNTIME_C`): `ntoskrnl.exe` prototypes,
    x64 `0xE9`+COM1 / ARM64 PL011 UART trace sink, x64 PCI `0xCF8`/`0xCFC` / ARM64
    PCIe ECAM (`0x4010000000`) config access, `<2 GB` contiguous identity-mapped DMA
    pool (`guest_va == host_pa`), and `ja_mb()` memory barriers.
  - PE32+ `.sys` compiler/linker/checksum pipeline (`compile_dual_isa_sys`).
  - HVCI W^X structural + allowlist auditor (`audit_dual_isa_sys`, `DualIsaSysAudit`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import subprocess
from typing import List, Sequence

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
)
from .win64_bridge import VXDWRAP64_ASM, _patch_pe_headers_and_checksum


DUAL_ISA_NTOS_EXPORTS = (
    "MmAllocateContiguousMemory",
    "MmFreeContiguousMemory",
    "MmGetPhysicalAddress",
    "MmMapIoSpace",
    "DbgPrint",
)

WIN_DUAL_ISA_RUNTIME_C = r'''
/* ============================================================================
 * JANUS-AOT Shared Dual-ISA (x86-64 / ARM64) Freestanding Kernel Runtime
 * ============================================================================ */

typedef union _JA_LI {
    struct { uint32_t LowPart; int32_t HighPart; } u;
    int64_t QuadPart;
} JA_LI, JA_PA;

extern void *MmAllocateContiguousMemory(size_t NumberOfBytes, JA_PA HighestAcceptableAddress);
extern void  MmFreeContiguousMemory(void *BaseAddress);
extern JA_PA MmGetPhysicalAddress(void *BaseAddress);
extern void *MmMapIoSpace(JA_PA PhysicalAddress, size_t NumberOfBytes, int CacheType);
extern int   DbgPrint(const char *Format, ...);

#if defined(__x86_64__) || defined(_M_X64)
#define JA_IS_ARM64 0
extern uint8_t  x64_inb(uint16_t port);
extern uint16_t x64_inw(uint16_t port);
extern uint32_t x64_ind(uint16_t port);
extern void     x64_outb(uint16_t port, uint8_t val);
extern void     x64_outw(uint16_t port, uint16_t val);
extern void     x64_outd(uint16_t port, uint32_t val);
extern void     x64_stall_1us(void);
static inline void ja_mb(void) { __asm__ volatile("mfence" ::: "memory"); }
#else
#define JA_IS_ARM64 1
static inline void ja_mb(void) { __asm__ volatile("dsb sy" ::: "memory"); }
#endif

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int v, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) *d++ = (uint8_t)v;
    return dst;
}

static void ja_zero(void *dst, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)dst;
    while (n--) *p++ = 0;
}
static int ja_eq(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return (*a == 0 && *b == 0);
}
static const char *ja_bang(const char *s) {
    const char *p = s; while (*p) { if (*p == '!') return p + 1; p++; } return s;
}
static size_t ja_len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

/* Early debug sink: 0xE9 + COM1 on x64, QEMU virt PL011 UART0 (0x09000000) on ARM64 */
static void ja_putc(char ch) {
#if JA_IS_ARM64
    *(volatile uint32_t *)(uintptr_t)0x09000000ull = (uint32_t)(uint8_t)ch;
#else
    static int com1_init = 0;
    if (!com1_init) {
        com1_init = 1;
        x64_outb(0x3F9, 0x00); x64_outb(0x3FB, 0x80); x64_outb(0x3F8, 0x01);
        x64_outb(0x3F9, 0x00); x64_outb(0x3FB, 0x03); x64_outb(0x3FA, 0xC7);
        x64_outb(0x3FC, 0x0B);
    }
    x64_outb(0xE9, (uint8_t)ch);
    uint32_t g = 0; while (!(x64_inb(0x3FD) & 0x20u) && g < 100000u) g++;
    x64_outb(0x3F8, (uint8_t)ch);
#endif
}
static void ja_puts(const char *s) {
    const char *p = s; while (*p) ja_putc(*p++);
    DbgPrint("%s", s);
}
static void ja_hex32(uint32_t v) {
    static const char hx[16] = "0123456789ABCDEF";
    char buf[11]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hx[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0'; ja_puts(buf);
}
static void ja_stall(uint32_t us) {
    if (us > 500u) us = 500u;
#if JA_IS_ARM64
    for (volatile uint32_t i = 0; i < us * 120u; ++i) {}
#else
    for (uint32_t i = 0; i < us; ++i) x64_stall_1us();
#endif
}

/* PCI configuration space access (CF8/CFC on x64, QEMU virt ECAM 0x4010000000 on ARM64) */
static uint32_t pci_cfg_r32(uint32_t bus, uint32_t dev, uint32_t fn, uint32_t reg) {
#if JA_IS_ARM64
    uint64_t addr = 0x4010000000ull + ((uint64_t)bus << 20) + ((uint64_t)dev << 15)
                  + ((uint64_t)fn << 12) + (reg & 0xFFCu);
    return *(volatile uint32_t *)(uintptr_t)addr;
#else
    uint32_t a = 0x80000000u | (bus << 16) | (dev << 11) | (fn << 8) | (reg & 0xFCu);
    x64_outd(0xCF8, a);
    return x64_ind(0xCFC);
#endif
}

static void pci_cfg_w32(uint32_t bus, uint32_t dev, uint32_t fn, uint32_t reg, uint32_t val) {
#if JA_IS_ARM64
    uint64_t addr = 0x4010000000ull + ((uint64_t)bus << 20) + ((uint64_t)dev << 15)
                  + ((uint64_t)fn << 12) + (reg & 0xFFCu);
    *(volatile uint32_t *)(uintptr_t)addr = val;
#else
    uint32_t a = 0x80000000u | (bus << 16) | (dev << 11) | (fn << 8) | (reg & 0xFCu);
    x64_outd(0xCF8, a);
    x64_outd(0xCFC, val);
#endif
}

/* Identity-mapped < 2 GB contiguous physical DMA pool (guest_va == host_pa) */
typedef struct {
    uint8_t *host_va;
    uint32_t phys_base;
    uint32_t size;
    uint32_t next_off;
} ja_dma_pool_t;

static int ja_pool_init(ja_dma_pool_t *p, uint32_t size, uint32_t initial_off) {
    JA_PA hi; hi.QuadPart = 0x7FFFFFFFull;
    void *va = MmAllocateContiguousMemory((size_t)size, hi);
    if (!va) return -1;
    ja_zero(va, size);
    JA_PA pa = MmGetPhysicalAddress(va);
    if (pa.QuadPart <= 0 || pa.QuadPart > 0x7F000000ll) {
        MmFreeContiguousMemory(va);
        return -2;
    }
    p->host_va = (uint8_t *)va;
    p->phys_base = (uint32_t)pa.QuadPart;
    p->size = size;
    p->next_off = initial_off;
    return 0;
}

static uint32_t ja_pool_alloc(ja_dma_pool_t *p, uint32_t sz, uint32_t align) {
    if (align < 16u) align = 16u;
    uint32_t off = (p->next_off + (align - 1u)) & ~(align - 1u);
    if (off + sz > p->size) return 0u;
    p->next_off = off + sz;
    ja_zero(p->host_va + off, sz);
    return p->phys_base + off;
}

static void ja_pool_free(ja_dma_pool_t *p) {
    if (p->host_va) { MmFreeContiguousMemory(p->host_va); p->host_va = 0; }
}

static void ja_x86_ret(janus_x86_cpu_t *c, uint32_t rv, uint32_t nargs) {
    uint32_t ra = x86_pop32(c);
    c->r[X86_ESP] += nargs * 4u;
    c->r[X86_EAX] = rv;
    c->eip = ra;
}

static uint32_t ja_x86_arg(janus_x86_cpu_t *c, uint32_t i) {
    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + i * 4u);
}
'''


@dataclass
class DualIsaSysAudit:
    path: str
    target_arch: str  # "x86_64" or "arm64"
    size_bytes: int
    sha256: str
    machine: int
    pe32_plus: bool
    subsystem: int
    checksum_valid: bool
    nx_compat: bool
    dynamic_base: bool
    has_reloc: bool
    rwx_sections: List[str] = field(default_factory=list)
    import_dlls: List[str] = field(default_factory=list)
    ntoskrnl_imports: List[str] = field(default_factory=list)
    forbidden_imports: List[str] = field(default_factory=list)
    marker_found: bool = False
    valid: bool = False
    errors: List[str] = field(default_factory=list)


def audit_dual_isa_sys(
    sys_path: str | Path,
    target_arch: str,
    expected_marker: bytes,
    allowed_exports: Sequence[str] = DUAL_ISA_NTOS_EXPORTS,
) -> DualIsaSysAudit:
    """Programmatically audit a freestanding dual-ISA PE32+ Windows .sys driver."""
    p = Path(sys_path)
    raw = p.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    exp_mach = IMAGE_FILE_MACHINE_AMD64 if target_arch == "x86_64" else IMAGE_FILE_MACHINE_ARM64
    subsys = int(pe.OPTIONAL_HEADER.Subsystem)

    rwx = [
        s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) and (s.Characteristics & IMAGE_SCN_MEM_WRITE)
    ]

    import_dlls: List[str] = []
    ntos_imps: List[str] = []
    forbidden: List[str] = []
    allowed_set = set(allowed_exports)
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            dll = e.dll.decode("latin-1")
            import_dlls.append(dll)
            for im in e.imports:
                nm = im.name.decode("latin-1") if im.name else f"#{im.ordinal}"
                if dll.lower() == "ntoskrnl.exe":
                    ntos_imps.append(nm)
                    if nm not in allowed_set:
                        forbidden.append(f"{dll}!{nm}")
                else:
                    forbidden.append(f"{dll}!{nm}")

    has_reloc = any(s.Name.startswith(b".reloc") for s in pe.sections)
    csum_ok = bool(pe.verify_checksum())
    nx = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100)
    dyn = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
    errors: List[str] = []
    if pe.FILE_HEADER.Machine != exp_mach:
        errors.append(f"bad machine 0x{pe.FILE_HEADER.Machine:x}")
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        errors.append("not PE32+")
    if subsys != 1:
        errors.append(f"Subsystem {subsys} != IMAGE_SUBSYSTEM_NATIVE (1)")
    if not csum_ok:
        errors.append("bad checksum")
    if not nx:
        errors.append("missing NX_COMPAT")
    if not dyn:
        errors.append("missing DYNAMIC_BASE")
    if not has_reloc:
        errors.append("missing .reloc")
    if rwx:
        errors.append(f"RWX sections: {rwx}")
    if forbidden:
        errors.append(f"forbidden/non-allowlisted imports: {forbidden}")
    if not ntos_imps:
        errors.append("zero ntoskrnl.exe imports resolved")
    if expected_marker not in raw:
        errors.append("missing sentinel marker")

    return DualIsaSysAudit(
        path=str(p),
        target_arch=target_arch,
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        machine=pe.FILE_HEADER.Machine,
        pe32_plus=(pe.OPTIONAL_HEADER.Magic == 0x20B),
        subsystem=subsys,
        checksum_valid=csum_ok,
        nx_compat=nx,
        dynamic_base=dyn,
        has_reloc=has_reloc,
        rwx_sections=rwx,
        import_dlls=import_dlls,
        ntoskrnl_imports=sorted(ntos_imps),
        forbidden_imports=forbidden,
        marker_found=(expected_marker in raw),
        valid=(len(errors) == 0),
        errors=errors,
    )


def compile_dual_isa_sys(
    c_source: str,
    out_dir: str | Path,
    stem: str,
    target_arch: str,
    expected_marker: bytes,
    opt_level: str = "-O2",
    allowed_exports: Sequence[str] = DUAL_ISA_NTOS_EXPORTS,
) -> DualIsaSysAudit:
    """Compile freestanding C + VXDWRAP64.ASM (x64) into a verified PE32+ Windows .sys."""
    if target_arch not in ("x86_64", "arm64"):
        raise ValueError(f"Unsupported target_arch: {target_arch}")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    c_path = od / f"{stem}.c"
    c_obj = od / f"{stem}.obj"
    def_path = od / f"ntoskrnl_{stem}.def"
    lib_path = od / f"ntoskrnl_{stem}.lib"
    sys_path = od / f"{stem}.sys"
    c_path.write_text(c_source)

    triple = "x86_64-pc-windows-msvc" if target_arch == "x86_64" else "aarch64-pc-windows-msvc"
    lld_mach = "x64" if target_arch == "x86_64" else "arm64"

    p1 = subprocess.run(
        [
            "clang", "-x", "c", "-target", triple,
            opt_level, "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-mno-stack-arg-probe",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(c_obj),
        ],
        capture_output=True, text=True,
    )
    if p1.returncode != 0:
        raise RuntimeError(f"clang ({triple}) failed for {stem}:\n{p1.stderr}")

    objs = [str(c_obj)]
    if target_arch == "x86_64":
        asm_obj = od / f"vxdwrap64_{stem}.obj"
        p_asm = subprocess.run(["nasm", "-f", "win64", "-o", str(asm_obj), str(VXDWRAP64_ASM)], capture_output=True, text=True)
        if p_asm.returncode != 0:
            raise RuntimeError(f"nasm failed:\n{p_asm.stderr}")
        objs.append(str(asm_obj))

    def_path.write_text("LIBRARY ntoskrnl.exe\nEXPORTS\n" + "".join(f"    {s}\n" for s in allowed_exports))
    p_lib = subprocess.run(
        ["lld-link", f"/machine:{lld_mach}", f"/def:{def_path}", f"/out:{lib_path}"],
        capture_output=True, text=True,
    )
    if p_lib.returncode != 0:
        raise RuntimeError(f"lld-link implib ({lld_mach}) failed:\n{p_lib.stderr}")

    p_ld = subprocess.run(
        [
            "lld-link", "/subsystem:native", "/driver", "/nodefaultlib",
            "/dynamicbase", "/nxcompat", "/timestamp:0", "/brepro",
            "/entry:DriverEntry", f"/out:{sys_path}",
            *objs, str(lib_path),
        ],
        capture_output=True, text=True,
    )
    if p_ld.returncode != 0:
        raise RuntimeError(f"lld-link .sys ({lld_mach}) failed:\n{p_ld.stderr}")

    _patch_pe_headers_and_checksum(sys_path, "nt10_hvci")
    return audit_dual_isa_sys(sys_path, target_arch=target_arch, expected_marker=expected_marker, allowed_exports=allowed_exports)
