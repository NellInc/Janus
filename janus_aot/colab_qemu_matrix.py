"""Multi-class, Multi-ISA Real QEMU Ring-0 Verification Suite on Google Colab.

Boots up to SEVENTEEN unmodified compiled JANUS-AOT PE32+ `.sys` kernel drivers
inside REAL `qemu-system-x86_64` AND REAL `qemu-system-aarch64` on a single
isolated ephemeral Google Colab VM (zero Modal usage, auto-stops on exit),
spanning four Windows kernel driver frameworks (`NDIS.SYS`, `SCSIPORT.SYS`,
`VIDEOPRT.SYS`, `STORPORT.SYS`), four device classes (NIC, IDE, SCSI, VGA),
and seven source-to-target ISA crossings (`x86_32 -> x86_64`, `x86_32 -> ARM64`,
`x86_64 -> ARM64`, `ia64 -> x86_64`, `ia64 -> ARM64`, `arm64 -> x86_64`,
`arm32 -> ARM64`):

  1. `ne2000_x64`:          NE2000 XP (`x86_32 -> x86_64`, `ne2k_isa`)
  2. `ne2000_ia64_x64`:     NE2000 IA-64 (`ia64 -> x86_64`, `ne2k_isa`)
  3. `ne2000_arm64_x64`:    NE2000 ARM64 (`arm64 -> x86_64`, `ne2k_isa`)
  4. `rtl8139_x64`:         RTL8139 (`x86_32 -> x86_64`, `rtl8139` PCI DMA)
  5. `rtl8139_arm64`:       RTL8139 (`x86_32 -> ARM64`, `rtl8139` PCIe MMIO+DMA)
  6. `rtl8029_x64`:         RTL8029 (`x86_32 -> x86_64`, `ne2k_pci` PCI I/O)
  7. `rtl8029_arm64`:       RTL8029 (`x86_32 -> ARM64`, `ne2k_pci` PCIe PIO)
  8. `rtl8029_arm32_arm64`: RTL8029 ARM32 (`arm32 -> ARM64`, `ne2k_pci` PCIe PIO)
  9. `atapi_x64`:           ATAPI (`x86_32 -> x86_64`, PIIX3 IDE)
 10. `amsint_x64`:          AMSINT (`x86_32 -> x86_64`, `am53c974` PCI SCSI DMA)
 11. `amsint_arm64`:        AMSINT (`x86_32 -> ARM64`, `am53c974` PCIe PIO+DMA)
 12. `vioscsi_x64`:         VIOSCSI (`x86_32 -> x86_64`, `virtio-scsi-pci` StorPort)
 13. `vioscsi_arm64`:       VIOSCSI (`x86_32 -> ARM64`, `virtio-scsi-pci` StorPort)
 14. `vga_x64`:             VGA (`x86_32 -> x86_64`, `-vga std` VideoPort)
 15. `vga_arm64`:           VGA (`x86_32 -> ARM64`, `-device VGA` VideoPort)
 16. `vgapnp64_arm64`:      VGAPNP64 (`x86_64 -> ARM64`, `-device VGA` VideoPort)
 17. `vgaia64_arm64`:       VGAIA64 (`ia64 -> ARM64`, `-device VGA` VideoPort)

Each driver runs N=2 positive boots plus 1 negative control (device absent)
under live CPU hardware MMU W^X page tables (x86-64 `CR0.WP=1`/`EFER.NXE=1`
+ `#PF` proofs; ARM64 `TTBR0_EL1` `AP[2]=1`/`PXN=1` + EL1 Data/Instruction
Abort proofs, `driver_pf=0`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, Optional
import zlib


REMOTE_MATRIX_SCRIPT = r'''
import base64, hashlib, json, os, shutil, struct, subprocess, sys, zlib
from pathlib import Path

MANIFEST = json.loads(zlib.decompress(base64.b64decode("__MATRIX_MANIFEST_B64__")).decode("utf-8"))

work = Path("/tmp/janus_aot_matrix")
if work.exists():
    shutil.rmtree(work)
work.mkdir(parents=True)

def save_verified(key: str):
    item = MANIFEST.get(key)
    if not item or not item.get("b64"):
        return None, ""
    raw = zlib.decompress(base64.b64decode(item["b64"]))
    expected_sha = item["sha"]
    assert hashlib.sha256(raw).hexdigest() == expected_sha, f"SHA mismatch for {key}"
    out_p = work / f"{key}.sys"
    out_p.write_bytes(raw)
    return out_p, expected_sha

print("[matrix] [setup 1/2] Installing qemu-system-x86, qemu-system-arm, ovmf, qemu-efi-aarch64, clang, lld...", flush=True)
env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
subprocess.run(["apt-get", "update", "-qq"], check=True, env=env, stdout=subprocess.DEVNULL)
subprocess.run(
    ["apt-get", "install", "-y", "-qq",
     "qemu-system-x86", "qemu-system-arm", "ovmf", "qemu-efi-aarch64", "clang", "lld"],
    check=True, env=env, stdout=subprocess.DEVNULL,
)

# Locate OVMF (x64) and AAVMF (arm64)
ovmf_code = ovmf_vars = None
for c, v in [("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
             ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd")]:
    if Path(c).exists() and Path(v).exists():
        ovmf_code, ovmf_vars = c, v
        break
assert ovmf_code, "OVMF not found"
ovmf_vars_rw = work / "OVMF_VARS.fd"
shutil.copyfile(ovmf_vars, ovmf_vars_rw)

aavmf_code = None
for c in ["/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "/usr/share/AAVMF/AAVMF_CODE.fd"]:
    if Path(c).exists():
        aavmf_code = c
        break
assert aavmf_code, "AAVMF QEMU_EFI.fd not found"

# Unified portable UEFI PE32+ ring-0 carrier (compiles for BOTH x86_64 AND aarch64!)
print("[matrix] [setup 2/2] Compiling BOOTX64.EFI and BOOTAA64.EFI PE32+ ring-0 carriers...", flush=True)
loader_c = r"""
#include <stdint.h>
#include <stddef.h>

typedef uint64_t EFI_STATUS;
typedef void    *EFI_HANDLE;
typedef uint64_t EFI_PHYSICAL_ADDRESS;

typedef struct { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; } EFI_GUID;
typedef struct { uint64_t Signature; uint32_t Revision; uint32_t HeaderSize; uint32_t CRC32; uint32_t Reserved; } EFI_TABLE_HEADER;

typedef struct _EFI_RUNTIME_SERVICES {
    EFI_TABLE_HEADER Hdr;
    void *GetTime; void *SetTime; void *GetWakeupTime; void *SetWakeupTime;
    void *SetVirtualAddressMap; void *ConvertPointer;
    void *GetVariable; void *GetNextVariableName; void *SetVariable;
    void *GetNextHighMonotonicCount;
    void (*ResetSystem)(int ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData);
} EFI_RUNTIME_SERVICES;

typedef struct _EFI_BOOT_SERVICES EFI_BOOT_SERVICES;
typedef struct _EFI_SYSTEM_TABLE {
    EFI_TABLE_HEADER Hdr;
    uint16_t *FirmwareVendor; uint32_t FirmwareRevision;
    EFI_HANDLE ConsoleInHandle; void *ConIn;
    EFI_HANDLE ConsoleOutHandle; void *ConOut;
    EFI_HANDLE StandardErrorHandle; void *StdErr;
    EFI_RUNTIME_SERVICES *RuntimeServices;
    EFI_BOOT_SERVICES *BootServices;
} EFI_SYSTEM_TABLE;

typedef EFI_STATUS (*EFI_ALLOCATE_PAGES)(int Type, int MemoryType, uint64_t Pages, EFI_PHYSICAL_ADDRESS *Memory);
typedef EFI_STATUS (*EFI_FREE_PAGES)(EFI_PHYSICAL_ADDRESS Memory, uint64_t Pages);
typedef EFI_STATUS (*EFI_HANDLE_PROTOCOL)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);

struct _EFI_BOOT_SERVICES {
    EFI_TABLE_HEADER Hdr;
    void *RaiseTPL; void *RestoreTPL;
    EFI_ALLOCATE_PAGES AllocatePages;
    EFI_FREE_PAGES FreePages;
    void *GetMemoryMap; void *AllocatePool; void *FreePool;
    void *CreateEvent; void *SetTimer; void *WaitForEvent; void *SignalEvent; void *CloseEvent; void *CheckEvent;
    void *InstallProtocolInterface; void *ReinstallProtocolInterface; void *UninstallProtocolInterface;
    EFI_HANDLE_PROTOCOL HandleProtocol;
};

typedef struct {
    uint32_t Revision; EFI_HANDLE ParentHandle; EFI_SYSTEM_TABLE *SystemTable; EFI_HANDLE DeviceHandle;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;
typedef EFI_STATUS (*EFI_FILE_OPEN)(EFI_FILE_PROTOCOL *This, EFI_FILE_PROTOCOL **NewHandle,
                                    uint16_t *FileName, uint64_t OpenMode, uint64_t Attributes);
typedef EFI_STATUS (*EFI_FILE_CLOSE)(EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (*EFI_FILE_READ)(EFI_FILE_PROTOCOL *This, uint64_t *BufferSize, void *Buffer);
struct _EFI_FILE_PROTOCOL {
    uint64_t Revision; EFI_FILE_OPEN Open; EFI_FILE_CLOSE Close; void *Delete; EFI_FILE_READ Read;
};

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
typedef EFI_STATUS (*EFI_OPEN_VOLUME)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, EFI_FILE_PROTOCOL **Root);
struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL { uint64_t Revision; EFI_OPEN_VOLUME OpenVolume; };

static EFI_BOOT_SERVICES *g_bs = 0;
static EFI_RUNTIME_SERVICES *g_rt = 0;

static void dbg_putc(char ch) {
#if defined(__aarch64__) || defined(_M_ARM64)
    *(volatile uint32_t *)(uintptr_t)0x09000000ull = (uint32_t)(uint8_t)ch;
#else
    __asm__ volatile("outb %0, %1" : : "a"((uint8_t)ch), "Nd"((uint16_t)0xE9));
#endif
}
static void dbg_puts(const char *s) { while (*s) dbg_putc(*s++); }
static void dbg_hex64(uint64_t v) {
    static const char hx[16] = "0123456789ABCDEF";
    dbg_puts("0x");
    for (int i = 15; i >= 0; --i) dbg_putc(hx[(v >> (i * 4)) & 0xF]);
}

void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *a = (uint8_t *)d; const uint8_t *b = (const uint8_t *)s;
    while (n--) *a++ = *b++; return d;
}
void *memset(void *d, int v, size_t n) {
    uint8_t *a = (uint8_t *)d; while (n--) *a++ = (uint8_t)v; return d;
}
static int streq(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; } return (*a == 0 && *b == 0);
}

static uint8_t *g_dma_arena = 0;
static uint64_t g_dma_arena_off = 0;
static uint64_t g_dma_arena_sz = 0;

static void *nt_MmAllocateContiguousMemory(size_t n, int64_t max_phys) {
    uint64_t aligned_n = (n + 4095u) & ~4095ull;
    if (g_dma_arena && g_dma_arena_off + aligned_n <= g_dma_arena_sz) {
        uint8_t *p = g_dma_arena + g_dma_arena_off;
        g_dma_arena_off += aligned_n;
        return (void *)p;
    }
    uint64_t pages = (n + 4095u) / 4096u;
    EFI_PHYSICAL_ADDRESS addr = (uint64_t)max_phys;
    if (g_bs->AllocatePages(1 /* AllocateMaxAddress */, 2 /* EfiLoaderData */, pages, &addr) != 0) return (void *)0;
    return (void *)(uintptr_t)addr;
}
static void nt_MmFreeContiguousMemory(void *p) { (void)p; }
static int64_t nt_MmGetPhysicalAddress(void *p) { return (int64_t)(uintptr_t)p; }
static void *nt_MmMapIoSpace(int64_t phys, size_t n, int cache) { (void)n; (void)cache; return (void *)(uintptr_t)phys; }
static int nt_DbgPrint(const char *fmt, ...) { (void)fmt; return 0; }

static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

static void poweroff(uint8_t code) {
#if defined(__aarch64__) || defined(_M_ARM64)
    (void)code;
    if (g_rt && g_rt->ResetSystem) g_rt->ResetSystem(2 /* EfiResetShutdown */, 0, 0, (void *)0);
    for (;;) __asm__ volatile("wfi");
#else
    __asm__ volatile("outb %0, %1" : : "a"(code), "Nd"((uint16_t)0xF4));
    __asm__ volatile("outw %0, %1" : : "a"((uint16_t)0x2000), "Nd"((uint16_t)0x604));
    for (;;) __asm__ volatile("hlt");
#endif
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    g_bs = SystemTable->BootServices;
    g_rt = SystemTable->RuntimeServices;
    dbg_puts("[UEFI-CARRIER] Loading \\JANUS.SYS\r\n");

    EFI_GUID g_li = { 0x5B1B31A1, 0x9562, 0x11D2, { 0x8E,0x3F,0x00,0xA0,0xC9,0x69,0x72,0x3B } };
    EFI_GUID g_fs = { 0x964E5B22, 0x6459, 0x11D2, { 0x8E,0x39,0x00,0xA0,0xC9,0x69,0x72,0x3B } };

    EFI_LOADED_IMAGE_PROTOCOL *li = 0;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = 0;
    EFI_FILE_PROTOCOL *root = 0, *file = 0;
    if (g_bs->HandleProtocol(ImageHandle, &g_li, (void **)&li) != 0) poweroff(1);
    if (g_bs->HandleProtocol(li->DeviceHandle, &g_fs, (void **)&fs) != 0) poweroff(2);
    if (fs->OpenVolume(fs, &root) != 0) poweroff(3);

    uint16_t fname[] = { 'J','A','N','U','S','.','S','Y','S', 0 };
    if (root->Open(root, &file, fname, 1, 0) != 0) poweroff(4);

    EFI_PHYSICAL_ADDRESS raw_addr = 0;
    uint64_t raw_pages = 1024; /* 4 MB */
    if (g_bs->AllocatePages(0, 2, raw_pages, &raw_addr) != 0) poweroff(5);
    uint8_t *raw = (uint8_t *)(uintptr_t)raw_addr;
    uint64_t rsz = raw_pages * 4096u;
    if (file->Read(file, &rsz, raw) != 0) poweroff(6);
    file->Close(file);

    uint32_t lfanew    = rd32(raw + 0x3C);
    uint16_t nsec      = rd16(raw + lfanew + 6);
    uint16_t optsz     = rd16(raw + lfanew + 20);
    uint8_t *opt       = raw + lfanew + 24;
    uint32_t entry_rva = rd32(opt + 16);
    uint64_t pref_base = rd64(opt + 24);
    uint32_t img_size  = rd32(opt + 56);
    uint32_t hdr_size  = rd32(opt + 60);
    uint32_t imp_rva   = rd32(opt + 112 + 8);
    uint32_t rel_rva   = rd32(opt + 112 + 40);
    uint32_t rel_size  = rd32(opt + 112 + 44);

    EFI_PHYSICAL_ADDRESS img_addr = 0;
    uint64_t img_pages = (img_size + 4095u) / 4096u;
    if (g_bs->AllocatePages(0, 1 /* EfiLoaderCode */, img_pages, &img_addr) != 0) poweroff(7);
    uint8_t *img = (uint8_t *)(uintptr_t)img_addr;
    memset(img, 0, img_pages * 4096u);
    memcpy(img, raw, hdr_size);

    uint8_t *sec = opt + optsz;
    for (uint16_t i = 0; i < nsec; ++i) {
        uint32_t va = rd32(sec + i * 40 + 12);
        uint32_t rs = rd32(sec + i * 40 + 16);
        uint32_t rp = rd32(sec + i * 40 + 20);
        if (rs && rp + rs <= rsz) memcpy(img + va, raw + rp, rs);
    }

    int64_t delta = (int64_t)((uint64_t)img_addr - pref_base);
    if (rel_rva && rel_size && delta != 0) {
        uint32_t pos = 0;
        while (pos + 8 <= rel_size) {
            uint32_t page_rva = rd32(img + rel_rva + pos);
            uint32_t blk_sz   = rd32(img + rel_rva + pos + 4);
            if (blk_sz < 8) break;
            uint32_t cnt = (blk_sz - 8) / 2;
            for (uint32_t k = 0; k < cnt; ++k) {
                uint16_t ent = rd16(img + rel_rva + pos + 8 + k * 2);
                if ((ent >> 12) == 10) {
                    uint64_t *slot = (uint64_t *)(img + page_rva + (ent & 0x0FFFu));
                    *slot = (uint64_t)((int64_t)*slot + delta);
                }
            }
            pos += blk_sz;
        }
    }

    if (imp_rva) {
        uint8_t *desc = img + imp_rva;
        while (rd32(desc + 12) != 0) {
            uint32_t oft = rd32(desc + 0), ft = rd32(desc + 16);
            uint64_t *ilt = (uint64_t *)(img + (oft ? oft : ft));
            uint64_t *iat = (uint64_t *)(img + ft);
            for (uint32_t k = 0; ilt[k] != 0; ++k) {
                const char *nm = (const char *)(img + (uint32_t)ilt[k] + 2);
                if (streq(nm, "MmAllocateContiguousMemory")) iat[k] = (uint64_t)(uintptr_t)nt_MmAllocateContiguousMemory;
                else if (streq(nm, "MmFreeContiguousMemory")) iat[k] = (uint64_t)(uintptr_t)nt_MmFreeContiguousMemory;
                else if (streq(nm, "MmGetPhysicalAddress")) iat[k] = (uint64_t)(uintptr_t)nt_MmGetPhysicalAddress;
                else if (streq(nm, "MmMapIoSpace")) iat[k] = (uint64_t)(uintptr_t)nt_MmMapIoSpace;
                else if (streq(nm, "DbgPrint")) iat[k] = (uint64_t)(uintptr_t)nt_DbgPrint;
                else { dbg_puts("[UEFI-CARRIER] UNRESOLVED: "); dbg_puts(nm); dbg_puts("\r\n"); poweroff(8); }
            }
            desc += 20;
        }
    }

    /* Pre-allocate 2 MB <2 GB contiguous DMA arena BEFORE locking MMU/VBAR so
     * DriverEntry never re-enters EDK2 Boot Services (whose RestoreTPL unmasks IRQs). */
    EFI_PHYSICAL_ADDRESS arena_pa = 0x7FFFFFFFull;
    if (g_bs->AllocatePages(1 /* AllocateMaxAddress */, 2 /* EfiLoaderData */, 512, &arena_pa) == 0) {
        g_dma_arena = (uint8_t *)(uintptr_t)arena_pa;
        g_dma_arena_off = 0;
        g_dma_arena_sz = 512ull * 4096ull;
        memset(g_dma_arena, 0, g_dma_arena_sz);
    }

#if defined(__aarch64__) || defined(_M_ARM64)
    /* Hardware ARM64 EL1 Stage-1 MMU W^X Enforcement (TTBR0_EL1 4 KB PTE split
     * + AP[2] RO + PXN + live EL1 Sync Data Abort EC=0x25 & Instruction Abort
     * EC=0x21 vector proofs before DriverEntry!) */
    uint64_t rx_pages = 0, ronx_pages = 0, rwnx_pages = 0, first_text_va = 0;
    uint64_t ttbr0 = 0, tcr = 0;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(ttbr0));
    __asm__ volatile("mrs %0, tcr_el1"   : "=r"(tcr));
    uint64_t t0sz = tcr & 0x3Full;
    int start_lvl = (t0sz >= 34u) ? 2 : ((t0sz >= 25u) ? 1 : 0);
    uint64_t *root_tbl = (uint64_t *)(uintptr_t)(ttbr0 & 0x0000FFFFFFFFF000ull);
    dbg_puts("[UEFI-WX-MMU-ARM64] ttbr0="); dbg_hex64(ttbr0);
    dbg_puts(" tcr="); dbg_hex64(tcr);
    dbg_puts(" lvl="); dbg_hex64((uint64_t)start_lvl); dbg_puts("\r\n");

    #define A64_SET_PAGE(VADDR, IS_EXEC, IS_WRITE) do { \
        uint64_t _va = (uint64_t)(VADDR) & ~0xFFFull; \
        uint64_t *_tbl = root_tbl; \
        for (int _lvl = start_lvl; _lvl < 3; ++_lvl) { \
            uint64_t _shift = (uint64_t)(39 - _lvl * 9); \
            uint64_t _idx = (_va >> _shift) & 0x1FFu; \
            uint64_t _d = _tbl[_idx]; \
            if ((_d & 3ull) == 1ull) { \
                /* Split L1 (1 GB) or L2 (2 MB) block descriptor into 512 child entries */ \
                EFI_PHYSICAL_ADDRESS _npa = 0; \
                if (g_bs->AllocatePages(0, 2, 1, &_npa) != 0) poweroff(11); \
                uint64_t *_child = (uint64_t *)(uintptr_t)_npa; \
                uint64_t _step = 1ull << (_shift - 9u); \
                uint64_t _bmask = ~((1ull << _shift) - 1ull) & 0x0000FFFFFFFFFFFFull; \
                uint64_t _base = _d & _bmask; \
                uint64_t _low  = _d & 0xFFCull; \
                uint64_t _hi   = (_d & 0xFFF0000000000000ull) & ~(1ull << 52); /* clear Contiguous */ \
                uint64_t _leaf_type = (_lvl == 2) ? 3ull : 1ull; \
                for (uint64_t _k = 0; _k < 512; ++_k) { \
                    _child[_k] = (_base + _k * _step) | _low | _hi | _leaf_type; \
                } \
                __asm__ volatile("dsb ishst" ::: "memory"); \
                _tbl[_idx] = _npa | 3ull; \
                _tbl = _child; \
            } else if ((_d & 3ull) == 3ull) { \
                /* Clear hierarchical APTable/PXNTable/UXNTable bits so L3 controls perms */ \
                _tbl[_idx] = _d & ~(0xF8ull << 56); \
                _tbl = (uint64_t *)(uintptr_t)(_d & 0x0000FFFFFFFFF000ull); \
            } else { \
                poweroff(12); \
            } \
        } \
        uint64_t _i3 = (_va >> 12) & 0x1FFu; \
        uint64_t _pte = _tbl[_i3]; \
        /* Clear AP[2:1] (bits 7:6), Contiguous (bit 52), PXN (bit 53), UXN (bit 54) */ \
        _pte &= ~((3ull << 6) | (1ull << 52) | (1ull << 53) | (1ull << 54)); \
        _pte |= (1ull << 10) | (1ull << 54) | 3ull; /* AF=1, UXN=1, Valid Page */ \
        if (IS_EXEC) { \
            _pte |= (2ull << 6); /* AP[2:1]=10 (EL1 RO), PXN=0 -> RX */ \
        } else if (IS_WRITE) { \
            _pte |= (1ull << 53); /* AP[2:1]=00 (EL1 RW), PXN=1 -> RW+PXN */ \
        } else { \
            _pte |= (2ull << 6) | (1ull << 53); /* AP[2:1]=10 (EL1 RO), PXN=1 -> RO+PXN */ \
        } \
        _tbl[_i3] = _pte; \
    } while (0)

    for (uint64_t p = 0; p < img_pages; ++p) {
        uint32_t rva = (uint32_t)(p * 4096u);
        uint32_t is_exec = 0, is_write = 0;
        for (uint16_t i = 0; i < nsec; ++i) {
            uint32_t sva = rd32(sec + i * 40 + 12), svs = rd32(sec + i * 40 + 8);
            uint32_t srs = rd32(sec + i * 40 + 16), sch = rd32(sec + i * 40 + 36);
            uint32_t slen = ((svs > srs ? svs : srs) + 4095u) & ~4095u;
            if (rva >= sva && rva < sva + slen) {
                if (sch & 0x20000000u) is_exec = 1;
                if (sch & 0x80000000u) is_write = 1;
            }
        }
        if (is_exec && is_write) { dbg_puts("[UEFI-WX-MMU] RWX REJECTED\r\n"); poweroff(9); }
        A64_SET_PAGE(img_addr + rva, is_exec, is_write);
        if (is_exec) { if (!first_text_va) first_text_va = img_addr + rva; rx_pages++; }
        else if (is_write) rwnx_pages++;
        else ronx_pages++;
    }
    EFI_PHYSICAL_ADDRESS nx_probe_pa = 0;
    if (g_bs->AllocatePages(0, 2, 1, &nx_probe_pa) != 0) poweroff(13);
    *(volatile uint32_t *)(uintptr_t)nx_probe_pa = 0xD65F03C0u; /* ARM64 ret */
    A64_SET_PAGE(nx_probe_pa, 0, 1); /* RW + PXN */
    #undef A64_SET_PAGE

    __asm__ volatile("dsb ishst\n tlbi vmalle1\n dsb ish\n ic iallu\n dsb ish\n isb" ::: "memory");

    extern char wx_a64_vectors[];
    extern int wx_probe_write(uint64_t addr);
    extern int wx_probe_exec(uint64_t addr);
    extern volatile uint64_t g_pf_count, g_pf_last_err, g_pf_last_cr2;

    uint64_t orig_vbar = 0, orig_daif = 0;
    __asm__ volatile("mrs %0, daif" : "=r"(orig_daif));
    __asm__ volatile("msr daifset, #3\n isb" ::: "memory");
    __asm__ volatile("mrs %0, vbar_el1" : "=r"(orig_vbar));
    __asm__ volatile("msr vbar_el1, %0\n isb" : : "r"((uint64_t)(uintptr_t)wx_a64_vectors) : "memory");

    int w_pf = wx_probe_write(first_text_va);
    uint64_t w_esr = g_pf_last_err, w_far = g_pf_last_cr2;
    uint64_t w_ec = (w_esr >> 26) & 0x3Fu;
    int x_pf = wx_probe_exec(nx_probe_pa);
    uint64_t x_esr = g_pf_last_err, x_far = g_pf_last_cr2;
    uint64_t x_ec = (x_esr >> 26) & 0x3Fu;
    uint64_t pf_before = g_pf_count;

    dbg_puts("[UEFI-WX-MMU-ARM64] rx="); dbg_hex64(rx_pages);
    dbg_puts(" ronx="); dbg_hex64(ronx_pages);
    dbg_puts(" rwnx="); dbg_hex64(rwnx_pages);
    dbg_puts(" w_pf="); dbg_hex64((uint64_t)w_pf);
    dbg_puts(" w_ec="); dbg_hex64(w_ec);
    dbg_puts(" x_pf="); dbg_hex64((uint64_t)x_pf);
    dbg_puts(" x_ec="); dbg_hex64(x_ec);
    dbg_puts("\r\n");

    if (w_pf != 1 || w_ec != 0x25u || w_far != first_text_va ||
        x_pf != 1 || x_ec != 0x21u || x_far != nx_probe_pa) {
        dbg_puts("[UEFI-WX-MMU-ARM64] SELF-TEST FAILED\r\n"); poweroff(14);
    }

    dbg_puts("[UEFI-CARRIER] PE32+ mapped at base="); dbg_hex64(img_addr);
    dbg_puts(" entry="); dbg_hex64(img_addr + entry_rva); dbg_puts("\r\n");

    typedef int32_t (*de_fn)(void *, void *);
    int32_t rc = ((de_fn)(uintptr_t)(img_addr + entry_rva))((void *)0, (void *)0);
    uint64_t driver_pf = g_pf_count - pf_before;
    __asm__ volatile("msr vbar_el1, %0\n msr daif, %1\n isb" : : "r"(orig_vbar), "r"(orig_daif) : "memory");
    dbg_puts("[UEFI-WX-MMU-ARM64] driver_pf="); dbg_hex64(driver_pf); dbg_puts("\r\n");
    dbg_puts("[UEFI-CARRIER] DriverEntry rc="); dbg_hex64((uint64_t)(uint32_t)rc); dbg_puts("\r\n");
    poweroff(driver_pf == 0 ? 0x10 : 0x15);
#else
    /* Hardware x86-64 Ring-0 W^X MMU Enforcement (4-level CR3 PTE split + CR0.WP
     * + EFER.NXE + live #PF IDT self-test proof before DriverEntry!) */
    uint64_t rx_pages = 0, ronx_pages = 0, rwnx_pages = 0, first_text_va = 0;
    uint64_t cr0, cr3;
    uint32_t efer_lo, efer_hi;
    __asm__ volatile("rdmsr" : "=a"(efer_lo), "=d"(efer_hi) : "c"(0xC0000080u));
    efer_lo |= (1u << 11);
    __asm__ volatile("wrmsr" : : "c"(0xC0000080u), "a"(efer_lo), "d"(efer_hi));
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    __asm__ volatile("mov %0, %%cr0" : : "r"(cr0 & ~(1ull << 16)) : "memory");
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));
    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & ~0xFFFull);

    #define WX_SET_PAGE(VADDR, FLAGS) do { \
        uint64_t _va = (uint64_t)(VADDR) & ~0xFFFull; \
        uint64_t _i4 = (_va >> 39) & 0x1FFu, _i3 = (_va >> 30) & 0x1FFu; \
        uint64_t _i2 = (_va >> 21) & 0x1FFu, _i1 = (_va >> 12) & 0x1FFu; \
        pml4[_i4] = (pml4[_i4] | 0x03ull) & ~(1ull << 63); \
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(pml4[_i4] & 0x000FFFFFFFFFF000ull); \
        if (pdpt[_i3] & 0x80ull) { \
            EFI_PHYSICAL_ADDRESS _npa = 0; \
            if (g_bs->AllocatePages(0, 2, 1, &_npa) != 0) poweroff(11); \
            uint64_t *_npd = (uint64_t *)(uintptr_t)_npa; \
            uint64_t _b1g = pdpt[_i3] & 0x000FFFFFC0000000ull, _at = pdpt[_i3] & 0x1Full; \
            for (uint64_t _k = 0; _k < 512; ++_k) _npd[_k] = (_b1g + (_k << 21)) | _at | 0x83ull; \
            pdpt[_i3] = _npa | 0x03ull; \
        } \
        pdpt[_i3] = (pdpt[_i3] | 0x03ull) & ~(1ull << 63); \
        uint64_t *pd = (uint64_t *)(uintptr_t)(pdpt[_i3] & 0x000FFFFFFFFFF000ull); \
        if (pd[_i2] & 0x80ull) { \
            EFI_PHYSICAL_ADDRESS _npa = 0; \
            if (g_bs->AllocatePages(0, 2, 1, &_npa) != 0) poweroff(12); \
            uint64_t *_npt = (uint64_t *)(uintptr_t)_npa; \
            uint64_t _b2m = pd[_i2] & 0x000FFFFFFFE00000ull, _at = pd[_i2] & 0x1Full; \
            for (uint64_t _k = 0; _k < 512; ++_k) _npt[_k] = (_b2m + (_k << 12)) | _at | 0x03ull; \
            pd[_i2] = _npa | 0x03ull; \
        } \
        pd[_i2] = (pd[_i2] | 0x03ull) & ~(1ull << 63); \
        uint64_t *pt = (uint64_t *)(uintptr_t)(pd[_i2] & 0x000FFFFFFFFFF000ull); \
        pt[_i1] = _va | (uint64_t)(FLAGS); \
    } while (0)

    for (uint64_t p = 0; p < img_pages; ++p) {
        uint32_t rva = (uint32_t)(p * 4096u);
        uint32_t is_exec = 0, is_write = 0;
        for (uint16_t i = 0; i < nsec; ++i) {
            uint32_t sva = rd32(sec + i * 40 + 12), svs = rd32(sec + i * 40 + 8);
            uint32_t srs = rd32(sec + i * 40 + 16), sch = rd32(sec + i * 40 + 36);
            uint32_t slen = ((svs > srs ? svs : srs) + 4095u) & ~4095u;
            if (rva >= sva && rva < sva + slen) {
                if (sch & 0x20000000u) is_exec = 1;
                if (sch & 0x80000000u) is_write = 1;
            }
        }
        if (is_exec && is_write) { dbg_puts("[UEFI-WX-MMU] RWX REJECTED\r\n"); poweroff(9); }
        if (is_exec) { WX_SET_PAGE(img_addr + rva, 0x01ull); if (!first_text_va) first_text_va = img_addr + rva; rx_pages++; }
        else if (is_write) { WX_SET_PAGE(img_addr + rva, 0x03ull | (1ull << 63)); rwnx_pages++; }
        else { WX_SET_PAGE(img_addr + rva, 0x01ull | (1ull << 63)); ronx_pages++; }
    }
    EFI_PHYSICAL_ADDRESS nx_probe_pa = 0;
    if (g_bs->AllocatePages(0, 2, 1, &nx_probe_pa) != 0) poweroff(13);
    *(volatile uint8_t *)(uintptr_t)nx_probe_pa = 0xC3u;
    WX_SET_PAGE(nx_probe_pa, 0x03ull | (1ull << 63));
    #undef WX_SET_PAGE

    __asm__ volatile("mov %0, %%cr0" : : "r"(cr0 | (1ull << 16)) : "memory");
    __asm__ volatile("mov %0, %%cr3" : : "r"(cr3) : "memory");

    extern void wx_pf_isr(void);
    extern int wx_probe_write(uint64_t addr);
    extern int wx_probe_exec(uint64_t addr);
    extern volatile uint64_t g_pf_count, g_pf_last_err, g_pf_last_cr2;

    struct __attribute__((packed)) { uint16_t lim; uint64_t base; } orig_idtr, new_idtr;
    static uint8_t idt_copy[4096] __attribute__((aligned(16)));
    __asm__ volatile("sidt %0" : "=m"(orig_idtr));
    uint64_t clen = (uint64_t)orig_idtr.lim + 1u;
    if (clen > sizeof(idt_copy)) clen = sizeof(idt_copy);
    memcpy(idt_copy, (const void *)(uintptr_t)orig_idtr.base, clen);
    uint16_t cs_sel = 0; __asm__ volatile("mov %%cs, %0" : "=r"(cs_sel));
    uint64_t isr_va = (uint64_t)(uintptr_t)wx_pf_isr;
    uint8_t *g14 = idt_copy + 14 * 16;
    g14[0] = (uint8_t)(isr_va & 0xFFu); g14[1] = (uint8_t)((isr_va >> 8) & 0xFFu);
    g14[2] = (uint8_t)(cs_sel & 0xFFu); g14[3] = (uint8_t)((cs_sel >> 8) & 0xFFu);
    g14[4] = 0u; g14[5] = 0x8Eu;
    g14[6] = (uint8_t)((isr_va >> 16) & 0xFFu); g14[7] = (uint8_t)((isr_va >> 24) & 0xFFu);
    uint32_t hi32 = (uint32_t)(isr_va >> 32); memcpy(g14 + 8, &hi32, 4); memset(g14 + 12, 0, 4);
    new_idtr.lim = (uint16_t)(clen - 1u); new_idtr.base = (uint64_t)(uintptr_t)idt_copy;
    __asm__ volatile("lidt %0" : : "m"(new_idtr) : "memory");

    int w_pf = wx_probe_write(first_text_va);
    uint64_t w_err = g_pf_last_err, w_cr2 = g_pf_last_cr2;
    int x_pf = wx_probe_exec(nx_probe_pa);
    uint64_t x_err = g_pf_last_err, x_cr2 = g_pf_last_cr2;
    uint64_t pf_before = g_pf_count;

    dbg_puts("[UEFI-WX-MMU] rx="); dbg_hex64(rx_pages);
    dbg_puts(" ronx="); dbg_hex64(ronx_pages);
    dbg_puts(" rwnx="); dbg_hex64(rwnx_pages);
    dbg_puts(" w_pf="); dbg_hex64((uint64_t)w_pf);
    dbg_puts(" w_err="); dbg_hex64(w_err);
    dbg_puts(" x_pf="); dbg_hex64((uint64_t)x_pf);
    dbg_puts(" x_err="); dbg_hex64(x_err);
    dbg_puts("\r\n");

    if (w_pf != 1 || (w_err & 0x03u) != 0x03u || w_cr2 != first_text_va ||
        x_pf != 1 || (x_err & 0x11u) != 0x11u || x_cr2 != nx_probe_pa) {
        dbg_puts("[UEFI-WX-MMU] SELF-TEST FAILED\r\n"); poweroff(14);
    }

    dbg_puts("[UEFI-CARRIER] PE32+ mapped at base="); dbg_hex64(img_addr);
    dbg_puts(" entry="); dbg_hex64(img_addr + entry_rva); dbg_puts("\r\n");

    typedef int32_t (*de_fn)(void *, void *);
    int32_t rc = ((de_fn)(uintptr_t)(img_addr + entry_rva))((void *)0, (void *)0);
    uint64_t driver_pf = g_pf_count - pf_before;
    __asm__ volatile("lidt %0" : : "m"(orig_idtr) : "memory");
    dbg_puts("[UEFI-WX-MMU] driver_pf="); dbg_hex64(driver_pf); dbg_puts("\r\n");
    dbg_puts("[UEFI-CARRIER] DriverEntry rc="); dbg_hex64((uint64_t)(uint32_t)rc); dbg_puts("\r\n");
    poweroff(driver_pf == 0 ? 0x10 : 0x15);
#endif
    return 0;
}

#if defined(__aarch64__) || defined(_M_ARM64)
volatile uint64_t g_pf_count = 0;
volatile uint64_t g_pf_last_err = 0;
volatile uint64_t g_pf_last_cr2 = 0;
volatile uint64_t g_pf_recover_rip = 0;
void wx_a64_panic(uint64_t esr, uint64_t far, uint64_t elr) {
    dbg_puts("[UEFI-WX-MMU-ARM64] UNEXPECTED SYNC esr="); dbg_hex64(esr);
    dbg_puts(" far="); dbg_hex64(far);
    dbg_puts(" elr="); dbg_hex64(elr); dbg_puts("\r\n");
    __asm__ volatile("movz w0, #0x0008\n movk w0, #0x8400, lsl #16\n hvc #0" ::: "x0");
    for (;;) __asm__ volatile("wfi");
}
__asm__(
    ".text\n"
    ".balign 2048\n"
    ".globl wx_a64_vectors\n"
    "wx_a64_vectors:\n"
    "    b wx_a64_sync\n"          /* +0x000: Sync EL1t */
    "    .balign 128\n"
    "    eret\n"                   /* +0x080: IRQ EL1t */
    "    .balign 128\n"
    "    eret\n"                   /* +0x100: FIQ EL1t */
    "    .balign 128\n"
    "    b wx_a64_sync\n"          /* +0x180: SError EL1t */
    "    .balign 128\n"
    "    b wx_a64_sync\n"          /* +0x200: Sync EL1h */
    "    .balign 128\n"
    "    eret\n"                   /* +0x280: IRQ EL1h */
    "    .balign 128\n"
    "    eret\n"                   /* +0x300: FIQ EL1h */
    "    .balign 128\n"
    "    b wx_a64_sync\n"          /* +0x380: SError EL1h */
    "    .balign 128\n"
    "wx_a64_sync:\n"
    "    stp x0, x1, [sp, #-16]!\n"
    "    mrs x0, esr_el1\n"
    "    adrp x1, g_pf_last_err\n"
    "    str x0, [x1, :lo12:g_pf_last_err]\n"
    "    mrs x0, far_el1\n"
    "    adrp x1, g_pf_last_cr2\n"
    "    str x0, [x1, :lo12:g_pf_last_cr2]\n"
    "    adrp x1, g_pf_count\n"
    "    ldr x0, [x1, :lo12:g_pf_count]\n"
    "    add x0, x0, #1\n"
    "    str x0, [x1, :lo12:g_pf_count]\n"
    "    adrp x1, g_pf_recover_rip\n"
    "    ldr x0, [x1, :lo12:g_pf_recover_rip]\n"
    "    cbz x0, wx_a64_hang\n"
    "    msr elr_el1, x0\n"
    "    str xzr, [x1, :lo12:g_pf_recover_rip]\n"
    "    ldp x0, x1, [sp], #16\n"
    "    eret\n"
    "wx_a64_hang:\n"
    "    mrs x0, esr_el1\n"
    "    mrs x1, far_el1\n"
    "    mrs x2, elr_el1\n"
    "    bl wx_a64_panic\n"
    "    b wx_a64_hang\n"
    "\n"
    ".globl wx_probe_write\n"
    "wx_probe_write:\n"
    "    adr x1, 1f\n"
    "    adrp x2, g_pf_recover_rip\n"
    "    str x1, [x2, :lo12:g_pf_recover_rip]\n"
    "    strb wzr, [x0]\n"
    "    mov x0, #0\n"
    "    str xzr, [x2, :lo12:g_pf_recover_rip]\n"
    "    ret\n"
    "1:\n"
    "    mov x0, #1\n"
    "    ret\n"
    "\n"
    ".globl wx_probe_exec\n"
    "wx_probe_exec:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    adr x1, 2f\n"
    "    adrp x2, g_pf_recover_rip\n"
    "    str x1, [x2, :lo12:g_pf_recover_rip]\n"
    "    blr x0\n"
    "    mov x0, #0\n"
    "    str xzr, [x2, :lo12:g_pf_recover_rip]\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    "2:\n"
    "    mov x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
);
#else
volatile uint64_t g_pf_count = 0;
volatile uint64_t g_pf_last_err = 0;
volatile uint64_t g_pf_last_cr2 = 0;
volatile uint64_t g_pf_recover_rip = 0;
volatile uint64_t g_pf_recover_rsp = 0;
__asm__(
    ".text\n"
    ".globl wx_pf_isr\n"
    "wx_pf_isr:\n"
    "    pushq %rax\n"
    "    pushq %rdx\n"
    "    movq %cr2, %rax\n"
    "    movq %rax, g_pf_last_cr2(%rip)\n"
    "    movq 16(%rsp), %rax\n"
    "    movq %rax, g_pf_last_err(%rip)\n"
    "    incq g_pf_count(%rip)\n"
    "    movq g_pf_recover_rip(%rip), %rax\n"
    "    testq %rax, %rax\n"
    "    jz 2f\n"
    "    movq %rax, 24(%rsp)\n"
    "    movq g_pf_recover_rsp(%rip), %rdx\n"
    "    movq %rdx, 48(%rsp)\n"
    "    xorq %rax, %rax\n"
    "    movq %rax, g_pf_recover_rip(%rip)\n"
    "    popq %rdx\n"
    "    popq %rax\n"
    "    addq $8, %rsp\n"
    "    iretq\n"
    "2:\n"
    "    movb $0x0E, %al\n"
    "    outb %al, $0xF4\n"
    "    hlt\n"
    "    jmp 2b\n"
    ".globl wx_probe_write\n"
    "wx_probe_write:\n"
    "    leaq 3f(%rip), %rax\n"
    "    movq %rax, g_pf_recover_rip(%rip)\n"
    "    movq %rsp, g_pf_recover_rsp(%rip)\n"
    "    movb $0x90, (%rcx)\n"
    "    xorl %eax, %eax\n"
    "    movq %rax, g_pf_recover_rip(%rip)\n"
    "    ret\n"
    "3:\n"
    "    movl $1, %eax\n"
    "    ret\n"
    ".globl wx_probe_exec\n"
    "wx_probe_exec:\n"
    "    leaq 4f(%rip), %rax\n"
    "    movq %rax, g_pf_recover_rip(%rip)\n"
    "    movq %rsp, g_pf_recover_rsp(%rip)\n"
    "    callq *%rcx\n"
    "    xorl %eax, %eax\n"
    "    movq %rax, g_pf_recover_rip(%rip)\n"
    "    ret\n"
    "4:\n"
    "    movl $1, %eax\n"
    "    ret\n"
);
#endif
"""
(work / "loader.c").write_text(loader_c)

for triple, efi_name, extra in [
    ("x86_64-pc-windows-msvc", "BOOTX64.EFI", ["-mno-red-zone"]),
    ("aarch64-pc-windows-msvc", "BOOTAA64.EFI", []),
]:
    obj = work / f"{efi_name}.obj"
    efi = work / efi_name
    subprocess.run(
        ["clang", "-target", triple, "-O2", "-ffreestanding", "-fno-stack-protector",
         "-fno-builtin", "-mno-stack-arg-probe", *extra, "-c", str(work / "loader.c"), "-o", str(obj)],
        check=True,
    )
    subprocess.run(
        ["lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
         f"/out:{efi}", str(obj)],
        check=True,
    )

def parse_pcap(pcap_path: Path, expected: bytes):
    b = pcap_path.read_bytes() if pcap_path.exists() else b""
    frames = []
    pos = 24
    while pos + 16 <= len(b):
        _ts, _tu, incl, _orig = struct.unpack_from("<IIII", b, pos)
        pos += 16
        frames.append(b[pos : pos + incl])
        pos += incl
    hits = [f for f in frames if expected in f]
    return {
        "pcap_bytes": len(b),
        "frame_count": len(frames),
        "sentinel_count": len(hits),
        "first_len": len(hits[0]) if hits else 0,
        "first_mac": ":".join(f"{x:02x}" for x in hits[0][6:12]) if hits else None,
        "first_eth": f"0x{struct.unpack_from('>H', hits[0], 12)[0]:04x}" if hits else None,
    }

def stage_esp(tag: str, efi_src: Path, efi_dest_name: str, sys_src: Path) -> Path:
    d = work / f"esp_{tag}"
    if d.exists(): shutil.rmtree(d)
    (d / "EFI" / "BOOT").mkdir(parents=True)
    shutil.copyfile(efi_src, d / "EFI" / "BOOT" / efi_dest_name)
    shutil.copyfile(sys_src, d / "JANUS.SYS")
    return d

def check_wx_ok(arch: str, txt: str) -> bool:
    if arch == "arm64":
        return (
            "w_pf=0x0000000000000001 w_ec=0x0000000000000025" in txt
            and "x_pf=0x0000000000000001 x_ec=0x0000000000000021" in txt
            and "[UEFI-WX-MMU-ARM64] driver_pf=0x0000000000000000" in txt
        )
    return (
        "w_pf=0x0000000000000001 w_err=0x0000000000000003" in txt
        and "x_pf=0x0000000000000001 x_err=0x0000000000000011" in txt
        and "[UEFI-WX-MMU] driver_pf=0x0000000000000000" in txt
    )

def filter_lines(txt: str):
    return [ln for ln in txt.splitlines() if "JANUS" in ln or "UEFI-CARRIER" in ln or "UEFI-WX-MMU" in ln]

def base_cmd(arch: str, esp: Path, log_p: Path, nodefaults: bool = False, extra_vars: Path | None = None, vga_mode: str | None = None):
    if arch == "arm64":
        return [
            "qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57", "-m", "512M",
            "-display", "none", "-no-reboot",
            "-bios", aavmf_code,
            "-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp}",
            "-device", "virtio-blk-pci,drive=esp",
            "-serial", f"file:{log_p}",
        ]
    vars_f = extra_vars if extra_vars is not None else ovmf_vars_rw
    cmd = ["qemu-system-x86_64", "-machine", "pc", "-m", "256M", "-display", "none"]
    if nodefaults:
        cmd.append("-nodefaults")
    cmd.append("-no-reboot")
    if vga_mode is not None:
        cmd += ["-vga", vga_mode]
    cmd += [
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={vars_f}",
    ]
    if not nodefaults:
        cmd += ["-drive", f"format=raw,file=fat:rw:{esp}"]
    cmd += [
        "-debugcon", f"file:{log_p}", "-global", "isa-debugcon.iobase=0xe9",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    return cmd

def exec_qemu(cmd, timeout_s: int):
    timed_out = False
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        return r.returncode, timed_out, r.stderr.strip()[:250]
    except subprocess.TimeoutExpired:
        return -999, True, "TIMEOUT"

def run_nic_suite(key: str, pass_key: str, arch: str, device_arg: str, sig: bytes, label: str, capture_com1: bool = False):
    sys_p, sha = save_verified(key)
    if sys_p is None:
        return True
    print(f"[matrix] Running {label}...", flush=True)
    efi = "BOOTAA64.EFI" if arch == "arm64" else "BOOTX64.EFI"
    esp = stage_esp(key, work / efi, efi, sys_p)

    def one(tag: str, with_nic: bool):
        log_p = work / f"{tag}.log"
        pcap = work / f"{tag}.pcap"
        com1 = work / f"{tag}_com1.log"
        for p in (log_p, pcap, com1):
            if p.exists(): p.unlink()
        cmd = base_cmd(arch, esp, log_p)
        if capture_com1:
            cmd += ["-serial", f"file:{com1}"]
        if with_nic:
            cmd += ["-netdev", "user,id=n0", "-device", f"{device_arg},netdev=n0",
                    "-object", f"filter-dump,id=f0,netdev=n0,file={pcap}"]
        else:
            cmd += ["-nic", "none"]
        rc, timed_out, stderr_s = exec_qemu(cmd, 90 if arch == "arm64" else 60)
        txt = log_p.read_text(errors="replace") if log_p.exists() else ""
        pc = parse_pcap(pcap, sig)
        out = {
            "tag": tag, "qemu_rc": rc, "hw_wx_mmu_verified": check_wx_ok(arch, txt),
            **pc,
        }
        if arch == "arm64":
            out["timed_out"] = timed_out
            out["stderr"] = stderr_s
        if capture_com1:
            com1_txt = com1.read_text(errors="replace") if com1.exists() else ""
            out["com1_has_janus"] = ("JANUS-AOT-X64" in com1_txt)
            out["sentinel_frame_count"] = pc["sentinel_count"]
            out["debugcon_lines"] = filter_lines(txt)
        else:
            out["lines"] = filter_lines(txt)
        return out

    b1, b2, neg = one(f"{key}_b1", True), one(f"{key}_b2", True), one(f"{key}_neg", False)
    print(f"[matrix] {key}: b1={b1['sentinel_count']} b2={b2['sentinel_count']} neg={neg['sentinel_count']}", flush=True)
    ok = (
        b1["sentinel_count"] >= 1 and b2["sentinel_count"] >= 1 and neg["sentinel_count"] == 0
        and b1["hw_wx_mmu_verified"] and b2["hw_wx_mmu_verified"] and neg["hw_wx_mmu_verified"]
        and (not capture_com1 or (b1["com1_has_janus"] and b2["com1_has_janus"]))
    )
    if capture_com1:
        res[key] = {"sys_sha256": sha, "ovmf": ovmf_code, "boot1": b1, "boot2": b2, "neg_no_nic": neg, "all_passed": bool(ok)}
    else:
        res[key] = {"sys_sha256": sha, "boot1": b1, "boot2": b2, "neg": neg}
    res[pass_key] = bool(ok)
    return bool(ok)

def run_disk_suite(key: str, pass_key: str, arch: str, hba_kind: str, read_sig: bytes, write_sig: bytes, neg_marker: str, label: str):
    sys_p, sha = save_verified(key)
    if sys_p is None:
        return True
    print(f"[matrix] Running {label}...", flush=True)
    efi = "BOOTAA64.EFI" if arch == "arm64" else "BOOTX64.EFI"
    esp = stage_esp(key, work / efi, efi, sys_p)

    def one(tag: str, with_dev: bool):
        log_p = work / f"{tag}.log"
        if log_p.exists(): log_p.unlink()
        disk = work / f"{tag}.raw"
        lba7_pre_zero = True
        if with_dev:
            raw_d = bytearray(4 * 1024 * 1024)
            raw_d[512 : 512 + len(read_sig)] = read_sig
            disk.write_bytes(raw_d)
            lba7_pre_zero = (disk.read_bytes()[7 * 512 : 8 * 512] == bytes(512))
        use_nd = (arch == "x86_64" and hba_kind in ("ide", "am53c974"))
        vars_run = None
        if use_nd:
            vars_run = work / f"{tag}_OVMF_VARS.fd"
            shutil.copyfile(ovmf_vars, vars_run)
        cmd = base_cmd(arch, esp, log_p, nodefaults=use_nd, extra_vars=vars_run)
        if use_nd:
            if with_dev and hba_kind == "ide":
                cmd += ["-drive", f"file={disk},format=raw,if=ide,index=0,media=disk"]
            cmd += ["-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp}", "-device", "virtio-blk-pci,drive=esp,bootindex=1"]
        if with_dev and hba_kind != "ide":
            if hba_kind == "virtio-scsi-pci":
                cmd += ["-device", "virtio-scsi-pci,id=vscsi0",
                        "-drive", f"if=none,id=vd0,format=raw,file={disk}",
                        "-device", "scsi-hd,bus=vscsi0.0,scsi-id=0,lun=0,drive=vd0"]
            else:
                cmd += ["-device", f"{hba_kind},id=scsi0",
                        "-drive", f"if=none,id=hd0,format=raw,file={disk}",
                        "-device", "scsi-hd,bus=scsi0.0,scsi-id=0,drive=hd0"]
        rc, timed_out, _ = exec_qemu(cmd, 90 if arch == "arm64" else 60)
        txt = log_p.read_text(errors="replace") if log_p.exists() else ""
        write_matched = bool(with_dev and disk.exists() and disk.read_bytes()[7 * 512 : 7 * 512 + len(write_sig)] == write_sig)
        return {
            "tag": tag, "qemu_rc": rc, "timed_out": timed_out,
            "hw_wx_mmu_verified": check_wx_ok(arch, txt),
            "lba7_pre_zero": lba7_pre_zero,
            "read_lba1_matched": (read_sig.decode() in txt),
            "write_lba7_matched": write_matched,
            "lines": filter_lines(txt),
        }

    b1, b2, neg = one(f"{key}_b1", True), one(f"{key}_b2", True), one(f"{key}_neg", False)
    print(f"[matrix] {key}: r={b1['read_lba1_matched']} w={b1['write_lba7_matched']} b2=({b2['read_lba1_matched']},{b2['write_lba7_matched']}) neg={neg['read_lba1_matched']}", flush=True)
    ok = (
        b1["lba7_pre_zero"] and b1["read_lba1_matched"] and b1["write_lba7_matched"] and b1["hw_wx_mmu_verified"]
        and b2["lba7_pre_zero"] and b2["read_lba1_matched"] and b2["write_lba7_matched"] and b2["hw_wx_mmu_verified"]
        and neg["hw_wx_mmu_verified"] and not neg["read_lba1_matched"] and not neg["write_lba7_matched"]
        and any(neg_marker in ln for ln in neg["lines"])
    )
    res[key] = {"sys_sha256": sha, "boot1": b1, "boot2": b2, "neg": neg}
    res[pass_key] = bool(ok)
    return bool(ok)

def run_vga_suite(key: str, pass_key: str, arch: str, vram_sig: str, label: str):
    sys_p, sha = save_verified(key)
    if sys_p is None:
        return True
    print(f"[matrix] Running {label}...", flush=True)
    efi = "BOOTAA64.EFI" if arch == "arm64" else "BOOTX64.EFI"
    esp = stage_esp(key, work / efi, efi, sys_p)

    def one(tag: str, with_vga: bool):
        log_p = work / f"{tag}.log"
        if log_p.exists(): log_p.unlink()
        cmd = base_cmd(arch, esp, log_p, vga_mode=("std" if with_vga else "none") if arch == "x86_64" else None)
        if arch == "arm64" and with_vga:
            cmd += ["-device", "VGA"]
        rc, timed_out, _ = exec_qemu(cmd, 90 if arch == "arm64" else 60)
        txt = log_p.read_text(errors="replace") if log_p.exists() else ""
        return {
            "tag": tag, "qemu_rc": rc, "timed_out": timed_out,
            "hw_wx_mmu_verified": check_wx_ok(arch, txt),
            "dac_matched": ("dac_ok=0x00000001" in txt and "dac=152A330A3F1C31122D240937" in txt),
            "vram_matched": ("vram_ok=0x00000001" in txt and f"vram={vram_sig}" in txt),
            "find_ok": ("find=0x00000000" in txt),
            "find_dev_not_exist": ("find=0x00000037" in txt),
            "lines": filter_lines(txt),
        }

    b1, b2, neg = one(f"{key}_b1", True), one(f"{key}_b2", True), one(f"{key}_neg", False)
    print(f"[matrix] {key}: dac={b1['dac_matched']} vram={b1['vram_matched']} b2=({b2['dac_matched']},{b2['vram_matched']}) neg_37={neg['find_dev_not_exist']}", flush=True)
    ok = (
        b1["hw_wx_mmu_verified"] and b2["hw_wx_mmu_verified"] and neg["hw_wx_mmu_verified"]
        and b1["find_ok"] and b2["find_ok"]
        and b1["dac_matched"] and b2["dac_matched"]
        and b1["vram_matched"] and b2["vram_matched"]
        and neg["find_dev_not_exist"] and not neg["dac_matched"] and not neg["vram_matched"]
    )
    res[key] = {"sys_sha256": sha, "boot1": b1, "boot2": b2, "neg": neg}
    res[pass_key] = bool(ok)
    return bool(ok)

res = {}
checks = [
    run_nic_suite("ne2000_x64",          "ne2000_x64_passed",          "x86_64", "ne2k_isa,iobase=0x300,irq=10,mac=52:54:00:12:34:56", b"JANUS-AOT-NE2000-X64-CROSSING!",     "NE2000 XP (x86-32 -> x86-64, ne2k_isa)", capture_com1=True),
    run_nic_suite("ne2000_ia64_x64",     "ne2000_ia64_x64_passed",     "x86_64", "ne2k_isa,iobase=0x300,irq=10,mac=52:54:00:12:34:56", b"JANUS-AOT-NE2000-IA64-X64-OK!!",     "NE2000 IA-64 (ia64 -> x86-64, ne2k_isa)"),
    run_nic_suite("ne2000_arm64_x64",    "ne2000_arm64_x64_passed",    "x86_64", "ne2k_isa,iobase=0x300,irq=10,mac=52:54:00:a6:40:86", b"JANUS-AOT-NE2000-ARM64-X64-OK!",     "NE2000 ARM64 (arm64 -> x86-64, ne2k_isa)"),
    run_nic_suite("rtl8139_x64",         "rtl_x64_passed",             "x86_64", "rtl8139,mac=52:54:00:aa:bb:cc",                      b"JANUS-AOT-RTL8139-X64-CROSSING!",    "RTL8139 (x86-32 -> x86-64, rtl8139)"),
    run_nic_suite("rtl8139_arm64",       "rtl_arm64_passed",           "arm64",  "rtl8139,mac=52:54:00:de:ad:be",                      b"JANUS-AOT-RTL8139-ARM64-CROSSING!",  "RTL8139 (x86-32 -> ARM64, rtl8139)"),
    run_nic_suite("rtl8029_x64",         "rtl8029_x64_passed",         "x86_64", "ne2k_pci,romfile=,mac=52:54:00:29:00:64",            b"JANUS-AOT-RTL8029-X64-CROSSING!",    "RTL8029 (x86-32 -> x86-64, ne2k_pci)"),
    run_nic_suite("rtl8029_arm64",       "rtl8029_arm64_passed",       "arm64",  "ne2k_pci,romfile=,mac=52:54:00:29:a6:40",            b"JANUS-AOT-RTL8029-ARM64-OK!!!!!",    "RTL8029 (x86-32 -> ARM64, ne2k_pci)"),
    run_nic_suite("rtl8029_arm32_arm64", "rtl8029_arm32_arm64_passed", "arm64",  "ne2k_pci,romfile=,mac=52:54:00:a3:20:64",            b"JANUS-AOT-RTL8029-ARM32-A64-OK",     "RTL8029 ARM32 (arm32 -> ARM64, ne2k_pci)"),
    run_disk_suite("atapi_x64",      "atapi_x64_passed",       "x86_64", "ide",             b"JANUS-AOT-ATAPI-READ-X64-CROSS!!",   b"JANUS-AOT-ATAPI-WRITE-X64-CROSS!",   "HwFindAdapter rc=0x00000000", "ATAPI (x86-32 -> x86-64, PIIX3 IDE)"),
    run_disk_suite("amsint_x64",     "amsint_x64_passed",      "x86_64", "am53c974",        b"JANUS-AOT-AMSINT-READ-X64-XING!!",   b"JANUS-AOT-AMSINT-WRITE-X64-XING!",   "pci_found=0x00000000",        "AMSINT (x86-32 -> x86-64, am53c974)"),
    run_disk_suite("amsint_arm64",   "amsint_arm64_passed",    "arm64",  "am53c974",        b"JANUS-AOT-AMSINT-READ-ARM64-OK!!",   b"JANUS-AOT-AMSINT-WRITE-ARM64-OK!",   "pci_found=0x00000000",        "AMSINT (x86-32 -> ARM64, am53c974)"),
    run_disk_suite("vioscsi_x64",    "vioscsi_x64_passed",     "x86_64", "virtio-scsi-pci", b"JANUS-AOT-VIOSCSI-READ-X64-OK!!!",   b"JANUS-AOT-VIOSCSI-WRITE-X64-OK!!",   "pci_found=0x00000000",        "VIOSCSI (x86-32 -> x86-64, virtio-scsi-pci)"),
    run_disk_suite("vioscsi_arm64",  "vioscsi_arm64_passed",   "arm64",  "virtio-scsi-pci", b"JANUS-AOT-VIOSCSI-READ-ARM64-OK!",   b"JANUS-AOT-VIOSCSI-WRITE-ARM64-OK",   "pci_found=0x00000000",        "VIOSCSI (x86-32 -> ARM64, virtio-scsi-pci)"),
    run_vga_suite("vga_x64",         "vga_x64_passed",         "x86_64", "JANUS-AOT-VGA-VRAM-X64-CROSSING!",  "VGA (x86-32 -> x86-64, -vga std)"),
    run_vga_suite("vga_arm64",       "vga_arm64_passed",       "arm64",  "JANUS-AOT-VGA-VRAM-ARM64-OK!!!!!",  "VGA (x86-32 -> ARM64, -device VGA)"),
    run_vga_suite("vgapnp64_arm64",  "vgapnp64_arm64_passed",  "arm64",  "JANUS-AOT-VGAPNP64-ARM64-OK!!!!!",  "VGAPNP64 (x86-64 -> ARM64, -device VGA)"),
    run_vga_suite("vgaia64_arm64",   "vgaia64_arm64_passed",   "arm64",  "JANUS-AOT-VGAIA64-ARM64-OK!!!!!!",  "VGAIA64 (ia64 -> ARM64, -device VGA)"),
]

res["all_passed"] = bool(all(checks))
print("JANUS_COLAB_MATRIX_JSON=" + json.dumps(res))
sys.exit(0 if res["all_passed"] else 1)
'''


def extract_uefi_wx_carrier_c() -> str:
    """Return the single canonical dual-ISA UEFI hardware MMU W^X carrier C source."""
    return REMOTE_MATRIX_SCRIPT.split('loader_c = r"""')[1].split('"""\n(work / "loader.c")')[0]


def run_colab_qemu_matrix(
    rtl_x64_sys: Optional[str | Path] = None,
    rtl_a64_sys: Optional[str | Path] = None,
    atapi_x64_sys: Optional[str | Path] = None,
    amsint_x64_sys: Optional[str | Path] = None,
    amsint_a64_sys: Optional[str | Path] = None,
    ne2000_x64_sys: Optional[str | Path] = None,
    vga_x64_sys: Optional[str | Path] = None,
    vga_a64_sys: Optional[str | Path] = None,
    vioscsi_x64_sys: Optional[str | Path] = None,
    vioscsi_a64_sys: Optional[str | Path] = None,
    vgapnp64_a64_sys: Optional[str | Path] = None,
    vgaia64_a64_sys: Optional[str | Path] = None,
    ne2000_ia64_x64_sys: Optional[str | Path] = None,
    rtl8029_x64_sys: Optional[str | Path] = None,
    rtl8029_a64_sys: Optional[str | Path] = None,
    ne2000_arm64_x64_sys: Optional[str | Path] = None,
    rtl8029_arm32_a64_sys: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Run up to 17 unmodified PE32+ .sys binaries in real QEMU (x86_64 + aarch64) on Colab."""
    pairs = {
        "ne2000_x64": ne2000_x64_sys,
        "ne2000_ia64_x64": ne2000_ia64_x64_sys,
        "ne2000_arm64_x64": ne2000_arm64_x64_sys,
        "rtl8139_x64": rtl_x64_sys,
        "rtl8139_arm64": rtl_a64_sys,
        "rtl8029_x64": rtl8029_x64_sys,
        "rtl8029_arm64": rtl8029_a64_sys,
        "rtl8029_arm32_arm64": rtl8029_arm32_a64_sys,
        "atapi_x64": atapi_x64_sys,
        "amsint_x64": amsint_x64_sys,
        "amsint_arm64": amsint_a64_sys,
        "vioscsi_x64": vioscsi_x64_sys,
        "vioscsi_arm64": vioscsi_a64_sys,
        "vga_x64": vga_x64_sys,
        "vga_arm64": vga_a64_sys,
        "vgapnp64_arm64": vgapnp64_a64_sys,
        "vgaia64_arm64": vgaia64_a64_sys,
    }
    manifest: Dict[str, Dict[str, str]] = {}
    for k, p in pairs.items():
        if p is not None:
            raw = Path(p).read_bytes()
            manifest[k] = {
                "b64": base64.b64encode(zlib.compress(raw, 9)).decode("ascii"),
                "sha": hashlib.sha256(raw).hexdigest(),
            }
    manifest_b64 = base64.b64encode(zlib.compress(json.dumps(manifest).encode("utf-8"), 9)).decode("ascii")
    src = REMOTE_MATRIX_SCRIPT.replace("__MATRIX_MANIFEST_B64__", manifest_b64)

    with tempfile.TemporaryDirectory(prefix="janus_colab_matrix_") as td:
        sf = Path(td) / "run_matrix.py"
        cfg = Path(td) / "colab_matrix_cfg.json"
        sf.write_text(src)
        r = subprocess.run(
            ["colab", "--config", str(cfg), "run", "--timeout", "720", "-s", "janus-aot-matrix", str(sf)],
            capture_output=True, text=True, timeout=840,
        )
        for line in r.stdout.splitlines():
            if line.startswith("JANUS_COLAB_MATRIX_JSON="):
                data = json.loads(line.split("=", 1)[1])
                data["colab_rc"] = r.returncode
                return data
        raise RuntimeError(
            f"Colab matrix did not emit JSON (rc={r.returncode}).\nSTDOUT:\n{r.stdout[-2500:]}\nSTDERR:\n{r.stderr[-2500:]}"
        )
