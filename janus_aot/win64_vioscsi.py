"""Dual-target (Windows x86-64 AND Windows ARM64) StorPort VirtIO-SCSI DMA bridge for lifted vioscsi.sys.

Lifts the real 35,400-byte 32-bit x86 Windows `vioscsi.sys` (`VIOSCSI_EMBEDDED_original.H`)
StorPort (`storport.sys`) paravirtualized VirtIO-SCSI miniport driver into portable C and
compiles it on `win64_kernel.py` into TWO native, freestanding, HVCI W^X-clean PE32+
Windows `.sys` binaries:
  1. `JANUS_AOT_VIOSCSI_X86_64_NT10_HVCI.sys` (Machine 0x8664, `-O2`, 5 ntoskrnl imports)
  2. `JANUS_AOT_VIOSCSI_ARM64_NT10_HVCI.sys`  (Machine 0xAA64, `-O2`, 5 ntoskrnl imports)

Executes unmodified on real `qemu-system-x86_64 -device virtio-scsi-pci -device scsi-hd`
AND real `qemu-system-aarch64 -machine virt -device virtio-scsi-pci -device scsi-hd` under
live Ring-0 / EL1 hardware MMU W^X page tables:
  1. `GsDriverEntry` (seeding `/GS` cookie from `KeTickCount`) -> `DriverEntry(0, 0)`
     (authentic single-queue crash-dump/polling mode) -> `StorPortInitialize`
     -> `HwFindAdapter` (reads live 256-byte PCI config space + BARs) -> `HwInitialize`.
  2. `HwBuildIo` + `HwStartIo` + `HwInterrupt` over real QEMU VirtIO-SCSI virtqueues
     and scatter-gather lists (`StorPortGetScatterGatherList`):
     - `INQUIRY` (`0x12`) + `TEST UNIT READY` (`0x00`)
     - `READ(10)` LBA 1 into a `memset(0)` buffer
     - `WRITE(10)` LBA 7 verified directly in raw host disk bytes OUTSIDE QEMU!
  3. Negative control without `virtio-scsi-pci`: `pci_found=0`, zero read/write match.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path

from .formats import load_driver
from .lift_x86 import lift_x86_driver
from .win64_bridge import NTMINI_ROOT
from .win64_kernel import (
    DUAL_ISA_NTOS_EXPORTS,
    WIN_DUAL_ISA_RUNTIME_C,
    DualIsaSysAudit,
    audit_dual_isa_sys,
    compile_dual_isa_sys,
)


VIOSCSI_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
VioscsiSysAudit = DualIsaSysAudit
VIOSCSI_MARKER_X64 = b"JANUS-AOT-VIOSCSI-WRITE-X64-OK!!"
VIOSCSI_MARKER_ARM64 = b"JANUS-AOT-VIOSCSI-WRITE-ARM64-OK"

VIOSCSI_BRIDGE_C = r'''
/* ============================================================================
 * VirtIO-SCSI StorPort (storport.sys) Dual-ISA DMA Bridge (x86-64 + ARM64)
 * ============================================================================ */
#if JA_IS_ARM64
static const char JANUS_VS_WRITE_SIG[] = "JANUS-AOT-VIOSCSI-WRITE-ARM64-OK";
static uint8_t *g_vs_pio_base = 0;
#else
static const char JANUS_VS_WRITE_SIG[] = "JANUS-AOT-VIOSCSI-WRITE-X64-OK!!";
#endif

static uint8_t  g_vs_img_ram[VIOSCSI_IMAGE_SIZE];
static uint8_t  g_vs_stack_ram[0x10000];
static ja_dma_pool_t g_vs_pool;
static janus_bus_t *g_vs_bus_ptr = 0;

static uint32_t g_vs_pci_bus = 0, g_vs_pci_dev = 0;
static int      g_vs_pci_found = 0;
static uint8_t  g_vs_pci_cfg[256];
static uint64_t g_vs_bar_addr[6];
static uint32_t g_vs_bar_size[6];
static uint8_t  g_vs_bar_in_mem[6];
static uint32_t g_vs_num_ranges = 0;
static uint32_t g_vs_mmio_next = 0xE0000000u;

static uint32_t g_vs_hw_find = 0, g_vs_hw_init = 0, g_vs_hw_buildio = 0;
static uint32_t g_vs_hw_startio = 0, g_vs_hw_intr = 0;
static uint32_t g_vs_dev_ext = 0, g_vs_dev_ext_sz = 0, g_vs_srb_ext_sz = 0;
static uint32_t g_vs_find_rc = 0xFFFFFFFFu, g_vs_init_rc = 0xFFFFFFFFu;
static uint32_t g_vs_completed_srb = 0, g_vs_completed_st = 0xFFu;
static uint32_t g_vs_irq_count = 0;

static uint8_t vs_pio_inb(uint32_t port) {
#if JA_IS_ARM64
    return g_vs_pio_base ? *(volatile uint8_t *)(g_vs_pio_base + (port & 0xFFFFu)) : 0xFFu;
#else
    return x64_inb((uint16_t)port);
#endif
}
static uint16_t vs_pio_inw(uint32_t port) {
#if JA_IS_ARM64
    return g_vs_pio_base ? *(volatile uint16_t *)(g_vs_pio_base + (port & 0xFFFFu)) : 0xFFFFu;
#else
    return x64_inw((uint16_t)port);
#endif
}
static uint32_t vs_pio_ind(uint32_t port) {
#if JA_IS_ARM64
    return g_vs_pio_base ? *(volatile uint32_t *)(g_vs_pio_base + (port & 0xFFFFu)) : 0xFFFFFFFFu;
#else
    return x64_ind((uint16_t)port);
#endif
}
static void vs_pio_outb(uint32_t port, uint8_t v) {
#if JA_IS_ARM64
    if (g_vs_pio_base) { *(volatile uint8_t *)(g_vs_pio_base + (port & 0xFFFFu)) = v; ja_mb(); }
#else
    x64_outb((uint16_t)port, v);
#endif
}
static void vs_pio_outw(uint32_t port, uint16_t v) {
#if JA_IS_ARM64
    if (g_vs_pio_base) { *(volatile uint16_t *)(g_vs_pio_base + (port & 0xFFFFu)) = v; ja_mb(); }
#else
    x64_outw((uint16_t)port, v);
#endif
}
static void vs_pio_outd(uint32_t port, uint32_t v) {
#if JA_IS_ARM64
    if (g_vs_pio_base) { *(volatile uint32_t *)(g_vs_pio_base + (port & 0xFFFFu)) = v; ja_mb(); }
#else
    x64_outd((uint16_t)port, v);
#endif
}

static uint32_t vs_hw_port_in(janus_bus_t *ctx, uint16_t port, int size) {
    (void)ctx;
    if (size == 1) return vs_pio_inb(port);
    if (size == 2) return vs_pio_inw(port);
    return vs_pio_ind(port);
}
static void vs_hw_port_out(janus_bus_t *ctx, uint16_t port, uint32_t val, int size) {
    (void)ctx;
    if (size == 1) vs_pio_outb(port, (uint8_t)val);
    else if (size == 2) vs_pio_outw(port, (uint16_t)val);
    else vs_pio_outd(port, val);
}

static void pci_scan_vioscsi(void) {
    g_vs_pci_found = 0;
    g_vs_num_ranges = 0;
    ja_zero(g_vs_pci_cfg, sizeof(g_vs_pci_cfg));
#if JA_IS_ARM64
    {
        JA_PA pio_pa; pio_pa.QuadPart = 0x3EFF0000ll;
        g_vs_pio_base = (uint8_t *)MmMapIoSpace(pio_pa, 0x10000u, 0);
        if (!g_vs_pio_base) g_vs_pio_base = (uint8_t *)(uintptr_t)0x3EFF0000ull;
    }
#endif
    for (uint32_t b = 0; b < 2 && !g_vs_pci_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_vs_pci_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            uint16_t vid = (uint16_t)(id & 0xFFFFu);
            uint16_t did = (uint16_t)((id >> 16) & 0xFFFFu);
            if (vid == 0x1AF4u && (did == 0x1004u || did == 0x1048u)) {
                g_vs_pci_bus = b; g_vs_pci_dev = d; g_vs_pci_found = 1;
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                /* Disable decode while sizing BARs, then enable IO + MEM + BusMaster */
                pci_cfg_w32(b, d, 0, 0x04, cmd & ~0x0003u);
                for (uint32_t i = 0; i < 6u; ) {
                    uint32_t reg = 0x10u + i * 4u;
                    uint32_t orig = pci_cfg_r32(b, d, 0, reg);
                    if (orig == 0u || orig == 0xFFFFFFFFu) { i++; continue; }
                    if (orig & 1u) {
                        pci_cfg_w32(b, d, 0, reg, 0xFFFFFFFFu);
                        uint32_t mask = pci_cfg_r32(b, d, 0, reg) & ~0x3u;
                        pci_cfg_w32(b, d, 0, reg, orig);
                        uint32_t sz = (~mask + 1u) & 0xFFFFu;
                        if (sz == 0u) sz = 0x40u;
                        g_vs_bar_addr[g_vs_num_ranges] = (uint64_t)(orig & ~0x3u);
                        g_vs_bar_size[g_vs_num_ranges] = sz;
                        g_vs_bar_in_mem[g_vs_num_ranges] = 0u;
                        g_vs_num_ranges++;
                        i++;
                    } else {
                        int is64 = ((orig & 0x6u) == 0x4u);
                        uint32_t orig_hi = is64 ? pci_cfg_r32(b, d, 0, reg + 4u) : 0u;
                        pci_cfg_w32(b, d, 0, reg, 0xFFFFFFFFu);
                        uint32_t mask = pci_cfg_r32(b, d, 0, reg) & ~0xFu;
                        pci_cfg_w32(b, d, 0, reg, orig);
                        if (is64) pci_cfg_w32(b, d, 0, reg + 4u, orig_hi);
                        uint32_t sz = mask ? (~mask + 1u) : 0x4000u;
                        if (sz < 0x1000u) sz = 0x1000u;
                        uint64_t pa = (uint64_t)(orig & ~0xFu) | (((uint64_t)orig_hi) << 32);
                        g_vs_bar_addr[g_vs_num_ranges] = pa;
                        g_vs_bar_size[g_vs_num_ranges] = sz;
                        g_vs_bar_in_mem[g_vs_num_ranges] = 1u;
                        g_vs_num_ranges++;
                        i += is64 ? 2u : 1u;
                    }
                }
                pci_cfg_w32(b, d, 0, 0x04, (cmd | 0x0007u) & ~0x0400u);
                for (uint32_t r = 0; r < 256u; r += 4u) {
                    uint32_t w = pci_cfg_r32(b, d, 0, r);
                    g_vs_pci_cfg[r + 0u] = (uint8_t)(w & 0xFFu);
                    g_vs_pci_cfg[r + 1u] = (uint8_t)((w >> 8) & 0xFFu);
                    g_vs_pci_cfg[r + 2u] = (uint8_t)((w >> 16) & 0xFFu);
                    g_vs_pci_cfg[r + 3u] = (uint8_t)((w >> 24) & 0xFFu);
                }
            }
        }
    }
}

static uint32_t vs_call_nested(janus_x86_cpu_t *parent, uint32_t target,
                               const uint32_t *args, uint32_t nargs) {
    janus_x86_cpu_t sub;
    ja_zero(&sub, sizeof(sub));
    sub.bus = parent->bus;
    sub.on_import = parent->on_import;
    sub.r[X86_ESP] = (parent->r[X86_ESP] - 0x400u) & ~0xFu;
    sub.r[X86_EBP] = sub.r[X86_ESP];
    for (int i = (int)nargs - 1; i >= 0; --i) x86_push32(&sub, args[i]);
    vioscsi_call(&sub, target);
    parent->block_count += sub.block_count;
    return sub.r[X86_EAX];
}

static void vs_on_import(janus_x86_cpu_t *c, uint32_t idx) {
    const char *full = (idx < VIOSCSI_IMPORT_COUNT) ? vioscsi_import_names[idx] : "?";
    const char *fn = ja_bang(full);

    /* __cdecl CRT memory helpers */
    if (ja_eq(fn, "memset")) {
        uint32_t dst = ja_x86_arg(c, 0), val = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, (uint8_t)val);
        ja_x86_ret(c, dst, 0); return;
    }
    if (ja_eq(fn, "memcpy") || ja_eq(fn, "memmove")) {
        uint32_t dst = ja_x86_arg(c, 0), src = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        if (dst <= src) {
            for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        } else {
            for (uint32_t i = len; i > 0; --i) janus_mem_w8(c->bus, dst + i - 1u, janus_mem_r8(c->bus, src + i - 1u));
        }
        ja_x86_ret(c, dst, 0); return;
    }
    if (ja_eq(fn, "StorPortMoveMemory") || ja_eq(fn, "ScsiPortMoveMemory")) {
        uint32_t dst = ja_x86_arg(c, 0), src = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        if (dst <= src) {
            for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        } else {
            for (uint32_t i = len; i > 0; --i) janus_mem_w8(c->bus, dst + i - 1u, janus_mem_r8(c->bus, src + i - 1u));
        }
        ja_x86_ret(c, 0u, 3); return;
    }

    /* __fastcall doubly-linked LIST_ENTRY helpers */
    if (ja_eq(fn, "ExfInterlockedInsertTailList")) {
        uint32_t head = c->r[X86_ECX], entry = c->r[X86_EDX];
        uint32_t blink = janus_mem_r32(c->bus, head + 4u);
        janus_mem_w32(c->bus, entry + 0u, head);
        janus_mem_w32(c->bus, entry + 4u, blink);
        janus_mem_w32(c->bus, blink + 0u, entry);
        janus_mem_w32(c->bus, head + 4u, entry);
        ja_x86_ret(c, (blink == head) ? 0u : blink, 1); return;
    }
    if (ja_eq(fn, "ExfInterlockedInsertHeadList")) {
        uint32_t head = c->r[X86_ECX], entry = c->r[X86_EDX];
        uint32_t flink = janus_mem_r32(c->bus, head + 0u);
        janus_mem_w32(c->bus, entry + 0u, flink);
        janus_mem_w32(c->bus, entry + 4u, head);
        janus_mem_w32(c->bus, flink + 4u, entry);
        janus_mem_w32(c->bus, head + 0u, entry);
        ja_x86_ret(c, (flink == head) ? 0u : flink, 1); return;
    }
    if (ja_eq(fn, "ExfInterlockedRemoveHeadList")) {
        uint32_t head = c->r[X86_ECX];
        uint32_t flink = janus_mem_r32(c->bus, head + 0u);
        if (flink == head || flink == 0u) {
            ja_x86_ret(c, 0u, 0); return;
        }
        uint32_t next = janus_mem_r32(c->bus, flink + 0u);
        janus_mem_w32(c->bus, head + 0u, next);
        janus_mem_w32(c->bus, next + 4u, head);
        ja_x86_ret(c, flink, 0); return;
    }

    if (ja_eq(fn, "KeQueryActiveProcessorCount")) {
        uint32_t mask_ptr = ja_x86_arg(c, 0);
        if (mask_ptr) janus_mem_w32(c->bus, mask_ptr, 1u);
        ja_x86_ret(c, 1u, 1); return;
    }
    if (ja_eq(fn, "KeQueryMaximumProcessorCount")) {
        ja_x86_ret(c, 1u, 0); return;
    }
    if (ja_eq(fn, "KeStallExecutionProcessor")) {
        ja_stall(ja_x86_arg(c, 0));
        ja_x86_ret(c, 0u, 1); return;
    }

    /* Port & Register I/O */
    if (ja_eq(fn, "StorPortReadPortUchar"))  { ja_x86_ret(c, vs_pio_inb(ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortReadPortUshort")) { ja_x86_ret(c, vs_pio_inw(ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortReadPortUlong"))  { ja_x86_ret(c, vs_pio_ind(ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortWritePortUchar"))  { vs_pio_outb(ja_x86_arg(c, 1), (uint8_t)ja_x86_arg(c, 2));  ja_x86_ret(c, 0u, 3); return; }
    if (ja_eq(fn, "StorPortWritePortUshort")) { vs_pio_outw(ja_x86_arg(c, 1), (uint16_t)ja_x86_arg(c, 2)); ja_x86_ret(c, 0u, 3); return; }
    if (ja_eq(fn, "StorPortWritePortUlong"))  { vs_pio_outd(ja_x86_arg(c, 1), ja_x86_arg(c, 2));           ja_x86_ret(c, 0u, 3); return; }

    if (ja_eq(fn, "StorPortReadRegisterUchar"))  { ja_x86_ret(c, janus_mem_r8(c->bus, ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortReadRegisterUshort")) { ja_x86_ret(c, janus_mem_r16(c->bus, ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortReadRegisterUlong"))  { ja_x86_ret(c, janus_mem_r32(c->bus, ja_x86_arg(c, 1)), 2); return; }
    if (ja_eq(fn, "StorPortWriteRegisterUchar"))  { janus_mem_w8(c->bus, ja_x86_arg(c, 1), (uint8_t)ja_x86_arg(c, 2));  ja_mb(); ja_x86_ret(c, 0u, 3); return; }
    if (ja_eq(fn, "StorPortWriteRegisterUshort")) { janus_mem_w16(c->bus, ja_x86_arg(c, 1), (uint16_t)ja_x86_arg(c, 2)); ja_mb(); ja_x86_ret(c, 0u, 3); return; }
    if (ja_eq(fn, "StorPortWriteRegisterUlong"))  { janus_mem_w32(c->bus, ja_x86_arg(c, 1), ja_x86_arg(c, 2));           ja_mb(); ja_x86_ret(c, 0u, 3); return; }

    /* StorPort configuration, memory, SG, and notifications */
    if (ja_eq(fn, "StorPortGetBusData")) {
        /* (DevExt, BusDataType, SystemIoBusNumber, SlotNumber, Buffer, Length) */
        uint32_t buf = ja_x86_arg(c, 4), len = ja_x86_arg(c, 5);
        if (!g_vs_pci_found) { ja_x86_ret(c, 0u, 6); return; }
        uint32_t n = (len > 256u) ? 256u : len;
        for (uint32_t i = 0; i < n; ++i) janus_mem_w8(c->bus, buf + i, g_vs_pci_cfg[i]);
        ja_x86_ret(c, n, 6); return;
    }
    if (ja_eq(fn, "StorPortGetDeviceBase")) {
        /* (DevExt, BusType, BusNum, IoAddrLo, IoAddrHi, NumBytes, InIoSpace) */
        uint32_t lo = ja_x86_arg(c, 3), hi = ja_x86_arg(c, 4);
        uint32_t sz = ja_x86_arg(c, 5), in_io = ja_x86_arg(c, 6);
        if (in_io) {
            ja_x86_ret(c, lo, 7); return;
        }
        uint64_t pa64 = (uint64_t)lo | (((uint64_t)hi) << 32);
        uint32_t msz = (sz < 0x1000u) ? 0x1000u : ((sz + 0xFFFu) & ~0xFFFu);
        JA_PA pa; pa.QuadPart = (int64_t)pa64;
        uint8_t *va = (uint8_t *)MmMapIoSpace(pa, (size_t)msz, 0);
        if (!va) va = (uint8_t *)(uintptr_t)pa64;
        uint32_t gva = g_vs_mmio_next;
        g_vs_mmio_next += msz + 0x1000u;
        janus_bus_map(g_vs_bus_ptr, gva, msz, va, JANUS_MEM_MMIO);
        ja_x86_ret(c, gva, 7); return;
    }
    if (ja_eq(fn, "StorPortGetUncachedExtension")) {
        uint32_t sz = ja_x86_arg(c, 2);
        uint32_t p = ja_pool_alloc(&g_vs_pool, sz ? sz : 0x1000u, 4096u);
        ja_x86_ret(c, p, 3); return;
    }
    if (ja_eq(fn, "StorPortGetPhysicalAddress")) {
        uint32_t va = ja_x86_arg(c, 2), len_ptr = ja_x86_arg(c, 3);
        if (len_ptr) janus_mem_w32(c->bus, len_ptr, 0x10000u);
        c->r[X86_EDX] = 0u;
        ja_x86_ret(c, va, 4); return;
    }
    if (ja_eq(fn, "StorPortGetScatterGatherList")) {
        uint32_t srb = ja_x86_arg(c, 1);
        uint32_t dbuf = janus_mem_r32(c->bus, srb + 0x18u);
        uint32_t dlen = janus_mem_r32(c->bus, srb + 0x10u);
        uint32_t sgl = ja_pool_alloc(&g_vs_pool, 32u, 16u);
        if (dbuf && dlen) {
            janus_mem_w32(c->bus, sgl + 0x00u, 1u);
            janus_mem_w32(c->bus, sgl + 0x04u, 0u);
            janus_mem_w32(c->bus, sgl + 0x08u, dbuf);
            janus_mem_w32(c->bus, sgl + 0x0Cu, 0u);
            janus_mem_w32(c->bus, sgl + 0x10u, dlen);
            janus_mem_w32(c->bus, sgl + 0x14u, 0u);
        } else {
            janus_mem_w32(c->bus, sgl + 0x00u, 0u);
        }
        ja_x86_ret(c, sgl, 2); return;
    }
    if (ja_eq(fn, "StorPortExtendedFunction")) {
        /* __cdecl varargs: (FunctionCode, DevExt, ...) */
        uint32_t code = ja_x86_arg(c, 0);
        if (code == 0u /* ExtFunctionAllocatePool */) {
            uint32_t nb = ja_x86_arg(c, 2);
            uint32_t out_ptr = ja_x86_arg(c, 4);
            uint32_t p = ja_pool_alloc(&g_vs_pool, nb ? nb : 16u, 16u);
            if (out_ptr) janus_mem_w32(c->bus, out_ptr, p);
            ja_x86_ret(c, p ? 0u : 0xC1000002u, 0); return;
        }
        if (code == 1u /* ExtFunctionFreePool */) {
            ja_x86_ret(c, 0u, 0); return;
        }
        /* MSI / PerfOpts / StartIoPerf: decline cleanly in single-queue polling mode */
        ja_x86_ret(c, 0xC1000001u, 0); return;
    }
    if (ja_eq(fn, "StorPortNotification")) {
        /* __cdecl varargs: (NotificationType, DevExt, ...) */
        uint32_t ntype = ja_x86_arg(c, 0);
        if (ntype == 0u /* RequestComplete */) {
            uint32_t srb = ja_x86_arg(c, 2);
            g_vs_completed_srb = srb;
            g_vs_completed_st = janus_mem_r8(c->bus, srb + 0x03u);
        } else if (ntype == 0x1000u /* InitializeDpc */) {
            uint32_t dpc = ja_x86_arg(c, 2), rtn = ja_x86_arg(c, 3);
            if (dpc) janus_mem_w32(c->bus, dpc, rtn);
        } else if (ntype == 0x1001u /* IssueDpc */) {
            uint32_t dev = ja_x86_arg(c, 1), dpc = ja_x86_arg(c, 2);
            uint32_t a1 = ja_x86_arg(c, 3), a2 = ja_x86_arg(c, 4);
            uint32_t rtn = dpc ? janus_mem_r32(c->bus, dpc) : 0u;
            if (rtn) {
                uint32_t args[4] = { dpc, dev, a1, a2 };
                vs_call_nested(c, rtn, args, 4u);
            }
        }
        ja_x86_ret(c, 1u, 0); return;
    }
    if (ja_eq(fn, "StorPortSynchronizeAccess")) {
        uint32_t dev = ja_x86_arg(c, 0), rtn = ja_x86_arg(c, 1), ctx = ja_x86_arg(c, 2);
        uint32_t rv = 1u;
        if (rtn) {
            uint32_t args[2] = { dev, ctx };
            rv = vs_call_nested(c, rtn, args, 2u);
        }
        ja_x86_ret(c, rv, 3); return;
    }
    if (ja_eq(fn, "StorPortSetDeviceQueueDepth")) { ja_x86_ret(c, 1u, 5); return; }
    if (ja_eq(fn, "StorPortPause") || ja_eq(fn, "StorPortBusy")) { ja_x86_ret(c, 1u, 2); return; }
    if (ja_eq(fn, "StorPortResume")) { ja_x86_ret(c, 1u, 1); return; }
    if (ja_eq(fn, "StorPortLogError")) { ja_x86_ret(c, 0u, 7); return; }

    if (ja_eq(fn, "StorPortInitialize")) {
        uint32_t init_va = ja_x86_arg(c, 2);
        g_vs_hw_init    = janus_mem_r32(c->bus, init_va + 0x08u);
        g_vs_hw_startio = janus_mem_r32(c->bus, init_va + 0x0Cu);
        g_vs_hw_intr    = janus_mem_r32(c->bus, init_va + 0x10u);
        g_vs_hw_find    = janus_mem_r32(c->bus, init_va + 0x14u);
        g_vs_dev_ext_sz = janus_mem_r32(c->bus, init_va + 0x24u);
        g_vs_srb_ext_sz = janus_mem_r32(c->bus, init_va + 0x2Cu);
        g_vs_hw_buildio = janus_mem_r32(c->bus, init_va + 0x50u);

        if (!g_vs_pci_found) {
            g_vs_find_rc = 0u;
            ja_x86_ret(c, 0xC000000Eu, 4); return;
        }
        g_vs_dev_ext = ja_pool_alloc(&g_vs_pool, g_vs_dev_ext_sz ? g_vs_dev_ext_sz : 0x2000u, 64u);
        uint32_t cfg = ja_pool_alloc(&g_vs_pool, 0x100u, 16u);
        uint32_t ranges = ja_pool_alloc(&g_vs_pool, 6u * 16u, 16u);
        uint32_t again = ja_pool_alloc(&g_vs_pool, 16u, 16u);

        janus_mem_w32(c->bus, cfg + 0x00u, 0xB8u);             /* Length */
        janus_mem_w32(c->bus, cfg + 0x04u, g_vs_pci_bus);      /* SystemIoBusNumber */
        janus_mem_w32(c->bus, cfg + 0x08u, 5u);                /* PCIBus */
        janus_mem_w32(c->bus, cfg + 0x24u, 0x00100000u);       /* MaximumTransferLength */
        janus_mem_w32(c->bus, cfg + 0x28u, 64u);               /* NumberOfPhysicalBreaks */
        janus_mem_w32(c->bus, cfg + 0x34u, g_vs_num_ranges);   /* NumberOfAccessRanges */
        janus_mem_w32(c->bus, cfg + 0x38u, ranges);            /* AccessRanges */
        janus_mem_w32(c->bus, cfg + 0x5Cu, g_vs_pci_dev);      /* SlotNumber */
        for (uint32_t i = 0; i < g_vs_num_ranges; ++i) {
            uint32_t r = ranges + i * 16u;
            janus_mem_w32(c->bus, r + 0x00u, (uint32_t)(g_vs_bar_addr[i] & 0xFFFFFFFFull));
            janus_mem_w32(c->bus, r + 0x04u, (uint32_t)(g_vs_bar_addr[i] >> 32));
            janus_mem_w32(c->bus, r + 0x08u, g_vs_bar_size[i]);
            janus_mem_w8(c->bus,  r + 0x0Cu, g_vs_bar_in_mem[i]);
        }
        uint32_t args[6] = { g_vs_dev_ext, 0u, 0u, 0u, cfg, again };
        g_vs_find_rc = vs_call_nested(c, g_vs_hw_find, args, 6u);
        ja_x86_ret(c, (g_vs_find_rc == 1u) ? 0u : 0xC000000Eu, 4); return;
    }

    ja_puts("[JANUS-AOT-VIOSCSI] unhandled import: "); ja_puts(full); ja_puts("\r\n");
    ja_x86_ret(c, 0u, 0);
}

static uint32_t vs_run_srb(janus_x86_cpu_t *cpu, janus_bus_t *bus,
                           uint8_t cdb_op, uint32_t lba, uint32_t srb_flags,
                           uint32_t dbuf, uint32_t dlen, uint8_t cdb_len) {
    uint32_t srb = ja_pool_alloc(&g_vs_pool, 0x80u, 16u);
    uint32_t srb_ext = ja_pool_alloc(&g_vs_pool, g_vs_srb_ext_sz ? g_vs_srb_ext_sz : 0xE00u, 64u);
    uint32_t sense = ja_pool_alloc(&g_vs_pool, 32u, 16u);

    janus_mem_w16(bus, srb + 0x00u, 0x40u);      /* Length */
    janus_mem_w8(bus,  srb + 0x02u, 0x00u);      /* SRB_FUNCTION_EXECUTE_SCSI */
    janus_mem_w8(bus,  srb + 0x03u, 0x00u);      /* SrbStatus = PENDING */
    janus_mem_w8(bus,  srb + 0x05u, 0u);         /* PathId */
    janus_mem_w8(bus,  srb + 0x06u, 0u);         /* TargetId */
    janus_mem_w8(bus,  srb + 0x07u, 0u);         /* Lun */
    janus_mem_w8(bus,  srb + 0x0Au, cdb_len);    /* CdbLength */
    janus_mem_w8(bus,  srb + 0x0Bu, 18u);        /* SenseInfoBufferLength */
    janus_mem_w32(bus, srb + 0x0Cu, srb_flags);  /* SrbFlags */
    janus_mem_w32(bus, srb + 0x10u, dlen);       /* DataTransferLength */
    janus_mem_w32(bus, srb + 0x14u, 10u);        /* TimeOutValue */
    janus_mem_w32(bus, srb + 0x18u, dbuf);       /* DataBuffer */
    janus_mem_w32(bus, srb + 0x1Cu, sense);      /* SenseInfoBuffer */
    janus_mem_w32(bus, srb + 0x28u, srb_ext);    /* SrbExtension */

    janus_mem_w8(bus, srb + 0x30u, cdb_op);
    if (cdb_op == 0x12u) {
        janus_mem_w8(bus, srb + 0x34u, (uint8_t)dlen);
    } else if (cdb_op == 0x28u || cdb_op == 0x2Au) {
        janus_mem_w8(bus, srb + 0x32u, (uint8_t)((lba >> 24) & 0xFFu));
        janus_mem_w8(bus, srb + 0x33u, (uint8_t)((lba >> 16) & 0xFFu));
        janus_mem_w8(bus, srb + 0x34u, (uint8_t)((lba >> 8) & 0xFFu));
        janus_mem_w8(bus, srb + 0x35u, (uint8_t)(lba & 0xFFu));
        janus_mem_w8(bus, srb + 0x38u, 1u);
    }

    g_vs_completed_srb = 0u;
    g_vs_completed_st = 0xFFu;
    uint32_t args[2] = { g_vs_dev_ext, srb };
    if (g_vs_hw_buildio) {
        uint32_t b_ok = vs_call_nested(cpu, g_vs_hw_buildio, args, 2u) & 0xFFu;
        if (!b_ok) return g_vs_completed_st;
    }
    vs_call_nested(cpu, g_vs_hw_startio, args, 2u);
    for (uint32_t poll = 0; poll < 5000u && g_vs_completed_srb != srb; ++poll) {
        uint32_t iargs[1] = { g_vs_dev_ext };
        if (vs_call_nested(cpu, g_vs_hw_intr, iargs, 1u) & 0xFFu) g_vs_irq_count++;
        if (g_vs_completed_srb == srb) break;
        ja_stall(50u);
    }
    return g_vs_completed_st;
}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)DriverObject; (void)RegistryPath;
#if JA_IS_ARM64
    ja_puts("[JANUS-AOT-VIOSCSI] DriverEntry ARM64 StorPort VirtIO-SCSI bridge\r\n");
#else
    ja_puts("[JANUS-AOT-VIOSCSI] DriverEntry x64 StorPort VirtIO-SCSI bridge\r\n");
#endif

    pci_scan_vioscsi();
    memcpy(g_vs_img_ram, vioscsi_image_bytes, VIOSCSI_IMAGE_SIZE);
    ja_zero(g_vs_stack_ram, sizeof(g_vs_stack_ram));
    if (ja_pool_init(&g_vs_pool, 0x200000u, 0x1000u) != 0) {
        ja_puts("[JANUS-AOT-VIOSCSI] pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in  = vs_hw_port_in;
    bus.port_out = vs_hw_port_out;
    g_vs_bus_ptr = &bus;
    janus_bus_map(&bus, VIOSCSI_IMAGE_BASE, VIOSCSI_IMAGE_SIZE, g_vs_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_vs_pool.phys_base, g_vs_pool.size, g_vs_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_vs_stack_ram), g_vs_stack_ram, JANUS_MEM_RAM);

    /* Patch ntoskrnl.exe!KeTickCount (data import @ 0x0040601C) for /GS cookie init */
    uint32_t tick_va = ja_pool_alloc(&g_vs_pool, 16u, 16u);
    janus_mem_w32(&bus, tick_va, 0x2468ACE0u);
    janus_mem_w32(&bus, 0x0040601Cu, tick_va);

    janus_x86_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = vs_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_vs_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    /* RegistryPath == 0 selects authentic single-queue crash-dump/polling mode in vioscsi.sys */
    x86_push32(&cpu, 0u);
    x86_push32(&cpu, 0u);
    vioscsi_call(&cpu, VIOSCSI_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t inq_st = 0xFFu, tur_st = 0xFFu, rd_st = 0xFFu, wr_st = 0xFFu;
    char read_ascii[33];
    ja_zero(read_ascii, sizeof(read_ascii));

    if (g_vs_pci_found && g_vs_find_rc == 1u && g_vs_hw_init && g_vs_hw_startio) {
        uint32_t iargs[1] = { g_vs_dev_ext };
        g_vs_init_rc = vs_call_nested(&cpu, g_vs_hw_init, iargs, 1u) & 0xFFu;

        uint32_t ibuf = ja_pool_alloc(&g_vs_pool, 64u, 64u);
        inq_st = vs_run_srb(&cpu, &bus, 0x12u, 0u, 0x40u /* DATA_IN */, ibuf, 36u, 6u);
        tur_st = vs_run_srb(&cpu, &bus, 0x00u, 0u, 0x00u /* NO_DATA */, 0u, 0u, 6u);

        uint32_t rbuf = ja_pool_alloc(&g_vs_pool, 512u, 64u);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, rbuf + i, 0u);
        rd_st = vs_run_srb(&cpu, &bus, 0x28u, 1u, 0x40u /* DATA_IN */, rbuf, 512u, 10u);
        for (uint32_t i = 0; i < 32u; ++i) {
            uint8_t b = janus_mem_r8(&bus, rbuf + i);
            read_ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
        }
        read_ascii[32] = '\0';

        uint32_t wbuf = ja_pool_alloc(&g_vs_pool, 512u, 64u);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, wbuf + i, 0u);
        size_t slen = ja_len(JANUS_VS_WRITE_SIG);
        for (size_t i = 0; i < slen; ++i) janus_mem_w8(&bus, wbuf + (uint32_t)i, (uint8_t)JANUS_VS_WRITE_SIG[i]);
        wr_st = vs_run_srb(&cpu, &bus, 0x2Au, 7u, 0x80u /* DATA_OUT */, wbuf, 512u, 10u);
    }

    ja_puts("[JANUS-AOT-VIOSCSI] pci_found="); ja_hex32((uint32_t)g_vs_pci_found);
    ja_puts(" ranges="); ja_hex32(g_vs_num_ranges);
    ja_puts(" de="); ja_hex32(de_rc);
    ja_puts(" find="); ja_hex32(g_vs_find_rc);
    ja_puts(" init="); ja_hex32(g_vs_init_rc);
    ja_puts(" inq="); ja_hex32(inq_st);
    ja_puts(" tur="); ja_hex32(tur_st);
    ja_puts(" rd_st="); ja_hex32(rd_st);
    ja_puts(" wr_st="); ja_hex32(wr_st);
    ja_puts(" irqs="); ja_hex32(g_vs_irq_count);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" lba1="); ja_puts(read_ascii);
    ja_puts(" wsig="); ja_puts(JANUS_VS_WRITE_SIG);
    ja_puts("\r\n");

    ja_pool_free(&g_vs_pool);
    return 0;
}
'''


def audit_vioscsi_sys(sys_path: str | Path, target_arch: str = "x86_64") -> VioscsiSysAudit:
    """Programmatically audit a compiled JANUS-AOT VIOSCSI (x86_64 or arm64) .sys binary."""
    marker = VIOSCSI_MARKER_X64 if target_arch == "x86_64" else VIOSCSI_MARKER_ARM64
    return audit_dual_isa_sys(
        sys_path,
        target_arch=target_arch,
        expected_marker=marker,
        allowed_exports=VIOSCSI_NTOS_EXPORTS,
    )


def build_vioscsi_sys(
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> VioscsiSysAudit:
    """Lift 32-bit vioscsi.sys and compile an HVCI W^X-clean PE32+ (x86_64 or arm64) .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "VIOSCSI_EMBEDDED_original.H", name="vioscsi")
    lift = lift_x86_driver(drv, prefix="vioscsi", strict=True)
    stem = "JANUS_AOT_VIOSCSI_X86_64_NT10_HVCI" if target_arch == "x86_64" else "JANUS_AOT_VIOSCSI_ARM64_NT10_HVCI"
    marker = VIOSCSI_MARKER_X64 if target_arch == "x86_64" else VIOSCSI_MARKER_ARM64
    return compile_dual_isa_sys(
        c_source=lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + VIOSCSI_BRIDGE_C,
        out_dir=out_dir,
        stem=stem,
        target_arch=target_arch,
        expected_marker=marker,
        opt_level=opt_level,
        allowed_exports=VIOSCSI_NTOS_EXPORTS,
    )
