"""Dual-target (Windows x86-64 AND Windows ARM64) PCI Busmaster DMA bridge for lifted RTL8139.sys.

Lifts the real 25,434-byte 32-bit x86 Windows XP `rtl8139.sys` PCI network driver
into portable C and compiles it into:
  1. `JANUS_AOT_RTL8139_X86_64_NT10_HVCI.sys` (Machine 0x8664, HVCI W^X clean, PCI CF8/CFC + MMIO + DMA)
  2. `JANUS_AOT_RTL8139_ARM64_NT10_HVCI.sys`  (Machine 0xAA64, HVCI W^X clean, PCIe ECAM + MMIO + DMA)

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


RTL8139_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
RtlSysAudit = DualIsaSysAudit

RTL8139_BRIDGE_C = r'''
/* ============================================================================
 * RTL8139 NDIS5 PCI Busmaster DMA Bridge (x86-64 + ARM64)
 * ============================================================================ */
#if JA_IS_ARM64
static const char JANUS_RTL_SENTINEL[] = "JANUS-AOT-RTL8139-ARM64-CROSSING!";
#else
static const char JANUS_RTL_SENTINEL[] = "JANUS-AOT-RTL8139-X64-CROSSING!";
#endif

static uint32_t g_pci_bus = 0, g_pci_dev = 0, g_pci_fn = 0;
static int      g_pci_found = 0;
static uint32_t g_bar0_io = 0;
static uint64_t g_bar1_phys = 0;
static uint8_t *g_bar1_va = 0;
static uint32_t g_bar1_guest = 0xFEBD0000u;
static uint8_t  g_irq_line = 11;

static void pci_scan_rtl8139(void) {
    g_pci_found = 0;
    for (uint32_t b = 0; b < 2 && !g_pci_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_pci_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x10ECu && ((id >> 16) & 0xFFFFu) == 0x8139u) {
                g_pci_bus = b; g_pci_dev = d; g_pci_fn = 0;
                g_pci_found = 1;
                uint32_t bar0 = pci_cfg_r32(b, d, 0, 0x10);
                uint32_t bar1 = pci_cfg_r32(b, d, 0, 0x14);
                uint32_t cmd  = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                g_irq_line = (uint8_t)(pci_cfg_r32(b, d, 0, 0x3C) & 0xFFu);
                if (g_irq_line == 0 || g_irq_line == 0xFF) g_irq_line = 11;
                g_bar0_io   = (bar0 & 1u) ? (bar0 & 0xFFFCu) : 0xC000u;
                g_bar1_phys = (uint64_t)(bar1 & ~0xFu);
                if (g_bar1_phys == 0) {
                    g_bar1_phys = 0x10000000ull;
                    pci_cfg_w32(b, d, 0, 0x14, (uint32_t)g_bar1_phys);
                }
                JA_PA pa; pa.QuadPart = (int64_t)g_bar1_phys;
                g_bar1_va = (uint8_t *)MmMapIoSpace(pa, 0x100u, 0);
                if (!g_bar1_va) g_bar1_va = (uint8_t *)(uintptr_t)g_bar1_phys;
            }
        }
    }
}

/* RTL8139 register access: BAR0 I/O on x64, BAR1 MMIO (identical 0x00..0xFF map) on ARM64 */
static uint32_t rtl_port_in(uint16_t port, int width) {
#if JA_IS_ARM64
    if (g_bar1_va && port >= g_bar0_io && port < g_bar0_io + 0x100u) {
        uint32_t off = (uint32_t)(port - g_bar0_io);
        if (width == 1) return *(volatile uint8_t *)(g_bar1_va + off);
        if (width == 2) return *(volatile uint16_t *)(g_bar1_va + off);
        return *(volatile uint32_t *)(g_bar1_va + off);
    }
    return 0xFFFFFFFFu;
#else
    if (width == 1) return (uint32_t)x64_inb(port);
    if (width == 2) return (uint32_t)x64_inw(port);
    return x64_ind(port);
#endif
}

static void rtl_port_out(uint16_t port, uint32_t val, int width) {
#if JA_IS_ARM64
    if (g_bar1_va && port >= g_bar0_io && port < g_bar0_io + 0x100u) {
        uint32_t off = (uint32_t)(port - g_bar0_io);
        if (width == 1) { *(volatile uint8_t *)(g_bar1_va + off) = (uint8_t)val; return; }
        if (width == 2) { *(volatile uint16_t *)(g_bar1_va + off) = (uint16_t)val; return; }
        *(volatile uint32_t *)(g_bar1_va + off) = val;
    }
#else
    if (width == 1) { x64_outb(port, (uint8_t)val); return; }
    if (width == 2) { x64_outw(port, (uint16_t)val); return; }
    x64_outd(port, val);
#endif
}

static uint32_t rtl_mmio_r(janus_bus_t *bus, uint32_t addr, int width) {
    (void)bus;
    if (!g_bar1_va || addr < g_bar1_guest || addr >= g_bar1_guest + 0x100u) return 0xFFFFFFFFu;
    uint32_t off = addr - g_bar1_guest;
    if (width == 1) return *(volatile uint8_t *)(g_bar1_va + off);
    if (width == 2) return *(volatile uint16_t *)(g_bar1_va + off);
    return *(volatile uint32_t *)(g_bar1_va + off);
}

static void rtl_mmio_w(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {
    (void)bus;
    if (!g_bar1_va || addr < g_bar1_guest || addr >= g_bar1_guest + 0x100u) return;
    uint32_t off = addr - g_bar1_guest;
    if (width == 1) { *(volatile uint8_t *)(g_bar1_va + off) = (uint8_t)val; return; }
    if (width == 2) { *(volatile uint16_t *)(g_bar1_va + off) = (uint16_t)val; return; }
    *(volatile uint32_t *)(g_bar1_va + off) = val;
}

static uint32_t rtl_bus_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)bus; return rtl_port_in(port, width);
}
static void rtl_bus_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)bus; rtl_port_out(port, val, width);
}

static uint8_t g_rtl_img_ram[RTL8139_IMAGE_SIZE];
static uint8_t g_rtl_stack_ram[0x10000];
static ja_dma_pool_t g_rtl_pool;

static uint32_t g_rtl_init_fn = 0, g_rtl_send_fn = 0, g_rtl_sendpkts_fn = 0, g_rtl_isr_fn = 0, g_rtl_dpc_fn = 0;
static uint32_t g_rtl_ctx = 0;
static uint32_t g_rtl_frame_va = 0, g_rtl_frame_len = 0;
static uint32_t g_rtl_shared_allocs = 0;

static void rtl_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    if (import_id == 0x0000FFu) { ja_x86_ret(c, 0, 3); return; }
    const char *full = (import_id < RTL8139_IMPORT_COUNT) ? rtl8139_import_names[import_id] : "";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "KeStallExecutionProcessor")) { ja_stall(ja_x86_arg(c, 0)); ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "READ_PORT_UCHAR"))  { ja_x86_ret(c, rtl_port_in((uint16_t)ja_x86_arg(c, 0), 1) & 0xFFu, 1); return; }
    if (ja_eq(fn, "READ_PORT_USHORT")) { ja_x86_ret(c, rtl_port_in((uint16_t)ja_x86_arg(c, 0), 2) & 0xFFFFu, 1); return; }
    if (ja_eq(fn, "READ_PORT_ULONG"))  { ja_x86_ret(c, rtl_port_in((uint16_t)ja_x86_arg(c, 0), 4), 1); return; }
    if (ja_eq(fn, "WRITE_PORT_UCHAR"))  { rtl_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1) & 0xFFu, 1); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "WRITE_PORT_USHORT")) { rtl_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1) & 0xFFFFu, 2); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "WRITE_PORT_ULONG"))  { rtl_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1), 4); ja_x86_ret(c, 0, 2); return; }

    if (ja_eq(fn, "NdisInitializeWrapper")) {
        janus_mem_w32(c->bus, ja_x86_arg(c, 0), g_rtl_pool.phys_base + 0x100u);
        ja_x86_ret(c, 0, 4); return;
    }
    if (ja_eq(fn, "NdisMRegisterMiniport")) {
        uint32_t ch = ja_x86_arg(c, 1), clen = ja_x86_arg(c, 2);
        g_rtl_dpc_fn  = janus_mem_r32(c->bus, ch + 24u);
        g_rtl_init_fn = janus_mem_r32(c->bus, ch + 28u);
        g_rtl_isr_fn  = janus_mem_r32(c->bus, ch + 32u);
        g_rtl_send_fn = janus_mem_r32(c->bus, ch + 48u);
        if (clen >= 68u) g_rtl_sendpkts_fn = janus_mem_r32(c->bus, ch + 64u);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisAllocateMemoryWithTag")) {
        uint32_t p_va = ja_x86_arg(c, 0), len = ja_x86_arg(c, 1);
        uint32_t va = ja_pool_alloc(&g_rtl_pool, len, 64u);
        janus_mem_w32(c->bus, p_va, va);
        ja_x86_ret(c, va ? 0u : 0xC000009Au, 3); return;
    }
    if (ja_eq(fn, "NdisFreeMemory")) { ja_x86_ret(c, 0, 3); return; }
    if (ja_eq(fn, "NdisOpenConfiguration")) {
        janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0);
        janus_mem_w32(c->bus, ja_x86_arg(c, 1), g_rtl_pool.phys_base + 0x200u);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisCloseConfiguration")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisReadConfiguration")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0xC0000001u); ja_x86_ret(c, 0, 5); return; }
    if (ja_eq(fn, "NdisReadNetworkAddress")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0xC0000001u); ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMSetAttributesEx")) { g_rtl_ctx = ja_x86_arg(c, 1); ja_x86_ret(c, 0, 5); return; }
    if (ja_eq(fn, "NdisMQueryAdapterResources")) {
        uint32_t p_st = ja_x86_arg(c, 0), rlist = ja_x86_arg(c, 2), p_bsz = ja_x86_arg(c, 3);
        if (!g_pci_found) { janus_mem_w32(c->bus, p_st, 0xC0000001u); ja_x86_ret(c, 0, 4); return; }
        uint32_t need = 56u, avail = p_bsz ? janus_mem_r32(c->bus, p_bsz) : 0u;
        if (p_bsz) janus_mem_w32(c->bus, p_bsz, need);
        if (!rlist || avail < need) { janus_mem_w32(c->bus, p_st, 0xC0010016u); ja_x86_ret(c, 0, 4); return; }
        janus_mem_w16(c->bus, rlist + 0u, 1u);
        janus_mem_w16(c->bus, rlist + 2u, 1u);
        janus_mem_w32(c->bus, rlist + 4u, 3u);
        uint32_t d0 = rlist + 8u;
        janus_mem_w8(c->bus, d0 + 0u, 1u); janus_mem_w8(c->bus, d0 + 1u, 1u); janus_mem_w16(c->bus, d0 + 2u, 1u);
        janus_mem_w32(c->bus, d0 + 4u, g_bar0_io); janus_mem_w32(c->bus, d0 + 8u, 0u); janus_mem_w32(c->bus, d0 + 12u, 0x100u);
        uint32_t d1 = rlist + 24u;
        janus_mem_w8(c->bus, d1 + 0u, 3u); janus_mem_w8(c->bus, d1 + 1u, 1u); janus_mem_w16(c->bus, d1 + 2u, 0u);
        janus_mem_w32(c->bus, d1 + 4u, g_bar1_guest); janus_mem_w32(c->bus, d1 + 8u, 0u); janus_mem_w32(c->bus, d1 + 12u, 0x100u);
        uint32_t d2 = rlist + 40u;
        janus_mem_w8(c->bus, d2 + 0u, 2u); janus_mem_w8(c->bus, d2 + 1u, 3u); janus_mem_w16(c->bus, d2 + 2u, 0u);
        janus_mem_w32(c->bus, d2 + 4u, g_irq_line); janus_mem_w32(c->bus, d2 + 8u, g_irq_line); janus_mem_w32(c->bus, d2 + 12u, 0xFFFFFFFFu);
        janus_mem_w32(c->bus, p_st, 0u);
        ja_x86_ret(c, 0, 4); return;
    }
    if (ja_eq(fn, "NdisReadPciSlotInformation")) {
        uint32_t off = ja_x86_arg(c, 2), buf = ja_x86_arg(c, 3), len = ja_x86_arg(c, 4);
        if (!g_pci_found) { ja_x86_ret(c, 0, 5); return; }
        for (uint32_t i = 0; i < len; ++i) {
            uint32_t dw = pci_cfg_r32(g_pci_bus, g_pci_dev, g_pci_fn, (off + i) & ~3u);
            janus_mem_w8(c->bus, buf + i, (uint8_t)((dw >> (((off + i) & 3u) * 8u)) & 0xFFu));
        }
        ja_x86_ret(c, len, 5); return;
    }
    if (ja_eq(fn, "NdisWritePciSlotInformation")) { ja_x86_ret(c, ja_x86_arg(c, 4), 5); return; }
    if (ja_eq(fn, "NdisMRegisterIoPortRange")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), ja_x86_arg(c, 2)); ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMDeregisterIoPortRange")) { ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMMapIoSpace")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), g_bar1_guest); ja_x86_ret(c, 0, 5); return; }
    if (ja_eq(fn, "NdisMUnmapIoSpace")) { ja_x86_ret(c, 0, 3); return; }
    if (ja_eq(fn, "NdisMAllocateMapRegisters")) { ja_x86_ret(c, 0, 5); return; }
    if (ja_eq(fn, "NdisMFreeMapRegisters")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisMAllocateSharedMemory")) {
        uint32_t len = ja_x86_arg(c, 1), p_va = ja_x86_arg(c, 3), p_pa = ja_x86_arg(c, 4);
        uint32_t va = ja_pool_alloc(&g_rtl_pool, len, 64u);
        g_rtl_shared_allocs++;
        if (p_va) janus_mem_w32(c->bus, p_va, va);
        if (p_pa) { janus_mem_w32(c->bus, p_pa + 0u, va); janus_mem_w32(c->bus, p_pa + 4u, 0u); }
        ja_x86_ret(c, 0, 5); return;
    }
    if (ja_eq(fn, "NdisMFreeSharedMemory")) { ja_x86_ret(c, 0, 6); return; }
    if (ja_eq(fn, "NdisMRegisterInterrupt")) { ja_x86_ret(c, 0, 7); return; }
    if (ja_eq(fn, "NdisMDeregisterInterrupt")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisMInitializeTimer")) { ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisSetTimer")) { ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "NdisMCancelTimer")) { janus_mem_w8(c->bus, ja_x86_arg(c, 1), 1u); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "NdisMRegisterAdapterShutdownHandler")) { ja_x86_ret(c, 0, 3); return; }
    if (ja_eq(fn, "NdisMDeregisterAdapterShutdownHandler")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisDprAcquireSpinLock") || ja_eq(fn, "NdisDprReleaseSpinLock") || ja_eq(fn, "NdisFreeSpinLock")) {
        ja_x86_ret(c, 0, 1); return;
    }
    if (ja_eq(fn, "NdisWriteErrorLogEntry")) {
        uint32_t ra = x86_pop32(c); c->r[X86_EAX] = 0; c->eip = ra; return;
    }
    if (ja_eq(fn, "NdisQueryBuffer")) {
        uint32_t p_va = ja_x86_arg(c, 1), p_len = ja_x86_arg(c, 2);
        if (p_va)  janus_mem_w32(c->bus, p_va, g_rtl_frame_va);
        if (p_len) janus_mem_w32(c->bus, p_len, g_rtl_frame_len);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisQueryBufferOffset")) {
        uint32_t p_off = ja_x86_arg(c, 1), p_len = ja_x86_arg(c, 2);
        if (p_off) janus_mem_w32(c->bus, p_off, 0u);
        if (p_len) janus_mem_w32(c->bus, p_len, g_rtl_frame_len);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NDIS_BUFFER_TO_SPAN_PAGES")) { ja_x86_ret(c, 1, 1); return; }
    if (ja_eq(fn, "NdisMSynchronizeWithInterrupt")) {
        uint32_t sfn = ja_x86_arg(c, 1), sctx = ja_x86_arg(c, 2);
        janus_x86_cpu_t sub; memcpy(&sub, c, sizeof(sub));
        x86_push32(&sub, sctx);
        rtl8139_call(&sub, sfn);
        c->block_count = sub.block_count;
        ja_x86_ret(c, sub.r[X86_EAX], 3); return;
    }
    ja_x86_ret(c, 0, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
#if JA_IS_ARM64
    ja_puts("[JANUS-AOT-ARM64] RTL8139 (x86-32 -> ARM64 PCI DMA) DriverEntry start\r\n");
#else
    ja_puts("[JANUS-AOT-X64] RTL8139 (x86-32 -> x64 PCI DMA) DriverEntry start\r\n");
#endif

    pci_scan_rtl8139();
    ja_puts("[JANUS-AOT-RTL8139] pci_found="); ja_hex32((uint32_t)g_pci_found);
    ja_puts(" bar0="); ja_hex32(g_bar0_io);
    ja_puts(" bar1="); ja_hex32((uint32_t)g_bar1_phys);
    ja_puts("\r\n");

    memcpy(g_rtl_img_ram, rtl8139_image_bytes, RTL8139_IMAGE_SIZE);
    ja_zero(g_rtl_stack_ram, sizeof(g_rtl_stack_ram));
    if (ja_pool_init(&g_rtl_pool, 0x100000u, 0x1000u) != 0) {
        ja_puts("[JANUS-AOT-RTL8139] DMA pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in    = rtl_bus_port_in;
    bus.port_out   = rtl_bus_port_out;
    bus.mmio_read  = rtl_mmio_r;
    bus.mmio_write = rtl_mmio_w;
    janus_bus_map(&bus, RTL8139_IMAGE_BASE, RTL8139_IMAGE_SIZE, g_rtl_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_rtl_pool.phys_base, g_rtl_pool.size, g_rtl_pool.host_va, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_bar1_guest, 0x100u, g_bar1_va, JANUS_MEM_MMIO);
    uint32_t stack_base = 0xE0000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_rtl_stack_ram), g_rtl_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = rtl_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_rtl_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, g_rtl_pool.phys_base + 0x40u);
    x86_push32(&cpu, g_rtl_pool.phys_base + 0x20u);
    rtl8139_call(&cpu, RTL8139_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t mb_va = ja_pool_alloc(&g_rtl_pool, 0x200u, 64u);
    for (uint32_t off = 0; off < 0x180u; off += 4u)
        janus_mem_w32(&bus, mb_va + off, JANUS_IMPORT_BASE | 0x0000FFu);

    uint32_t open_err = ja_pool_alloc(&g_rtl_pool, 4u, 64u);
    uint32_t sel_med  = ja_pool_alloc(&g_rtl_pool, 4u, 64u);
    uint32_t med_arr  = ja_pool_alloc(&g_rtl_pool, 16u, 64u);
    janus_mem_w32(&bus, med_arr, 0u);

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g_rtl_init_fn) {
        x86_push32(&cpu, g_rtl_pool.phys_base + 0x300u);
        x86_push32(&cpu, mb_va);
        x86_push32(&cpu, 1u);
        x86_push32(&cpu, med_arr);
        x86_push32(&cpu, sel_med);
        x86_push32(&cpu, open_err);
        rtl8139_call(&cpu, g_rtl_init_fn);
        init_rc = cpu.r[X86_EAX];
    }

    uint32_t send_ran = 0, tsad0 = 0, tsd0 = 0;
    if (g_pci_found && init_rc == 0u && (g_rtl_sendpkts_fn || g_rtl_send_fn)) {
        uint8_t mac[6];
        for (int i = 0; i < 6; ++i) mac[i] = (uint8_t)rtl_port_in((uint16_t)(g_bar0_io + i), 1);

        uint8_t frame[76];
        ja_zero(frame, sizeof(frame));
        for (int i = 0; i < 6; ++i) frame[i] = 0xFF;
        memcpy(frame + 6, mac, 6);
        frame[12] = 0x08; frame[13] = 0x06;
        frame[14] = 0x00; frame[15] = 0x01; frame[16] = 0x08; frame[17] = 0x00;
        frame[18] = 6; frame[19] = 4; frame[20] = 0x00; frame[21] = 0x01;
        memcpy(frame + 22, mac, 6);
        memcpy(frame + 42, JANUS_RTL_SENTINEL, ja_len(JANUS_RTL_SENTINEL));

        g_rtl_frame_len = sizeof(frame);
        g_rtl_frame_va = ja_pool_alloc(&g_rtl_pool, 128u, 64u);
        for (uint32_t i = 0; i < g_rtl_frame_len; ++i) janus_mem_w8(&bus, g_rtl_frame_va + i, frame[i]);

        uint32_t nbuf = ja_pool_alloc(&g_rtl_pool, 64u, 64u);
        uint32_t pkt  = ja_pool_alloc(&g_rtl_pool, 128u, 64u);
        janus_mem_w32(&bus, pkt + 0u, 1u);
        janus_mem_w32(&bus, pkt + 4u, g_rtl_frame_len);
        janus_mem_w32(&bus, pkt + 8u, nbuf);
        janus_mem_w32(&bus, pkt + 12u, nbuf);
        janus_mem_w32(&bus, pkt + 20u, 1u);

        if (g_rtl_sendpkts_fn) {
            uint32_t pkt_arr = ja_pool_alloc(&g_rtl_pool, 8u, 64u);
            janus_mem_w32(&bus, pkt_arr, pkt);
            x86_push32(&cpu, 1u);
            x86_push32(&cpu, pkt_arr);
            x86_push32(&cpu, g_rtl_ctx);
            rtl8139_call(&cpu, g_rtl_sendpkts_fn);
            send_ran = 1;
        } else {
            x86_push32(&cpu, 0u);
            x86_push32(&cpu, pkt);
            x86_push32(&cpu, g_rtl_ctx);
            rtl8139_call(&cpu, g_rtl_send_fn);
            send_ran = 1;
        }
        ja_stall(50);
        tsad0 = rtl_port_in((uint16_t)(g_bar0_io + 0x20), 4);
        tsd0  = rtl_port_in((uint16_t)(g_bar0_io + 0x10), 4);
    }

    ja_puts("[JANUS-AOT-RTL8139] de="); ja_hex32(de_rc);
    ja_puts(" init="); ja_hex32(init_rc);
    ja_puts(" send="); ja_hex32(send_ran);
    ja_puts(" tsad0="); ja_hex32(tsad0);
    ja_puts(" tsd0="); ja_hex32(tsd0);
    ja_puts(" shared="); ja_hex32(g_rtl_shared_allocs);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" sentinel="); ja_puts(JANUS_RTL_SENTINEL);
    ja_puts("\r\n");

    ja_pool_free(&g_rtl_pool);
    return 0;
}
'''


def _rtl_marker(target_arch: str) -> bytes:
    return b"JANUS-AOT-RTL8139-X64-CROSSING!" if target_arch == "x86_64" else b"JANUS-AOT-RTL8139-ARM64-CROSSING!"


def audit_rtl8139_sys(sys_path: str | Path, target_arch: str) -> RtlSysAudit:
    return audit_dual_isa_sys(sys_path, target_arch=target_arch, expected_marker=_rtl_marker(target_arch))


def build_rtl8139_sys(
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> RtlSysAudit:
    """Compile lifted x86-32 rtl8139.sys into a real PE32+ x86_64 OR arm64 Windows .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "RTL8139_EMBEDDED.H", name="rtl8139")
    lift = lift_x86_driver(drv, prefix="rtl8139", strict=True)
    stem = f"JANUS_AOT_RTL8139_{target_arch.upper()}_NT10_HVCI"
    return compile_dual_isa_sys(
        lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + RTL8139_BRIDGE_C,
        out_dir=out_dir,
        stem=stem,
        target_arch=target_arch,
        expected_marker=_rtl_marker(target_arch),
        opt_level=opt_level,
    )
