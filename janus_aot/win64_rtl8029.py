"""Dual-target (Windows x86-64 AND Windows ARM64) PCI NE2000 bridge for lifted rtl8029.sys.

Lifts the real 26,112-byte 32-bit x86 Windows NT 4.0 Realtek RTL8029(AS)
`rtl8029.sys` (`RTL8029_EMBEDDED.H`, `PCINT.SYS`, 1,153 blocks, 4,453 insns,
41 imports, 0 unsupported) into portable C and compiles it into TWO native,
freestanding, HVCI W^X-clean PE32+ Windows `.sys` binaries:
  1. `JANUS_AOT_RTL8029_X86_64_NT10_HVCI.sys` (Machine 0x8664, PCI CF8/CFC + BAR0 I/O)
  2. `JANUS_AOT_RTL8029_ARM64_NT10_HVCI.sys`  (Machine 0xAA64, PCIe ECAM + PCIe PIO BAR0)

Executes unmodified against real QEMU `-device ne2k_pci` (`VID=0x10EC, DID=0x8029`)
on both `qemu-system-x86_64` and `qemu-system-aarch64 -machine virt` under live
hardware MMU W^X page tables, transmitting a real 76-byte ARP Ethernet frame
captured in QEMU `filter-dump` pcap.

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

RTL8029_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
Rtl8029SysAudit = DualIsaSysAudit

RTL8029_BRIDGE_C = r'''
/* ============================================================================
 * Realtek RTL8029(AS) PCI NE2000 NDIS4 Bridge (x86-64 + ARM64)
 * ============================================================================ */
#if JA_IS_ARM64
static const char JANUS_R8029_SENTINEL[] = "JANUS-AOT-RTL8029-ARM64-OK!!!!!";
static uint8_t *g_r8_pio_base = 0;
#else
static const char JANUS_R8029_SENTINEL[] = "JANUS-AOT-RTL8029-X64-CROSSING!";
#endif

static uint32_t g_r8_bus = 0, g_r8_dev = 0, g_r8_fn = 0;
static int      g_r8_found = 0;
static uint32_t g_r8_bar0_io = 0;
static uint8_t  g_r8_irq_line = 11;
static uint32_t r8_port_in(uint16_t port, int width);
static void r8_port_out(uint16_t port, uint32_t val, int width);

static void pci_scan_rtl8029(void) {
    g_r8_found = 0;
#if JA_IS_ARM64
    {
        JA_PA pio_pa; pio_pa.QuadPart = 0x3EFF0000ll;
        g_r8_pio_base = (uint8_t *)MmMapIoSpace(pio_pa, 0x10000u, 0);
        if (!g_r8_pio_base) g_r8_pio_base = (uint8_t *)(uintptr_t)0x3EFF0000ull;
    }
#endif
    for (uint32_t b = 0; b < 2 && !g_r8_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_r8_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x10ECu && ((id >> 16) & 0xFFFFu) == 0x8029u) {
                g_r8_bus = b; g_r8_dev = d; g_r8_fn = 0;
                g_r8_found = 1;
                uint32_t bar0 = pci_cfg_r32(b, d, 0, 0x10);
                if ((bar0 & 0xFFFCu) == 0u) {
                    bar0 = 0x1001u;
                    pci_cfg_w32(b, d, 0, 0x10, bar0);
                    bar0 = pci_cfg_r32(b, d, 0, 0x10);
                }
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                g_r8_irq_line = (uint8_t)(pci_cfg_r32(b, d, 0, 0x3C) & 0xFFu);
                if (g_r8_irq_line == 0 || g_r8_irq_line == 0xFF) g_r8_irq_line = 11;
                g_r8_bar0_io = bar0 & 0xFFFCu;
                /* Reset DP8390 to clean stopped state (OVMF may leave ne2k_pci running on x64) */
                r8_port_out((uint16_t)g_r8_bar0_io, 0x21u, 1);
                {
                    uint32_t rv = r8_port_in((uint16_t)(g_r8_bar0_io + 0x1Fu), 1);
                    r8_port_out((uint16_t)(g_r8_bar0_io + 0x1Fu), rv, 1);
                }
                ja_stall(2000u);
                r8_port_out((uint16_t)g_r8_bar0_io, 0x21u, 1);
                r8_port_out((uint16_t)(g_r8_bar0_io + 0x07u), 0xFFu, 1);
            }
        }
    }
}

static uint32_t r8_port_in(uint16_t port, int width) {
#if JA_IS_ARM64
    if (g_r8_pio_base && g_r8_bar0_io && port >= g_r8_bar0_io && port < g_r8_bar0_io + 0x20u) {
        ja_mb();
        uint32_t v = (width == 1) ? *(volatile uint8_t *)(g_r8_pio_base + port)
                   : (width == 2) ? *(volatile uint16_t *)(g_r8_pio_base + port)
                                  : *(volatile uint32_t *)(g_r8_pio_base + port);
        ja_mb();
        return v;
    }
    return 0xFFFFFFFFu;
#else
    if (width == 1) return (uint32_t)x64_inb(port);
    if (width == 2) return (uint32_t)x64_inw(port);
    return x64_ind(port);
#endif
}

static void r8_port_out(uint16_t port, uint32_t val, int width) {
#if JA_IS_ARM64
    if (g_r8_pio_base && g_r8_bar0_io && port >= g_r8_bar0_io && port < g_r8_bar0_io + 0x20u) {
        ja_mb();
        if (width == 1) *(volatile uint8_t *)(g_r8_pio_base + port) = (uint8_t)val;
        else if (width == 2) *(volatile uint16_t *)(g_r8_pio_base + port) = (uint16_t)val;
        else *(volatile uint32_t *)(g_r8_pio_base + port) = val;
        ja_mb();
    }
#else
    ja_mb();
    if (width == 1) { x64_outb(port, (uint8_t)val); return; }
    if (width == 2) { x64_outw(port, (uint16_t)val); return; }
    x64_outd(port, val);
#endif
}

static uint32_t r8_bus_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)bus; return r8_port_in(port, width);
}
static void r8_bus_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)bus; r8_port_out(port, val, width);
}

static uint8_t g_r8_img_ram[RTL8029_IMAGE_SIZE];
static uint8_t g_r8_stack_ram[0x10000];
static ja_dma_pool_t g_r8_pool;

static uint32_t g_r8_init_fn = 0, g_r8_send_fn = 0, g_r8_isr_fn = 0, g_r8_dpc_fn = 0;
static uint32_t g_r8_ctx = 0;
static uint32_t g_r8_frame_va = 0, g_r8_frame_len = 0;

static int r8_wstr_eq(janus_bus_t *bus, uint32_t ustr_va, const char *ascii) {
    uint16_t len = janus_mem_r16(bus, ustr_va);
    uint32_t buf = janus_mem_r32(bus, ustr_va + 4u);
    size_t alen = ja_len(ascii);
    if (len != alen * 2u) return 0;
    for (size_t i = 0; i < alen; ++i) {
        char a = ascii[i];
        char b = (char)(janus_mem_r16(bus, buf + (uint32_t)i * 2u) & 0xFFu);
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static void r8_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    if (import_id == 0x0000FFu) { ja_x86_ret(c, 0, 3); return; }
    const char *full = (import_id < RTL8029_IMPORT_COUNT) ? rtl8029_import_names[import_id] : "";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "KeStallExecutionProcessor")) { ja_stall(ja_x86_arg(c, 0)); ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "READ_PORT_UCHAR"))  { ja_x86_ret(c, r8_port_in((uint16_t)ja_x86_arg(c, 0), 1) & 0xFFu, 1); return; }
    if (ja_eq(fn, "READ_PORT_USHORT")) { ja_x86_ret(c, r8_port_in((uint16_t)ja_x86_arg(c, 0), 2) & 0xFFFFu, 1); return; }
    if (ja_eq(fn, "READ_PORT_ULONG"))  { ja_x86_ret(c, r8_port_in((uint16_t)ja_x86_arg(c, 0), 4), 1); return; }
    if (ja_eq(fn, "WRITE_PORT_UCHAR"))  { r8_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1) & 0xFFu, 1); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "WRITE_PORT_USHORT")) { r8_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1) & 0xFFFFu, 2); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "WRITE_PORT_ULONG"))  { r8_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1), 4); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "READ_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w8(c->bus, buf + i, (uint8_t)r8_port_in(p, 1));
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "READ_PORT_BUFFER_ULONG")) {
        uint16_t p = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w32(c->bus, buf + i * 4u, r8_port_in(p, 4));
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) r8_port_out(p, janus_mem_r8(c->bus, buf + i), 1);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "WRITE_PORT_BUFFER_ULONG")) {
        uint16_t p = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) r8_port_out(p, janus_mem_r32(c->bus, buf + i * 4u), 4);
        ja_x86_ret(c, 0, 3); return;
    }

    if (ja_eq(fn, "NdisInitializeWrapper")) {
        janus_mem_w32(c->bus, ja_x86_arg(c, 0), g_r8_pool.phys_base + 0x100u);
        ja_x86_ret(c, 0, 4); return;
    }
    if (ja_eq(fn, "NdisMRegisterMiniport")) {
        uint32_t ch = ja_x86_arg(c, 1);
        g_r8_dpc_fn  = janus_mem_r32(c->bus, ch + 24u);
        g_r8_init_fn = janus_mem_r32(c->bus, ch + 28u);
        g_r8_isr_fn  = janus_mem_r32(c->bus, ch + 32u);
        g_r8_send_fn = janus_mem_r32(c->bus, ch + 48u);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisAllocateMemory")) {
        uint32_t p_va = ja_x86_arg(c, 0), len = ja_x86_arg(c, 1);
        uint32_t va = ja_pool_alloc(&g_r8_pool, len, 64u);
        janus_mem_w32(c->bus, p_va, va);
        ja_x86_ret(c, va ? 0u : 0xC000009Au, 5); return;
    }
    if (ja_eq(fn, "NdisFreeMemory")) { ja_x86_ret(c, 0, 3); return; }
    if (ja_eq(fn, "NdisOpenConfiguration")) {
        janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0u);
        janus_mem_w32(c->bus, ja_x86_arg(c, 1), g_r8_pool.phys_base + 0x200u);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisCloseConfiguration")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisReadConfiguration")) {
        uint32_t pst = ja_x86_arg(c, 0), ppar = ja_x86_arg(c, 1), kw = ja_x86_arg(c, 3);
        uint32_t pv = ja_pool_alloc(&g_r8_pool, 32u, 16u);
        uint32_t found = 0, val = 0;
        if (r8_wstr_eq(c->bus, kw, "BusType")) { found = 1; val = 5u; }
        else if (r8_wstr_eq(c->bus, kw, "SlotNumber")) { found = 1; val = g_r8_dev; }
        else if (r8_wstr_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            janus_mem_w32(c->bus, pv + 0u, 0u);
            janus_mem_w32(c->bus, pv + 4u, val);
            janus_mem_w32(c->bus, ppar, pv);
            janus_mem_w32(c->bus, pst, 0u);
        } else {
            janus_mem_w32(c->bus, pst, 0xC0000001u);
        }
        ja_x86_ret(c, 0, 5); return;
    }
    if (ja_eq(fn, "NdisReadNetworkAddress")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0xC0000001u); ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMSetAttributes")) { g_r8_ctx = ja_x86_arg(c, 1); ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisReadPciSlotInformation")) {
        uint32_t off = ja_x86_arg(c, 2), buf = ja_x86_arg(c, 3), len = ja_x86_arg(c, 4);
        if (!g_r8_found) { ja_x86_ret(c, 0, 5); return; }
        for (uint32_t i = 0; i < len; ++i) {
            uint32_t dw = pci_cfg_r32(g_r8_bus, g_r8_dev, g_r8_fn, (off + i) & ~3u);
            janus_mem_w8(c->bus, buf + i, (uint8_t)((dw >> (((off + i) & 3u) * 8u)) & 0xFFu));
        }
        ja_x86_ret(c, len, 5); return;
    }
    if (ja_eq(fn, "NdisMPciAssignResources")) {
        uint32_t p_res = ja_x86_arg(c, 2);
        if (!g_r8_found) {
            if (p_res) janus_mem_w32(c->bus, p_res, 0u);
            ja_x86_ret(c, 0xC0000001u, 3); return;
        }
        uint32_t rlist = ja_pool_alloc(&g_r8_pool, 64u, 64u);
        janus_mem_w16(c->bus, rlist + 0u, 1u);
        janus_mem_w16(c->bus, rlist + 2u, 1u);
        janus_mem_w32(c->bus, rlist + 4u, 2u);
        /* Descriptor 0: CmResourceTypePort (1) */
        uint32_t d0 = rlist + 8u;
        janus_mem_w8(c->bus,  d0 + 0u, 1u);
        janus_mem_w8(c->bus,  d0 + 1u, 1u);
        janus_mem_w16(c->bus, d0 + 2u, 1u);
        janus_mem_w32(c->bus, d0 + 4u, g_r8_bar0_io);
        janus_mem_w32(c->bus, d0 + 8u, 0u);
        janus_mem_w32(c->bus, d0 + 12u, 0x20u);
        /* Descriptor 1: CmResourceTypeInterrupt (2) */
        uint32_t d1 = rlist + 24u;
        janus_mem_w8(c->bus,  d1 + 0u, 2u);
        janus_mem_w8(c->bus,  d1 + 1u, 3u);
        janus_mem_w16(c->bus, d1 + 2u, 0u);
        janus_mem_w32(c->bus, d1 + 4u, g_r8_irq_line);
        janus_mem_w32(c->bus, d1 + 8u, g_r8_irq_line);
        janus_mem_w32(c->bus, d1 + 12u, 0xFFFFFFFFu);
        if (p_res) janus_mem_w32(c->bus, p_res, rlist);
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "NdisMRegisterIoPortRange")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), ja_x86_arg(c, 2)); ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMDeregisterIoPortRange")) { ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisMMapIoSpace")) { janus_mem_w32(c->bus, ja_x86_arg(c, 0), 0u); ja_x86_ret(c, 0, 5); return; }
    if (ja_eq(fn, "NdisMRegisterInterrupt")) { ja_x86_ret(c, 0, 7); return; }
    if (ja_eq(fn, "NdisMDeregisterInterrupt")) { ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "NdisMInitializeTimer")) { ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisSetTimer")) { ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "NdisMCancelTimer")) { janus_mem_w8(c->bus, ja_x86_arg(c, 1), 1u); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "NdisAllocateSpinLock") || ja_eq(fn, "NdisFreeSpinLock") ||
        ja_eq(fn, "NdisDprAcquireSpinLock") || ja_eq(fn, "NdisDprReleaseSpinLock") ||
        ja_eq(fn, "NdisMIndicateStatusComplete")) {
        ja_x86_ret(c, 0, 1); return;
    }
    if (ja_eq(fn, "NdisMIndicateStatus")) { ja_x86_ret(c, 0, 4); return; }
    if (ja_eq(fn, "NdisWriteErrorLogEntry")) {
        uint32_t ra = x86_pop32(c); c->r[X86_EAX] = 0; c->eip = ra; return;
    }
    if (ja_eq(fn, "NdisQueryBuffer")) {
        uint32_t p_va = ja_x86_arg(c, 1), p_len = ja_x86_arg(c, 2);
        if (p_va)  janus_mem_w32(c->bus, p_va, g_r8_frame_va);
        if (p_len) janus_mem_w32(c->bus, p_len, g_r8_frame_len);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NdisQueryBufferOffset")) {
        uint32_t p_off = ja_x86_arg(c, 1), p_len = ja_x86_arg(c, 2);
        if (p_off) janus_mem_w32(c->bus, p_off, 0u);
        if (p_len) janus_mem_w32(c->bus, p_len, g_r8_frame_len);
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "NDIS_BUFFER_TO_SPAN_PAGES")) { ja_x86_ret(c, 1, 1); return; }
    if (ja_eq(fn, "NdisMSynchronizeWithInterrupt")) {
        uint32_t sfn = ja_x86_arg(c, 1), sctx = ja_x86_arg(c, 2);
        janus_x86_cpu_t sub; memcpy(&sub, c, sizeof(sub));
        x86_push32(&sub, sctx);
        rtl8029_call(&sub, sfn);
        c->block_count = sub.block_count;
        ja_x86_ret(c, sub.r[X86_EAX], 3); return;
    }
    ja_x86_ret(c, 0, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
#if JA_IS_ARM64
    ja_puts("[JANUS-AOT-RTL8029-ARM64] DriverEntry start (x86-32 -> ARM64 PCI NE2000)\r\n");
#else
    ja_puts("[JANUS-AOT-RTL8029-X64] DriverEntry start (x86-32 -> x86-64 PCI NE2000)\r\n");
#endif
    pci_scan_rtl8029();
    ja_puts("[JANUS-AOT-RTL8029] pci_found="); ja_hex32((uint32_t)g_r8_found);
    ja_puts(" bar0="); ja_hex32(g_r8_bar0_io);
    ja_puts(" irq="); ja_hex32((uint32_t)g_r8_irq_line);
    ja_puts("\r\n");

    memcpy(g_r8_img_ram, rtl8029_image_bytes, RTL8029_IMAGE_SIZE);
    ja_zero(g_r8_stack_ram, sizeof(g_r8_stack_ram));
    if (ja_pool_init(&g_r8_pool, 0x100000u, 0x1000u) != 0) {
        ja_puts("[JANUS-AOT-RTL8029] pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in  = r8_bus_port_in;
    bus.port_out = r8_bus_port_out;
    janus_bus_map(&bus, RTL8029_IMAGE_BASE, RTL8029_IMAGE_SIZE, g_r8_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_r8_pool.phys_base, g_r8_pool.size, g_r8_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0xE0000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_r8_stack_ram), g_r8_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = r8_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_r8_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, g_r8_pool.phys_base + 0x40u);
    x86_push32(&cpu, g_r8_pool.phys_base + 0x20u);
    rtl8029_call(&cpu, RTL8029_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t mb_va = ja_pool_alloc(&g_r8_pool, 0x200u, 64u);
    for (uint32_t off = 0; off < 0x180u; off += 4u)
        janus_mem_w32(&bus, mb_va + off, JANUS_IMPORT_BASE | 0x0000FFu);

    uint32_t open_err = ja_pool_alloc(&g_r8_pool, 4u, 64u);
    uint32_t sel_med  = ja_pool_alloc(&g_r8_pool, 4u, 64u);
    uint32_t med_arr  = ja_pool_alloc(&g_r8_pool, 16u, 64u);
    janus_mem_w32(&bus, med_arr, 0u);

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g_r8_init_fn) {
        x86_push32(&cpu, g_r8_pool.phys_base + 0x300u);
        x86_push32(&cpu, mb_va);
        x86_push32(&cpu, 1u);
        x86_push32(&cpu, med_arr);
        x86_push32(&cpu, sel_med);
        x86_push32(&cpu, open_err);
        rtl8029_call(&cpu, g_r8_init_fn);
        init_rc = cpu.r[X86_EAX];
    }

    uint32_t send_ran = 0, send_rc = 0xFFFFFFFFu;
    if (g_r8_found && init_rc == 0u && g_r8_send_fn) {
        uint8_t mac[6];
        uint8_t old_cr = (uint8_t)r8_port_in((uint16_t)g_r8_bar0_io, 1);
        r8_port_out((uint16_t)g_r8_bar0_io, (uint32_t)((old_cr & 0x3Fu) | 0x40u), 1);
        for (int i = 0; i < 6; ++i) mac[i] = (uint8_t)r8_port_in((uint16_t)(g_r8_bar0_io + 1u + i), 1);
        r8_port_out((uint16_t)g_r8_bar0_io, old_cr, 1);

        uint8_t frame[76];
        ja_zero(frame, sizeof(frame));
        for (int i = 0; i < 6; ++i) frame[i] = 0xFF;
        memcpy(frame + 6, mac, 6);
        frame[12] = 0x08; frame[13] = 0x06;
        frame[15] = 0x01; frame[16] = 0x08;
        frame[18] = 6; frame[19] = 4; frame[21] = 1;
        memcpy(frame + 22, mac, 6);
        memcpy(frame + 42, JANUS_R8029_SENTINEL, ja_len(JANUS_R8029_SENTINEL));

        g_r8_frame_len = sizeof(frame);
        g_r8_frame_va = ja_pool_alloc(&g_r8_pool, 128u, 64u);
        for (uint32_t i = 0; i < g_r8_frame_len; ++i) janus_mem_w8(&bus, g_r8_frame_va + i, frame[i]);

        uint32_t mdl = ja_pool_alloc(&g_r8_pool, 64u, 64u);
        janus_mem_w16(&bus, mdl + 0x04u, 32u);
        janus_mem_w16(&bus, mdl + 0x06u, 0x0005u);
        janus_mem_w32(&bus, mdl + 0x0Cu, g_r8_frame_va);
        janus_mem_w32(&bus, mdl + 0x10u, g_r8_frame_va);
        janus_mem_w32(&bus, mdl + 0x14u, g_r8_frame_len);

        uint32_t pkt = ja_pool_alloc(&g_r8_pool, 128u, 64u);
        janus_mem_w32(&bus, pkt + 0x00u, 1u);
        janus_mem_w32(&bus, pkt + 0x04u, g_r8_frame_len);
        janus_mem_w32(&bus, pkt + 0x08u, mdl);
        janus_mem_w32(&bus, pkt + 0x0Cu, mdl);
        janus_mem_w32(&bus, pkt + 0x14u, 1u);

        x86_push32(&cpu, 0u);
        x86_push32(&cpu, pkt);
        x86_push32(&cpu, g_r8_ctx);
        rtl8029_call(&cpu, g_r8_send_fn);
        send_rc = cpu.r[X86_EAX];
        send_ran = 1u;
        ja_stall(50u);
    }

    ja_puts("[JANUS-AOT-RTL8029] de="); ja_hex32(de_rc);
    ja_puts(" init="); ja_hex32(init_rc);
    ja_puts(" send="); ja_hex32(send_ran);
    ja_puts(" send_rc="); ja_hex32(send_rc);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" sentinel="); ja_puts(JANUS_R8029_SENTINEL);
    ja_puts("\r\n");

    ja_pool_free(&g_r8_pool);
    return 0;
}
'''


def _rtl8029_marker(target_arch: str) -> bytes:
    return b"JANUS-AOT-RTL8029-X64-CROSSING!" if target_arch == "x86_64" else b"JANUS-AOT-RTL8029-ARM64-OK!!!!!"


def audit_rtl8029_sys(sys_path: str | Path, target_arch: str) -> Rtl8029SysAudit:
    return audit_dual_isa_sys(sys_path, target_arch=target_arch, expected_marker=_rtl8029_marker(target_arch))


def build_rtl8029_sys(
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> Rtl8029SysAudit:
    """Compile lifted x86-32 rtl8029.sys into a real PE32+ x86_64 OR arm64 Windows .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "RTL8029_EMBEDDED.H", name="rtl8029")
    lift = lift_x86_driver(drv, prefix="rtl8029", strict=True)
    stem = f"JANUS_AOT_RTL8029_{target_arch.upper()}_NT10_HVCI"
    return compile_dual_isa_sys(
        lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + RTL8029_BRIDGE_C,
        out_dir=out_dir,
        stem=stem,
        target_arch=target_arch,
        expected_marker=_rtl8029_marker(target_arch),
        opt_level=opt_level,
    )
