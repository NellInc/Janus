"""Dual-target (Windows x86-64 AND Windows ARM64) PCI Busmaster DMA SCSI bridge for lifted amsint.sys.

Lifts the real 13,280-byte 32-bit x86 Windows NT 4.0 AMD Am53c974 / PCscsi
`amsint.sys` (`AMSINT_EMBEDDED.H`) PCI SCSI miniport driver into portable C and
compiles it into TWO native, freestanding, HVCI W^X-clean PE32+ Windows `.sys`
binaries:
  1. `JANUS_AOT_AMSINT_X86_64_NT10_HVCI.sys` (Machine 0x8664, PCI CF8/CFC + BAR0 I/O + DMA)
  2. `JANUS_AOT_AMSINT_ARM64_NT10_HVCI.sys`  (Machine 0xAA64, PCIe ECAM + PCIe PIO + DMA)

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


AMSINT_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
AmsintSysAudit = DualIsaSysAudit

AMSINT_BRIDGE_C = r'''
/* ============================================================================
 * AMD Am53c974 SCSIPORT PCI Busmaster DMA Bridge (x86-64 + ARM64)
 * ============================================================================ */
#if JA_IS_ARM64
static const char JANUS_AMSINT_WRITE_SIG[] = "JANUS-AOT-AMSINT-WRITE-ARM64-OK!";
static uint32_t g_cf8_latch = 0;
static uint8_t *g_pio_base = 0;
#else
static const char JANUS_AMSINT_WRITE_SIG[] = "JANUS-AOT-AMSINT-WRITE-X64-XING!";
#endif

static uint32_t g_pci_bus = 0, g_pci_dev = 0, g_pci_fn = 0;
static int      g_pci_found = 0;
static uint32_t g_bar0_io = 0;
static uint8_t  g_irq_line = 11;
static uint8_t  g_pci_cfg[64];

static void pci_scan_am53c974(void) {
    g_pci_found = 0;
    ja_zero(g_pci_cfg, sizeof(g_pci_cfg));
#if JA_IS_ARM64
    {
        JA_PA pio_pa; pio_pa.QuadPart = 0x3EFF0000ll;
        g_pio_base = (uint8_t *)MmMapIoSpace(pio_pa, 0x10000u, 0);
        if (!g_pio_base) g_pio_base = (uint8_t *)(uintptr_t)0x3EFF0000ull;
    }
#endif
    for (uint32_t b = 0; b < 2 && !g_pci_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_pci_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x1022u && ((id >> 16) & 0xFFFFu) == 0x2020u) {
                g_pci_bus = b; g_pci_dev = d; g_pci_fn = 0;
                g_pci_found = 1;
                uint32_t bar0 = pci_cfg_r32(b, d, 0, 0x10);
                if ((bar0 & 0xFFFCu) == 0u) {
                    bar0 = 0x1001u;
                    pci_cfg_w32(b, d, 0, 0x10, bar0);
                    bar0 = pci_cfg_r32(b, d, 0, 0x10);
                }
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                g_irq_line = (uint8_t)(pci_cfg_r32(b, d, 0, 0x3C) & 0xFFu);
                if (g_irq_line == 0 || g_irq_line == 0xFF) g_irq_line = 11;
                g_bar0_io = bar0 & 0xFFFCu;
                for (uint32_t r = 0; r < 64u; r += 4u) {
                    uint32_t v = pci_cfg_r32(b, d, 0, r);
                    g_pci_cfg[r + 0] = (uint8_t)(v & 0xFFu);
                    g_pci_cfg[r + 1] = (uint8_t)((v >> 8) & 0xFFu);
                    g_pci_cfg[r + 2] = (uint8_t)((v >> 16) & 0xFFu);
                    g_pci_cfg[r + 3] = (uint8_t)((v >> 24) & 0xFFu);
                }
            }
        }
    }
}

/* Am53c974 + PCI CF8/CFC port access:
 * x64: native x86 in/out; ARM64: CF8/CFC -> ECAM (0x4010000000), BAR0 -> virt PCIe PIO (0x3EFF0000) */
static uint32_t am_port_in(uint16_t port, int width) {
#if JA_IS_ARM64
    if (port == 0xCF8u) return g_cf8_latch;
    if (port >= 0xCFCu && port <= 0xCFFu) {
        if (!(g_cf8_latch & 0x80000000u)) return 0xFFFFFFFFu;
        uint32_t b = (g_cf8_latch >> 16) & 0xFFu, d = (g_cf8_latch >> 11) & 0x1Fu;
        uint32_t f = (g_cf8_latch >> 8) & 0x07u, r = g_cf8_latch & 0xFCu;
        uint32_t v = pci_cfg_r32(b, d, f, r) >> ((uint32_t)(port - 0xCFCu) * 8u);
        if (width == 1) return v & 0xFFu;
        if (width == 2) return v & 0xFFFFu;
        return v;
    }
    if (g_pio_base && g_bar0_io && port >= g_bar0_io && port < g_bar0_io + 0x80u) {
        ja_mb();
        uint32_t v = (width == 1) ? *(volatile uint8_t *)(g_pio_base + port)
                   : (width == 2) ? *(volatile uint16_t *)(g_pio_base + port)
                                  : *(volatile uint32_t *)(g_pio_base + port);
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

static void am_port_out(uint16_t port, uint32_t val, int width) {
#if JA_IS_ARM64
    if (port == 0xCF8u && width == 4) { g_cf8_latch = val; return; }
    if (port >= 0xCFCu && port <= 0xCFFu) {
        if (!(g_cf8_latch & 0x80000000u)) return;
        uint32_t b = (g_cf8_latch >> 16) & 0xFFu, d = (g_cf8_latch >> 11) & 0x1Fu;
        uint32_t f = (g_cf8_latch >> 8) & 0x07u, r = g_cf8_latch & 0xFCu;
        if (width == 4) {
            pci_cfg_w32(b, d, f, r, val);
        } else {
            uint32_t cur = pci_cfg_r32(b, d, f, r);
            uint32_t sh = (uint32_t)(port - 0xCFCu) * 8u;
            uint32_t m = (width == 1) ? 0xFFu : 0xFFFFu;
            pci_cfg_w32(b, d, f, r, (cur & ~(m << sh)) | ((val & m) << sh));
        }
        return;
    }
    if (g_pio_base && g_bar0_io && port >= g_bar0_io && port < g_bar0_io + 0x80u) {
        ja_mb();
        if (width == 1) *(volatile uint8_t *)(g_pio_base + port) = (uint8_t)val;
        else if (width == 2) *(volatile uint16_t *)(g_pio_base + port) = (uint16_t)val;
        else *(volatile uint32_t *)(g_pio_base + port) = val;
        ja_mb();
    }
#else
    ja_mb();
    if (width == 1) { x64_outb(port, (uint8_t)val); return; }
    if (width == 2) { x64_outw(port, (uint16_t)val); return; }
    x64_outd(port, val);
#endif
}

static uint32_t am_bus_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)bus; return am_port_in(port, width);
}
static void am_bus_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)bus; am_port_out(port, val, width);
}

static uint8_t g_am_img_ram[AMSINT_IMAGE_SIZE];
static uint8_t g_am_stack_ram[0x10000];
static ja_dma_pool_t g_am_pool;

static uint32_t g_am_hw_init = 0, g_am_hw_startio = 0, g_am_hw_intr = 0, g_am_hw_find = 0;
static uint32_t g_am_dev_ext = 0, g_am_dev_ext_sz = 0, g_am_lu_ext_sz = 0, g_am_srb_ext_sz = 0;
static uint32_t g_am_find_rc = 0xFFFFFFFFu, g_am_init_rc = 0xFFFFFFFFu;
static uint32_t g_am_active_srb = 0, g_am_completed_srb = 0, g_am_completed_st = 0xFFu;
static uint32_t g_am_uncached = 0, g_am_irq_calls = 0;
static uint32_t g_am_lu_exts[8];

static void amsint_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    const char *full = (import_id < AMSINT_IMPORT_COUNT) ? amsint_import_names[import_id] : "";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "ScsiPortReadPortUchar"))  { ja_x86_ret(c, am_port_in((uint16_t)ja_x86_arg(c, 0), 1), 1); return; }
    if (ja_eq(fn, "ScsiPortReadPortUlong"))  { ja_x86_ret(c, am_port_in((uint16_t)ja_x86_arg(c, 0), 4), 1); return; }
    if (ja_eq(fn, "ScsiPortWritePortUchar")) { am_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1), 1); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "ScsiPortWritePortUlong")) { am_port_out((uint16_t)ja_x86_arg(c, 0), ja_x86_arg(c, 1), 4); ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "ScsiPortReadPortBufferUchar")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w8(c->bus, buf + i, (uint8_t)am_port_in(port, 1));
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "ScsiPortStallExecution")) { ja_stall(ja_x86_arg(c, 0)); ja_x86_ret(c, 0, 1); return; }
    if (ja_eq(fn, "ScsiPortGetDeviceBase")) { ja_x86_ret(c, ja_x86_arg(c, 6) ? ja_x86_arg(c, 3) : 0u, 7); return; }
    if (ja_eq(fn, "ScsiPortFreeDeviceBase")) { ja_x86_ret(c, 0, 2); return; }
    if (ja_eq(fn, "ScsiPortConvertUlongToPhysicalAddress")) { c->r[X86_EDX] = 0; ja_x86_ret(c, ja_x86_arg(c, 0), 1); return; }
    if (ja_eq(fn, "ScsiPortGetUncachedExtension")) {
        uint32_t sz = ja_x86_arg(c, 2);
        if (!g_am_uncached) g_am_uncached = ja_pool_alloc(&g_am_pool, sz ? sz : 0x4000u, 256u);
        ja_x86_ret(c, g_am_uncached, 3); return;
    }
    if (ja_eq(fn, "ScsiPortGetPhysicalAddress")) {
        uint32_t va = ja_x86_arg(c, 2), p_len = ja_x86_arg(c, 3), contig = 0x10000u;
        if (va >= g_am_pool.phys_base && va < g_am_pool.phys_base + g_am_pool.size)
            contig = (g_am_pool.phys_base + g_am_pool.size) - va;
        if (p_len) janus_mem_w32(c->bus, p_len, contig);
        c->r[X86_EDX] = 0;
        ja_x86_ret(c, va, 4); return;
    }
    if (ja_eq(fn, "ScsiPortGetVirtualAddress")) { ja_x86_ret(c, ja_x86_arg(c, 1), 3); return; }
    if (ja_eq(fn, "ScsiPortGetBusData")) {
        uint32_t buf = ja_x86_arg(c, 4), len = ja_x86_arg(c, 5);
        uint32_t n = (len > sizeof(g_pci_cfg)) ? (uint32_t)sizeof(g_pci_cfg) : len;
        for (uint32_t i = 0; i < n; ++i) janus_mem_w8(c->bus, buf + i, g_pci_cfg[i]);
        ja_x86_ret(c, n, 6); return;
    }
    if (ja_eq(fn, "ScsiPortGetLogicalUnit")) {
        uint32_t tid = ja_x86_arg(c, 2) & 7u;
        if (!g_am_lu_exts[tid]) g_am_lu_exts[tid] = ja_pool_alloc(&g_am_pool, g_am_lu_ext_sz ? g_am_lu_ext_sz : 64u, 32u);
        ja_x86_ret(c, g_am_lu_exts[tid], 4); return;
    }
    if (ja_eq(fn, "ScsiPortGetSrb")) { ja_x86_ret(c, g_am_active_srb, 5); return; }
    if (ja_eq(fn, "ScsiPortReadRegisterBufferUchar")) {
        uint32_t reg = ja_x86_arg(c, 0), dst = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) {
            uint8_t b = (reg >= g_am_pool.phys_base && reg + i < g_am_pool.phys_base + g_am_pool.size)
                        ? janus_mem_r8(c->bus, reg + i) : 0u;
            janus_mem_w8(c->bus, dst + i, b);
        }
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "ScsiPortWriteRegisterBufferUchar")) {
        uint32_t reg = ja_x86_arg(c, 0), src = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) {
            if (reg >= g_am_pool.phys_base && reg + i < g_am_pool.phys_base + g_am_pool.size)
                janus_mem_w8(c->bus, reg + i, janus_mem_r8(c->bus, src + i));
        }
        ja_x86_ret(c, 0, 3); return;
    }
    if (ja_eq(fn, "ScsiPortLogError")) { ja_x86_ret(c, 0, 7); return; }
    if (ja_eq(fn, "ScsiPortCompleteRequest")) {
        g_am_completed_srb = 1u;
        g_am_completed_st = ja_x86_arg(c, 4) & 0xFFu;
        ja_x86_ret(c, 0, 5); return;
    }
    if (ja_eq(fn, "ScsiPortNotification")) {
        uint32_t nt = ja_x86_arg(c, 0);
        if (nt == 0u) {
            uint32_t srb = ja_x86_arg(c, 2);
            g_am_completed_srb = srb;
            g_am_completed_st = janus_mem_r8(c->bus, srb + 3u);
        }
        uint32_t ra = x86_pop32(c); c->r[X86_EAX] = 0; c->eip = ra; return;
    }
    if (ja_eq(fn, "ScsiPortInitialize")) {
        uint32_t hwid = ja_x86_arg(c, 2), hwctx = ja_x86_arg(c, 3);
        if (!g_pci_found || g_am_find_rc == 1u) { ja_x86_ret(c, 0xC000000Eu, 4); return; }
        g_am_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_am_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_am_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_am_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_am_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_am_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_am_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_am_dev_ext = ja_pool_alloc(&g_am_pool, g_am_dev_ext_sz ? g_am_dev_ext_sz : 4096u, 64u);
        uint32_t cfg = ja_pool_alloc(&g_am_pool, 512u, 64u);
        uint32_t ar  = ja_pool_alloc(&g_am_pool, 64u, 64u);
        uint32_t ag  = ja_pool_alloc(&g_am_pool, 16u, 16u);

        janus_mem_w32(c->bus, ar + 0x00u, g_bar0_io);
        janus_mem_w32(c->bus, ar + 0x04u, 0u);
        janus_mem_w32(c->bus, ar + 0x08u, 0x80u);
        janus_mem_w8(c->bus,  ar + 0x0Cu, 0u);

        janus_mem_w32(c->bus, cfg + 0x00u, 0x84u);
        janus_mem_w32(c->bus, cfg + 0x04u, g_pci_bus);
        janus_mem_w32(c->bus, cfg + 0x08u, 5u);
        janus_mem_w32(c->bus, cfg + 0x0Cu, g_irq_line);
        janus_mem_w32(c->bus, cfg + 0x10u, g_irq_line);
        janus_mem_w32(c->bus, cfg + 0x14u, 0u);
        janus_mem_w32(c->bus, cfg + 0x18u, 0x10000u);
        janus_mem_w32(c->bus, cfg + 0x1Cu, 17u);
        janus_mem_w32(c->bus, cfg + 0x34u, 1u);
        janus_mem_w32(c->bus, cfg + 0x38u, ar);
        janus_mem_w8(c->bus,  cfg + 0x40u, 1u);
        janus_mem_w8(c->bus,  cfg + 0x41u, 7u);
        janus_mem_w8(c->bus,  cfg + 0x49u, 1u);
        janus_mem_w8(c->bus,  cfg + 0x4Au, 1u);
        janus_mem_w8(c->bus,  cfg + 0x4Du, 1u);
        janus_mem_w8(c->bus,  cfg + 0x4Fu, 1u);
        janus_mem_w8(c->bus,  cfg + 0x51u, 1u);
        janus_mem_w8(c->bus,  cfg + 0x59u, 8u);
        janus_mem_w32(c->bus, cfg + 0x5Cu, (g_pci_dev & 0x1Fu) | ((g_pci_fn & 7u) << 5));
        janus_mem_w8(c->bus,  cfg + 0x62u, 1u);

        janus_x86_cpu_t sub; memcpy(&sub, c, sizeof(sub));
        x86_push32(&sub, ag);
        x86_push32(&sub, cfg);
        x86_push32(&sub, 0u);
        x86_push32(&sub, 0u);
        x86_push32(&sub, hwctx);
        x86_push32(&sub, g_am_dev_ext);
        amsint_call(&sub, g_am_hw_find);
        g_am_find_rc = sub.r[X86_EAX];
        ja_puts("[JANUS-AOT-AMSINT] HwFindAdapter rc="); ja_hex32(g_am_find_rc);
        ja_puts(" blks="); ja_hex32((uint32_t)sub.block_count); ja_puts("\r\n");

        if (g_am_find_rc == 1u && g_am_hw_init) {
            x86_push32(&sub, g_am_dev_ext);
            amsint_call(&sub, g_am_hw_init);
            g_am_init_rc = sub.r[X86_EAX] & 0xFFu;
            ja_puts("[JANUS-AOT-AMSINT] HwInitialize rc="); ja_hex32(g_am_init_rc); ja_puts("\r\n");
        }
        c->block_count = sub.block_count;
        ja_x86_ret(c, (g_am_find_rc == 1u) ? 0u : 0xC000000Eu, 4); return;
    }
    ja_x86_ret(c, 0, 0);
}

static uint32_t amsint_run_srb(janus_x86_cpu_t *cpu, janus_bus_t *bus, uint8_t opcode, uint32_t lba,
                               uint32_t flags, uint32_t buf_va, uint32_t xfer_len, uint8_t cdb_len) {
    uint32_t srb   = ja_pool_alloc(&g_am_pool, 64u, 64u);
    uint32_t sense = ja_pool_alloc(&g_am_pool, 32u, 32u);
    uint32_t ext   = ja_pool_alloc(&g_am_pool, g_am_srb_ext_sz ? g_am_srb_ext_sz : 128u, 64u);

    janus_mem_w16(bus, srb + 0x00u, 0x40u);
    janus_mem_w8(bus,  srb + 0x02u, 0x00u);
    janus_mem_w8(bus,  srb + 0x05u, 0u);
    janus_mem_w8(bus,  srb + 0x06u, 0u);
    janus_mem_w8(bus,  srb + 0x07u, 0u);
    janus_mem_w8(bus,  srb + 0x0Au, cdb_len);
    janus_mem_w8(bus,  srb + 0x0Bu, 18u);
    janus_mem_w32(bus, srb + 0x0Cu, flags);
    janus_mem_w32(bus, srb + 0x10u, xfer_len);
    janus_mem_w32(bus, srb + 0x14u, 10u);
    janus_mem_w32(bus, srb + 0x18u, buf_va);
    janus_mem_w32(bus, srb + 0x1Cu, sense);
    janus_mem_w32(bus, srb + 0x28u, ext);
    janus_mem_w8(bus,  srb + 0x30u, opcode);
    if (cdb_len == 6u) {
        janus_mem_w8(bus, srb + 0x34u, (uint8_t)xfer_len);
    } else {
        janus_mem_w8(bus, srb + 0x32u, (uint8_t)(lba >> 24));
        janus_mem_w8(bus, srb + 0x33u, (uint8_t)(lba >> 16));
        janus_mem_w8(bus, srb + 0x34u, (uint8_t)(lba >> 8));
        janus_mem_w8(bus, srb + 0x35u, (uint8_t)(lba & 0xFFu));
        janus_mem_w8(bus, srb + 0x38u, 0x01u);
    }

    g_am_active_srb = srb;
    g_am_completed_srb = 0; g_am_completed_st = 0xFFu;
    ja_mb();
    x86_push32(cpu, srb);
    x86_push32(cpu, g_am_dev_ext);
    amsint_call(cpu, g_am_hw_startio);

    for (uint32_t i = 0; i < 4000u && g_am_completed_srb == 0u; ++i) {
        uint32_t dstat = am_port_in((uint16_t)(g_bar0_io + 0x54u), 4);
        uint32_t estat = am_port_in((uint16_t)(g_bar0_io + 0x10u), 1);
        if ((dstat & 0x57u) || (estat & 0x80u)) {
            g_am_irq_calls++;
            x86_push32(cpu, g_am_dev_ext);
            amsint_call(cpu, g_am_hw_intr);
        } else {
            ja_stall(5u);
        }
    }
    ja_mb();
    return g_am_completed_st;
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
#if JA_IS_ARM64
    ja_puts("[JANUS-AOT-AMSINT-ARM64] DriverEntry start (x86-32 -> ARM64 PCI SCSI DMA)\r\n");
#else
    ja_puts("[JANUS-AOT-AMSINT-X64] DriverEntry start (x86-32 -> x86-64 PCI SCSI DMA)\r\n");
#endif
    pci_scan_am53c974();
    ja_puts("[JANUS-AOT-AMSINT] pci_found="); ja_hex32((uint32_t)g_pci_found);
    ja_puts(" bar0="); ja_hex32(g_bar0_io);
    ja_puts(" irq="); ja_hex32((uint32_t)g_irq_line);
    ja_puts("\r\n");

    memcpy(g_am_img_ram, amsint_image_bytes, AMSINT_IMAGE_SIZE);
    ja_zero(g_am_stack_ram, sizeof(g_am_stack_ram));
    if (ja_pool_init(&g_am_pool, 0x80000u, 0x100u) != 0) {
        ja_puts("[JANUS-AOT-AMSINT] pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in  = am_bus_port_in;
    bus.port_out = am_bus_port_out;
    janus_bus_map(&bus, AMSINT_IMAGE_BASE, AMSINT_IMAGE_SIZE, g_am_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_am_pool.phys_base, g_am_pool.size, g_am_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_am_stack_ram), g_am_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = amsint_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_am_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, 0u);
    x86_push32(&cpu, 0x11110000u);
    amsint_call(&cpu, AMSINT_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t inq_st = 0xFFu, rd_st = 0xFFu, wr_st = 0xFFu;
    char read_ascii[33];
    ja_zero(read_ascii, sizeof(read_ascii));

    if (g_pci_found && g_am_find_rc == 1u && g_am_hw_startio && g_am_hw_intr) {
        uint32_t ibuf = ja_pool_alloc(&g_am_pool, 64u, 64u);
        inq_st = amsint_run_srb(&cpu, &bus, 0x12u, 0u, 0x4Cu, ibuf, 36u, 6u);
        (void)amsint_run_srb(&cpu, &bus, 0x00u, 0u, 0x0Cu, 0u, 0u, 6u);

        uint32_t rbuf = ja_pool_alloc(&g_am_pool, 512u, 64u);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, rbuf + i, 0u);
        rd_st = amsint_run_srb(&cpu, &bus, 0x28u, 1u, 0x4Cu, rbuf, 512u, 10u);
        for (uint32_t i = 0; i < 32u; ++i) {
            uint8_t b = janus_mem_r8(&bus, rbuf + i);
            read_ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
        }
        read_ascii[32] = '\0';

        uint32_t wbuf = ja_pool_alloc(&g_am_pool, 512u, 64u);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, wbuf + i, 0u);
        size_t slen = ja_len(JANUS_AMSINT_WRITE_SIG);
        for (size_t i = 0; i < slen; ++i) janus_mem_w8(&bus, wbuf + (uint32_t)i, (uint8_t)JANUS_AMSINT_WRITE_SIG[i]);
        wr_st = amsint_run_srb(&cpu, &bus, 0x2Au, 7u, 0x8Cu, wbuf, 512u, 10u);
    }

    ja_puts("[JANUS-AOT-AMSINT] de="); ja_hex32(de_rc);
    ja_puts(" find="); ja_hex32(g_am_find_rc);
    ja_puts(" init="); ja_hex32(g_am_init_rc);
    ja_puts(" inq_st="); ja_hex32(inq_st);
    ja_puts(" rd_st="); ja_hex32(rd_st);
    ja_puts(" wr_st="); ja_hex32(wr_st);
    ja_puts(" irqs="); ja_hex32(g_am_irq_calls);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" lba1="); ja_puts(read_ascii);
    ja_puts(" wsig="); ja_puts(JANUS_AMSINT_WRITE_SIG);
    ja_puts("\r\n");

    ja_pool_free(&g_am_pool);
    return 0;
}
'''


def _amsint_marker(target_arch: str) -> bytes:
    return b"JANUS-AOT-AMSINT-WRITE-X64-XING!" if target_arch == "x86_64" else b"JANUS-AOT-AMSINT-WRITE-ARM64-OK!"


def audit_amsint_sys(sys_path: str | Path, target_arch: str) -> AmsintSysAudit:
    return audit_dual_isa_sys(sys_path, target_arch=target_arch, expected_marker=_amsint_marker(target_arch))


def build_amsint_sys(
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> AmsintSysAudit:
    """Compile lifted x86-32 amsint.sys into a real PE32+ x86_64 OR arm64 Windows .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "AMSINT_EMBEDDED.H", name="amsint")
    lift = lift_x86_driver(drv, prefix="amsint", strict=True)
    stem = f"JANUS_AOT_AMSINT_{target_arch.upper()}_NT10_HVCI"
    return compile_dual_isa_sys(
        lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + AMSINT_BRIDGE_C,
        out_dir=out_dir,
        stem=stem,
        target_arch=target_arch,
        expected_marker=_amsint_marker(target_arch),
        opt_level=opt_level,
    )
