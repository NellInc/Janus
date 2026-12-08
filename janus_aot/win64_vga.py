"""Dual-target (Windows x86-64 AND Windows ARM64) VideoPort (VIDEOPRT.SYS) bridge for lifted 32-bit vga.sys.

Lifts the real 20,992-byte 32-bit x86 Windows `vga.sys` (`VGA_EMBEDDED.H`) display
miniport driver into portable C and compiles it on `win64_kernel.py` into TWO native,
freestanding, HVCI W^X-clean PE32+ Windows `.sys` binaries:
  1. `JANUS_AOT_VGA_X64_NT10_HVCI.sys`   (Machine 0x8664, `-O2`, 5 ntoskrnl imports, ISA VGA `0x3B0..0x3DF` + `0xA0000` VRAM)
  2. `JANUS_AOT_VGA_ARM64_NT10_HVCI.sys` (Machine 0xAA64, `-O2`, 5 ntoskrnl imports, PCIe ECAM `1234:1111` BAR2 MMIO `+0x400` VGA ports + BAR0 VRAM)

Executes unmodified on real `qemu-system-x86_64 -machine pc -vga std` AND real
`qemu-system-aarch64 -machine virt -device VGA` under live Ring-0 / EL1 hardware
MMU W^X page tables:
  1. `GsDriverEntry` (seeding `/GS` cookie from `KeTickCount`) -> `DriverEntry`
     -> `VideoPortInitialize` -> `HwFindAdapter` -> `VgaIsPresent` (probes real
     QEMU VGA hardware ports `0x3CE`/`0x3CF` & `0x3C4`/`0x3C5`; fails with
     `ERROR_DEV_NOT_EXIST=0x37` on `-vga none` / absent VGA negative control!).
  2. `HwInitialize` initializes VGA mode tables.
  3. `HwStartIO(IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES)` queries available modes.
  4. `HwStartIO(IOCTL_VIDEO_SET_CURRENT_MODE, mode 2)` sets mode 2 (standard
     VGA 640x480x16) and programs real VGA hardware ports via `VgaInterpretCmdStream`.
  5. `HwStartIO(IOCTL_VIDEO_SET_COLOR_REGISTERS)` programs a 4-entry (12-byte)
     custom 6-bit RGB palette sentinel into real QEMU VGA RAMDAC (`0x3C8`/`0x3C9`).
  6. Hardware readback directly from QEMU VGA DAC Read port `0x3C7`/`0x3C9`
     verifies all 12 RGB bytes outside the lifted guest, plus live VGA VRAM
     (`0xA0000` / PCIe BAR0) readback of the architecture-specific sentinel.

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


VGA_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
VgaSysAudit = DualIsaSysAudit
VGA_EXPECTED_MARKER = b"JANUS-AOT-VGA-VRAM-X64-CROSSING!"
VGA_EXPECTED_MARKER_ARM64 = b"JANUS-AOT-VGA-VRAM-ARM64-OK!!!!!"

VGA_BRIDGE_C = r'''
/* ============================================================================
 * VGA VideoPort (VIDEOPRT.SYS) Bridge (x86-64 + ARM64)
 * ============================================================================ */
#if JA_IS_ARM64
static const char JANUS_VGA_VRAM_SENTINEL[] = "JANUS-AOT-VGA-VRAM-ARM64-OK!!!!!";
#else
static const char JANUS_VGA_VRAM_SENTINEL[] = "JANUS-AOT-VGA-VRAM-X64-CROSSING!";
#endif

/* 4-entry (12-byte) 6-bit RGB VGA RAMDAC signature programmed via lifted vga.sys */
static const uint8_t JANUS_VGA_DAC_SIG[12] = {
    0x15u, 0x2Au, 0x33u,
    0x0Au, 0x3Fu, 0x1Cu,
    0x31u, 0x12u, 0x2Du,
    0x24u, 0x09u, 0x37u
};

static uint8_t g_vga_img_ram[VGA_IMAGE_SIZE];
static uint8_t g_vga_stack_ram[0x10000];
static ja_dma_pool_t g_vga_pool;
static janus_bus_t *g_vga_bus = 0;

static uint32_t g_vga_hw_find = 0, g_vga_hw_init = 0, g_vga_hw_startio = 0;
static uint32_t g_vga_dev_ext = 0, g_vga_dev_ext_sz = 0;
static uint32_t g_vga_find_rc = 0xFFFFFFFFu, g_vga_init_rc = 0xFFFFFFFFu;
static uint32_t g_vga_vram_mapped = 0;
static uint8_t *g_vga_vram_host = 0;

#if JA_IS_ARM64
static int      g_vga_pci_found = 0;
static uint64_t g_vga_bar0_phys = 0;
static uint64_t g_vga_bar2_phys = 0;
static uint8_t *g_vga_mmio_va   = 0;

static void vga_pci_scan_arm64(void) {
    g_vga_pci_found = 0;
    for (uint32_t b = 0; b < 2 && !g_vga_pci_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_vga_pci_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x1234u && ((id >> 16) & 0xFFFFu) == 0x1111u) {
                g_vga_pci_found = 1;
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                uint32_t b0 = pci_cfg_r32(b, d, 0, 0x10);
                uint64_t pa0 = (uint64_t)(b0 & ~0xFu);
                if ((b0 & 0x6u) == 0x4u) pa0 |= ((uint64_t)pci_cfg_r32(b, d, 0, 0x14)) << 32;
                g_vga_bar0_phys = pa0;
                uint32_t b2 = pci_cfg_r32(b, d, 0, 0x18);
                uint64_t pa2 = (uint64_t)(b2 & ~0xFu);
                if ((b2 & 0x6u) == 0x4u) pa2 |= ((uint64_t)pci_cfg_r32(b, d, 0, 0x1C)) << 32;
                g_vga_bar2_phys = pa2;
                if (pa2) {
                    JA_PA mp; mp.QuadPart = (int64_t)pa2;
                    g_vga_mmio_va = (uint8_t *)MmMapIoSpace(mp, 0x1000u, 0);
                    if (!g_vga_mmio_va) g_vga_mmio_va = (uint8_t *)(uintptr_t)pa2;
                }
            }
        }
    }
}

static uint8_t vga_inb(uint16_t port) {
    if (g_vga_mmio_va && port >= 0x3C0u && port <= 0x3DFu) {
        return *(volatile uint8_t *)(g_vga_mmio_va + 0x400u + (port - 0x3C0u));
    }
    return 0xFFu;
}
static uint16_t vga_inw(uint16_t port) {
    return (uint16_t)vga_inb(port) | ((uint16_t)vga_inb((uint16_t)(port + 1u)) << 8);
}
static uint32_t vga_ind(uint16_t port) {
    return (uint32_t)vga_inw(port) | ((uint32_t)vga_inw((uint16_t)(port + 2u)) << 16);
}
static void vga_outb(uint16_t port, uint8_t val) {
    if (g_vga_mmio_va && port >= 0x3C0u && port <= 0x3DFu) {
        *(volatile uint8_t *)(g_vga_mmio_va + 0x400u + (port - 0x3C0u)) = val;
        ja_mb();
    }
}
static void vga_outw(uint16_t port, uint16_t val) {
    vga_outb(port, (uint8_t)(val & 0xFFu));
    vga_outb((uint16_t)(port + 1u), (uint8_t)(val >> 8));
}
static void vga_outd(uint16_t port, uint32_t val) {
    vga_outw(port, (uint16_t)(val & 0xFFFFu));
    vga_outw((uint16_t)(port + 2u), (uint16_t)(val >> 16));
}
#else
static uint8_t  vga_inb(uint16_t port)               { return x64_inb(port); }
static uint16_t vga_inw(uint16_t port)               { return x64_inw(port); }
static uint32_t vga_ind(uint16_t port)               { return x64_ind(port); }
static void     vga_outb(uint16_t port, uint8_t val) { x64_outb(port, val); }
static void     vga_outw(uint16_t port, uint16_t v)  { x64_outw(port, v); }
static void     vga_outd(uint16_t port, uint32_t v)  { x64_outd(port, v); }
#endif

static uint32_t vga_hw_port_in(janus_bus_t *ctx, uint16_t port, int size) {
    (void)ctx;
    if (size == 1) return vga_inb(port);
    if (size == 2) return vga_inw(port);
    return vga_ind(port);
}
static void vga_hw_port_out(janus_bus_t *ctx, uint16_t port, uint32_t val, int size) {
    (void)ctx;
    if (size == 1) vga_outb(port, (uint8_t)val);
    else if (size == 2) vga_outw(port, (uint16_t)val);
    else vga_outd(port, val);
}

static uint32_t vga_call_nested(janus_x86_cpu_t *parent, uint32_t target,
                                const uint32_t *args, uint32_t nargs) {
    janus_x86_cpu_t sub;
    ja_zero(&sub, sizeof(sub));
    sub.bus = parent->bus;
    sub.on_import = parent->on_import;
    sub.r[X86_ESP] = (parent->r[X86_ESP] - 0x400u) & ~0xFu;
    sub.r[X86_EBP] = sub.r[X86_ESP];
    for (int i = (int)nargs - 1; i >= 0; --i) x86_push32(&sub, args[i]);
    vga_call(&sub, target);
    parent->block_count += sub.block_count;
    return sub.r[X86_EAX];
}

static void vga_on_import(janus_x86_cpu_t *c, uint32_t idx) {
    const char *full = (idx < VGA_IMPORT_COUNT) ? vga_import_names[idx] : "?";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "VideoPortZeroMemory") || ja_eq(fn, "VideoPortZeroDeviceMemory")) {
        uint32_t dst = ja_x86_arg(c, 0), len = ja_x86_arg(c, 1);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, 0u);
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortMoveMemory")) {
        uint32_t dst = ja_x86_arg(c, 0), src = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        if (dst <= src) {
            for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        } else {
            for (uint32_t i = len; i > 0; --i) janus_mem_w8(c->bus, dst + i - 1u, janus_mem_r8(c->bus, src + i - 1u));
        }
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "memmove")) {
        /* __cdecl: caller cleans stack! */
        uint32_t dst = ja_x86_arg(c, 0), src = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        if (dst <= src) {
            for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        } else {
            for (uint32_t i = len; i > 0; --i) janus_mem_w8(c->bus, dst + i - 1u, janus_mem_r8(c->bus, src + i - 1u));
        }
        ja_x86_ret(c, dst, 0); return;
    }
    if (ja_eq(fn, "VideoPortCompareMemory")) {
        uint32_t s1 = ja_x86_arg(c, 0), s2 = ja_x86_arg(c, 1), len = ja_x86_arg(c, 2);
        uint32_t i = 0;
        while (i < len && janus_mem_r8(c->bus, s1 + i) == janus_mem_r8(c->bus, s2 + i)) i++;
        ja_x86_ret(c, i, 3); return;
    }
    if (ja_eq(fn, "VideoPortAllocatePool")) {
        uint32_t nb = ja_x86_arg(c, 2);
        uint32_t p = ja_pool_alloc(&g_vga_pool, nb ? nb : 16u, 16u);
        ja_x86_ret(c, p, 4); return;
    }
    if (ja_eq(fn, "VideoPortFreePool")) {
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortStallExecution")) {
        ja_stall(ja_x86_arg(c, 0));
        ja_x86_ret(c, 0u, 1); return;
    }
    if (ja_eq(fn, "VideoPortVerifyAccessRanges")) {
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "VideoPortSetTrappedEmulatorPorts")) {
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "VideoPortGetDeviceData")) {
        ja_x86_ret(c, 0u, 4); return;
    }
    if (ja_eq(fn, "VideoPortQueryServices")) {
        ja_x86_ret(c, 1u /* ERROR_INVALID_FUNCTION */, 3); return;
    }
    if (ja_eq(fn, "VideoPortFreeDeviceBase")) {
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortGetDeviceBase")) {
        /* (HwDeviceExtension, IoAddress.LowPart, IoAddress.HighPart, NumberOfUchars, InIoSpace) */
        uint32_t lo = ja_x86_arg(c, 1);
        uint32_t len = ja_x86_arg(c, 3);
        uint32_t in_io = ja_x86_arg(c, 4);
        if (in_io) {
            ja_x86_ret(c, lo, 5); return;
        }
        if (lo == 0xA0000u) {
            if (!g_vga_vram_mapped) {
                uint32_t mlen = len ? len : 0x20000u;
#if JA_IS_ARM64
                if (g_vga_bar0_phys) {
                    JA_PA pa; pa.QuadPart = (int64_t)g_vga_bar0_phys;
                    g_vga_vram_host = (uint8_t *)MmMapIoSpace(pa, (size_t)mlen, 0);
                    if (!g_vga_vram_host) g_vga_vram_host = (uint8_t *)(uintptr_t)g_vga_bar0_phys;
                    janus_bus_map(g_vga_bus, 0xA0000u, mlen, g_vga_vram_host, JANUS_MEM_MMIO);
                    g_vga_vram_mapped = 1u;
                }
#else
                JA_PA pa; pa.QuadPart = 0xA0000ll;
                g_vga_vram_host = (uint8_t *)MmMapIoSpace(pa, (size_t)mlen, 0);
                if (!g_vga_vram_host) g_vga_vram_host = (uint8_t *)(uintptr_t)0xA0000ull;
                janus_bus_map(g_vga_bus, 0xA0000u, mlen, g_vga_vram_host, JANUS_MEM_MMIO);
                g_vga_vram_mapped = 1u;
#endif
            }
            ja_x86_ret(c, 0xA0000u, 5); return;
        }
        ja_x86_ret(c, lo, 5); return;
    }
    if (ja_eq(fn, "VideoPortMapMemory")) {
        /* (HwDevExt, PhysLo, PhysHi, LenPtr, InIoPtr, VirtualAddrPtr) */
        uint32_t lo = ja_x86_arg(c, 1);
        uint32_t va_ptr = ja_x86_arg(c, 5);
        if (va_ptr) janus_mem_w32(c->bus, va_ptr, lo);
        ja_x86_ret(c, 0u, 6); return;
    }
    if (ja_eq(fn, "VideoPortUnmapMemory")) {
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "VideoPortReadPortUchar")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        ja_x86_ret(c, (uint32_t)vga_inb(port), 1); return;
    }
    if (ja_eq(fn, "VideoPortReadPortUshort")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        ja_x86_ret(c, (uint32_t)vga_inw(port), 1); return;
    }
    if (ja_eq(fn, "VideoPortReadPortUlong")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        ja_x86_ret(c, vga_ind(port), 1); return;
    }
    if (ja_eq(fn, "VideoPortWritePortUchar")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        uint8_t val = (uint8_t)ja_x86_arg(c, 1);
        vga_outb(port, val);
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortWritePortUshort")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        uint16_t val = (uint16_t)ja_x86_arg(c, 1);
        vga_outw(port, val);
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortWritePortUlong")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        uint32_t val = ja_x86_arg(c, 1);
        vga_outd(port, val);
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortWritePortBufferUshort")) {
        uint16_t port = (uint16_t)ja_x86_arg(c, 0);
        uint32_t buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) vga_outw(port, janus_mem_r16(c->bus, buf + i * 2u));
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "VideoPortReadRegisterUchar")) {
        uint32_t addr = ja_x86_arg(c, 0);
        ja_x86_ret(c, (uint32_t)janus_mem_r8(c->bus, addr), 1); return;
    }
    if (ja_eq(fn, "VideoPortWriteRegisterUchar")) {
        uint32_t addr = ja_x86_arg(c, 0);
        uint8_t val = (uint8_t)ja_x86_arg(c, 1);
        janus_mem_w8(c->bus, addr, val);
        ja_x86_ret(c, 0u, 2); return;
    }
    if (ja_eq(fn, "VideoPortWriteRegisterBufferUchar")) {
        uint32_t addr = ja_x86_arg(c, 0), buf = ja_x86_arg(c, 1), cnt = ja_x86_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w8(c->bus, addr + i, janus_mem_r8(c->bus, buf + i));
        ja_x86_ret(c, 0u, 3); return;
    }
    if (ja_eq(fn, "VideoPortInt10")) {
        uint32_t bios = ja_x86_arg(c, 1);
        if (bios) {
            uint32_t eax = janus_mem_r32(c->bus, bios);
            if ((eax & 0xFF00u) == 0x4F00u) janus_mem_w32(c->bus, bios, 0x004Fu);
        }
        ja_x86_ret(c, 0u /* NO_ERROR */, 2); return;
    }
    if (ja_eq(fn, "VideoPortSynchronizeExecution")) {
        uint32_t sync_fn = ja_x86_arg(c, 2), sync_ctx = ja_x86_arg(c, 3);
        uint32_t rv = 1u;
        if (sync_fn) {
            uint32_t a[1] = { sync_ctx };
            rv = vga_call_nested(c, sync_fn, a, 1u);
        }
        ja_x86_ret(c, rv, 4); return;
    }
    if (ja_eq(fn, "VideoPortInitialize")) {
        /* (Argument1, Argument2, HwInitializationData, HwContext) */
        uint32_t init_va = ja_x86_arg(c, 2);
        uint32_t hw_ctx  = ja_x86_arg(c, 3);
        uint32_t iface   = janus_mem_r32(c->bus, init_va + 0x04u);
        g_vga_hw_find    = janus_mem_r32(c->bus, init_va + 0x08u);
        g_vga_hw_init    = janus_mem_r32(c->bus, init_va + 0x0Cu);
        g_vga_hw_startio = janus_mem_r32(c->bus, init_va + 0x14u);
        g_vga_dev_ext_sz = janus_mem_r32(c->bus, init_va + 0x18u);

        if (g_vga_find_rc == 0u) {
            ja_x86_ret(c, 0u, 4); return;
        }
        if (!g_vga_dev_ext) {
            g_vga_dev_ext = ja_pool_alloc(&g_vga_pool, g_vga_dev_ext_sz ? g_vga_dev_ext_sz : 0x600u, 16u);
        }
        uint32_t cfg = ja_pool_alloc(&g_vga_pool, 0x80u, 16u);
        uint32_t again = ja_pool_alloc(&g_vga_pool, 16u, 16u);
        janus_mem_w32(c->bus, cfg + 0x00u, 0x70u);   /* VIDEO_PORT_CONFIG_INFO.Length */
        janus_mem_w32(c->bus, cfg + 0x08u, iface ? iface : 1u); /* AdapterInterfaceType (Isa=1) */
        janus_mem_w32(c->bus, cfg + 0x0Cu, 1u);      /* BusInterruptLevel */

        uint32_t args[5] = { g_vga_dev_ext, hw_ctx, 0u, cfg, again };
        g_vga_find_rc = vga_call_nested(c, g_vga_hw_find, args, 5u);
        ja_x86_ret(c, (g_vga_find_rc == 0u) ? 0u : 0xC000000Eu, 4); return;
    }

    ja_puts("[JANUS-AOT-VGA] unhandled import: "); ja_puts(full); ja_puts("\r\n");
    ja_x86_ret(c, 0u, 0);
}

static uint32_t vga_ioctl(janus_x86_cpu_t *cpu, janus_bus_t *bus,
                          uint32_t code, uint32_t in_buf, uint32_t in_len,
                          uint32_t out_buf, uint32_t out_len, uint32_t *info_out) {
    uint32_t vrp = ja_pool_alloc(&g_vga_pool, 0x40u, 16u);
    uint32_t sb  = ja_pool_alloc(&g_vga_pool, 0x10u, 16u);
    janus_mem_w32(bus, sb + 0x00u, 0xFFFFFFFFu);
    janus_mem_w32(bus, sb + 0x04u, 0u);
    janus_mem_w32(bus, vrp + 0x00u, code);
    janus_mem_w32(bus, vrp + 0x04u, sb);
    janus_mem_w32(bus, vrp + 0x08u, in_buf);
    janus_mem_w32(bus, vrp + 0x0Cu, in_len);
    janus_mem_w32(bus, vrp + 0x10u, out_buf);
    janus_mem_w32(bus, vrp + 0x14u, out_len);

    uint32_t args[2] = { g_vga_dev_ext, vrp };
    vga_call_nested(cpu, g_vga_hw_startio, args, 2u);
    if (info_out) *info_out = janus_mem_r32(bus, sb + 0x04u);
    return janus_mem_r32(bus, sb + 0x00u);
}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)DriverObject; (void)RegistryPath;
#if JA_IS_ARM64
    ja_puts("[JANUS-AOT-VGA] DriverEntry ARM64 VideoPort PCIe bridge\r\n");
    vga_pci_scan_arm64();
#else
    ja_puts("[JANUS-AOT-VGA] DriverEntry x64 VideoPort bridge\r\n");
#endif

    memcpy(g_vga_img_ram, vga_image_bytes, VGA_IMAGE_SIZE);
    ja_zero(g_vga_stack_ram, sizeof(g_vga_stack_ram));
    if (ja_pool_init(&g_vga_pool, 0x80000u, 0x100u) != 0) {
        ja_puts("[JANUS-AOT-VGA] pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in  = vga_hw_port_in;
    bus.port_out = vga_hw_port_out;
    g_vga_bus = &bus;
    janus_bus_map(&bus, VGA_IMAGE_BASE, VGA_IMAGE_SIZE, g_vga_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_vga_pool.phys_base, g_vga_pool.size, g_vga_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_vga_stack_ram), g_vga_stack_ram, JANUS_MEM_RAM);

    /* Patch ntoskrnl.exe!KeTickCount (data import @ 0x000107F8) for /GS cookie init */
    uint32_t tick_va = ja_pool_alloc(&g_vga_pool, 16u, 16u);
    janus_mem_w32(&bus, tick_va, 0x12345678u);
    janus_mem_w32(&bus, 0x000107F8u, tick_va);

    janus_x86_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = vga_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_vga_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, 0u);
    x86_push32(&cpu, 0u);
    vga_call(&cpu, VGA_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t qm_st = 0xFFFFFFFFu, num_modes = 0u, mode_len = 0u;
    uint32_t sm_st = 0xFFFFFFFFu, clut_st = 0xFFFFFFFFu;
    uint32_t dac_matched = 0u, vram_matched = 0u;
    char dac_hex[25];
    char vram_ascii[33];
    ja_zero(dac_hex, sizeof(dac_hex));
    ja_zero(vram_ascii, sizeof(vram_ascii));

    if (g_vga_find_rc == 0u && g_vga_hw_init && g_vga_hw_startio) {
        /* 1. HwInitialize(HwDeviceExtension) */
        uint32_t iargs[1] = { g_vga_dev_ext };
        g_vga_init_rc = vga_call_nested(&cpu, g_vga_hw_init, iargs, 1u) & 0xFFu;

        /* 2. IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES (0x230404) */
        uint32_t nm_out = ja_pool_alloc(&g_vga_pool, 16u, 16u);
        uint32_t info = 0u;
        qm_st = vga_ioctl(&cpu, &bus, 0x230404u, 0u, 0u, nm_out, 8u, &info);
        num_modes = janus_mem_r32(&bus, nm_out + 0u);
        mode_len  = janus_mem_r32(&bus, nm_out + 4u);

        /* 3. IOCTL_VIDEO_SET_CURRENT_MODE (0x23040C) -> mode 2 (standard VGA 640x480x16) */
        uint32_t sm_in = ja_pool_alloc(&g_vga_pool, 16u, 16u);
        janus_mem_w32(&bus, sm_in, 2u);
        sm_st = vga_ioctl(&cpu, &bus, 0x23040Cu, sm_in, 4u, 0u, 0u, &info);

        /* 4. IOCTL_VIDEO_SET_COLOR_REGISTERS (0x23041C) -> 4 custom RGB entries @ index 16 */
        uint32_t clut_sz = 4u + 4u * 4u;
        uint32_t clut = ja_pool_alloc(&g_vga_pool, clut_sz, 16u);
        janus_mem_w16(&bus, clut + 0u, 4u);   /* NumEntries = 4 */
        janus_mem_w16(&bus, clut + 2u, 16u);  /* FirstEntry = 16 */
        for (uint32_t e = 0; e < 4u; ++e) {
            janus_mem_w8(&bus, clut + 4u + e * 4u + 0u, JANUS_VGA_DAC_SIG[e * 3u + 0u]);
            janus_mem_w8(&bus, clut + 4u + e * 4u + 1u, JANUS_VGA_DAC_SIG[e * 3u + 1u]);
            janus_mem_w8(&bus, clut + 4u + e * 4u + 2u, JANUS_VGA_DAC_SIG[e * 3u + 2u]);
            janus_mem_w8(&bus, clut + 4u + e * 4u + 3u, 0u);
        }
        clut_st = vga_ioctl(&cpu, &bus, 0x23041Cu, clut, clut_sz, 0u, 0u, &info);

        /* 5. Direct hardware readback from QEMU VGA DAC Read port 0x3C7 / 0x3C9 */
        static const char hx[16] = "0123456789ABCDEF";
        vga_outb(0x3C7, 16u);
        dac_matched = 1u;
        for (uint32_t i = 0; i < 12u; ++i) {
            uint8_t got = vga_inb(0x3C9) & 0x3Fu;
            dac_hex[i * 2u + 0u] = hx[(got >> 4) & 0xFu];
            dac_hex[i * 2u + 1u] = hx[got & 0xFu];
            if (got != JANUS_VGA_DAC_SIG[i]) dac_matched = 0u;
        }
        dac_hex[24] = '\0';

        /* 6. Live VGA VRAM (0xA0000 / BAR0) round-trip through mapped hardware window */
        if (g_vga_vram_mapped) {
            /* Enable all 4 VGA write planes (Seq reg 2 = 0x0F) & read plane 0 (GC reg 4 = 0) */
            vga_outb(0x3C4, 0x02u); vga_outb(0x3C5, 0x0Fu);
            vga_outb(0x3CE, 0x04u); vga_outb(0x3CF, 0x00u);
            vga_outb(0x3CE, 0x05u); vga_outb(0x3CF, 0x00u);
            vga_outb(0x3CE, 0x08u); vga_outb(0x3CF, 0xFFu);
            size_t slen = ja_len(JANUS_VGA_VRAM_SENTINEL);
            for (size_t i = 0; i < slen; ++i) {
                janus_mem_w8(&bus, 0xA0000u + (uint32_t)i, (uint8_t)JANUS_VGA_VRAM_SENTINEL[i]);
            }
            ja_mb();
            vram_matched = 1u;
            for (size_t i = 0; i < slen; ++i) {
                uint8_t b = janus_mem_r8(&bus, 0xA0000u + (uint32_t)i);
                vram_ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
                if (b != (uint8_t)JANUS_VGA_VRAM_SENTINEL[i]) vram_matched = 0u;
            }
            vram_ascii[slen] = '\0';
        }
    }

    ja_puts("[JANUS-AOT-VGA] de="); ja_hex32(de_rc);
    ja_puts(" find="); ja_hex32(g_vga_find_rc);
    ja_puts(" init="); ja_hex32(g_vga_init_rc);
    ja_puts(" qm="); ja_hex32(qm_st);
    ja_puts(" modes="); ja_hex32(num_modes);
    ja_puts(" mlen="); ja_hex32(mode_len);
    ja_puts(" sm="); ja_hex32(sm_st);
    ja_puts(" clut="); ja_hex32(clut_st);
    ja_puts(" dac_ok="); ja_hex32(dac_matched);
    ja_puts(" vram_ok="); ja_hex32(vram_matched);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" dac="); ja_puts(dac_hex);
    ja_puts(" vram="); ja_puts(vram_ascii);
    ja_puts("\r\n");

    ja_pool_free(&g_vga_pool);
    return 0;
}
'''


def audit_vga_sys(sys_path: str | Path, target_arch: str = "x86_64") -> VgaSysAudit:
    """Programmatically audit a compiled JANUS-AOT VGA (x86_64 or arm64) .sys binary."""
    marker = VGA_EXPECTED_MARKER if target_arch == "x86_64" else VGA_EXPECTED_MARKER_ARM64
    return audit_dual_isa_sys(
        sys_path,
        target_arch=target_arch,
        expected_marker=marker,
        allowed_exports=VGA_NTOS_EXPORTS,
    )


def audit_vga_x64_sys(sys_path: str | Path) -> VgaSysAudit:
    """Backward-compatible wrapper auditing a VGA x86_64 .sys binary."""
    return audit_vga_sys(sys_path, target_arch="x86_64")


def build_vga_sys(
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> VgaSysAudit:
    """Lift 32-bit vga.sys and compile an HVCI W^X-clean PE32+ (x86_64 or arm64) .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "VGA_EMBEDDED.H", name="vga")
    lift = lift_x86_driver(drv, prefix="vga", strict=True)
    stem = "JANUS_AOT_VGA_X64_NT10_HVCI" if target_arch == "x86_64" else "JANUS_AOT_VGA_ARM64_NT10_HVCI"
    marker = VGA_EXPECTED_MARKER if target_arch == "x86_64" else VGA_EXPECTED_MARKER_ARM64
    return compile_dual_isa_sys(
        c_source=lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + VGA_BRIDGE_C,
        out_dir=out_dir,
        stem=stem,
        target_arch=target_arch,
        expected_marker=marker,
        opt_level=opt_level,
        allowed_exports=VGA_NTOS_EXPORTS,
    )


def build_vga_x64_sys(
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> VgaSysAudit:
    """Backward-compatible wrapper compiling VGA x86_64 .sys."""
    return build_vga_sys(out_dir, target_arch="x86_64", opt_level=opt_level)
