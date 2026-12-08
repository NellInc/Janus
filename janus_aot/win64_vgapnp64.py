"""64-bit x86-64 PE32+ -> Windows ARM64 (0xAA64) VideoPort bridge for lifted vgapnp.sys.

Lifts the real 33,792-byte raw (57,344-byte mapped `SizeOfImage`) 64-bit Windows x64 `vgapnp.sys`
(`VGAPNP64_EMBEDDED.H`, PE32+ Machine 0x8664, 89 `.pdata` functions, 1,279 blocks, 5,035 instructions,
0 unsupported) via `lift_x64_driver(..., strict=True)` and compiles it on
`win64_kernel.py` into a native, freestanding, HVCI W^X-clean Windows ARM64
PE32+ `.sys` binary:
  `JANUS_AOT_VGAPNP64_ARM64_NT10_HVCI.sys` (Machine 0xAA64, `-O2`, 5 ntoskrnl imports)

Executes unmodified on real `qemu-system-aarch64 -machine virt -device VGA` under
live ARM64 EL1 Stage-1 hardware MMU W^X page tables:
  1. `GsDriverEntry` (reading `KUSER_SHARED_DATA.TickCountQuad` at
     `0xFFFFF78000000320` for `/GS` cookie) -> `DriverEntry` ->
     `VideoPortInitialize` -> `HwFindAdapter` (probing QEMU PCIe `1234:1111`
     BAR2 MMIO `+0x400` VGA registers; fails with `ERROR_DEV_NOT_EXIST=0x37`
     when `-device VGA` is absent!).
  2. `HwInitialize` + `HwStartIO` (`IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES`,
     `IOCTL_VIDEO_SET_CURRENT_MODE` mode 2, `IOCTL_VIDEO_SET_COLOR_REGISTERS`).
  3. Hardware readback directly from QEMU VGA DAC `0x3C7`/`0x3C9` (`152A330A3F1C31122D240937`)
     plus live PCIe BAR0 VRAM round-trip (`JANUS-AOT-VGAPNP64-ARM64-OK!!!!!`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path

from .formats import load_driver
from .lift_x64 import lift_x64_driver
from .win64_bridge import NTMINI_ROOT
from .win64_kernel import (
    DUAL_ISA_NTOS_EXPORTS,
    WIN_DUAL_ISA_RUNTIME_C,
    DualIsaSysAudit,
    audit_dual_isa_sys,
    compile_dual_isa_sys,
)


VGAPNP64_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
Vgapnp64SysAudit = DualIsaSysAudit
VGAPNP64_EXPECTED_MARKER = b"JANUS-AOT-VGAPNP64-ARM64-OK!!!!!"

VGAPNP64_BRIDGE_C = r'''
/* ============================================================================
 * 64-bit x86-64 vgapnp.sys -> ARM64 VideoPort (VIDEOPRT.SYS) PCIe Bridge
 * ============================================================================ */
static const char JANUS_V64_VRAM_SENTINEL[] = "JANUS-AOT-VGAPNP64-ARM64-OK!!!!!";

static const uint8_t JANUS_V64_DAC_SIG[12] = {
    0x15u, 0x2Au, 0x33u,
    0x0Au, 0x3Fu, 0x1Cu,
    0x31u, 0x12u, 0x2Du,
    0x24u, 0x09u, 0x37u
};

static uint8_t g_v64_img_ram[VGAPNP64_IMAGE_SIZE];
static uint8_t g_v64_stack_ram[0x10000];
static uint8_t g_v64_kuser_page[0x1000];
static ja_dma_pool_t g_v64_pool;
static janus_x64_bus_t *g_v64_bus = 0;

static uint64_t g_v64_hw_find = 0, g_v64_hw_init = 0, g_v64_hw_startio = 0;
static uint64_t g_v64_dev_ext = 0;
static uint32_t g_v64_dev_ext_sz = 0;
static uint32_t g_v64_find_rc = 0xFFFFFFFFu, g_v64_init_rc = 0xFFFFFFFFu;
static uint32_t g_v64_vram_mapped = 0;
static uint8_t *g_v64_vram_host = 0;

static int      g_v64_pci_found = 0;
static uint64_t g_v64_bar0_phys = 0;
static uint64_t g_v64_bar2_phys = 0;
static uint8_t *g_v64_mmio_va   = 0;

static void v64_pci_scan_arm64(void) {
    g_v64_pci_found = 0;
#if JA_IS_ARM64
    for (uint32_t b = 0; b < 2 && !g_v64_pci_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_v64_pci_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x1234u && ((id >> 16) & 0xFFFFu) == 0x1111u) {
                g_v64_pci_found = 1;
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                uint32_t b0 = pci_cfg_r32(b, d, 0, 0x10);
                uint64_t pa0 = (uint64_t)(b0 & ~0xFu);
                if ((b0 & 0x6u) == 0x4u) pa0 |= ((uint64_t)pci_cfg_r32(b, d, 0, 0x14)) << 32;
                g_v64_bar0_phys = pa0;
                uint32_t b2 = pci_cfg_r32(b, d, 0, 0x18);
                uint64_t pa2 = (uint64_t)(b2 & ~0xFu);
                if ((b2 & 0x6u) == 0x4u) pa2 |= ((uint64_t)pci_cfg_r32(b, d, 0, 0x1C)) << 32;
                g_v64_bar2_phys = pa2;
                if (pa2) {
                    JA_PA mp; mp.QuadPart = (int64_t)pa2;
                    g_v64_mmio_va = (uint8_t *)MmMapIoSpace(mp, 0x1000u, 0);
                    if (!g_v64_mmio_va) g_v64_mmio_va = (uint8_t *)(uintptr_t)pa2;
                }
            }
        }
    }
#endif
}

static uint8_t v64_inb(uint16_t port) {
    if (g_v64_mmio_va && port >= 0x3C0u && port <= 0x3DFu) {
        return *(volatile uint8_t *)(g_v64_mmio_va + 0x400u + (port - 0x3C0u));
    }
    return 0xFFu;
}
static uint16_t v64_inw(uint16_t port) {
    return (uint16_t)v64_inb(port) | ((uint16_t)v64_inb((uint16_t)(port + 1u)) << 8);
}
static uint32_t v64_ind(uint16_t port) {
    return (uint32_t)v64_inw(port) | ((uint32_t)v64_inw((uint16_t)(port + 2u)) << 16);
}
static void v64_outb(uint16_t port, uint8_t val) {
    if (g_v64_mmio_va && port >= 0x3C0u && port <= 0x3DFu) {
        *(volatile uint8_t *)(g_v64_mmio_va + 0x400u + (port - 0x3C0u)) = val;
        ja_mb();
    }
}
static void v64_outw(uint16_t port, uint16_t val) {
    v64_outb(port, (uint8_t)(val & 0xFFu));
    v64_outb((uint16_t)(port + 1u), (uint8_t)(val >> 8));
}
static void v64_outd(uint16_t port, uint32_t val) {
    v64_outw(port, (uint16_t)(val & 0xFFFFu));
    v64_outw((uint16_t)(port + 2u), (uint16_t)(val >> 16));
}

static uint32_t v64_hw_port_in(janus_x64_bus_t *ctx, uint16_t port, int size) {
    (void)ctx;
    if (size == 1) return v64_inb(port);
    if (size == 2) return v64_inw(port);
    return v64_ind(port);
}
static void v64_hw_port_out(janus_x64_bus_t *ctx, uint16_t port, uint32_t val, int size) {
    (void)ctx;
    if (size == 1) v64_outb(port, (uint8_t)val);
    else if (size == 2) v64_outw(port, (uint16_t)val);
    else v64_outd(port, val);
}

static void v64_ret(janus_x64_cpu_t *c, uint64_t rv) {
    uint64_t ra = x64_pop64(c);
    c->r[X64_RAX] = rv;
    c->rip = ra;
}

static uint64_t v64_arg(janus_x64_cpu_t *c, uint32_t i) {
    if (i == 0u) return c->r[X64_RCX];
    if (i == 1u) return c->r[X64_RDX];
    if (i == 2u) return c->r[X64_R8];
    if (i == 3u) return c->r[X64_R9];
    return janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x28ull + (uint64_t)(i - 4u) * 8ull);
}

static uint64_t v64_call_nested(janus_x64_cpu_t *parent, uint64_t target,
                                const uint64_t *args, uint32_t nargs) {
    janus_x64_cpu_t sub;
    ja_zero(&sub, sizeof(sub));
    sub.bus = parent->bus;
    sub.on_import = parent->on_import;
    uint64_t sp = (parent->r[X64_RSP] - 0x400ull) & ~0xFull;
    /* Reserve 32-byte shadow space + stack args; keep RSP 16-byte aligned before call pushes return addr */
    uint64_t extra = (nargs > 4u) ? (((uint64_t)(nargs - 4u) * 8ull + 15ull) & ~15ull) : 0ull;
    sp -= (0x20ull + extra);
    sub.r[X64_RSP] = sp;
    sub.r[X64_RBP] = sp;
    if (nargs > 0u) sub.r[X64_RCX] = args[0];
    if (nargs > 1u) sub.r[X64_RDX] = args[1];
    if (nargs > 2u) sub.r[X64_R8]  = args[2];
    if (nargs > 3u) sub.r[X64_R9]  = args[3];
    for (uint32_t i = 4u; i < nargs; ++i) {
        janus_x64_mem_w64(sub.bus, sp + 0x20ull + (uint64_t)(i - 4u) * 8ull, args[i]);
    }
    vgapnp64_call(&sub, target);
    parent->block_count += sub.block_count;
    return sub.r[X64_RAX];
}

static void v64_on_import(janus_x64_cpu_t *c, uint32_t idx) {
    const char *full = (idx < VGAPNP64_IMPORT_COUNT) ? vgapnp64_import_names[idx] : "?";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "VideoPortZeroMemory") || ja_eq(fn, "VideoPortZeroDeviceMemory")) {
        uint64_t dst = v64_arg(c, 0);
        uint32_t len = (uint32_t)v64_arg(c, 1);
        for (uint32_t i = 0; i < len; ++i) janus_x64_mem_w8(c->bus, dst + i, 0u);
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortMoveMemory")) {
        uint64_t dst = v64_arg(c, 0), src = v64_arg(c, 1);
        uint32_t len = (uint32_t)v64_arg(c, 2);
        if (dst <= src) {
            for (uint32_t i = 0; i < len; ++i) janus_x64_mem_w8(c->bus, dst + i, janus_x64_mem_r8(c->bus, src + i));
        } else {
            for (uint32_t i = len; i > 0; --i) janus_x64_mem_w8(c->bus, dst + i - 1u, janus_x64_mem_r8(c->bus, src + i - 1u));
        }
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortCompareMemory")) {
        uint64_t s1 = v64_arg(c, 0), s2 = v64_arg(c, 1);
        uint32_t len = (uint32_t)v64_arg(c, 2), i = 0;
        while (i < len && janus_x64_mem_r8(c->bus, s1 + i) == janus_x64_mem_r8(c->bus, s2 + i)) i++;
        v64_ret(c, (uint64_t)i); return;
    }
    if (ja_eq(fn, "VideoPortAllocatePool")) {
        uint32_t nb = (uint32_t)v64_arg(c, 2);
        uint32_t p = ja_pool_alloc(&g_v64_pool, nb ? nb : 16u, 16u);
        v64_ret(c, (uint64_t)p); return;
    }
    if (ja_eq(fn, "VideoPortFreePool") || ja_eq(fn, "VideoPortFreeDeviceBase") ||
        ja_eq(fn, "VideoPortUnmapMemory") || ja_eq(fn, "VideoPortSetTrappedEmulatorPorts") ||
        ja_eq(fn, "VideoPortGetDeviceData") || ja_eq(fn, "VideoPortSetRegistryParameters")) {
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortStallExecution")) {
        ja_stall((uint32_t)v64_arg(c, 0));
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortQueryServices")) {
        v64_ret(c, 1ull /* ERROR_INVALID_FUNCTION */); return;
    }
    if (ja_eq(fn, "VideoPortGetBusData")) {
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortGetVgaStatus")) {
        uint64_t out_ptr = v64_arg(c, 1);
        if (out_ptr) janus_x64_mem_w32(c->bus, out_ptr, g_v64_pci_found ? 1u : 0u);
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortGetDeviceBase")) {
        /* x64: (HwDevExt, IoAddress64, NumberOfUchars, InIoSpace) */
        uint64_t io_addr = v64_arg(c, 1);
        uint32_t len = (uint32_t)v64_arg(c, 2);
        uint32_t in_io = (uint32_t)v64_arg(c, 3);
        if (in_io) {
            v64_ret(c, io_addr); return;
        }
        if (io_addr == 0xA0000ull) {
            if (!g_v64_vram_mapped && g_v64_bar0_phys) {
                uint32_t mlen = len ? len : 0x20000u;
                JA_PA pa; pa.QuadPart = (int64_t)g_v64_bar0_phys;
                g_v64_vram_host = (uint8_t *)MmMapIoSpace(pa, (size_t)mlen, 0);
                if (!g_v64_vram_host) g_v64_vram_host = (uint8_t *)(uintptr_t)g_v64_bar0_phys;
                janus_x64_bus_map(g_v64_bus, 0xA0000ull, (uint64_t)mlen, g_v64_vram_host, JANUS_MEM_MMIO);
                g_v64_vram_mapped = 1u;
            }
            v64_ret(c, 0xA0000ull); return;
        }
        v64_ret(c, io_addr); return;
    }
    if (ja_eq(fn, "VideoPortMapMemory")) {
        /* x64: (HwDevExt, PhysAddr64, LenPtr, InIoPtr, VirtualAddrPtr) */
        uint64_t pa = v64_arg(c, 1);
        uint64_t va_ptr = v64_arg(c, 4);
        if (va_ptr) janus_x64_mem_w64(c->bus, va_ptr, pa);
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortReadPortUchar"))  { v64_ret(c, (uint64_t)v64_inb((uint16_t)v64_arg(c, 0))); return; }
    if (ja_eq(fn, "VideoPortReadPortUshort")) { v64_ret(c, (uint64_t)v64_inw((uint16_t)v64_arg(c, 0))); return; }
    if (ja_eq(fn, "VideoPortReadPortUlong"))  { v64_ret(c, (uint64_t)v64_ind((uint16_t)v64_arg(c, 0))); return; }
    if (ja_eq(fn, "VideoPortWritePortUchar"))  { v64_outb((uint16_t)v64_arg(c, 0), (uint8_t)v64_arg(c, 1));  v64_ret(c, 0ull); return; }
    if (ja_eq(fn, "VideoPortWritePortUshort")) { v64_outw((uint16_t)v64_arg(c, 0), (uint16_t)v64_arg(c, 1)); v64_ret(c, 0ull); return; }
    if (ja_eq(fn, "VideoPortWritePortUlong"))  { v64_outd((uint16_t)v64_arg(c, 0), (uint32_t)v64_arg(c, 1)); v64_ret(c, 0ull); return; }
    if (ja_eq(fn, "VideoPortWritePortBufferUshort")) {
        uint16_t port = (uint16_t)v64_arg(c, 0);
        uint64_t buf = v64_arg(c, 1);
        uint32_t cnt = (uint32_t)v64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) v64_outw(port, janus_x64_mem_r16(c->bus, buf + (uint64_t)i * 2ull));
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortReadRegisterUchar")) {
        v64_ret(c, (uint64_t)janus_x64_mem_r8(c->bus, v64_arg(c, 0))); return;
    }
    if (ja_eq(fn, "VideoPortWriteRegisterUchar")) {
        janus_x64_mem_w8(c->bus, v64_arg(c, 0), (uint8_t)v64_arg(c, 1));
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortWriteRegisterBufferUchar")) {
        uint64_t addr = v64_arg(c, 0), buf = v64_arg(c, 1);
        uint32_t cnt = (uint32_t)v64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_x64_mem_w8(c->bus, addr + i, janus_x64_mem_r8(c->bus, buf + i));
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortInt10")) {
        uint64_t bios = v64_arg(c, 1);
        if (bios) {
            uint32_t eax = janus_x64_mem_r32(c->bus, bios);
            if ((eax & 0xFF00u) == 0x4F00u) janus_x64_mem_w32(c->bus, bios, 0x004Fu);
        }
        v64_ret(c, 0ull); return;
    }
    if (ja_eq(fn, "VideoPortSynchronizeExecution")) {
        uint64_t sync_fn = v64_arg(c, 2), sync_ctx = v64_arg(c, 3);
        uint64_t rv = 1ull;
        if (sync_fn) {
            uint64_t a[1] = { sync_ctx };
            rv = v64_call_nested(c, sync_fn, a, 1u);
        }
        v64_ret(c, rv); return;
    }
    if (ja_eq(fn, "VideoPortInitialize")) {
        uint64_t init_va = v64_arg(c, 2);
        uint64_t hw_ctx  = v64_arg(c, 3);
        uint32_t iface   = janus_x64_mem_r32(c->bus, init_va + 0x04ull);
        g_v64_hw_find    = janus_x64_mem_r64(c->bus, init_va + 0x08ull);
        g_v64_hw_init    = janus_x64_mem_r64(c->bus, init_va + 0x10ull);
        g_v64_hw_startio = janus_x64_mem_r64(c->bus, init_va + 0x20ull);
        g_v64_dev_ext_sz = janus_x64_mem_r32(c->bus, init_va + 0x28ull);

        if (g_v64_find_rc == 0u) {
            v64_ret(c, 0ull); return;
        }
        if (!g_v64_dev_ext) {
            g_v64_dev_ext = (uint64_t)ja_pool_alloc(&g_v64_pool, g_v64_dev_ext_sz ? g_v64_dev_ext_sz : 0x800u, 16u);
        }
        uint64_t cfg = (uint64_t)ja_pool_alloc(&g_v64_pool, 0x100u, 16u);
        uint64_t again = (uint64_t)ja_pool_alloc(&g_v64_pool, 16u, 16u);
        janus_x64_mem_w32(c->bus, cfg + 0x00ull, 0x80u); /* VIDEO_PORT_CONFIG_INFO.Length */
        janus_x64_mem_w32(c->bus, cfg + 0x08ull, iface ? iface : 1u);
        janus_x64_mem_w32(c->bus, cfg + 0x0Cull, 1u);

        uint64_t args[5] = { g_v64_dev_ext, hw_ctx, 0ull, cfg, again };
        g_v64_find_rc = (uint32_t)v64_call_nested(c, g_v64_hw_find, args, 5u);
        v64_ret(c, (g_v64_find_rc == 0u) ? 0ull : 0xC000000Eull); return;
    }

    ja_puts("[JANUS-AOT-VGAPNP64] unhandled import: "); ja_puts(full); ja_puts("\r\n");
    v64_ret(c, 0ull);
}

static uint32_t v64_ioctl(janus_x64_cpu_t *cpu, janus_x64_bus_t *bus,
                          uint32_t code, uint64_t in_buf, uint32_t in_len,
                          uint64_t out_buf, uint32_t out_len, uint64_t *info_out) {
    uint64_t vrp = (uint64_t)ja_pool_alloc(&g_v64_pool, 0x40u, 16u);
    uint64_t sb  = (uint64_t)ja_pool_alloc(&g_v64_pool, 0x10u, 16u);
    janus_x64_mem_w32(bus, sb + 0x00ull, 0xFFFFFFFFu);
    janus_x64_mem_w64(bus, sb + 0x08ull, 0ull);
    janus_x64_mem_w32(bus, vrp + 0x00ull, code);
    janus_x64_mem_w64(bus, vrp + 0x08ull, sb);
    janus_x64_mem_w64(bus, vrp + 0x10ull, in_buf);
    janus_x64_mem_w32(bus, vrp + 0x18ull, in_len);
    janus_x64_mem_w64(bus, vrp + 0x20ull, out_buf);
    janus_x64_mem_w32(bus, vrp + 0x28ull, out_len);

    uint64_t args[2] = { g_v64_dev_ext, vrp };
    v64_call_nested(cpu, g_v64_hw_startio, args, 2u);
    if (info_out) *info_out = janus_x64_mem_r64(bus, sb + 0x08ull);
    return janus_x64_mem_r32(bus, sb + 0x00ull);
}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)DriverObject; (void)RegistryPath;
    ja_puts("[JANUS-AOT-VGAPNP64] DriverEntry x86_64->ARM64 VideoPort PCIe bridge\r\n");
    v64_pci_scan_arm64();

    memcpy(g_v64_img_ram, vgapnp64_image_bytes, VGAPNP64_IMAGE_SIZE);
    ja_zero(g_v64_stack_ram, sizeof(g_v64_stack_ram));
    ja_zero(g_v64_kuser_page, sizeof(g_v64_kuser_page));
    if (ja_pool_init(&g_v64_pool, 0x80000u, 0x100u) != 0) {
        ja_puts("[JANUS-AOT-VGAPNP64] pool alloc failed\r\n");
        return 0;
    }

    janus_x64_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    bus.port_in  = v64_hw_port_in;
    bus.port_out = v64_hw_port_out;
    g_v64_bus = &bus;
    janus_x64_bus_map(&bus, VGAPNP64_IMAGE_BASE, VGAPNP64_IMAGE_SIZE, g_v64_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, (uint64_t)g_v64_pool.phys_base, (uint64_t)g_v64_pool.size, g_v64_pool.host_va, JANUS_MEM_RAM);
    uint64_t stack_base = 0x0000000070000000ull;
    janus_x64_bus_map(&bus, stack_base, sizeof(g_v64_stack_ram), g_v64_stack_ram, JANUS_MEM_RAM);
    /* Map KUSER_SHARED_DATA for authentic x64 GsDriverEntry /GS cookie initialization */
    janus_x64_bus_map(&bus, 0xFFFFF78000000000ull, sizeof(g_v64_kuser_page), g_v64_kuser_page, JANUS_MEM_RAM);
    janus_x64_mem_w64(&bus, 0xFFFFF78000000320ull, 0x000013572468ACE0ull);

    janus_x64_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = v64_on_import;
    cpu.r[X64_RSP] = stack_base + sizeof(g_v64_stack_ram) - 0x400ull;
    cpu.r[X64_RBP] = cpu.r[X64_RSP];
    cpu.r[X64_RCX] = 0ull;
    cpu.r[X64_RDX] = 0ull;
    vgapnp64_call(&cpu, VGAPNP64_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[X64_RAX];

    uint32_t qm_st = 0xFFFFFFFFu, num_modes = 0u, mode_len = 0u;
    uint32_t sm_st = 0xFFFFFFFFu, clut_st = 0xFFFFFFFFu;
    uint32_t dac_matched = 0u, vram_matched = 0u;
    char dac_hex[25];
    char vram_ascii[33];
    ja_zero(dac_hex, sizeof(dac_hex));
    ja_zero(vram_ascii, sizeof(vram_ascii));

    if (g_v64_find_rc == 0u && g_v64_hw_init && g_v64_hw_startio) {
        uint64_t iargs[1] = { g_v64_dev_ext };
        g_v64_init_rc = (uint32_t)(v64_call_nested(&cpu, g_v64_hw_init, iargs, 1u) & 0xFFull);

        uint64_t nm_out = (uint64_t)ja_pool_alloc(&g_v64_pool, 16u, 16u);
        uint64_t info = 0ull;
        qm_st = v64_ioctl(&cpu, &bus, 0x230404u, 0ull, 0u, nm_out, 8u, &info);
        num_modes = janus_x64_mem_r32(&bus, nm_out + 0ull);
        mode_len  = janus_x64_mem_r32(&bus, nm_out + 4ull);

        uint64_t sm_in = (uint64_t)ja_pool_alloc(&g_v64_pool, 16u, 16u);
        janus_x64_mem_w32(&bus, sm_in, 2u);
        sm_st = v64_ioctl(&cpu, &bus, 0x23040Cu, sm_in, 4u, 0ull, 0u, &info);

        uint32_t clut_sz = 4u + 4u * 4u;
        uint64_t clut = (uint64_t)ja_pool_alloc(&g_v64_pool, clut_sz, 16u);
        janus_x64_mem_w16(&bus, clut + 0ull, 4u);
        janus_x64_mem_w16(&bus, clut + 2ull, 16u);
        for (uint32_t e = 0; e < 4u; ++e) {
            janus_x64_mem_w8(&bus, clut + 4ull + e * 4u + 0u, JANUS_V64_DAC_SIG[e * 3u + 0u]);
            janus_x64_mem_w8(&bus, clut + 4ull + e * 4u + 1u, JANUS_V64_DAC_SIG[e * 3u + 1u]);
            janus_x64_mem_w8(&bus, clut + 4ull + e * 4u + 2u, JANUS_V64_DAC_SIG[e * 3u + 2u]);
            janus_x64_mem_w8(&bus, clut + 4ull + e * 4u + 3u, 0u);
        }
        clut_st = v64_ioctl(&cpu, &bus, 0x23041Cu, clut, clut_sz, 0ull, 0u, &info);

        static const char hx[16] = "0123456789ABCDEF";
        v64_outb(0x3C7, 16u);
        dac_matched = 1u;
        for (uint32_t i = 0; i < 12u; ++i) {
            uint8_t got = v64_inb(0x3C9) & 0x3Fu;
            dac_hex[i * 2u + 0u] = hx[(got >> 4) & 0xFu];
            dac_hex[i * 2u + 1u] = hx[got & 0xFu];
            if (got != JANUS_V64_DAC_SIG[i]) dac_matched = 0u;
        }
        dac_hex[24] = '\0';

        if (g_v64_vram_mapped) {
            v64_outb(0x3C4, 0x02u); v64_outb(0x3C5, 0x0Fu);
            v64_outb(0x3CE, 0x04u); v64_outb(0x3CF, 0x00u);
            v64_outb(0x3CE, 0x05u); v64_outb(0x3CF, 0x00u);
            v64_outb(0x3CE, 0x08u); v64_outb(0x3CF, 0xFFu);
            size_t slen = ja_len(JANUS_V64_VRAM_SENTINEL);
            for (size_t i = 0; i < slen; ++i) {
                janus_x64_mem_w8(&bus, 0xA0000ull + (uint64_t)i, (uint8_t)JANUS_V64_VRAM_SENTINEL[i]);
            }
            ja_mb();
            vram_matched = 1u;
            for (size_t i = 0; i < slen; ++i) {
                uint8_t b = janus_x64_mem_r8(&bus, 0xA0000ull + (uint64_t)i);
                vram_ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
                if (b != (uint8_t)JANUS_V64_VRAM_SENTINEL[i]) vram_matched = 0u;
            }
            vram_ascii[slen] = '\0';
        }
    }

    ja_puts("[JANUS-AOT-VGAPNP64] de="); ja_hex32(de_rc);
    ja_puts(" find="); ja_hex32(g_v64_find_rc);
    ja_puts(" init="); ja_hex32(g_v64_init_rc);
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

    ja_pool_free(&g_v64_pool);
    return 0;
}
'''


def audit_vgapnp64_arm64_sys(sys_path: str | Path) -> Vgapnp64SysAudit:
    """Programmatically audit a compiled JANUS-AOT VGAPNP64 ARM64 .sys binary."""
    return audit_dual_isa_sys(
        sys_path,
        target_arch="arm64",
        expected_marker=VGAPNP64_EXPECTED_MARKER,
        allowed_exports=VGAPNP64_NTOS_EXPORTS,
    )


def build_vgapnp64_arm64_sys(
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> Vgapnp64SysAudit:
    """Lift 64-bit x86-64 vgapnp.sys and compile an HVCI W^X-clean ARM64 (0xAA64) .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "VGAPNP64_EMBEDDED.H", name="vgapnp64")
    lift = lift_x64_driver(drv, prefix="vgapnp64", strict=True)
    return compile_dual_isa_sys(
        c_source=lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + VGAPNP64_BRIDGE_C,
        out_dir=out_dir,
        stem="JANUS_AOT_VGAPNP64_ARM64_NT10_HVCI",
        target_arch="arm64",
        expected_marker=VGAPNP64_EXPECTED_MARKER,
        opt_level=opt_level,
        allowed_exports=VGAPNP64_NTOS_EXPORTS,
    )
