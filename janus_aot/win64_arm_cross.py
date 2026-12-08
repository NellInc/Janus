"""Windows ARM64 -> x86-64 AND Windows RT ARM32 Thumb-2 -> ARM64 live QEMU NIC crossings.

Builds two genuine cross-architecture freestanding DP8390/NE2000 hardware drivers
using clang + lld-link, lifts them strictly (`strict=True`, 0 unsupported) via
`lift_arm64_driver` and `lift_arm32_driver`, and compiles them on `win64_kernel.py`
into unmodified `-O2`, HVCI W^X-clean PE32+ Windows `.sys` binaries:

  1. `JANUS_AOT_NE2000_ARM64_X64_NT10_HVCI.sys`
     Source: real compiled Windows ARM64 PE32+ (`Machine=0xAA64`) DP8390 ISA driver
     Target: native Windows x86-64 PE32+ (`Machine=0x8664`) running on real
             `qemu-system-x86_64 -device ne2k_isa` under CR0.WP/EFER.NXE hardware W^X.

  2. `JANUS_AOT_RTL8029_ARM32_ARM64_NT10_HVCI.sys`
     Source: real compiled Windows RT ARM32 Thumb-2 PE32 (`Machine=0x01C4`) DP8390 PCI driver
     Target: native Windows ARM64 PE32+ (`Machine=0xAA64`) running on real
             `qemu-system-aarch64 -machine virt -device ne2k_pci,romfile=` under
             EL1 TTBR0_EL1 AP[2]/PXN hardware W^X.

Both guest drivers are built deterministically (`/timestamp:0 /brepro`) with real
PE import tables (`HAL.dll!READ_PORT_UCHAR`, `HAL.dll!WRITE_PORT_UCHAR`,
`HAL.dll!WRITE_PORT_BUFFER_UCHAR`, `ntoskrnl.exe!KeStallExecutionProcessor`),
so the full pipeline (PE parse -> strict AOT lift -> freestanding C compile ->
PE32+ link -> hardware MMU W^X execution -> QEMU pcap Ethernet frame capture)
is 100% end-to-end deterministic and verifiable.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
from typing import Tuple

from .formats import LoadedDriver, load_driver
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_x86 import LiftResult
from .win64_kernel import (
    DUAL_ISA_NTOS_EXPORTS,
    WIN_DUAL_ISA_RUNTIME_C,
    DualIsaSysAudit,
    compile_dual_isa_sys,
)


NE2000_ARM64_EXPECTED_MARKER = b"JANUS-AOT-NE2000-ARM64-X64-OK!"
RTL8029_ARM32_EXPECTED_MARKER = b"JANUS-AOT-RTL8029-ARM32-A64-OK"

# Clean-room freestanding DP8390/NE2000 hardware driver compiled natively to
# Windows ARM64 (0xAA64) and Windows RT ARM32 Thumb-2 (0x01C4).
DP8390_GUEST_DRIVER_C = r'''
#include <stdint.h>
#include <stddef.h>

extern uint8_t __declspec(dllimport) READ_PORT_UCHAR(uint8_t *Port);
extern void    __declspec(dllimport) WRITE_PORT_UCHAR(uint8_t *Port, uint8_t Value);
extern void    __declspec(dllimport) WRITE_PORT_BUFFER_UCHAR(uint8_t *Port, uint8_t *Buffer, uint32_t Count);
extern void    __declspec(dllimport) KeStallExecutionProcessor(uint32_t MicroSeconds);

static inline uint8_t reg_in(uint32_t base, uint32_t off) {
    return READ_PORT_UCHAR((uint8_t *)(uintptr_t)(base + off));
}
static inline void reg_out(uint32_t base, uint32_t off, uint8_t val) {
    WRITE_PORT_UCHAR((uint8_t *)(uintptr_t)(base + off), val);
}

static int dp8390_read_mac(uint32_t base, uint8_t mac[6]) {
    uint8_t prom[16];
    reg_out(base, 0x00u, 0x21u); /* Page 0, STOP, no DMA */
    reg_out(base, 0x0Eu, 0x48u); /* DCR: 8-bit DMA, normal, FIFO 8B */
    reg_out(base, 0x0Au, 0x00u); /* RBCR0 */
    reg_out(base, 0x0Bu, 0x00u); /* RBCR1 */
    reg_out(base, 0x0Cu, 0x20u); /* RCR: monitor */
    reg_out(base, 0x0Du, 0x02u); /* TCR: internal loopback */
    reg_out(base, 0x01u, 0x46u); /* PSTART */
    reg_out(base, 0x02u, 0x80u); /* PSTOP */
    reg_out(base, 0x03u, 0x46u); /* BNRY */
    reg_out(base, 0x07u, 0xFFu); /* ISR clear */
    reg_out(base, 0x0Fu, 0x00u); /* IMR mask all */

    /* Read 12 bytes from PROM (stride 2 on 8-bit NE2000 PROM) */
    reg_out(base, 0x0Au, 12u);   /* RBCR0 = 12 */
    reg_out(base, 0x0Bu, 0u);    /* RBCR1 = 0 */
    reg_out(base, 0x08u, 0u);    /* RSAR0 = 0 */
    reg_out(base, 0x09u, 0u);    /* RSAR1 = 0 */
    reg_out(base, 0x00u, 0x0Au); /* Remote Read + START */
    for (uint32_t i = 0; i < 12u; ++i) {
        prom[i] = reg_in(base, 0x10u);
    }
    uint8_t all_ff = 0xFFu, any_nz = 0u;
    for (uint32_t i = 0; i < 6u; ++i) {
        mac[i] = prom[i * 2u];
        all_ff &= mac[i];
        any_nz |= mac[i];
    }
    if (all_ff == 0xFFu || any_nz == 0u) return -1;
    return 0;
}

static int dp8390_send_frame(uint32_t base, uint8_t *frame, uint32_t len) {
    if (len < 60u || len > 1514u) return -2;
    /* Clear RDC */
    reg_out(base, 0x07u, 0x40u);
    /* Remote DMA Write to TX buffer page 0x40 */
    reg_out(base, 0x0Au, (uint8_t)(len & 0xFFu));
    reg_out(base, 0x0Bu, (uint8_t)((len >> 8) & 0xFFu));
    reg_out(base, 0x08u, 0x00u);
    reg_out(base, 0x09u, 0x40u);
    reg_out(base, 0x00u, 0x12u); /* Remote Write + START */
    WRITE_PORT_BUFFER_UCHAR((uint8_t *)(uintptr_t)(base + 0x10u), frame, len);

    for (uint32_t spin = 0; spin < 4000u; ++spin) {
        uint8_t isr = reg_in(base, 0x07u);
        if (isr == 0xFFu) return -3;
        if (isr & 0x40u) break;
    }
    reg_out(base, 0x07u, 0x40u);

    /* Kick DP8390 transmit */
    reg_out(base, 0x04u, 0x40u); /* TPSR */
    reg_out(base, 0x05u, (uint8_t)(len & 0xFFu));
    reg_out(base, 0x06u, (uint8_t)((len >> 8) & 0xFFu));
    reg_out(base, 0x00u, 0x26u); /* TXP | STA | RD2 */

    for (uint32_t spin = 0; spin < 8000u; ++spin) {
        uint8_t isr = reg_in(base, 0x07u);
        if (isr == 0xFFu) return -4;
        if (isr & 0x02u) {
            reg_out(base, 0x07u, 0x02u);
            return (int)len;
        }
        KeStallExecutionProcessor(5u);
    }
    return -5;
}

int32_t DriverEntry(uint32_t iobase, uint8_t *frame, uint32_t frame_len) {
    if (iobase == 0u || frame == 0) return (int32_t)0xC000000Du;

    /* Reset DP8390 */
    uint8_t rst = reg_in(iobase, 0x1Fu);
    if (rst == 0xFFu && reg_in(iobase, 0x07u) == 0xFFu) {
        return (int32_t)0xC000000Eu; /* STATUS_NO_SUCH_DEVICE */
    }
    reg_out(iobase, 0x1Fu, rst);
    KeStallExecutionProcessor(1000u);

    uint8_t mac[6];
    if (dp8390_read_mac(iobase, mac) != 0) {
        return (int32_t)0xC000000Eu;
    }

    /* Program Page 1 PAR0..PAR5 and CURR */
    reg_out(iobase, 0x00u, 0x61u);
    for (uint32_t i = 0; i < 6u; ++i) {
        reg_out(iobase, 0x01u + i, mac[i]);
    }
    reg_out(iobase, 0x07u, 0x47u); /* CURR */
    for (uint32_t i = 0; i < 8u; ++i) {
        reg_out(iobase, 0x08u + i, 0xFFu); /* MAR0..MAR7 */
    }

    /* Return to Page 0 and activate */
    reg_out(iobase, 0x00u, 0x22u);
    reg_out(iobase, 0x0Du, 0x00u); /* TCR normal */
    reg_out(iobase, 0x0Cu, 0x04u); /* RCR accept broadcast */

    /* Stamp hardware MAC into Ethernet src (offset 6) and ARP sender MAC (offset 22) */
    for (uint32_t i = 0; i < 6u; ++i) {
        frame[6u + i] = mac[i];
        frame[22u + i] = mac[i];
    }

    int tx_rc = dp8390_send_frame(iobase, frame, frame_len);
    return (tx_rc == (int)frame_len) ? 0 : (int32_t)0xC0000001u;
}
'''


def _compile_guest_dp8390_pe(guest_arch: str) -> Tuple[LoadedDriver, bytes]:
    """Compile the freestanding DP8390 guest driver to a deterministic Windows ARM64 or ARM32 PE."""
    if guest_arch == "arm64":
        triple, lld_mach, extra_cc = "aarch64-pc-windows-msvc", "arm64", []
        stem = "ne2000_arm64_guest"
    elif guest_arch == "arm32":
        triple, lld_mach, extra_cc = "thumbv7-pc-windows-msvc", "arm", ["-mcpu=cortex-a15"]
        stem = "rtl8029_arm32_guest"
    else:
        raise ValueError(f"Unsupported guest_arch: {guest_arch}")

    with tempfile.TemporaryDirectory(prefix=f"janus_{stem}_") as td:
        od = Path(td)
        c_p = od / f"{stem}.c"
        obj_p = od / f"{stem}.obj"
        sys_p = od / f"{stem}.sys"
        hal_def = od / "hal.def"
        hal_lib = od / "hal.lib"
        nt_def = od / "ntoskrnl.def"
        nt_lib = od / "ntoskrnl.lib"

        c_p.write_text(DP8390_GUEST_DRIVER_C)
        hal_def.write_text(
            "LIBRARY HAL.dll\nEXPORTS\n"
            "    READ_PORT_UCHAR\n"
            "    WRITE_PORT_UCHAR\n"
            "    WRITE_PORT_BUFFER_UCHAR\n"
        )
        nt_def.write_text(
            "LIBRARY ntoskrnl.exe\nEXPORTS\n"
            "    KeStallExecutionProcessor\n"
        )
        for d_p, l_p in [(hal_def, hal_lib), (nt_def, nt_lib)]:
            r = subprocess.run(
                ["lld-link", f"/machine:{lld_mach}", f"/def:{d_p}", f"/out:{l_p}"],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"implib failed ({lld_mach}):\n{r.stderr}")

        r_cc = subprocess.run(
            [
                "clang", "-x", "c", "-target", triple, *extra_cc,
                "-O2", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-mno-stack-arg-probe",
                "-c", str(c_p), "-o", str(obj_p),
            ],
            capture_output=True, text=True,
        )
        if r_cc.returncode != 0:
            raise RuntimeError(f"clang ({triple}) failed:\n{r_cc.stderr}")

        r_ld = subprocess.run(
            [
                "lld-link", f"/machine:{lld_mach}",
                "/subsystem:native", "/driver", "/nodefaultlib",
                "/dynamicbase", "/nxcompat", "/timestamp:0", "/brepro",
                "/entry:DriverEntry", f"/out:{sys_p}",
                str(obj_p), str(hal_lib), str(nt_lib),
            ],
            capture_output=True, text=True,
        )
        if r_ld.returncode != 0:
            raise RuntimeError(f"lld-link ({lld_mach}) failed:\n{r_ld.stderr}")

        raw = sys_p.read_bytes()
        drv = load_driver(sys_p, name=stem)
        return drv, raw


def build_guest_arm64_and_lift() -> Tuple[LoadedDriver, LiftResult]:
    drv, _ = _compile_guest_dp8390_pe("arm64")
    lifted = lift_arm64_driver(drv, prefix="ne2000_arm64", strict=True)
    return drv, lifted


def build_guest_arm32_and_lift() -> Tuple[LoadedDriver, LiftResult]:
    drv, _ = _compile_guest_dp8390_pe("arm32")
    lifted = lift_arm32_driver(drv, prefix="rtl8029_arm32", strict=True)
    return drv, lifted


NE2000_ARM64_X64_BRIDGE_C = r'''
/* ============================================================================
 * Windows ARM64 (0xAA64) ne2000 -> Windows x86-64 (0x8664) ISA Bridge
 * ============================================================================ */
static const char JANUS_NA64_SENTINEL[] = "JANUS-AOT-NE2000-ARM64-X64-OK!";
static const char *volatile g_na64_sentinel_keep = JANUS_NA64_SENTINEL;

static uint8_t g_na64_img_ram[NE2000_ARM64_IMAGE_SIZE];
static uint8_t g_na64_stack_ram[0x8000];
static uint8_t g_na64_frame_ram[256];

static void na64_on_import(janus_arm64_cpu_t *c, uint32_t idx, const char *name) {
    (void)idx;
    const char *fn = ja_bang(name ? name : "");
    if (ja_eq(fn, "READ_PORT_UCHAR")) {
        c->x[0] = (uint64_t)x64_inb((uint16_t)(c->x[0] & 0xFFFFu));
        return;
    }
    if (ja_eq(fn, "WRITE_PORT_UCHAR")) {
        x64_outb((uint16_t)(c->x[0] & 0xFFFFu), (uint8_t)(c->x[1] & 0xFFu));
        return;
    }
    if (ja_eq(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t port = (uint16_t)(c->x[0] & 0xFFFFu);
        uint64_t buf_va = c->x[1];
        uint32_t cnt = (uint32_t)c->x[2];
        for (uint32_t i = 0; i < cnt; ++i) {
            x64_outb(port, janus_arm64_mem_r8(c->bus, buf_va + (uint64_t)i));
        }
        return;
    }
    if (ja_eq(fn, "KeStallExecutionProcessor")) {
        ja_stall((uint32_t)c->x[0]);
        return;
    }
    c->x[0] = 0ull;
}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)DriverObject; (void)RegistryPath;
    ja_puts("JANUS_NE2000_ARM64_X64: enter\n");

    for (size_t i = 0; i < NE2000_ARM64_IMAGE_SIZE; ++i) g_na64_img_ram[i] = ne2000_arm64_image_bytes[i];
    ja_zero(g_na64_stack_ram, sizeof(g_na64_stack_ram));
    ja_zero(g_na64_frame_ram, sizeof(g_na64_frame_ram));

    /* Build 76-byte Ethernet/ARP frame with JANUS-AOT-NE2000-ARM64-X64-OK! marker */
    static const uint8_t hdr[42] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0x52,0x54,0x00,0xA6,0x40,0x86,
        0x08,0x06,
        0x00,0x01, 0x08,0x00, 0x06, 0x04, 0x00,0x01,
        0x52,0x54,0x00,0xA6,0x40,0x86, 10,0,2,15,
        0x00,0x00,0x00,0x00,0x00,0x00, 10,0,2,2
    };
    for (uint32_t i = 0; i < 42u; ++i) g_na64_frame_ram[i] = hdr[i];
    for (uint32_t i = 0; i < 30u; ++i) g_na64_frame_ram[42u + i] = (uint8_t)g_na64_sentinel_keep[i];
    g_na64_frame_ram[72] = 0xAA; g_na64_frame_ram[73] = 0x55;
    g_na64_frame_ram[74] = 0x64; g_na64_frame_ram[75] = 0x86;

    janus_arm64_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    janus_arm64_bus_map(&bus, NE2000_ARM64_IMAGE_BASE, NE2000_ARM64_IMAGE_SIZE, g_na64_img_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000040000000ull, sizeof(g_na64_stack_ram), g_na64_stack_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000050000000ull, sizeof(g_na64_frame_ram), g_na64_frame_ram, JANUS_MEM_RAM);

    janus_arm64_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = na64_on_import;
    cpu.sp = 0x0000000040007F00ull;
    cpu.x[0] = 0x300ull;               /* ne2k_isa I/O base */
    cpu.x[1] = 0x0000000050000000ull;  /* 76-byte ARP frame */
    cpu.x[2] = 76ull;                  /* frame length */

    ne2000_arm64_call(&cpu, NE2000_ARM64_ENTRY_VA);
    int32_t rc = (int32_t)(uint32_t)cpu.x[0];
    ja_puts("JANUS_NE2000_ARM64_X64: rc="); ja_hex32((uint32_t)rc);
    ja_puts(" blocks="); ja_hex32((uint32_t)cpu.block_count);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" faults="); ja_hex32(bus.fault_count);
    ja_puts("\n");
    return rc;
}
'''


RTL8029_ARM32_ARM64_BRIDGE_C = r'''
/* ============================================================================
 * Windows RT ARM32 Thumb-2 (0x01C4) rtl8029 -> Windows ARM64 (0xAA64) PCIe Bridge
 * ============================================================================ */
static const char JANUS_R32_SENTINEL[] = "JANUS-AOT-RTL8029-ARM32-A64-OK";
static const char *volatile g_r32_sentinel_keep = JANUS_R32_SENTINEL;

static uint8_t g_r32_img_ram[RTL8029_ARM32_IMAGE_SIZE];
static uint8_t g_r32_stack_ram[0x8000];
static uint8_t g_r32_frame_ram[256];
static uint8_t *g_r32_pio_base = 0;
static uint32_t g_r32_bar0_io = 0;
static int g_r32_found = 0;

static uint8_t r32_pio_inb(uint16_t port) {
    if (g_r32_pio_base && g_r32_bar0_io && port >= g_r32_bar0_io && port < g_r32_bar0_io + 0x20u) {
        ja_mb();
        uint8_t v = *(volatile uint8_t *)(g_r32_pio_base + port);
        ja_mb();
        return v;
    }
    return 0xFFu;
}
static void r32_pio_outb(uint16_t port, uint8_t val) {
    if (g_r32_pio_base && g_r32_bar0_io && port >= g_r32_bar0_io && port < g_r32_bar0_io + 0x20u) {
        ja_mb();
        *(volatile uint8_t *)(g_r32_pio_base + port) = val;
        ja_mb();
    }
}

static void pci_scan_ne2k_arm32(void) {
    g_r32_found = 0;
    JA_PA pio_pa; pio_pa.QuadPart = 0x3EFF0000ll;
    g_r32_pio_base = (uint8_t *)MmMapIoSpace(pio_pa, 0x10000u, 0);
    if (!g_r32_pio_base) g_r32_pio_base = (uint8_t *)(uintptr_t)0x3EFF0000ull;

    for (uint32_t b = 0; b < 2 && !g_r32_found; ++b) {
        for (uint32_t d = 0; d < 32 && !g_r32_found; ++d) {
            uint32_t id = pci_cfg_r32(b, d, 0, 0x00);
            if ((id & 0xFFFFu) == 0x10ECu && ((id >> 16) & 0xFFFFu) == 0x8029u) {
                g_r32_found = 1;
                uint32_t bar0 = pci_cfg_r32(b, d, 0, 0x10);
                if ((bar0 & 0xFFFCu) == 0u) {
                    bar0 = 0x1001u;
                    pci_cfg_w32(b, d, 0, 0x10, bar0);
                    bar0 = pci_cfg_r32(b, d, 0, 0x10);
                }
                uint32_t cmd = pci_cfg_r32(b, d, 0, 0x04);
                pci_cfg_w32(b, d, 0, 0x04, cmd | 0x0007u);
                g_r32_bar0_io = bar0 & 0xFFFCu;
            }
        }
    }
}

static void r32_on_import(janus_arm32_cpu_t *c, uint32_t idx, const char *name) {
    (void)idx;
    const char *fn = ja_bang(name ? name : "");
    if (ja_eq(fn, "READ_PORT_UCHAR")) {
        c->r[0] = (uint32_t)r32_pio_inb((uint16_t)(c->r[0] & 0xFFFFu));
        return;
    }
    if (ja_eq(fn, "WRITE_PORT_UCHAR")) {
        r32_pio_outb((uint16_t)(c->r[0] & 0xFFFFu), (uint8_t)(c->r[1] & 0xFFu));
        return;
    }
    if (ja_eq(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t port = (uint16_t)(c->r[0] & 0xFFFFu);
        uint32_t buf_va = c->r[1];
        uint32_t cnt = c->r[2];
        for (uint32_t i = 0; i < cnt; ++i) {
            r32_pio_outb(port, janus_mem_r8(c->bus, buf_va + i));
        }
        return;
    }
    if (ja_eq(fn, "KeStallExecutionProcessor")) {
        ja_stall(c->r[0]);
        return;
    }
    c->r[0] = 0u;
}

int32_t DriverEntry(void *DriverObject, void *RegistryPath) {
    (void)DriverObject; (void)RegistryPath;
    ja_puts("JANUS_RTL8029_ARM32_ARM64: enter\n");
    pci_scan_ne2k_arm32();
    ja_puts("JANUS_RTL8029_ARM32_ARM64: pci_found="); ja_hex32((uint32_t)g_r32_found);
    ja_puts(" bar0="); ja_hex32(g_r32_bar0_io); ja_puts("\n");
    if (!g_r32_found) return (int32_t)0xC000000Eu;

    for (size_t i = 0; i < RTL8029_ARM32_IMAGE_SIZE; ++i) g_r32_img_ram[i] = rtl8029_arm32_image_bytes[i];
    ja_zero(g_r32_stack_ram, sizeof(g_r32_stack_ram));
    ja_zero(g_r32_frame_ram, sizeof(g_r32_frame_ram));

    /* Build 76-byte Ethernet/ARP frame with JANUS-AOT-RTL8029-ARM32-A64-OK marker */
    static const uint8_t hdr[42] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0x52,0x54,0x00,0xA3,0x20,0x64,
        0x08,0x06,
        0x00,0x01, 0x08,0x00, 0x06, 0x04, 0x00,0x01,
        0x52,0x54,0x00,0xA3,0x20,0x64, 10,0,2,16,
        0x00,0x00,0x00,0x00,0x00,0x00, 10,0,2,2
    };
    for (uint32_t i = 0; i < 42u; ++i) g_r32_frame_ram[i] = hdr[i];
    for (uint32_t i = 0; i < 30u; ++i) g_r32_frame_ram[42u + i] = (uint8_t)g_r32_sentinel_keep[i];
    g_r32_frame_ram[72] = 0xAA; g_r32_frame_ram[73] = 0x55;
    g_r32_frame_ram[74] = 0x32; g_r32_frame_ram[75] = 0x64;

    janus_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    janus_bus_map(&bus, RTL8029_ARM32_IMAGE_BASE, RTL8029_ARM32_IMAGE_SIZE, g_r32_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(g_r32_stack_ram), g_r32_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x50000000u, sizeof(g_r32_frame_ram), g_r32_frame_ram, JANUS_MEM_RAM);

    janus_arm32_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = r32_on_import;
    cpu.r[13] = 0x40007F00u; /* SP */
    cpu.r[0] = g_r32_bar0_io;
    cpu.r[1] = 0x50000000u;
    cpu.r[2] = 76u;

    rtl8029_arm32_call(&cpu, RTL8029_ARM32_ENTRY_VA);
    int32_t rc = (int32_t)cpu.r[0];
    ja_puts("JANUS_RTL8029_ARM32_ARM64: rc="); ja_hex32((uint32_t)rc);
    ja_puts(" blocks="); ja_hex32((uint32_t)cpu.block_count);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" faults="); ja_hex32(bus.fault_count);
    ja_puts("\n");
    return rc;
}
'''


def build_ne2000_arm64_x64_sys(
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> DualIsaSysAudit:
    """Compile & lift a Windows ARM64 DP8390 driver into a Windows x86-64 HVCI W^X `.sys`."""
    _drv, lifted = build_guest_arm64_and_lift()
    c_src = lifted.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + NE2000_ARM64_X64_BRIDGE_C
    return compile_dual_isa_sys(
        c_source=c_src,
        out_dir=out_dir,
        stem="JANUS_AOT_NE2000_ARM64_X64_NT10_HVCI",
        target_arch="x86_64",
        expected_marker=NE2000_ARM64_EXPECTED_MARKER,
        opt_level=opt_level,
        allowed_exports=DUAL_ISA_NTOS_EXPORTS,
    )


def build_rtl8029_arm32_arm64_sys(
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> DualIsaSysAudit:
    """Compile & lift a Windows RT ARM32 Thumb-2 DP8390 driver into a Windows ARM64 HVCI W^X `.sys`."""
    _drv, lifted = build_guest_arm32_and_lift()
    c_src = lifted.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + RTL8029_ARM32_ARM64_BRIDGE_C
    return compile_dual_isa_sys(
        c_source=c_src,
        out_dir=out_dir,
        stem="JANUS_AOT_RTL8029_ARM32_ARM64_NT10_HVCI",
        target_arch="arm64",
        expected_marker=RTL8029_ARM32_EXPECTED_MARKER,
        opt_level=opt_level,
        allowed_exports=DUAL_ISA_NTOS_EXPORTS,
    )
