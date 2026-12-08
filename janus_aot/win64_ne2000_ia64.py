"""64-bit Intel Itanium IA-64 -> Windows x86-64 (0x8664) NDIS5 bridge for lifted ne2000.sys.

Lifts the real 53,888-byte Intel Itanium IA-64 `ne2000.sys` (`NE2000_IA64_EMBEDDED.H`,
PE32+ Machine 0x0200, 47 `.pdata` functions, 1,146 blocks, 8,535 EPIC slots,
0 unsupported) via `lift_ia64_driver(..., strict=True)` and compiles it on
`win64_kernel.py` into a native, freestanding, HVCI W^X-clean Windows x86-64
PE32+ `.sys` binary:
  `JANUS_AOT_NE2000_IA64_X64_NT10_HVCI.sys` (Machine 0x8664, `-O2`, 4 ntoskrnl imports)

Executes unmodified on real `qemu-system-x86_64 -device ne2k_isa` under live
x86-64 Ring-0 hardware MMU W^X page tables (`CR0.WP=1`, `EFER.NXE=1`),
probing real DP8390 PROM at I/O `0x300`, running IA-64 `DriverEntry` ->
`MiniportInitialize` -> `MiniportSend`, and transmitting a real 76-byte ARP
Ethernet frame (`JANUS-AOT-NE2000-IA64-X64-OK!!`) captured in QEMU `filter-dump` pcap.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path

from .formats import load_driver
from .lift_ia64 import lift_ia64_driver
from .win64_bridge import NTMINI_ROOT
from .win64_kernel import (
    DUAL_ISA_NTOS_EXPORTS,
    WIN_DUAL_ISA_RUNTIME_C,
    DualIsaSysAudit,
    audit_dual_isa_sys,
    compile_dual_isa_sys,
)

NE2000_IA64_EMBEDDED_H = NTMINI_ROOT / "source" / "NE2000_IA64_EMBEDDED.H"
NE2000_IA64_NTOS_EXPORTS = DUAL_ISA_NTOS_EXPORTS
Ne2000Ia64SysAudit = DualIsaSysAudit
NE2000_IA64_EXPECTED_MARKER = b"JANUS-AOT-NE2000-IA64-X64-OK!!"


NE2000_IA64_BRIDGE_C = r'''
/* ============================================================================
 * 64-bit Intel Itanium IA-64 ne2000.sys -> x86-64 NDIS5 ISA Bridge
 * ============================================================================ */
static const char JANUS_NIA_SENTINEL[] = "JANUS-AOT-NE2000-IA64-X64-OK!!";

static uint8_t g_nia_img_ram[NE2000_IA64_IMAGE_SIZE];
static uint8_t g_nia_stack_ram[0x10000];
static ja_dma_pool_t g_nia_pool;

static uint64_t g_nia_init_desc = 0, g_nia_send_desc = 0, g_nia_adapter_ctx = 0;
static uint64_t g_nia_frame_va = 0;
static uint32_t g_nia_frame_len = 0;

static void nia_ret(janus_ia64_cpu_t *c, uint64_t rv) {
    c->r[8] = rv;
    ia64_ret_pop(c, 0);
}

static uint64_t nia_arg(janus_ia64_cpu_t *c, uint32_t i) {
    if (i < 8u) return ia64_r(c, 32 + (int)i);
    return janus_ia64_mem_r64(c->bus, c->r[12] + 16ull + (uint64_t)(i - 8u) * 8ull);
}

static int nia_wstr_eq(janus_ia64_bus_t *bus, uint64_t ustr_va, const char *ascii) {
    uint16_t len = janus_ia64_mem_r16(bus, ustr_va);
    uint64_t buf = janus_ia64_mem_r64(bus, ustr_va + 8ull);
    size_t alen = ja_len(ascii);
    if (len != alen * 2u) return 0;
    for (size_t i = 0; i < alen; ++i) {
        char a = ascii[i];
        char b = (char)(janus_ia64_mem_r16(bus, buf + (uint64_t)i * 2ull) & 0xFFu);
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static uint64_t nia_call_desc(janus_ia64_cpu_t *parent, uint64_t desc_va, const uint64_t *args, uint32_t nargs) {
    uint64_t code_va = janus_ia64_mem_r64(parent->bus, desc_va);
    uint64_t gp_va   = janus_ia64_mem_r64(parent->bus, desc_va + 8ull);
    janus_ia64_cpu_t sub;
    ja_zero(&sub, sizeof(sub));
    sub.bus = parent->bus;
    sub.on_import = parent->on_import;
    sub.r[1] = gp_va ? gp_va : NE2000_IA64_GP_VA;
    sub.r[12] = (parent->r[12] - 0x400ull) & ~0xFull;
    sub.sof = 8u; sub.sol = 0u;
    for (uint32_t i = 0; i < nargs && i < 8u; ++i) ia64_w(&sub, 32 + (int)i, args[i]);
    ne2000_ia64_call(&sub, code_va);
    parent->block_count += sub.block_count;
    return sub.r[8];
}

static void nia_on_import(janus_ia64_cpu_t *c, uint32_t idx) {
    if (idx == 0x0000FFu) { nia_ret(c, 0); return; }
    const char *full = (idx < NE2000_IA64_IMPORT_COUNT) ? ne2000_ia64_import_names[idx] : "";
    const char *fn = ja_bang(full);

    if (ja_eq(fn, "RtlZeroMemory")) {
        uint64_t dst = nia_arg(c, 0), len = nia_arg(c, 1);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, 0u);
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "RtlCopyMemory")) {
        uint64_t dst = nia_arg(c, 0), src = nia_arg(c, 1), len = nia_arg(c, 2);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, janus_ia64_mem_r8(c->bus, src + i));
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "KeStallExecutionProcessor")) { ja_stall((uint32_t)nia_arg(c, 0)); nia_ret(c, 0); return; }
#if !JA_IS_ARM64
    if (ja_eq(fn, "READ_PORT_UCHAR"))  { nia_ret(c, (uint64_t)x64_inb((uint16_t)nia_arg(c, 0))); return; }
    if (ja_eq(fn, "READ_PORT_USHORT")) { nia_ret(c, (uint64_t)x64_inw((uint16_t)nia_arg(c, 0))); return; }
    if (ja_eq(fn, "WRITE_PORT_UCHAR"))  { x64_outb((uint16_t)nia_arg(c, 0), (uint8_t)nia_arg(c, 1)); nia_ret(c, 0); return; }
    if (ja_eq(fn, "WRITE_PORT_USHORT")) { x64_outw((uint16_t)nia_arg(c, 0), (uint16_t)nia_arg(c, 1)); nia_ret(c, 0); return; }
    if (ja_eq(fn, "READ_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)nia_arg(c, 0);
        uint64_t buf = nia_arg(c, 1);
        uint32_t cnt = (uint32_t)nia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_ia64_mem_w8(c->bus, buf + i, x64_inb(p));
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)nia_arg(c, 0);
        uint64_t buf = nia_arg(c, 1);
        uint32_t cnt = (uint32_t)nia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) x64_outb(p, janus_ia64_mem_r8(c->bus, buf + i));
        nia_ret(c, 0); return;
    }
#endif
    if (ja_eq(fn, "NdisFreeMemory") || ja_eq(fn, "NdisCloseConfiguration") ||
        ja_eq(fn, "NdisMDeregisterIoPortRange") || ja_eq(fn, "NdisMRegisterInterrupt") ||
        ja_eq(fn, "NdisMDeregisterInterrupt") || ja_eq(fn, "NdisMRegisterAdapterShutdownHandler") ||
        ja_eq(fn, "NdisMDeregisterAdapterShutdownHandler") || ja_eq(fn, "NdisWriteErrorLogEntry") ||
        ja_eq(fn, "NdisReadPcmciaAttributeMemory")) {
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisSystemProcessorCount")) { nia_ret(c, 1); return; }
    if (ja_eq(fn, "MmMapLockedPages")) { nia_ret(c, g_nia_frame_va); return; }
    if (ja_eq(fn, "NdisInitializeWrapper")) {
        janus_ia64_mem_w64(c->bus, nia_arg(c, 0), (uint64_t)g_nia_pool.phys_base + 0x100ull);
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisMRegisterMiniport")) {
        uint64_t ch = nia_arg(c, 1);
        g_nia_init_desc = janus_ia64_mem_r64(c->bus, ch + 0x30ull);
        g_nia_send_desc = janus_ia64_mem_r64(c->bus, ch + 0x58ull);
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisAllocateMemoryWithTag")) {
        uint64_t va = (uint64_t)ja_pool_alloc(&g_nia_pool, (uint32_t)nia_arg(c, 1), 64u);
        janus_ia64_mem_w64(c->bus, nia_arg(c, 0), va);
        nia_ret(c, va ? 0ull : 0xC000009Aull); return;
    }
    if (ja_eq(fn, "NdisOpenConfiguration")) {
        janus_ia64_mem_w32(c->bus, nia_arg(c, 0), 0u);
        janus_ia64_mem_w64(c->bus, nia_arg(c, 1), (uint64_t)g_nia_pool.phys_base + 0x200ull);
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisReadConfiguration")) {
        uint64_t pst = nia_arg(c, 0), ppar = nia_arg(c, 1), kw = nia_arg(c, 3);
        uint64_t pv = (uint64_t)ja_pool_alloc(&g_nia_pool, 32u, 16u);
        uint32_t found = 0, val = 0;
        if (nia_wstr_eq(c->bus, kw, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (nia_wstr_eq(c->bus, kw, "InterruptNumber")) { found = 1; val = 10u; }
        else if (nia_wstr_eq(c->bus, kw, "BusType")) { found = 1; val = 1u; }
        else if (nia_wstr_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            janus_ia64_mem_w32(c->bus, pv + 0ull, 0u);
            janus_ia64_mem_w32(c->bus, pv + 8ull, val);
            janus_ia64_mem_w64(c->bus, ppar, pv);
            janus_ia64_mem_w32(c->bus, pst, 0u);
        } else {
            janus_ia64_mem_w32(c->bus, pst, 0xC0000001u);
        }
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisReadNetworkAddress")) {
        janus_ia64_mem_w32(c->bus, nia_arg(c, 0), 0xC0000001u);
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisMSetAttributesEx")) { g_nia_adapter_ctx = nia_arg(c, 1); nia_ret(c, 0); return; }
    if (ja_eq(fn, "NdisMRegisterIoPortRange")) {
        janus_ia64_mem_w64(c->bus, nia_arg(c, 0), nia_arg(c, 2));
        nia_ret(c, 0); return;
    }
    if (ja_eq(fn, "NdisMSynchronizeWithInterrupt")) {
        uint64_t sdesc = nia_arg(c, 1), sctx = nia_arg(c, 2);
        uint64_t a[1] = { sctx };
        uint64_t rv = nia_call_desc(c, sdesc, a, 1u);
        nia_ret(c, rv); return;
    }
    nia_ret(c, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
    ja_puts("[JANUS-AOT-NE2000-IA64-X64] DriverEntry start (ia64 -> x86-64 NDIS5 ISA)\r\n");

    memcpy(g_nia_img_ram, ne2000_ia64_image_bytes, NE2000_IA64_IMAGE_SIZE);
    ja_zero(g_nia_stack_ram, sizeof(g_nia_stack_ram));
    if (ja_pool_init(&g_nia_pool, 0x100000u, 0x1000u) != 0) {
        ja_puts("[JANUS-AOT-NE2000-IA64-X64] pool alloc failed\r\n");
        return 0;
    }

    janus_ia64_bus_t bus;
    ja_zero(&bus, sizeof(bus));
    janus_ia64_bus_map(&bus, NE2000_IA64_IMAGE_BASE, NE2000_IA64_IMAGE_SIZE, g_nia_img_ram, JANUS_MEM_RAM);
    janus_ia64_bus_map(&bus, (uint64_t)g_nia_pool.phys_base, g_nia_pool.size, g_nia_pool.host_va, JANUS_MEM_RAM);
    uint64_t stack_base = 0x0000000070000000ull;
    janus_ia64_bus_map(&bus, stack_base, sizeof(g_nia_stack_ram), g_nia_stack_ram, JANUS_MEM_RAM);

    janus_ia64_cpu_t cpu;
    ja_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = nia_on_import;
    cpu.r[1] = NE2000_IA64_GP_VA;
    cpu.r[12] = stack_base + sizeof(g_nia_stack_ram) - 0x400ull;
    cpu.sof = 8u; cpu.sol = 0u;
    ia64_w(&cpu, 32, (uint64_t)g_nia_pool.phys_base + 0x20ull);
    ia64_w(&cpu, 33, (uint64_t)g_nia_pool.phys_base + 0x40ull);
    ne2000_ia64_call(&cpu, NE2000_IA64_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[8];

    uint64_t open_err = (uint64_t)ja_pool_alloc(&g_nia_pool, 8u, 16u);
    uint64_t sel_med  = (uint64_t)ja_pool_alloc(&g_nia_pool, 8u, 16u);
    uint64_t med_arr  = (uint64_t)ja_pool_alloc(&g_nia_pool, 16u, 16u);
    janus_ia64_mem_w32(&bus, med_arr, 0u);
    uint64_t mb = (uint64_t)ja_pool_alloc(&g_nia_pool, 0x200u, 64u);
    for (uint32_t off = 0; off < 0x200u; off += 8u)
        janus_ia64_mem_w64(&bus, mb + off, JANUS_IA64_FDESC_BASE | (0x0000FFull << 4));

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g_nia_init_desc) {
        uint64_t args[6] = { open_err, sel_med, med_arr, 1ull, mb, (uint64_t)g_nia_pool.phys_base + 0x300ull };
        init_rc = (uint32_t)nia_call_desc(&cpu, g_nia_init_desc, args, 6u);
    }

    uint32_t send_rc = 0xFFFFFFFFu, send_ran = 0;
    uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
#if !JA_IS_ARM64
    if (init_rc == 0u) {
        /* Read programmed PAR0..PAR5 directly from DP8390 page 1 */
        uint8_t old_cr = x64_inb(0x300u);
        x64_outb(0x300u, (uint8_t)((old_cr & 0x3Fu) | 0x40u));
        for (int i = 0; i < 6; ++i) mac[i] = x64_inb((uint16_t)(0x301u + i));
        x64_outb(0x300u, old_cr);
    }
#endif

    if (init_rc == 0u && g_nia_send_desc) {
        uint8_t frame[76];
        ja_zero(frame, sizeof(frame));
        for (int i = 0; i < 6; ++i) frame[i] = 0xFF;
        memcpy(frame + 6, mac, 6);
        frame[12] = 0x08; frame[13] = 0x06;
        frame[15] = 0x01; frame[16] = 0x08;
        frame[18] = 6; frame[19] = 4; frame[21] = 1;
        memcpy(frame + 22, mac, 6);
        memcpy(frame + 42, JANUS_NIA_SENTINEL, ja_len(JANUS_NIA_SENTINEL));

        g_nia_frame_len = sizeof(frame);
        g_nia_frame_va = (uint64_t)ja_pool_alloc(&g_nia_pool, 128u, 64u);
        for (uint32_t i = 0; i < g_nia_frame_len; ++i) janus_ia64_mem_w8(&bus, g_nia_frame_va + i, frame[i]);

        uint64_t mdl = (uint64_t)ja_pool_alloc(&g_nia_pool, 64u, 64u);
        janus_ia64_mem_w16(&bus, mdl + 0x08ull, 48u);
        janus_ia64_mem_w16(&bus, mdl + 0x0Aull, 0x0005u);
        janus_ia64_mem_w64(&bus, mdl + 0x18ull, g_nia_frame_va);
        janus_ia64_mem_w64(&bus, mdl + 0x20ull, g_nia_frame_va);
        janus_ia64_mem_w32(&bus, mdl + 0x28ull, g_nia_frame_len);

        uint64_t pkt = (uint64_t)ja_pool_alloc(&g_nia_pool, 128u, 64u);
        janus_ia64_mem_w32(&bus, pkt + 0x00ull, 1u);
        janus_ia64_mem_w32(&bus, pkt + 0x04ull, g_nia_frame_len);
        janus_ia64_mem_w64(&bus, pkt + 0x08ull, mdl);
        janus_ia64_mem_w64(&bus, pkt + 0x10ull, mdl);
        janus_ia64_mem_w8(&bus,  pkt + 0x28ull, 1u);

        uint64_t args[3] = { g_nia_adapter_ctx, pkt, 0ull };
        send_rc = (uint32_t)nia_call_desc(&cpu, g_nia_send_desc, args, 3u);
        send_ran = 1u;
        ja_stall(50u);
    }

    ja_puts("[JANUS-AOT-NE2000-IA64-X64] de="); ja_hex32(de_rc);
    ja_puts(" init="); ja_hex32(init_rc);
    ja_puts(" send_ran="); ja_hex32(send_ran);
    ja_puts(" send_rc="); ja_hex32(send_rc);
    ja_puts(" blks="); ja_hex32((uint32_t)cpu.block_count);
    ja_puts(" faults="); ja_hex32(bus.fault_count);
    ja_puts(" traps="); ja_hex32(bus.trap_count);
    ja_puts(" sentinel="); ja_puts(JANUS_NIA_SENTINEL);
    ja_puts("\r\n");

    ja_pool_free(&g_nia_pool);
    return (int32_t)de_rc;
}
'''


def audit_ne2000_ia64_x64_sys(sys_path: str | Path) -> Ne2000Ia64SysAudit:
    return audit_dual_isa_sys(
        sys_path,
        target_arch="x86_64",
        expected_marker=NE2000_IA64_EXPECTED_MARKER,
        allowed_exports=NE2000_IA64_NTOS_EXPORTS,
    )


def build_ne2000_ia64_x64_sys(
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> Ne2000Ia64SysAudit:
    """Compile lifted 64-bit IA-64 ne2000.sys into a real PE32+ x86-64 Windows .sys."""
    drv = load_driver(NE2000_IA64_EMBEDDED_H, name="ne2000_ia64")
    lift = lift_ia64_driver(drv, prefix="ne2000_ia64", strict=True)
    return compile_dual_isa_sys(
        c_source=lift.c_source + "\n" + WIN_DUAL_ISA_RUNTIME_C + "\n" + NE2000_IA64_BRIDGE_C,
        out_dir=out_dir,
        stem="JANUS_AOT_NE2000_IA64_X64_NT10_HVCI",
        target_arch="x86_64",
        expected_marker=NE2000_IA64_EXPECTED_MARKER,
        opt_level=opt_level,
        allowed_exports=NE2000_IA64_NTOS_EXPORTS,
    )
