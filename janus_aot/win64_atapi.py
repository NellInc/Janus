"""Freestanding Windows x64 IDE/ATAPI Storage (READ + WRITE) bridge for lifted atapi.sys.

Lifts the real 27,600-byte 32-bit x86 `atapi.sys` SCSIPORT storage driver into
portable C and compiles it into `JANUS_AOT_ATAPI_X64_NT10_HVCI.sys` (PE32+ AMD64,
HVCI W^X clean, checksum-verified, real VXDWRAP64.ASM port I/O, 4 ntoskrnl imports).

Executes on real QEMU PIIX3 IDE (`-drive file=disk.raw,format=raw,if=ide,index=0`):
  1. `DriverEntry` -> `ScsiPortInitialize` -> `HwFindAdapter` -> `HwInitialize`
  2. `HwStartIo(READ(10) LBA 1)` into a `memset(0)` buffer -> prints ASCII sector
     bytes read from the real QEMU disk (`JANUS-AOT-ATAPI-READ-X64-CROSS!!`) to 0xE9
  3. `HwStartIo(WRITE(10) LBA 7)` writing `JANUS-AOT-ATAPI-WRITE-X64-CROSS!` to LBA 7
     (verified OUTSIDE QEMU directly in raw disk bytes after shutdown!)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
from typing import List

from .formats import load_driver
from .lift_x86 import lift_x86_driver
from .win64_bridge import (
    ALLOWED_NTOSKRNL_EXPORTS,
    GuestSysAudit,
    NTMINI_ROOT,
    VXDWRAP64_ASM,
    WIN64_COMMON_C,
    _patch_pe_headers_and_checksum,
    audit_guest_sys,
)


WIN64_ATAPI_BRIDGE_C = r'''
/* ============================================================================
 * Windows x64 Kernel Bridge for Lifted 32-bit atapi.sys (IDE READ + WRITE)
 * Targets real QEMU PIIX3 primary IDE (0x1F0..0x1F7, 0x3F6).
 * ============================================================================ */
static const char JANUS_ATAPI_WRITE_SIG[] = "JANUS-AOT-ATAPI-WRITE-X64-CROSS!";

static uint8_t g_at_img_ram[ATAPI_IMAGE_SIZE];
static uint8_t g_at_stack_ram[0x10000];
static ja_dma_pool_t g_at_pool;

static uint32_t g_at_hw_init = 0, g_at_hw_startio = 0, g_at_hw_intr = 0, g_at_hw_find = 0;
static uint32_t g_at_dev_ext = 0, g_at_dev_ext_sz = 0, g_at_lu_ext_sz = 0, g_at_srb_ext_sz = 0;
static uint32_t g_at_find_rc = 0xFFFFFFFFu, g_at_init_rc = 0xFFFFFFFFu;
static uint32_t g_at_completed_srb = 0, g_at_completed_st = 0xFFu;
static uint32_t g_at_timer_fn = 0;

static void at_ret(janus_x86_cpu_t *c, uint32_t rv, uint32_t nargs) {
    uint32_t ra = x86_pop32(c);
    c->r[X86_ESP] += nargs * 4u;
    c->r[X86_EAX] = rv;
    c->eip = ra;
}
static uint32_t at_arg(janus_x86_cpu_t *c, uint32_t i) {
    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + i * 4u);
}

static void atapi_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    const char *full = (import_id < ATAPI_IMPORT_COUNT) ? atapi_import_names[import_id] : "";
    const char *fn = ja_after_bang(full);

    if (ja_streq(fn, "ScsiPortReadPortUchar"))  { at_ret(c, (uint32_t)x64_inb((uint16_t)at_arg(c, 0)), 1); return; }
    if (ja_streq(fn, "ScsiPortReadPortUshort")) { at_ret(c, (uint32_t)x64_inw((uint16_t)at_arg(c, 0)), 1); return; }
    if (ja_streq(fn, "ScsiPortReadPortUlong"))  { at_ret(c, x64_ind((uint16_t)at_arg(c, 0)), 1); return; }
    if (ja_streq(fn, "ScsiPortWritePortUchar")) { x64_outb((uint16_t)at_arg(c, 0), (uint8_t)at_arg(c, 1)); at_ret(c, 0, 2); return; }
    if (ja_streq(fn, "ScsiPortWritePortUlong")) { x64_outd((uint16_t)at_arg(c, 0), at_arg(c, 1)); at_ret(c, 0, 2); return; }
    if (ja_streq(fn, "ScsiPortReadPortBufferUshort")) {
        uint16_t port = (uint16_t)at_arg(c, 0);
        uint32_t buf = at_arg(c, 1), cnt = at_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w16(c->bus, buf + i * 2u, x64_inw(port));
        at_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "ScsiPortReadPortBufferUlong")) {
        uint16_t port = (uint16_t)at_arg(c, 0);
        uint32_t buf = at_arg(c, 1), cnt = at_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w32(c->bus, buf + i * 4u, x64_ind(port));
        at_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "ScsiPortWritePortBufferUshort")) {
        uint16_t port = (uint16_t)at_arg(c, 0);
        uint32_t buf = at_arg(c, 1), cnt = at_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) x64_outw(port, janus_mem_r16(c->bus, buf + i * 2u));
        at_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "ScsiPortWritePortBufferUlong")) {
        uint16_t port = (uint16_t)at_arg(c, 0);
        uint32_t buf = at_arg(c, 1), cnt = at_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) x64_outd(port, janus_mem_r32(c->bus, buf + i * 4u));
        at_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "ScsiPortStallExecution")) {
        x64_stall_1us();
        at_ret(c, 0, 1); return;
    }
    if (ja_streq(fn, "ScsiPortGetDeviceBase")) {
        at_ret(c, at_arg(c, 3), 7); return;
    }
    if (ja_streq(fn, "ScsiPortFreeDeviceBase")) { at_ret(c, 0, 2); return; }
    if (ja_streq(fn, "ScsiPortConvertUlongToPhysicalAddress")) {
        c->r[X86_EDX] = 0;
        at_ret(c, at_arg(c, 0), 1); return;
    }
    if (ja_streq(fn, "ScsiPortGetUncachedExtension")) {
        static uint32_t uc = 0;
        uint32_t sz = at_arg(c, 2);
        if (!uc) uc = ja_pool_alloc(&g_at_pool, sz ? sz : 4096u);
        at_ret(c, uc, 3); return;
    }
    if (ja_streq(fn, "ScsiPortGetPhysicalAddress")) {
        uint32_t va = at_arg(c, 2), p_len = at_arg(c, 3);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        c->r[X86_EDX] = 0;
        at_ret(c, va, 4); return;
    }
    if (ja_streq(fn, "ScsiPortGetBusData")) { at_ret(c, 0, 6); return; }
    if (ja_streq(fn, "ScsiPortSetBusDataByOffset")) { at_ret(c, 0, 7); return; }
    if (ja_streq(fn, "ScsiPortMoveMemory")) {
        uint32_t dst = at_arg(c, 0), src = at_arg(c, 1), len = at_arg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        at_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "ScsiPortLogError")) { at_ret(c, 0, 7); return; }
    if (ja_streq(fn, "ScsiPortCompleteRequest")) {
        g_at_completed_srb = 1u;
        g_at_completed_st = at_arg(c, 4) & 0xFFu;
        at_ret(c, 0, 5); return;
    }
    if (ja_streq(fn, "ScsiPortNotification")) {
        uint32_t nt = at_arg(c, 0);
        if (nt == 0u) { /* RequestComplete */
            uint32_t srb = at_arg(c, 2);
            g_at_completed_srb = srb;
            g_at_completed_st = janus_mem_r8(c->bus, srb + 3u);
        } else if (nt == 7u) { /* RequestTimerCall */
            g_at_timer_fn = at_arg(c, 2);
        }
        uint32_t ra = x86_pop32(c); c->r[X86_EAX] = 0; c->eip = ra; return;
    }
    if (ja_streq(fn, "ScsiPortInitialize")) {
        uint32_t hwid = at_arg(c, 2), hwctx = at_arg(c, 3);
        uint32_t iface = janus_mem_r32(c->bus, hwid + 4u);
        /* ATAPI calls ScsiPortInitialize multiple times (ISA/PCI/EISA); drive only the first ISA pass! */
        if (g_at_find_rc == 1u) { at_ret(c, 0, 4); return; }
        if (iface != 1u && iface != 0u) { at_ret(c, 0xC000000Eu, 4); return; }
        g_at_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_at_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_at_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_at_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_at_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_at_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_at_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_at_dev_ext = ja_pool_alloc(&g_at_pool, g_at_dev_ext_sz ? g_at_dev_ext_sz : 4096u);
        uint32_t cfg = ja_pool_alloc(&g_at_pool, 512);
        uint32_t ar  = ja_pool_alloc(&g_at_pool, 128);
        uint32_t ag  = ja_pool_alloc(&g_at_pool, 4);
        uint32_t argstr = ja_pool_alloc(&g_at_pool, 16);
        /* Authentic Windows NT 4.0 SCSIPORT ArgumentString ("dump=1") tells atapi.sys
         * to claim primary IDE ATA HDDs directly instead of yielding 0x1F0 to atdisk.sys. */
        static const char DUMP_ARG[] = "dump=1";
        for (uint32_t i = 0; DUMP_ARG[i]; ++i) janus_mem_w8(c->bus, argstr + i, (uint8_t)DUMP_ARG[i]);
        uint32_t n_ar = janus_mem_r32(c->bus, hwid + 48u);
        if (n_ar == 0u || n_ar > 8u) n_ar = 6u;
        janus_mem_w32(c->bus, cfg + 0x00u, 0x84u);
        janus_mem_w32(c->bus, cfg + 0x08u, 1u);       /* Isa */
        janus_mem_w32(c->bus, cfg + 0x14u, 1u);       /* Latched */
        janus_mem_w32(c->bus, cfg + 0x18u, 0x10000u); /* MaximumTransferLength */
        janus_mem_w32(c->bus, cfg + 0x1Cu, 17u);      /* NumberOfPhysicalBreaks */
        janus_mem_w32(c->bus, cfg + 0x34u, n_ar);     /* NumberOfAccessRanges */
        janus_mem_w32(c->bus, cfg + 0x38u, ar);       /* AccessRanges (zeroed so HwFindAdapter probes 0x1F0) */
        janus_mem_w8(c->bus,  cfg + 0x40u, 1u);       /* NumberOfBuses */
        janus_mem_w8(c->bus,  cfg + 0x51u, 1u);       /* MapBuffers = TRUE */
        janus_mem_w8(c->bus,  cfg + 0x59u, 8u);       /* MaximumNumberOfTargets */

        janus_x86_cpu_t sub; ja_memcpy(&sub, c, sizeof(sub));
        x86_push32(&sub, ag);
        x86_push32(&sub, cfg);
        x86_push32(&sub, argstr);
        x86_push32(&sub, 0u);
        x86_push32(&sub, hwctx);
        x86_push32(&sub, g_at_dev_ext);
        atapi_call(&sub, g_at_hw_find);
        g_at_find_rc = sub.r[X86_EAX];
        ja_dbg_puts("[JANUS-AOT-X64] ATAPI HwFindAdapter rc="); ja_dbg_hex32(g_at_find_rc);
        ja_dbg_puts(" blks="); ja_dbg_hex32((uint32_t)sub.block_count); ja_dbg_puts("\r\n");
        if (g_at_find_rc == 1u && g_at_hw_init) {
            x86_push32(&sub, g_at_dev_ext);
            atapi_call(&sub, g_at_hw_init);
            g_at_init_rc = sub.r[X86_EAX] & 0xFFu;
            ja_dbg_puts("[JANUS-AOT-X64] ATAPI HwInitialize rc="); ja_dbg_hex32(g_at_init_rc); ja_dbg_puts("\r\n");
        }
        c->block_count = sub.block_count;
        at_ret(c, (g_at_find_rc == 1u) ? 0u : 0xC000000Eu, 4);
        return;
    }
    at_ret(c, 0, 0);
}

static uint32_t atapi_run_srb(janus_x86_cpu_t *cpu, janus_bus_t *bus, uint8_t opcode, uint32_t lba,
                              uint32_t flags, uint32_t buf_va, uint32_t xfer_len, uint8_t cdb_len) {
    uint32_t srb   = ja_pool_alloc(&g_at_pool, 64);
    uint32_t sense = ja_pool_alloc(&g_at_pool, 32);
    uint32_t ext   = ja_pool_alloc(&g_at_pool, g_at_srb_ext_sz ? g_at_srb_ext_sz : 256u);
    janus_mem_w16(bus, srb + 0x00u, 0x40u);
    janus_mem_w8(bus,  srb + 0x02u, 0x00u); /* EXECUTE_SCSI */
    janus_mem_w8(bus,  srb + 0x0Au, cdb_len);
    janus_mem_w8(bus,  srb + 0x0Bu, 18u);   /* SenseInfoBufferLength */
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

    g_at_completed_srb = 0; g_at_completed_st = 0xFFu;
    x86_push32(cpu, srb);
    x86_push32(cpu, g_at_dev_ext);
    atapi_call(cpu, g_at_hw_startio);
    /* Drive completion via HwInterrupt (PIO IDE raises IRQ when DRQ/done) */
    uint16_t base1 = (uint16_t)janus_mem_r32(bus, g_at_dev_ext + 0x04u);
    if (!base1) base1 = 0x1F0u;
    for (uint32_t i = 0; i < 64u && g_at_completed_srb == 0u; ++i) {
        for (uint32_t w = 0; w < 200u; ++w) {
            if ((x64_inb((uint16_t)(base1 + 7u)) & 0x80u) == 0u) break; /* wait !BSY */
            x64_stall_1us();
        }
        x86_push32(cpu, g_at_dev_ext);
        atapi_call(cpu, g_at_hw_intr);
    }
    return g_at_completed_st;
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
    ja_dbg_puts("[JANUS-AOT-X64] ATAPI (x86-32 -> x64 IDE R+W) DriverEntry start\r\n");

    ja_memcpy(g_at_img_ram, atapi_image_bytes, ATAPI_IMAGE_SIZE);
    ja_memzero(g_at_stack_ram, sizeof(g_at_stack_ram));
    if (ja_pool_init(&g_at_pool, 0x80000u, 0x3FFFFFFFull) != 0) {
        ja_dbg_puts("[JANUS-AOT-X64] ATAPI pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_memzero(&bus, sizeof(bus));
    bus.port_in  = ja_hw_port_in;
    bus.port_out = ja_hw_port_out;
    janus_bus_map(&bus, ATAPI_IMAGE_BASE, ATAPI_IMAGE_SIZE, g_at_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_at_pool.phys_base, g_at_pool.size, g_at_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_at_stack_ram), g_at_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    ja_memzero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = atapi_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_at_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, 0u);
    x86_push32(&cpu, 0u);
    atapi_call(&cpu, ATAPI_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t inq_st = 0xFFu, rd_st = 0xFFu, wr_st = 0xFFu;
    char read_ascii[33];
    ja_memzero(read_ascii, sizeof(read_ascii));

    if (g_at_dev_ext) {
        uint32_t b1 = janus_mem_r32(&bus, g_at_dev_ext + 0x04u);
        uint32_t b2 = janus_mem_r32(&bus, g_at_dev_ext + 0x0Cu);
        uint32_t f0 = janus_mem_r16(&bus, g_at_dev_ext + 0x44u);
        uint32_t f1 = janus_mem_r16(&bus, g_at_dev_ext + 0x46u);
        uint32_t rc = janus_mem_r8(&bus,  g_at_dev_ext + 0x4FCu);
        uint32_t wc = janus_mem_r8(&bus,  g_at_dev_ext + 0x4FDu);
        ja_dbg_puts("[JANUS-AOT-X64] ATAPI devext b1="); ja_dbg_hex32(b1);
        ja_dbg_puts(" b2="); ja_dbg_hex32(b2);
        ja_dbg_puts(" f0="); ja_dbg_hex32(f0);
        ja_dbg_puts(" f1="); ja_dbg_hex32(f1);
        ja_dbg_puts(" rcmd="); ja_dbg_hex32(rc);
        ja_dbg_puts(" wcmd="); ja_dbg_hex32(wc);
        ja_dbg_puts("\r\n");
    }

    if (g_at_find_rc == 1u && g_at_hw_startio && g_at_hw_intr) {
        /* 0. INQUIRY target 0 to clear any unit attention */
        uint32_t ibuf = ja_pool_alloc(&g_at_pool, 64);
        inq_st = atapi_run_srb(&cpu, &bus, 0x12u, 0u, 0x48u /* DATA_IN | DISABLE_SYNCH */, ibuf, 36u, 6u);

        /* 1. READ(10) LBA 1 into a memset(0) buffer! */
        uint32_t rbuf = ja_pool_alloc(&g_at_pool, 512);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, rbuf + i, 0u);
        rd_st = atapi_run_srb(&cpu, &bus, 0x28u, 1u, 0x48u /* DATA_IN | DISABLE_SYNCH */, rbuf, 512u, 10u);
        for (uint32_t i = 0; i < 32u; ++i) {
            uint8_t b = janus_mem_r8(&bus, rbuf + i);
            read_ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
        }
        read_ascii[32] = '\0';

        /* 2. WRITE(10) LBA 7 with JANUS_ATAPI_WRITE_SIG! */
        uint32_t wbuf = ja_pool_alloc(&g_at_pool, 512);
        for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, wbuf + i, 0u);
        size_t slen = ja_strlen(JANUS_ATAPI_WRITE_SIG);
        for (size_t i = 0; i < slen; ++i) janus_mem_w8(&bus, wbuf + (uint32_t)i, (uint8_t)JANUS_ATAPI_WRITE_SIG[i]);
        wr_st = atapi_run_srb(&cpu, &bus, 0x2Au, 7u, 0x88u /* DATA_OUT | DISABLE_SYNCH */, wbuf, 512u, 10u);
    }

    ja_dbg_puts("[JANUS-AOT-X64] ATAPI de="); ja_dbg_hex32(de_rc);
    ja_dbg_puts(" find="); ja_dbg_hex32(g_at_find_rc);
    ja_dbg_puts(" init="); ja_dbg_hex32(g_at_init_rc);
    ja_dbg_puts(" inq_st="); ja_dbg_hex32(inq_st);
    ja_dbg_puts(" rd_st="); ja_dbg_hex32(rd_st);
    ja_dbg_puts(" wr_st="); ja_dbg_hex32(wr_st);
    ja_dbg_puts(" traps="); ja_dbg_hex32(bus.trap_count);
    ja_dbg_puts(" lba1="); ja_dbg_puts(read_ascii);
    ja_dbg_puts(" wsig="); ja_dbg_puts(JANUS_ATAPI_WRITE_SIG);
    ja_dbg_puts("\r\n");

    ja_pool_free(&g_at_pool);
    return 0;
}
'''


def build_atapi_x64_sys(
    out_dir: str | Path,
    os_profile: str = "nt10_hvci",
    opt_level: str = "-O2",
) -> GuestSysAudit:
    """Compile lifted 32-bit atapi.sys into a real PE32+ x86-64 Windows .sys."""
    drv = load_driver(NTMINI_ROOT / "source" / "ATAPI_EMBEDDED.H", name="atapi")
    lift = lift_x86_driver(drv, prefix="atapi", strict=True)

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"JANUS_AOT_ATAPI_X64_{os_profile.upper()}"
    c_path = od / f"{stem}.c"
    c_obj = od / f"{stem}.obj"
    asm_obj = od / "vxdwrap64_atapi.obj"
    def_path = od / "ntoskrnl_atapi.def"
    lib_path = od / "ntoskrnl_atapi.lib"
    sys_path = od / f"{stem}.sys"

    c_path.write_text(lift.c_source + "\n" + WIN64_COMMON_C + "\n" + WIN64_ATAPI_BRIDGE_C)

    p1 = subprocess.run(
        [
            "clang", "-x", "c", "-target", "x86_64-pc-windows-msvc",
            opt_level, "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-mno-stack-arg-probe",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(c_obj),
        ],
        capture_output=True, text=True,
    )
    if p1.returncode != 0:
        raise RuntimeError(f"clang x64 failed for {stem}:\n{p1.stderr}")

    p2 = subprocess.run(["nasm", "-f", "win64", "-o", str(asm_obj), str(VXDWRAP64_ASM)], capture_output=True, text=True)
    if p2.returncode != 0:
        raise RuntimeError(f"nasm failed:\n{p2.stderr}")

    def_path.write_text("LIBRARY ntoskrnl.exe\nEXPORTS\n" + "".join(f"    {s}\n" for s in ALLOWED_NTOSKRNL_EXPORTS))
    p3 = subprocess.run(["lld-link", "/machine:x64", f"/def:{def_path}", f"/out:{lib_path}"], capture_output=True, text=True)
    if p3.returncode != 0:
        raise RuntimeError(f"lld-link implib failed:\n{p3.stderr}")

    p4 = subprocess.run(
        [
            "lld-link", "/subsystem:native", "/driver", "/nodefaultlib",
            "/dynamicbase", "/nxcompat", "/timestamp:0", "/brepro",
            "/entry:DriverEntry", f"/out:{sys_path}",
            str(c_obj), str(asm_obj), str(lib_path),
        ],
        capture_output=True, text=True,
    )
    if p4.returncode != 0:
        raise RuntimeError(f"lld-link .sys failed for {stem}:\n{p4.stderr}")

    _patch_pe_headers_and_checksum(sys_path, os_profile)
    return audit_guest_sys(sys_path, target_name="atapi", os_profile=os_profile, expected_marker=b"JANUS-AOT-ATAPI-WRITE-X64-CROSS!")
