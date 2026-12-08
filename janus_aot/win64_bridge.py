"""Freestanding Windows x64 kernel-mode (.sys) bridge for JANUS-AOT lifted drivers.

Compiles AOT-lifted drivers (32-bit x86 PE32 `ne2000.sys`, 1996 MIPS R4000
PE32 `aha154x.sys`, and 1996 DEC Alpha AXP 64-bit PE32 `aha154x.sys`) into
genuine, loadable Windows x64 PE32+ `.sys` kernel drivers linked directly against:
  - Real `source/VXDWRAP64.ASM` (nasm -f win64 hardware `in`/`out` primitives)
  - Real synthesized `ntoskrnl.lib` importing ONLY the 4 universal NT 5.2..11
    exports: `MmAllocateContiguousMemory`, `MmFreeContiguousMemory`,
    `MmGetPhysicalAddress`, `DbgPrint`
  - Real Bochs debugcon (`0xE9`) + COM1 (`0x3F8`) early-boot trace sink
    matching `source/KHOST64.C`
  - `<16 MB` contiguous physical DMA pool with 1:1 `guest_va == phys_addr`
    mapping so real 24-bit ISA / 32-bit PCI busmaster DMA reaches the lifted
    driver's buffers without exposing 64-bit host kernel VAs

Also supports `-DJANUS_AOT_HOST_SIM` so the EXACT SAME bridge `DriverEntry`
code compiles for macOS x86-64 (Rosetta 2) and runs live against the DP8390 /
Adaptec AHA-154x hardware models to capture the authentic `0xE9` debugcon log
and verify every bridge path before any Windows VM boot.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

import capstone
import pefile

from .formats import (
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
    load_driver,
)
from .lift_alpha import lift_alpha_driver
from .lift_mips import lift_mips_driver
from .lift_x86 import LiftResult, lift_x86_driver


NTMINI_ROOT = Path(__file__).resolve().parent.parent
VXDWRAP64_ASM = NTMINI_ROOT / "source" / "VXDWRAP64.ASM"

ALLOWED_NTOSKRNL_EXPORTS: Tuple[str, ...] = (
    "MmAllocateContiguousMemory",
    "MmFreeContiguousMemory",
    "MmGetPhysicalAddress",
    "DbgPrint",
)

# Common freestanding Windows x64 kernel glue (zero CRT, zero WDK headers)
WIN64_COMMON_C = r'''
/* ============================================================================
 * JANUS-AOT Freestanding Windows x64 Kernel Bridge (Apache-2.0)
 * Zero CRT, zero WDK, zero runtime code loader, zero RWX pages.
 * ============================================================================ */

typedef union _JANUS_LARGE_INTEGER {
    struct { uint32_t LowPart; int32_t HighPart; } u;
    int64_t QuadPart;
} JANUS_LARGE_INTEGER, JANUS_PHYSICAL_ADDRESS;

#ifdef JANUS_AOT_HOST_SIM
/* Host simulation hooks (swap ONLY the 7 leaf hardware/kernel primitives;
 * 100% of DriverEntry, 0xE9 formatting, PA==VA mapping, and lifted driver stay identical!) */
extern uint8_t  x64_inb(uint16_t port);
extern uint16_t x64_inw(uint16_t port);
extern uint32_t x64_ind(uint16_t port);
extern void     x64_outb(uint16_t port, uint8_t val);
extern void     x64_outw(uint16_t port, uint16_t val);
extern void     x64_outd(uint16_t port, uint32_t val);
extern void     x64_stall_1us(void);
extern void    *MmAllocateContiguousMemory(size_t NumberOfBytes, JANUS_PHYSICAL_ADDRESS HighestAcceptableAddress);
extern void     MmFreeContiguousMemory(void *BaseAddress);
extern JANUS_PHYSICAL_ADDRESS MmGetPhysicalAddress(void *BaseAddress);
extern int      DbgPrint(const char *Format, ...);
#else
/* Real VXDWRAP64.ASM hardware port-I/O primitives + real ntoskrnl.exe imports */
extern uint8_t  x64_inb(uint16_t port);
extern uint16_t x64_inw(uint16_t port);
extern uint32_t x64_ind(uint16_t port);
extern void     x64_outb(uint16_t port, uint8_t val);
extern void     x64_outw(uint16_t port, uint16_t val);
extern void     x64_outd(uint16_t port, uint32_t val);
extern void     x64_stall_1us(void);

extern void    *MmAllocateContiguousMemory(size_t NumberOfBytes, JANUS_PHYSICAL_ADDRESS HighestAcceptableAddress);
extern void     MmFreeContiguousMemory(void *BaseAddress);
extern JANUS_PHYSICAL_ADDRESS MmGetPhysicalAddress(void *BaseAddress);
extern int      DbgPrint(const char *Format, ...);
#endif

#ifndef JANUS_AOT_HOST_SIM
/* Freestanding compiler-generated struct-copy/zero fallbacks (required by LLVM -ffreestanding) */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int v, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) *d++ = (uint8_t)v;
    return dst;
}
#endif

static void ja_memzero(void *dst, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)dst;
    while (n--) *p++ = 0;
}

static void ja_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

static int ja_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return (*a == 0 && *b == 0);
}

static const char *ja_after_bang(const char *s) {
    const char *p = s;
    while (*p) {
        if (*p == '!') return p + 1;
        p++;
    }
    return s;
}

static size_t ja_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

/* Bochs debugcon (0xE9) + COM1 (0x3F8) logger matching KHOST64.C */
static int g_com1_ready = 0;

static void ja_dbg_putc(char ch) {
    if (!g_com1_ready) {
        g_com1_ready = 1;
        x64_outb(0x3F8 + 1, 0x00);
        x64_outb(0x3F8 + 3, 0x80);
        x64_outb(0x3F8 + 0, 0x01);
        x64_outb(0x3F8 + 1, 0x00);
        x64_outb(0x3F8 + 3, 0x03);
        x64_outb(0x3F8 + 2, 0xC7);
        x64_outb(0x3F8 + 4, 0x0B);
    }
    x64_outb(0xE9, (uint8_t)ch);
    uint32_t guard = 0;
    while (!(x64_inb(0x3F8 + 5) & 0x20u) && guard < 100000u) guard++;
    x64_outb(0x3F8, (uint8_t)ch);
}

static void ja_dbg_puts(const char *s) {
    const char *p = s;
    while (*p) ja_dbg_putc(*p++);
    DbgPrint("%s", s);
}

static void ja_dbg_hex32(uint32_t v) {
    static const char hx[16] = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hx[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0';
    ja_dbg_puts(buf);
}

static void ja_dbg_hex8(uint8_t v) {
    static const char hx[16] = "0123456789ABCDEF";
    char buf[3];
    buf[0] = hx[(v >> 4) & 0xFu];
    buf[1] = hx[v & 0xFu];
    buf[2] = '\0';
    ja_dbg_puts(buf);
}

/* Real x64 hardware port I/O bridge for janus_bus_t */
static uint32_t ja_hw_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)bus;
    if (width == 1) return (uint32_t)x64_inb(port);
    if (width == 2) return (uint32_t)x64_inw(port);
    return x64_ind(port);
}

static void ja_hw_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)bus;
    if (width == 1) { x64_outb(port, (uint8_t)val); return; }
    if (width == 2) { x64_outw(port, (uint16_t)val); return; }
    x64_outd(port, val);
}

/* Contiguous <16 MB DMA pool with 1:1 guest_va == real host physical address */
typedef struct ja_dma_pool {
    uint8_t *host_va;
    uint32_t phys_base;
    uint32_t size;
    uint32_t cursor;
} ja_dma_pool_t;

static int ja_pool_init(ja_dma_pool_t *pool, uint32_t size, uint64_t max_phys) {
    JANUS_PHYSICAL_ADDRESS hi;
    hi.QuadPart = (int64_t)max_phys;
    void *va = MmAllocateContiguousMemory((size_t)size, hi);
    if (!va) return -1;
    JANUS_PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(va);
    if (pa.u.HighPart != 0 || pa.u.LowPart == 0 || (uint64_t)pa.u.LowPart + size > max_phys + 1ull) {
        MmFreeContiguousMemory(va);
        return -2;
    }
    ja_memzero(va, size);
    pool->host_va = (uint8_t *)va;
    pool->phys_base = pa.u.LowPart;
    pool->size = size;
    pool->cursor = 0x1000u; /* leave first 4KB unused */
    return 0;
}

static uint32_t ja_pool_alloc(ja_dma_pool_t *pool, uint32_t sz) {
    sz = (sz + 63u) & ~63u;
    if (pool->cursor + sz > pool->size) return 0;
    uint32_t gva = pool->phys_base + pool->cursor;
    ja_memzero(pool->host_va + pool->cursor, sz);
    pool->cursor += sz;
    return gva;
}

static void ja_pool_free(ja_dma_pool_t *pool) {
    if (pool->host_va) {
        MmFreeContiguousMemory(pool->host_va);
        pool->host_va = (uint8_t *)0;
    }
}
'''


WIN64_NE2000_BRIDGE_C = r'''
/* ============================================================================
 * Windows x64 Kernel Bridge for Lifted Windows XP ne2000.sys (x86-32 -> x86-64)
 * Targets QEMU `-device ne2k_isa,iobase=0x300,irq=10` on x64 Windows guests.
 * ============================================================================ */
static const char JANUS_NE2K_SENTINEL[] = "JANUS-AOT-NE2000-X64-CROSSING!";

static uint8_t g_ne2k_img_ram[NE2000_XP_IMAGE_SIZE];
static uint8_t g_ne2k_stack_ram[0x10000];
static ja_dma_pool_t g_ne2k_pool;

static uint32_t g_ne2k_init_handler = 0;
static uint32_t g_ne2k_send_handler = 0;
static uint32_t g_ne2k_adapter_ctx = 0;
static uint32_t g_ne2k_frame_buf_va = 0;
static uint32_t g_ne2k_frame_len = 0;
static uint32_t g_ne2k_import_calls = 0;
static uint32_t g_ne2k_send_completes = 0;

static void ne2k64_stdcall_ret(janus_x86_cpu_t *c, uint32_t retval, uint32_t n_args) {
    uint32_t ra = x86_pop32(c);
    c->r[X86_ESP] += n_args * 4u;
    c->r[X86_EAX] = retval;
    c->eip = ra;
}

static uint32_t ne2k64_arg(janus_x86_cpu_t *c, uint32_t i) {
    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + i * 4u);
}

static int ne2k64_wstr_eq(janus_bus_t *bus, uint32_t ustr_va, const char *ascii) {
    uint16_t len = janus_mem_r16(bus, ustr_va);
    uint32_t buf = janus_mem_r32(bus, ustr_va + 4u);
    size_t alen = ja_strlen(ascii);
    if (len != alen * 2u) return 0;
    for (size_t i = 0; i < alen; ++i) {
        uint16_t ch = janus_mem_r16(bus, buf + (uint32_t)(i * 2u));
        char a = ascii[i];
        char b = (char)(ch & 0xFFu);
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

static void ne2k64_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    if (import_id == 0x0000FFu) {
        g_ne2k_send_completes++;
        ne2k64_stdcall_ret(c, 0, 3);
        return;
    }
    g_ne2k_import_calls++;
    const char *full = (import_id < NE2000_XP_IMPORT_COUNT) ? ne2000_xp_import_names[import_id] : "";
    const char *fn = ja_after_bang(full);

    if (ja_streq(fn, "KeStallExecutionProcessor")) {
        uint32_t us = ne2k64_arg(c, 0);
        if (us > 50u) us = 50u;
        for (uint32_t i = 0; i < us; ++i) x64_stall_1us();
        ne2k64_stdcall_ret(c, 0, 1); return;
    }
    if (ja_streq(fn, "WRITE_PORT_UCHAR")) {
        x86_port_out(c, (uint16_t)ne2k64_arg(c, 0), ne2k64_arg(c, 1) & 0xFFu, 1);
        ne2k64_stdcall_ret(c, 0, 2); return;
    }
    if (ja_streq(fn, "READ_PORT_UCHAR")) {
        ne2k64_stdcall_ret(c, x86_port_in(c, (uint16_t)ne2k64_arg(c, 0), 1) & 0xFFu, 1); return;
    }
    if (ja_streq(fn, "WRITE_PORT_USHORT")) {
        x86_port_out(c, (uint16_t)ne2k64_arg(c, 0), ne2k64_arg(c, 1) & 0xFFFFu, 2);
        ne2k64_stdcall_ret(c, 0, 2); return;
    }
    if (ja_streq(fn, "READ_PORT_USHORT")) {
        ne2k64_stdcall_ret(c, x86_port_in(c, (uint16_t)ne2k64_arg(c, 0), 2) & 0xFFFFu, 1); return;
    }
    if (ja_streq(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t port = (uint16_t)ne2k64_arg(c, 0);
        uint32_t buf = ne2k64_arg(c, 1), cnt = ne2k64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) x86_port_out(c, port, janus_mem_r8(c->bus, buf + i), 1);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "WRITE_PORT_BUFFER_USHORT")) {
        uint16_t port = (uint16_t)ne2k64_arg(c, 0);
        uint32_t buf = ne2k64_arg(c, 1), cnt = ne2k64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) x86_port_out(c, port, janus_mem_r16(c->bus, buf + i * 2u), 2);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "READ_PORT_BUFFER_UCHAR")) {
        uint16_t port = (uint16_t)ne2k64_arg(c, 0);
        uint32_t buf = ne2k64_arg(c, 1), cnt = ne2k64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w8(c->bus, buf + i, (uint8_t)x86_port_in(c, port, 1));
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "READ_PORT_BUFFER_USHORT")) {
        uint16_t port = (uint16_t)ne2k64_arg(c, 0);
        uint32_t buf = ne2k64_arg(c, 1), cnt = ne2k64_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_mem_w16(c->bus, buf + i * 2u, (uint16_t)x86_port_in(c, port, 2));
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "NdisInitializeWrapper")) {
        janus_mem_w32(c->bus, ne2k64_arg(c, 0), g_ne2k_pool.phys_base + 0x100u);
        ne2k64_stdcall_ret(c, 0, 4); return;
    }
    if (ja_streq(fn, "NdisMRegisterMiniport")) {
        uint32_t chars = ne2k64_arg(c, 1);
        g_ne2k_init_handler = janus_mem_r32(c->bus, chars + 28u);
        g_ne2k_send_handler = janus_mem_r32(c->bus, chars + 48u);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "NdisAllocateMemoryWithTag")) {
        uint32_t p_va = ne2k64_arg(c, 0), len = ne2k64_arg(c, 1);
        uint32_t va = ja_pool_alloc(&g_ne2k_pool, len);
        janus_mem_w32(c->bus, p_va, va);
        ne2k64_stdcall_ret(c, va ? 0u : 0xC000009Au, 3); return;
    }
    if (ja_streq(fn, "NdisFreeMemory")) { ne2k64_stdcall_ret(c, 0, 3); return; }
    if (ja_streq(fn, "NdisOpenConfiguration")) {
        janus_mem_w32(c->bus, ne2k64_arg(c, 0), 0);
        janus_mem_w32(c->bus, ne2k64_arg(c, 1), g_ne2k_pool.phys_base + 0x200u);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "NdisCloseConfiguration")) { ne2k64_stdcall_ret(c, 0, 1); return; }
    if (ja_streq(fn, "NdisReadConfiguration")) {
        uint32_t p_st = ne2k64_arg(c, 0), p_param = ne2k64_arg(c, 1), kw = ne2k64_arg(c, 3);
        uint32_t found = 0, val = 0;
        if (ne2k64_wstr_eq(c->bus, kw, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (ne2k64_wstr_eq(c->bus, kw, "InterruptNumber")) { found = 1; val = 10u; }
        else if (ne2k64_wstr_eq(c->bus, kw, "BusType")) { found = 1; val = 1u; }
        else if (ne2k64_wstr_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            uint32_t pva = ja_pool_alloc(&g_ne2k_pool, 32);
            janus_mem_w32(c->bus, pva + 0u, 0u);
            janus_mem_w32(c->bus, pva + 4u, val);
            janus_mem_w32(c->bus, p_param, pva);
            janus_mem_w32(c->bus, p_st, 0u);
        } else {
            janus_mem_w32(c->bus, p_st, 0xC0000001u);
        }
        ne2k64_stdcall_ret(c, 0, 5); return;
    }
    if (ja_streq(fn, "NdisReadNetworkAddress")) {
        janus_mem_w32(c->bus, ne2k64_arg(c, 0), 0xC0000001u);
        ne2k64_stdcall_ret(c, 0, 4); return;
    }
    if (ja_streq(fn, "NdisMSetAttributesEx")) {
        g_ne2k_adapter_ctx = ne2k64_arg(c, 1);
        ne2k64_stdcall_ret(c, 0, 5); return;
    }
    if (ja_streq(fn, "NdisMRegisterIoPortRange")) {
        janus_mem_w32(c->bus, ne2k64_arg(c, 0), ne2k64_arg(c, 2));
        ne2k64_stdcall_ret(c, 0, 4); return;
    }
    if (ja_streq(fn, "NdisMDeregisterIoPortRange")) { ne2k64_stdcall_ret(c, 0, 4); return; }
    if (ja_streq(fn, "NdisMRegisterInterrupt")) { ne2k64_stdcall_ret(c, 0, 7); return; }
    if (ja_streq(fn, "NdisMDeregisterInterrupt")) { ne2k64_stdcall_ret(c, 0, 1); return; }
    if (ja_streq(fn, "NdisMRegisterAdapterShutdownHandler")) { ne2k64_stdcall_ret(c, 0, 3); return; }
    if (ja_streq(fn, "NdisMDeregisterAdapterShutdownHandler")) { ne2k64_stdcall_ret(c, 0, 1); return; }
    if (ja_streq(fn, "NdisSystemProcessorCount")) { ne2k64_stdcall_ret(c, 1, 0); return; }
    if (ja_streq(fn, "NdisWriteErrorLogEntry")) {
        uint32_t ra = x86_pop32(c); c->r[X86_EAX] = 0; c->eip = ra; return;
    }
    if (ja_streq(fn, "NdisQueryBuffer")) {
        uint32_t p_va = ne2k64_arg(c, 1), p_len = ne2k64_arg(c, 2);
        if (p_va) janus_mem_w32(c->bus, p_va, g_ne2k_frame_buf_va);
        if (p_len) janus_mem_w32(c->bus, p_len, g_ne2k_frame_len);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "NdisQueryBufferOffset")) {
        uint32_t p_off = ne2k64_arg(c, 1), p_len = ne2k64_arg(c, 2);
        if (p_off) janus_mem_w32(c->bus, p_off, 0u);
        if (p_len) janus_mem_w32(c->bus, p_len, g_ne2k_frame_len);
        ne2k64_stdcall_ret(c, 0, 3); return;
    }
    if (ja_streq(fn, "NDIS_BUFFER_TO_SPAN_PAGES")) { ne2k64_stdcall_ret(c, 1, 1); return; }
    if (ja_streq(fn, "NdisMSynchronizeWithInterrupt")) {
        uint32_t sfn = ne2k64_arg(c, 1), sctx = ne2k64_arg(c, 2);
        janus_x86_cpu_t sub = *c;
        x86_push32(&sub, sctx);
        ne2000_xp_call(&sub, sfn);
        c->block_count = sub.block_count;
        ne2k64_stdcall_ret(c, sub.r[X86_EAX], 3); return;
    }
    if (ja_streq(fn, "NdisReadPcmciaAttributeMemory")) { ne2k64_stdcall_ret(c, 0, 4); return; }
    ne2k64_stdcall_ret(c, 0, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
    ja_dbg_puts("[JANUS-AOT-X64] NE2000 (x86-32 -> x64) DriverEntry start\r\n");

    ja_memcpy(g_ne2k_img_ram, ne2000_xp_image_bytes, NE2000_XP_IMAGE_SIZE);
    ja_memzero(g_ne2k_stack_ram, sizeof(g_ne2k_stack_ram));
    if (ja_pool_init(&g_ne2k_pool, 0x40000u, 0x3FFFFFFFull) != 0) {
        ja_dbg_puts("[JANUS-AOT-X64] NE2000 pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_memzero(&bus, sizeof(bus));
    bus.port_in  = ja_hw_port_in;
    bus.port_out = ja_hw_port_out;
    janus_bus_map(&bus, NE2000_XP_IMAGE_BASE, NE2000_XP_IMAGE_SIZE, g_ne2k_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_ne2k_pool.phys_base, g_ne2k_pool.size, g_ne2k_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_ne2k_stack_ram), g_ne2k_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    ja_memzero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = ne2k64_on_import;
    cpu.r[X86_ESP] = stack_base + sizeof(g_ne2k_stack_ram) - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    x86_push32(&cpu, g_ne2k_pool.phys_base + 0x40u);
    x86_push32(&cpu, g_ne2k_pool.phys_base + 0x20u);
    ne2000_xp_call(&cpu, NE2000_XP_ENTRY_VA);
    uint32_t de_rc = cpu.r[X86_EAX];

    uint32_t mb_va = ja_pool_alloc(&g_ne2k_pool, 0x200u);
    for (uint32_t off = 0; off < 0x180u; off += 4u)
        janus_mem_w32(&bus, mb_va + off, JANUS_IMPORT_BASE | 0x0000FFu);

    uint32_t open_err = ja_pool_alloc(&g_ne2k_pool, 4);
    uint32_t sel_med  = ja_pool_alloc(&g_ne2k_pool, 4);
    uint32_t med_arr  = ja_pool_alloc(&g_ne2k_pool, 16);
    janus_mem_w32(&bus, med_arr, 0u);

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g_ne2k_init_handler) {
        x86_push32(&cpu, g_ne2k_pool.phys_base + 0x300u);
        x86_push32(&cpu, mb_va);
        x86_push32(&cpu, 1u);
        x86_push32(&cpu, med_arr);
        x86_push32(&cpu, sel_med);
        x86_push32(&cpu, open_err);
        ne2000_xp_call(&cpu, g_ne2k_init_handler);
        init_rc = cpu.r[X86_EAX];
    }

    uint32_t send_rc = 0xFFFFFFFFu;
    if (g_ne2k_send_handler && init_rc == 0u) {
        /* Read programmed PAR0..5 from DP8390 page 1 (or use standard QEMU MAC 52:54:00:12:34:56) */
        uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
        uint8_t frame[76];
        ja_memzero(frame, sizeof(frame));
        for (int i = 0; i < 6; ++i) frame[i] = 0xFF;
        ja_memcpy(frame + 6, mac, 6);
        frame[12] = 0x08; frame[13] = 0x06;
        frame[14] = 0x00; frame[15] = 0x01; frame[16] = 0x08; frame[17] = 0x00;
        frame[18] = 6; frame[19] = 4; frame[20] = 0x00; frame[21] = 0x01;
        ja_memcpy(frame + 22, mac, 6);
        ja_memcpy(frame + 42, JANUS_NE2K_SENTINEL, ja_strlen(JANUS_NE2K_SENTINEL));

        g_ne2k_frame_len = sizeof(frame);
        g_ne2k_frame_buf_va = ja_pool_alloc(&g_ne2k_pool, 128);
        for (uint32_t i = 0; i < g_ne2k_frame_len; ++i) janus_mem_w8(&bus, g_ne2k_frame_buf_va + i, frame[i]);

        uint32_t nbuf = ja_pool_alloc(&g_ne2k_pool, 64);
        uint32_t pkt  = ja_pool_alloc(&g_ne2k_pool, 128);
        janus_mem_w32(&bus, pkt + 0u, 1u);
        janus_mem_w32(&bus, pkt + 4u, g_ne2k_frame_len);
        janus_mem_w32(&bus, pkt + 8u, nbuf);
        janus_mem_w32(&bus, pkt + 12u, nbuf);
        janus_mem_w32(&bus, pkt + 20u, 1u);

        x86_push32(&cpu, 0u);
        x86_push32(&cpu, pkt);
        x86_push32(&cpu, g_ne2k_adapter_ctx);
        ne2000_xp_call(&cpu, g_ne2k_send_handler);
        send_rc = cpu.r[X86_EAX];
    }

    ja_dbg_puts("[JANUS-AOT-X64] NE2000 de="); ja_dbg_hex32(de_rc);
    ja_dbg_puts(" init="); ja_dbg_hex32(init_rc);
    ja_dbg_puts(" send="); ja_dbg_hex32(send_rc);
    ja_dbg_puts(" traps="); ja_dbg_hex32(bus.trap_count);
    ja_dbg_puts(" sentinel="); ja_dbg_puts(JANUS_NE2K_SENTINEL);
    ja_dbg_puts("\r\n");

    ja_pool_free(&g_ne2k_pool);
    return 0; /* STATUS_SUCCESS */
}
'''


WIN64_AHA_MIPS_BRIDGE_C = r'''
/* ============================================================================
 * Windows x64 Kernel Bridge for Lifted 1996 NT 4.0 MIPS R4000 aha154x.sys!
 * Uses <16 MB contiguous physical DMA pool (guest_va == host_pa) so the 24-bit
 * ISA Adaptec AHA-154x busmaster DMAs directly into lifted guest buffers.
 * ============================================================================ */
static const char JANUS_AHA_MIPS_MARKER[] = "JANUS-AOT-AHA154X-MIPS-X64!";

static uint8_t g_aham_img_ram[AHA154X_MIPS_IMAGE_SIZE];
static uint8_t g_aham_stack_ram[0x10000];
static ja_dma_pool_t g_aham_pool;

static uint32_t g_aham_hw_init = 0, g_aham_hw_startio = 0, g_aham_hw_intr = 0, g_aham_hw_find = 0;
static uint32_t g_aham_dev_ext_va = 0, g_aham_dev_ext_sz = 0, g_aham_srb_ext_sz = 0, g_aham_lu_ext_sz = 0;
static uint32_t g_aham_uncached_va = 0;
static uint32_t g_aham_find_rc = 0xFFFFFFFFu, g_aham_init_rc = 0xFFFFFFFFu;
static uint32_t g_aham_completed_status = 0xFFu;

static uint32_t aham_arg(janus_mips_cpu_t *c, uint32_t idx) {
    if (idx < 4u) return (uint32_t)c->gpr[4 + idx];
    return janus_mem_r32(c->bus, (uint32_t)c->gpr[29] + idx * 4u);
}

static void aham_ret(janus_mips_cpu_t *c, uint32_t v0) {
    c->gpr[2] = (uint64_t)(int64_t)(int32_t)v0;
}

static void aham_on_import(janus_mips_cpu_t *c, uint32_t import_id) {
    const char *full = (import_id < AHA154X_MIPS_IMPORT_COUNT) ? aha154x_mips_import_names[import_id] : "";
    const char *fn = ja_after_bang(full);

    if (ja_streq(fn, "ScsiPortReadPortUchar") || ja_streq(fn, "ScsiPortReadRegisterUchar")) {
        uint16_t port = (uint16_t)(aham_arg(c, 0) & 0xFFFFu);
        aham_ret(c, (uint32_t)x64_inb(port)); return;
    }
    if (ja_streq(fn, "ScsiPortWritePortUchar")) {
        uint16_t port = (uint16_t)(aham_arg(c, 0) & 0xFFFFu);
        x64_outb(port, (uint8_t)aham_arg(c, 1));
        aham_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortStallExecution")) {
        uint32_t us = aham_arg(c, 0);
        if (us > 50u) us = 50u;
        for (uint32_t i = 0; i < us; ++i) x64_stall_1us();
        aham_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortGetDeviceBase")) {
        uint32_t lo = aham_arg(c, 4);
        aham_ret(c, 0xE0000000u + lo); return;
    }
    if (ja_streq(fn, "ScsiPortFreeDeviceBase")) { aham_ret(c, 0); return; }
    if (ja_streq(fn, "ScsiPortConvertUlongToPhysicalAddress")) {
        uint32_t out_ptr = aham_arg(c, 0), val = aham_arg(c, 1);
        if (out_ptr) janus_mem_w64(c->bus, out_ptr, (uint64_t)val);
        aham_ret(c, out_ptr); return;
    }
    if (ja_streq(fn, "ScsiPortGetUncachedExtension")) {
        uint32_t sz = aham_arg(c, 2);
        if (!g_aham_uncached_va) g_aham_uncached_va = ja_pool_alloc(&g_aham_pool, sz ? sz : 4096u);
        aham_ret(c, g_aham_uncached_va); return;
    }
    if (ja_streq(fn, "ScsiPortGetPhysicalAddress")) {
        /* 1:1 guest_va == real host physical address inside <16 MB contiguous DMA pool! */
        uint32_t out_ptr = aham_arg(c, 0), va = aham_arg(c, 3), p_len = aham_arg(c, 4);
        if (out_ptr) janus_mem_w64(c->bus, out_ptr, (uint64_t)va);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        aham_ret(c, out_ptr); return;
    }
    if (ja_streq(fn, "ScsiPortGetVirtualAddress")) {
        uint32_t pa = aham_arg(c, 2);
        if (pa == 0u) pa = aham_arg(c, 1);
        aham_ret(c, pa); return;
    }
    if (ja_streq(fn, "ScsiPortGetBusData")) { aham_ret(c, 0); return; }
    if (ja_streq(fn, "ScsiPortMoveMemory")) {
        uint32_t dst = aham_arg(c, 0), src = aham_arg(c, 1), len = aham_arg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        aham_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortGetLogicalUnit")) {
        static uint32_t lu_va = 0;
        if (!lu_va) lu_va = ja_pool_alloc(&g_aham_pool, g_aham_lu_ext_sz ? g_aham_lu_ext_sz : 256u);
        aham_ret(c, lu_va); return;
    }
    if (ja_streq(fn, "ScsiPortLogError") || ja_streq(fn, "ScsiPortCompleteRequest")) {
        aham_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortNotification")) {
        uint32_t ntype = aham_arg(c, 0);
        if (ntype == 0u) {
            uint32_t srb_va = aham_arg(c, 2);
            g_aham_completed_status = janus_mem_r8(c->bus, srb_va + 3u);
        }
        aham_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortInitialize")) {
        uint32_t hwid = aham_arg(c, 2), hwctx = aham_arg(c, 3);
        g_aham_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_aham_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_aham_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_aham_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_aham_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_aham_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_aham_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_aham_dev_ext_va = ja_pool_alloc(&g_aham_pool, g_aham_dev_ext_sz ? g_aham_dev_ext_sz : 4096u);
        uint32_t cfg_va = ja_pool_alloc(&g_aham_pool, 512);
        uint32_t ar_va  = ja_pool_alloc(&g_aham_pool, 64);
        uint32_t again_va = ja_pool_alloc(&g_aham_pool, 4);
        janus_mem_w32(c->bus, cfg_va + 0u, 0x84u);
        janus_mem_w32(c->bus, cfg_va + 8u, 1u);
        janus_mem_w32(c->bus, cfg_va + 52u, 1u);
        janus_mem_w32(c->bus, cfg_va + 56u, ar_va);
        janus_mem_w32(c->bus, ar_va + 0u, 0x330u);
        janus_mem_w32(c->bus, ar_va + 8u, 4u);
        janus_mem_w8(c->bus,  ar_va + 12u, 0u);

        janus_mips_cpu_t sub;
        ja_memcpy(&sub, c, sizeof(sub));
        sub.gpr[29] -= 64;
        sub.gpr[4] = g_aham_dev_ext_va;
        sub.gpr[5] = hwctx;
        sub.gpr[6] = 0;
        sub.gpr[7] = 0;
        janus_mem_w32(c->bus, (uint32_t)sub.gpr[29] + 16u, cfg_va);
        janus_mem_w32(c->bus, (uint32_t)sub.gpr[29] + 20u, again_va);
        aha154x_mips_call(&sub, g_aham_hw_find);
        g_aham_find_rc = (uint32_t)sub.gpr[2];
        if (g_aham_find_rc == 1u && g_aham_hw_init) {
            sub.gpr[4] = g_aham_dev_ext_va;
            aha154x_mips_call(&sub, g_aham_hw_init);
            g_aham_init_rc = (uint32_t)sub.gpr[2] & 0xFFu;
        }
        c->block_count = sub.block_count;
        aham_ret(c, (g_aham_find_rc == 1u && g_aham_init_rc == 1u) ? 0u : 0xC0000001u);
        return;
    }
    aham_ret(c, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
    ja_dbg_puts("[JANUS-AOT-X64] AHA154X-MIPS (MIPS R4000 -> x64) DriverEntry start\r\n");

    ja_memcpy(g_aham_img_ram, aha154x_mips_image_bytes, AHA154X_MIPS_IMAGE_SIZE);
    ja_memzero(g_aham_stack_ram, sizeof(g_aham_stack_ram));
    /* Strict <16 MB physical address cap for 24-bit ISA Adaptec AHA-154x DMA! */
    if (ja_pool_init(&g_aham_pool, 0x40000u, 0x00FFFFFFull) != 0) {
        ja_dbg_puts("[JANUS-AOT-X64] AHA154X-MIPS <16MB DMA pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_memzero(&bus, sizeof(bus));
    bus.port_in  = ja_hw_port_in;
    bus.port_out = ja_hw_port_out;
    janus_bus_map(&bus, AHA154X_MIPS_IMAGE_BASE, AHA154X_MIPS_IMAGE_SIZE, g_aham_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_aham_pool.phys_base, g_aham_pool.size, g_aham_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_aham_stack_ram), g_aham_stack_ram, JANUS_MEM_RAM);

    janus_mips_cpu_t cpu;
    ja_memzero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = aham_on_import;
    cpu.gpr[29] = stack_base + sizeof(g_aham_stack_ram) - 0x400u;
    cpu.gpr[4]  = 0;
    cpu.gpr[5]  = 0;

    aha154x_mips_call(&cpu, AHA154X_MIPS_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.gpr[2];

    uint32_t srb_va     = ja_pool_alloc(&g_aham_pool, 64);
    uint32_t srb_ext_va = ja_pool_alloc(&g_aham_pool, g_aham_srb_ext_sz ? g_aham_srb_ext_sz : 256u);
    uint32_t dma_buf_va = ja_pool_alloc(&g_aham_pool, 512);
    for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, dma_buf_va + i, 0u);

    janus_mem_w16(&bus, srb_va + 0x00u, 0x40u);
    janus_mem_w8(&bus,  srb_va + 0x02u, 0x00u);
    janus_mem_w8(&bus,  srb_va + 0x0Au, 10u);
    janus_mem_w32(&bus, srb_va + 0x0Cu, 0x40u);
    janus_mem_w32(&bus, srb_va + 0x10u, 512u);
    janus_mem_w32(&bus, srb_va + 0x14u, 10u);
    janus_mem_w32(&bus, srb_va + 0x18u, dma_buf_va);
    janus_mem_w32(&bus, srb_va + 0x28u, srb_ext_va);
    janus_mem_w8(&bus,  srb_va + 0x30u, 0x28u); /* READ(10) */
    janus_mem_w8(&bus,  srb_va + 0x35u, 0x01u); /* LBA = 1 */
    janus_mem_w8(&bus,  srb_va + 0x38u, 0x01u); /* 1 sector */

    uint32_t startio_rc = 0, intr_rc = 0;
    if (g_aham_hw_startio && g_aham_find_rc == 1u && g_aham_init_rc == 1u) {
        cpu.gpr[4] = g_aham_dev_ext_va;
        cpu.gpr[5] = srb_va;
        aha154x_mips_call(&cpu, g_aham_hw_startio);
        startio_rc = (uint32_t)cpu.gpr[2] & 0xFFu;
        for (uint32_t poll = 0; poll < 10000u; ++poll) {
            if (x64_inb(0x332u) & 0x80u) {
                cpu.gpr[4] = g_aham_dev_ext_va;
                aha154x_mips_call(&cpu, g_aham_hw_intr);
                intr_rc = (uint32_t)cpu.gpr[2] & 0xFFu;
                break;
            }
            x64_stall_1us();
        }
    }

    char ascii[33];
    for (uint32_t i = 0; i < 32u; ++i) {
        uint8_t b = janus_mem_r8(&bus, dma_buf_va + i);
        ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
    }
    ascii[32] = '\0';

    ja_dbg_puts("[JANUS-AOT-X64] AHA154X-MIPS de="); ja_dbg_hex32(de_rc);
    ja_dbg_puts(" find="); ja_dbg_hex32(g_aham_find_rc);
    ja_dbg_puts(" init="); ja_dbg_hex32(g_aham_init_rc);
    ja_dbg_puts(" sio="); ja_dbg_hex32(startio_rc);
    ja_dbg_puts(" intr="); ja_dbg_hex32(intr_rc);
    ja_dbg_puts(" srb_st="); ja_dbg_hex32(g_aham_completed_status);
    ja_dbg_puts(" traps="); ja_dbg_hex32(bus.trap_count);
    ja_dbg_puts(" dma_lba1="); ja_dbg_puts(ascii);
    ja_dbg_puts(" marker="); ja_dbg_puts(JANUS_AHA_MIPS_MARKER);
    ja_dbg_puts("\r\n");

    ja_pool_free(&g_aham_pool);
    return 0;
}
'''


WIN64_AHA_ALPHA_BRIDGE_C = r'''
/* ============================================================================
 * Windows x64 Kernel Bridge for Lifted 1996 NT 4.0 DEC Alpha AXP aha154x.sys!
 * Uses <16 MB contiguous physical DMA pool (guest_va == host_pa) so the 24-bit
 * ISA Adaptec AHA-154x busmaster DMAs directly into lifted guest buffers.
 * ============================================================================ */
static const char JANUS_AHA_ALPHA_MARKER[] = "JANUS-AOT-AHA154X-ALPHA-X64!";

static uint8_t g_ahaa_img_ram[AHA154X_ALPHA_IMAGE_SIZE];
static uint8_t g_ahaa_stack_ram[0x10000];
static ja_dma_pool_t g_ahaa_pool;

static uint32_t g_ahaa_hw_init = 0, g_ahaa_hw_startio = 0, g_ahaa_hw_intr = 0, g_ahaa_hw_find = 0;
static uint32_t g_ahaa_dev_ext_va = 0, g_ahaa_dev_ext_sz = 0, g_ahaa_srb_ext_sz = 0, g_ahaa_lu_ext_sz = 0;
static uint32_t g_ahaa_uncached_va = 0;
static uint32_t g_ahaa_find_rc = 0xFFFFFFFFu, g_ahaa_init_rc = 0xFFFFFFFFu;
static uint32_t g_ahaa_completed_status = 0xFFu;

static uint64_t ahaa_arg(janus_alpha_cpu_t *c, uint32_t idx) {
    if (idx < 6u) return c->r[16 + idx];
    return janus_mem_r64(c->bus, (uint32_t)c->r[30] + (idx - 6u) * 8u);
}

static void ahaa_ret(janus_alpha_cpu_t *c, uint64_t v0) {
    c->r[0] = v0;
}

static void ahaa_on_import(janus_alpha_cpu_t *c, uint32_t import_id) {
    const char *full = (import_id < AHA154X_ALPHA_IMPORT_COUNT) ? aha154x_alpha_import_names[import_id] : "";
    const char *fn = ja_after_bang(full);

    if (ja_streq(fn, "ScsiPortReadPortUchar") || ja_streq(fn, "ScsiPortReadRegisterUchar")) {
        uint16_t port = (uint16_t)(ahaa_arg(c, 0) & 0xFFFFu);
        ahaa_ret(c, (uint64_t)x64_inb(port)); return;
    }
    if (ja_streq(fn, "ScsiPortWritePortUchar")) {
        uint16_t port = (uint16_t)(ahaa_arg(c, 0) & 0xFFFFu);
        x64_outb(port, (uint8_t)(ahaa_arg(c, 1) & 0xFFu));
        ahaa_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortStallExecution")) {
        uint32_t us = (uint32_t)ahaa_arg(c, 0);
        if (us > 50u) us = 50u;
        for (uint32_t i = 0; i < us; ++i) x64_stall_1us();
        ahaa_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortGetDeviceBase")) {
        uint32_t lo = (uint32_t)ahaa_arg(c, 3);
        ahaa_ret(c, (uint64_t)(int64_t)(int32_t)(0xE0000000u + lo)); return;
    }
    if (ja_streq(fn, "ScsiPortFreeDeviceBase")) { ahaa_ret(c, 0); return; }
    if (ja_streq(fn, "ScsiPortConvertUlongToPhysicalAddress")) {
        ahaa_ret(c, (uint64_t)(uint32_t)ahaa_arg(c, 0)); return;
    }
    if (ja_streq(fn, "ScsiPortGetUncachedExtension")) {
        uint32_t sz = (uint32_t)ahaa_arg(c, 2);
        if (!g_ahaa_uncached_va) g_ahaa_uncached_va = ja_pool_alloc(&g_ahaa_pool, sz ? sz : 4096u);
        ahaa_ret(c, (uint64_t)(int64_t)(int32_t)g_ahaa_uncached_va); return;
    }
    if (ja_streq(fn, "ScsiPortGetPhysicalAddress")) {
        uint32_t va = (uint32_t)ahaa_arg(c, 2), p_len = (uint32_t)ahaa_arg(c, 3);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        ahaa_ret(c, (uint64_t)va); return;
    }
    if (ja_streq(fn, "ScsiPortGetVirtualAddress")) {
        uint32_t pa = (uint32_t)ahaa_arg(c, 1);
        ahaa_ret(c, (uint64_t)(int64_t)(int32_t)pa); return;
    }
    if (ja_streq(fn, "ScsiPortGetBusData")) { ahaa_ret(c, 0); return; }
    if (ja_streq(fn, "ScsiPortMoveMemory")) {
        uint32_t dst = (uint32_t)ahaa_arg(c, 0), src = (uint32_t)ahaa_arg(c, 1), len = (uint32_t)ahaa_arg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        ahaa_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortGetLogicalUnit")) {
        static uint32_t lu_va = 0;
        if (!lu_va) lu_va = ja_pool_alloc(&g_ahaa_pool, g_ahaa_lu_ext_sz ? g_ahaa_lu_ext_sz : 256u);
        ahaa_ret(c, (uint64_t)(int64_t)(int32_t)lu_va); return;
    }
    if (ja_streq(fn, "ScsiPortLogError") || ja_streq(fn, "ScsiPortCompleteRequest")) {
        ahaa_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortNotification")) {
        uint32_t ntype = (uint32_t)ahaa_arg(c, 0);
        if (ntype == 0u) {
            uint32_t srb_va = (uint32_t)ahaa_arg(c, 2);
            g_ahaa_completed_status = janus_mem_r8(c->bus, srb_va + 3u);
        }
        ahaa_ret(c, 0); return;
    }
    if (ja_streq(fn, "ScsiPortInitialize")) {
        uint32_t hwid = (uint32_t)ahaa_arg(c, 2), hwctx = (uint32_t)ahaa_arg(c, 3);
        g_ahaa_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_ahaa_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_ahaa_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_ahaa_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_ahaa_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_ahaa_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_ahaa_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_ahaa_dev_ext_va = ja_pool_alloc(&g_ahaa_pool, g_ahaa_dev_ext_sz ? g_ahaa_dev_ext_sz : 4096u);
        uint32_t cfg_va = ja_pool_alloc(&g_ahaa_pool, 512);
        uint32_t ar_va  = ja_pool_alloc(&g_ahaa_pool, 64);
        uint32_t again_va = ja_pool_alloc(&g_ahaa_pool, 4);
        janus_mem_w32(c->bus, cfg_va + 0u, 0x84u);
        janus_mem_w32(c->bus, cfg_va + 8u, 1u);
        janus_mem_w32(c->bus, cfg_va + 52u, 1u);
        janus_mem_w32(c->bus, cfg_va + 56u, ar_va);
        janus_mem_w32(c->bus, ar_va + 0u, 0x330u);
        janus_mem_w32(c->bus, ar_va + 8u, 4u);
        janus_mem_w8(c->bus,  ar_va + 12u, 0u);

        janus_alpha_cpu_t sub;
        ja_memcpy(&sub, c, sizeof(sub));
        sub.r[30] -= 64;
        sub.r[16] = (uint64_t)(int64_t)(int32_t)g_ahaa_dev_ext_va;
        sub.r[17] = (uint64_t)(int64_t)(int32_t)hwctx;
        sub.r[18] = 0;
        sub.r[19] = 0;
        sub.r[20] = (uint64_t)(int64_t)(int32_t)cfg_va;
        sub.r[21] = (uint64_t)(int64_t)(int32_t)again_va;
        aha154x_alpha_call(&sub, g_ahaa_hw_find);
        g_ahaa_find_rc = (uint32_t)sub.r[0];
        if (g_ahaa_find_rc == 1u && g_ahaa_hw_init) {
            sub.r[16] = (uint64_t)(int64_t)(int32_t)g_ahaa_dev_ext_va;
            aha154x_alpha_call(&sub, g_ahaa_hw_init);
            g_ahaa_init_rc = (uint32_t)sub.r[0] & 0xFFu;
        }
        c->block_count = sub.block_count;
        ahaa_ret(c, (g_ahaa_find_rc == 1u && g_ahaa_init_rc == 1u) ? 0ull : (uint64_t)(int64_t)(int32_t)0xC0000001u);
        return;
    }
    ahaa_ret(c, 0);
}

int32_t DriverEntry(void *driver_object, void *registry_path) {
    (void)driver_object; (void)registry_path;
    ja_dbg_puts("[JANUS-AOT-X64] AHA154X-ALPHA (DEC Alpha AXP -> x64) DriverEntry start\r\n");

    ja_memcpy(g_ahaa_img_ram, aha154x_alpha_image_bytes, AHA154X_ALPHA_IMAGE_SIZE);
    ja_memzero(g_ahaa_stack_ram, sizeof(g_ahaa_stack_ram));
    if (ja_pool_init(&g_ahaa_pool, 0x40000u, 0x00FFFFFFull) != 0) {
        ja_dbg_puts("[JANUS-AOT-X64] AHA154X-ALPHA <16MB DMA pool alloc failed\r\n");
        return 0;
    }

    janus_bus_t bus;
    ja_memzero(&bus, sizeof(bus));
    bus.port_in  = ja_hw_port_in;
    bus.port_out = ja_hw_port_out;
    janus_bus_map(&bus, AHA154X_ALPHA_IMAGE_BASE, AHA154X_ALPHA_IMAGE_SIZE, g_ahaa_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, g_ahaa_pool.phys_base, g_ahaa_pool.size, g_ahaa_pool.host_va, JANUS_MEM_RAM);
    uint32_t stack_base = 0x70000000u;
    janus_bus_map(&bus, stack_base, sizeof(g_ahaa_stack_ram), g_ahaa_stack_ram, JANUS_MEM_RAM);

    janus_alpha_cpu_t cpu;
    ja_memzero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = ahaa_on_import;
    cpu.r[30] = stack_base + sizeof(g_ahaa_stack_ram) - 0x400u;
    cpu.r[16] = 0;
    cpu.r[17] = 0;

    aha154x_alpha_call(&cpu, AHA154X_ALPHA_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[0];

    uint32_t srb_va     = ja_pool_alloc(&g_ahaa_pool, 64);
    uint32_t srb_ext_va = ja_pool_alloc(&g_ahaa_pool, g_ahaa_srb_ext_sz ? g_ahaa_srb_ext_sz : 256u);
    uint32_t dma_buf_va = ja_pool_alloc(&g_ahaa_pool, 512);
    for (uint32_t i = 0; i < 512u; ++i) janus_mem_w8(&bus, dma_buf_va + i, 0u);

    janus_mem_w16(&bus, srb_va + 0x00u, 0x40u);
    janus_mem_w8(&bus,  srb_va + 0x02u, 0x00u);
    janus_mem_w8(&bus,  srb_va + 0x0Au, 10u);
    janus_mem_w32(&bus, srb_va + 0x0Cu, 0x40u);
    janus_mem_w32(&bus, srb_va + 0x10u, 512u);
    janus_mem_w32(&bus, srb_va + 0x14u, 10u);
    janus_mem_w32(&bus, srb_va + 0x18u, dma_buf_va);
    janus_mem_w32(&bus, srb_va + 0x28u, srb_ext_va);
    janus_mem_w8(&bus,  srb_va + 0x30u, 0x28u);
    janus_mem_w8(&bus,  srb_va + 0x35u, 0x01u);
    janus_mem_w8(&bus,  srb_va + 0x38u, 0x01u);

    uint32_t startio_rc = 0, intr_rc = 0;
    if (g_ahaa_hw_startio && g_ahaa_find_rc == 1u && g_ahaa_init_rc == 1u) {
        cpu.r[16] = (uint64_t)(int64_t)(int32_t)g_ahaa_dev_ext_va;
        cpu.r[17] = (uint64_t)(int64_t)(int32_t)srb_va;
        aha154x_alpha_call(&cpu, g_ahaa_hw_startio);
        startio_rc = (uint32_t)cpu.r[0] & 0xFFu;
        for (uint32_t poll = 0; poll < 10000u; ++poll) {
            if (x64_inb(0x332u) & 0x80u) {
                cpu.r[16] = (uint64_t)(int64_t)(int32_t)g_ahaa_dev_ext_va;
                aha154x_alpha_call(&cpu, g_ahaa_hw_intr);
                intr_rc = (uint32_t)cpu.r[0] & 0xFFu;
                break;
            }
            x64_stall_1us();
        }
    }

    char ascii[33];
    for (uint32_t i = 0; i < 32u; ++i) {
        uint8_t b = janus_mem_r8(&bus, dma_buf_va + i);
        ascii[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
    }
    ascii[32] = '\0';

    ja_dbg_puts("[JANUS-AOT-X64] AHA154X-ALPHA de="); ja_dbg_hex32(de_rc);
    ja_dbg_puts(" find="); ja_dbg_hex32(g_ahaa_find_rc);
    ja_dbg_puts(" init="); ja_dbg_hex32(g_ahaa_init_rc);
    ja_dbg_puts(" sio="); ja_dbg_hex32(startio_rc);
    ja_dbg_puts(" intr="); ja_dbg_hex32(intr_rc);
    ja_dbg_puts(" srb_st="); ja_dbg_hex32(g_ahaa_completed_status);
    ja_dbg_puts(" traps="); ja_dbg_hex32(bus.trap_count);
    ja_dbg_puts(" dma_lba1="); ja_dbg_puts(ascii);
    ja_dbg_puts(" marker="); ja_dbg_puts(JANUS_AHA_ALPHA_MARKER);
    ja_dbg_puts("\r\n");

    ja_pool_free(&g_ahaa_pool);
    return 0;
}
'''


@dataclass
class GuestSysAudit:
    path: str
    target_name: str
    os_profile: str  # "nt52" or "nt10_hvci"
    size_bytes: int
    sha256: str
    machine: int
    pe32_plus: bool
    subsystem: int
    os_version: str
    subsystem_version: str
    checksum_valid: bool
    nx_compat: bool
    dynamic_base: bool
    has_reloc: bool
    rwx_sections: List[str]
    import_dlls: List[str]
    ntoskrnl_imports: List[str]
    forbidden_imports: List[str]
    has_hw_port_io: bool
    marker_found: bool
    valid: bool
    errors: List[str] = field(default_factory=list)


def _patch_pe_headers_and_checksum(sys_path: Path, os_profile: str) -> None:
    """Apply NT 5.2 or NT 10 HVCI version stamps and compute real PE32+ CheckSum."""
    ba = bytearray(sys_path.read_bytes())
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    opt = lfanew + 24
    if os_profile == "nt52":
        struct.pack_into("<HH", ba, opt + 0x28, 5, 2)   # Major/Minor OS = 5.2 (XP-64 / Srv2003 x64)
        struct.pack_into("<HH", ba, opt + 0x30, 5, 2)   # Major/Minor Subsystem = 5.2
        struct.pack_into("<H",  ba, opt + 0x46, 0x0000) # Clear DllChars per proven NT 5.2 contract
    elif os_profile == "nt10_hvci":
        struct.pack_into("<HH", ba, opt + 0x28, 10, 0)  # Windows 10/11
        struct.pack_into("<HH", ba, opt + 0x30, 6, 0)
        # Keep DYNAMIC_BASE (0x0040) | NX_COMPAT (0x0100)
        cur = struct.unpack_from("<H", ba, opt + 0x46)[0]
        struct.pack_into("<H", ba, opt + 0x46, cur | 0x0140)
    else:
        raise ValueError(f"Unknown os_profile: {os_profile}")

    # Standard Windows PE checksum (verified via pefile.verify_checksum())
    ckoff = opt + 0x40
    struct.pack_into("<I", ba, ckoff, 0)
    # Pad odd byte length for checksum calculation only
    csum = 0
    for off in range(0, len(ba) - (len(ba) % 4), 4):
        if off == ckoff:
            continue
        csum += struct.unpack_from("<I", ba, off)[0]
        if csum >= 0x100000000:
            csum = (csum & 0xFFFFFFFF) + (csum >> 32)
    if len(ba) % 4:
        rem = ba[-(len(ba) % 4):] + b"\x00" * (4 - (len(ba) % 4))
        csum += struct.unpack_from("<I", rem, 0)[0]
        if csum >= 0x100000000:
            csum = (csum & 0xFFFFFFFF) + (csum >> 32)
    csum = (csum & 0xFFFF) + (csum >> 16)
    csum = csum + (csum >> 16)
    csum = (csum & 0xFFFF) + len(ba)
    struct.pack_into("<I", ba, ckoff, csum & 0xFFFFFFFF)
    sys_path.write_bytes(bytes(ba))


def audit_guest_sys(
    sys_path: str | Path,
    target_name: str,
    os_profile: str,
    expected_marker: bytes,
) -> GuestSysAudit:
    """Deep guest-loadability audit of a compiled Windows x64 kernel .sys."""
    p = Path(sys_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    pe = pefile.PE(data=raw, fast_load=False)
    mach = pe.FILE_HEADER.Machine
    pe32_plus = (pe.OPTIONAL_HEADER.Magic == 0x20B)
    subsys = pe.OPTIONAL_HEADER.Subsystem
    os_ver = f"{pe.OPTIONAL_HEADER.MajorOperatingSystemVersion}.{pe.OPTIONAL_HEADER.MinorOperatingSystemVersion}"
    sub_ver = f"{pe.OPTIONAL_HEADER.MajorSubsystemVersion}.{pe.OPTIONAL_HEADER.MinorSubsystemVersion}"
    ck_ok = bool(pe.verify_checksum())
    nx_compat = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100)
    dynamic_base = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)

    sec_names = [s.Name.decode("latin-1", errors="replace").rstrip("\x00") for s in pe.sections]
    has_reloc = ".reloc" in sec_names
    rwx_sections = [
        s.Name.decode("latin-1", errors="replace").rstrip("\x00")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]

    import_dlls: List[str] = []
    ntos_imports: List[str] = []
    forbidden: List[str] = []
    allowed_set = set(ALLOWED_NTOSKRNL_EXPORTS)
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1")
            import_dlls.append(dll)
            for imp in entry.imports:
                nm = imp.name.decode("latin-1") if imp.name else f"#{imp.ordinal}"
                if dll.lower() == "ntoskrnl.exe":
                    ntos_imports.append(nm)
                    if nm not in allowed_set:
                        forbidden.append(f"{dll}!{nm}")
                else:
                    forbidden.append(f"{dll}!{nm}")

    # Verify real x86-64 hardware port I/O instructions (`in`/`out`) exist in .text
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    has_in = False
    has_out = False
    for s in pe.sections:
        if s.Characteristics & IMAGE_SCN_MEM_EXECUTE:
            code = s.get_data()[: s.Misc_VirtualSize]
            for ins in md.disasm(code, pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress):
                if ins.mnemonic == "in":
                    has_in = True
                elif ins.mnemonic == "out":
                    has_out = True
                if has_in and has_out:
                    break
    has_hw_port_io = has_in and has_out
    marker_found = expected_marker in raw

    if mach != IMAGE_FILE_MACHINE_AMD64:
        errors.append(f"Machine 0x{mach:04x} != AMD64")
    if not pe32_plus:
        errors.append("Not PE32+")
    if subsys != 1:
        errors.append(f"Subsystem {subsys} != NATIVE(1)")
    if not ck_ok:
        errors.append("PE checksum verification failed (MmLoadSystemImage would reject)")
    if not has_reloc:
        errors.append("Missing .reloc section")
    if rwx_sections:
        errors.append(f"RWX sections present (HVCI violation): {rwx_sections}")
    if os_profile == "nt52" and os_ver != "5.2":
        errors.append(f"Expected NT 5.2 OSVersion, got {os_ver}")
    if os_profile == "nt10_hvci" and not nx_compat:
        errors.append("Missing NX_COMPAT for nt10_hvci profile")
    if os_profile == "nt10_hvci" and not dynamic_base:
        errors.append("Missing DYNAMIC_BASE for nt10_hvci profile")
    if forbidden:
        errors.append(f"Forbidden/non-allowlisted kernel imports: {forbidden}")
    if not ntos_imports:
        errors.append("Zero ntoskrnl.exe imports resolved")
    if not has_hw_port_io:
        errors.append("Missing real x64 hardware in/out instructions in .text")
    if not marker_found:
        errors.append(f"Expected sentinel marker {expected_marker!r} missing from binary")

    return GuestSysAudit(
        path=str(p),
        target_name=target_name,
        os_profile=os_profile,
        size_bytes=len(raw),
        sha256=sha,
        machine=mach,
        pe32_plus=pe32_plus,
        subsystem=subsys,
        os_version=os_ver,
        subsystem_version=sub_ver,
        checksum_valid=ck_ok,
        nx_compat=nx_compat,
        dynamic_base=dynamic_base,
        has_reloc=has_reloc,
        rwx_sections=rwx_sections,
        import_dlls=import_dlls,
        ntoskrnl_imports=sorted(ntos_imports),
        forbidden_imports=forbidden,
        has_hw_port_io=has_hw_port_io,
        marker_found=marker_found,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_guest_x64_sys(
    target: str,
    out_dir: str | Path,
    os_profile: str = "nt52",
    opt_level: str = "-O2",
    extra_def_exports: Optional[List[str]] = None,
) -> GuestSysAudit:
    """Build a genuine, guest-bootable Windows x64 .sys linking VXDWRAP64.ASM + ntoskrnl.lib."""
    if target == "ne2000_xp":
        drv = load_driver(NTMINI_ROOT / "source" / "NE2000_XP_EMBEDDED.H", name="ne2000_xp")
        lift = lift_x86_driver(drv, prefix="ne2000_xp", strict=True)
        bridge_c = WIN64_COMMON_C + "\n" + WIN64_NE2000_BRIDGE_C
        marker = b"JANUS-AOT-NE2000-X64-CROSSING!"
    elif target == "aha154x_mips":
        drv = load_driver(NTMINI_ROOT / "source" / "AHA154X_MIPS_EMBEDDED.H", name="aha154x_mips")
        lift = lift_mips_driver(drv, prefix="aha154x_mips", strict=True)
        bridge_c = WIN64_COMMON_C + "\n" + WIN64_AHA_MIPS_BRIDGE_C
        marker = b"JANUS-AOT-AHA154X-MIPS-X64!"
    elif target == "aha154x_alpha":
        drv = load_driver(NTMINI_ROOT / "source" / "AHA154X_ALPHA_EMBEDDED.H", name="aha154x_alpha")
        lift = lift_alpha_driver(drv, prefix="aha154x_alpha", strict=True)
        bridge_c = WIN64_COMMON_C + "\n" + WIN64_AHA_ALPHA_BRIDGE_C
        marker = b"JANUS-AOT-AHA154X-ALPHA-X64!"
    else:
        raise ValueError(f"Unsupported guest x64 bridge target: {target}")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"JANUS_AOT_{target.upper()}_{os_profile.upper()}"
    c_path = od / f"{stem}.c"
    c_obj = od / f"{stem}.obj"
    asm_obj = od / "vxdwrap64_asm.obj"
    def_path = od / "ntoskrnl.def"
    lib_path = od / "ntoskrnl.lib"
    sys_path = od / f"{stem}.sys"

    c_path.write_text(lift.c_source + "\n" + bridge_c)

    # 1. Compile freestanding Windows x64 bridge + lifted driver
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

    # 2. Assemble real VXDWRAP64.ASM (nasm -f win64)
    p2 = subprocess.run(
        ["nasm", "-f", "win64", "-o", str(asm_obj), str(VXDWRAP64_ASM)],
        capture_output=True, text=True,
    )
    if p2.returncode != 0:
        raise RuntimeError(f"nasm win64 failed:\n{p2.stderr}")

    # 3. Synthesize real ntoskrnl.lib import library
    exports = list(ALLOWED_NTOSKRNL_EXPORTS) + (extra_def_exports or [])
    def_path.write_text("LIBRARY ntoskrnl.exe\nEXPORTS\n" + "".join(f"    {s}\n" for s in exports))
    p3 = subprocess.run(
        ["lld-link", "/machine:x64", f"/def:{def_path}", f"/out:{lib_path}"],
        capture_output=True, text=True,
    )
    if p3.returncode != 0:
        raise RuntimeError(f"lld-link implib failed:\n{p3.stderr}")

    # 4. Link final deterministic PE32+ native kernel .sys
    ld_cmd = [
        "lld-link",
        "/subsystem:native",
        "/driver",
        "/nodefaultlib",
        "/dynamicbase",
        "/nxcompat",
        "/timestamp:0",
        "/brepro",
        "/entry:DriverEntry",
        f"/out:{sys_path}",
        str(c_obj),
        str(asm_obj),
        str(lib_path),
    ]
    p4 = subprocess.run(ld_cmd, capture_output=True, text=True)
    if p4.returncode != 0:
        raise RuntimeError(f"lld-link .sys failed for {stem}:\n{p4.stderr}")

    _patch_pe_headers_and_checksum(sys_path, os_profile)
    return audit_guest_sys(sys_path, target_name=target, os_profile=os_profile, expected_marker=marker)


# ============================================================================
# Live Rosetta x86-64 Verification of the EXACT Windows x64 Bridge DriverEntry!
# ============================================================================

HOST_SIM_NE2K_SHIM_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Capture 0xE9 debugcon stream emitted by the EXACT Windows x64 bridge! */
static char g_dbgcon_log[4096];
static size_t g_dbgcon_len = 0;

typedef struct sim_ne2k {
    uint16_t iobase;
    uint8_t cr, pstart, pstop, bnry, tpsr, isr, imr, rcr, tcr, dcr, curr;
    uint16_t tbcr, rsar, rbcr;
    uint8_t par[6], mar[8], mac[6], sram[65536];
    uint32_t tx_count, tx_len;
    uint8_t tx_frame[2048];
} sim_ne2k_t;
static sim_ne2k_t g_hw;

static void sim_ne2k_init(void) {
    memset(&g_hw, 0, sizeof(g_hw));
    g_hw.iobase = 0x300; g_hw.cr = 0x21; g_hw.isr = 0x80;
    uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    memcpy(g_hw.mac, mac, 6);
    for (int i = 0; i < 6; ++i) { g_hw.sram[i*2] = mac[i]; g_hw.sram[i*2+1] = mac[i]; }
    g_hw.sram[28] = g_hw.sram[29] = g_hw.sram[30] = g_hw.sram[31] = 0x57;
}

uint8_t x64_inb(uint16_t port) {
    if (port == 0x3FD) return 0x20; /* COM1 THRE ready */
    if (port < 0x300 || port >= 0x320) return 0xFF;
    uint16_t off = (uint16_t)(port - 0x300);
    int page = (g_hw.cr >> 6) & 3;
    if (off == 0x1F) { g_hw.isr |= 0x80; return 0xFF; }
    if (off >= 0x10 && off < 0x18) {
        uint32_t step = (g_hw.dcr & 1) ? 2u : 1u;
        uint8_t v = g_hw.sram[g_hw.rsar & 0xFFFFu];
        g_hw.rsar += (uint16_t)step;
        g_hw.rbcr = (g_hw.rbcr > step) ? (uint16_t)(g_hw.rbcr - step) : 0;
        if (g_hw.rbcr == 0) g_hw.isr |= 0x40;
        return v;
    }
    if (off == 0) return g_hw.cr;
    if (page == 0 && off == 4) return 0x01;
    if (page == 0 && off == 7) return g_hw.isr;
    if (page == 0 && off == 0x0C) return 0x01;
    if (page == 1 && off >= 1 && off <= 6) return g_hw.par[off - 1];
    return 0;
}
uint16_t x64_inw(uint16_t port) {
    if (port >= 0x310 && port < 0x318) {
        uint16_t v = (uint16_t)g_hw.sram[g_hw.rsar] | ((uint16_t)g_hw.sram[g_hw.rsar + 1] << 8);
        g_hw.rsar += 2;
        g_hw.rbcr = (g_hw.rbcr > 2) ? (uint16_t)(g_hw.rbcr - 2) : 0;
        if (g_hw.rbcr == 0) g_hw.isr |= 0x40;
        return v;
    }
    return x64_inb(port);
}
uint32_t x64_ind(uint16_t port) { return x64_inw(port); }
void x64_outb(uint16_t port, uint8_t val) {
    if (port == 0xE9) {
        if (g_dbgcon_len + 1 < sizeof(g_dbgcon_log)) g_dbgcon_log[g_dbgcon_len++] = (char)val;
        return;
    }
    if (port < 0x300 || port >= 0x320) return;
    uint16_t off = (uint16_t)(port - 0x300);
    int page = (g_hw.cr >> 6) & 3;
    if (off == 0x1F) { g_hw.isr |= 0x80; return; }
    if (off >= 0x10 && off < 0x18) {
        g_hw.sram[g_hw.rsar++] = val;
        if (g_hw.rbcr) g_hw.rbcr--;
        if (g_hw.rbcr == 0) g_hw.isr |= 0x40;
        return;
    }
    if (off == 0) {
        g_hw.cr = val;
        if (val & 1) g_hw.isr |= 0x80;
        if (val & 2) g_hw.isr &= ~0x80;
        if (val & 4) {
            uint32_t sa = ((uint32_t)g_hw.tpsr) << 8;
            uint32_t len = g_hw.tbcr;
            if (len > sizeof(g_hw.tx_frame)) len = sizeof(g_hw.tx_frame);
            if (len && sa + len <= sizeof(g_hw.sram)) {
                memcpy(g_hw.tx_frame, &g_hw.sram[sa], len);
                g_hw.tx_len = len; g_hw.tx_count++;
            }
            g_hw.cr &= ~4; g_hw.isr |= 2;
        }
        return;
    }
    if (page == 0) {
        if (off == 4) g_hw.tpsr = val;
        else if (off == 5) g_hw.tbcr = (uint16_t)((g_hw.tbcr & 0xFF00u) | val);
        else if (off == 6) g_hw.tbcr = (uint16_t)((g_hw.tbcr & 0x00FFu) | ((uint16_t)val << 8));
        else if (off == 7) g_hw.isr &= (uint8_t)~val;
        else if (off == 8) g_hw.rsar = (uint16_t)((g_hw.rsar & 0xFF00u) | val);
        else if (off == 9) g_hw.rsar = (uint16_t)((g_hw.rsar & 0x00FFu) | ((uint16_t)val << 8));
        else if (off == 10) g_hw.rbcr = (uint16_t)((g_hw.rbcr & 0xFF00u) | val);
        else if (off == 11) g_hw.rbcr = (uint16_t)((g_hw.rbcr & 0x00FFu) | ((uint16_t)val << 8));
        else if (off == 14) g_hw.dcr = val;
    } else if (page == 1 && off >= 1 && off <= 6) {
        g_hw.par[off - 1] = val;
    }
}
void x64_outw(uint16_t port, uint16_t val) {
    if (port >= 0x310 && port < 0x318) {
        g_hw.sram[g_hw.rsar++] = (uint8_t)(val & 0xFF);
        g_hw.sram[g_hw.rsar++] = (uint8_t)(val >> 8);
        g_hw.rbcr = (g_hw.rbcr > 2) ? (uint16_t)(g_hw.rbcr - 2) : 0;
        if (g_hw.rbcr == 0) g_hw.isr |= 0x40;
        return;
    }
    x64_outb(port, (uint8_t)val);
}
void x64_outd(uint16_t port, uint32_t val) { x64_outw(port, (uint16_t)val); }
void x64_stall_1us(void) {}

static uint8_t g_sim_pool[0x40000];
void *MmAllocateContiguousMemory(size_t n, JANUS_PHYSICAL_ADDRESS hi) {
    (void)hi; return (n <= sizeof(g_sim_pool)) ? g_sim_pool : NULL;
}
void MmFreeContiguousMemory(void *p) { (void)p; }
JANUS_PHYSICAL_ADDRESS MmGetPhysicalAddress(void *p) {
    (void)p; JANUS_PHYSICAL_ADDRESS pa; pa.QuadPart = 0x00400000LL; return pa;
}
int DbgPrint(const char *fmt, ...) { (void)fmt; return 0; }

int main(void) {
    sim_ne2k_init();
    int32_t rc = DriverEntry(NULL, NULL);
    int sent_ok = (g_hw.tx_count >= 1 && g_hw.tx_len >= 42 + strlen(JANUS_NE2K_SENTINEL)
                   && memcmp(g_hw.tx_frame + 42, JANUS_NE2K_SENTINEL, strlen(JANUS_NE2K_SENTINEL)) == 0);
    int dbg_ok = (strstr(g_dbgcon_log, JANUS_NE2K_SENTINEL) != NULL);
    printf("{\"bridge\":\"win64_ne2000\",\"exec_arch\":\"x86_64_rosetta\",\"driver_entry_rc\":%d,"
           "\"tx_count\":%u,\"tx_len\":%u,\"tx_sentinel_matched\":%s,\"dbgcon_sentinel_matched\":%s,"
           "\"par_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"dbgcon_bytes\":%zu}\n",
           rc, g_hw.tx_count, g_hw.tx_len,
           sent_ok ? "true" : "false", dbg_ok ? "true" : "false",
           g_hw.par[0], g_hw.par[1], g_hw.par[2], g_hw.par[3], g_hw.par[4], g_hw.par[5],
           g_dbgcon_len);
    return (rc == 0 && sent_ok && dbg_ok) ? 0 : 1;
}
'''


HOST_SIM_AHA_MIPS_SHIM_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIM_DISK_SENTINEL "JANUS-AOT-MIPS-ON-X64-SCSI-DMA!!"

static char g_dbgcon_log[4096];
static size_t g_dbgcon_len = 0;
static uint8_t g_sim_pool[0x40000];
#define SIM_POOL_PA 0x00400000u

static uint8_t *pa_to_host(uint32_t pa) {
    if (pa >= SIM_POOL_PA && pa < SIM_POOL_PA + sizeof(g_sim_pool))
        return g_sim_pool + (pa - SIM_POOL_PA);
    return NULL;
}

static uint32_t be24(const uint8_t *p) { return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; }

typedef struct sim_aha {
    uint8_t status, intr, cmd, args[16], resp[32];
    int arg_idx, arg_need, resp_idx, resp_len;
    uint32_t mbx_base, mbx_count, scsi_cmds, dma_bytes;
} sim_aha_t;
static sim_aha_t g_aha;

static void sim_aha_init(void) { memset(&g_aha, 0, sizeof(g_aha)); g_aha.status = 0x30; }

static void sim_aha_run_mbx(void) {
    for (uint32_t i = 0; i < g_aha.mbx_count; ++i) {
        uint8_t *mbo = pa_to_host(g_aha.mbx_base + i * 4u);
        if (!mbo || mbo[0] != 1u) continue;
        uint32_t ccb_pa = be24(&mbo[1]);
        mbo[0] = 0;
        uint8_t *ccb = pa_to_host(ccb_pa);
        if (!ccb) continue;
        uint8_t op = ccb[0];
        uint32_t dlen = be24(&ccb[4]), dpa = be24(&ccb[7]);
        uint8_t *cdb = &ccb[18];
        g_aha.scsi_cmds++;
        if (cdb[0] == 0x28) {
            uint8_t sec[512]; memset(sec, 0, sizeof(sec));
            memcpy(sec, SIM_DISK_SENTINEL, strlen(SIM_DISK_SENTINEL));
            if (op == 0x02 || op == 0x04) {
                uint32_t segs = dlen / 6u, copied = 0;
                for (uint32_t s = 0; s < segs && copied < 512; ++s) {
                    uint8_t *seg = pa_to_host(dpa + s * 6u);
                    if (!seg) break;
                    uint32_t sl = be24(&seg[0]), sp = be24(&seg[3]);
                    uint8_t *dst = pa_to_host(sp);
                    if (!dst) break;
                    for (uint32_t b = 0; b < sl && copied < 512; ++b) { dst[b] = sec[copied++]; g_aha.dma_bytes++; }
                }
            } else {
                uint8_t *dst = pa_to_host(dpa);
                if (dst) { uint32_t n = dlen < 512 ? dlen : 512; memcpy(dst, sec, n); g_aha.dma_bytes += n; }
            }
        }
        ccb[4] = ccb[5] = ccb[6] = 0; /* residual = 0 */
        ccb[14] = 0; ccb[15] = 0;
        for (uint32_t j = 0; j < g_aha.mbx_count; ++j) {
            uint8_t *mbi = pa_to_host(g_aha.mbx_base + (g_aha.mbx_count + j) * 4u);
            if (mbi && mbi[0] == 0) {
                mbi[1] = mbo[1]; mbi[2] = mbo[2]; mbi[3] = mbo[3]; mbi[0] = 1;
                g_aha.intr |= 0x81; break;
            }
        }
    }
}

static void sim_aha_finish(void) {
    g_aha.resp_idx = g_aha.resp_len = 0;
    if (g_aha.cmd == 0x01) {
        g_aha.mbx_count = g_aha.args[0]; g_aha.mbx_base = be24(&g_aha.args[1]);
        g_aha.status = 0x10; g_aha.intr |= 0x84;
    } else if (g_aha.cmd == 0x02) { sim_aha_run_mbx(); }
    else if (g_aha.cmd == 0x04) { g_aha.resp[0]=0x41; g_aha.resp[1]=0x30; g_aha.resp[2]=0x34; g_aha.resp[3]=0x32; g_aha.resp_len=4; g_aha.status|=4; g_aha.intr|=0x84; }
    else if (g_aha.cmd == 0x0B) { g_aha.resp[0]=0x20; g_aha.resp[1]=0x04; g_aha.resp[2]=0x07; g_aha.resp_len=3; g_aha.status|=4; g_aha.intr|=0x84; }
    else if (g_aha.cmd == 0x0D) { memset(g_aha.resp, 0, 16); g_aha.resp_len = g_aha.args[0] ? g_aha.args[0] : 16; g_aha.status|=4; g_aha.intr|=0x84; }
    else if (g_aha.cmd == 0x28) { g_aha.resp[0]=0; g_aha.resp[1]=0; g_aha.resp_len=2; g_aha.status|=4; g_aha.intr|=0x84; }
    else { g_aha.intr |= 0x84; }
    g_aha.cmd = 0xFF; g_aha.arg_need = g_aha.arg_idx = 0;
}

uint8_t x64_inb(uint16_t port) {
    if (port == 0x3FD) return 0x20;
    if (port == 0x330) return g_aha.status;
    if (port == 0x331) {
        if (g_aha.resp_idx < g_aha.resp_len) {
            uint8_t v = g_aha.resp[g_aha.resp_idx++];
            if (g_aha.resp_idx >= g_aha.resp_len) g_aha.status &= ~4;
            return v;
        }
        return 0;
    }
    if (port == 0x332) return g_aha.intr;
    return 0xFF;
}
uint16_t x64_inw(uint16_t port) { return x64_inb(port); }
uint32_t x64_ind(uint16_t port) { return x64_inb(port); }
void x64_outb(uint16_t port, uint8_t val) {
    if (port == 0xE9) {
        if (g_dbgcon_len + 1 < sizeof(g_dbgcon_log)) g_dbgcon_log[g_dbgcon_len++] = (char)val;
        return;
    }
    if (port == 0x330) {
        if (val & 0xC0) { g_aha.status = 0x30; g_aha.intr = 0; g_aha.resp_idx = g_aha.resp_len = 0; g_aha.arg_need = g_aha.arg_idx = 0; }
        if (val & 0x20) g_aha.intr = 0;
        return;
    }
    if (port == 0x331) {
        if (g_aha.arg_need > 0) {
            g_aha.args[g_aha.arg_idx++] = val;
            if (g_aha.arg_idx >= g_aha.arg_need) sim_aha_finish();
            return;
        }
        g_aha.cmd = val; g_aha.arg_idx = 0;
        if (val == 0x01 || val == 0x06) g_aha.arg_need = 4;
        else if (val == 0x05 || val == 0x07 || val == 0x08 || val == 0x09 || val == 0x0D) g_aha.arg_need = 1;
        else if (val == 0x29) g_aha.arg_need = 2;
        else { g_aha.arg_need = 0; sim_aha_finish(); }
    }
}
void x64_outw(uint16_t port, uint16_t val) { x64_outb(port, (uint8_t)val); }
void x64_outd(uint16_t port, uint32_t val) { x64_outb(port, (uint8_t)val); }
void x64_stall_1us(void) {}

void *MmAllocateContiguousMemory(size_t n, JANUS_PHYSICAL_ADDRESS hi) {
    (void)hi; return (n <= sizeof(g_sim_pool)) ? g_sim_pool : NULL;
}
void MmFreeContiguousMemory(void *p) { (void)p; }
JANUS_PHYSICAL_ADDRESS MmGetPhysicalAddress(void *p) {
    (void)p; JANUS_PHYSICAL_ADDRESS pa; pa.QuadPart = (int64_t)SIM_POOL_PA; return pa;
}
int DbgPrint(const char *fmt, ...) { (void)fmt; return 0; }

int main(void) {
    sim_aha_init();
    int32_t rc = DriverEntry(NULL, NULL);
    int dma_in_dbg = (strstr(g_dbgcon_log, SIM_DISK_SENTINEL) != NULL);
    int ok_srb = (strstr(g_dbgcon_log, "srb_st=0x00000001") != NULL);
    printf("{\"bridge\":\"win64_aha154x_mips\",\"exec_arch\":\"x86_64_rosetta\",\"driver_entry_rc\":%d,"
           "\"scsi_cmds\":%u,\"dma_bytes\":%u,\"dma_sentinel_in_0xE9\":%s,\"srb_success_in_0xE9\":%s,"
           "\"dbgcon_bytes\":%zu}\n",
           rc, g_aha.scsi_cmds, g_aha.dma_bytes,
           dma_in_dbg ? "true" : "false", ok_srb ? "true" : "false",
           g_dbgcon_len);
    return (rc == 0 && dma_in_dbg && ok_srb && g_aha.dma_bytes == 512) ? 0 : 1;
}
'''


def verify_win64_bridge_under_rosetta(target: str) -> Dict[str, Any]:
    """Compile the EXACT Windows x64 bridge C code for x86-64 and execute live under Rosetta 2!"""
    if target == "ne2000_xp":
        drv = load_driver(NTMINI_ROOT / "source" / "NE2000_XP_EMBEDDED.H", name="ne2000_xp")
        lift = lift_x86_driver(drv, prefix="ne2000_xp", strict=True)
        full_c = lift.c_source + "\n" + WIN64_COMMON_C + "\n" + WIN64_NE2000_BRIDGE_C + "\n" + HOST_SIM_NE2K_SHIM_C
    elif target == "aha154x_mips":
        drv = load_driver(NTMINI_ROOT / "source" / "AHA154X_MIPS_EMBEDDED.H", name="aha154x_mips")
        lift = lift_mips_driver(drv, prefix="aha154x_mips", strict=True)
        full_c = lift.c_source + "\n" + WIN64_COMMON_C + "\n" + WIN64_AHA_MIPS_BRIDGE_C + "\n" + HOST_SIM_AHA_MIPS_SHIM_C
    elif target == "aha154x_alpha":
        drv = load_driver(NTMINI_ROOT / "source" / "AHA154X_ALPHA_EMBEDDED.H", name="aha154x_alpha")
        lift = lift_alpha_driver(drv, prefix="aha154x_alpha", strict=True)
        full_c = lift.c_source + "\n" + WIN64_COMMON_C + "\n" + WIN64_AHA_ALPHA_BRIDGE_C + "\n" + HOST_SIM_AHA_MIPS_SHIM_C.replace("win64_aha154x_mips", "win64_aha154x_alpha")
    else:
        raise ValueError(f"Unsupported target: {target}")

    with tempfile.TemporaryDirectory(prefix=f"janus_w64sim_{target}_") as td:
        cf = Path(td) / f"sim_{target}.c"
        bf = Path(td) / f"sim_{target}"
        cf.write_text(full_c)
        p = subprocess.run(
            [
                "clang", "-arch", "x86_64", "-O2", "-DJANUS_AOT_HOST_SIM",
                "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
                str(cf), "-o", str(bf),
            ],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"Rosetta x86-64 bridge compile failed:\n{p.stderr}")
        r = subprocess.run(["arch", "-x86_64", str(bf)], capture_output=True, text=True)
        line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(line)
        data["exit_code"] = r.returncode
        return data
