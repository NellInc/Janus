"""Live native ARM64 execution harness for AOT-lifted Windows XP ne2000.sys.

Lifts the real 15,872-byte Windows XP SP3 x86-32 PE32 ne2000.sys driver via
`janus_aot.lift_x86`, links it with a faithful National Semiconductor DP8390
(NE2000 ISA) hardware device model and minimal HAL/NDIS shim, compiles it to
native Apple Silicon ARM64 machine code, and executes:
    DriverEntry -> NdisMRegisterMiniport -> MiniportInitialize -> MiniportSend

Proves a conjunctive device crossing locally:
  1. The lifted driver's OWN translated x86-32 instructions program the DP8390
     registers, read the MAC PROM via Remote DMA, write the ARP+sentinel packet
     into NIC SRAM via Remote DMA, and assert CR.TXP (0x04).
  2. The shim NEVER touches any NE2000 hardware port directly.
  3. The DP8390 hardware TX engine captures the exact Ethernet frame containing
     the NIC MAC (52:54:00:12:34:56) and the unique seeded sentinel string.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict

from .formats import load_driver
from .lift_ia64 import lift_ia64_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver


NE2000_HARNESS_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ============================================================================
 * Faithful DP8390 / NE2000 ISA NIC Hardware Model (iobase = 0x300, 32 ports)
 * ============================================================================ */
typedef struct ne2k_hw {
    uint16_t iobase;
    uint8_t  cr;
    uint8_t  pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6];
    uint8_t  mar[8];
    uint8_t  sram[65536]; /* 0x0000..0x001F = MAC PROM, 0x4000..0x7FFF = 16KB NIC RAM */
    uint8_t  mac[6];

    /* Instrumentation */
    uint32_t port_reads;
    uint32_t port_writes;
    uint32_t reset_count;
    uint32_t rdma_reads;
    uint32_t rdma_writes;
    uint32_t tx_count;
    uint8_t  tx_frame[2048];
    uint32_t tx_len;
} ne2k_hw_t;

static void ne2k_init(ne2k_hw_t *hw, uint16_t iobase) {
    memset(hw, 0, sizeof(*hw));
    hw->iobase = iobase;
    hw->cr = 0x21;   /* STOP | RD2 */
    hw->isr = 0x80;  /* RST */
    hw->mac[0] = 0x52; hw->mac[1] = 0x54; hw->mac[2] = 0x00;
    hw->mac[3] = 0x12; hw->mac[4] = 0x34; hw->mac[5] = 0x56;
    /* Standard NE2000 16-bit PROM layout: each MAC byte doubled at 0x00..0x0B,
     * followed by 0x57, 0x57 signature at 0x1C..0x1F (both word and byte modes) */
    for (int i = 0; i < 6; ++i) {
        hw->sram[i * 2]     = hw->mac[i];
        hw->sram[i * 2 + 1] = hw->mac[i];
    }
    hw->sram[28] = 0x57; hw->sram[29] = 0x57;
    hw->sram[30] = 0x57; hw->sram[31] = 0x57;
}

static uint32_t ne2k_port_in(janus_bus_t *bus, uint16_t port, int width) {
    ne2k_hw_t *hw = (ne2k_hw_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 0x20) return 0xFFu;
    hw->port_reads++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;

    if (off == 0x1F) {
        /* Reset port */
        hw->reset_count++;
        hw->isr |= 0x80;
        return 0xFFu;
    }
    if (off >= 0x10 && off < 0x18) {
        /* Remote DMA data port: in word-wide mode (DCR.WTS=1), each transfer advances RSAR by 2 */
        hw->rdma_reads++;
        uint32_t step = (width == 2 || (hw->dcr & 1)) ? 2u : 1u;
        uint8_t b0 = hw->sram[hw->rsar & 0xFFFFu];
        uint8_t b1 = hw->sram[(hw->rsar + 1u) & 0xFFFFu];
        uint32_t val = (width == 2) ? ((uint32_t)b0 | ((uint32_t)b1 << 8)) : (uint32_t)b0;
        hw->rsar += (uint16_t)step;
        hw->rbcr = (hw->rbcr > (uint16_t)step) ? (uint16_t)(hw->rbcr - step) : 0;
        if (hw->rbcr == 0) hw->isr |= 0x40; /* RDC */
        return val;
    }
    if (off == 0x00) return hw->cr;
    if (page == 0) {
        switch (off) {
            case 0x03: return hw->bnry;
            case 0x04: return 0x01; /* TSR: PTX */
            case 0x07: return hw->isr;
            case 0x08: return (uint8_t)(hw->rsar & 0xFF);
            case 0x09: return (uint8_t)(hw->rsar >> 8);
            case 0x0C: return 0x01; /* RSR: PRX */
            case 0x0D: case 0x0E: case 0x0F: return 0; /* tally counters */
            default: return 0;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) return hw->par[off - 1];
        if (off == 0x07) return hw->curr;
        if (off >= 0x08 && off <= 0x0F) return hw->mar[off - 8];
    } else if (page == 2) {
        switch (off) {
            case 0x01: return hw->pstart;
            case 0x02: return hw->pstop;
            case 0x0C: return hw->rcr;
            case 0x0D: return hw->tcr;
            case 0x0E: return hw->dcr;
            case 0x0F: return hw->imr;
            default: return 0;
        }
    }
    return 0;
}

static void ne2k_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    ne2k_hw_t *hw = (ne2k_hw_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 0x20) return;
    hw->port_writes++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;

    if (off == 0x1F) {
        hw->reset_count++;
        hw->isr |= 0x80;
        return;
    }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_writes++;
        if (width == 2) {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->sram[(hw->rsar + 1u) & 0xFFFFu] = (uint8_t)((val >> 8) & 0xFF);
            hw->rsar += 2;
            hw->rbcr = (hw->rbcr > 2) ? (uint16_t)(hw->rbcr - 2) : 0;
        } else {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->rsar += 1;
            hw->rbcr = (hw->rbcr > 0) ? (uint16_t)(hw->rbcr - 1) : 0;
        }
        if (hw->rbcr == 0) hw->isr |= 0x40; /* RDC */
        return;
    }
    if (off == 0x00) {
        uint8_t v = (uint8_t)val;
        hw->cr = v;
        if (v & 0x01) { /* STOP */
            hw->isr |= 0x80;
        }
        if (v & 0x02) { /* START */
            hw->isr &= ~0x80;
        }
        if (v & 0x04) { /* TXP: transmit packet from TPSR<<8 of length TBCR! */
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8;
            uint32_t len = hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = sizeof(hw->tx_frame);
            if (len > 0 && start_addr + len <= sizeof(hw->sram)) {
                memcpy(hw->tx_frame, &hw->sram[start_addr], len);
                hw->tx_len = len;
                hw->tx_count++;
            }
            hw->cr &= ~0x04;
            hw->isr |= 0x02; /* PTX */
        }
        return;
    }
    if (page == 0) {
        switch (off) {
            case 0x01: hw->pstart = (uint8_t)val; break;
            case 0x02: hw->pstop  = (uint8_t)val; break;
            case 0x03: hw->bnry   = (uint8_t)val; break;
            case 0x04: hw->tpsr   = (uint8_t)val; break;
            case 0x05: hw->tbcr   = (uint16_t)((hw->tbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x06: hw->tbcr   = (uint16_t)((hw->tbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x07: hw->isr   &= (uint8_t)~val; break; /* W1C */
            case 0x08: hw->rsar   = (uint16_t)((hw->rsar & 0xFF00u) | (val & 0xFFu)); break;
            case 0x09: hw->rsar   = (uint16_t)((hw->rsar & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0A: hw->rbcr   = (uint16_t)((hw->rbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x0B: hw->rbcr   = (uint16_t)((hw->rbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0C: hw->rcr    = (uint8_t)val; break;
            case 0x0D: hw->tcr    = (uint8_t)val; break;
            case 0x0E: hw->dcr    = (uint8_t)val; break;
            case 0x0F: hw->imr    = (uint8_t)val; break;
            default: break;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) hw->par[off - 1] = (uint8_t)val;
        else if (off == 0x07) hw->curr = (uint8_t)val;
        else if (off >= 0x08 && off <= 0x0F) hw->mar[off - 8] = (uint8_t)val;
    }
}

/* ============================================================================
 * Minimal NDIS 3.0 + HAL.dll Shim (Zero direct NE2000 port writes!)
 * ============================================================================ */
#define GUEST_HEAP_BASE  0x00200000u
#define GUEST_HEAP_SIZE  0x00080000u
#define GUEST_STACK_BASE 0x00300000u
#define GUEST_STACK_SIZE 0x00010000u

static uint8_t g_img_ram[NE2000_XP_IMAGE_SIZE];
static uint8_t g_heap_ram[GUEST_HEAP_SIZE];
static uint8_t g_stack_ram[GUEST_STACK_SIZE];
static uint32_t g_heap_cursor = 0x1000u;

static uint32_t guest_alloc(uint32_t sz) {
    sz = (sz + 15u) & ~15u;
    if (g_heap_cursor + sz > GUEST_HEAP_SIZE) return 0;
    uint32_t va = GUEST_HEAP_BASE + g_heap_cursor;
    memset(g_heap_ram + g_heap_cursor, 0, sz);
    g_heap_cursor += sz;
    return va;
}

static uint32_t g_init_handler = 0;
static uint32_t g_send_handler = 0;
static uint32_t g_isr_handler = 0;
static uint32_t g_handle_int_handler = 0;
static uint32_t g_adapter_ctx = 0;
static uint32_t g_import_calls = 0;
static uint32_t g_missing_imports = 0;

/* Guest packet & buffer layout for MiniportSend */
static uint32_t g_pkt_va = 0;
static uint32_t g_ndis_buf_va = 0;
static uint32_t g_frame_buf_va = 0;
static uint32_t g_frame_len = 0;

static void stdcall_ret(janus_x86_cpu_t *c, uint32_t retval, uint32_t n_args) {
    uint32_t ra = x86_pop32(c);
    c->r[X86_ESP] += n_args * 4u;
    c->r[X86_EAX] = retval;
    c->eip = ra;
}

static uint32_t arg_u32(janus_x86_cpu_t *c, uint32_t i) {
    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + i * 4u);
}

static int wstr_eq_ascii(janus_bus_t *bus, uint32_t ustr_va, const char *ascii) {
    uint16_t len = janus_mem_r16(bus, ustr_va);
    uint32_t buf = janus_mem_r32(bus, ustr_va + 4u);
    size_t alen = strlen(ascii);
    if (len != alen * 2) return 0;
    for (size_t i = 0; i < alen; ++i) {
        uint16_t ch = janus_mem_r16(bus, buf + (uint32_t)(i * 2));
        char a = ascii[i];
        char b = (char)(ch & 0xFF);
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static uint32_t g_send_complete_calls = 0;

static void ne2k_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    if (import_id == 0x0000FFu) {
        /* Synthetic NdisMSendComplete(MiniportAdapterHandle, Packet, Status) macro callback */
        g_send_complete_calls++;
        stdcall_ret(c, 0, 3);
        return;
    }
    g_import_calls++;
    const char *full = (import_id < NE2000_XP_IMPORT_COUNT) ? ne2000_xp_import_names[import_id] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    /* ---- HAL.dll ---- */
    if (strcmp(fn, "KeStallExecutionProcessor") == 0) {
        stdcall_ret(c, 0, 1); return;
    }
    if (strcmp(fn, "WRITE_PORT_UCHAR") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint8_t val = (uint8_t)arg_u32(c, 1);
        x86_port_out(c, port, val, 1);
        stdcall_ret(c, 0, 2); return;
    }
    if (strcmp(fn, "READ_PORT_UCHAR") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t v = x86_port_in(c, port, 1) & 0xFFu;
        stdcall_ret(c, v, 1); return;
    }
    if (strcmp(fn, "WRITE_PORT_USHORT") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint16_t val = (uint16_t)arg_u32(c, 1);
        x86_port_out(c, port, val, 2);
        stdcall_ret(c, 0, 2); return;
    }
    if (strcmp(fn, "READ_PORT_USHORT") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t v = x86_port_in(c, port, 2) & 0xFFFFu;
        stdcall_ret(c, v, 1); return;
    }
    if (strcmp(fn, "WRITE_PORT_BUFFER_UCHAR") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t buf = arg_u32(c, 1);
        uint32_t cnt = arg_u32(c, 2);
        for (uint32_t i = 0; i < cnt; ++i)
            x86_port_out(c, port, janus_mem_r8(c->bus, buf + i), 1);
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "WRITE_PORT_BUFFER_USHORT") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t buf = arg_u32(c, 1);
        uint32_t cnt = arg_u32(c, 2);
        for (uint32_t i = 0; i < cnt; ++i)
            x86_port_out(c, port, janus_mem_r16(c->bus, buf + i * 2u), 2);
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "READ_PORT_BUFFER_UCHAR") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t buf = arg_u32(c, 1);
        uint32_t cnt = arg_u32(c, 2);
        for (uint32_t i = 0; i < cnt; ++i)
            janus_mem_w8(c->bus, buf + i, (uint8_t)x86_port_in(c, port, 1));
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "READ_PORT_BUFFER_USHORT") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint32_t buf = arg_u32(c, 1);
        uint32_t cnt = arg_u32(c, 2);
        for (uint32_t i = 0; i < cnt; ++i)
            janus_mem_w16(c->bus, buf + i * 2u, (uint16_t)x86_port_in(c, port, 2));
        stdcall_ret(c, 0, 3); return;
    }

    /* ---- NDIS.SYS ---- */
    if (strcmp(fn, "NdisInitializeWrapper") == 0) {
        uint32_t p_wrap = arg_u32(c, 0);
        janus_mem_w32(c->bus, p_wrap, 0x00200100u);
        stdcall_ret(c, 0, 4); return;
    }
    if (strcmp(fn, "NdisMRegisterMiniport") == 0) {
        uint32_t chars = arg_u32(c, 1);
        g_handle_int_handler = janus_mem_r32(c->bus, chars + 24u);
        g_init_handler       = janus_mem_r32(c->bus, chars + 28u);
        g_isr_handler        = janus_mem_r32(c->bus, chars + 32u);
        g_send_handler       = janus_mem_r32(c->bus, chars + 48u);
        stdcall_ret(c, 0, 3); return; /* NDIS_STATUS_SUCCESS */
    }
    if (strcmp(fn, "NdisAllocateMemoryWithTag") == 0) {
        uint32_t p_va = arg_u32(c, 0);
        uint32_t len  = arg_u32(c, 1);
        uint32_t va = guest_alloc(len);
        janus_mem_w32(c->bus, p_va, va);
        stdcall_ret(c, va ? 0u : 0xC000009Au, 3); return;
    }
    if (strcmp(fn, "NdisFreeMemory") == 0) {
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "NdisOpenConfiguration") == 0) {
        uint32_t p_status = arg_u32(c, 0);
        uint32_t p_cfg = arg_u32(c, 1);
        janus_mem_w32(c->bus, p_status, 0);
        janus_mem_w32(c->bus, p_cfg, 0x00200200u);
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "NdisCloseConfiguration") == 0) {
        stdcall_ret(c, 0, 1); return;
    }
    if (strcmp(fn, "NdisReadConfiguration") == 0) {
        uint32_t p_status = arg_u32(c, 0);
        uint32_t p_param  = arg_u32(c, 1);
        uint32_t kw_ustr  = arg_u32(c, 3);
        uint32_t param_va = guest_alloc(32);
        uint32_t found = 0, val = 0;
        if (wstr_eq_ascii(c->bus, kw_ustr, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (wstr_eq_ascii(c->bus, kw_ustr, "InterruptNumber")) { found = 1; val = 10u; }
        else if (wstr_eq_ascii(c->bus, kw_ustr, "BusType")) { found = 1; val = 1u; } /* NdisInterfaceIsa */
        else if (wstr_eq_ascii(c->bus, kw_ustr, "CardType")) { found = 1; val = 0u; } /* Standard ISA NE2000 */
        if (found) {
            janus_mem_w32(c->bus, param_va + 0u, 0u); /* NdisParameterInteger */
            janus_mem_w32(c->bus, param_va + 4u, val);
            janus_mem_w32(c->bus, p_param, param_va);
            janus_mem_w32(c->bus, p_status, 0u);
        } else {
            janus_mem_w32(c->bus, p_status, 0xC0000001u);
        }
        stdcall_ret(c, 0, 5); return;
    }
    if (strcmp(fn, "NdisReadNetworkAddress") == 0) {
        uint32_t p_status = arg_u32(c, 0);
        janus_mem_w32(c->bus, p_status, 0xC0000001u); /* Use hardware PROM MAC! */
        stdcall_ret(c, 0, 4); return;
    }
    if (strcmp(fn, "NdisMSetAttributesEx") == 0) {
        g_adapter_ctx = arg_u32(c, 1);
        stdcall_ret(c, 0, 5); return;
    }
    if (strcmp(fn, "NdisMRegisterIoPortRange") == 0) {
        uint32_t p_mapped = arg_u32(c, 0);
        uint32_t port_base = arg_u32(c, 2);
        janus_mem_w32(c->bus, p_mapped, port_base);
        stdcall_ret(c, 0, 4); return;
    }
    if (strcmp(fn, "NdisMDeregisterIoPortRange") == 0) {
        stdcall_ret(c, 0, 4); return;
    }
    if (strcmp(fn, "NdisMRegisterInterrupt") == 0) {
        stdcall_ret(c, 0, 7); return;
    }
    if (strcmp(fn, "NdisMDeregisterInterrupt") == 0) {
        stdcall_ret(c, 0, 1); return;
    }
    if (strcmp(fn, "NdisMRegisterAdapterShutdownHandler") == 0) {
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "NdisMDeregisterAdapterShutdownHandler") == 0) {
        stdcall_ret(c, 0, 1); return;
    }
    if (strcmp(fn, "NdisSystemProcessorCount") == 0) {
        stdcall_ret(c, 1, 0); return;
    }
    if (strcmp(fn, "NdisWriteErrorLogEntry") == 0) {
        /* Variadic __cdecl: caller cleans stack! */
        uint32_t ra = x86_pop32(c);
        c->r[X86_EAX] = 0;
        c->eip = ra;
        return;
    }
    if (strcmp(fn, "NdisQueryBuffer") == 0) {
        /* (Buffer, VirtualAddress*, Length*) */
        uint32_t p_va  = arg_u32(c, 1);
        uint32_t p_len = arg_u32(c, 2);
        if (p_va)  janus_mem_w32(c->bus, p_va, g_frame_buf_va);
        if (p_len) janus_mem_w32(c->bus, p_len, g_frame_len);
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "NdisQueryBufferOffset") == 0) {
        uint32_t p_off = arg_u32(c, 1);
        uint32_t p_len = arg_u32(c, 2);
        if (p_off) janus_mem_w32(c->bus, p_off, 0);
        if (p_len) janus_mem_w32(c->bus, p_len, g_frame_len);
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "NDIS_BUFFER_TO_SPAN_PAGES") == 0) {
        stdcall_ret(c, 1, 1); return;
    }
    if (strcmp(fn, "NdisMSynchronizeWithInterrupt") == 0) {
        /* (Interrupt, SynchronizeFunction, SynchronizeContext) -> invoke guest callback! */
        uint32_t sync_fn  = arg_u32(c, 1);
        uint32_t sync_ctx = arg_u32(c, 2);
        janus_x86_cpu_t sub = *c;
        x86_push32(&sub, sync_ctx);
        ne2000_xp_call(&sub, sync_fn);
        c->block_count = sub.block_count;
        stdcall_ret(c, sub.r[X86_EAX], 3); return;
    }
    if (strcmp(fn, "NdisReadPcmciaAttributeMemory") == 0) {
        stdcall_ret(c, 0, 4); return;
    }

    g_missing_imports++;
    fprintf(stderr, "UNHANDLED IMPORT: %s\n", full);
    stdcall_ret(c, 0, 0);
}

int main(void) {
    memcpy(g_img_ram, ne2000_xp_image_bytes, NE2000_XP_IMAGE_SIZE);
    ne2k_hw_t hw;
    ne2k_init(&hw, 0x300);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = ne2k_port_in;
    bus.port_out = ne2k_port_out;
    bus.user_ctx = &hw;
    janus_bus_map(&bus, NE2000_XP_IMAGE_BASE, NE2000_XP_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_HEAP_BASE, GUEST_HEAP_SIZE, g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_STACK_BASE, GUEST_STACK_SIZE, g_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = ne2k_on_import;
    cpu.r[X86_ESP] = GUEST_STACK_BASE + GUEST_STACK_SIZE - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    /* 1. Call lifted DriverEntry(DriverObject, RegistryPath) */
    x86_push32(&cpu, 0x00200040u);
    x86_push32(&cpu, 0x00200020u);
    ne2000_xp_call(&cpu, NE2000_XP_ENTRY_VA);
    uint32_t drv_entry_rc = cpu.r[X86_EAX];

    /* 2. Call lifted MiniportInitialize(OpenErrorStatus*, SelectedMediumIndex*, MediumArray, ArraySize, MiniportAdapterHandle, WrapperConfigCtx) */
    uint32_t open_err_va = guest_alloc(4);
    uint32_t sel_med_va  = guest_alloc(4);
    uint32_t med_arr_va  = guest_alloc(16);
    janus_mem_w32(&bus, med_arr_va, 0u); /* NdisMedium802_3 */

    /* Populate NDIS_MINIPORT_BLOCK (0x00200400) callback slots with synthetic NdisMSendComplete thunk */
    for (uint32_t off = 0; off < 0x180u; off += 4u) {
        janus_mem_w32(&bus, 0x00200400u + off, JANUS_IMPORT_BASE | 0x0000FFu);
    }

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g_init_handler) {
        x86_push32(&cpu, 0x00200300u); /* WrapperConfigurationContext */
        x86_push32(&cpu, 0x00200400u); /* MiniportAdapterHandle */
        x86_push32(&cpu, 1u);          /* MediumArraySize */
        x86_push32(&cpu, med_arr_va);  /* MediumArray */
        x86_push32(&cpu, sel_med_va);  /* SelectedMediumIndex */
        x86_push32(&cpu, open_err_va); /* OpenErrorStatus */
        ne2000_xp_call(&cpu, g_init_handler);
        init_rc = cpu.r[X86_EAX];
    }

    /* 3. Build an Ethernet ARP packet carrying our unique sentinel and call lifted MiniportSend */
    const char *sentinel = "JANUS-AOT-NE2000-ARM64-SENTINEL!";
    uint8_t frame[76];
    memset(frame, 0, sizeof(frame));
    /* Dst MAC: broadcast */
    memset(frame + 0, 0xFF, 6);
    /* Src MAC: NIC MAC */
    memcpy(frame + 6, hw.mac, 6);
    /* EtherType: ARP 0x0806 */
    frame[12] = 0x08; frame[13] = 0x06;
    /* ARP header + payload carrying sentinel at +42 */
    frame[14] = 0x00; frame[15] = 0x01; frame[16] = 0x08; frame[17] = 0x00;
    frame[18] = 6; frame[19] = 4; frame[20] = 0x00; frame[21] = 0x01;
    memcpy(frame + 22, hw.mac, 6);
    memcpy(frame + 42, sentinel, strlen(sentinel));

    g_frame_len = sizeof(frame);
    g_frame_buf_va = guest_alloc(128);
    for (uint32_t i = 0; i < g_frame_len; ++i) janus_mem_w8(&bus, g_frame_buf_va + i, frame[i]);

    /* NDIS_BUFFER (MDL-like: +0 Next=0, +4 Size, ...; ne2000 queries via NdisQueryBuffer) */
    g_ndis_buf_va = guest_alloc(64);
    janus_mem_w32(&bus, g_ndis_buf_va + 0u, 0u); /* Next = NULL */
    /* NDIS_PACKET: Private.PhysicalCount(+0)=1, TotalLength(+4)=len, Head(+8)=buf, Tail(+12)=buf, ValidCounts(+20)=1 */
    g_pkt_va = guest_alloc(128);
    janus_mem_w32(&bus, g_pkt_va + 0u, 1u);
    janus_mem_w32(&bus, g_pkt_va + 4u, g_frame_len);
    janus_mem_w32(&bus, g_pkt_va + 8u, g_ndis_buf_va);
    janus_mem_w32(&bus, g_pkt_va + 12u, g_ndis_buf_va);
    janus_mem_w32(&bus, g_pkt_va + 20u, 1u);

    uint32_t send_rc = 0xFFFFFFFFu;
    if (g_send_handler && init_rc == 0) {
        x86_push32(&cpu, 0u);             /* Flags */
        x86_push32(&cpu, g_pkt_va);       /* Packet */
        x86_push32(&cpu, g_adapter_ctx);  /* MiniportAdapterContext */
        ne2000_xp_call(&cpu, g_send_handler);
        send_rc = cpu.r[X86_EAX];
    }

    /* Check sentinel & MAC in hardware-captured TX frame */
    int sentinel_matched = 0;
    int mac_matched = 0;
    if (hw.tx_count > 0 && hw.tx_len >= 42 + strlen(sentinel)) {
        mac_matched = (memcmp(hw.tx_frame + 6, hw.mac, 6) == 0);
        sentinel_matched = (memcmp(hw.tx_frame + 42, sentinel, strlen(sentinel)) == 0);
    }

    printf("{\"driver\":\"ne2000_xp\",\"src_arch\":\"x86_32\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"init_handler\":\"0x%08x\",\"send_handler\":\"0x%08x\","
           "\"init_rc\":%u,\"send_rc\":%u,\"blocks_executed\":%llu,\"import_calls\":%u,"
           "\"missing_imports\":%u,\"fault_count\":%u,\"trap_count\":%u,"
           "\"port_reads\":%u,\"port_writes\":%u,\"rdma_reads\":%u,\"rdma_writes\":%u,"
           "\"tx_count\":%u,\"tx_len\":%u,\"mac_matched\":%s,\"sentinel_matched\":%s,"
           "\"par_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}\n",
           drv_entry_rc, g_init_handler, g_send_handler, init_rc, send_rc,
           (unsigned long long)cpu.block_count, g_import_calls, g_missing_imports,
           bus.fault_count, bus.trap_count,
           hw.port_reads, hw.port_writes, hw.rdma_reads, hw.rdma_writes,
           hw.tx_count, hw.tx_len,
           mac_matched ? "true" : "false",
           sentinel_matched ? "true" : "false",
           hw.par[0], hw.par[1], hw.par[2], hw.par[3], hw.par[4], hw.par[5]);
    return (drv_entry_rc == 0 && init_rc == 0 && hw.tx_count >= 1 && mac_matched && sentinel_matched && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_ne2000_crossing(
    embedded_h_path: str | Path,
    mutate_break_port_out: bool = False,
) -> Dict[str, Any]:
    """Lift real ne2000.sys, compile to native ARM64, and execute live against DP8390 model."""
    drv = load_driver(embedded_h_path, name="ne2000_xp")
    lift = lift_x86_driver(drv, prefix="ne2000_xp", strict=True)
    full_c = lift.c_source + "\n" + NE2000_HARNESS_C
    if mutate_break_port_out:
        # Mutation-sensitivity control: drop CR.TXP write to prove sentinel MUST go red!
        mutated_c = full_c.replace("if (v & 0x04) { /* TXP", "if (0 && (v & 0x04)) { /* MUTATED TXP")
        assert mutated_c != full_c, "NE2000 mutation control replacement did not match!"
        full_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_live_ne2k_") as td:
        c_file = Path(td) / "live_ne2000.c"
        bin_file = Path(td) / "live_ne2000"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"NE2000 live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        return data


NE2000_IA64_HARNESS_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct ne2k_hwia {
    uint16_t iobase;
    uint8_t  cr, pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6], mar[8];
    uint8_t  sram[65536];
    uint8_t  mac[6];
    uint32_t port_reads, port_writes, reset_count, rdma_reads, rdma_writes, tx_count, tx_len;
    uint8_t  tx_frame[2048];
} ne2k_hwia_t;

static ne2k_hwia_t g_ia_hw;

static void ne2kia_init(ne2k_hwia_t *hw, uint16_t iobase) {
    memset(hw, 0, sizeof(*hw));
    hw->iobase = iobase; hw->cr = 0x21; hw->isr = 0x80;
    hw->mac[0]=0x52; hw->mac[1]=0x54; hw->mac[2]=0x00; hw->mac[3]=0x12; hw->mac[4]=0x34; hw->mac[5]=0x56;
    for (int i = 0; i < 6; ++i) { hw->sram[i*2] = hw->mac[i]; hw->sram[i*2+1] = hw->mac[i]; }
    hw->sram[28]=0x57; hw->sram[29]=0x57; hw->sram[30]=0x57; hw->sram[31]=0x57;
}

static uint32_t ne2kia_port_in(ne2k_hwia_t *hw, uint16_t port, int width) {
    if (port < hw->iobase || port >= hw->iobase + 0x20) return 0xFFu;
    hw->port_reads++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return 0xFFu; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_reads++;
        uint32_t step = (width == 2 || (hw->dcr & 1)) ? 2u : 1u;
        uint8_t b0 = hw->sram[hw->rsar & 0xFFFFu], b1 = hw->sram[(hw->rsar + 1u) & 0xFFFFu];
        uint32_t val = (width == 2) ? ((uint32_t)b0 | ((uint32_t)b1 << 8)) : (uint32_t)b0;
        hw->rsar += (uint16_t)step;
        hw->rbcr = (hw->rbcr > (uint16_t)step) ? (uint16_t)(hw->rbcr - step) : 0;
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return val;
    }
    if (off == 0x00) return hw->cr;
    if (page == 0) {
        switch (off) {
            case 0x03: return hw->bnry; case 0x04: return 0x01; case 0x07: return hw->isr;
            case 0x08: return (uint8_t)(hw->rsar & 0xFF); case 0x09: return (uint8_t)(hw->rsar >> 8);
            case 0x0C: return 0x01; default: return 0;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) return hw->par[off - 1];
        if (off == 0x07) return hw->curr;
        if (off >= 0x08 && off <= 0x0F) return hw->mar[off - 8];
    } else if (page == 2) {
        switch (off) {
            case 0x01: return hw->pstart; case 0x02: return hw->pstop; case 0x0C: return hw->rcr;
            case 0x0D: return hw->tcr; case 0x0E: return hw->dcr; case 0x0F: return hw->imr; default: return 0;
        }
    }
    return 0;
}

static void ne2kia_port_out(ne2k_hwia_t *hw, uint16_t port, uint32_t val, int width) {
    if (port < hw->iobase || port >= hw->iobase + 0x20) return;
    hw->port_writes++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_writes++;
        if (width == 2) {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->sram[(hw->rsar + 1u) & 0xFFFFu] = (uint8_t)((val >> 8) & 0xFF);
            hw->rsar += 2; hw->rbcr = (hw->rbcr > 2) ? (uint16_t)(hw->rbcr - 2) : 0;
        } else {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->rsar += 1; hw->rbcr = (hw->rbcr > 0) ? (uint16_t)(hw->rbcr - 1) : 0;
        }
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return;
    }
    if (off == 0x00) {
        uint8_t v = (uint8_t)val; hw->cr = v;
        if (v & 0x01) hw->isr |= 0x80;
        if (v & 0x02) hw->isr &= ~0x80;
        if (v & 0x04) { /* IA64 TXP */
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8, len = hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = sizeof(hw->tx_frame);
            if (len > 0 && start_addr + len <= sizeof(hw->sram)) {
                memcpy(hw->tx_frame, &hw->sram[start_addr], len);
                hw->tx_len = len; hw->tx_count++;
            }
            hw->cr &= ~0x04; hw->isr |= 0x02;
        }
        return;
    }
    if (page == 0) {
        switch (off) {
            case 0x01: hw->pstart=(uint8_t)val; break; case 0x02: hw->pstop=(uint8_t)val; break;
            case 0x03: hw->bnry=(uint8_t)val; break;   case 0x04: hw->tpsr=(uint8_t)val; break;
            case 0x05: hw->tbcr=(uint16_t)((hw->tbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x06: hw->tbcr=(uint16_t)((hw->tbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x07: hw->isr&=(uint8_t)~val; break;
            case 0x08: hw->rsar=(uint16_t)((hw->rsar&0xFF00u)|(val&0xFFu)); break;
            case 0x09: hw->rsar=(uint16_t)((hw->rsar&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0A: hw->rbcr=(uint16_t)((hw->rbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x0B: hw->rbcr=(uint16_t)((hw->rbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0C: hw->rcr=(uint8_t)val; break; case 0x0D: hw->tcr=(uint8_t)val; break;
            case 0x0E: hw->dcr=(uint8_t)val; break; case 0x0F: hw->imr=(uint8_t)val; break;
            default: break;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) hw->par[off - 1] = (uint8_t)val;
        else if (off == 0x07) hw->curr = (uint8_t)val;
        else if (off >= 0x08 && off <= 0x0F) hw->mar[off - 8] = (uint8_t)val;
    }
}

#define GIA_HEAP_BASE  0x0000000000400000ull
#define GIA_HEAP_SIZE  0x00080000u
#define GIA_STACK_BASE 0x0000000000500000ull
#define GIA_STACK_SIZE 0x00010000u
static uint8_t gia_img_ram[NE2000_IA64_IMAGE_SIZE];
static uint8_t gia_heap_ram[GIA_HEAP_SIZE];
static uint8_t gia_stack_ram[GIA_STACK_SIZE];
static uint32_t gia_heap_cur = 0x1000u;
static uint64_t gia_init_desc = 0, gia_send_desc = 0, gia_adapter_ctx = 0, gia_frame_va = 0;
static uint32_t gia_frame_len = 0, gia_imp_calls = 0, gia_miss_imps = 0;

static uint64_t gia_alloc(uint32_t sz) {
    sz = (sz + 15u) & ~15u;
    if (gia_heap_cur + sz > GIA_HEAP_SIZE) return 0;
    uint64_t va = GIA_HEAP_BASE + gia_heap_cur;
    memset(gia_heap_ram + gia_heap_cur, 0, sz);
    gia_heap_cur += sz;
    return va;
}
static void ia_ret(janus_ia64_cpu_t *c, uint64_t rv) {
    c->r[8] = rv;
    ia64_ret_pop(c, 0);
}
static uint64_t ia_arg(janus_ia64_cpu_t *c, uint32_t i) {
    if (i < 8u) return ia64_r(c, 32 + (int)i);
    return janus_ia64_mem_r64(c->bus, c->r[12] + 16ull + (uint64_t)(i - 8u) * 8ull);
}
static int wstria_eq(janus_ia64_bus_t *bus, uint64_t ustr_va, const char *ascii) {
    uint16_t len = janus_ia64_mem_r16(bus, ustr_va);
    uint64_t buf = janus_ia64_mem_r64(bus, ustr_va + 8ull);
    size_t alen = strlen(ascii);
    if (len != alen * 2) return 0;
    for (size_t i = 0; i < alen; ++i) {
        char a = ascii[i], b = (char)(janus_ia64_mem_r16(bus, buf + i * 2ull) & 0xFF);
        if (a>='A'&&a<='Z') a+=32; if (b>='A'&&b<='Z') b+=32;
        if (a != b) return 0;
    }
    return 1;
}
static uint64_t ia_call_desc(janus_ia64_cpu_t *parent, uint64_t desc_va, const uint64_t *args, uint32_t nargs) {
    uint64_t code_va = janus_ia64_mem_r64(parent->bus, desc_va);
    uint64_t gp_va   = janus_ia64_mem_r64(parent->bus, desc_va + 8ull);
    janus_ia64_cpu_t sub;
    memset(&sub, 0, sizeof(sub));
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

static void ne2kia_on_import(janus_ia64_cpu_t *c, uint32_t idx) {
    if (idx == 0x0000FFu) { ia_ret(c, 0); return; }
    gia_imp_calls++;
    const char *full = (idx < NE2000_IA64_IMPORT_COUNT) ? ne2000_ia64_import_names[idx] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (!strcmp(fn, "RtlZeroMemory")) {
        uint64_t dst = ia_arg(c, 0), len = ia_arg(c, 1);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, 0u);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "RtlCopyMemory")) {
        uint64_t dst = ia_arg(c, 0), src = ia_arg(c, 1), len = ia_arg(c, 2);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, janus_ia64_mem_r8(c->bus, src + i));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "READ_PORT_UCHAR"))  { ia_ret(c, ne2kia_port_in(&g_ia_hw, (uint16_t)ia_arg(c, 0), 1)); return; }
    if (!strcmp(fn, "READ_PORT_USHORT")) { ia_ret(c, ne2kia_port_in(&g_ia_hw, (uint16_t)ia_arg(c, 0), 2)); return; }
    if (!strcmp(fn, "WRITE_PORT_UCHAR"))  { ne2kia_port_out(&g_ia_hw, (uint16_t)ia_arg(c, 0), (uint32_t)ia_arg(c, 1), 1); ia_ret(c, 0); return; }
    if (!strcmp(fn, "WRITE_PORT_USHORT")) { ne2kia_port_out(&g_ia_hw, (uint16_t)ia_arg(c, 0), (uint32_t)ia_arg(c, 1), 2); ia_ret(c, 0); return; }
    if (!strcmp(fn, "READ_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ia_arg(c, 0); uint64_t buf = ia_arg(c, 1); uint32_t cnt = (uint32_t)ia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_ia64_mem_w8(c->bus, buf + i, (uint8_t)ne2kia_port_in(&g_ia_hw, p, 1));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ia_arg(c, 0); uint64_t buf = ia_arg(c, 1); uint32_t cnt = (uint32_t)ia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) ne2kia_port_out(&g_ia_hw, p, janus_ia64_mem_r8(c->bus, buf + i), 1);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "KeStallExecutionProcessor") || !strcmp(fn, "NdisFreeMemory") ||
        !strcmp(fn, "NdisCloseConfiguration") || !strcmp(fn, "NdisMDeregisterIoPortRange") ||
        !strcmp(fn, "NdisMRegisterInterrupt") || !strcmp(fn, "NdisMDeregisterInterrupt") ||
        !strcmp(fn, "NdisMRegisterAdapterShutdownHandler") || !strcmp(fn, "NdisMDeregisterAdapterShutdownHandler") ||
        !strcmp(fn, "NdisWriteErrorLogEntry") || !strcmp(fn, "NdisReadPcmciaAttributeMemory")) {
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisSystemProcessorCount")) { ia_ret(c, 1); return; }
    if (!strcmp(fn, "MmMapLockedPages")) { ia_ret(c, gia_frame_va); return; }
    if (!strcmp(fn, "NdisInitializeWrapper")) {
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), GIA_HEAP_BASE + 0x100ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMRegisterMiniport")) {
        uint64_t ch = ia_arg(c, 1);
        gia_init_desc = janus_ia64_mem_r64(c->bus, ch + 0x30ull);
        gia_send_desc = janus_ia64_mem_r64(c->bus, ch + 0x58ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisAllocateMemoryWithTag")) {
        uint64_t va = gia_alloc((uint32_t)ia_arg(c, 1));
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), va);
        ia_ret(c, va ? 0ull : 0xC000009Aull); return;
    }
    if (!strcmp(fn, "NdisOpenConfiguration")) {
        janus_ia64_mem_w32(c->bus, ia_arg(c, 0), 0u);
        janus_ia64_mem_w64(c->bus, ia_arg(c, 1), GIA_HEAP_BASE + 0x200ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadConfiguration")) {
        uint64_t pst = ia_arg(c, 0), ppar = ia_arg(c, 1), kw = ia_arg(c, 3);
        uint64_t pv = gia_alloc(32);
        uint32_t found = 0, val = 0;
        if (wstria_eq(c->bus, kw, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (wstria_eq(c->bus, kw, "InterruptNumber")) { found = 1; val = 10u; }
        else if (wstria_eq(c->bus, kw, "BusType")) { found = 1; val = 1u; }
        else if (wstria_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            janus_ia64_mem_w32(c->bus, pv + 0ull, 0u);
            janus_ia64_mem_w32(c->bus, pv + 8ull, val);
            janus_ia64_mem_w64(c->bus, ppar, pv);
            janus_ia64_mem_w32(c->bus, pst, 0u);
        } else {
            janus_ia64_mem_w32(c->bus, pst, 0xC0000001u);
        }
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadNetworkAddress")) {
        janus_ia64_mem_w32(c->bus, ia_arg(c, 0), 0xC0000001u);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSetAttributesEx")) { gia_adapter_ctx = ia_arg(c, 1); ia_ret(c, 0); return; }
    if (!strcmp(fn, "NdisMRegisterIoPortRange")) {
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), ia_arg(c, 2));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSynchronizeWithInterrupt")) {
        uint64_t sdesc = ia_arg(c, 1), sctx = ia_arg(c, 2);
        uint64_t a[1] = { sctx };
        uint64_t rv = ia_call_desc(c, sdesc, a, 1u);
        ia_ret(c, rv); return;
    }
    gia_miss_imps++;
    fprintf(stderr, "UNHANDLED IA64 IMPORT: %s\n", full);
    ia_ret(c, 0);
}

int main(void) {
    memcpy(gia_img_ram, ne2000_ia64_image_bytes, NE2000_IA64_IMAGE_SIZE);
    ne2kia_init(&g_ia_hw, 0x300);

    janus_ia64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_ia64_bus_map(&bus, NE2000_IA64_IMAGE_BASE, NE2000_IA64_IMAGE_SIZE, gia_img_ram, JANUS_MEM_RAM);
    janus_ia64_bus_map(&bus, GIA_HEAP_BASE, GIA_HEAP_SIZE, gia_heap_ram, JANUS_MEM_RAM);
    janus_ia64_bus_map(&bus, GIA_STACK_BASE, GIA_STACK_SIZE, gia_stack_ram, JANUS_MEM_RAM);

    janus_ia64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.on_import = ne2kia_on_import;
    cpu.r[1] = NE2000_IA64_GP_VA;
    cpu.r[12] = GIA_STACK_BASE + GIA_STACK_SIZE - 0x400ull;
    cpu.sof = 8u; cpu.sol = 0u;
    ia64_w(&cpu, 32, GIA_HEAP_BASE + 0x20ull);
    ia64_w(&cpu, 33, GIA_HEAP_BASE + 0x40ull);
    ne2000_ia64_call(&cpu, NE2000_IA64_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[8];

    uint64_t open_err = gia_alloc(8), sel_med = gia_alloc(8), med_arr = gia_alloc(16);
    janus_ia64_mem_w32(&bus, med_arr, 0u);
    uint64_t mb = GIA_HEAP_BASE + 0x400ull;
    for (uint32_t off = 0; off < 0x200u; off += 8u)
        janus_ia64_mem_w64(&bus, mb + off, JANUS_IA64_FDESC_BASE | (0x0000FFull << 4));

    uint32_t init_rc = 0xFFFFFFFFu;
    if (gia_init_desc) {
        uint64_t args[6] = { open_err, sel_med, med_arr, 1ull, mb, GIA_HEAP_BASE + 0x300ull };
        init_rc = (uint32_t)ia_call_desc(&cpu, gia_init_desc, args, 6u);
    }

    const char *sentinel = "JANUS-AOT-NE2000-IA64-ARM64!!";
    uint8_t frame[76]; memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6); memcpy(frame + 6, g_ia_hw.mac, 6);
    frame[12]=0x08; frame[13]=0x06; frame[15]=0x01; frame[16]=0x08; frame[18]=6; frame[19]=4; frame[21]=1;
    memcpy(frame + 22, g_ia_hw.mac, 6); memcpy(frame + 42, sentinel, strlen(sentinel));

    gia_frame_len = sizeof(frame);
    gia_frame_va = gia_alloc(128);
    for (uint32_t i = 0; i < gia_frame_len; ++i) janus_ia64_mem_w8(&bus, gia_frame_va + i, frame[i]);

    uint64_t mdl = gia_alloc(64);
    janus_ia64_mem_w16(&bus, mdl + 0x08ull, 48u);
    janus_ia64_mem_w16(&bus, mdl + 0x0Aull, 0x0005u);
    janus_ia64_mem_w64(&bus, mdl + 0x18ull, gia_frame_va);
    janus_ia64_mem_w64(&bus, mdl + 0x20ull, gia_frame_va);
    janus_ia64_mem_w32(&bus, mdl + 0x28ull, gia_frame_len);

    uint64_t pkt = gia_alloc(128);
    janus_ia64_mem_w32(&bus, pkt + 0x00ull, 1u);
    janus_ia64_mem_w32(&bus, pkt + 0x04ull, gia_frame_len);
    janus_ia64_mem_w64(&bus, pkt + 0x08ull, mdl);
    janus_ia64_mem_w64(&bus, pkt + 0x10ull, mdl);
    janus_ia64_mem_w8(&bus,  pkt + 0x28ull, 1u);

    uint32_t send_rc = 0xFFFFFFFFu;
    if (gia_send_desc && init_rc == 0) {
        uint64_t args[3] = { gia_adapter_ctx, pkt, 0ull };
        send_rc = (uint32_t)ia_call_desc(&cpu, gia_send_desc, args, 3u);
    }

    int sentinel_matched = 0, mac_matched = 0;
    if (g_ia_hw.tx_count > 0 && g_ia_hw.tx_len >= 42 + strlen(sentinel)) {
        mac_matched = (memcmp(g_ia_hw.tx_frame + 6, g_ia_hw.mac, 6) == 0);
        sentinel_matched = (memcmp(g_ia_hw.tx_frame + 42, sentinel, strlen(sentinel)) == 0);
    }
    printf("{\"driver\":\"ne2000_ia64\",\"src_arch\":\"ia64\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"init_rc\":%u,\"send_rc\":%u,\"blocks_executed\":%llu,"
           "\"import_calls\":%u,\"missing_imports\":%u,\"fault_count\":%u,\"trap_count\":%u,"
           "\"tx_count\":%u,\"tx_len\":%u,\"mac_matched\":%s,\"sentinel_matched\":%s,"
           "\"par_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}\n",
           de_rc, init_rc, send_rc, (unsigned long long)cpu.block_count,
           gia_imp_calls, gia_miss_imps, bus.fault_count, bus.trap_count,
           g_ia_hw.tx_count, g_ia_hw.tx_len,
           mac_matched ? "true" : "false", sentinel_matched ? "true" : "false",
           g_ia_hw.par[0], g_ia_hw.par[1], g_ia_hw.par[2], g_ia_hw.par[3], g_ia_hw.par[4], g_ia_hw.par[5]);
    return (de_rc == 0 && init_rc == 0 && g_ia_hw.tx_count >= 1 && mac_matched && sentinel_matched && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_ne2000_ia64_to_arm64(
    embedded_h_path: str | Path,
    mutate_break_port_out: bool = False,
) -> Dict[str, Any]:
    """Lift 64-bit Intel Itanium IA-64 ne2000.sys, compile to native ARM64, execute against DP8390 model."""
    drv = load_driver(embedded_h_path, name="ne2000_ia64")
    lift = lift_ia64_driver(drv, prefix="ne2000_ia64", strict=True)
    full_c = lift.c_source + "\n" + NE2000_IA64_HARNESS_C
    if mutate_break_port_out:
        mutated_c = full_c.replace("if (v & 0x04) { /* IA64 TXP */", "if (0 && (v & 0x04)) { /* MUTATED IA64 TXP */")
        assert mutated_c != full_c, "NE2000 IA-64 mutation control replacement did not match!"
        full_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_live_ne2kia_") as td:
        c_file = Path(td) / "live_ne2000_ia64.c"
        bin_file = Path(td) / "live_ne2000_ia64"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"NE2000 IA-64 live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        return data


NE2000_X64_HARNESS_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct ne2k_hw64 {
    uint16_t iobase;
    uint8_t  cr, pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6], mar[8];
    uint8_t  sram[65536];
    uint8_t  mac[6];
    uint32_t port_reads, port_writes, reset_count, rdma_reads, rdma_writes, tx_count, tx_len;
    uint8_t  tx_frame[2048];
} ne2k_hw64_t;

static void ne2k64_init(ne2k_hw64_t *hw, uint16_t iobase) {
    memset(hw, 0, sizeof(*hw));
    hw->iobase = iobase; hw->cr = 0x21; hw->isr = 0x80;
    hw->mac[0]=0x52; hw->mac[1]=0x54; hw->mac[2]=0x00; hw->mac[3]=0x12; hw->mac[4]=0x34; hw->mac[5]=0x56;
    for (int i = 0; i < 6; ++i) { hw->sram[i*2] = hw->mac[i]; hw->sram[i*2+1] = hw->mac[i]; }
    hw->sram[28]=0x57; hw->sram[29]=0x57; hw->sram[30]=0x57; hw->sram[31]=0x57;
}

static uint32_t ne2k64_port_in(janus_x64_bus_t *bus, uint16_t port, int width) {
    ne2k_hw64_t *hw = (ne2k_hw64_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 0x20) return 0xFFu;
    hw->port_reads++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return 0xFFu; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_reads++;
        uint32_t step = (width == 2 || (hw->dcr & 1)) ? 2u : 1u;
        uint8_t b0 = hw->sram[hw->rsar & 0xFFFFu], b1 = hw->sram[(hw->rsar + 1u) & 0xFFFFu];
        uint32_t val = (width == 2) ? ((uint32_t)b0 | ((uint32_t)b1 << 8)) : (uint32_t)b0;
        hw->rsar += (uint16_t)step;
        hw->rbcr = (hw->rbcr > (uint16_t)step) ? (uint16_t)(hw->rbcr - step) : 0;
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return val;
    }
    if (off == 0x00) return hw->cr;
    if (page == 0) {
        switch (off) {
            case 0x03: return hw->bnry; case 0x04: return 0x01; case 0x07: return hw->isr;
            case 0x08: return (uint8_t)(hw->rsar & 0xFF); case 0x09: return (uint8_t)(hw->rsar >> 8);
            case 0x0C: return 0x01; default: return 0;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) return hw->par[off - 1];
        if (off == 0x07) return hw->curr;
        if (off >= 0x08 && off <= 0x0F) return hw->mar[off - 8];
    } else if (page == 2) {
        switch (off) {
            case 0x01: return hw->pstart; case 0x02: return hw->pstop; case 0x0C: return hw->rcr;
            case 0x0D: return hw->tcr; case 0x0E: return hw->dcr; case 0x0F: return hw->imr; default: return 0;
        }
    }
    return 0;
}

static void ne2k64_port_out(janus_x64_bus_t *bus, uint16_t port, uint32_t val, int width) {
    ne2k_hw64_t *hw = (ne2k_hw64_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 0x20) return;
    hw->port_writes++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_writes++;
        if (width == 2) {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->sram[(hw->rsar + 1u) & 0xFFFFu] = (uint8_t)((val >> 8) & 0xFF);
            hw->rsar += 2; hw->rbcr = (hw->rbcr > 2) ? (uint16_t)(hw->rbcr - 2) : 0;
        } else {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->rsar += 1; hw->rbcr = (hw->rbcr > 0) ? (uint16_t)(hw->rbcr - 1) : 0;
        }
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return;
    }
    if (off == 0x00) {
        uint8_t v = (uint8_t)val; hw->cr = v;
        if (v & 0x01) hw->isr |= 0x80;
        if (v & 0x02) hw->isr &= ~0x80;
        if (v & 0x04) { /* TXP */
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8, len = hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = sizeof(hw->tx_frame);
            if (len > 0 && start_addr + len <= sizeof(hw->sram)) {
                memcpy(hw->tx_frame, &hw->sram[start_addr], len);
                hw->tx_len = len; hw->tx_count++;
            }
            hw->cr &= ~0x04; hw->isr |= 0x02;
        }
        return;
    }
    if (page == 0) {
        switch (off) {
            case 0x01: hw->pstart=(uint8_t)val; break; case 0x02: hw->pstop=(uint8_t)val; break;
            case 0x03: hw->bnry=(uint8_t)val; break;   case 0x04: hw->tpsr=(uint8_t)val; break;
            case 0x05: hw->tbcr=(uint16_t)((hw->tbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x06: hw->tbcr=(uint16_t)((hw->tbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x07: hw->isr&=(uint8_t)~val; break;
            case 0x08: hw->rsar=(uint16_t)((hw->rsar&0xFF00u)|(val&0xFFu)); break;
            case 0x09: hw->rsar=(uint16_t)((hw->rsar&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0A: hw->rbcr=(uint16_t)((hw->rbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x0B: hw->rbcr=(uint16_t)((hw->rbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0C: hw->rcr=(uint8_t)val; break; case 0x0D: hw->tcr=(uint8_t)val; break;
            case 0x0E: hw->dcr=(uint8_t)val; break; case 0x0F: hw->imr=(uint8_t)val; break;
            default: break;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) hw->par[off - 1] = (uint8_t)val;
        else if (off == 0x07) hw->curr = (uint8_t)val;
        else if (off >= 0x08 && off <= 0x0F) hw->mar[off - 8] = (uint8_t)val;
    }
}

#define G64_HEAP_BASE  0x0000000000200000ull
#define G64_HEAP_SIZE  0x00080000u
#define G64_STACK_BASE 0x0000000000300000ull
#define G64_STACK_SIZE 0x00010000u
static uint8_t g64_img_ram[NE2000_X64_IMAGE_SIZE];
static uint8_t g64_heap_ram[G64_HEAP_SIZE];
static uint8_t g64_stack_ram[G64_STACK_SIZE];
static uint8_t g64_kuser_ram[0x1000];
static uint32_t g64_heap_cur = 0x1000u;
static uint64_t g64_init_fn = 0, g64_send_fn = 0, g64_adapter_ctx = 0, g64_frame_va = 0;
static uint32_t g64_frame_len = 0, g64_imp_calls = 0, g64_miss_imps = 0;

static uint64_t g64_alloc(uint32_t sz) {
    sz = (sz + 15u) & ~15u;
    if (g64_heap_cur + sz > G64_HEAP_SIZE) return 0;
    uint64_t va = G64_HEAP_BASE + g64_heap_cur;
    memset(g64_heap_ram + g64_heap_cur, 0, sz);
    g64_heap_cur += sz;
    return va;
}
static void x64_ret(janus_x64_cpu_t *c, uint64_t rv) { c->r[X64_RAX] = rv; c->rip = x64_pop64(c); }
static uint64_t x64_arg(janus_x64_cpu_t *c, uint32_t i) {
    if (i==0) return c->r[X64_RCX]; if (i==1) return c->r[X64_RDX];
    if (i==2) return c->r[X64_R8];  if (i==3) return c->r[X64_R9];
    return janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x28ull + (uint64_t)(i - 4u) * 8ull);
}
static int wstr64_eq(janus_x64_bus_t *bus, uint64_t ustr_va, const char *ascii) {
    uint16_t len = janus_x64_mem_r16(bus, ustr_va);
    uint64_t buf = janus_x64_mem_r64(bus, ustr_va + 8ull);
    size_t alen = strlen(ascii);
    if (len != alen * 2) return 0;
    for (size_t i = 0; i < alen; ++i) {
        char a = ascii[i], b = (char)(janus_x64_mem_r16(bus, buf + i * 2ull) & 0xFF);
        if (a>='A'&&a<='Z') a+=32; if (b>='A'&&b<='Z') b+=32;
        if (a != b) return 0;
    }
    return 1;
}

static void ne2k64_on_import(janus_x64_cpu_t *c, uint32_t idx) {
    if (idx == 0x0000FFu) { x64_ret(c, 0); return; }
    g64_imp_calls++;
    const char *full = (idx < NE2000_X64_IMPORT_COUNT) ? ne2000_x64_import_names[idx] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (!strcmp(fn, "KeStallExecutionProcessor") || !strcmp(fn, "NdisFreeMemory") ||
        !strcmp(fn, "NdisCloseConfiguration") || !strcmp(fn, "NdisMDeregisterIoPortRange") ||
        !strcmp(fn, "NdisMRegisterInterrupt") || !strcmp(fn, "NdisMDeregisterInterrupt") ||
        !strcmp(fn, "NdisMRegisterAdapterShutdownHandler") || !strcmp(fn, "NdisMDeregisterAdapterShutdownHandler") ||
        !strcmp(fn, "NdisWriteErrorLogEntry") || !strcmp(fn, "NdisReadPcmciaAttributeMemory")) {
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisSystemProcessorCount")) { x64_ret(c, 1); return; }
    if (!strcmp(fn, "MmMapLockedPages")) { x64_ret(c, g64_frame_va); return; }
    if (!strcmp(fn, "NdisInitializeWrapper")) {
        janus_x64_mem_w64(c->bus, x64_arg(c, 0), G64_HEAP_BASE + 0x100ull);
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMRegisterMiniport")) {
        uint64_t ch = x64_arg(c, 1);
        g64_init_fn = janus_x64_mem_r64(c->bus, ch + 0x30ull);
        g64_send_fn = janus_x64_mem_r64(c->bus, ch + 0x58ull);
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisAllocateMemoryWithTag")) {
        uint64_t va = g64_alloc((uint32_t)x64_arg(c, 1));
        janus_x64_mem_w64(c->bus, x64_arg(c, 0), va);
        x64_ret(c, va ? 0ull : 0xC000009Aull); return;
    }
    if (!strcmp(fn, "NdisOpenConfiguration")) {
        janus_x64_mem_w32(c->bus, x64_arg(c, 0), 0u);
        janus_x64_mem_w64(c->bus, x64_arg(c, 1), G64_HEAP_BASE + 0x200ull);
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadConfiguration")) {
        uint64_t pst = x64_arg(c, 0), ppar = x64_arg(c, 1), kw = x64_arg(c, 3);
        uint64_t pv = g64_alloc(32);
        uint32_t found = 0, val = 0;
        if (wstr64_eq(c->bus, kw, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (wstr64_eq(c->bus, kw, "InterruptNumber")) { found = 1; val = 10u; }
        else if (wstr64_eq(c->bus, kw, "BusType")) { found = 1; val = 1u; }
        else if (wstr64_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            janus_x64_mem_w32(c->bus, pv + 0ull, 0u);
            janus_x64_mem_w32(c->bus, pv + 8ull, val);
            janus_x64_mem_w64(c->bus, ppar, pv);
            janus_x64_mem_w32(c->bus, pst, 0u);
        } else {
            janus_x64_mem_w32(c->bus, pst, 0xC0000001u);
        }
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadNetworkAddress")) {
        janus_x64_mem_w32(c->bus, x64_arg(c, 0), 0xC0000001u);
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSetAttributesEx")) { g64_adapter_ctx = x64_arg(c, 1); x64_ret(c, 0); return; }
    if (!strcmp(fn, "NdisMRegisterIoPortRange")) {
        janus_x64_mem_w64(c->bus, x64_arg(c, 0), x64_arg(c, 2));
        x64_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSynchronizeWithInterrupt")) {
        uint64_t sfn = x64_arg(c, 1), sctx = x64_arg(c, 2);
        janus_x64_cpu_t sub = *c;
        sub.r[X64_RSP] = (c->r[X64_RSP] - 0x100ull) & ~0xFull;
        sub.r[X64_RSP] -= 0x20ull;
        sub.r[X64_RCX] = sctx;
        ne2000_x64_call(&sub, sfn);
        c->block_count = sub.block_count;
        x64_ret(c, sub.r[X64_RAX]); return;
    }
    g64_miss_imps++;
    fprintf(stderr, "UNHANDLED X64 IMPORT: %s\n", full);
    x64_ret(c, 0);
}

int main(void) {
    memcpy(g64_img_ram, ne2000_x64_image_bytes, NE2000_X64_IMAGE_SIZE);
    memset(g64_kuser_ram, 0, sizeof(g64_kuser_ram));
    ne2k_hw64_t hw; ne2k64_init(&hw, 0x300);

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.port_in = ne2k64_port_in; bus.port_out = ne2k64_port_out; bus.user_ctx = &hw;
    janus_x64_bus_map(&bus, NE2000_X64_IMAGE_BASE, NE2000_X64_IMAGE_SIZE, g64_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, G64_HEAP_BASE, G64_HEAP_SIZE, g64_heap_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, G64_STACK_BASE, G64_STACK_SIZE, g64_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0xFFFFF78000000000ull, sizeof(g64_kuser_ram), g64_kuser_ram, JANUS_MEM_RAM);
    janus_x64_mem_w64(&bus, 0xFFFFF78000000320ull, 0x000013572468ACE0ull);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.on_import = ne2k64_on_import;
    cpu.r[X64_RSP] = G64_STACK_BASE + G64_STACK_SIZE - 0x400ull;
    cpu.r[X64_RCX] = G64_HEAP_BASE + 0x20ull;
    cpu.r[X64_RDX] = G64_HEAP_BASE + 0x40ull;
    ne2000_x64_call(&cpu, NE2000_X64_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[X64_RAX];

    uint64_t open_err = g64_alloc(8), sel_med = g64_alloc(8), med_arr = g64_alloc(16);
    janus_x64_mem_w32(&bus, med_arr, 0u);
    uint64_t mb = G64_HEAP_BASE + 0x400ull;
    for (uint32_t off = 0; off < 0x200u; off += 8u)
        janus_x64_mem_w64(&bus, mb + off, JANUS_X64_IMPORT_BASE | 0x0000FFull);

    uint32_t init_rc = 0xFFFFFFFFu;
    if (g64_init_fn) {
        cpu.r[X64_RSP] = G64_STACK_BASE + G64_STACK_SIZE - 0x400ull - 0x40ull;
        cpu.r[X64_RCX] = open_err; cpu.r[X64_RDX] = sel_med; cpu.r[X64_R8] = med_arr; cpu.r[X64_R9] = 1ull;
        janus_x64_mem_w64(&bus, cpu.r[X64_RSP] + 0x20ull, mb);
        janus_x64_mem_w64(&bus, cpu.r[X64_RSP] + 0x28ull, G64_HEAP_BASE + 0x300ull);
        ne2000_x64_call(&cpu, g64_init_fn);
        init_rc = (uint32_t)cpu.r[X64_RAX];
    }

    const char *sentinel = "JANUS-AOT-NE2000-X64-TO-ARM64!";
    uint8_t frame[76]; memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6); memcpy(frame + 6, hw.mac, 6);
    frame[12]=0x08; frame[13]=0x06; frame[15]=0x01; frame[16]=0x08; frame[18]=6; frame[19]=4; frame[21]=1;
    memcpy(frame + 22, hw.mac, 6); memcpy(frame + 42, sentinel, strlen(sentinel));

    g64_frame_len = sizeof(frame);
    g64_frame_va = g64_alloc(128);
    for (uint32_t i = 0; i < g64_frame_len; ++i) janus_x64_mem_w8(&bus, g64_frame_va + i, frame[i]);

    /* 64-bit MDL (NDIS_BUFFER): +0x00 Next=0, +0x08 Size=48, +0x0A MdlFlags=5, +0x18 MappedSystemVa, +0x28 ByteCount */
    uint64_t mdl = g64_alloc(64);
    janus_x64_mem_w16(&bus, mdl + 0x08ull, 48u);
    janus_x64_mem_w16(&bus, mdl + 0x0Aull, 0x0005u);
    janus_x64_mem_w64(&bus, mdl + 0x18ull, g64_frame_va);
    janus_x64_mem_w64(&bus, mdl + 0x20ull, g64_frame_va);
    janus_x64_mem_w32(&bus, mdl + 0x28ull, g64_frame_len);

    /* 64-bit NDIS_PACKET: +0x00 PhysicalCount=1, +0x04 TotalLength, +0x08 Head, +0x10 Tail, +0x28 ValidCounts=1 */
    uint64_t pkt = g64_alloc(128);
    janus_x64_mem_w32(&bus, pkt + 0x00ull, 1u);
    janus_x64_mem_w32(&bus, pkt + 0x04ull, g64_frame_len);
    janus_x64_mem_w64(&bus, pkt + 0x08ull, mdl);
    janus_x64_mem_w64(&bus, pkt + 0x10ull, mdl);
    janus_x64_mem_w8(&bus,  pkt + 0x28ull, 1u);

    uint32_t send_rc = 0xFFFFFFFFu;
    if (g64_send_fn && init_rc == 0) {
        cpu.r[X64_RSP] = G64_STACK_BASE + G64_STACK_SIZE - 0x400ull - 0x20ull;
        cpu.r[X64_RCX] = g64_adapter_ctx; cpu.r[X64_RDX] = pkt; cpu.r[X64_R8] = 0ull;
        ne2000_x64_call(&cpu, g64_send_fn);
        send_rc = (uint32_t)cpu.r[X64_RAX];
    }

    int sentinel_matched = 0, mac_matched = 0;
    if (hw.tx_count > 0 && hw.tx_len >= 42 + strlen(sentinel)) {
        mac_matched = (memcmp(hw.tx_frame + 6, hw.mac, 6) == 0);
        sentinel_matched = (memcmp(hw.tx_frame + 42, sentinel, strlen(sentinel)) == 0);
    }
    printf("{\"driver\":\"ne2000_x64\",\"src_arch\":\"x86_64\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"init_rc\":%u,\"send_rc\":%u,\"blocks_executed\":%llu,"
           "\"import_calls\":%u,\"missing_imports\":%u,\"fault_count\":%u,\"trap_count\":%u,"
           "\"tx_count\":%u,\"tx_len\":%u,\"mac_matched\":%s,\"sentinel_matched\":%s,"
           "\"par_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}\n",
           de_rc, init_rc, send_rc, (unsigned long long)cpu.block_count,
           g64_imp_calls, g64_miss_imps, bus.fault_count, bus.trap_count,
           hw.tx_count, hw.tx_len,
           mac_matched ? "true" : "false", sentinel_matched ? "true" : "false",
           hw.par[0], hw.par[1], hw.par[2], hw.par[3], hw.par[4], hw.par[5]);
    return (de_rc == 0 && init_rc == 0 && hw.tx_count >= 1 && mac_matched && sentinel_matched && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_ne2000_x64_to_arm64(
    embedded_h_path: str | Path,
    mutate_break_port_out: bool = False,
) -> Dict[str, Any]:
    """Lift 64-bit PE32+ x86_64 ne2000.sys, compile to native ARM64, execute against DP8390 model."""
    drv = load_driver(embedded_h_path, name="ne2000_x64")
    lift = lift_x64_driver(drv, prefix="ne2000_x64", strict=True)
    full_c = lift.c_source + "\n" + NE2000_X64_HARNESS_C
    if mutate_break_port_out:
        mutated_c = full_c.replace("if (v & 0x04) { /* TXP */", "if (0 && (v & 0x04)) { /* MUTATED TXP */")
        assert mutated_c != full_c, "NE2000 x64 mutation control replacement did not match!"
        full_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_live_ne2k64_") as td:
        c_file = Path(td) / "live_ne2000_x64.c"
        bin_file = Path(td) / "live_ne2000_x64"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"NE2000 x64 live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        return data


NE2000_IA64_HARNESS_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct ne2k_hwia {
    uint16_t iobase;
    uint8_t  cr, pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6], mar[8];
    uint8_t  sram[65536];
    uint8_t  mac[6];
    uint32_t port_reads, port_writes, reset_count, rdma_reads, rdma_writes, tx_count, tx_len;
    uint8_t  tx_frame[2048];
} ne2k_hwia_t;

static ne2k_hwia_t g_ia_hw;

static void ne2kia_init(ne2k_hwia_t *hw, uint16_t iobase) {
    memset(hw, 0, sizeof(*hw));
    hw->iobase = iobase; hw->cr = 0x21; hw->isr = 0x80;
    hw->mac[0]=0x52; hw->mac[1]=0x54; hw->mac[2]=0x00; hw->mac[3]=0x12; hw->mac[4]=0x34; hw->mac[5]=0x56;
    for (int i = 0; i < 6; ++i) { hw->sram[i*2] = hw->mac[i]; hw->sram[i*2+1] = hw->mac[i]; }
    hw->sram[28]=0x57; hw->sram[29]=0x57; hw->sram[30]=0x57; hw->sram[31]=0x57;
}

static uint32_t ne2kia_port_in(ne2k_hwia_t *hw, uint16_t port, int width) {
    if (port < hw->iobase || port >= hw->iobase + 0x20) return 0xFFu;
    hw->port_reads++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return 0xFFu; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_reads++;
        uint32_t step = (width == 2 || (hw->dcr & 1)) ? 2u : 1u;
        uint8_t b0 = hw->sram[hw->rsar & 0xFFFFu], b1 = hw->sram[(hw->rsar + 1u) & 0xFFFFu];
        uint32_t val = (width == 2) ? ((uint32_t)b0 | ((uint32_t)b1 << 8)) : (uint32_t)b0;
        hw->rsar += (uint16_t)step;
        hw->rbcr = (hw->rbcr > (uint16_t)step) ? (uint16_t)(hw->rbcr - step) : 0;
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return val;
    }
    if (off == 0x00) return hw->cr;
    if (page == 0) {
        switch (off) {
            case 0x03: return hw->bnry; case 0x04: return 0x01; case 0x07: return hw->isr;
            case 0x08: return (uint8_t)(hw->rsar & 0xFF); case 0x09: return (uint8_t)(hw->rsar >> 8);
            case 0x0C: return 0x01; default: return 0;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) return hw->par[off - 1];
        if (off == 0x07) return hw->curr;
        if (off >= 0x08 && off <= 0x0F) return hw->mar[off - 8];
    } else if (page == 2) {
        switch (off) {
            case 0x01: return hw->pstart; case 0x02: return hw->pstop; case 0x0C: return hw->rcr;
            case 0x0D: return hw->tcr; case 0x0E: return hw->dcr; case 0x0F: return hw->imr; default: return 0;
        }
    }
    return 0;
}

static void ne2kia_port_out(ne2k_hwia_t *hw, uint16_t port, uint32_t val, int width) {
    if (port < hw->iobase || port >= hw->iobase + 0x20) return;
    hw->port_writes++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1F) { hw->reset_count++; hw->isr |= 0x80; return; }
    if (off >= 0x10 && off < 0x18) {
        hw->rdma_writes++;
        if (width == 2) {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->sram[(hw->rsar + 1u) & 0xFFFFu] = (uint8_t)((val >> 8) & 0xFF);
            hw->rsar += 2; hw->rbcr = (hw->rbcr > 2) ? (uint16_t)(hw->rbcr - 2) : 0;
        } else {
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFF);
            hw->rsar += 1; hw->rbcr = (hw->rbcr > 0) ? (uint16_t)(hw->rbcr - 1) : 0;
        }
        if (hw->rbcr == 0) hw->isr |= 0x40;
        return;
    }
    if (off == 0x00) {
        uint8_t v = (uint8_t)val; hw->cr = v;
        if (v & 0x01) hw->isr |= 0x80;
        if (v & 0x02) hw->isr &= ~0x80;
        if (v & 0x04) { /* IA64 TXP */
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8, len = hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = sizeof(hw->tx_frame);
            if (len > 0 && start_addr + len <= sizeof(hw->sram)) {
                memcpy(hw->tx_frame, &hw->sram[start_addr], len);
                hw->tx_len = len; hw->tx_count++;
            }
            hw->cr &= ~0x04; hw->isr |= 0x02;
        }
        return;
    }
    if (page == 0) {
        switch (off) {
            case 0x01: hw->pstart=(uint8_t)val; break; case 0x02: hw->pstop=(uint8_t)val; break;
            case 0x03: hw->bnry=(uint8_t)val; break;   case 0x04: hw->tpsr=(uint8_t)val; break;
            case 0x05: hw->tbcr=(uint16_t)((hw->tbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x06: hw->tbcr=(uint16_t)((hw->tbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x07: hw->isr&=(uint8_t)~val; break;
            case 0x08: hw->rsar=(uint16_t)((hw->rsar&0xFF00u)|(val&0xFFu)); break;
            case 0x09: hw->rsar=(uint16_t)((hw->rsar&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0A: hw->rbcr=(uint16_t)((hw->rbcr&0xFF00u)|(val&0xFFu)); break;
            case 0x0B: hw->rbcr=(uint16_t)((hw->rbcr&0x00FFu)|((val&0xFFu)<<8)); break;
            case 0x0C: hw->rcr=(uint8_t)val; break; case 0x0D: hw->tcr=(uint8_t)val; break;
            case 0x0E: hw->dcr=(uint8_t)val; break; case 0x0F: hw->imr=(uint8_t)val; break;
            default: break;
        }
    } else if (page == 1) {
        if (off >= 0x01 && off <= 0x06) hw->par[off - 1] = (uint8_t)val;
        else if (off == 0x07) hw->curr = (uint8_t)val;
        else if (off >= 0x08 && off <= 0x0F) hw->mar[off - 8] = (uint8_t)val;
    }
}

#define GIA_HEAP_BASE  0x0000000000400000ull
#define GIA_HEAP_SIZE  0x00080000u
#define GIA_STACK_BASE 0x0000000000500000ull
#define GIA_STACK_SIZE 0x00010000u
static uint8_t gia_img_ram[NE2000_IA64_IMAGE_SIZE];
static uint8_t gia_heap_ram[GIA_HEAP_SIZE];
static uint8_t gia_stack_ram[GIA_STACK_SIZE];
static uint32_t gia_heap_cur = 0x1000u;
static uint64_t gia_init_desc = 0, gia_send_desc = 0, gia_adapter_ctx = 0, gia_frame_va = 0;
static uint32_t gia_frame_len = 0, gia_imp_calls = 0, gia_miss_imps = 0;

static uint64_t gia_alloc(uint32_t sz) {
    sz = (sz + 15u) & ~15u;
    if (gia_heap_cur + sz > GIA_HEAP_SIZE) return 0;
    uint64_t va = GIA_HEAP_BASE + gia_heap_cur;
    memset(gia_heap_ram + gia_heap_cur, 0, sz);
    gia_heap_cur += sz;
    return va;
}
static void ia_ret(janus_ia64_cpu_t *c, uint64_t rv) {
    c->r[8] = rv;
    ia64_ret_pop(c, 0);
}
static uint64_t ia_arg(janus_ia64_cpu_t *c, uint32_t i) {
    if (i < 8u) return ia64_r(c, 32 + (int)i);
    return janus_ia64_mem_r64(c->bus, c->r[12] + 16ull + (uint64_t)(i - 8u) * 8ull);
}
static int wstria_eq(janus_ia64_bus_t *bus, uint64_t ustr_va, const char *ascii) {
    uint16_t len = janus_ia64_mem_r16(bus, ustr_va);
    uint64_t buf = janus_ia64_mem_r64(bus, ustr_va + 8ull);
    size_t alen = strlen(ascii);
    if (len != alen * 2) return 0;
    for (size_t i = 0; i < alen; ++i) {
        char a = ascii[i], b = (char)(janus_ia64_mem_r16(bus, buf + i * 2ull) & 0xFF);
        if (a>='A'&&a<='Z') a+=32; if (b>='A'&&b<='Z') b+=32;
        if (a != b) return 0;
    }
    return 1;
}
static uint64_t ia_call_desc(janus_ia64_cpu_t *parent, uint64_t desc_va, const uint64_t *args, uint32_t nargs) {
    uint64_t code_va = janus_ia64_mem_r64(parent->bus, desc_va);
    uint64_t gp_va   = janus_ia64_mem_r64(parent->bus, desc_va + 8ull);
    janus_ia64_cpu_t sub;
    memset(&sub, 0, sizeof(sub));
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

static void ne2kia_on_import(janus_ia64_cpu_t *c, uint32_t idx) {
    if (idx == 0x0000FFu) { ia_ret(c, 0); return; }
    gia_imp_calls++;
    const char *full = (idx < NE2000_IA64_IMPORT_COUNT) ? ne2000_ia64_import_names[idx] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (!strcmp(fn, "RtlZeroMemory")) {
        uint64_t dst = ia_arg(c, 0), len = ia_arg(c, 1);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, 0u);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "RtlCopyMemory")) {
        uint64_t dst = ia_arg(c, 0), src = ia_arg(c, 1), len = ia_arg(c, 2);
        for (uint64_t i = 0; i < len; ++i) janus_ia64_mem_w8(c->bus, dst + i, janus_ia64_mem_r8(c->bus, src + i));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "READ_PORT_UCHAR"))  { ia_ret(c, ne2kia_port_in(&g_ia_hw, (uint16_t)ia_arg(c, 0), 1)); return; }
    if (!strcmp(fn, "READ_PORT_USHORT")) { ia_ret(c, ne2kia_port_in(&g_ia_hw, (uint16_t)ia_arg(c, 0), 2)); return; }
    if (!strcmp(fn, "WRITE_PORT_UCHAR"))  { ne2kia_port_out(&g_ia_hw, (uint16_t)ia_arg(c, 0), (uint32_t)ia_arg(c, 1), 1); ia_ret(c, 0); return; }
    if (!strcmp(fn, "WRITE_PORT_USHORT")) { ne2kia_port_out(&g_ia_hw, (uint16_t)ia_arg(c, 0), (uint32_t)ia_arg(c, 1), 2); ia_ret(c, 0); return; }
    if (!strcmp(fn, "READ_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ia_arg(c, 0); uint64_t buf = ia_arg(c, 1); uint32_t cnt = (uint32_t)ia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) janus_ia64_mem_w8(c->bus, buf + i, (uint8_t)ne2kia_port_in(&g_ia_hw, p, 1));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "WRITE_PORT_BUFFER_UCHAR")) {
        uint16_t p = (uint16_t)ia_arg(c, 0); uint64_t buf = ia_arg(c, 1); uint32_t cnt = (uint32_t)ia_arg(c, 2);
        for (uint32_t i = 0; i < cnt; ++i) ne2kia_port_out(&g_ia_hw, p, janus_ia64_mem_r8(c->bus, buf + i), 1);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "KeStallExecutionProcessor") || !strcmp(fn, "NdisFreeMemory") ||
        !strcmp(fn, "NdisCloseConfiguration") || !strcmp(fn, "NdisMDeregisterIoPortRange") ||
        !strcmp(fn, "NdisMRegisterInterrupt") || !strcmp(fn, "NdisMDeregisterInterrupt") ||
        !strcmp(fn, "NdisMRegisterAdapterShutdownHandler") || !strcmp(fn, "NdisMDeregisterAdapterShutdownHandler") ||
        !strcmp(fn, "NdisWriteErrorLogEntry") || !strcmp(fn, "NdisReadPcmciaAttributeMemory")) {
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisSystemProcessorCount")) { ia_ret(c, 1); return; }
    if (!strcmp(fn, "MmMapLockedPages")) { ia_ret(c, gia_frame_va); return; }
    if (!strcmp(fn, "NdisInitializeWrapper")) {
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), GIA_HEAP_BASE + 0x100ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMRegisterMiniport")) {
        uint64_t ch = ia_arg(c, 1);
        gia_init_desc = janus_ia64_mem_r64(c->bus, ch + 0x30ull);
        gia_send_desc = janus_ia64_mem_r64(c->bus, ch + 0x58ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisAllocateMemoryWithTag")) {
        uint64_t va = gia_alloc((uint32_t)ia_arg(c, 1));
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), va);
        ia_ret(c, va ? 0ull : 0xC000009Aull); return;
    }
    if (!strcmp(fn, "NdisOpenConfiguration")) {
        janus_ia64_mem_w32(c->bus, ia_arg(c, 0), 0u);
        janus_ia64_mem_w64(c->bus, ia_arg(c, 1), GIA_HEAP_BASE + 0x200ull);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadConfiguration")) {
        uint64_t pst = ia_arg(c, 0), ppar = ia_arg(c, 1), kw = ia_arg(c, 3);
        uint64_t pv = gia_alloc(32);
        uint32_t found = 0, val = 0;
        if (wstria_eq(c->bus, kw, "IoBaseAddress")) { found = 1; val = 0x300u; }
        else if (wstria_eq(c->bus, kw, "InterruptNumber")) { found = 1; val = 10u; }
        else if (wstria_eq(c->bus, kw, "BusType")) { found = 1; val = 1u; }
        else if (wstria_eq(c->bus, kw, "CardType")) { found = 1; val = 0u; }
        if (found) {
            janus_ia64_mem_w32(c->bus, pv + 0ull, 0u);
            janus_ia64_mem_w32(c->bus, pv + 8ull, val);
            janus_ia64_mem_w64(c->bus, ppar, pv);
            janus_ia64_mem_w32(c->bus, pst, 0u);
        } else {
            janus_ia64_mem_w32(c->bus, pst, 0xC0000001u);
        }
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisReadNetworkAddress")) {
        janus_ia64_mem_w32(c->bus, ia_arg(c, 0), 0xC0000001u);
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSetAttributesEx")) { gia_adapter_ctx = ia_arg(c, 1); ia_ret(c, 0); return; }
    if (!strcmp(fn, "NdisMRegisterIoPortRange")) {
        janus_ia64_mem_w64(c->bus, ia_arg(c, 0), ia_arg(c, 2));
        ia_ret(c, 0); return;
    }
    if (!strcmp(fn, "NdisMSynchronizeWithInterrupt")) {
        uint64_t sdesc = ia_arg(c, 1), sctx = ia_arg(c, 2);
        uint64_t a[1] = { sctx };
        uint64_t rv = ia_call_desc(c, sdesc, a, 1u);
        ia_ret(c, rv); return;
    }
    gia_miss_imps++;
    fprintf(stderr, "UNHANDLED IA64 IMPORT: %s\n", full);
    ia_ret(c, 0);
}

int main(void) {
    memcpy(gia_img_ram, ne2000_ia64_image_bytes, NE2000_IA64_IMAGE_SIZE);
    ne2kia_init(&g_ia_hw, 0x300);

    janus_ia64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_ia64_bus_map(&bus, NE2000_IA64_IMAGE_BASE, NE2000_IA64_IMAGE_SIZE, gia_img_ram, JANUS_MEM_RAM);
    janus_ia64_bus_map(&bus, GIA_HEAP_BASE, GIA_HEAP_SIZE, gia_heap_ram, JANUS_MEM_RAM);
    janus_ia64_bus_map(&bus, GIA_STACK_BASE, GIA_STACK_SIZE, gia_stack_ram, JANUS_MEM_RAM);

    janus_ia64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.on_import = ne2kia_on_import;
    cpu.r[1] = NE2000_IA64_GP_VA;
    cpu.r[12] = GIA_STACK_BASE + GIA_STACK_SIZE - 0x400ull;
    cpu.sof = 8u; cpu.sol = 0u;
    ia64_w(&cpu, 32, GIA_HEAP_BASE + 0x20ull);
    ia64_w(&cpu, 33, GIA_HEAP_BASE + 0x40ull);
    ne2000_ia64_call(&cpu, NE2000_IA64_ENTRY_VA);
    uint32_t de_rc = (uint32_t)cpu.r[8];

    uint64_t open_err = gia_alloc(8), sel_med = gia_alloc(8), med_arr = gia_alloc(16);
    janus_ia64_mem_w32(&bus, med_arr, 0u);
    uint64_t mb = GIA_HEAP_BASE + 0x400ull;
    for (uint32_t off = 0; off < 0x200u; off += 8u)
        janus_ia64_mem_w64(&bus, mb + off, JANUS_IA64_FDESC_BASE | (0x0000FFull << 4));

    uint32_t init_rc = 0xFFFFFFFFu;
    if (gia_init_desc) {
        uint64_t args[6] = { open_err, sel_med, med_arr, 1ull, mb, GIA_HEAP_BASE + 0x300ull };
        init_rc = (uint32_t)ia_call_desc(&cpu, gia_init_desc, args, 6u);
    }

    const char *sentinel = "JANUS-AOT-NE2000-IA64-ARM64!!";
    uint8_t frame[76]; memset(frame, 0, sizeof(frame));
    memset(frame, 0xFF, 6); memcpy(frame + 6, g_ia_hw.mac, 6);
    frame[12]=0x08; frame[13]=0x06; frame[15]=0x01; frame[16]=0x08; frame[18]=6; frame[19]=4; frame[21]=1;
    memcpy(frame + 22, g_ia_hw.mac, 6); memcpy(frame + 42, sentinel, strlen(sentinel));

    gia_frame_len = sizeof(frame);
    gia_frame_va = gia_alloc(128);
    for (uint32_t i = 0; i < gia_frame_len; ++i) janus_ia64_mem_w8(&bus, gia_frame_va + i, frame[i]);

    uint64_t mdl = gia_alloc(64);
    janus_ia64_mem_w16(&bus, mdl + 0x08ull, 48u);
    janus_ia64_mem_w16(&bus, mdl + 0x0Aull, 0x0005u);
    janus_ia64_mem_w64(&bus, mdl + 0x18ull, gia_frame_va);
    janus_ia64_mem_w64(&bus, mdl + 0x20ull, gia_frame_va);
    janus_ia64_mem_w32(&bus, mdl + 0x28ull, gia_frame_len);

    uint64_t pkt = gia_alloc(128);
    janus_ia64_mem_w32(&bus, pkt + 0x00ull, 1u);
    janus_ia64_mem_w32(&bus, pkt + 0x04ull, gia_frame_len);
    janus_ia64_mem_w64(&bus, pkt + 0x08ull, mdl);
    janus_ia64_mem_w64(&bus, pkt + 0x10ull, mdl);
    janus_ia64_mem_w8(&bus,  pkt + 0x28ull, 1u);

    uint32_t send_rc = 0xFFFFFFFFu;
    if (gia_send_desc && init_rc == 0) {
        uint64_t args[3] = { gia_adapter_ctx, pkt, 0ull };
        send_rc = (uint32_t)ia_call_desc(&cpu, gia_send_desc, args, 3u);
    }

    int sentinel_matched = 0, mac_matched = 0;
    if (g_ia_hw.tx_count > 0 && g_ia_hw.tx_len >= 42 + strlen(sentinel)) {
        mac_matched = (memcmp(g_ia_hw.tx_frame + 6, g_ia_hw.mac, 6) == 0);
        sentinel_matched = (memcmp(g_ia_hw.tx_frame + 42, sentinel, strlen(sentinel)) == 0);
    }
    printf("{\"driver\":\"ne2000_ia64\",\"src_arch\":\"ia64\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"init_rc\":%u,\"send_rc\":%u,\"blocks_executed\":%llu,"
           "\"import_calls\":%u,\"missing_imports\":%u,\"fault_count\":%u,\"trap_count\":%u,"
           "\"tx_count\":%u,\"tx_len\":%u,\"mac_matched\":%s,\"sentinel_matched\":%s,"
           "\"par_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}\n",
           de_rc, init_rc, send_rc, (unsigned long long)cpu.block_count,
           gia_imp_calls, gia_miss_imps, bus.fault_count, bus.trap_count,
           g_ia_hw.tx_count, g_ia_hw.tx_len,
           mac_matched ? "true" : "false", sentinel_matched ? "true" : "false",
           g_ia_hw.par[0], g_ia_hw.par[1], g_ia_hw.par[2], g_ia_hw.par[3], g_ia_hw.par[4], g_ia_hw.par[5]);
    return (de_rc == 0 && init_rc == 0 && g_ia_hw.tx_count >= 1 && mac_matched && sentinel_matched && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_ne2000_ia64_to_arm64(
    embedded_h_path: str | Path,
    mutate_break_port_out: bool = False,
) -> Dict[str, Any]:
    """Lift 64-bit Intel Itanium IA-64 ne2000.sys, compile to native ARM64, execute against DP8390 model."""
    drv = load_driver(embedded_h_path, name="ne2000_ia64")
    lift = lift_ia64_driver(drv, prefix="ne2000_ia64", strict=True)
    full_c = lift.c_source + "\n" + NE2000_IA64_HARNESS_C
    if mutate_break_port_out:
        mutated_c = full_c.replace("if (v & 0x04) { /* IA64 TXP */", "if (0 && (v & 0x04)) { /* MUTATED IA64 TXP */")
        assert mutated_c != full_c, "NE2000 IA-64 mutation control replacement did not match!"
        full_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_live_ne2kia_") as td:
        c_file = Path(td) / "live_ne2000_ia64.c"
        bin_file = Path(td) / "live_ne2000_ia64"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"NE2000 IA-64 live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        return data
