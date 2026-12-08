"""Live native ARM64 execution harness for x86-32, MIPS R4000, AND DEC Alpha AXP aha154x.sys!

Lifts THREE real historical Windows NT Adaptec AHA-154x SCSI miniport drivers:
  1. 1995 Windows NT 3.51 Intel x86-32    `aha154x.sys` (9,456 bytes, Machine 0x014C)
  2. 1996 Windows NT 4.0  MIPS R4000      `aha154x.sys` (16,112 bytes, Machine 0x0166)
  3. 1996 Windows NT 4.0  DEC Alpha AXP   `aha154x.sys` (16,752 bytes, Machine 0x0184)

Compiles ALL THREE lifted C translation units to native Apple Silicon ARM64 machine code
and runs ALL THREE against the EXACT SAME Adaptec AHA-1540/1542 SCSI Host Adapter
hardware model (mailbox ring, 24-bit big-endian CCB DMA, virtual SCSI disk with
seeded LBA1 sentinel `"JANUS-AOT-AHA154X-SCSI-SENTINEL!"`).

Proves a conjunctive cross-ISA device crossing on BOTH x86-32 -> ARM64 and
MIPS R4000 -> ARM64:
  1. The lifted driver's OWN translated code probes the AHA-154x ports, reads
     adapter inquiry & config, initializes the mailbox ring, submits a SCSI
     READ(10) LBA1 CCB via port command 0x02, and handles the completion IRQ.
  2. The DMA buffer is memset(0) immediately before HwStartIo; only the AHA-154x
     hardware model's DMA engine (triggered by the driver's own port command 0x02
     + valid CCB) writes the seeded LBA1 sentinel into that buffer.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict

from .formats import load_driver
from .lift_alpha import lift_alpha_driver
from .lift_mips import lift_mips_driver
from .lift_x86 import lift_x86_driver


AHA154X_HW_MODEL_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ============================================================================
 * Faithful Adaptec AHA-1540/1542 ISA SCSI Host Adapter Hardware Model
 * Ports at iobase (0x330):
 *   +0 (W) Control: 0x80=HRST, 0x40=SRST, 0x20=IRST, 0x10=SCRST
 *   +0 (R) Status:  0x80=STST, 0x40=DIAGF, 0x20=INIT, 0x10=IDLE, 0x08=CDF, 0x04=DF, 0x01=INVDCMD
 *   +1 (W) Command/Data Out
 *   +1 (R) Data In
 *   +2 (R) Interrupt Flags: 0x80=ANY, 0x08=SCRD, 0x04=HACC, 0x02=MBOA, 0x01=MBIF
 * ============================================================================ */
#define AHA_SENTINEL "JANUS-AOT-AHA154X-SCSI-SENTINEL!"

typedef struct aha_hw {
    uint16_t iobase;
    uint8_t  status;
    uint8_t  intr;
    uint8_t  cmd;
    uint8_t  cmd_args[16];
    int      cmd_arg_idx;
    int      cmd_arg_need;
    uint8_t  resp[32];
    int      resp_idx;
    int      resp_len;

    uint32_t mbx_base;
    uint32_t mbx_count;
    uint32_t port_reads;
    uint32_t port_writes;
    uint32_t scsi_cmds_executed;
    uint32_t dma_bytes_written;
    uint8_t  last_scsi_opcode;
    uint32_t last_lba;
    uint8_t  disk_lba1[512];
} aha_hw_t;

static void aha_init(aha_hw_t *hw, uint16_t iobase) {
    memset(hw, 0, sizeof(*hw));
    hw->iobase = iobase;
    hw->status = 0x30; /* INIT | IDLE (ready for mailbox init) */
    memcpy(hw->disk_lba1, AHA_SENTINEL, strlen(AHA_SENTINEL));
}

static uint32_t read_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static void aha_process_mailboxes(aha_hw_t *hw, janus_bus_t *bus) {
    if (!hw->mbx_base || hw->mbx_count == 0) return;
    /* Out-mailboxes: mbx_base .. mbx_base + mbx_count*4
     * In-mailboxes:  mbx_base + mbx_count*4 .. + mbx_count*8 */
    for (uint32_t i = 0; i < hw->mbx_count; ++i) {
        uint32_t out_va = hw->mbx_base + i * 4u;
        uint8_t mbo[4];
        for (int k = 0; k < 4; ++k) mbo[k] = janus_mem_r8(bus, out_va + (uint32_t)k);
        if (mbo[0] != 1u) continue; /* 1 = Start command */

        uint32_t ccb_pa = read_be24(&mbo[1]);
        /* Clear out-mailbox (free) */
        janus_mem_w8(bus, out_va, 0u);

        uint8_t ccb[48];
        for (int k = 0; k < 48; ++k) ccb[k] = janus_mem_r8(bus, ccb_pa + (uint32_t)k);
        uint8_t op      = ccb[0];
        uint8_t target  = (ccb[1] >> 5) & 7u;
        uint8_t cdb_len = ccb[2];
        uint32_t data_len = read_be24(&ccb[4]);
        uint32_t data_pa  = read_be24(&ccb[7]);
        uint8_t *cdb = &ccb[18];

        hw->scsi_cmds_executed++;
        hw->last_scsi_opcode = cdb[0];

        uint8_t host_status = 0x00;
        uint8_t tgt_status  = 0x00;

        if (target != 0) {
            host_status = 0x11; /* Selection timeout (only Target 0 exists) */
        } else {
            uint8_t payload[512];
            memset(payload, 0, sizeof(payload));
            uint32_t payload_len = 0;
            if (cdb[0] == 0x12) { /* INQUIRY */
                payload[0] = 0x00; /* Direct-access disk */
                payload[2] = 0x02; /* SCSI-2 */
                payload[4] = 31;
                memcpy(payload + 8,  "JANUS   ", 8);
                memcpy(payload + 16, "AOT-SCSI-DISK   ", 16);
                memcpy(payload + 32, "0001", 4);
                payload_len = 36;
            } else if (cdb[0] == 0x25) { /* READ CAPACITY */
                /* 1024 sectors of 512 bytes */
                payload[2] = 0x03; payload[3] = 0xFF;
                payload[6] = 0x02; payload[7] = 0x00;
                payload_len = 8;
            } else if (cdb[0] == 0x28) { /* READ(10) */
                uint32_t lba = ((uint32_t)cdb[2] << 24) | ((uint32_t)cdb[3] << 16)
                             | ((uint32_t)cdb[4] << 8)  | (uint32_t)cdb[5];
                hw->last_lba = lba;
                if (lba == 1u) {
                    memcpy(payload, hw->disk_lba1, 512);
                }
                payload_len = 512;
            }
            if (payload_len > 0) {
                if (op == 0x02 || op == 0x04) {
                    /* Scatter-gather list: pairs of (3-byte BE len, 3-byte BE addr) */
                    uint32_t segs = data_len / 6u;
                    uint32_t copied = 0;
                    for (uint32_t s = 0; s < segs && copied < payload_len; ++s) {
                        uint8_t seg[6];
                        for (int k = 0; k < 6; ++k) seg[k] = janus_mem_r8(bus, data_pa + s * 6u + (uint32_t)k);
                        uint32_t slen = read_be24(&seg[0]);
                        uint32_t spa  = read_be24(&seg[3]);
                        for (uint32_t b = 0; b < slen && copied < payload_len; ++b) {
                            janus_mem_w8(bus, spa + b, payload[copied++]);
                            hw->dma_bytes_written++;
                        }
                    }
                } else {
                    uint32_t n = (data_len < payload_len) ? data_len : payload_len;
                    for (uint32_t b = 0; b < n; ++b) {
                        janus_mem_w8(bus, data_pa + b, payload[b]);
                        hw->dma_bytes_written++;
                    }
                }
            }
        }
        /* Write residual byte count (0 when all transferred) back to CCB +4..+6,
         * and status fields (+14 = HostStatus, +15 = TargetStatus) */
        janus_mem_w8(bus, ccb_pa + 4u, 0u);
        janus_mem_w8(bus, ccb_pa + 5u, 0u);
        janus_mem_w8(bus, ccb_pa + 6u, 0u);
        janus_mem_w8(bus, ccb_pa + 14u, host_status);
        janus_mem_w8(bus, ccb_pa + 15u, tgt_status);

        /* Post completion to first free in-mailbox */
        for (uint32_t j = 0; j < hw->mbx_count; ++j) {
            uint32_t in_va = hw->mbx_base + (hw->mbx_count + j) * 4u;
            if (janus_mem_r8(bus, in_va) == 0u) {
                janus_mem_w8(bus, in_va + 1u, mbo[1]);
                janus_mem_w8(bus, in_va + 2u, mbo[2]);
                janus_mem_w8(bus, in_va + 3u, mbo[3]);
                janus_mem_w8(bus, in_va + 0u, (host_status == 0) ? 1u : 4u);
                hw->intr |= 0x81; /* ANY | MBIF */
                break;
            }
        }
    }
}

static void aha_finish_cmd(aha_hw_t *hw, janus_bus_t *bus) {
    hw->resp_idx = 0;
    hw->resp_len = 0;
    switch (hw->cmd) {
        case 0x00: /* NOP */
            hw->intr |= 0x84; /* ANY | HACC */
            break;
        case 0x01: /* Mailbox Init: count, 24-bit BE addr */
            hw->mbx_count = hw->cmd_args[0];
            hw->mbx_base  = read_be24(&hw->cmd_args[1]);
            hw->status = 0x10; /* IDLE (INIT cleared!) */
            hw->intr |= 0x84;
            break;
        case 0x02: /* Start SCSI Command */
            aha_process_mailboxes(hw, bus);
            break;
        case 0x04: /* Adapter Inquiry */
            hw->resp[0] = 0x41; /* AHA-1540B/1542B */
            hw->resp[1] = 0x30;
            hw->resp[2] = 0x34;
            hw->resp[3] = 0x32;
            hw->resp_len = 4;
            hw->status |= 0x04; /* DF */
            hw->intr |= 0x84;
            break;
        case 0x05: /* Enable MBOA interrupt */
        case 0x06: /* Set Selection Timeout */
        case 0x07: /* Set Bus On Time */
        case 0x08: /* Set Bus Off Time */
        case 0x09: /* Set Transfer Speed */
        case 0x29: /* Set Mailbox Interface Enable */
            hw->intr |= 0x84;
            break;
        case 0x0A: /* Return Installed Devices (8 bytes: bit0=LUN0) */
            memset(hw->resp, 0, 8);
            hw->resp[0] = 0x01; /* Target 0 LUN 0 */
            hw->resp_len = 8;
            hw->status |= 0x04;
            hw->intr |= 0x84;
            break;
        case 0x0B: /* Return Configuration Data (3 bytes: DMA mask, IRQ mask, HostID) */
            hw->resp[0] = 0x20; /* DMA channel 5 */
            hw->resp[1] = 0x04; /* IRQ 11 (bit 2 = IRQ11: bit0=9,1=10,2=11,3=12,5=14,6=15) */
            hw->resp[2] = 0x07; /* Host SCSI ID 7 */
            hw->resp_len = 3;
            hw->status |= 0x04;
            hw->intr |= 0x84;
            break;
        case 0x0D: /* Return Setup Data */
            memset(hw->resp, 0, 16);
            hw->resp_len = hw->cmd_args[0] ? hw->cmd_args[0] : 16;
            if (hw->resp_len > 32) hw->resp_len = 32;
            hw->status |= 0x04;
            hw->intr |= 0x84;
            break;
        case 0x28: /* Return Extended BIOS Info */
            hw->resp[0] = 0x00;
            hw->resp[1] = 0x00;
            hw->resp_len = 2;
            hw->status |= 0x04;
            hw->intr |= 0x84;
            break;
        default:
            hw->status |= 0x01; /* INVDCMD */
            hw->intr |= 0x84;
            break;
    }
    hw->cmd = 0xFF;
    hw->cmd_arg_need = 0;
    hw->cmd_arg_idx = 0;
}

static uint32_t aha_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)width;
    aha_hw_t *hw = (aha_hw_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 4) return 0xFFu;
    hw->port_reads++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    if (off == 0) return hw->status;
    if (off == 1) {
        if (hw->resp_idx < hw->resp_len) {
            uint8_t v = hw->resp[hw->resp_idx++];
            if (hw->resp_idx >= hw->resp_len) hw->status &= ~0x04; /* clear DF */
            return v;
        }
        return 0;
    }
    if (off == 2) return hw->intr;
    return 0;
}

static void aha_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)width;
    aha_hw_t *hw = (aha_hw_t *)bus->user_ctx;
    if (port < hw->iobase || port >= hw->iobase + 4) return;
    hw->port_writes++;
    uint16_t off = (uint16_t)(port - hw->iobase);
    uint8_t v = (uint8_t)val;
    if (off == 0) {
        if (v & 0xC0) { /* HRST or SRST */
            hw->status = 0x30; /* INIT | IDLE */
            hw->intr = 0;
            hw->resp_idx = hw->resp_len = 0;
            hw->cmd = 0xFF;
            hw->cmd_arg_need = hw->cmd_arg_idx = 0;
        }
        if (v & 0x20) { /* IRST */
            hw->intr = 0;
        }
        return;
    }
    if (off == 1) {
        if (hw->cmd_arg_need > 0) {
            hw->cmd_args[hw->cmd_arg_idx++] = v;
            if (hw->cmd_arg_idx >= hw->cmd_arg_need) {
                aha_finish_cmd(hw, bus);
            }
            return;
        }
        hw->cmd = v;
        hw->cmd_arg_idx = 0;
        hw->status &= ~0x01; /* clear INVDCMD */
        switch (v) {
            case 0x01: hw->cmd_arg_need = 4; break;
            case 0x05: case 0x07: case 0x08: case 0x09: case 0x0D: hw->cmd_arg_need = 1; break;
            case 0x06: hw->cmd_arg_need = 4; break;
            case 0x29: hw->cmd_arg_need = 2; break;
            default:   hw->cmd_arg_need = 0; aha_finish_cmd(hw, bus); break;
        }
    }
}
'''


AHA154X_X86_DRIVER_C = r'''
#define GUEST_HEAP_BASE  0x00200000u
#define GUEST_HEAP_SIZE  0x00080000u
#define GUEST_STACK_BASE 0x00300000u
#define GUEST_STACK_SIZE 0x00010000u

static uint8_t g_img_ram[AHA154X_X86_IMAGE_SIZE];
static uint8_t g_heap_ram[GUEST_HEAP_SIZE];
static uint8_t g_stack_ram[GUEST_STACK_SIZE];
static uint32_t g_heap_cursor = 0x1000u;

static uint32_t guest_alloc(uint32_t sz) {
    sz = (sz + 63u) & ~63u;
    if (g_heap_cursor + sz > GUEST_HEAP_SIZE) return 0;
    uint32_t va = GUEST_HEAP_BASE + g_heap_cursor;
    memset(g_heap_ram + g_heap_cursor, 0, sz);
    g_heap_cursor += sz;
    return va;
}

static uint32_t g_hw_init = 0, g_hw_startio = 0, g_hw_intr = 0, g_hw_find = 0;
static uint32_t g_dev_ext_va = 0, g_dev_ext_sz = 0, g_srb_ext_sz = 0, g_lu_ext_sz = 0;
static uint32_t g_uncached_va = 0;
static uint32_t g_find_rc = 0xFFFFFFFFu, g_init_rc = 0xFFFFFFFFu;
static uint32_t g_completed_srb = 0, g_completed_status = 0xFFu;
static uint32_t g_import_calls = 0;

static void stdcall_ret(janus_x86_cpu_t *c, uint32_t retval, uint32_t n_args) {
    uint32_t ra = x86_pop32(c);
    c->r[X86_ESP] += n_args * 4u;
    c->r[X86_EAX] = retval;
    c->eip = ra;
}
static uint32_t arg_u32(janus_x86_cpu_t *c, uint32_t i) {
    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + i * 4u);
}

static void aha_x86_on_import(janus_x86_cpu_t *c, uint32_t import_id) {
    g_import_calls++;
    const char *full = (import_id < AHA154X_X86_IMPORT_COUNT) ? aha154x_x86_import_names[import_id] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (strcmp(fn, "ScsiPortReadPortUchar") == 0 || strcmp(fn, "ScsiPortReadRegisterUchar") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        stdcall_ret(c, x86_port_in(c, port, 1) & 0xFFu, 1); return;
    }
    if (strcmp(fn, "ScsiPortWritePortUchar") == 0) {
        uint16_t port = (uint16_t)arg_u32(c, 0);
        uint8_t val = (uint8_t)arg_u32(c, 1);
        x86_port_out(c, port, val, 1);
        stdcall_ret(c, 0, 2); return;
    }
    if (strcmp(fn, "ScsiPortStallExecution") == 0) {
        stdcall_ret(c, 0, 1); return;
    }
    if (strcmp(fn, "ScsiPortGetDeviceBase") == 0) {
        /* (HwDevExt, BusType, BusNum, IoAddr.Lo, IoAddr.Hi, NumBytes, InIoSpace) -> 7 dwords! */
        uint32_t lo = arg_u32(c, 3);
        stdcall_ret(c, lo, 7); return;
    }
    if (strcmp(fn, "ScsiPortFreeDeviceBase") == 0) {
        stdcall_ret(c, 0, 2); return;
    }
    if (strcmp(fn, "ScsiPortConvertUlongToPhysicalAddress") == 0) {
        uint32_t v = arg_u32(c, 0);
        c->r[X86_EDX] = 0;
        stdcall_ret(c, v, 1); return;
    }
    if (strcmp(fn, "ScsiPortGetUncachedExtension") == 0) {
        uint32_t sz = arg_u32(c, 2);
        if (!g_uncached_va) g_uncached_va = guest_alloc(sz ? sz : 4096u);
        stdcall_ret(c, g_uncached_va, 3); return;
    }
    if (strcmp(fn, "ScsiPortGetPhysicalAddress") == 0) {
        /* (HwDevExt, Srb, VirtualAddress, Length*) -> returns 64-bit phys in EDX:EAX */
        uint32_t va = arg_u32(c, 2);
        uint32_t p_len = arg_u32(c, 3);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        c->r[X86_EDX] = 0;
        stdcall_ret(c, va, 4); return;
    }
    if (strcmp(fn, "ScsiPortGetVirtualAddress") == 0) {
        /* (HwDevExt, PhysAddr.Lo, PhysAddr.Hi) -> 3 dwords */
        uint32_t pa_lo = arg_u32(c, 1);
        stdcall_ret(c, pa_lo, 3); return;
    }
    if (strcmp(fn, "ScsiPortGetBusData") == 0) {
        stdcall_ret(c, 0, 6); return;
    }
    if (strcmp(fn, "ScsiPortMoveMemory") == 0) {
        uint32_t dst = arg_u32(c, 0), src = arg_u32(c, 1), len = arg_u32(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        stdcall_ret(c, 0, 3); return;
    }
    if (strcmp(fn, "ScsiPortGetLogicalUnit") == 0) {
        static uint32_t lu_va = 0;
        if (!lu_va) lu_va = guest_alloc(g_lu_ext_sz ? g_lu_ext_sz : 256u);
        stdcall_ret(c, lu_va, 4); return;
    }
    if (strcmp(fn, "ScsiPortLogError") == 0) {
        stdcall_ret(c, 0, 7); return;
    }
    if (strcmp(fn, "ScsiPortCompleteRequest") == 0) {
        stdcall_ret(c, 0, 5); return;
    }
    if (strcmp(fn, "ScsiPortNotification") == 0) {
        /* Variadic __cdecl! arg0 = NotificationType, arg1 = HwDevExt, arg2 = Srb (for RequestComplete) */
        uint32_t ntype = arg_u32(c, 0);
        if (ntype == 0u) { /* RequestComplete */
            uint32_t srb_va = arg_u32(c, 2);
            g_completed_srb = srb_va;
            g_completed_status = janus_mem_r8(c->bus, srb_va + 3u);
        }
        uint32_t ra = x86_pop32(c);
        c->r[X86_EAX] = 0;
        c->eip = ra;
        return;
    }
    if (strcmp(fn, "ScsiPortInitialize") == 0) {
        /* (Arg1, Arg2, HwInitData, HwContext) */
        uint32_t hwid = arg_u32(c, 2);
        uint32_t hwctx = arg_u32(c, 3);
        g_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_dev_ext_va = guest_alloc(g_dev_ext_sz ? g_dev_ext_sz : 4096u);
        uint32_t cfg_va = guest_alloc(512);
        uint32_t ar_va  = guest_alloc(64);
        uint32_t again_va = guest_alloc(4);
        janus_mem_w32(c->bus, cfg_va + 0u, 0x84u);   /* Length */
        janus_mem_w32(c->bus, cfg_va + 8u, 1u);      /* Isa */
        janus_mem_w32(c->bus, cfg_va + 52u, 1u);     /* NumberOfAccessRanges */
        janus_mem_w32(c->bus, cfg_va + 56u, ar_va);  /* AccessRanges ptr */
        janus_mem_w32(c->bus, ar_va + 0u, 0x330u);   /* RangeStart.Lo */
        janus_mem_w32(c->bus, ar_va + 8u, 4u);       /* RangeLength */
        janus_mem_w8(c->bus,  ar_va + 12u, 0u);      /* RangeInMemory = FALSE */

        /* Invoke lifted HwFindAdapter(DevExt, HwContext, BusInfo, ArgStr, ConfigInfo, Again) */
        janus_x86_cpu_t sub = *c;
        x86_push32(&sub, again_va);
        x86_push32(&sub, cfg_va);
        x86_push32(&sub, 0u);
        x86_push32(&sub, 0u);
        x86_push32(&sub, hwctx);
        x86_push32(&sub, g_dev_ext_va);
        aha154x_x86_call(&sub, g_hw_find);
        g_find_rc = sub.r[X86_EAX];
        if (g_find_rc == 1u && g_hw_init) {
            x86_push32(&sub, g_dev_ext_va);
            aha154x_x86_call(&sub, g_hw_init);
            g_init_rc = sub.r[X86_EAX] & 0xFFu;
        }
        c->block_count = sub.block_count;
        stdcall_ret(c, (g_find_rc == 1u && g_init_rc == 1u) ? 0u : 0xC0000001u, 4);
        return;
    }
    stdcall_ret(c, 0, 0);
}

int main(void) {
    memcpy(g_img_ram, aha154x_x86_image_bytes, AHA154X_X86_IMAGE_SIZE);
    aha_hw_t hw;
    aha_init(&hw, 0x330);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = aha_port_in;
    bus.port_out = aha_port_out;
    bus.user_ctx = &hw;
    janus_bus_map(&bus, AHA154X_X86_IMAGE_BASE, AHA154X_X86_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_HEAP_BASE, GUEST_HEAP_SIZE, g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_STACK_BASE, GUEST_STACK_SIZE, g_stack_ram, JANUS_MEM_RAM);

    janus_x86_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = aha_x86_on_import;
    cpu.r[X86_ESP] = GUEST_STACK_BASE + GUEST_STACK_SIZE - 0x400u;
    cpu.r[X86_EBP] = cpu.r[X86_ESP];

    /* 1. DriverEntry -> ScsiPortInitialize -> HwFindAdapter -> HwInitialize */
    x86_push32(&cpu, 0u);
    x86_push32(&cpu, 0u);
    aha154x_x86_call(&cpu, AHA154X_X86_ENTRY_VA);
    uint32_t drv_rc = cpu.r[X86_EAX];

    /* 2. Submit SCSI READ(10) LBA 1 via lifted HwStartIo into a memset(0) DMA buffer! */
    uint32_t srb_va     = guest_alloc(64);
    uint32_t srb_ext_va = guest_alloc(g_srb_ext_sz ? g_srb_ext_sz : 256u);
    uint32_t dma_buf_va = guest_alloc(512);
    /* Explicitly zero DMA buffer before submit */
    for (uint32_t i = 0; i < 512; ++i) janus_mem_w8(&bus, dma_buf_va + i, 0u);

    janus_mem_w16(&bus, srb_va + 0x00u, 0x40u);      /* Length */
    janus_mem_w8(&bus,  srb_va + 0x02u, 0x00u);      /* SRB_FUNCTION_EXECUTE_SCSI */
    janus_mem_w8(&bus,  srb_va + 0x05u, 0u);         /* PathId */
    janus_mem_w8(&bus,  srb_va + 0x06u, 0u);         /* TargetId 0 */
    janus_mem_w8(&bus,  srb_va + 0x07u, 0u);         /* Lun 0 */
    janus_mem_w8(&bus,  srb_va + 0x0Au, 10u);        /* CdbLength = 10 */
    janus_mem_w32(&bus, srb_va + 0x0Cu, 0x40u);      /* SRB_FLAGS_DATA_IN (0x40 in NT DDK) */
    janus_mem_w32(&bus, srb_va + 0x10u, 512u);       /* DataTransferLength */
    janus_mem_w32(&bus, srb_va + 0x14u, 10u);        /* TimeOutValue */
    janus_mem_w32(&bus, srb_va + 0x18u, dma_buf_va); /* DataBuffer */
    janus_mem_w32(&bus, srb_va + 0x28u, srb_ext_va); /* SrbExtension */
    /* CDB at +0x30: READ(10) LBA=1, count=1 */
    janus_mem_w8(&bus,  srb_va + 0x30u, 0x28u);
    janus_mem_w8(&bus,  srb_va + 0x35u, 0x01u);      /* LBA = 1 */
    janus_mem_w8(&bus,  srb_va + 0x38u, 0x01u);      /* Transfer blocks = 1 */

    uint32_t startio_rc = 0, intr_rc = 0;
    if (g_hw_startio && g_find_rc == 1u && g_init_rc == 1u) {
        x86_push32(&cpu, srb_va);
        x86_push32(&cpu, g_dev_ext_va);
        aha154x_x86_call(&cpu, g_hw_startio);
        startio_rc = cpu.r[X86_EAX] & 0xFFu;
        if (g_hw_intr && (hw.intr & 0x80)) {
            x86_push32(&cpu, g_dev_ext_va);
            aha154x_x86_call(&cpu, g_hw_intr);
            intr_rc = cpu.r[X86_EAX] & 0xFFu;
        }
    }

    uint8_t got[64];
    for (uint32_t i = 0; i < 64; ++i) got[i] = janus_mem_r8(&bus, dma_buf_va + i);
    int sentinel_matched = (memcmp(got, AHA_SENTINEL, strlen(AHA_SENTINEL)) == 0);

    printf("{\"driver\":\"aha154x_nt351\",\"src_arch\":\"x86_32\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"find_rc\":%u,\"init_rc\":%u,\"startio_rc\":%u,\"intr_rc\":%u,"
           "\"completed_srb_status\":%u,\"blocks_executed\":%llu,\"import_calls\":%u,"
           "\"fault_count\":%u,\"trap_count\":%u,\"port_reads\":%u,\"port_writes\":%u,"
           "\"scsi_cmds\":%u,\"dma_bytes\":%u,\"last_lba\":%u,\"sentinel_matched\":%s}\n",
           drv_rc, g_find_rc, g_init_rc, startio_rc, intr_rc, g_completed_status,
           (unsigned long long)cpu.block_count, g_import_calls,
           bus.fault_count, bus.trap_count, hw.port_reads, hw.port_writes,
           hw.scsi_cmds_executed, hw.dma_bytes_written, hw.last_lba,
           sentinel_matched ? "true" : "false");
    return (drv_rc == 0 && g_find_rc == 1 && g_init_rc == 1 && sentinel_matched && g_completed_status == 1 && bus.trap_count == 0) ? 0 : 1;
}
'''


AHA154X_MIPS_DRIVER_C = r'''
#define GUEST_HEAP_BASE  0x00200000u
#define GUEST_HEAP_SIZE  0x00080000u
#define GUEST_STACK_BASE 0x00300000u
#define GUEST_STACK_SIZE 0x00010000u

static uint8_t g_img_ram[AHA154X_MIPS_IMAGE_SIZE];
static uint8_t g_heap_ram[GUEST_HEAP_SIZE];
static uint8_t g_stack_ram[GUEST_STACK_SIZE];
static uint32_t g_heap_cursor = 0x1000u;

static uint32_t guest_alloc(uint32_t sz) {
    sz = (sz + 63u) & ~63u;
    if (g_heap_cursor + sz > GUEST_HEAP_SIZE) return 0;
    uint32_t va = GUEST_HEAP_BASE + g_heap_cursor;
    memset(g_heap_ram + g_heap_cursor, 0, sz);
    g_heap_cursor += sz;
    return va;
}

static uint32_t g_hw_init = 0, g_hw_startio = 0, g_hw_intr = 0, g_hw_find = 0;
static uint32_t g_dev_ext_va = 0, g_dev_ext_sz = 0, g_srb_ext_sz = 0, g_lu_ext_sz = 0;
static uint32_t g_uncached_va = 0;
static uint32_t g_find_rc = 0xFFFFFFFFu, g_init_rc = 0xFFFFFFFFu;
static uint32_t g_completed_srb = 0, g_completed_status = 0xFFu;
static uint32_t g_import_calls = 0;

/* Windows NT MIPS O32 calling convention: args 0..3 in $a0..$a3 (gpr[4..7]),
 * args 4+ on stack at [sp + 16], [sp + 20], ... Return in $v0 (gpr[2]) / $v1 (gpr[3]). */
static uint32_t marg(janus_mips_cpu_t *c, uint32_t idx) {
    if (idx < 4u) return (uint32_t)c->gpr[4 + idx];
    return janus_mem_r32(c->bus, (uint32_t)c->gpr[29] + idx * 4u);
}

static void mret(janus_mips_cpu_t *c, uint32_t v0) {
    c->gpr[2] = (uint64_t)(int64_t)(int32_t)v0;
}

static void aha_mips_on_import(janus_mips_cpu_t *c, uint32_t import_id) {
    g_import_calls++;
    const char *full = (import_id < AHA154X_MIPS_IMPORT_COUNT) ? aha154x_mips_import_names[import_id] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (strcmp(fn, "ScsiPortReadPortUchar") == 0 || strcmp(fn, "ScsiPortReadRegisterUchar") == 0) {
        uint16_t port = (uint16_t)(marg(c, 0) & 0xFFFFu);
        mret(c, aha_port_in(c->bus, port, 1) & 0xFFu); return;
    }
    if (strcmp(fn, "ScsiPortWritePortUchar") == 0) {
        uint16_t port = (uint16_t)(marg(c, 0) & 0xFFFFu);
        uint8_t val = (uint8_t)marg(c, 1);
        aha_port_out(c->bus, port, val, 1);
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortStallExecution") == 0) {
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortGetDeviceBase") == 0) {
        /* Windows NT MIPS: $a0=HwDevExt, $a1=BusType, $a2=BusNum, [sp+16]=64-bit IoAddress.
         * Return a non-zero virtual I/O base (0xE0000000 + IoAddress.Lo) so IoAddress==0
         * does not look like NULL to the driver, and mask low 16 bits in ReadPort/WritePort. */
        uint32_t lo = marg(c, 4);
        mret(c, 0xE0000000u + lo); return;
    }
    if (strcmp(fn, "ScsiPortFreeDeviceBase") == 0) {
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortConvertUlongToPhysicalAddress") == 0) {
        /* Windows NT MIPS struct-return ABI: $a0 = hidden ptr to SCSI_PHYSICAL_ADDRESS, $a1 = Ulong */
        uint32_t out_ptr = marg(c, 0);
        uint32_t val     = marg(c, 1);
        if (out_ptr) janus_mem_w64(c->bus, out_ptr, (uint64_t)val);
        mret(c, out_ptr); return;
    }
    if (strcmp(fn, "ScsiPortGetUncachedExtension") == 0) {
        uint32_t sz = marg(c, 2);
        if (!g_uncached_va) g_uncached_va = guest_alloc(sz ? sz : 4096u);
        mret(c, g_uncached_va); return;
    }
    if (strcmp(fn, "ScsiPortGetPhysicalAddress") == 0) {
        /* Windows NT MIPS struct-return ABI:
         * $a0=hidden out_ptr, $a1=HwDevExt, $a2=Srb, $a3=VirtualAddress, [sp+16]=Length* */
        uint32_t out_ptr = marg(c, 0);
        uint32_t va      = marg(c, 3);
        uint32_t p_len   = marg(c, 4);
        if (out_ptr) janus_mem_w64(c->bus, out_ptr, (uint64_t)va);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        mret(c, out_ptr); return;
    }
    if (strcmp(fn, "ScsiPortGetVirtualAddress") == 0) {
        /* (HwDevExt=$a0, pad=$a1, PhysAddr.Lo=$a2, PhysAddr.Hi=$a3) */
        uint32_t pa = marg(c, 2);
        if (pa == 0) pa = marg(c, 1);
        mret(c, pa); return;
    }
    if (strcmp(fn, "ScsiPortGetBusData") == 0) {
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortMoveMemory") == 0) {
        uint32_t dst = marg(c, 0), src = marg(c, 1), len = marg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortGetLogicalUnit") == 0) {
        static uint32_t lu_va = 0;
        if (!lu_va) lu_va = guest_alloc(g_lu_ext_sz ? g_lu_ext_sz : 256u);
        mret(c, lu_va); return;
    }
    if (strcmp(fn, "ScsiPortLogError") == 0 || strcmp(fn, "ScsiPortCompleteRequest") == 0) {
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortNotification") == 0) {
        uint32_t ntype = marg(c, 0);
        if (ntype == 0u) {
            uint32_t srb_va = marg(c, 2);
            g_completed_srb = srb_va;
            g_completed_status = janus_mem_r8(c->bus, srb_va + 3u);
        }
        mret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortInitialize") == 0) {
        uint32_t hwid = marg(c, 2);
        uint32_t hwctx = marg(c, 3);
        g_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_dev_ext_va = guest_alloc(g_dev_ext_sz ? g_dev_ext_sz : 4096u);
        uint32_t cfg_va = guest_alloc(512);
        uint32_t ar_va  = guest_alloc(64);
        uint32_t again_va = guest_alloc(4);
        janus_mem_w32(c->bus, cfg_va + 0u, 0x84u);
        janus_mem_w32(c->bus, cfg_va + 8u, 1u);
        janus_mem_w32(c->bus, cfg_va + 52u, 1u);
        janus_mem_w32(c->bus, cfg_va + 56u, ar_va);
        janus_mem_w32(c->bus, ar_va + 0u, 0x330u);
        janus_mem_w32(c->bus, ar_va + 8u, 4u);
        janus_mem_w8(c->bus,  ar_va + 12u, 0u);

        janus_mips_cpu_t sub = *c;
        sub.gpr[29] -= 64;
        sub.gpr[4] = g_dev_ext_va;
        sub.gpr[5] = hwctx;
        sub.gpr[6] = 0;
        sub.gpr[7] = 0;
        janus_mem_w32(c->bus, (uint32_t)sub.gpr[29] + 16u, cfg_va);
        janus_mem_w32(c->bus, (uint32_t)sub.gpr[29] + 20u, again_va);
        aha154x_mips_call(&sub, g_hw_find);
        g_find_rc = (uint32_t)sub.gpr[2];
        if (g_find_rc == 1u && g_hw_init) {
            sub.gpr[4] = g_dev_ext_va;
            aha154x_mips_call(&sub, g_hw_init);
            g_init_rc = (uint32_t)sub.gpr[2] & 0xFFu;
        }
        c->block_count = sub.block_count;
        mret(c, (g_find_rc == 1u && g_init_rc == 1u) ? 0u : 0xC0000001u);
        return;
    }
    mret(c, 0);
}

int main(void) {
    memcpy(g_img_ram, aha154x_mips_image_bytes, AHA154X_MIPS_IMAGE_SIZE);
    aha_hw_t hw;
    aha_init(&hw, 0x330);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = aha_port_in;
    bus.port_out = aha_port_out;
    bus.user_ctx = &hw;
    janus_bus_map(&bus, AHA154X_MIPS_IMAGE_BASE, AHA154X_MIPS_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_HEAP_BASE, GUEST_HEAP_SIZE, g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_STACK_BASE, GUEST_STACK_SIZE, g_stack_ram, JANUS_MEM_RAM);

    janus_mips_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = aha_mips_on_import;
    cpu.gpr[29] = GUEST_STACK_BASE + GUEST_STACK_SIZE - 0x400u; /* $sp */
    cpu.gpr[4]  = 0; /* DriverObject */
    cpu.gpr[5]  = 0; /* RegistryPath */

    aha154x_mips_call(&cpu, AHA154X_MIPS_ENTRY_VA);
    uint32_t drv_rc = (uint32_t)cpu.gpr[2];

    uint32_t srb_va     = guest_alloc(64);
    uint32_t srb_ext_va = guest_alloc(g_srb_ext_sz ? g_srb_ext_sz : 256u);
    uint32_t dma_buf_va = guest_alloc(512);
    for (uint32_t i = 0; i < 512; ++i) janus_mem_w8(&bus, dma_buf_va + i, 0u);

    janus_mem_w16(&bus, srb_va + 0x00u, 0x40u);
    janus_mem_w8(&bus,  srb_va + 0x02u, 0x00u);
    janus_mem_w8(&bus,  srb_va + 0x05u, 0u);
    janus_mem_w8(&bus,  srb_va + 0x06u, 0u);
    janus_mem_w8(&bus,  srb_va + 0x07u, 0u);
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
    if (g_hw_startio && g_find_rc == 1u && g_init_rc == 1u) {
        cpu.gpr[4] = g_dev_ext_va;
        cpu.gpr[5] = srb_va;
        aha154x_mips_call(&cpu, g_hw_startio);
        startio_rc = (uint32_t)cpu.gpr[2] & 0xFFu;
        if (g_hw_intr && (hw.intr & 0x80)) {
            cpu.gpr[4] = g_dev_ext_va;
            aha154x_mips_call(&cpu, g_hw_intr);
            intr_rc = (uint32_t)cpu.gpr[2] & 0xFFu;
        }
    }

    uint8_t got[64];
    for (uint32_t i = 0; i < 64; ++i) got[i] = janus_mem_r8(&bus, dma_buf_va + i);
    int sentinel_matched = (memcmp(got, AHA_SENTINEL, strlen(AHA_SENTINEL)) == 0);

    printf("{\"driver\":\"aha154x_mips\",\"src_arch\":\"mips_le\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"find_rc\":%u,\"init_rc\":%u,\"startio_rc\":%u,\"intr_rc\":%u,"
           "\"completed_srb_status\":%u,\"blocks_executed\":%llu,\"import_calls\":%u,"
           "\"fault_count\":%u,\"trap_count\":%u,\"port_reads\":%u,\"port_writes\":%u,"
           "\"scsi_cmds\":%u,\"dma_bytes\":%u,\"last_lba\":%u,\"sentinel_matched\":%s}\n",
           drv_rc, g_find_rc, g_init_rc, startio_rc, intr_rc, g_completed_status,
           (unsigned long long)cpu.block_count, g_import_calls,
           bus.fault_count, bus.trap_count, hw.port_reads, hw.port_writes,
           hw.scsi_cmds_executed, hw.dma_bytes_written, hw.last_lba,
           sentinel_matched ? "true" : "false");
    return (drv_rc == 0 && g_find_rc == 1 && g_init_rc == 1 && sentinel_matched && g_completed_status == 1 && bus.trap_count == 0) ? 0 : 1;
}
'''


AHA154X_ALPHA_DRIVER_C = r'''
#define GUEST_HEAP_BASE  0x00200000u
#define GUEST_HEAP_SIZE  0x00080000u
#define GUEST_STACK_BASE 0x00300000u
#define GUEST_STACK_SIZE 0x00010000u

static uint8_t g_img_ram[AHA154X_ALPHA_IMAGE_SIZE];
static uint8_t g_heap_ram[GUEST_HEAP_SIZE];
static uint8_t g_stack_ram[GUEST_STACK_SIZE];
static uint32_t g_heap_cursor = 0x1000u;

static uint32_t guest_alloc(uint32_t sz) {
    sz = (sz + 63u) & ~63u;
    if (g_heap_cursor + sz > GUEST_HEAP_SIZE) return 0;
    uint32_t va = GUEST_HEAP_BASE + g_heap_cursor;
    memset(g_heap_ram + g_heap_cursor, 0, sz);
    g_heap_cursor += sz;
    return va;
}

static uint32_t g_hw_init = 0, g_hw_startio = 0, g_hw_intr = 0, g_hw_find = 0;
static uint32_t g_dev_ext_va = 0, g_dev_ext_sz = 0, g_srb_ext_sz = 0, g_lu_ext_sz = 0;
static uint32_t g_uncached_va = 0;
static uint32_t g_find_rc = 0xFFFFFFFFu, g_init_rc = 0xFFFFFFFFu;
static uint32_t g_completed_srb = 0, g_completed_status = 0xFFu;
static uint32_t g_import_calls = 0;

/* Windows NT DEC Alpha AXP calling convention:
 * args 0..5 in a0..a5 (r[16]..r[21]); 64-bit return in v0 (r[0]); return addr in ra (r[26]). */
static uint64_t aarg(janus_alpha_cpu_t *c, uint32_t idx) {
    if (idx < 6u) return c->r[16 + idx];
    return janus_mem_r64(c->bus, (uint32_t)c->r[30] + (idx - 6u) * 8u);
}

static void aret(janus_alpha_cpu_t *c, uint64_t v0) {
    c->r[0] = v0;
}

static void aha_alpha_on_import(janus_alpha_cpu_t *c, uint32_t import_id) {
    g_import_calls++;
    const char *full = (import_id < AHA154X_ALPHA_IMPORT_COUNT) ? aha154x_alpha_import_names[import_id] : "";
    const char *bang = strchr(full, '!');
    const char *fn = bang ? (bang + 1) : full;

    if (strcmp(fn, "ScsiPortReadPortUchar") == 0 || strcmp(fn, "ScsiPortReadRegisterUchar") == 0) {
        uint16_t port = (uint16_t)(aarg(c, 0) & 0xFFFFu);
        aret(c, (uint64_t)(aha_port_in(c->bus, port, 1) & 0xFFu)); return;
    }
    if (strcmp(fn, "ScsiPortWritePortUchar") == 0) {
        uint16_t port = (uint16_t)(aarg(c, 0) & 0xFFFFu);
        uint8_t val = (uint8_t)(aarg(c, 1) & 0xFFu);
        aha_port_out(c->bus, port, val, 1);
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortStallExecution") == 0) {
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortGetDeviceBase") == 0) {
        /* (HwDevExt=a0, BusType=a1, BusNum=a2, IoAddr64=a3, NumBytes=a4, InIoSpace=a5) */
        uint32_t lo = (uint32_t)aarg(c, 3);
        aret(c, (uint64_t)(int64_t)(int32_t)(0xE0000000u + lo)); return;
    }
    if (strcmp(fn, "ScsiPortFreeDeviceBase") == 0) {
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortConvertUlongToPhysicalAddress") == 0) {
        aret(c, (uint64_t)(uint32_t)aarg(c, 0)); return;
    }
    if (strcmp(fn, "ScsiPortGetUncachedExtension") == 0) {
        uint32_t sz = (uint32_t)aarg(c, 2);
        if (!g_uncached_va) g_uncached_va = guest_alloc(sz ? sz : 4096u);
        aret(c, (uint64_t)(int64_t)(int32_t)g_uncached_va); return;
    }
    if (strcmp(fn, "ScsiPortGetPhysicalAddress") == 0) {
        /* (HwDevExt=a0, Srb=a1, VirtualAddress=a2, Length*=a3) -> 64-bit PA in v0! */
        uint32_t va = (uint32_t)aarg(c, 2);
        uint32_t p_len = (uint32_t)aarg(c, 3);
        if (p_len) janus_mem_w32(c->bus, p_len, 4096u);
        aret(c, (uint64_t)va); return;
    }
    if (strcmp(fn, "ScsiPortGetVirtualAddress") == 0) {
        /* (HwDevExt=a0, PhysAddr64=a1) */
        uint32_t pa = (uint32_t)aarg(c, 1);
        aret(c, (uint64_t)(int64_t)(int32_t)pa); return;
    }
    if (strcmp(fn, "ScsiPortGetBusData") == 0) {
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortMoveMemory") == 0) {
        uint32_t dst = (uint32_t)aarg(c, 0), src = (uint32_t)aarg(c, 1), len = (uint32_t)aarg(c, 2);
        for (uint32_t i = 0; i < len; ++i) janus_mem_w8(c->bus, dst + i, janus_mem_r8(c->bus, src + i));
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortGetLogicalUnit") == 0) {
        static uint32_t lu_va = 0;
        if (!lu_va) lu_va = guest_alloc(g_lu_ext_sz ? g_lu_ext_sz : 256u);
        aret(c, (uint64_t)(int64_t)(int32_t)lu_va); return;
    }
    if (strcmp(fn, "ScsiPortLogError") == 0 || strcmp(fn, "ScsiPortCompleteRequest") == 0) {
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortNotification") == 0) {
        uint32_t ntype = (uint32_t)aarg(c, 0);
        if (ntype == 0u) {
            uint32_t srb_va = (uint32_t)aarg(c, 2);
            g_completed_srb = srb_va;
            g_completed_status = janus_mem_r8(c->bus, srb_va + 3u);
        }
        aret(c, 0); return;
    }
    if (strcmp(fn, "ScsiPortInitialize") == 0) {
        uint32_t hwid = (uint32_t)aarg(c, 2);
        uint32_t hwctx = (uint32_t)aarg(c, 3);
        g_hw_init    = janus_mem_r32(c->bus, hwid + 8u);
        g_hw_startio = janus_mem_r32(c->bus, hwid + 12u);
        g_hw_intr    = janus_mem_r32(c->bus, hwid + 16u);
        g_hw_find    = janus_mem_r32(c->bus, hwid + 20u);
        g_dev_ext_sz = janus_mem_r32(c->bus, hwid + 36u);
        g_lu_ext_sz  = janus_mem_r32(c->bus, hwid + 40u);
        g_srb_ext_sz = janus_mem_r32(c->bus, hwid + 44u);

        g_dev_ext_va = guest_alloc(g_dev_ext_sz ? g_dev_ext_sz : 4096u);
        uint32_t cfg_va = guest_alloc(512);
        uint32_t ar_va  = guest_alloc(64);
        uint32_t again_va = guest_alloc(4);
        janus_mem_w32(c->bus, cfg_va + 0u, 0x84u);
        janus_mem_w32(c->bus, cfg_va + 8u, 1u);
        janus_mem_w32(c->bus, cfg_va + 52u, 1u);
        janus_mem_w32(c->bus, cfg_va + 56u, ar_va);
        janus_mem_w32(c->bus, ar_va + 0u, 0x330u);
        janus_mem_w32(c->bus, ar_va + 8u, 4u);
        janus_mem_w8(c->bus,  ar_va + 12u, 0u);

        janus_alpha_cpu_t sub = *c;
        sub.r[30] -= 64;
        sub.r[16] = (uint64_t)(int64_t)(int32_t)g_dev_ext_va;
        sub.r[17] = (uint64_t)(int64_t)(int32_t)hwctx;
        sub.r[18] = 0;
        sub.r[19] = 0;
        sub.r[20] = (uint64_t)(int64_t)(int32_t)cfg_va;
        sub.r[21] = (uint64_t)(int64_t)(int32_t)again_va;
        aha154x_alpha_call(&sub, g_hw_find);
        g_find_rc = (uint32_t)sub.r[0];
        if (g_find_rc == 1u && g_hw_init) {
            sub.r[16] = (uint64_t)(int64_t)(int32_t)g_dev_ext_va;
            aha154x_alpha_call(&sub, g_hw_init);
            g_init_rc = (uint32_t)sub.r[0] & 0xFFu;
        }
        c->block_count = sub.block_count;
        aret(c, (g_find_rc == 1u && g_init_rc == 1u) ? 0ull : (uint64_t)(int64_t)(int32_t)0xC0000001u);
        return;
    }
    aret(c, 0);
}

int main(void) {
    memcpy(g_img_ram, aha154x_alpha_image_bytes, AHA154X_ALPHA_IMAGE_SIZE);
    aha_hw_t hw;
    aha_init(&hw, 0x330);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = aha_port_in;
    bus.port_out = aha_port_out;
    bus.user_ctx = &hw;
    janus_bus_map(&bus, AHA154X_ALPHA_IMAGE_BASE, AHA154X_ALPHA_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_HEAP_BASE, GUEST_HEAP_SIZE, g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_STACK_BASE, GUEST_STACK_SIZE, g_stack_ram, JANUS_MEM_RAM);

    janus_alpha_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = aha_alpha_on_import;
    cpu.r[30] = GUEST_STACK_BASE + GUEST_STACK_SIZE - 0x400u; /* $sp */
    cpu.r[16] = 0; /* DriverObject */
    cpu.r[17] = 0; /* RegistryPath */

    aha154x_alpha_call(&cpu, AHA154X_ALPHA_ENTRY_VA);
    uint32_t drv_rc = (uint32_t)cpu.r[0];

    uint32_t srb_va     = guest_alloc(64);
    uint32_t srb_ext_va = guest_alloc(g_srb_ext_sz ? g_srb_ext_sz : 256u);
    uint32_t dma_buf_va = guest_alloc(512);
    for (uint32_t i = 0; i < 512; ++i) janus_mem_w8(&bus, dma_buf_va + i, 0u);

    janus_mem_w16(&bus, srb_va + 0x00u, 0x40u);
    janus_mem_w8(&bus,  srb_va + 0x02u, 0x00u);
    janus_mem_w8(&bus,  srb_va + 0x05u, 0u);
    janus_mem_w8(&bus,  srb_va + 0x06u, 0u);
    janus_mem_w8(&bus,  srb_va + 0x07u, 0u);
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
    if (g_hw_startio && g_find_rc == 1u && g_init_rc == 1u) {
        cpu.r[16] = (uint64_t)(int64_t)(int32_t)g_dev_ext_va;
        cpu.r[17] = (uint64_t)(int64_t)(int32_t)srb_va;
        aha154x_alpha_call(&cpu, g_hw_startio);
        startio_rc = (uint32_t)cpu.r[0] & 0xFFu;
        if (g_hw_intr && (hw.intr & 0x80)) {
            cpu.r[16] = (uint64_t)(int64_t)(int32_t)g_dev_ext_va;
            aha154x_alpha_call(&cpu, g_hw_intr);
            intr_rc = (uint32_t)cpu.r[0] & 0xFFu;
        }
    }

    uint8_t got[64];
    for (uint32_t i = 0; i < 64; ++i) got[i] = janus_mem_r8(&bus, dma_buf_va + i);
    int sentinel_matched = (memcmp(got, AHA_SENTINEL, strlen(AHA_SENTINEL)) == 0);

    printf("{\"driver\":\"aha154x_alpha\",\"src_arch\":\"alpha_le\",\"host_arch\":\"arm64\","
           "\"driver_entry_rc\":%u,\"find_rc\":%u,\"init_rc\":%u,\"startio_rc\":%u,\"intr_rc\":%u,"
           "\"completed_srb_status\":%u,\"blocks_executed\":%llu,\"import_calls\":%u,"
           "\"fault_count\":%u,\"trap_count\":%u,\"port_reads\":%u,\"port_writes\":%u,"
           "\"scsi_cmds\":%u,\"dma_bytes\":%u,\"last_lba\":%u,\"sentinel_matched\":%s}\n",
           drv_rc, g_find_rc, g_init_rc, startio_rc, intr_rc, g_completed_status,
           (unsigned long long)cpu.block_count, g_import_calls,
           bus.fault_count, bus.trap_count, hw.port_reads, hw.port_writes,
           hw.scsi_cmds_executed, hw.dma_bytes_written, hw.last_lba,
           sentinel_matched ? "true" : "false");
    return (drv_rc == 0 && g_find_rc == 1 && g_init_rc == 1 && sentinel_matched && g_completed_status == 1 && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_aha154x_crossing(
    embedded_h_path: str | Path,
    mutate_break_dma: bool = False,
) -> Dict[str, Any]:
    """Lift x86-32, MIPS R4000, or DEC Alpha AXP aha154x.sys, compile to native ARM64, and run live."""
    drv = load_driver(embedded_h_path)
    if drv.arch == "mips_le":
        lift = lift_mips_driver(drv, prefix="aha154x_mips", strict=True)
        driver_c = AHA154X_MIPS_DRIVER_C
    elif drv.arch == "alpha_le":
        lift = lift_alpha_driver(drv, prefix="aha154x_alpha", strict=True)
        driver_c = AHA154X_ALPHA_DRIVER_C
    else:
        lift = lift_x86_driver(drv, prefix="aha154x_x86", strict=True)
        driver_c = AHA154X_X86_DRIVER_C

    hw_c = AHA154X_HW_MODEL_C
    if mutate_break_dma:
        # Mutation-sensitivity control: suppress DMA write to prove sentinel MUST go red!
        m1 = hw_c.replace("janus_mem_w8(bus, spa + b, payload[copied++]);", "copied++; /* MUTATED */")
        assert m1 != hw_c, "AHA154X scatter-gather DMA mutation replacement did not match!"
        m2 = m1.replace("janus_mem_w8(bus, data_pa + b, payload[b]);", "/* MUTATED */")
        assert m2 != m1, "AHA154X direct DMA mutation replacement did not match!"
        hw_c = m2

    full_c = lift.c_source + "\n" + hw_c + "\n" + driver_c

    with tempfile.TemporaryDirectory(prefix="janus_live_aha_") as td:
        c_file = Path(td) / f"live_{lift.prefix}.c"
        bin_file = Path(td) / f"live_{lift.prefix}"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable",
             "-Wno-parentheses-equality", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"AHA154X ({drv.arch}) live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        return data
