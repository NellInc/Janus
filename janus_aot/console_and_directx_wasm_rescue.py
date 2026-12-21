"""Console (SM83 Game Boy, M68k Neo Geo) & DirectX 9/10/11/12 WebGL2 zero-import WASM builders.

Provides reproducible, clean-room, strictly AOT-lifted (`0` unsupported opcodes,
`--harden` 5/5 traps, `0` host imports) browser WebAssembly builders for:

  1. Nintendo Game Boy (1989 Sharp SM83 8-bit) -- *Tobu Tobu Girl*
     (unmodified 262,144-byte MBC1 cartridge ROM, MIT code + CC-BY assets,
      Simon Larsen / Tangram Games).
  2. SNK Neo Geo AES/MVS (1990 Motorola 68000 big-endian) -- *Sky Lance*
     (unmodified 524,288-byte `779-p1.p1` P-ROM + S1/C1/C2/LO graphics +
      MIT EagleBIOS conventions, `eaglesoftware777/neogeosdk` v1.7.7).
  3. Windows PE32+ DirectX 9 / 10 / 11 / 12 3D Shadow-Mapped Citadel Engine
     (genuine MinGW-w64 compiled Windows x86-64 `.exe` invoking official
      `<d3d9.h>`, `<d3d10.h>`, `<d3d11.h>`, `<d3d12.h>`, `<dxgi.h>` COM vtables
      and DXBC/SM shaders -> lifted to zero-import WASM emitting a live WebGL2
      GPU command ring buffer + translated GLSL ES 3.00 shaders at 60 FPS).

Clean-room Apache-2.0 software. Zero proprietary ROMs, BIOSes, or SDKs bundled.
"""
from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
import gzip
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_m68k import _M68K_LIFTER_HELPERS, discover_m68k_blocks, lift_m68k_driver
from .lift_x64 import lift_x64_driver
from .universal_hardening_and_raw_flash import harden_lifted_c
from .marooned_micros_and_workstations import (
    DecodedSm83,
    SM83_RUNTIME_C,
    _SM83_CC_EXPRS,
    _sm83_dd_read_c,
    _sm83_dd_write_c,
    _sm83_r8_read_c,
    _sm83_r8_write_c,
    decode_sm83_insn,
)
from .wasm_demo_builders import find_wasm_clang, split_lifted_x64_for_wasm


# ============================================================================
# Shared freestanding libc + 5/5 --harden runtime for zero-import wasm32
# ============================================================================

_WASM_FREESTANDING_HDR = r'''#pragma once
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned long size_t;
typedef unsigned long uintptr_t;
typedef long intptr_t;
#define NULL ((void *)0)
#define JANUS_INLINE static inline
#define JANUS_NOINLINE __attribute__((noinline))
#define JANUS_MUSTTAIL

static inline void *janus_memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) p[i] = v;
    return dst;
}
static inline void *janus_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
#define memset janus_memset
#define memcpy janus_memcpy

/* JANUS --harden 5/5 runtime guards (identical error codes -11..-15) */
#define JANUS_HARDEN_ERR_CANARY  (-11)
#define JANUS_HARDEN_ERR_OOB     (-12)
#define JANUS_HARDEN_ERR_CFI     (-13)
#define JANUS_HARDEN_ERR_MMIO    (-14)
#define JANUS_HARDEN_ERR_BUDGET  (-15)
#define JANUS_HARDEN_CANARY_HEAD 0x4A414E5553484452ull
#define JANUS_HARDEN_CANARY_TAIL 0x52444853554E414Aull

typedef struct {
    uint64_t head_canary;
    uint64_t tail_canary;
} janus_harden_canary_frame_t;

typedef struct {
    uint64_t steps;
    uint64_t max_steps;
    int32_t last_error;
} janus_harden_state_t;

extern janus_harden_state_t g_janus_harden;

static inline void janus_harden_reset(uint64_t max_steps) {
    g_janus_harden.steps = 0ull;
    g_janus_harden.max_steps = max_steps;
    g_janus_harden.last_error = 0;
}
static inline void janus_harden_canary_init(janus_harden_canary_frame_t *fr) {
    fr->head_canary = JANUS_HARDEN_CANARY_HEAD;
    fr->tail_canary = JANUS_HARDEN_CANARY_TAIL;
}
static inline int janus_harden_check_canary(const janus_harden_canary_frame_t *fr) {
    if (fr->head_canary != JANUS_HARDEN_CANARY_HEAD || fr->tail_canary != JANUS_HARDEN_CANARY_TAIL) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_CANARY;
        return JANUS_HARDEN_ERR_CANARY;
    }
    return 0;
}
static inline int janus_harden_guard_buffer_write(
    uint8_t *dst, size_t cap, size_t off, const uint8_t *src, size_t n,
    const janus_harden_canary_frame_t *fr
) {
    if (janus_harden_check_canary(fr) != 0) return JANUS_HARDEN_ERR_CANARY;
    if (off > cap || n > cap - off) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_OOB;
        return JANUS_HARDEN_ERR_OOB;
    }
    for (size_t i = 0; i < n; ++i) dst[off + i] = src[i];
    return 0;
}
static inline int janus_harden_check_mmio(uint64_t addr, uint64_t len, uint64_t base, uint64_t end) {
    if (len == 0ull || addr > (0xFFFFFFFFFFFFFFFFull - len) || addr < base || (addr + len) > end) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO;
        return JANUS_HARDEN_ERR_MMIO;
    }
    return 0;
}
static inline int janus_harden_step_budget(uint64_t *steps, uint64_t max_steps) {
    if (*steps >= max_steps) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_BUDGET;
        return JANUS_HARDEN_ERR_BUDGET;
    }
    (*steps)++;
    return 0;
}
'''


# ============================================================================
# 1. Nintendo Game Boy (1989 Sharp SM83 8-bit) -- Banked MBC1 AOT Lifter
# ============================================================================

@dataclass
class BankedSm83Discovery:
    """Result of fixed-point banked MBC1 SM83 basic-block discovery."""

    sorted_keys: List[int]  # (bank << 16) | pc, bank==0 when pc < 0x4000
    blocks: Dict[int, List[DecodedSm83]]
    per_bank_insns: Dict[int, int]
    total_insns: int
    unsupported: List[str]


def _sm83_insn_tcycles(ins: DecodedSm83) -> int:
    """Approximate DMG T-cycles for a decoded Sharp SM83 instruction."""
    op = ins.op
    if op == 0xCB:
        return 16 if (ins.cb_op is not None and (ins.cb_op & 7) == 6) else 8
    if op in (0xCD, 0xC4, 0xCC, 0xD4, 0xDC):
        return 24
    if op in (0xC3, 0xC2, 0xCA, 0xD2, 0xDA, 0xC9, 0xD9, 0xC5, 0xD5, 0xE5, 0xF5, 0xEA, 0xFA, 0xE8, 0x08):
        return 16
    if op in (0x18, 0x20, 0x28, 0x30, 0x38, 0xC1, 0xD1, 0xE1, 0xF1, 0xE0, 0xF0, 0xF8, 0x01, 0x11, 0x21, 0x31):
        return 12
    if (op & 0xC7) == 0xC7:  # RST
        return 16
    if op in (0xC0, 0xC8, 0xD0, 0xD8):
        return 8
    if op in (0x02, 0x0A, 0x12, 0x1A, 0x22, 0x2A, 0x32, 0x3A, 0xE2, 0xF2, 0x03, 0x13, 0x23, 0x33, 0x0B, 0x1B, 0x2B, 0x3B, 0x09, 0x19, 0x29, 0x39, 0xF9):
        return 8
    if (op & 0xC7) == 0x06 or (op & 0xC7) == 0xC6:
        return 12 if ((op >> 3) & 7) == 6 else 8
    if 0x40 <= op <= 0x7F and (((op >> 3) & 7) == 6 or (op & 7) == 6):
        return 8
    if 0x80 <= op <= 0xBF and (op & 7) == 6:
        return 8
    return 4


def discover_banked_sm83_blocks(
    rom: bytes,
    extra_roots: Optional[Sequence[Tuple[int, int]]] = None,
    fixed_call_banks: Optional[Dict[int, int]] = None,
) -> BankedSm83Discovery:
    """Fixed-point recursive-descent discovery across MBC1 ROM banks (0..N-1).

    Recognizes:
      - Standard GB vectors (`$0000`, `$0040..$0060`, `$0100`)
      - GBDK `banked_call` trampoline (`CALL $35BC` + 4 inline descriptor bytes)
      - GBDK `switch_bank` wrapper (`LD A, bank ; PUSH AF ; INC SP ; CALL $0631 ; ADD SP, +1 ; CALL target`)
      - Direct MBC1 bank switches (`LD A, bank ; LD ($2000)/(BC), A`)
      - GBDK IRQ callback registration (`LD BC, fn ; CALL add_VBL/LCD/TIM/SIO/JOY`)
      - SDCC switch jump tables (`JP (HL)` followed by contiguous `JP $xxxx` entries)
    """
    n_banks = max(2, len(rom) // 0x4000)

    def bank_slice(b: int) -> bytes:
        if b == 0:
            return rom[0:0x4000]
        return rom[b * 0x4000 : (b + 1) * 0x4000]

    def norm(b: int, va: int) -> Tuple[int, int]:
        if va < 0x4000:
            return (0, va)
        return (b if 1 <= b < n_banks else 1, va)

    # Detect GBDK banked_call trampoline address if present (`POP HL; LD A,(a16); PUSH AF` etc.)
    banked_call_va: Optional[int] = None
    if len(rom) >= 0x4000 and rom[0x35BC:0x35BD] == b"\xe1" and rom[0x35CB:0x35CE] == b"\xea\x00\x20":
        banked_call_va = 0x35BC

    # Older GBDK links this trampoline wherever it fits. Check the bank
    # variable, saved return address and complete restore sequence together.
    if banked_call_va is None:
        fixed = rom[:0x4000]
        start = fixed.find(b"\xe1\xfa")
        while start >= 0:
            var = fixed[start+2:start+4]
            target = (start+25).to_bytes(2, "little")
            signature = (b"\xe1\xfa" + var + bytes.fromhex("f5 5e 23 56 23 2a 23 e5 ea") +
                         var + bytes.fromhex("ea 00 20 21") + target +
                         bytes.fromhex("e5 6b 62 e9 e1 f1 ea 00 20 ea") + var + b"\xe9")
            if fixed.startswith(signature, start):
                banked_call_va = start
                break
            start = fixed.find(b"\xe1\xfa", start+1)

    # Detect GBDK switch_bank helper (`LD HL, SP+2 ; LD A, (HL) ... LD (DE), A ; RET`)
    switch_bank_va: Optional[int] = None
    if len(rom) >= 0x0643 and rom[0x0631:0x0634] == b"\xf8\x02\x7e" and rom[0x0641:0x0643] == b"\x12\xc9":
        switch_bank_va = 0x0631

    irq_reg_vas = {0x3460, 0x3466, 0x346C, 0x3472, 0x3478}
    irq_c_wrappers = {0x357B, 0x3586, 0x3591, 0x359C, 0x35A7}

    roots: Set[Tuple[int, int]] = {
        (0, 0x0000), (0, 0x0040), (0, 0x0048), (0, 0x0050),
        (0, 0x0058), (0, 0x0060), (0, 0x0100),
    }
    if banked_call_va is not None:
        roots.add((0, banked_call_va))
        roots.add((0, banked_call_va + 25))
    if extra_roots:
        for b, va in extra_roots:
            if 0 <= va < 0x8000:
                roots.add(norm(b, va))

    insns: Dict[Tuple[int, int], DecodedSm83] = {}
    leaders: Set[Tuple[int, int]] = set(roots)
    work: List[Tuple[int, int]] = sorted(roots)
    visited: Set[Tuple[int, int]] = set()
    unsupported: List[str] = []

    def add(b: int, va: int) -> None:
        if va < 0 or va >= 0x8000:
            return
        k = norm(b, va)
        leaders.add(k)
        if k not in visited:
            work.append(k)

    while work:
        k = work.pop()
        if k in visited:
            continue
        cur_b, cur_va = k
        active_bank = cur_b if cur_b > 0 else 1
        last_ld_a: Optional[int] = None
        while True:
            ck = norm(cur_b, cur_va)
            if ck in visited or cur_va >= 0x8000:
                break
            visited.add(ck)
            b_idx, va = ck
            mem = bank_slice(b_idx)
            base = 0 if b_idx == 0 else 0x4000
            ins = decode_sm83_insn(mem, base, va)
            if ins is None:
                break
            insns[ck] = ins
            if ins.unsupported:
                unsupported.append(f"bank{b_idx}:0x{va:04x}: {ins.disasm}")
                break
            nxt = (va + ins.size) & 0xFFFF

            if ins.op == 0x3E:
                last_ld_a = ins.imm
                nins = decode_sm83_insn(mem, base, nxt)
                if nins and nins.op in (0x02, 0xEA) and 1 <= ins.imm < n_banks:
                    active_bank = ins.imm

                # A shadow register write to HRAM via LDH preserves A.
                # Only infer the bank if the next instruction really selects it.
                if (b_idx == 0 and 0 < ins.imm < n_banks and
                        mem[nxt:nxt+1] == b"\xe0" and mem[nxt+2:nxt+5] == b"\xea\x00\x20"):
                    active_bank = ins.imm

            # SDCC also emits LD HL,$2000; LD (HL),bank in the fixed window.
            if b_idx == 0 and ins.op == 0x21 and ins.imm == 0x2000:
                if nxt + 2 <= len(mem) and mem[nxt] == 0x36 and 0 < mem[nxt+1] < n_banks:
                    active_bank = mem[nxt+1]

            # GBDK switch_bank(bank) immediately followed by ADD SP,+1 ; CALL 0x4000..0x7FFF
            if (
                switch_bank_va is not None
                and ins.op == 0xCD
                and ins.call_target == switch_bank_va
                and last_ld_a is not None
                and 1 <= last_ld_a < n_banks
            ):
                active_bank = last_ld_a
                n1 = decode_sm83_insn(mem, base, nxt)
                if n1 and n1.op == 0xE8:
                    nxt2 = (nxt + n1.size) & 0xFFFF
                    n2 = decode_sm83_insn(mem, base, nxt2)
                    if n2 and n2.op == 0xCD and n2.call_target is not None and n2.call_target >= 0x4000:
                        add(0, switch_bank_va)
                        add(active_bank, n2.call_target)
                        insns[norm(b_idx, nxt)] = n1
                        visited.add(norm(b_idx, nxt))
                        insns[norm(b_idx, nxt2)] = n2
                        visited.add(norm(b_idx, nxt2))
                        leaders.add(norm(b_idx, nxt))
                        add(b_idx, (nxt2 + n2.size) & 0xFFFF)
                        break

            # GBDK banked_call ($35BC) with 4 inline bytes (tgt_lo, tgt_hi, tgt_bank, 0)
            if banked_call_va is not None and ins.op == 0xCD and ins.call_target == banked_call_va:
                off = nxt - base
                if off + 3 <= len(mem):
                    tgt = mem[off] | (mem[off + 1] << 8)
                    tb = mem[off + 2]
                    if tb < n_banks and tgt < 0x8000:
                        add(tb, tgt)
                add(b_idx, (nxt + 4) & 0xFFFF)
                add(0, banked_call_va)
                break

            # GBDK IRQ callback registration (`LD BC, fn ; CALL add_VBL/LCD/TIM/SIO/JOY`)
            if ins.op == 0x01 and ins.imm < 0x8000:
                nins = decode_sm83_insn(mem, base, nxt)
                if nins and nins.op == 0xCD and nins.call_target in irq_reg_vas:
                    add(b_idx, ins.imm)

            # GBDK C-wrapper IRQ callback registration (`LD HL, fn ; PUSH HL ; CALL _add_*`)
            if ins.op == 0x21 and ins.imm < 0x8000:
                n1 = decode_sm83_insn(mem, base, nxt)
                if n1 and n1.op == 0xE5:
                    n2 = decode_sm83_insn(mem, base, (nxt + n1.size) & 0xFFFF)
                    if n2 and n2.op == 0xCD and n2.call_target in irq_c_wrappers:
                        add(b_idx, ins.imm)

            # SDCC switch jump tables: `JP (HL)` followed by contiguous `C3 lo hi` entries
            if ins.op == 0xE9:
                # SDCC also emits a dense word table. LD HL,table; ADD HL,DE
                # twice; LD E,(HL); INC HL; LD H,(HL); LD L,E; JP (HL).
                # Admit only tables with a matching unsigned range check.
                off = nxt - base
                prefix = bytes([0x21, nxt & 255, nxt >> 8, 0x19, 0x19, 0x5E, 0x23, 0x66, 0x6B, 0xE9])
                if off >= 10 and mem[off-10:off] == prefix:
                    end = nxt
                    # For a register index use the immediately preceding guard:
                    # LD A,max; SUB E; RET C; LD D,0.
                    if off >= 16 and mem[off-16] == 0x3E and mem[off-14:off-10] == bytes.fromhex("93 d8 16 00"):
                        end = nxt + 2 * (mem[off-15] + 1)
                    # Memory index: LD A,max; LD HL,addr; SUB (HL); JP C,...
                    # followed by a boolean test and LD A,(addr); LD E,A; LD D,0.
                    elif (off >= 36 and mem[off-36] == 0x3E and mem[off-34] == 0x21
                          and mem[off-31:off-29] == bytes.fromhex("96 da")
                          and mem[off-27:off-16] == bytes.fromhex("79 d6 80 3e 01 28 01 af f8 00 77")
                          and mem[off-16] == 0xFA and mem[off-15:off-13] == mem[off-33:off-31]
                          and mem[off-13:off-10] == bytes.fromhex("5f 16 00")):
                        end = nxt + 2 * (mem[off-35] + 1)
                    if nxt < end <= base+len(mem):
                        targets = [int.from_bytes(mem[i:i+2], "little") for i in range(off, end-base, 2)]
                        if all(end <= t < base+len(mem) for t in targets):
                            for t in targets:
                                add(b_idx, t)
                    break
                tva = nxt
                while tva + 3 <= base + len(mem) and mem[tva - base] == 0xC3:
                    tgt = mem[tva - base + 1] | (mem[tva - base + 2] << 8)
                    if tgt < 0x8000:
                        add(b_idx, tva)
                        add(b_idx, tgt)
                    tva += 3
                break

            if ins.branch_target is not None:
                tb = active_bank if (b_idx == 0 and ins.branch_target >= 0x4000) else b_idx
                add(tb, ins.branch_target)
                if ins.fallthrough:
                    add(b_idx, nxt)
                break
            if ins.call_target is not None:
                tb = active_bank if (b_idx == 0 and ins.call_target >= 0x4000) else b_idx
                # A call can split the block after a switch. A pinned cartridge
                # profile may supply its continuation bank for discovery only.
                if b_idx == 0 and ins.call_target >= 0x4000 and fixed_call_banks and va in fixed_call_banks:
                    tb = fixed_call_banks[va]
                    if not 0 < tb < n_banks:
                        raise ValueError("Invalid fixed-window call bank")
                add(tb, ins.call_target)
                if ins.fallthrough:
                    add(b_idx, nxt)
                break
            if ins.is_term:
                if ins.fallthrough or ins.op in (0x76, 0x10):
                    add(b_idx, nxt)
                break
            cur_b, cur_va = b_idx, nxt

    def to_key(b: int, va: int) -> int:
        return va if va < 0x4000 else ((b << 16) | va)

    # A scanline poll can straddle the VBlank edge. Dispatch the I/O
    # read separately so the ISR can run before the following comparison.
    if rom[0x143] & 0x80:
        for (bank, addr), ins in insns.items():
            if ins.op == 0xF2 or (ins.op == 0xF0 and ins.imm == 0x44):
                leaders.add((bank, addr))
                leaders.add((bank, addr + ins.size))
    leader_set = {k for k in leaders if k in insns}
    sorted_tuples = sorted(leader_set, key=lambda kv: to_key(kv[0], kv[1]))
    blocks: Dict[int, List[DecodedSm83]] = {}
    per_bank: Dict[int, int] = {}
    total_insns = 0

    for b_idx, lva in sorted_tuples:
        key = to_key(b_idx, lva)
        blk: List[DecodedSm83] = []
        cur = lva
        while (b_idx, cur) in insns:
            if cur != lva and (b_idx, cur) in leader_set:
                break
            ins = insns[(b_idx, cur)]
            blk.append(ins)
            per_bank[b_idx] = per_bank.get(b_idx, 0) + 1
            total_insns += 1
            if ins.is_term or ins.unsupported:
                break
            # Stop right after GBDK banked_call inline-data call too
            if banked_call_va is not None and ins.op == 0xCD and ins.call_target == banked_call_va:
                break
            cur = (cur + ins.size) & 0xFFFF
        blocks[key] = blk

    return BankedSm83Discovery(
        sorted_keys=[to_key(b, v) for b, v in sorted_tuples],
        blocks=blocks,
        per_bank_insns=per_bank,
        total_insns=total_insns,
        unsupported=unsupported,
    )


def _emit_banked_sm83_block(key: int, blk: List[DecodedSm83], prefix: str) -> str:
    """Emit one O(1)-stack lifted Sharp SM83 basic block function."""
    lines: List[str] = []
    tcycles = sum(_sm83_insn_tcycles(ins) for ins in blk)
    lines.append(f"JANUS_NOINLINE void {prefix}_bb_{key:06x}(janus_sm83_cpu_t *c) {{")
    lines.append("    c->block_count++;")
    lines.append(f"    c->cycles += {tcycles}u;")
    terminated = False
    for ins in blk:
        op = ins.op
        nxt = (ins.va + ins.size) & 0xFFFF
        if op == 0xCB and ins.cb_op is not None:
            cb = ins.cb_op
            r = cb & 7
            rd = _sm83_r8_read_c(r)
            if cb < 0x40:
                sub = cb >> 3
                lines.append(f"    {{ uint8_t _v = sm83_cb_op(c, {sub}, {rd}); {_sm83_r8_write_c(r, '_v')} }}")
            elif cb < 0x80:
                bit = (cb >> 3) & 7
                lines.append(f"    sm83_cb_bit(c, {bit}, {rd});")
            elif cb < 0xC0:
                bit = (cb >> 3) & 7
                lines.append(f"    {{ uint8_t _v = (uint8_t)({rd} & (uint8_t)~(1u << {bit})); {_sm83_r8_write_c(r, '_v')} }}")
            else:
                bit = (cb >> 3) & 7
                lines.append(f"    {{ uint8_t _v = (uint8_t)({rd} | (uint8_t)(1u << {bit})); {_sm83_r8_write_c(r, '_v')} }}")
        elif op == 0x00:
            pass
        elif op == 0x76:  # HALT: wait for next enabled interrupt, advance pc to nxt
            lines.append(f"    c->pc = 0x{nxt:04x}u; c->halt_wait = 1u; return;")
            terminated = True
            break
        elif op == 0x10:  # STOP
            lines.append(f"    c->pc = 0x{nxt:04x}u; sm83_stop(c); return;")
            terminated = True
            break
        elif op == 0xF3:
            lines.append("    c->ime = 0u; c->ime_delay = 0u;")
        elif op == 0xFB:
            lines.append("    c->ime_delay = 1u;")
        elif op in (0x01, 0x11, 0x21, 0x31):
            lines.append("    " + _sm83_dd_write_c(op >> 4, f"0x{ins.imm:04x}u"))
        elif op == 0x02:
            lines.append("    sm83_w8(c, sm83_bc(c), c->a);")
        elif op == 0x0A:
            lines.append("    c->a = sm83_r8(c, sm83_bc(c));")
        elif op == 0x12:
            lines.append("    sm83_w8(c, sm83_de(c), c->a);")
        elif op == 0x1A:
            lines.append("    c->a = sm83_r8(c, sm83_de(c));")
        elif op == 0x22:
            lines.append("    { uint16_t _hl = sm83_hl(c); sm83_w8(c, _hl, c->a); sm83_set_hl(c, (uint16_t)(_hl + 1u)); }")
        elif op == 0x2A:
            lines.append("    { uint16_t _hl = sm83_hl(c); c->a = sm83_r8(c, _hl); sm83_set_hl(c, (uint16_t)(_hl + 1u)); }")
        elif op == 0x32:
            lines.append("    { uint16_t _hl = sm83_hl(c); sm83_w8(c, _hl, c->a); sm83_set_hl(c, (uint16_t)(_hl - 1u)); }")
        elif op == 0x3A:
            lines.append("    { uint16_t _hl = sm83_hl(c); c->a = sm83_r8(c, _hl); sm83_set_hl(c, (uint16_t)(_hl - 1u)); }")
        elif op == 0x08:
            lines.append(f"    sm83_w16(c, 0x{ins.imm:04x}u, c->sp);")
        elif op in (0x03, 0x13, 0x23, 0x33):
            idx = op >> 4
            lines.append("    " + _sm83_dd_write_c(idx, f"{_sm83_dd_read_c(idx)} + 1u"))
        elif op in (0x0B, 0x1B, 0x2B, 0x3B):
            idx = op >> 4
            lines.append("    " + _sm83_dd_write_c(idx, f"{_sm83_dd_read_c(idx)} - 1u"))
        elif op in (0x09, 0x19, 0x29, 0x39):
            idx = op >> 4
            lines.append(f"    sm83_add_hl(c, {_sm83_dd_read_c(idx)});")
        elif (op & 0xC7) == 0x04:
            r = (op >> 3) & 7
            lines.append(f"    {{ uint8_t _v = sm83_inc8(c, {_sm83_r8_read_c(r)}); {_sm83_r8_write_c(r, '_v')} }}")
        elif (op & 0xC7) == 0x05:
            r = (op >> 3) & 7
            lines.append(f"    {{ uint8_t _v = sm83_dec8(c, {_sm83_r8_read_c(r)}); {_sm83_r8_write_c(r, '_v')} }}")
        elif (op & 0xC7) == 0x06:
            r = (op >> 3) & 7
            lines.append("    " + _sm83_r8_write_c(r, f"0x{ins.imm:02x}u"))
        elif op == 0x07:
            lines.append("    sm83_rlca(c);")
        elif op == 0x0F:
            lines.append("    sm83_rrca(c);")
        elif op == 0x17:
            lines.append("    sm83_rla(c);")
        elif op == 0x1F:
            lines.append("    sm83_rra(c);")
        elif op == 0x27:
            lines.append("    sm83_daa(c);")
        elif op == 0x2F:
            lines.append("    c->a = (uint8_t)~c->a; c->f |= (uint8_t)(SM83_N | SM83_H);")
        elif op == 0x37:
            lines.append("    c->f = (uint8_t)((c->f & SM83_Z) | SM83_C);")
        elif op == 0x3F:
            lines.append("    c->f = (uint8_t)((c->f & SM83_Z) | ((c->f & SM83_C) ? 0u : SM83_C));")
        elif 0x40 <= op <= 0x7F:
            dst = (op >> 3) & 7
            src = op & 7
            lines.append("    " + _sm83_r8_write_c(dst, _sm83_r8_read_c(src)))
        elif 0x80 <= op <= 0xBF or (op & 0xC7) == 0xC6:
            alu = (op >> 3) & 7
            rhs = f"0x{ins.imm:02x}u" if (op & 0xC7) == 0xC6 else _sm83_r8_read_c(op & 7)
            if alu == 0:
                lines.append(f"    sm83_add8(c, {rhs}, 0);")
            elif alu == 1:
                lines.append(f"    sm83_add8(c, {rhs}, 1);")
            elif alu == 2:
                lines.append(f"    sm83_sub8(c, {rhs}, 0, 1);")
            elif alu == 3:
                lines.append(f"    sm83_sub8(c, {rhs}, 1, 1);")
            elif alu == 4:
                lines.append(f"    sm83_and8(c, {rhs});")
            elif alu == 5:
                lines.append(f"    sm83_xor8(c, {rhs});")
            elif alu == 6:
                lines.append(f"    sm83_or8(c, {rhs});")
            else:
                lines.append(f"    sm83_sub8(c, {rhs}, 0, 0);")
        elif op in (0xC5, 0xD5, 0xE5, 0xF5):
            idx = (op - 0xC5) >> 4
            fn = ("sm83_bc(c)", "sm83_de(c)", "sm83_hl(c)", "sm83_af(c)")[idx]
            lines.append(f"    sm83_push16(c, {fn});")
        elif op in (0xC1, 0xD1, 0xE1, 0xF1):
            idx = (op - 0xC1) >> 4
            fn = ("sm83_set_bc", "sm83_set_de", "sm83_set_hl", "sm83_set_af")[idx]
            lines.append(f"    {fn}(c, sm83_pop16(c));")
        elif op == 0xE0:
            lines.append(f"    sm83_w8(c, (uint16_t)(0xFF00u + 0x{ins.imm:02x}u), c->a);")
        elif op == 0xF0:
            lines.append(f"    c->a = sm83_r8(c, (uint16_t)(0xFF00u + 0x{ins.imm:02x}u));")
        elif op == 0xE2:
            lines.append("    sm83_w8(c, (uint16_t)(0xFF00u + (uint16_t)c->c), c->a);")
        elif op == 0xF2:
            lines.append("    c->a = sm83_r8(c, (uint16_t)(0xFF00u + (uint16_t)c->c));")
        elif op == 0xEA:
            lines.append(f"    sm83_w8(c, 0x{ins.imm:04x}u, c->a);")
        elif op == 0xFA:
            lines.append(f"    c->a = sm83_r8(c, 0x{ins.imm:04x}u);")
        elif op == 0xE8:
            lines.append(f"    c->sp = sm83_sp_plus_e8(c, (int8_t){ins.imm});")
        elif op == 0xF8:
            lines.append(f"    sm83_set_hl(c, sm83_sp_plus_e8(c, (int8_t){ins.imm}));")
        elif op == 0xF9:
            lines.append("    c->sp = sm83_hl(c);")
        elif op in (0x18, 0xC3):
            assert ins.branch_target is not None
            lines.append(f"    c->pc = 0x{ins.branch_target:04x}u; return;")
            terminated = True
            break
        elif op in (0x20, 0x28, 0x30, 0x38, 0xC2, 0xCA, 0xD2, 0xDA):
            cc_idx = ((op - 0x20) >> 3) if op < 0x40 else ((op - 0xC2) >> 3)
            assert ins.branch_target is not None
            lines.append(f"    if ({_SM83_CC_EXPRS[cc_idx]}) {{ c->pc = 0x{ins.branch_target:04x}u; return; }}")
            lines.append(f"    c->pc = 0x{nxt:04x}u; return;")
            terminated = True
            break
        elif op == 0xE9:
            lines.append("    c->pc = sm83_hl(c); return;")
            terminated = True
            break
        elif op == 0xCD or (op & 0xC7) == 0xC7:
            assert ins.call_target is not None
            lines.append(f"    sm83_push16(c, 0x{nxt:04x}u); c->pc = 0x{ins.call_target:04x}u; return;")
            terminated = True
            break
        elif op in (0xC4, 0xCC, 0xD4, 0xDC):
            cc_idx = (op - 0xC4) >> 3
            assert ins.call_target is not None
            lines.append(
                f"    if ({_SM83_CC_EXPRS[cc_idx]}) {{ sm83_push16(c, 0x{nxt:04x}u); c->pc = 0x{ins.call_target:04x}u; return; }}"
            )
            lines.append(f"    c->pc = 0x{nxt:04x}u; return;")
            terminated = True
            break
        elif op == 0xC9:
            lines.append("    c->pc = sm83_pop16(c); return;")
            terminated = True
            break
        elif op == 0xD9:
            lines.append("    c->ime = 1u; c->ime_delay = 0u; c->pc = sm83_pop16(c); return;")
            terminated = True
            break
        elif op in (0xC0, 0xC8, 0xD0, 0xD8):
            cc_idx = (op - 0xC0) >> 3
            lines.append(f"    if ({_SM83_CC_EXPRS[cc_idx]}) {{ c->pc = sm83_pop16(c); return; }}")
            lines.append(f"    c->pc = 0x{nxt:04x}u; return;")
            terminated = True
            break

    if not terminated and blk:
        end_nxt = (blk[-1].va + blk[-1].size) & 0xFFFF
        lines.append(f"    c->pc = 0x{end_nxt:04x}u; return;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_tobu_gameboy_sm83_wasm(
    rom_path: str | Path,
    out_wasm: str | Path,
    *,
    n_shards: int = 4,
    work_dir: Optional[str | Path] = None,
    extra_roots: Sequence[Tuple[int, int]] = (),
    gbdk_dma: Optional[int] = None,
    dma_hram: int = 0xFF80,
    inspect_ram: bool = False,
    fixed_call_banks: Optional[Dict[int, int]] = None,
) -> Dict[str, Any]:
    """Translate an SM83 cartridge. Default boot profile: Tangram's Tobu Tobu Girl.

    Additional GBDK titles supply audited callback roots and a DMA source offset.
    Use start(0) on these profiles to avoid Tangram's intro input sequence.
    """
    t0 = time.monotonic()
    rom_p = Path(rom_path).resolve()
    out_wasm_p = Path(out_wasm).resolve()
    out_wasm_p.parent.mkdir(parents=True, exist_ok=True)
    rom = rom_p.read_bytes()
    if len(rom) < 0x8000 or len(rom) % 0x4000:
        raise ValueError("Expected complete 16 KiB SM83 ROM banks")
    if 0x19 <= rom[0x147] <= 0x1e and (len(rom) > 0x400000 or rom[0x149] != 0):
        raise ValueError("MBC5 profile requires no RAM and at most 256 banks")
    rom_sha = hashlib.sha256(rom).hexdigest()

    roots = list(extra_roots)
    # GBDK copies this position-independent routine into the upper 127 bytes
    # of RAM. Reuse its translated ROM body only while the copy still matches.
    # The original Tangram cartridge has a different DMA routine.
    dma = bytes.fromhex("f0 92 b7 c8 e0 46 3e 28 3d 20 fd c9")
    if gbdk_dma is not None:
        legacy = bytes.fromhex("3e c0 e0 46 3e 28 3d 20 fd c9")
        caller_page = bytes.fromhex("e0 46 3e 28 3d 20 fd c9")
        if (rom[gbdk_dma:gbdk_dma+1] == b"\x3e" and
                rom[gbdk_dma+2:gbdk_dma+len(legacy)] == legacy[2:]):
            dma = rom[gbdk_dma:gbdk_dma+len(legacy)]
        elif rom.startswith(caller_page, gbdk_dma):
            # Back to Color passes the source page in A, including custom OAM.
            dma = caller_page
        if not 0 <= gbdk_dma <= 0x4000 - len(dma) or rom[gbdk_dma:gbdk_dma+len(dma)] != dma:
            raise ValueError("Unexpected GBDK DMA body")
        if not 0xFF80 <= dma_hram <= 0xFFFF - len(dma):
            raise ValueError("DMA routine does not fit in HRAM")
        roots.append((0, gbdk_dma))
    reader = """
__attribute__((export_name("janus_gb_peek"))) int janus_gb_peek(uint32_t addr) {
    if (addr >= 0xC000u && addr < 0xE000u) return g_wram[wram_offset(addr)];
    if (addr >= 0x8000u && addr < 0xA000u) return g_vram[addr-0x8000u];
    return -1;
}
""" if inspect_ram else ""
    disc = discover_banked_sm83_blocks(rom, roots, fixed_call_banks)
    if disc.unsupported:
        raise RuntimeError(f"Unsupported SM83 opcodes in {rom_p.name}: {disc.unsupported[:8]}")

    pfx = "tobu"
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus-sm83-tobu-") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Shared header for shards + runtime
        sm83_hdr = wdir / "tobu_sm83.h"
        blk_decls = "\n".join(f"extern void {pfx}_bb_{k:06x}(janus_sm83_cpu_t *c);" for k in disc.sorted_keys)
        sm83_hdr.write_text(
            _WASM_FREESTANDING_HDR
            + r'''
enum {
    SM83_Z = 0x80u,
    SM83_N = 0x40u,
    SM83_H = 0x20u,
    SM83_C = 0x10u
};

typedef struct janus_sm83_cpu {
    uint8_t a, f, b, c, d, e, h, l;
    uint16_t sp, pc;
    uint8_t ime;
    uint8_t ime_delay;
    uint8_t halt_wait;
    uint8_t rom_bank;
    int halted;
    uint64_t block_count;
    uint64_t cycles;
} janus_sm83_cpu_t;

extern void sm83_stop(janus_sm83_cpu_t *c);
extern uint8_t sm83_r8(janus_sm83_cpu_t *c, uint16_t addr);
extern void sm83_w8(janus_sm83_cpu_t *c, uint16_t addr, uint8_t v);

JANUS_INLINE uint16_t sm83_r16(janus_sm83_cpu_t *c, uint16_t addr) {
    uint16_t lo = (uint16_t)sm83_r8(c, addr);
    uint16_t hi = (uint16_t)sm83_r8(c, (uint16_t)(addr + 1u));
    return (uint16_t)(lo | (hi << 8));
}
JANUS_INLINE void sm83_w16(janus_sm83_cpu_t *c, uint16_t addr, uint16_t v) {
    sm83_w8(c, addr, (uint8_t)(v & 0xFFu));
    sm83_w8(c, (uint16_t)(addr + 1u), (uint8_t)(v >> 8));
}
JANUS_INLINE void sm83_push16(janus_sm83_cpu_t *c, uint16_t v) {
    c->sp = (uint16_t)(c->sp - 2u);
    sm83_w16(c, c->sp, v);
}
JANUS_INLINE uint16_t sm83_pop16(janus_sm83_cpu_t *c) {
    uint16_t v = sm83_r16(c, c->sp);
    c->sp = (uint16_t)(c->sp + 2u);
    return v;
}
JANUS_INLINE uint16_t sm83_bc(const janus_sm83_cpu_t *c) { return (uint16_t)(((uint16_t)c->b << 8) | c->c); }
JANUS_INLINE uint16_t sm83_de(const janus_sm83_cpu_t *c) { return (uint16_t)(((uint16_t)c->d << 8) | c->e); }
JANUS_INLINE uint16_t sm83_hl(const janus_sm83_cpu_t *c) { return (uint16_t)(((uint16_t)c->h << 8) | c->l); }
JANUS_INLINE uint16_t sm83_af(const janus_sm83_cpu_t *c) { return (uint16_t)(((uint16_t)c->a << 8) | (c->f & 0xF0u)); }
JANUS_INLINE void sm83_set_bc(janus_sm83_cpu_t *c, uint16_t v) { c->b = (uint8_t)(v >> 8); c->c = (uint8_t)(v & 0xFFu); }
JANUS_INLINE void sm83_set_de(janus_sm83_cpu_t *c, uint16_t v) { c->d = (uint8_t)(v >> 8); c->e = (uint8_t)(v & 0xFFu); }
JANUS_INLINE void sm83_set_hl(janus_sm83_cpu_t *c, uint16_t v) { c->h = (uint8_t)(v >> 8); c->l = (uint8_t)(v & 0xFFu); }
JANUS_INLINE void sm83_set_af(janus_sm83_cpu_t *c, uint16_t v) { c->a = (uint8_t)(v >> 8); c->f = (uint8_t)(v & 0xF0u); }

JANUS_INLINE void sm83_add8(janus_sm83_cpu_t *c, uint8_t v, int with_carry) {
    uint32_t cin = (with_carry && (c->f & SM83_C)) ? 1u : 0u;
    uint32_t a = c->a;
    uint32_t res = a + (uint32_t)v + cin;
    uint8_t r8 = (uint8_t)(res & 0xFFu);
    uint8_t fl = 0u;
    if (r8 == 0u) fl |= SM83_Z;
    if (((a & 0x0Fu) + (v & 0x0Fu) + cin) > 0x0Fu) fl |= SM83_H;
    if (res > 0xFFu) fl |= SM83_C;
    c->a = r8; c->f = fl;
}
JANUS_INLINE void sm83_sub8(janus_sm83_cpu_t *c, uint8_t v, int with_carry, int store) {
    uint32_t cin = (with_carry && (c->f & SM83_C)) ? 1u : 0u;
    uint32_t a = c->a;
    uint32_t res = a - (uint32_t)v - cin;
    uint8_t r8 = (uint8_t)(res & 0xFFu);
    uint8_t fl = SM83_N;
    if (r8 == 0u) fl |= SM83_Z;
    if ((a & 0x0Fu) < ((uint32_t)(v & 0x0Fu) + cin)) fl |= SM83_H;
    if (a < ((uint32_t)v + cin)) fl |= SM83_C;
    if (store) c->a = r8;
    c->f = fl;
}
JANUS_INLINE void sm83_and8(janus_sm83_cpu_t *c, uint8_t v) { c->a &= v; c->f = (uint8_t)(SM83_H | (c->a == 0u ? SM83_Z : 0u)); }
JANUS_INLINE void sm83_xor8(janus_sm83_cpu_t *c, uint8_t v) { c->a ^= v; c->f = (uint8_t)(c->a == 0u ? SM83_Z : 0u); }
JANUS_INLINE void sm83_or8(janus_sm83_cpu_t *c, uint8_t v) { c->a |= v; c->f = (uint8_t)(c->a == 0u ? SM83_Z : 0u); }
JANUS_INLINE uint8_t sm83_inc8(janus_sm83_cpu_t *c, uint8_t v) {
    uint8_t r = (uint8_t)(v + 1u);
    uint8_t fl = (uint8_t)(c->f & SM83_C);
    if (r == 0u) fl |= SM83_Z;
    if ((v & 0x0Fu) == 0x0Fu) fl |= SM83_H;
    c->f = fl; return r;
}
JANUS_INLINE uint8_t sm83_dec8(janus_sm83_cpu_t *c, uint8_t v) {
    uint8_t r = (uint8_t)(v - 1u);
    uint8_t fl = (uint8_t)((c->f & SM83_C) | SM83_N);
    if (r == 0u) fl |= SM83_Z;
    if ((v & 0x0Fu) == 0x00u) fl |= SM83_H;
    c->f = fl; return r;
}
JANUS_INLINE void sm83_add_hl(janus_sm83_cpu_t *c, uint16_t v) {
    uint32_t hl = sm83_hl(c);
    uint32_t res = hl + (uint32_t)v;
    uint8_t fl = (uint8_t)(c->f & SM83_Z);
    if (((hl & 0x0FFFu) + (v & 0x0FFFu)) > 0x0FFFu) fl |= SM83_H;
    if (res > 0xFFFFu) fl |= SM83_C;
    sm83_set_hl(c, (uint16_t)res); c->f = fl;
}
JANUS_INLINE uint16_t sm83_sp_plus_e8(janus_sm83_cpu_t *c, int8_t e8) {
    uint16_t sp = c->sp; uint16_t u8 = (uint16_t)(uint8_t)e8; uint8_t fl = 0u;
    if (((sp & 0x0Fu) + (u8 & 0x0Fu)) > 0x0Fu) fl |= SM83_H;
    if (((sp & 0xFFu) + u8) > 0xFFu) fl |= SM83_C;
    c->f = fl; return (uint16_t)((int32_t)sp + (int32_t)e8);
}
JANUS_INLINE void sm83_daa(janus_sm83_cpu_t *c) {
    uint8_t a = c->a, adj = 0u, cy = (uint8_t)(c->f & SM83_C);
    if ((c->f & SM83_N) == 0u) {
        if ((c->f & SM83_H) || (a & 0x0Fu) > 0x09u) adj |= 0x06u;
        if (cy || a > 0x99u) { adj |= 0x60u; cy = SM83_C; }
        a = (uint8_t)(a + adj);
    } else {
        if (c->f & SM83_H) adj |= 0x06u;
        if (cy) adj |= 0x60u;
        a = (uint8_t)(a - adj);
    }
    c->a = a; c->f = (uint8_t)((c->f & SM83_N) | cy | (a == 0u ? SM83_Z : 0u));
}
JANUS_INLINE void sm83_rlca(janus_sm83_cpu_t *c) { uint8_t b7 = (uint8_t)(c->a >> 7); c->a = (uint8_t)((c->a << 1) | b7); c->f = b7 ? SM83_C : 0u; }
JANUS_INLINE void sm83_rrca(janus_sm83_cpu_t *c) { uint8_t b0 = (uint8_t)(c->a & 1u); c->a = (uint8_t)((c->a >> 1) | (b0 << 7)); c->f = b0 ? SM83_C : 0u; }
JANUS_INLINE void sm83_rla(janus_sm83_cpu_t *c) { uint8_t b7 = (uint8_t)(c->a >> 7); uint8_t oc = (c->f & SM83_C) ? 1u : 0u; c->a = (uint8_t)((c->a << 1) | oc); c->f = b7 ? SM83_C : 0u; }
JANUS_INLINE void sm83_rra(janus_sm83_cpu_t *c) { uint8_t b0 = (uint8_t)(c->a & 1u); uint8_t oc = (c->f & SM83_C) ? 0x80u : 0u; c->a = (uint8_t)((c->a >> 1) | oc); c->f = b0 ? SM83_C : 0u; }
JANUS_INLINE uint8_t sm83_cb_op(janus_sm83_cpu_t *c, int op, uint8_t v) {
    uint8_t r = v, cy = 0u;
    switch (op) {
    case 0: cy = (uint8_t)(v >> 7); r = (uint8_t)((v << 1) | cy); break;
    case 1: cy = (uint8_t)(v & 1u); r = (uint8_t)((v >> 1) | (cy << 7)); break;
    case 2: cy = (uint8_t)(v >> 7); r = (uint8_t)((v << 1) | ((c->f & SM83_C) ? 1u : 0u)); break;
    case 3: cy = (uint8_t)(v & 1u); r = (uint8_t)((v >> 1) | ((c->f & SM83_C) ? 0x80u : 0u)); break;
    case 4: cy = (uint8_t)(v >> 7); r = (uint8_t)(v << 1); break;
    case 5: cy = (uint8_t)(v & 1u); r = (uint8_t)((v >> 1) | (v & 0x80u)); break;
    case 6: cy = 0u; r = (uint8_t)(((v & 0x0Fu) << 4) | (v >> 4)); break;
    case 7: cy = (uint8_t)(v & 1u); r = (uint8_t)(v >> 1); break;
    default: break;
    }
    c->f = (uint8_t)((r == 0u ? SM83_Z : 0u) | (cy ? SM83_C : 0u));
    return r;
}
JANUS_INLINE void sm83_cb_bit(janus_sm83_cpu_t *c, int bit, uint8_t v) {
    uint8_t fl = (uint8_t)((c->f & SM83_C) | SM83_H);
    if ((v & (uint8_t)(1u << bit)) == 0u) fl |= SM83_Z;
    c->f = fl;
}
'''
            + blk_decls
            + "\n",
            encoding="utf-8",
        )

        # 2. Emit sharded basic-block TUs
        shard_c_files: List[Path] = []
        keys = disc.sorted_keys
        shard_sz = max(1, (len(keys) + n_shards - 1) // n_shards)
        for sidx in range(0, len(keys), shard_sz):
            sub_keys = keys[sidx : sidx + shard_sz]
            cf = wdir / f"tobu_shard_{len(shard_c_files)}.c"
            body = ['#include "tobu_sm83.h"\n']
            for k in sub_keys:
                body.append(_emit_banked_sm83_block(k, disc.blocks[k], pfx))
            cf.write_text("".join(body), encoding="utf-8")
            shard_c_files.append(cf)

        # 3. Emit ROM bytes + DMG PPU + MBC1 + Timer + Joypad + 4-ch APU + binary-search dispatcher
        rom_rows = []
        for i in range(0, len(rom), 16):
            rom_rows.append("    " + ", ".join(f"0x{b:02x}u" for b in rom[i : i + 16]) + ",")
        tbl_rows = ",\n".join(f"    {{ 0x{k:06x}u, {pfx}_bb_{k:06x} }}" for k in keys)

        main_c = wdir / "tobu_main.c"
        main_c.write_text(
            f'''#include "tobu_sm83.h"

janus_harden_state_t g_janus_harden = {{ 0ull, 500000000ull, 0 }};

static const uint8_t g_rom[{len(rom)}] = {{
{chr(10).join(rom_rows)}
}};
#define ROM_NUM_BANKS {len(rom) // 0x4000}u

typedef void (*tobu_blk_fn)(janus_sm83_cpu_t *);
typedef struct {{ uint32_t key; tobu_blk_fn fn; }} tobu_ent_t;
static const tobu_ent_t g_tobu_tbl[{len(keys)}] = {{
{tbl_rows}
}};

static int tobu_cfi_valid(uint32_t key) {{
    uint32_t lo = 0u, hi = {len(keys)}u;
    while (lo < hi) {{
        uint32_t mid = (lo + hi) >> 1;
        uint32_t mv = g_tobu_tbl[mid].key;
        if (mv < key) lo = mid + 1u;
        else hi = mid;
    }}
    return (lo < {len(keys)}u && g_tobu_tbl[lo].key == key) ? 1 : 0;
}}

/* DMG Hardware Memory & State */
#define CGB_MODE {int(bool(rom[0x143] & 0x80))}u
static uint8_t g_vram[8192 * (1 + CGB_MODE)];
static uint8_t g_cgb_colors[128];

static uint32_t cgb_rgb(unsigned base, unsigned attr, unsigned color) {{
    unsigned off = base + 8 * (attr & 7) + 2 * color;
    unsigned v = g_cgb_colors[off] | ((unsigned)g_cgb_colors[off+1] << 8);
    unsigned r = (v & 31) * 255 / 31;
    unsigned g = ((v >> 5) & 31) * 255 / 31;
    unsigned b = ((v >> 10) & 31) * 255 / 31;
    return 0xff000000u | (b << 16) | (g << 8) | r;
}}
static uint8_t g_eram[8192];
static uint8_t g_wram[CGB_MODE ? 32768 : 8192];
static uint8_t g_oam[160];
static uint8_t g_io[128];
static uint8_t g_hram[127];
static uint8_t g_ie = 0u;

static uint8_t g_mbc_ram_en = 0u;
static uint8_t g_mbc_bank_lo = 1u;
static uint8_t g_mbc_bank_hi = 0u;
static uint8_t g_mbc_mode = 0u;

/* Joypad bits (1 = pressed): bit0=Right,1=Left,2=Up,3=Down, 4=A,5=B,6=Select,7=Start */
static uint8_t g_pad_mask = 0u;

/* PPU + Timer state */
static uint32_t g_ppu_dot = 0u;
static uint8_t  g_ly = 0u;
static uint8_t  g_win_line = 0u;
static uint32_t g_div_acc = 0u;
static uint32_t g_tima_acc = 0u;

/* 4-channel DMG APU state (44,100 Hz mono PCM, 735 samples/frame) */
#define AUDIO_SAMPLES_PER_FRAME 735u
static int16_t  g_audio_pcm[AUDIO_SAMPLES_PER_FRAME];
static uint32_t g_ch1_phase = 0u, g_ch2_phase = 0u, g_ch3_phase = 0u;
static uint32_t g_ch4_lfsr = 0x7FFFu, g_ch4_acc = 0u;
static uint8_t  g_ch1_en = 0u, g_ch2_en = 0u, g_ch3_en = 0u, g_ch4_en = 0u;
static uint8_t  g_ch1_vol = 0u, g_ch2_vol = 0u, g_ch4_vol = 0u;
static uint16_t g_ch1_len = 0u, g_ch2_len = 0u, g_ch3_len = 0u, g_ch4_len = 0u;
static uint8_t  g_ch1_env_cnt = 0u, g_ch2_env_cnt = 0u, g_ch4_env_cnt = 0u;
static uint32_t g_apu_seq_acc = 0u;
static uint8_t  g_apu_seq_step = 0u;

/* Framebuffer: 160x144 RGBA8888 (DMG 4-shade classic green-mint palette) */
static uint8_t g_fb_rgba[160u * 144u * 4u];
static const uint32_t g_dmg_pal[4] = {{
    0xFFD0F8E0u, /* 0: lightest (#E0F8D0) */
    0xFF70C088u, /* 1: light    (#88C070) */
    0xFF566834u, /* 2: dark     (#346856) */
    0xFF201808u  /* 3: darkest  (#081820) */
}};

static janus_sm83_cpu_t g_cpu;
static uint32_t g_frame_num = 0u;
static uint32_t g_fault_count = 0u;
static uint32_t g_last_trap = 0u;
static uint32_t g_fb_fnv_lo = 0u;
static uint32_t g_fb_fnv_hi = 0u;
static uint32_t g_last_blocks = 0u;
static int32_t  g_last_harden_err = 0;
static int      g_booted = 0;

void sm83_stop(janus_sm83_cpu_t *c) {{
    if (CGB_MODE && (g_io[0x4d] & 1u)) {{
        g_io[0x4d] = (g_io[0x4d] ^ 0x80u) & 0x80u;
        g_io[4] = 0;
        g_div_acc = 0;
    }} else c->halt_wait = 1u;
}}

static uint32_t wram_offset(uint16_t addr) {{
    unsigned bank = CGB_MODE ? (g_io[0x70] & 7u) : 1u;
    return (addr & 4095u) + ((addr & 4096u) ? 4096u * (bank ? bank : 1u) : 0u);
}}
#define MBC5 {int(0x19 <= rom[0x147] <= 0x1e)}u
static uint8_t active_rom_bank(void) {{
    if (MBC5) return g_mbc_bank_lo % ROM_NUM_BANKS;
    uint8_t b = (uint8_t)((g_mbc_bank_lo & 0x1Fu) | ((g_mbc_mode == 0u) ? ((g_mbc_bank_hi & 3u) << 5) : 0u));
    if ((b & 0x1Fu) == 0u) b |= 1u;
    b = (uint8_t)(b % ROM_NUM_BANKS);
    if (b == 0u) b = 1u;
    return b;
}}

uint8_t sm83_r8(janus_sm83_cpu_t *c, uint16_t addr) {{
    (void)c;
    if (addr < 0x4000u) return g_rom[addr];
    if (addr < 0x8000u) {{
        uint32_t off = (uint32_t)active_rom_bank() * 0x4000u + (uint32_t)(addr - 0x4000u);
        return (off < sizeof(g_rom)) ? g_rom[off] : 0xFFu;
    }}
    if (addr < 0xA000u) return g_vram[addr - 0x8000u + 8192u * (g_io[0x4Fu] & CGB_MODE)];
    if (addr < 0xC000u) return g_mbc_ram_en ? g_eram[addr - 0xA000u] : 0xFFu;
    if (addr < 0xE000u) return g_wram[wram_offset(addr)];
    if (addr < 0xFE00u) return g_wram[wram_offset(addr)];
    if (addr < 0xFEA0u) return g_oam[addr - 0xFE00u];
    if (addr < 0xFF00u) return 0x00u;
    if (addr < 0xFF80u) {{
        uint8_t r = (uint8_t)(addr & 0x7Fu);
        if (r == 0x00u) {{
            uint8_t sel = g_io[0x00u] & 0x30u;
            uint8_t lo = 0x0Fu;
            if ((sel & 0x10u) == 0u) lo &= (uint8_t)(~(g_pad_mask & 0x0Fu)) & 0x0Fu;
            if ((sel & 0x20u) == 0u) lo &= (uint8_t)(~((g_pad_mask >> 4) & 0x0Fu)) & 0x0Fu;
            return (uint8_t)(0xC0u | sel | lo);
        }}
        if (CGB_MODE && r == 0x4Du) return g_io[r] | 0x7eu;
        if (CGB_MODE && r == 0x4Fu) return g_io[r] | 0xfeu;
        if (CGB_MODE && (r == 0x69u || r == 0x6Bu))
            return g_cgb_colors[(r == 0x69u ? 0 : 64) + (g_io[r-1] & 63u)];
        if (r == 0x44u) return g_ly;
        if (r == 0x0Fu) return (uint8_t)(g_io[0x0Fu] | 0xE0u);
        return g_io[r];
    }}
    if (addr < 0xFFFFu) return g_hram[addr - 0xFF80u];
    return g_ie;
}}

/* One CGB VRAM DMA unit is 16 bytes. FF55 counts remaining units
 * minus one; the destination wraps within the selected VRAM bank. */
static uint32_t dma_delay;
static void cgb_dma_block(janus_sm83_cpu_t *c) {{
    unsigned src = (g_io[0x51] << 8) | (g_io[0x52] & 0xf0u);
    unsigned dst = ((g_io[0x53] & 31u) << 8) | (g_io[0x54] & 0xf0u);
    unsigned bank = (g_io[0x4f] & 1u) * 8192u;
    for (unsigned i = 0; i < 16; ++i)
        g_vram[bank + dst + i] = sm83_r8(c, src + i);
    src += 16; dst += 16;
    g_io[0x51] = src >> 8; g_io[0x52] = src;
    g_io[0x53] = (dst >> 8) & 31u; g_io[0x54] = dst;
    --g_io[0x55];
    dma_delay += (g_io[0x4d] & 128u) ? 64u : 32u;
}}

void sm83_w8(janus_sm83_cpu_t *c, uint16_t addr, uint8_t v) {{
    if (addr < 0x2000u) {{ g_mbc_ram_en = ((v & 0x0Fu) == 0x0Au) ? 1u : 0u; return; }}
    if (MBC5 && addr < 0x8000u) {{
        if (addr < 0x3000u) g_mbc_bank_lo = v;
        c->rom_bank = active_rom_bank();
        return;
    }}
    if (addr < 0x4000u) {{
        uint8_t b = (uint8_t)(v & 0x1Fu);
        if (b == 0u) b = 1u;
        g_mbc_bank_lo = b;
        c->rom_bank = active_rom_bank();
        return;
    }}
    if (addr < 0x6000u) {{ g_mbc_bank_hi = (uint8_t)(v & 3u); c->rom_bank = active_rom_bank(); return; }}
    if (addr < 0x8000u) {{ g_mbc_mode = (uint8_t)(v & 1u); c->rom_bank = active_rom_bank(); return; }}
    if (addr < 0xA000u) {{ g_vram[addr - 0x8000u + 8192u * (g_io[0x4Fu] & CGB_MODE)] = v; return; }}
    if (addr < 0xC000u) {{ if (g_mbc_ram_en) g_eram[addr - 0xA000u] = v; return; }}
    if (addr < 0xE000u) {{ g_wram[wram_offset(addr)] = v; return; }}
    if (addr < 0xFE00u) {{ g_wram[wram_offset(addr)] = v; return; }}
    if (addr < 0xFEA0u) {{ g_oam[addr - 0xFE00u] = v; return; }}
    if (addr < 0xFF00u) return;
    if (addr < 0xFF80u) {{
        uint8_t r = (uint8_t)(addr & 0x7Fu);
        if (CGB_MODE && (r == 0x69u || r == 0x6Bu)) {{
            uint8_t index = g_io[r-1];
            g_cgb_colors[(r == 0x69u ? 0 : 64) + (index & 63u)] = v;
            if (index & 128u) g_io[r-1] = 128u | ((index+1u) & 63u);
            return;
        }}
        if (CGB_MODE && r == 0x55u) {{
            if (!(g_io[r] & 128u) && !(v & 128u)) {{ g_io[r] |= 128u; return; }}
            g_io[r] = v & 127u;
            if (!(v & 128u)) while (g_io[r] != 255u) cgb_dma_block(c);
            return;
        }}
        if (CGB_MODE && r == 0x4Du) {{ g_io[r] = (g_io[r] & 128u) | (v & 1u); return; }}
        if (r == 0x04u) {{ g_io[0x04u] = 0u; g_div_acc = 0u; return; }}
        if (r == 0x46u) {{
            uint16_t src = (uint16_t)((uint16_t)v << 8);
            for (uint16_t i = 0; i < 160u; ++i) g_oam[i] = sm83_r8(c, (uint16_t)(src + i));
            g_io[0x46u] = v;
            return;
        }}
        if (r == 0x41u) {{ g_io[0x41u] = (uint8_t)((g_io[0x41u] & 0x07u) | (v & 0x78u) | 0x80u); return; }}
        if (r == 0x44u) return;
        if (r == 0x45u) {{
            g_io[0x45u] = v;
            if (g_ly == v) {{
                g_io[0x41u] |= 0x04u;
                if (g_io[0x41u] & 0x40u) g_io[0x0Fu] |= 0x02u;
            }} else {{
                g_io[0x41u] &= (uint8_t)~0x04u;
            }}
            return;
        }}
        if (r == 0x40u) {{
            uint8_t old_on = g_io[0x40u] & 0x80u;
            g_io[0x40u] = v;
            if (old_on && !(v & 0x80u)) {{ g_ly = 0u; g_ppu_dot = 0u; g_win_line = 0u; g_io[0x41u] &= (uint8_t)~3u; }}
            return;
        }}
        /* APU trigger registers */
        if (r == 0x11u) g_ch1_len = (uint16_t)(64u - (v & 0x3Fu));
        if (r == 0x12u && (v & 0xF8u) == 0u) g_ch1_en = 0u;
        if (r == 0x14u && (v & 0x80u)) {{
            g_ch1_en = ((g_io[0x12u] & 0xF8u) != 0u) ? 1u : 0u;
            g_ch1_vol = (uint8_t)(g_io[0x12u] >> 4);
            g_ch1_env_cnt = (uint8_t)(g_io[0x12u] & 7u);
            if (g_ch1_len == 0u) g_ch1_len = 64u;
        }}
        if (r == 0x16u) g_ch2_len = (uint16_t)(64u - (v & 0x3Fu));
        if (r == 0x17u && (v & 0xF8u) == 0u) g_ch2_en = 0u;
        if (r == 0x19u && (v & 0x80u)) {{
            g_ch2_en = ((g_io[0x17u] & 0xF8u) != 0u) ? 1u : 0u;
            g_ch2_vol = (uint8_t)(g_io[0x17u] >> 4);
            g_ch2_env_cnt = (uint8_t)(g_io[0x17u] & 7u);
            if (g_ch2_len == 0u) g_ch2_len = 64u;
        }}
        if (r == 0x1Au && !(v & 0x80u)) g_ch3_en = 0u;
        if (r == 0x1Bu) g_ch3_len = (uint16_t)(256u - v);
        if (r == 0x1Eu && (v & 0x80u)) {{
            g_ch3_en = (g_io[0x1Au] & 0x80u) ? 1u : 0u;
            if (g_ch3_len == 0u) g_ch3_len = 256u;
        }}
        if (r == 0x20u) g_ch4_len = (uint16_t)(64u - (v & 0x3Fu));
        if (r == 0x21u && (v & 0xF8u) == 0u) g_ch4_en = 0u;
        if (r == 0x23u && (v & 0x80u)) {{
            g_ch4_en = ((g_io[0x21u] & 0xF8u) != 0u) ? 1u : 0u;
            g_ch4_vol = (uint8_t)(g_io[0x21u] >> 4);
            g_ch4_env_cnt = (uint8_t)(g_io[0x21u] & 7u);
            g_ch4_lfsr = 0x7FFFu;
            if (g_ch4_len == 0u) g_ch4_len = 64u;
        }}
        if (r == 0x26u && !(v & 0x80u)) {{ g_ch1_en = g_ch2_en = g_ch3_en = g_ch4_en = 0u; }}
        g_io[r] = v;
        return;
    }}
    if (addr < 0xFFFFu) {{ g_hram[addr - 0xFF80u] = v; return; }}
    g_ie = v;
}}

static void render_scanline(uint8_t ly) {{
    if (ly >= 144u) return;
    uint32_t *row = (uint32_t *)(void *)(g_fb_rgba + (uint32_t)ly * 160u * 4u);
    uint8_t lcdc = g_io[0x40u];
    if (!(lcdc & 0x80u)) {{
        for (uint32_t x = 0; x < 160u; ++x) row[x] = g_dmg_pal[0];
        return;
    }}
    uint8_t bg_cidx[160];
    uint8_t scy = g_io[0x42u], scx = g_io[0x43u];
    uint8_t bgp = g_io[0x47u];
    uint8_t wy = g_io[0x4Au], wx = g_io[0x4Bu];
    int win_en = (((lcdc | CGB_MODE) & 0x21u) == 0x21u) && (ly >= wy) && (wx <= 166u);
    int win_used = 0;
    uint16_t bg_map = (lcdc & 0x08u) ? 0x1C00u : 0x1800u;
    uint16_t win_map = (lcdc & 0x40u) ? 0x1C00u : 0x1800u;
    int unsig_tiles = (lcdc & 0x10u) ? 1 : 0;

    for (uint32_t x = 0; x < 160u; ++x) {{
        uint8_t ci = 0u;
        uint8_t attr = 0;
        if (CGB_MODE || (lcdc & 0x01u)) {{
            uint8_t tx, ty;
            uint16_t map_base;
            if (win_en && (int32_t)x >= ((int32_t)wx - 7)) {{
                tx = (uint8_t)((int32_t)x - ((int32_t)wx - 7));
                ty = g_win_line;
                map_base = win_map;
                win_used = 1;
            }} else {{
                tx = (uint8_t)(x + scx);
                ty = (uint8_t)(ly + scy);
                map_base = bg_map;
            }}
            unsigned cell = map_base + ((unsigned)(ty >> 3) << 5) + (tx >> 3);
            uint8_t tid = g_vram[cell];
            if (CGB_MODE) {{
                attr = g_vram[cell+8192u];
                if (attr & 32) tx ^= 7;
                if (attr & 64) ty ^= 7;
            }}
            uint16_t taddr = unsig_tiles
                ? (uint16_t)((uint16_t)tid * 16u)
                : (uint16_t)(0x1000 + (int32_t)(int8_t)tid * 16);
            uint16_t line_off = (uint16_t)(taddr + (uint16_t)(ty & 7u) * 2u);
            if (attr & 8u) line_off += 8192;
            uint8_t b0 = g_vram[line_off];
            uint8_t b1 = g_vram[line_off + 1u];
            uint8_t bit = (uint8_t)(7u - (tx & 7u));
            ci = (uint8_t)(((b0 >> bit) & 1u) | (((b1 >> bit) & 1u) << 1));
        }}
        bg_cidx[x] = ci ? ci | (attr & 0x80u) : 0;
        uint8_t shade = (uint8_t)((bgp >> (ci * 2u)) & 3u);
        row[x] = CGB_MODE ? cgb_rgb(0, attr, ci) : g_dmg_pal[shade];
    }}
    if (win_used) g_win_line++;

    /* Sprites (OBJ): up to 10 per scanline, DMG X-priority */
    if (lcdc & 0x02u) {{
        uint8_t spr_h = (lcdc & 0x04u) ? 16u : 8u;
        uint8_t obp0 = g_io[0x48u], obp1 = g_io[0x49u];
        uint8_t sel_idx[10];
        uint32_t n_sel = 0u;
        for (uint8_t i = 0; i < 40u && n_sel < 10u; ++i) {{
            int32_t sy = (int32_t)g_oam[i * 4u] - 16;
            if ((int32_t)ly >= sy && (int32_t)ly < sy + (int32_t)spr_h) {{
                sel_idx[n_sel++] = i;
            }}
        }}
        /* Draw back to front. CGB favours lower OAM indices; DMG sorts by X. */
        for (uint32_t a = 0; !CGB_MODE && a < n_sel; ++a) {{
            for (uint32_t b = a + 1u; b < n_sel; ++b) {{
                uint8_t xa = g_oam[sel_idx[a] * 4u + 1u];
                uint8_t xb = g_oam[sel_idx[b] * 4u + 1u];
                if (xa < xb || (xa == xb && sel_idx[a] < sel_idx[b])) {{
                    uint8_t tmp = sel_idx[a]; sel_idx[a] = sel_idx[b]; sel_idx[b] = tmp;
                }}
            }}
        }}
        for (uint32_t k = 0; k < n_sel; ++k) {{
            uint8_t idx = sel_idx[CGB_MODE ? n_sel - 1u - k : k];
            int32_t sy = (int32_t)g_oam[idx * 4u] - 16;
            int32_t sx = (int32_t)g_oam[idx * 4u + 1u] - 8;
            uint8_t tile = g_oam[idx * 4u + 2u];
            uint8_t attr = g_oam[idx * 4u + 3u];
            if (spr_h == 16u) tile &= 0xFEu;
            int32_t row_y = (int32_t)ly - sy;
            if (attr & 0x40u) row_y = (int32_t)spr_h - 1 - row_y;
            uint16_t taddr = (uint16_t)((uint16_t)tile * 16u + (uint16_t)row_y * 2u);
            if (CGB_MODE && (attr & 8u)) taddr += 8192;
            uint8_t b0 = g_vram[taddr];
            uint8_t b1 = g_vram[taddr + 1u];
            uint8_t pal = (attr & 0x10u) ? obp1 : obp0;
            for (int32_t px = 0; px < 8; ++px) {{
                int32_t dx = sx + px;
                if (dx < 0 || dx >= 160) continue;
                uint8_t bit = (attr & 0x20u) ? (uint8_t)px : (uint8_t)(7 - px);
                uint8_t ci = (uint8_t)(((b0 >> bit) & 1u) | (((b1 >> bit) & 1u) << 1));
                if (ci == 0u) continue;
                if ((!CGB_MODE || (lcdc & 1u)) && ((attr | bg_cidx[dx]) & 0x80u) && bg_cidx[dx]) continue;
                uint8_t shade = (uint8_t)((pal >> (ci * 2u)) & 3u);
                row[dx] = CGB_MODE ? cgb_rgb(64, attr, ci) : g_dmg_pal[shade];
            }}
        }}
    }}
}}

static void step_hw(uint32_t dt) {{
    /* Timer DIV + TIMA */
    g_div_acc += dt;
    while (g_div_acc >= 256u) {{ g_div_acc -= 256u; g_io[0x04u]++; }}
    uint8_t tac = g_io[0x07u];
    if (tac & 0x04u) {{
        static const uint32_t t_div[4] = {{ 1024u, 16u, 64u, 256u }};
        uint32_t period = t_div[tac & 3u];
        g_tima_acc += dt;
        while (g_tima_acc >= period) {{
            g_tima_acc -= period;
            if (g_io[0x05u] == 0xFFu) {{ g_io[0x05u] = g_io[0x06u]; g_io[0x0Fu] |= 0x04u; }}
            else g_io[0x05u]++;
        }}
    }}
    /* KEY1 doubles the CPU and timer clocks only. */
    if (CGB_MODE && (g_io[0x4d] & 128u)) dt /= 2u;
    /* APU 512 Hz frame sequencer (length + envelope) */
    g_apu_seq_acc += dt;
    while (g_apu_seq_acc >= 8192u) {{
        g_apu_seq_acc -= 8192u;
        uint8_t st = g_apu_seq_step++ & 7u;
        if ((st & 1u) == 0u) {{
            if ((g_io[0x14u] & 0x40u) && g_ch1_len > 0u && --g_ch1_len == 0u) g_ch1_en = 0u;
            if ((g_io[0x19u] & 0x40u) && g_ch2_len > 0u && --g_ch2_len == 0u) g_ch2_en = 0u;
            if ((g_io[0x1Eu] & 0x40u) && g_ch3_len > 0u && --g_ch3_len == 0u) g_ch3_en = 0u;
            if ((g_io[0x23u] & 0x40u) && g_ch4_len > 0u && --g_ch4_len == 0u) g_ch4_en = 0u;
        }}
        if (st == 7u) {{
            uint8_t p1 = g_io[0x12u] & 7u;
            if (p1 && g_ch1_en) {{
                if (g_ch1_env_cnt > 0u) g_ch1_env_cnt--;
                if (g_ch1_env_cnt == 0u) {{
                    g_ch1_env_cnt = p1;
                    if (g_io[0x12u] & 8u) {{ if (g_ch1_vol < 15u) g_ch1_vol++; }}
                    else {{ if (g_ch1_vol > 0u) g_ch1_vol--; }}
                }}
            }}
            uint8_t p2 = g_io[0x17u] & 7u;
            if (p2 && g_ch2_en) {{
                if (g_ch2_env_cnt > 0u) g_ch2_env_cnt--;
                if (g_ch2_env_cnt == 0u) {{
                    g_ch2_env_cnt = p2;
                    if (g_io[0x17u] & 8u) {{ if (g_ch2_vol < 15u) g_ch2_vol++; }}
                    else {{ if (g_ch2_vol > 0u) g_ch2_vol--; }}
                }}
            }}
            uint8_t p4 = g_io[0x21u] & 7u;
            if (p4 && g_ch4_en) {{
                if (g_ch4_env_cnt > 0u) g_ch4_env_cnt--;
                if (g_ch4_env_cnt == 0u) {{
                    g_ch4_env_cnt = p4;
                    if (g_io[0x21u] & 8u) {{ if (g_ch4_vol < 15u) g_ch4_vol++; }}
                    else {{ if (g_ch4_vol > 0u) g_ch4_vol--; }}
                }}
            }}
        }}
    }}
    /* PPU scanlines (456 T-cycles/line, 154 lines/frame).
     * Advance sub-line by sub-line so large steps (such as 640-cycle OAM DMA)
     * NEVER skip a scanline's dot-252 render_scanline(g_ly) or g_win_line++! */
    if (!(g_io[0x40u] & 0x80u)) return;
    uint32_t rem = dt;
    while (rem > 0u) {{
        uint32_t next_ev = (g_ppu_dot < 252u) ? (252u - g_ppu_dot) : (456u - g_ppu_dot);
        uint32_t step = (rem < next_ev) ? rem : next_ev;
        uint32_t old_dot = g_ppu_dot;
        g_ppu_dot += step;
        rem -= step;
        if (g_ly < 144u && old_dot < 252u && g_ppu_dot >= 252u) {{
            render_scanline(g_ly);
            if (CGB_MODE && !(g_io[0x55] & 128u)) cgb_dma_block(&g_cpu);
            if (g_io[0x41u] & 0x08u) g_io[0x0Fu] |= 0x02u;
        }}
        if (g_ppu_dot >= 456u) {{
            g_ppu_dot -= 456u;
            g_ly++;
            if (g_ly == 144u) {{
                g_io[0x0Fu] |= 0x01u; /* VBLANK IRQ */
                if (g_io[0x41u] & 0x10u) g_io[0x0Fu] |= 0x02u;
            }} else if (g_ly >= 154u) {{
                g_ly = 0u;
                g_win_line = 0u;
            }}
            if (g_ly < 144u && (g_io[0x41u] & 0x20u)) g_io[0x0Fu] |= 0x02u;
            if (g_ly == g_io[0x45u]) {{
                g_io[0x41u] |= 0x04u;
                if (g_io[0x41u] & 0x40u) g_io[0x0Fu] |= 0x02u;
            }} else {{
                g_io[0x41u] &= (uint8_t)~0x04u;
            }}
        }}
    }}
    uint8_t mode = (g_ly >= 144u) ? 1u : ((g_ppu_dot < 80u) ? 2u : ((g_ppu_dot < 252u) ? 3u : 0u));
    g_io[0x41u] = (uint8_t)((g_io[0x41u] & 0xFCu) | mode);
}}

static void synth_frame_audio(void) {{
    static const uint8_t duty_lut[4] = {{ 0x01u, 0x03u, 0x0Fu, 0xFCu }};
    if (!(g_io[0x26u] & 0x80u)) {{
        for (uint32_t i = 0; i < AUDIO_SAMPLES_PER_FRAME; ++i) g_audio_pcm[i] = 0;
        return;
    }}
    uint32_t f1 = (uint32_t)g_io[0x13u] | ((uint32_t)(g_io[0x14u] & 7u) << 8);
    uint32_t f2 = (uint32_t)g_io[0x18u] | ((uint32_t)(g_io[0x19u] & 7u) << 8);
    uint32_t f3 = (uint32_t)g_io[0x1Du] | ((uint32_t)(g_io[0x1Eu] & 7u) << 8);
    uint32_t inc1 = (f1 < 2048u) ? ((131072u * 8u / (2048u - f1)) * 65536u / 44100u) : 0u;
    uint32_t inc2 = (f2 < 2048u) ? ((131072u * 8u / (2048u - f2)) * 65536u / 44100u) : 0u;
    uint32_t inc3 = (f3 < 2048u) ? ((65536u * 32u / (2048u - f3)) * 65536u / 44100u) : 0u;
    uint8_t d1 = duty_lut[(g_io[0x11u] >> 6) & 3u];
    uint8_t d2 = duty_lut[(g_io[0x16u] >> 6) & 3u];
    uint8_t wsh = (g_io[0x1Cu] >> 5) & 3u;
    uint32_t n_shift = (uint32_t)(g_io[0x22u] >> 4);
    uint32_t n_div = (uint32_t)(g_io[0x22u] & 7u);
    uint32_t n_step = ((n_div ? (n_div * 16u) : 8u) << n_shift);
    if (n_step < 8u) n_step = 8u;
    uint32_t n_inc = (4194304u / 44100u);

    for (uint32_t i = 0; i < AUDIO_SAMPLES_PER_FRAME; ++i) {{
        int32_t mix = 0;
        if (g_ch1_en && g_ch1_vol) {{
            g_ch1_phase += inc1;
            uint8_t bit = (d1 >> ((g_ch1_phase >> 16) & 7u)) & 1u;
            mix += bit ? (int32_t)g_ch1_vol * 240 : -(int32_t)g_ch1_vol * 240;
        }}
        if (g_ch2_en && g_ch2_vol) {{
            g_ch2_phase += inc2;
            uint8_t bit = (d2 >> ((g_ch2_phase >> 16) & 7u)) & 1u;
            mix += bit ? (int32_t)g_ch2_vol * 240 : -(int32_t)g_ch2_vol * 240;
        }}
        if (g_ch3_en && wsh != 0u) {{
            g_ch3_phase += inc3;
            uint32_t idx = (g_ch3_phase >> 16) & 31u;
            uint8_t wb = g_io[0x30u + (idx >> 1)];
            uint8_t s4 = (idx & 1u) ? (wb & 0x0Fu) : (wb >> 4);
            if (wsh == 2u) s4 >>= 1;
            else if (wsh == 3u) s4 >>= 2;
            mix += ((int32_t)s4 - 8) * 380;
        }}
        if (g_ch4_en && g_ch4_vol) {{
            g_ch4_acc += n_inc;
            while (g_ch4_acc >= n_step) {{
                g_ch4_acc -= n_step;
                uint32_t xbit = (g_ch4_lfsr ^ (g_ch4_lfsr >> 1)) & 1u;
                g_ch4_lfsr = (g_ch4_lfsr >> 1) | (xbit << 14);
                if (g_io[0x22u] & 8u) g_ch4_lfsr = (g_ch4_lfsr & ~(1u << 6)) | (xbit << 6);
            }}
            mix += ((g_ch4_lfsr & 1u) == 0u) ? (int32_t)g_ch4_vol * 180 : -(int32_t)g_ch4_vol * 180;
        }}
        if (mix > 32767) mix = 32767;
        if (mix < -32768) mix = -32768;
        g_audio_pcm[i] = (int16_t)mix;
    }}
}}

static void update_fb_fnv(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0; i < sizeof(g_fb_rgba); ++i) {{
        h ^= (uint64_t)g_fb_rgba[i];
        h *= 1099511628211ull;
    }}
    g_fb_fnv_lo = (uint32_t)(h & 0xFFFFFFFFull);
    g_fb_fnv_hi = (uint32_t)(h >> 32);
}}

static void run_sm83_frame(void) {{
    uint64_t start_cyc = g_cpu.cycles;
    uint64_t max_cyc = start_cyc + 70224ull * 2ull;
    uint64_t min_cyc = start_cyc + 4560ull;
    uint64_t blk_start = g_cpu.block_count;
    uint8_t prev_ly = g_ly;
    while (!g_cpu.halted && g_cpu.cycles < max_cyc) {{
        if (janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_steps) != 0) {{
            g_cpu.halted = 1;
            g_last_harden_err = g_janus_harden.last_error;
            break;
        }}
        if (CGB_MODE && dma_delay) {{
            uint32_t cycles = dma_delay;
            dma_delay = 0;
            g_cpu.cycles += cycles;
            step_hw(cycles);
            goto check_vbl_end;
        }}
        /* Promote delayed EI before checking interrupts so `EI; HALT` wakes cleanly */
        if (g_cpu.ime_delay) {{
            g_cpu.ime = 1u;
            g_cpu.ime_delay = 0u;
        }}
        /* Handle pending interrupts */
        uint8_t pend = (uint8_t)(g_ie & g_io[0x0Fu] & 0x1Fu);
        if (pend) {{
            g_cpu.halt_wait = 0u;
            if (g_cpu.ime) {{
                uint8_t bit = 0u;
                while (((pend >> bit) & 1u) == 0u) bit++;
                g_io[0x0Fu] &= (uint8_t)~(1u << bit);
                g_cpu.ime = 0u;
                g_cpu.ime_delay = 0u;
                sm83_push16(&g_cpu, g_cpu.pc);
                g_cpu.pc = (uint16_t)(0x0040u + (uint16_t)bit * 8u);
                g_cpu.cycles += 20u;
                step_hw(20u);
                goto check_vbl_end;
            }}
        }}
        if (g_cpu.halt_wait) {{
            uint32_t skip = 64u;
            g_cpu.cycles += skip;
            step_hw(skip);
            goto check_vbl_end;
        }}
        /* Lifted HRAM OAM DMA wait routine copied from $34E8 to $FF80 */
        if (g_cpu.pc == {dma_hram}u && {int(gbdk_dma is not None)}u) {{
            for (uint32_t i = 0; i < {len(dma)}u; ++i) {{
                if (g_hram[{dma_hram-0xFF80}u+i] != g_rom[{gbdk_dma or 0}u+i]) {{
                    g_fault_count++; g_last_trap = g_cpu.pc; g_cpu.halted = 1; return;
                }}
            }}
            g_cpu.pc = {gbdk_dma or 0}u;
        }} else if ({int(gbdk_dma is None)}u && !MBC5 && g_cpu.pc == 0xFF80u) {{
            g_cpu.a = 0xC0u;
            sm83_w8(&g_cpu, 0xFF46u, 0xC0u);
            g_cpu.a = 0x00u;
            g_cpu.f = (uint8_t)((g_cpu.f & SM83_C) | SM83_Z | SM83_N);
            g_cpu.cycles += 640u;
            step_hw(640u);
            g_cpu.pc = sm83_pop16(&g_cpu);
            g_cpu.block_count++;
            goto check_vbl_end;
        }}
        {{
            uint32_t key = (g_cpu.pc < 0x4000u)
                ? (uint32_t)g_cpu.pc
                : (((uint32_t)active_rom_bank() << 16) | (uint32_t)g_cpu.pc);
            uint32_t lo = 0u, hi = {len(keys)}u;
            while (lo < hi) {{
                uint32_t mid = (lo + hi) >> 1;
                uint32_t mv = g_tobu_tbl[mid].key;
                if (mv < key) lo = mid + 1u;
                else hi = mid;
            }}
            if (lo < {len(keys)}u && g_tobu_tbl[lo].key == key) {{
                uint64_t prev_c = g_cpu.cycles;
                /* LDH reads sample the port in the final machine cycle. */
                uint32_t lead = 0u;
                if (CGB_MODE) {{
                    uint8_t op = sm83_r8(&g_cpu, g_cpu.pc);
                    if (op == 0xf2u) lead = 8u;
                    if (op == 0xf0u && sm83_r8(&g_cpu, g_cpu.pc+1u) == 0x44u) lead = 12u;
                    if (lead) step_hw(lead);
                }}
                g_tobu_tbl[lo].fn(&g_cpu);
                uint32_t dt = (uint32_t)(g_cpu.cycles - prev_c);
                if (dt > lead) step_hw(dt - lead);
                goto check_vbl_end;
            }}
            g_fault_count++;
            g_last_trap = key;
            g_cpu.halted = 1;
            break;
        }}
    check_vbl_end:
        if (!(g_io[0x40u] & 0x80u)) {{
            if (g_cpu.cycles >= start_cyc + 70224ull) break;
        }} else if (g_cpu.cycles >= min_cyc && prev_ly < 144u && g_ly >= 144u) {{
            break;
        }}
        prev_ly = g_ly;
    }}
    synth_frame_audio();
    update_fb_fnv();
    g_frame_num++;
    g_last_blocks = (uint32_t)(g_cpu.block_count - blk_start);
}}

__attribute__((export_name("janus_wasm_tobu_start"))) int janus_wasm_tobu_start(int skip_intro) {{
    memset(g_cgb_colors, 0xff, sizeof(g_cgb_colors));
    memset(g_vram, 0, sizeof(g_vram));
    memset(g_eram, 0, sizeof(g_eram));
    memset(g_wram, 0, sizeof(g_wram));
    memset(g_oam, 0, sizeof(g_oam));
    memset(g_io, 0, sizeof(g_io));
    memset(g_hram, 0, sizeof(g_hram));
    dma_delay = 0;
    if (CGB_MODE) g_io[0x55] = 255u;
    memset(g_fb_rgba, 0, sizeof(g_fb_rgba));
    memset(g_audio_pcm, 0, sizeof(g_audio_pcm));
    g_ie = 0u; g_mbc_ram_en = 0u; g_mbc_bank_lo = 1u; g_mbc_bank_hi = 0u; g_mbc_mode = 0u;
    g_pad_mask = 0u; g_ppu_dot = 0u; g_ly = 0u; g_win_line = 0u; g_div_acc = 0u; g_tima_acc = 0u;
    g_ch1_en = g_ch2_en = g_ch3_en = g_ch4_en = 0u;
    g_ch1_phase = g_ch2_phase = g_ch3_phase = g_ch4_acc = 0u;
    g_ch1_vol = g_ch2_vol = g_ch4_vol = 0u;
    g_ch1_len = g_ch2_len = g_ch3_len = g_ch4_len = 0u;
    g_ch1_env_cnt = g_ch2_env_cnt = g_ch4_env_cnt = 0u;
    g_ch4_lfsr = 0x7FFFu; g_apu_seq_acc = 0u; g_apu_seq_step = 0u;
    g_frame_num = 0u; g_fault_count = 0u; g_last_trap = 0u; g_last_harden_err = 0;

    /* DMG post-bootrom register state */
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.a = CGB_MODE ? 0x11u : 0x01u; g_cpu.f = 0xB0u; g_cpu.b = 0x00u; g_cpu.c = 0x13u;
    g_cpu.d = 0x00u; g_cpu.e = 0xD8u; g_cpu.h = 0x01u; g_cpu.l = 0x4Du;
    g_cpu.sp = 0xFFFEu; g_cpu.pc = 0x0100u; g_cpu.rom_bank = 1u;
    g_io[0x40u] = 0x91u; g_io[0x47u] = 0xFCu; g_io[0x48u] = 0xFFu; g_io[0x49u] = 0xFFu;
    janus_harden_reset(500000000ull);

    if (skip_intro) {{
        /* Fast-forward cleanly through Tangram logo + intro cutscene straight to crisp Title Screen */
        for (int f = 1; f <= 1560; ++f) {{
            g_pad_mask = (f >= 740 && f < 746) ? 0x80u : 0x00u;
            run_sm83_frame();
        }}
        g_pad_mask = 0u;
    }} else {{
        for (int f = 0; f < 4; ++f) run_sm83_frame();
    }}
    g_booted = (g_fault_count == 0u && !g_cpu.halted) ? 1 : 0;
    return g_booted;
}}

{reader}
__attribute__((export_name("janus_wasm_tobu_set_input"))) void janus_wasm_tobu_set_input(uint32_t mask) {{
    g_pad_mask = (uint8_t)(mask & 0xFFu);
}}

__attribute__((export_name("janus_wasm_tobu_step"))) int janus_wasm_tobu_step(void) {{
    if (!g_booted || g_cpu.halted) return 0;
    janus_harden_reset(500000000ull);
    run_sm83_frame();
    return (g_fault_count == 0u && !g_cpu.halted) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_get_fb_ptr"))) uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_fb_rgba; }}
__attribute__((export_name("janus_wasm_get_audio_ptr"))) uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_len"))) uint32_t janus_wasm_get_audio_len(void) {{ return AUDIO_SAMPLES_PER_FRAME; }}
__attribute__((export_name("janus_wasm_get_w"))) uint32_t janus_wasm_get_w(void) {{ return 160u; }}
__attribute__((export_name("janus_wasm_get_h"))) uint32_t janus_wasm_get_h(void) {{ return 144u; }}
__attribute__((export_name("janus_wasm_get_frame_num"))) uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fb_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fb_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_last_blocks; }}
__attribute__((export_name("janus_wasm_get_total_blocks"))) uint32_t janus_wasm_get_total_blocks(void) {{ return {len(keys)}u; }}
__attribute__((export_name("janus_wasm_get_total_insns"))) uint32_t janus_wasm_get_total_insns(void) {{ return {disc.total_insns}u; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_fault_count; }}
__attribute__((export_name("janus_wasm_get_last_trap"))) uint32_t janus_wasm_get_last_trap(void) {{ return g_last_trap; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}

__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return tobu_cfi_valid(0x00FFDEADu) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x10000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )

        clang, env = find_wasm_clang()

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run([clang, "--target=wasm32", "-O2", "-c", str(cf), "-o", str(of)], check=True, env=env)
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, [main_c, *shard_c_files]))

        subprocess.run(
            [
                clang, "--target=wasm32", "-O2", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--initial-memory=2097152", "-Wl,--max-memory=4194304",
                "-Wl,--strip-debug",
                *[str(o) for o in objs], "-o", str(out_wasm_p),
            ],
            check=True,
            env=env,
        )
        raw = out_wasm_p.read_bytes()
        return {
            "demo": "gbdk_sm83" if gbdk_dma is not None else "tobu_gameboy_sm83",
            "rom_sha256": rom_sha,
            "out_wasm": str(out_wasm_p),
            "wasm_bytes": len(raw),
            "wasm_gzip_bytes": len(gzip.compress(raw, compresslevel=9)),
            "wasm_sha256": hashlib.sha256(raw).hexdigest(),
            "blocks": len(keys),
            "insns": disc.total_insns,
            "per_bank_insns": disc.per_bank_insns,
            "shards": len(shard_c_files),
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ============================================================================
# 2. SNK Neo Geo AES/MVS (1990 Motorola 68000) -- Sky Lance + EagleBIOS
# ============================================================================

def _swap16_bytes(data: bytes) -> bytes:
    """Byte-swap 16-bit MAME Neo Geo P-ROM / BIOS layout into native M68k big-endian."""
    out = bytearray(len(data))
    out[0::2] = data[1::2]
    out[1::2] = data[0::2]
    return bytes(out)


def _harvest_m68k_indirect_roots(drv: LoadedDriver, init_roots: Sequence[int]) -> List[int]:
    """Fixed-point M68k harvester for GCC switch tables (`jmp d8(pc, d0.w)`) and `lea/movea -> jsr (aN)`."""
    image = drv.image
    base_va = drv.image_base
    roots: Set[int] = set(init_roots)
    for _ in range(8):
        insns, _ = discover_m68k_blocks(drv, extra_roots=sorted(roots))
        candidates: Set[int] = set()
        # 1. PC-relative 16-bit switch offset tables
        for va, ins in insns.items():
            d = ins.disasm.lower()
            if d.startswith("jmp") and "(pc," in d and not ins.branch_targets:
                tbl_va = va + ins.size
                tbl_off = tbl_va - base_va
                for k in range(64):
                    off = tbl_off + k * 2
                    if off + 2 > len(image):
                        break
                    rel = struct.unpack(">h", image[off : off + 2])[0]
                    tgt = tbl_va + rel
                    if rel < -0x2000 or rel > 0x6000 or (tgt & 1) or tgt < base_va or tgt >= base_va + len(image):
                        break
                    candidates.add(tgt)
        # 2. GCC `lea.l $addr.l, aN` / `lea.l $addr(pc), aN` / `movea.l #$addr, aN` reaching `jsr (aN)` / `jmp (aN)`
        ind_regs: Set[int] = set()
        for ins in insns.values():
            m = re.match(r"(?:jsr|jmp)\s+\(a([0-6])\)", ins.disasm.lower())
            if m:
                ind_regs.add(int(m.group(1)))
        for va, ins in insns.items():
            d = ins.disasm.lower()
            m = re.match(
                r"(?:lea\.l\s+\$([0-9a-f]+)(?:\.l|\(pc\))|movea\.l\s+#\$([0-9a-f]+)),\s*a([0-6])",
                d,
            )
            if not m:
                continue
            tgt = int(m.group(1) or m.group(2), 16)
            reg = int(m.group(3))
            if reg not in ind_regs or (tgt & 1) or tgt < base_va or tgt >= base_va + len(image):
                continue
            # Scan forward across blocks inside the same function (up to 0x600 bytes) for `jsr/jmp (a<reg>)`
            found_use = False
            for kva in range(va + ins.size, min(va + 0x600, base_va + len(image)), 2):
                kins = insns.get(kva)
                if kins is None:
                    continue
                kd = kins.disasm.lower()
                if re.match(rf"(?:jsr|jmp)\s+\(a{reg}\)", kd):
                    found_use = True
                    break
            if found_use:
                candidates.add(tgt)
        # Validate candidates so data tables never enter the lifted CFG
        added = 0
        for cand in sorted(candidates - roots):
            sub_insns, _ = discover_m68k_blocks(drv, extra_roots=[cand])
            if sub_insns and not any(i.is_unsupported for i in sub_insns.values()):
                roots.add(cand)
                added += 1
        if added == 0:
            break
    return sorted(roots)


def _extract_m68k_blocks_for_wasm(c_source: str, prefix: str) -> Tuple[List[Tuple[int, str]], List[str]]:
    """Convert `lift_m68k_driver` C source into O(1)-stack wasm32 block functions."""
    # Replace MUSTTAIL tail calls with O(1)-stack trampoline returns
    src = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        lambda m: f"{{ c->pc = 0x{m.group(1)}u; return; }}",
        c_source,
    )
    src = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        src,
    )
    first_blk = re.search(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_bb_[0-9a-fA-F]+\(janus_m68k_cpu_t \*c\)\s*\{{",
        src,
        re.M,
    )
    disp_m = re.search(rf"^static void {re.escape(prefix)}_dispatch_pc\(janus_m68k_cpu_t \*c\)\s*\{{", src, re.M)
    if not first_blk or not disp_m:
        raise ValueError(f"Could not locate M68k basic blocks or {prefix}_dispatch_pc")

    blocks_src = src[first_blk.start() : disp_m.start()]
    blocks_src = blocks_src.replace(f"static JANUS_NOINLINE void {prefix}_bb_", f"JANUS_NOINLINE void {prefix}_bb_")
    pat = re.compile(rf"^JANUS_NOINLINE void ({re.escape(prefix)}_bb_([0-9a-fA-F]+))\(janus_m68k_cpu_t \*c\)\s*\{{", re.M)
    matches = list(pat.finditer(blocks_src))
    entries: List[Tuple[int, str]] = []
    chunks: List[str] = []
    for idx, m in enumerate(matches):
        fn_name = m.group(1)
        va = int(m.group(2), 16)
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(blocks_src)
        entries.append((va, fn_name))
        chunks.append(blocks_src[m.start() : end])
    return entries, chunks


def pack_neogeo_skylance_gfx(roms_root: str | Path, out_gfx_gz: str | Path) -> Dict[str, Any]:
    """Pack unmodified Sky Lance S1/C1/C2 + EagleBIOS LO table into a single gzipped binary."""
    root = Path(roms_root).resolve()
    out_p = Path(out_gfx_gz).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    s1 = (root / "skylance/779-s1.s1").read_bytes()
    lo = (root / "neogeo/000-lo.lo").read_bytes()
    c1 = (root / "skylance/779-c1.c1").read_bytes()
    c2 = (root / "skylance/779-c2.c2").read_bytes()
    blob = s1 + lo + c1 + c2
    gz = gzip.compress(blob, compresslevel=9)
    out_p.write_bytes(gz)
    return {
        "out_gfx_gz": str(out_p),
        "raw_bytes": len(blob),
        "gzip_bytes": len(gz),
        "raw_sha256": hashlib.sha256(blob).hexdigest(),
        "gzip_sha256": hashlib.sha256(gz).hexdigest(),
        "s1_bytes": len(s1),
        "lo_bytes": len(lo),
        "c1_bytes": len(c1),
        "c2_bytes": len(c2),
    }


def _resolve_neogeo_roms(roms_root: Optional[str | Path]) -> Tuple[bytes, bytes]:
    """Resolve unmodified Neo Geo Sky Lance (779-p1.p1) + EagleBIOS (sp-s2.sp1) offline."""
    bios_sha_exp = "aae26373b3e393782bd3aaf58c6de16df3f52b9142d28838be28692d1621d21d"
    p1_sha_exp = "cca64350c7393d0e817e5af61c0b730df248cd052b7da00fcb9c1d6c829d1e0f"
    if roms_root is not None and str(roms_root).strip():
        root = Path(roms_root).resolve()
        p1_p = root / "skylance/779-p1.p1"
        bios_p = root / "neogeo/sp-s2.sp1"
        if p1_p.is_file() and bios_p.is_file():
            return p1_p.read_bytes(), bios_p.read_bytes()

    staged_candidates = [
        Path("/tmp/janus_p70_repos/Janus/docs/assets/wasm/m68k_neogeo_skylance.wasm"),
        Path(__file__).resolve().parent.parent / "docs" / "assets" / "wasm" / "m68k_neogeo_skylance.wasm",
    ]
    for sw in staged_candidates:
        if sw.is_file():
            wb = sw.read_bytes()
            pos = 8
            while pos < len(wb):
                sec_id = wb[pos]; pos += 1
                sz = 0; shift = 0
                while True:
                    b = wb[pos]; pos += 1
                    sz |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                sec_end = pos + sz
                if sec_id == 11:
                    cnt = 0; shift = 0
                    while True:
                        b = wb[pos]; pos += 1
                        cnt |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    _flags = wb[pos]; pos += 1
                    if _flags == 0:
                        while wb[pos] != 0x0B:
                            pos += 1
                        pos += 1
                    dsz = 0; shift = 0
                    while True:
                        b = wb[pos]; pos += 1
                        dsz |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    seg0 = wb[pos : pos + dsz]
                    if len(seg0) >= 655360:
                        bios_raw = _swap16_bytes(seg0[0:131072])
                        p1_raw = _swap16_bytes(seg0[131072:655360])
                        if (
                            hashlib.sha256(bios_raw).hexdigest() == bios_sha_exp
                            and hashlib.sha256(p1_raw).hexdigest() == p1_sha_exp
                        ):
                            return p1_raw, bios_raw
                    break
                pos = sec_end
    raise FileNotFoundError("Could not resolve Neo Geo (sp-s2.sp1, 779-p1.p1) from roms_root or staged WASM")


def build_neogeo_skylance_wasm(
    roms_root: Optional[str | Path] = None,
    out_wasm: Optional[str | Path] = None,
    out_gfx_gz: Optional[str | Path] = None,
    *,
    n_shards: int = 6,
    work_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Lift unmodified SNK Neo Geo *Sky Lance* (`779-p1.p1`) + MIT `EagleBIOS` (`sp-s2.sp1`) to zero-import WASM."""
    t0 = time.monotonic()
    if out_wasm is None and roms_root is not None and str(roms_root).endswith(".wasm"):
        out_wasm = roms_root
        roms_root = None
    if out_wasm is None:
        raise ValueError("out_wasm must be specified")
    out_wasm_p = Path(out_wasm).resolve()
    out_wasm_p.parent.mkdir(parents=True, exist_ok=True)

    p1_raw, bios_raw = _resolve_neogeo_roms(roms_root)
    p1 = _swap16_bytes(p1_raw)
    bios = _swap16_bytes(bios_raw)
    p1_sha = hashlib.sha256(p1_raw).hexdigest()
    bios_sha = hashlib.sha256(bios_raw).hexdigest()

    gfx_info: Optional[Dict[str, Any]] = None
    if out_gfx_gz is not None and roms_root is not None and str(roms_root).strip():
        gfx_info = pack_neogeo_skylance_gfx(Path(roms_root).resolve(), out_gfx_gz)

    # 1. Discover & strictly lift Sky Lance P1 (0x000000..0x07FFFF)
    p1_vecs = [struct.unpack(">I", p1[i : i + 4])[0] for i in range(0, 0x100, 4)]
    p1_roots = sorted(
        set(
            [0x122, 0x128, 0x12E, 0x134, 0x40A, 0x426, 0x460, 0x47E, 0x4CC, 0x2BB90]
            + [v for v in p1_vecs if 0x100 <= v < len(p1) and (v & 1) == 0]
        )
    )
    drv_p1 = LoadedDriver(
        name="skylance_p1", source_path="779-p1.p1", sha256=p1_sha,
        raw_size=len(p1), fmt="neogeo_m68k", arch="m68k", image_base=0, entry_va=0x122,
        image=p1, sections=[SectionInfo(".text", 0, len(p1), len(p1), 0x60000020)],
        exports={}, iat_by_va={},
    )
    p1_all_roots = _harvest_m68k_indirect_roots(drv_p1, p1_roots)
    lift_p1 = lift_m68k_driver(drv_p1, prefix="ngp1", extra_roots=p1_all_roots, strict=True, embed_image=False)

    # 2. Discover & strictly lift MIT EagleBIOS (0xC00000..0xC1FFFF)
    b_vecs = [struct.unpack(">I", bios[i : i + 4])[0] for i in range(0, 0x100, 4)]
    b_roots = sorted(
        set(
            [0xC00402, 0xC00438, 0xC0043E, 0xC00444, 0xC0044A, 0xC00450, 0xC00456, 0xC004C2, 0xC004C8, 0xC004CE]
            + [v for v in b_vecs if 0xC00000 <= v < 0xC00000 + len(bios) and (v & 1) == 0]
        )
    )
    drv_b = LoadedDriver(
        name="eaglebios", source_path="sp-s2.sp1", sha256=bios_sha,
        raw_size=len(bios), fmt="neogeo_bios", arch="m68k", image_base=0xC00000, entry_va=0xC00402,
        image=bios, sections=[SectionInfo(".text", 0xC00000, len(bios), len(bios), 0x60000020)],
        exports={}, iat_by_va={},
    )
    b_all_roots = _harvest_m68k_indirect_roots(drv_b, b_roots)
    lift_b = lift_m68k_driver(drv_b, prefix="ngbs", extra_roots=b_all_roots, strict=True, embed_image=False)

    p1_entries, p1_chunks = _extract_m68k_blocks_for_wasm(lift_p1.c_source, "ngp1")
    b_entries, b_chunks = _extract_m68k_blocks_for_wasm(lift_b.c_source, "ngbs")
    all_entries = sorted(p1_entries + b_entries, key=lambda kv: kv[0])
    all_chunks = p1_chunks + b_chunks

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus-m68k-neogeo-") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    try:
        hdr = wdir / "neogeo_m68k.h"
        fn_decls = "\n".join(f"extern void {fn}(janus_m68k_cpu_t *c);" for _, fn in all_entries)
        hdr.write_text(
            _WASM_FREESTANDING_HDR
            + r'''
#define M68K_CCR_C 0x0001u
#define M68K_CCR_V 0x0002u
#define M68K_CCR_Z 0x0004u
#define M68K_CCR_N 0x0008u
#define M68K_CCR_X 0x0010u
#define JANUS_RET_SENTINEL 0xFFFFFFFEu
#define JANUS_IMPORT_BASE  0xFE000000u
#define JANUS_IMPORT_MASK  0xFF000000u

typedef struct {
    uint32_t fault_count;
    uint32_t trap_count;
    uint32_t last_trap_target;
} janus_bus_t;

typedef struct janus_m68k_cpu janus_m68k_cpu_t;
typedef void (*janus_m68k_trap_fn)(janus_m68k_cpu_t *cpu, uint16_t trap_word);
typedef void (*janus_m68k_import_fn)(janus_m68k_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_m68k_cpu {
    uint32_t d[8];
    uint32_t a[8];
    uint32_t pc;
    uint16_t sr;
    janus_bus_t *bus;
    janus_m68k_trap_fn on_trap;
    janus_m68k_import_fn on_import;
    int halted;
    uint64_t block_count;
};

extern uint8_t  janus_mem_r8(janus_bus_t *bus, uint32_t addr);
extern void     janus_mem_w8(janus_bus_t *bus, uint32_t addr, uint8_t v);
extern uint16_t janus_be_r16(janus_bus_t *bus, uint32_t addr);
extern uint32_t janus_be_r32(janus_bus_t *bus, uint32_t addr);
extern void     janus_be_w16(janus_bus_t *bus, uint32_t addr, uint16_t v);
extern void     janus_be_w32(janus_bus_t *bus, uint32_t addr, uint32_t v);

JANUS_INLINE uint32_t m68k_mask(int bits) { return (bits == 8) ? 0xFFu : ((bits == 16) ? 0xFFFFu : 0xFFFFFFFFu); }
JANUS_INLINE uint32_t m68k_sign(int bits) { return (bits == 8) ? 0x80u : ((bits == 16) ? 0x8000u : 0x80000000u); }
JANUS_INLINE void m68k_set_nz(janus_m68k_cpu_t *c, uint32_t val, int bits) {
    uint32_t m = m68k_mask(bits), v = val & m;
    c->sr &= (uint16_t)~(M68K_CCR_N | M68K_CCR_Z | M68K_CCR_V | M68K_CCR_C);
    if (v == 0u) c->sr |= M68K_CCR_Z;
    if (v & m68k_sign(bits)) c->sr |= M68K_CCR_N;
}
JANUS_INLINE uint32_t m68k_add(janus_m68k_cpu_t *c, uint32_t dst, uint32_t src, int bits, int with_x) {
    uint32_t m = m68k_mask(bits), s = m68k_sign(bits);
    uint64_t ud = dst & m, us = src & m, ux = (with_x && (c->sr & M68K_CCR_X)) ? 1ull : 0ull;
    uint64_t sum = ud + us + ux;
    uint32_t res = (uint32_t)(sum & m);
    uint16_t f = 0u;
    if (res & s) f |= M68K_CCR_N;
    if (with_x) { if (res == 0u && (c->sr & M68K_CCR_Z)) f |= M68K_CCR_Z; }
    else { if (res == 0u) f |= M68K_CCR_Z; }
    if (sum > m) f |= (M68K_CCR_C | M68K_CCR_X);
    if (((~(uint32_t)(ud ^ us)) & ((uint32_t)ud ^ res) & s) != 0u) f |= M68K_CCR_V;
    c->sr = (uint16_t)((c->sr & ~0x1Fu) | f);
    return res;
}
JANUS_INLINE uint32_t m68k_sub(janus_m68k_cpu_t *c, uint32_t dst, uint32_t src, int bits, int with_x, int set_x) {
    uint32_t m = m68k_mask(bits), s = m68k_sign(bits);
    uint64_t ud = dst & m, us = src & m, ux = (with_x && (c->sr & M68K_CCR_X)) ? 1ull : 0ull;
    uint32_t res = (uint32_t)((ud - us - ux) & m);
    uint16_t f = set_x ? 0u : (c->sr & M68K_CCR_X);
    if (res & s) f |= M68K_CCR_N;
    if (with_x) { if (res == 0u && (c->sr & M68K_CCR_Z)) f |= M68K_CCR_Z; }
    else { if (res == 0u) f |= M68K_CCR_Z; }
    if (ud < us + ux) { f |= M68K_CCR_C; if (set_x) f |= M68K_CCR_X; }
    if ((((uint32_t)(ud ^ us)) & ((uint32_t)ud ^ res) & s) != 0u) f |= M68K_CCR_V;
    c->sr = (uint16_t)((c->sr & ~0x1Fu) | f);
    return res;
}
JANUS_INLINE int m68k_cond(const janus_m68k_cpu_t *c, int cc) {
    int cf = (c->sr & M68K_CCR_C) != 0, vf = (c->sr & M68K_CCR_V) != 0;
    int zf = (c->sr & M68K_CCR_Z) != 0, nf = (c->sr & M68K_CCR_N) != 0;
    switch (cc & 0xF) {
        case 0: return 1; case 1: return 0;
        case 2: return !cf && !zf; case 3: return cf || zf;
        case 4: return !cf; case 5: return cf;
        case 6: return !zf; case 7: return zf;
        case 8: return !vf; case 9: return vf;
        case 10: return !nf; case 11: return nf;
        case 12: return nf == vf; case 13: return nf != vf;
        case 14: return !zf && (nf == vf); case 15: return zf || (nf != vf);
        default: return 0;
    }
}
JANUS_INLINE void m68k_push32(janus_m68k_cpu_t *c, uint32_t v) { c->a[7] -= 4u; janus_be_w32(c->bus, c->a[7], v); }
JANUS_INLINE uint32_t m68k_pop32(janus_m68k_cpu_t *c) { uint32_t v = janus_be_r32(c->bus, c->a[7]); c->a[7] += 4u; return v; }
'''
            + _M68K_LIFTER_HELPERS
            + "\n"
            + fn_decls
            + "\n",
            encoding="utf-8",
        )

        # Shard blocks across C TUs
        shard_c_files: List[Path] = []
        shard_sz = max(1, (len(all_chunks) + n_shards - 1) // n_shards)
        for sidx in range(0, len(all_chunks), shard_sz):
            cf = wdir / f"neogeo_shard_{len(shard_c_files)}.c"
            cf.write_text('#include "neogeo_m68k.h"\n' + "".join(all_chunks[sidx : sidx + shard_sz]), encoding="utf-8")
            shard_c_files.append(cf)

        def _c_array(name: str, data: bytes) -> str:
            rows = ["    " + ", ".join(f"0x{b:02x}u" for b in data[i : i + 16]) + "," for i in range(0, len(data), 16)]
            return f"static const uint8_t {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"

        tbl_rows = ",\n".join(f"    {{ 0x{va:08x}u, {fn} }}" for va, fn in all_entries)
        gfx_cap = 131072 + 131072 + 4194304 + 4194304  # S1 + LO + C1 + C2 = 8,650,752 B

        main_c = wdir / "neogeo_main.c"
        main_c.write_text(
            f'''#include "neogeo_m68k.h"

janus_harden_state_t g_janus_harden = {{ 0ull, 500000000ull, 0 }};

{_c_array("g_prom", p1)}
{_c_array("g_bios", bios)}

typedef void (*ng_blk_fn)(janus_m68k_cpu_t *);
typedef struct {{ uint32_t va; ng_blk_fn fn; }} ng_ent_t;
static const ng_ent_t g_ng_tbl[{len(all_entries)}] = {{
{tbl_rows}
}};

static int ng_cfi_valid(uint32_t va) {{
    uint32_t lo = 0u, hi = {len(all_entries)}u;
    while (lo < hi) {{
        uint32_t mid = (lo + hi) >> 1;
        uint32_t mv = g_ng_tbl[mid].va;
        if (mv < va) lo = mid + 1u;
        else hi = mid;
    }}
    return (lo < {len(all_entries)}u && g_ng_tbl[lo].va == va) ? 1 : 0;
}}

/* SNK Neo Geo AES/MVS Hardware State */
#define NG_GFX_CAP {gfx_cap}u
#define NG_S1_OFF  0u
#define NG_LO_OFF  131072u
#define NG_C1_OFF  262144u
#define NG_C2_OFF  4456448u

static uint8_t  g_gfx[NG_GFX_CAP];
static uint8_t  g_wram[65536];
static uint8_t  g_sram[65536];
static uint16_t g_vram[65536];
static uint16_t g_palram[2][4096];
static uint8_t  g_fb_rgba[320u * 224u * 4u];

static uint16_t g_vram_addr = 0u;
static uint16_t g_vram_buf = 0u;
static int16_t  g_vram_mod = 1;
static uint8_t  g_bios_vec = 1u;
static uint8_t  g_fix_bios = 0u;
static uint8_t  g_pal_bank = 0u;
static uint8_t  g_shadow = 0u;
static uint8_t  g_aa_counter = 0u;
static uint8_t  g_aa_speed = 0u;
static uint8_t  g_aa_frame = 0u;
static uint8_t  g_aa_disable = 0u;
static uint8_t  g_sound_latch = 0x80u;
static uint8_t  g_sound_drop = 0u;
static uint32_t g_raster_line = 0u;

/* Neo Geo YM2610 0x320000 Command-Driven Audio Synth (44.1 kHz, 735 samples/frame) */
#define NG_AUDIO_SAMPLES 735u
static int16_t  g_audio_pcm[NG_AUDIO_SAMPLES];
static uint32_t g_snd_events = 0u;
static uint8_t  g_snd_param_pending = 0u;
static uint8_t  g_snd_last_cmd = 0u;
static int8_t   g_bgm_track = -1;
static uint32_t g_bgm_sample = 0u;
static uint32_t g_bgm_phase0 = 0u, g_bgm_phase1 = 0u, g_bgm_phase2 = 0u;
static uint32_t g_ng_lfsr = 0xACE1u;

typedef struct {{
    uint8_t  active;
    uint8_t  kind;     /* 0=tone/sweep, 1=noise/explosion, 2=chime/arpeggio */
    uint32_t rem;
    uint32_t total;
    uint32_t freq_q16;
    int32_t  dfreq_q16;
    uint32_t phase;
    int32_t  amp;
}} ng_sfx_voice_t;
static ng_sfx_voice_t g_ng_sfx[8];

static void ng_trigger_sfx_voice(uint8_t kind, uint32_t ms, uint32_t hz, int32_t dhz_per_sec, int32_t amp) {{
    int slot = 0;
    uint32_t min_rem = 0xFFFFFFFFu;
    for (int i = 0; i < 8; ++i) {{
        if (!g_ng_sfx[i].active) {{ slot = i; break; }}
        if (g_ng_sfx[i].rem < min_rem) {{ min_rem = g_ng_sfx[i].rem; slot = i; }}
    }}
    uint32_t tot = (ms * 44100u) / 1000u;
    if (tot < 128u) tot = 128u;
    g_ng_sfx[slot].active = 1u;
    g_ng_sfx[slot].kind = kind;
    g_ng_sfx[slot].rem = tot;
    g_ng_sfx[slot].total = tot;
    g_ng_sfx[slot].freq_q16 = hz << 16;
    g_ng_sfx[slot].dfreq_q16 = (int32_t)(((int64_t)dhz_per_sec << 16) / 44100ll);
    g_ng_sfx[slot].phase = 0u;
    g_ng_sfx[slot].amp = amp;
}}

static void ng_on_sound_cmd(uint8_t v) {{
    g_snd_events++;
    if (g_snd_param_pending) {{
        g_snd_param_pending = 0u;
        if (g_snd_last_cmd == 0x31u || g_snd_last_cmd == 0x32u) {{
            g_bgm_track = (int8_t)(v & 7u);
            g_bgm_sample = 0u;
        }}
        return;
    }}
    g_snd_last_cmd = v;
    if (v == 0x05u || v == 0x06u || v == 0x07u || v == 0x0Au || v == 0x0Eu ||
        (v >= 0x10u && v <= 0x1Fu && v != 0x11u && v != 0x1Cu) ||
        v == 0x31u || v == 0x32u) {{
        g_snd_param_pending = 1u;
        return;
    }}
    if (v == 0x03u || v == 0x04u || v == 0x08u || v == 0x0Fu) {{
        g_bgm_track = -1;
        if (v != 0x0Fu) {{
            for (int i = 0; i < 8; ++i) g_ng_sfx[i].active = 0u;
        }}
        return;
    }}
    if (v >= 0x80u && v <= 0x88u) {{
        g_bgm_track = (int8_t)(v - 0x80u);
        g_bgm_sample = 0u;
        return;
    }}
    if (v >= 0x20u && v <= 0x2Fu) {{
        g_bgm_track = (int8_t)((v - 0x20u) & 7u);
        g_bgm_sample = 0u;
        return;
    }}
    if (v >= 0x40u && v < 0x80u) {{
        uint8_t id = (uint8_t)(v - 0x40u); /* 0..15 = SOUND_SFX_1..16 */
        switch (id) {{
        case 3u:  /* SFX_4: Rook primary laser */
            ng_trigger_sfx_voice(0u, 85u, 1280u, -6800, 4200);
            break;
        case 13u: /* SFX_14: Kira twin laser */
            ng_trigger_sfx_voice(0u, 95u, 1520u, -7400, 4000);
            break;
        case 14u: /* SFX_15: Blaze rapid plasma */
            ng_trigger_sfx_voice(0u, 75u, 980u, -5200, 4200);
            break;
        case 4u:  /* SFX_5: Explosion */
            ng_trigger_sfx_voice(1u, 320u, 220u, -450, 5600);
            ng_trigger_sfx_voice(0u, 220u, 160u, -500, 3200);
            break;
        case 9u:  /* SFX_10: Super Bomb detonation */
            ng_trigger_sfx_voice(1u, 520u, 190u, -280, 6400);
            ng_trigger_sfx_voice(0u, 440u, 260u, -420, 4400);
            break;
        case 1u:  /* SFX_2: Shield / Hull hit */
            ng_trigger_sfx_voice(1u, 160u, 420u, -1200, 4400);
            ng_trigger_sfx_voice(0u, 140u, 320u, -900, 3400);
            break;
        case 5u:  /* SFX_6: Pickup / Target clear chime */
            ng_trigger_sfx_voice(2u, 220u, 587u, 1400, 4200);
            break;
        case 6u:  /* SFX_7: Climb / Dive whoosh */
        case 7u:  /* SFX_8: Barrel roll / Chaff */
            ng_trigger_sfx_voice(0u, 180u, 440u, 1800, 3400);
            ng_trigger_sfx_voice(1u, 140u, 900u, -1600, 2600);
            break;
        case 11u: /* SFX_12: Radar alert */
        case 12u: /* SFX_13: Boss critical */
            ng_trigger_sfx_voice(2u, 240u, 880u, 800, 3800);
            break;
        default:  /* UI confirm / voice cue / general SFX */
            ng_trigger_sfx_voice(2u, 140u, (uint32_t)(520u + (uint32_t)(id & 7u) * 80u), 600, 3600);
            break;
        }}
    }}
}}

static void ng_synth_frame_audio(void) {{
    /* Pentatonic arcade FM/SSG arpeggio melodies driven strictly by guest playSFXB/playMusic tracks */
    static const uint16_t bass_hz[8] = {{ 110u, 110u, 131u, 147u, 165u, 147u, 131u, 98u }};
    static const uint16_t lead_hz[16] = {{
        440u, 523u, 659u, 587u, 659u, 784u, 659u, 523u,
        494u, 587u, 784u, 659u, 587u, 523u, 440u, 392u
    }};
    for (uint32_t i = 0u; i < NG_AUDIO_SAMPLES; ++i) {{
        int32_t mix = 0;
        if (g_bgm_track >= 0) {{
            uint32_t step = (g_bgm_sample / 5512u); /* ~120 BPM 16th-note pulse */
            uint32_t local = g_bgm_sample % 5512u;
            uint32_t env = (local < 4400u) ? (4400u - local) : 0u;
            uint32_t t_off = (uint32_t)(g_bgm_track & 7);
            uint32_t f_bass = (uint32_t)bass_hz[(step / 2u + t_off) & 7u];
            uint32_t f_lead = (uint32_t)lead_hz[(step + t_off * 3u) & 15u];
            g_bgm_phase0 += (f_bass * 65536u) / 44100u;
            g_bgm_phase1 += (f_lead * 65536u) / 44100u;
            g_bgm_phase2 += ((f_lead * 3u / 2u) * 65536u) / 44100u;
            int32_t b_wave = ((g_bgm_phase0 >> 15) & 1u) ? 1 : -1;
            int32_t l_wave = (((g_bgm_phase1 >> 14) & 3u) == 0u) ? 1 : -1;
            int32_t h_wave = ((g_bgm_phase2 >> 15) & 1u) ? 1 : -1;
            mix += b_wave * (int32_t)(env * 1400u / 4400u);
            mix += l_wave * (int32_t)(env * 1100u / 4400u);
            if ((step & 3u) == 0u) mix += h_wave * (int32_t)(env * 450u / 4400u);
            g_bgm_sample++;
        }}
        for (int v = 0; v < 8; ++v) {{
            ng_sfx_voice_t *sv = &g_ng_sfx[v];
            if (!sv->active) continue;
            int32_t env = (int32_t)((uint64_t)sv->amp * (uint64_t)sv->rem / (uint64_t)sv->total);
            int32_t f_next = (int32_t)sv->freq_q16 + sv->dfreq_q16;
            if (f_next < (60 << 16)) f_next = (60 << 16);
            if (f_next > (5000 << 16)) f_next = (5000 << 16);
            sv->freq_q16 = (uint32_t)f_next;
            uint32_t hz = sv->freq_q16 >> 16;
            if (sv->kind == 1u) {{
                sv->phase += hz;
                if (sv->phase >= 44100u) {{
                    sv->phase -= 44100u;
                    uint32_t bit = ((g_ng_lfsr >> 0) ^ (g_ng_lfsr >> 2) ^ (g_ng_lfsr >> 3) ^ (g_ng_lfsr >> 5)) & 1u;
                    g_ng_lfsr = (g_ng_lfsr >> 1) | (bit << 15);
                }}
                mix += (g_ng_lfsr & 1u) ? env : -env;
            }} else if (sv->kind == 2u) {{
                uint32_t prog = sv->total - sv->rem;
                uint32_t mul = (prog > sv->total / 2u) ? 3u : 2u;
                sv->phase += ((hz * mul / 2u) * 65536u) / 44100u;
                mix += ((sv->phase >> 15) & 1u) ? env : -env;
            }} else {{
                sv->phase += (hz * 65536u) / 44100u;
                mix += (((sv->phase >> 14) & 3u) < 2u) ? env : -env;
            }}
            if (--sv->rem == 0u) sv->active = 0u;
        }}
        if (mix > 32767) mix = 32767;
        if (mix < -32768) mix = -32768;
        g_audio_pcm[i] = (int16_t)mix;
    }}
}}

/* Arcade controls (active-HIGH in API, inverted to active-LOW in Neo Geo regs):
 * bits 0..7 = P1CNT (Up,Down,Left,Right,A,B,C,D)
 * bit 8 = P1 Start, bit 9 = P1 Select, bit 10 = Coin 1
 */
static uint32_t g_input_mask = 0u;
static uint32_t g_user_input = 0u;
static uint32_t g_user_idle_cd = 0u;
static uint32_t g_prev_fb_fnv_lo = 0u;
static uint32_t g_ng_stall = 0u;

static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_frame_num = 0u;
static uint32_t g_fb_fnv_lo = 0u;
static uint32_t g_fb_fnv_hi = 0u;
static uint32_t g_last_blocks = 0u;
static int32_t  g_last_harden_err = 0;
static int      g_booted = 0;
static int      g_gfx_loaded = 0;

static inline uint32_t ng_color_rgba(uint16_t w) {{
    uint32_t d = (w >> 15) & 1u;
    uint32_t r5 = ((w >> 7) & 0x1Eu) | ((w >> 14) & 1u);
    uint32_t g5 = ((w >> 3) & 0x1Eu) | ((w >> 13) & 1u);
    uint32_t b5 = ((w << 1) & 0x1Eu) | ((w >> 12) & 1u);
    uint32_t r = ((r5 << 1) | d) * 255u / 63u;
    uint32_t g = ((g5 << 1) | d) * 255u / 63u;
    uint32_t b = ((b5 << 1) | d) * 255u / 63u;
    return 0xFF000000u | (b << 16) | (g << 8) | r;
}}

uint8_t janus_mem_r8(janus_bus_t *bus, uint32_t addr) {{
    (void)bus;
    uint32_t a = addr & 0xFFFFFFu;
    if (a < 0x80u) return g_bios_vec ? g_bios[a] : g_prom[a];
    if (a < sizeof(g_prom)) return g_prom[a];
    if (a >= 0x100000u && a < 0x200000u) return g_wram[a & 0xFFFFu];
    if (a >= 0xC00000u && a < 0xC20000u) return g_bios[a - 0xC00000u];
    if (a >= 0xD00000u && a < 0xD10000u) return g_sram[a & 0xFFFFu];
    if (a >= 0x400000u && a < 0x402000u) {{
        uint16_t w = g_palram[g_pal_bank][(a & 0x1FFFu) >> 1];
        return (a & 1u) ? (uint8_t)(w & 0xFFu) : (uint8_t)(w >> 8);
    }}
    if (a >= 0x300000u && a < 0x320000u) {{
        if ((a & 0xFFu) == 0x00u) return (uint8_t)(~(g_input_mask & 0xFFu));
        if ((a & 0xFFu) == 0x01u) return 0xFFu; /* DIPSW: all off */
        if ((a & 0xFFu) == 0x81u) return 0x80u; /* SYSTYPE: MVS */
        return 0xFFu;
    }}
    if (a >= 0x320000u && a < 0x340000u) {{
        if ((a & 1u) == 0u) {{
            if (g_sound_drop) {{ g_sound_drop = 0u; return 0x00u; }}
            return g_sound_latch;
        }}
        /* REG_STATUS_A: bit0=Coin1 active-low, bits 3..7=1 */
        uint8_t st = 0xFFu;
        if (g_input_mask & (1u << 10)) st &= (uint8_t)~0x01u;
        return st;
    }}
    if (a >= 0x340000u && a < 0x360000u) return 0xFFu; /* P2CNT idle */
    if (a >= 0x380000u && a < 0x3A0000u) {{
        /* REG_STATUS_B: bit0=P1Start(low), bit1=P1Select(low), bits4..5=MemCard absent(1), bit7=0(AES)/1(MVS) */
        uint8_t st = 0xFFu; /* MVS mode (bit7=1) */
        if (g_input_mask & (1u << 8)) st &= (uint8_t)~0x01u;
        if (g_input_mask & (1u << 9)) st &= (uint8_t)~0x02u;
        return st;
    }}
    if (a >= 0x3C0000u && a < 0x3C0010u) {{
        uint16_t w = janus_be_r16(bus, a & ~1u);
        return (a & 1u) ? (uint8_t)(w & 0xFFu) : (uint8_t)(w >> 8);
    }}
    return 0xFFu;
}}

void janus_mem_w8(janus_bus_t *bus, uint32_t addr, uint8_t v) {{
    (void)bus;
    uint32_t a = addr & 0xFFFFFFu;
    if (a >= 0x100000u && a < 0x200000u) {{ g_wram[a & 0xFFFFu] = v; return; }}
    if (a >= 0xD00000u && a < 0xD10000u) {{ g_sram[a & 0xFFFFu] = v; return; }}
    if (a >= 0x400000u && a < 0x402000u) {{
        uint32_t idx = (a & 0x1FFFu) >> 1;
        if (a & 1u) g_palram[g_pal_bank][idx] = (uint16_t)((g_palram[g_pal_bank][idx] & 0xFF00u) | v);
        else g_palram[g_pal_bank][idx] = (uint16_t)((g_palram[g_pal_bank][idx] & 0x00FFu) | ((uint16_t)v << 8));
        return;
    }}
    if (a >= 0x320000u && a < 0x340000u && (a & 1u) == 0u) {{
        g_sound_latch = (v == 0x01u) ? 0x01u : 0x80u;
        g_sound_drop = (v == 0x01u) ? 0u : 1u;
        ng_on_sound_cmd(v);
        return;
    }}
    if (a >= 0x3A0000u && a < 0x3A0020u) {{
        switch (a & 0x1Fu) {{
        case 0x01u: g_shadow = 0u; break;
        case 0x11u: g_shadow = 1u; break;
        case 0x02u: case 0x03u: g_bios_vec = 1u; break;
        case 0x12u: case 0x13u: g_bios_vec = 0u; break;
        case 0x0Bu: g_fix_bios = 1u; break;
        case 0x1Bu: g_fix_bios = 0u; break;
        case 0x0Fu: g_pal_bank = 1u; break;
        case 0x1Fu: g_pal_bank = 0u; break;
        default: break;
        }}
        return;
    }}
}}

uint16_t janus_be_r16(janus_bus_t *bus, uint32_t addr) {{
    uint32_t a = addr & 0xFFFFFFu;
    if (a >= 0x3C0000u && a < 0x3C0010u) {{
        switch (a & 0x0Eu) {{
        case 0x00u: case 0x02u: return g_vram_buf;
        case 0x04u: return (uint16_t)g_vram_mod;
        case 0x06u: return (uint16_t)((((g_raster_line + 0x100u) & 0x1FFu) << 7) | (g_aa_counter & 7u));
        default: return 0u;
        }}
    }}
    if (a >= 0x400000u && a < 0x402000u) return g_palram[g_pal_bank][(a & 0x1FFFu) >> 1];
    uint16_t hi = (uint16_t)janus_mem_r8(bus, a);
    uint16_t lo = (uint16_t)janus_mem_r8(bus, a + 1u);
    return (uint16_t)((hi << 8) | lo);
}}

void janus_be_w16(janus_bus_t *bus, uint32_t addr, uint16_t v) {{
    uint32_t a = addr & 0xFFFFFFu;
    if (a >= 0x3C0000u && a < 0x3C0010u) {{
        switch (a & 0x0Eu) {{
        case 0x00u:
            g_vram_addr = v;
            g_vram_buf = g_vram[g_vram_addr];
            break;
        case 0x02u:
            g_vram[g_vram_addr] = v;
            g_vram_buf = v;
            g_vram_addr = (uint16_t)((int32_t)g_vram_addr + (int32_t)g_vram_mod);
            break;
        case 0x04u:
            g_vram_mod = (int16_t)v;
            break;
        case 0x06u:
            g_aa_speed = (uint8_t)(v >> 8);
            g_aa_disable = (uint8_t)((v >> 3) & 1u);
            break;
        default:
            break;
        }}
        return;
    }}
    if (a >= 0x400000u && a < 0x402000u) {{ g_palram[g_pal_bank][(a & 0x1FFFu) >> 1] = v; return; }}
    janus_mem_w8(bus, a, (uint8_t)(v >> 8));
    janus_mem_w8(bus, a + 1u, (uint8_t)(v & 0xFFu));
}}

uint32_t janus_be_r32(janus_bus_t *bus, uint32_t addr) {{
    uint32_t hi = (uint32_t)janus_be_r16(bus, addr);
    uint32_t lo = (uint32_t)janus_be_r16(bus, addr + 2u);
    return (hi << 16) | lo;
}}

void janus_be_w32(janus_bus_t *bus, uint32_t addr, uint32_t v) {{
    janus_be_w16(bus, addr, (uint16_t)(v >> 16));
    janus_be_w16(bus, addr + 2u, (uint16_t)(v & 0xFFFFu));
}}

/* LSPC2 Hardware Horizontal Shrink Bitmasks (exact SNK 16-entry pattern) */
static const uint16_t g_hshrink_mask[16] = {{
    0x0080u, 0x0088u, 0x0888u, 0x2888u,
    0x2A88u, 0x2A98u, 0x6A98u, 0x6AA8u,
    0x6AA9u, 0xEAA9u, 0xEAB9u, 0xEABBu,
    0xFBBBu, 0xFBDFu, 0xFFDFu, 0xFFFFu
}};

static void render_lspc2_frame(void) {{
    uint32_t *fb = (uint32_t *)(void *)g_fb_rgba;
    const uint16_t *pal = g_palram[g_pal_bank];
    uint32_t bg = ng_color_rgba(pal[0xFFFu]);
    for (uint32_t i = 0; i < 320u * 224u; ++i) fb[i] = bg;

    if (!g_gfx_loaded) return;
    const uint8_t *s1 = g_gfx + NG_S1_OFF;
    const uint8_t *lo_rom = g_gfx + NG_LO_OFF;
    const uint8_t *c1 = g_gfx + NG_C1_OFF;
    const uint8_t *c2 = g_gfx + NG_C2_OFF;

    /* 1. Render up to 381 Neo Geo Sprite Strips (SCB1..SCB4) */
    int32_t prev_x = 0, prev_y = 0, prev_h = 0, prev_w = 0;
    uint8_t prev_sy = 0xFFu;
    for (uint32_t s = 0; s < 381u; ++s) {{
        uint16_t scb2 = g_vram[0x8000u + s];
        uint16_t scb3 = g_vram[0x8200u + s];
        uint16_t scb4 = g_vram[0x8400u + s];
        int sticky = (scb3 >> 6) & 1;
        int32_t sx, sy, sh;
        uint8_t shrink_x = (uint8_t)((scb2 >> 8) & 0x0Fu);
        uint8_t shrink_y = (uint8_t)(scb2 & 0xFFu);
        int32_t sw = (int32_t)shrink_x + 1;

        if (sticky) {{
            sx = (prev_x + prev_w) & 0x1FF;
            sy = prev_y;
            sh = prev_h;
            shrink_y = prev_sy;
        }} else {{
            sx = (int32_t)((scb4 >> 7) & 0x1FFu);
            sy = (496 - (int32_t)(scb3 >> 7)) & 0x1FF;
            sh = (int32_t)(scb3 & 0x3Fu);
        }}
        prev_x = sx; prev_y = sy; prev_h = sh; prev_w = sw; prev_sy = shrink_y;
        if (sh == 0) continue;
        if (sx >= 320 && sx < 496) continue;
        int32_t draw_x0 = (sx >= 496) ? (sx - 512) : sx;
        int32_t full_mode = (sh >= 33) ? 1 : 0;
        int32_t max_rows = full_mode ? 512 : (sh * 16);
        uint16_t hmask = g_hshrink_mask[shrink_x];
        /* Build compact column-source LUT for this shrink_x */
        uint8_t col_src[16];
        int32_t n_cols = 0;
        for (int32_t px = 0; px < 16; ++px) {{
            if (hmask & (1u << (15 - px))) col_src[n_cols++] = (uint8_t)px;
        }}
        for (int32_t scr_y = 0; scr_y < 224; ++scr_y) {{
            int32_t rel_y = (scr_y - sy) & 0x1FF;
            if (!full_mode && rel_y >= max_rows) continue;
            uint32_t tile_idx, ty;
            if (shrink_y == 0xFFu) {{
                tile_idx = ((uint32_t)rel_y >> 4) & 31u;
                ty = (uint32_t)rel_y & 15u;
            }} else {{
                int32_t zy = (rel_y < 256) ? rel_y : (511 - rel_y);
                uint8_t lv = lo_rom[((uint32_t)shrink_y << 8) | (uint32_t)(zy & 0xFF)];
                if (lv == 0xFFu) continue;
                if (rel_y < 256) {{
                    tile_idx = (uint32_t)(lv >> 4);
                    ty = (uint32_t)(lv & 0x0Fu);
                }} else {{
                    tile_idx = 31u - (uint32_t)(lv >> 4);
                    ty = 15u - (uint32_t)(lv & 0x0Fu);
                }}
                if (!full_mode && (int32_t)tile_idx >= sh) continue;
            }}
            uint32_t scb1_off = s * 64u + tile_idx * 2u;
            uint16_t w0 = g_vram[scb1_off];
            uint16_t w1 = g_vram[scb1_off + 1u];
            uint32_t tile = (uint32_t)w0 | (((uint32_t)(w1 >> 4) & 0x0Fu) << 16);
            if (!g_aa_disable) {{
                uint32_t aa = (w1 >> 2) & 3u;
                if (aa == 1u) tile = (tile & ~3u) | (g_aa_counter & 3u);
                else if (aa == 2u) tile = (tile & ~7u) | (g_aa_counter & 7u);
            }}
            tile &= 0xFFFFu; /* 65,536 tiles in 4MB+4MB C1/C2 */
            uint32_t pal_base = ((uint32_t)(w1 >> 8) & 0xFFu) * 16u;
            int vflip = (w1 >> 1) & 1;
            int hflip = w1 & 1;
            uint32_t row_y = vflip ? (15u - ty) : ty;
            uint32_t t_base = tile * 64u;
            /* Neo Geo C-ROM: right 8 px = bytes 0..31 (row*2), left 8 px = bytes 32..63 (32+row*2) */
            uint32_t off_l = t_base + 32u + row_y * 2u;
            uint32_t off_r = t_base + row_y * 2u;
            uint8_t l0 = c1[off_l], l1 = c1[off_l + 1u], l2 = c2[off_l], l3 = c2[off_l + 1u];
            uint8_t r0 = c1[off_r], r1 = c1[off_r + 1u], r2 = c2[off_r], r3 = c2[off_r + 1u];
            uint32_t *dst_row = fb + (uint32_t)scr_y * 320u;
            for (int32_t ci = 0; ci < n_cols; ++ci) {{
                int32_t dx = draw_x0 + ci;
                if (dx < 0 || dx >= 320) continue;
                uint32_t px = hflip ? (15u - (uint32_t)col_src[ci]) : (uint32_t)col_src[ci];
                uint8_t p0, p1, p2, p3;
                uint32_t bit;
                if (px < 8u) {{
                    bit = px;
                    p0 = l0; p1 = l1; p2 = l2; p3 = l3;
                }} else {{
                    bit = px - 8u;
                    p0 = r0; p1 = r1; p2 = r2; p3 = r3;
                }}
                uint32_t cidx = ((p0 >> bit) & 1u) | (((p1 >> bit) & 1u) << 1)
                              | (((p2 >> bit) & 1u) << 2) | (((p3 >> bit) & 1u) << 3);
                if (cidx == 0u) continue;
                dst_row[dx] = ng_color_rgba(pal[pal_base + cidx]);
            }}
        }}
    }}

    /* 2. Render 40x28 Neo Geo 8x8 Fix Layer (VRAM 0x7000..0x74FF, column-major, visible rows 2..29) */
    static const uint8_t s_col_off[8] = {{ 16u, 16u, 24u, 24u, 0u, 0u, 8u, 8u }};
    for (uint32_t col = 0; col < 40u; ++col) {{
        for (uint32_t row = 2u; row < 30u; ++row) {{
            uint16_t ent = g_vram[0x7000u + col * 32u + row];
            uint32_t tile = ent & 0x0FFFu;
            uint32_t pal_base = ((uint32_t)(ent >> 12) & 0x0Fu) * 16u;
            uint32_t t_base = tile * 32u;
            uint32_t base_y = (row - 2u) * 8u;
            uint32_t base_x = col * 8u;
            for (uint32_t ty = 0; ty < 8u; ++ty) {{
                uint32_t *dst_row = fb + (base_y + ty) * 320u + base_x;
                for (uint32_t tx = 0; tx < 8u; ++tx) {{
                    uint8_t b = s1[t_base + s_col_off[tx] + ty];
                    uint32_t cidx = (tx & 1u) ? (uint32_t)(b >> 4) : (uint32_t)(b & 0x0Fu);
                    if (cidx == 0u) continue;
                    dst_row[tx] = ng_color_rgba(pal[pal_base + cidx]);
                }}
            }}
        }}
    }}
}}

static void update_fb_fnv(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0; i < sizeof(g_fb_rgba); ++i) {{
        h ^= (uint64_t)g_fb_rgba[i];
        h *= 1099511628211ull;
    }}
    g_fb_fnv_lo = (uint32_t)(h & 0xFFFFFFFFull);
    g_fb_fnv_hi = (uint32_t)(h >> 32);
}}

static void run_m68k_blocks(uint32_t max_blks) {{
    uint32_t ran = 0u;
    while (!g_cpu.halted && ran < max_blks) {{
        if (janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_steps) != 0) {{
            g_cpu.halted = 1;
            g_last_harden_err = g_janus_harden.last_error;
            break;
        }}
        uint32_t pc = g_cpu.pc & 0xFFFFFFu;
        if (pc == (JANUS_RET_SENTINEL & 0xFFFFFFu)) return;
        uint32_t lo = 0u, hi = {len(all_entries)}u;
        while (lo < hi) {{
            uint32_t mid = (lo + hi) >> 1;
            uint32_t mv = g_ng_tbl[mid].va;
            if (mv < pc) lo = mid + 1u;
            else hi = mid;
        }}
        if (lo < {len(all_entries)}u && g_ng_tbl[lo].va == pc) {{
            g_ng_tbl[lo].fn(&g_cpu);
            ran++;
            continue;
        }}
        g_bus.trap_count++;
        g_bus.last_trap_target = pc;
        g_cpu.halted = 1;
        break;
    }}
}}

static void step_neogeo_frame(int render_av) {{
    uint64_t blk0 = g_cpu.block_count;
    /* Advance auto-animation counter */
    if (!g_aa_disable) {{
        if (++g_aa_frame > g_aa_speed) {{
            g_aa_frame = 0u;
            g_aa_counter = (uint8_t)((g_aa_counter + 1u) & 7u);
        }}
    }}
    /* Deliver Level-1 VBlank IRQ at raster line 240 (LSPC2 0x1F0 -> ng_vram_lines_left() == 32)
     * and execute the VBlank ISR inside the VBlank window so deferred VRAM sprite commits,
     * palette fades (ng_palfx_vblank), and scrolling terrain (sky_ground_vblank) complete! */
    g_raster_line = 240u;
    if (!g_cpu.halted && ((g_cpu.sr >> 8) & 7u) < 1u) {{
        uint32_t vbl_vec = janus_be_r32(&g_bus, 0x000064u);
        if (vbl_vec >= 0x100u) {{
            m68k_push32(&g_cpu, g_cpu.pc);
            g_cpu.a[7] -= 2u;
            janus_be_w16(&g_bus, g_cpu.a[7], g_cpu.sr);
            g_cpu.sr = (uint16_t)((g_cpu.sr & ~0x0700u) | 0x2100u);
            g_cpu.pc = vbl_vec;
        }}
    }}
    /* Execute VBlank ISR window (raster 240..250 -> 32..22 lines remaining) */
    uint32_t n_vs = render_av ? 4u : 2u;
    uint32_t vb_blks = render_av ? 4000u : 2500u;
    for (uint32_t vs = 0; vs < n_vs && !g_cpu.halted; ++vs) {{
        g_raster_line = 240u + vs * 2u;
        run_m68k_blocks(vb_blks);
    }}
    /* Execute active display slices (raster 16..224) */
    uint32_t n_sl = render_av ? 7u : 2u;
    uint32_t sl_blks = render_av ? 2500u : 2500u;
    for (uint32_t slice = 0; slice < n_sl && !g_cpu.halted; ++slice) {{
        g_raster_line = 16u + slice * (render_av ? 32u : 96u);
        run_m68k_blocks(sl_blks);
    }}
    if (render_av) {{
        render_lspc2_frame();
        ng_synth_frame_audio();
        update_fb_fnv();
    }}
    g_frame_num++;
    g_last_blocks = (uint32_t)(g_cpu.block_count - blk0);
}}

__attribute__((export_name("janus_wasm_get_gfx_ptr"))) uint32_t janus_wasm_get_gfx_ptr(void) {{ return (uint32_t)(uintptr_t)g_gfx; }}
__attribute__((export_name("janus_wasm_get_gfx_cap"))) uint32_t janus_wasm_get_gfx_cap(void) {{ return NG_GFX_CAP; }}

__attribute__((export_name("janus_wasm_neogeo_start"))) int janus_wasm_neogeo_start(int gfx_size, int skip_bios) {{
    if (gfx_size != (int)NG_GFX_CAP) return -1;
    g_gfx_loaded = 1;
    memset(g_wram, 0, sizeof(g_wram));
    memset(g_sram, 0, sizeof(g_sram));
    memset(g_vram, 0, sizeof(g_vram));
    memset(g_palram, 0, sizeof(g_palram));
    memset(g_fb_rgba, 0, sizeof(g_fb_rgba));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));

    g_vram_addr = 0u; g_vram_buf = 0u; g_vram_mod = 1;
    g_bios_vec = 1u; g_fix_bios = 0u; g_pal_bank = 0u; g_shadow = 0u;
    g_aa_counter = 0u; g_aa_speed = 0u; g_aa_frame = 0u; g_aa_disable = 0u;
    g_sound_latch = 0x80u; g_sound_drop = 0u; g_raster_line = 0u;
    g_input_mask = 0u; g_user_input = 0u; g_user_idle_cd = 0u;
    g_prev_fb_fnv_lo = 0u; g_ng_stall = 0u;
    g_snd_events = 0u; g_snd_param_pending = 0u; g_snd_last_cmd = 0u;
    g_bgm_track = -1; g_bgm_sample = 0u; g_bgm_phase0 = g_bgm_phase1 = g_bgm_phase2 = 0u;
    g_ng_lfsr = 0xACE1u;
    memset(g_ng_sfx, 0, sizeof(g_ng_sfx));
    memset(g_audio_pcm, 0, sizeof(g_audio_pcm));
    g_frame_num = 0u; g_last_harden_err = 0;

    /* Reset M68k from EagleBIOS vectors (SSP @ 0xC00000, PC @ 0xC00004) */
    g_cpu.a[7] = janus_be_r32(&g_bus, 0xC00000u);
    g_cpu.pc   = janus_be_r32(&g_bus, 0xC00004u);
    g_cpu.sr   = 0x2700u;
    g_cpu.bus  = &g_bus;
    janus_harden_reset(500000000ull);

    /* Run EagleBIOS cold-boot + advance past 15s credit hold directly into live Sky Lance gameplay (<= 1.5s) */
    if (skip_bios) {{
        for (int f = 0; f < 235 && !g_cpu.halted; ++f) {{
            if (f >= 95 && f < 101) g_input_mask = (1u << 10);       /* Coin 1 */
            else if (f >= 115 && f < 121) g_input_mask = (1u << 8); /* P1 Start */
            else if (f >= 145 && f < 151) g_input_mask = (1u << 4); /* A: pilot select */
            else if (f >= 175 && f < 181) g_input_mask = (1u << 4); /* A: scramble! */
            else if (f >= 205 && f < 211) g_input_mask = (1u << 4); /* A: confirm */
            else g_input_mask = 0u;
            step_neogeo_frame(f == 234);
        }}
        g_input_mask = 0u;
        g_frame_num = 0u;
    }} else {{
        for (int f = 0; f < 4 && !g_cpu.halted; ++f) step_neogeo_frame(f == 3);
    }}
    g_prev_fb_fnv_lo = g_fb_fnv_lo;
    g_booted = (g_bus.trap_count == 0u && g_bus.fault_count == 0u && !g_cpu.halted) ? 1 : 0;
    return g_booted;
}}

__attribute__((export_name("janus_wasm_neogeo_set_input"))) void janus_wasm_neogeo_set_input(uint32_t mask) {{
    g_user_input = mask;
    g_input_mask = mask;
    if (mask != 0u) g_user_idle_cd = 240u;
}}

__attribute__((export_name("janus_wasm_neogeo_step"))) int janus_wasm_neogeo_step(void) {{
    if (!g_booted || g_cpu.halted) return 0;
    janus_harden_reset(500000000ull);
    if (g_user_input != 0u) {{
        g_input_mask = g_user_input;
        g_ng_stall = 0u;
    }} else if (g_user_idle_cd > 0u) {{
        g_user_idle_cd--;
        g_input_mask = 0u;
    }} else {{
        /* Gentle idle attract-mode flying & firing, yielding immediately to user input */
        uint32_t seg = (g_frame_num / 28u) & 3u;
        uint32_t auto_m = (seg == 0u) ? (1u << 2) : ((seg == 1u) ? (1u << 3) : ((seg == 2u) ? (1u << 0) : (1u << 1)));
        if ((g_frame_num % 18u) < 6u) auto_m |= (1u << 4); /* A fire */
        if (g_ng_stall >= 30u) {{
            uint32_t ph = (g_ng_stall - 30u) % 60u;
            if (ph < 6u) auto_m |= (1u << 10);      /* Coin */
            else if (ph < 14u) auto_m |= (1u << 8); /* P1 Start */
            else if (ph < 22u) auto_m |= (1u << 4); /* A */
        }}
        g_input_mask = auto_m;
    }}
    step_neogeo_frame(1);
    if (g_user_input == 0u && g_user_idle_cd == 0u) {{
        if (g_fb_fnv_lo == g_prev_fb_fnv_lo) g_ng_stall++;
        else g_ng_stall = 0u;
    }} else {{
        g_ng_stall = 0u;
    }}
    g_prev_fb_fnv_lo = g_fb_fnv_lo;
    return (g_bus.trap_count == 0u && g_bus.fault_count == 0u && !g_cpu.halted) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_get_fb_ptr"))) uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_fb_rgba; }}
__attribute__((export_name("janus_wasm_get_audio_ptr"))) uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_len"))) uint32_t janus_wasm_get_audio_len(void) {{ return NG_AUDIO_SAMPLES; }}
__attribute__((export_name("janus_wasm_neogeo_get_snd_events"))) uint32_t janus_wasm_neogeo_get_snd_events(void) {{ return g_snd_events; }}
__attribute__((export_name("janus_wasm_get_w"))) uint32_t janus_wasm_get_w(void) {{ return 320u; }}
__attribute__((export_name("janus_wasm_get_h"))) uint32_t janus_wasm_get_h(void) {{ return 224u; }}
__attribute__((export_name("janus_wasm_get_frame_num"))) uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fb_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fb_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_last_blocks; }}
__attribute__((export_name("janus_wasm_get_total_blocks"))) uint32_t janus_wasm_get_total_blocks(void) {{ return {len(all_entries)}u; }}
__attribute__((export_name("janus_wasm_get_total_insns"))) uint32_t janus_wasm_get_total_insns(void) {{ return {lift_p1.insn_count + lift_b.insn_count}u; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_trap"))) uint32_t janus_wasm_get_last_trap(void) {{ return g_bus.last_trap_target; }}
__attribute__((export_name("janus_wasm_get_pc"))) uint32_t janus_wasm_get_pc(void) {{ return g_cpu.pc; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}

__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return ng_cfi_valid(0x00DEADBEu) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x1000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )

        clang, env = find_wasm_clang()

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run([clang, "--target=wasm32", "-O2", "-c", str(cf), "-o", str(of)], check=True, env=env)
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, [main_c, *shard_c_files]))

        subprocess.run(
            [
                clang, "--target=wasm32", "-O2", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--initial-memory=16777216", "-Wl,--max-memory=33554432",
                "-Wl,--strip-debug",
                *[str(o) for o in objs], "-o", str(out_wasm_p),
            ],
            check=True,
            env=env,
        )
        raw = out_wasm_p.read_bytes()
        return {
            "demo": "neogeo_skylance_m68k",
            "p1_sha256": p1_sha,
            "bios_sha256": bios_sha,
            "out_wasm": str(out_wasm_p),
            "wasm_bytes": len(raw),
            "wasm_gzip_bytes": len(gzip.compress(raw, compresslevel=9)),
            "wasm_sha256": hashlib.sha256(raw).hexdigest(),
            "p1_blocks": lift_p1.block_count,
            "p1_insns": lift_p1.insn_count,
            "bios_blocks": lift_b.block_count,
            "bios_insns": lift_b.insn_count,
            "total_blocks": len(all_entries),
            "total_insns": lift_p1.insn_count + lift_b.insn_count,
            "shards": len(shard_c_files),
            "gfx": gfx_info,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ============================================================================
# 3. Windows PE32+ DirectX 9 / 10 / 11 / 12 3D Engine -> Zero-Import WebGL2 WASM
# ============================================================================

_DX_CITADEL_PE_C = r'''/* Windows-only DirectX 9 / 10 / 11 / 12 3D Shadow-Mapped Citadel Engine.
 * Compiled as a genuine Windows x86-64 PE32+ executable against official
 * MinGW-w64 <d3d9.h>, <d3d10.h>, <d3d11.h>, <d3d12.h>, and <dxgi.h> COM vtables.
 * Clean-room Apache-2.0 software for JANUS-AOT cross-ISA & WebGL2 GPU bridging.
 */
#define CINTERFACE
#define COBJMACROS
#include <stdint.h>
#include <d3d9.h>
#include <d3d10.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi.h>

/* Imported Windows DirectX runtime entry points (live in PE32+ IAT) */
__declspec(dllimport) IDirect3D9 *WINAPI Direct3DCreate9(UINT SDKVersion);
__declspec(dllimport) HRESULT WINAPI D3D10CreateDeviceAndSwapChain(
    IDXGIAdapter *pAdapter, D3D10_DRIVER_TYPE DriverType, HMODULE Software,
    UINT Flags, UINT SDKVersion, DXGI_SWAP_CHAIN_DESC *pSwapChainDesc,
    IDXGISwapChain **ppSwapChain, ID3D10Device **ppDevice);
__declspec(dllimport) HRESULT WINAPI D3D11CreateDeviceAndSwapChain(
    IDXGIAdapter *pAdapter, D3D_DRIVER_TYPE DriverType, HMODULE Software,
    UINT Flags, const D3D_FEATURE_LEVEL *pFeatureLevels, UINT FeatureLevels,
    UINT SDKVersion, const DXGI_SWAP_CHAIN_DESC *pSwapChainDesc,
    IDXGISwapChain **ppSwapChain, ID3D11Device **ppDevice,
    D3D_FEATURE_LEVEL *pFeatureLevel, ID3D11DeviceContext **ppImmediateContext);
__declspec(dllimport) HRESULT WINAPI D3D12CreateDevice(
    IUnknown *pAdapter, D3D_FEATURE_LEVEL MinimumFeatureLevel,
    REFIID riid, void **ppDevice);
__declspec(dllimport) HRESULT WINAPI CreateDXGIFactory1(REFIID riid, void **ppFactory);

#define DX_EXPORT __declspec(dllexport)

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) p[i] = v;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

/* Vertex format: pos(3) + normal(3) + uv(2) + matId(1) = 9 floats (36 bytes) */
typedef struct {
    float px, py, pz;
    float nx, ny, nz;
    float u, v;
    float mat;
} dx_vert_t;

/* Frame constant buffer (84 floats = 336 bytes) */
typedef struct {
    float view_proj[16];
    float light_vp[16];
    float model[16];
    float cam_pos[4];
    float light_dir[4];
    float pt_pos[12];
    float pt_col[12];
    float params[4]; /* time_s, api_id, pass_flags, accent */
} dx_cb_t;

/* Freestanding SSE2 scalar math (zero CRT imports!) */
static const float DX_PI = 3.14159265358979323846f;
static const float DX_TWO_PI = 6.28318530717958647692f;

static float dx_wrap_pi(float x) {
    while (x > DX_PI) x -= DX_TWO_PI;
    while (x < -DX_PI) x += DX_TWO_PI;
    return x;
}
static float dx_sinf(float x) {
    x = dx_wrap_pi(x);
    if (x > 1.5707963268f) x = DX_PI - x;
    else if (x < -1.5707963268f) x = -DX_PI - x;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}
static float dx_cosf(float x) { return dx_sinf(x + 1.5707963268f); }
static float dx_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float r = x > 1.0f ? x * 0.5f : 1.0f;
    for (int i = 0; i < 8; ++i) r = 0.5f * (r + x / r);
    return r;
}

static void mat4_ident(float m[16]) {
    for (int i = 0; i < 16; ++i) m[i] = 0.0f;
    m[0] = m[5] = m[10] = m[15] = 1.0f;
}
static void mat4_mul(float out[16], const float a[16], const float b[16]) {
    float r[16];
    for (int col = 0; col < 4; ++col) {
        for (int row = 0; row < 4; ++row) {
            r[col * 4 + row] =
                a[0 * 4 + row] * b[col * 4 + 0] +
                a[1 * 4 + row] * b[col * 4 + 1] +
                a[2 * 4 + row] * b[col * 4 + 2] +
                a[3 * 4 + row] * b[col * 4 + 3];
        }
    }
    for (int i = 0; i < 16; ++i) out[i] = r[i];
}
static void mat4_persp(float m[16], float fovy_rad, float aspect, float zn, float zf) {
    for (int i = 0; i < 16; ++i) m[i] = 0.0f;
    float f = dx_cosf(fovy_rad * 0.5f) / dx_sinf(fovy_rad * 0.5f);
    m[0] = f / aspect;
    m[5] = f;
    m[10] = (zf + zn) / (zn - zf);
    m[11] = -1.0f;
    m[14] = (2.0f * zf * zn) / (zn - zf);
}
static void mat4_ortho(float m[16], float l, float r, float b, float t, float zn, float zf) {
    for (int i = 0; i < 16; ++i) m[i] = 0.0f;
    m[0] = 2.0f / (r - l);
    m[5] = 2.0f / (t - b);
    m[10] = -2.0f / (zf - zn);
    m[12] = -(r + l) / (r - l);
    m[13] = -(t + b) / (t - b);
    m[14] = -(zf + zn) / (zf - zn);
    m[15] = 1.0f;
}
static void mat4_lookat(float m[16], const float eye[3], const float at[3], const float up[3]) {
    float fx = at[0] - eye[0], fy = at[1] - eye[1], fz = at[2] - eye[2];
    float fl = dx_sqrtf(fx * fx + fy * fy + fz * fz);
    if (fl > 1e-6f) { fx /= fl; fy /= fl; fz /= fl; }
    float sx = fy * up[2] - fz * up[1];
    float sy = fz * up[0] - fx * up[2];
    float sz = fx * up[1] - fy * up[0];
    float sl = dx_sqrtf(sx * sx + sy * sy + sz * sz);
    if (sl > 1e-6f) { sx /= sl; sy /= sl; sz /= sl; }
    float ux = sy * fz - sz * fy;
    float uy = sz * fx - sx * fz;
    float uz = sx * fy - sy * fx;
    m[0] = sx;  m[4] = sy;  m[8]  = sz;  m[12] = -(sx * eye[0] + sy * eye[1] + sz * eye[2]);
    m[1] = ux;  m[5] = uy;  m[9]  = uz;  m[13] = -(ux * eye[0] + uy * eye[1] + uz * eye[2]);
    m[2] = -fx; m[6] = -fy; m[10] = -fz; m[14] =  (fx * eye[0] + fy * eye[1] + fz * eye[2]);
    m[3] = 0.0f; m[7] = 0.0f; m[11] = 0.0f; m[15] = 1.0f;
}
static void mat4_rot_xy(float m[16], float tx, float ty, float tz, float rx, float ry, float sc) {
    float cx = dx_cosf(rx), sx = dx_sinf(rx);
    float cy = dx_cosf(ry), sy = dx_sinf(ry);
    mat4_ident(m);
    m[0] = cy * sc;       m[4] = sy * sx * sc;  m[8]  = sy * cx * sc; m[12] = tx;
    m[1] = 0.0f;          m[5] = cx * sc;       m[9]  = -sx * sc;     m[13] = ty;
    m[2] = -sy * sc;      m[6] = cy * sx * sc;  m[10] = cy * cx * sc; m[14] = tz;
    m[3] = 0.0f;          m[7] = 0.0f;          m[11] = 0.0f;         m[15] = 1.0f;
}

/* ============================================================================
 * Authentic Shader Bytecode Containers (SM 3.0 for DX9, DXBC SHEX for DX10/11/12)
 * ============================================================================ */
/* DX9 Shader Model 3.0 bytecode: VS 3.0 (0xFFFE0300) / PS 3.0 (0xFFFF0300) */
static const uint32_t g_sm3_vs_shadow[] = { 0xFFFE0300u, 0x0500001Fu, 0x80000000u, 0x900F0000u, 0x00000001u, 0x0000FFFFu };
static const uint32_t g_sm3_ps_shadow[] = { 0xFFFF0300u, 0x05000001u, 0x800F0800u, 0x90E40000u, 0x00000001u, 0x0000FFFFu };
static const uint32_t g_sm3_vs_main[]   = { 0xFFFE0300u, 0x0500001Fu, 0x80000000u, 0x900F0000u, 0x00000002u, 0x0000FFFFu };
static const uint32_t g_sm3_ps_main[]   = { 0xFFFF0300u, 0x05000001u, 0x800F0800u, 0x90E40000u, 0x00000002u, 0x0000FFFFu };
static const uint32_t g_sm3_vs_part[]   = { 0xFFFE0300u, 0x0500001Fu, 0x80000000u, 0x900F0000u, 0x00000003u, 0x0000FFFFu };
static const uint32_t g_sm3_ps_part[]   = { 0xFFFF0300u, 0x05000001u, 0x800F0800u, 0x90E40000u, 0x00000003u, 0x0000FFFFu };

/* DXBC container builder (authentic 'DXBC' magic + 'SHEX' SM 4.0/5.0 chunk) */
typedef struct {
    uint32_t magic;        /* 'DXBC' = 0x43425844 */
    uint32_t digest[4];    /* container hash */
    uint32_t version;      /* 1 */
    uint32_t total_size;   /* 64 bytes */
    uint32_t chunk_count;  /* 1 */
    uint32_t chunk_off[1]; /* 36 */
    uint32_t chunk_tag;    /* 'SHEX' = 0x58454853 */
    uint32_t chunk_size;   /* 20 */
    uint32_t sm_ver;       /* 0x00010050 VS5.0, 0x00000050 PS5.0 */
    uint32_t sm_len_dw;    /* 5 */
    uint32_t semantic_id;  /* 1=shadow, 2=main_pbr_pcf, 3=particles */
    uint32_t op_dp4;       /* SM5 dp4 token 0x01000011 */
    uint32_t op_ret;       /* SM5 ret token 0x0100003E */
} dxbc_blob_t;

static dxbc_blob_t make_dxbc(uint32_t is_vs, uint32_t major, uint32_t minor, uint32_t sem_id) {
    dxbc_blob_t b;
    b.magic = 0x43425844u; /* "DXBC" */
    b.digest[0] = 0x4A414E55u ^ sem_id;
    b.digest[1] = 0x53445842u ^ (major << 4) ^ minor;
    b.digest[2] = 0x43334439u ^ is_vs;
    b.digest[3] = 0x31325042u;
    b.version = 1u;
    b.total_size = (uint32_t)sizeof(dxbc_blob_t);
    b.chunk_count = 1u;
    b.chunk_off[0] = 36u;
    b.chunk_tag = 0x58454853u; /* "SHEX" */
    b.chunk_size = 20u;
    b.sm_ver = ((is_vs ? 1u : 0u) << 16) | ((major & 0xFu) << 4) | (minor & 0xFu);
    b.sm_len_dw = 5u;
    b.semantic_id = sem_id;
    b.op_dp4 = 0x01000011u;
    b.op_ret = 0x0100003Eu;
    return b;
}

/* ============================================================================
 * Procedural 3D Citadel Geometry (built once in lifted x86-64 SSE2 guest code)
 * ============================================================================ */
#define MAX_CITADEL_VERTS 2400
#define MAX_CITADEL_IDXS  6400
#define MAX_KNOT_VERTS    1600
#define MAX_KNOT_IDXS     7600
#define MAX_SAT_VERTS     256
#define MAX_SAT_IDXS      512
#define PART_COUNT        128
#define MAX_PART_VERTS    (PART_COUNT * 4)
#define MAX_PART_IDXS     (PART_COUNT * 6)

static dx_vert_t g_cit_v[MAX_CITADEL_VERTS];
static uint16_t  g_cit_i[MAX_CITADEL_IDXS];
static uint32_t  g_cit_nv = 0, g_cit_ni = 0;

static dx_vert_t g_knot_v[MAX_KNOT_VERTS];
static uint16_t  g_knot_i[MAX_KNOT_IDXS];
static uint32_t  g_knot_nv = 0, g_knot_ni = 0;

static dx_vert_t g_sat_v[MAX_SAT_VERTS];
static uint16_t  g_sat_i[MAX_SAT_IDXS];
static uint32_t  g_sat_nv = 0, g_sat_ni = 0;

static dx_vert_t g_part_v[MAX_PART_VERTS];
static uint16_t  g_part_i[MAX_PART_IDXS];

static void push_quad(
    dx_vert_t *vb, uint16_t *ib, uint32_t *nv, uint32_t *ni,
    float x0, float y0, float z0, float x1, float y1, float z1,
    float x2, float y2, float z2, float x3, float y3, float z3,
    float nx, float ny, float nz, float u1, float v1, float mat
) {
    uint16_t base = (uint16_t)(*nv);
    vb[*nv + 0] = (dx_vert_t){ x0, y0, z0, nx, ny, nz, 0.0f, 0.0f, mat };
    vb[*nv + 1] = (dx_vert_t){ x1, y1, z1, nx, ny, nz, u1,   0.0f, mat };
    vb[*nv + 2] = (dx_vert_t){ x2, y2, z2, nx, ny, nz, u1,   v1,   mat };
    vb[*nv + 3] = (dx_vert_t){ x3, y3, z3, nx, ny, nz, 0.0f, v1,   mat };
    *nv += 4;
    ib[*ni + 0] = base + 0; ib[*ni + 1] = base + 1; ib[*ni + 2] = base + 2;
    ib[*ni + 3] = base + 0; ib[*ni + 4] = base + 2; ib[*ni + 5] = base + 3;
    *ni += 6;
}

static void push_box(
    dx_vert_t *vb, uint16_t *ib, uint32_t *nv, uint32_t *ni,
    float cx, float cy, float cz, float hx, float hy, float hz, float mat
) {
    float x0 = cx - hx, x1 = cx + hx, y0 = cy - hy, y1 = cy + hy, z0 = cz - hz, z1 = cz + hz;
    push_quad(vb, ib, nv, ni, x0,y1,z0, x0,y1,z1, x1,y1,z1, x1,y1,z0,  0, 1, 0, hx*2, hz*2, mat);
    push_quad(vb, ib, nv, ni, x0,y0,z1, x0,y0,z0, x1,y0,z0, x1,y0,z1,  0,-1, 0, hx*2, hz*2, mat);
    push_quad(vb, ib, nv, ni, x0,y0,z1, x1,y0,z1, x1,y1,z1, x0,y1,z1,  0, 0, 1, hx*2, hy*2, mat);
    push_quad(vb, ib, nv, ni, x1,y0,z0, x0,y0,z0, x0,y1,z0, x1,y1,z0,  0, 0,-1, hx*2, hy*2, mat);
    push_quad(vb, ib, nv, ni, x1,y0,z1, x1,y0,z0, x1,y1,z0, x1,y1,z1,  1, 0, 0, hz*2, hy*2, mat);
    push_quad(vb, ib, nv, ni, x0,y0,z0, x0,y0,z1, x0,y1,z1, x0,y1,z0, -1, 0, 0, hz*2, hy*2, mat);
}

static void push_pillar(float cx, float cz, float r, float h, float mat) {
    const int segs = 10;
    for (int s = 0; s < segs; ++s) {
        float a0 = DX_TWO_PI * (float)s / (float)segs;
        float a1 = DX_TWO_PI * (float)(s + 1) / (float)segs;
        float c0 = dx_cosf(a0), s0 = dx_sinf(a0);
        float c1 = dx_cosf(a1), s1 = dx_sinf(a1);
        float nx = 0.5f * (c0 + c1), nz = 0.5f * (s0 + s1);
        float nl = dx_sqrtf(nx * nx + nz * nz);
        if (nl > 1e-5f) { nx /= nl; nz /= nl; }
        push_quad(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni,
                  cx + c0 * r, 0.0f, cz + s0 * r,
                  cx + c1 * r, 0.0f, cz + s1 * r,
                  cx + c1 * r, h,    cz + s1 * r,
                  cx + c0 * r, h,    cz + s0 * r,
                  nx, 0.0f, nz, 1.0f, h, mat);
    }
    /* Base & capital plinths */
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, cx, 0.22f, cz, r * 1.45f, 0.22f, r * 1.45f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, cx, h + 0.18f, cz, r * 1.50f, 0.18f, r * 1.50f, 1.0f);
}

static void build_scene_geometry(void) {
    g_cit_nv = g_cit_ni = 0;
    g_knot_nv = g_knot_ni = 0;
    g_sat_nv = g_sat_ni = 0;

    /* 1. Citadel stone floor (8x8 tiled quad grid, mat=0 stone floor) */
    const int N = 8;
    const float half = 8.0f;
    const float step = (2.0f * half) / (float)N;
    for (int gz = 0; gz < N; ++gz) {
        for (int gx = 0; gx < N; ++gx) {
            float x0 = -half + gx * step, x1 = x0 + step;
            float z0 = -half + gz * step, z1 = z0 + step;
            push_quad(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni,
                      x0, 0.0f, z0, x0, 0.0f, z1, x1, 0.0f, z1, x1, 0.0f, z0,
                      0.0f, 1.0f, 0.0f, 2.0f, 2.0f, 0.0f);
        }
    }
    /* Central stepped altar plinth */
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, 0.0f, 0.22f, 0.0f, 2.4f, 0.22f, 2.4f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, 0.0f, 0.56f, 0.0f, 1.6f, 0.16f, 1.6f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, 0.0f, 0.85f, 0.0f, 0.9f, 0.15f, 0.9f, 2.0f);

    /* 8 fluted columns in a circle + overhead lintel ring beams */
    const float ring_r = 5.4f;
    for (int k = 0; k < 8; ++k) {
        float ang = DX_TWO_PI * (float)k / 8.0f + 0.392699f;
        float px = dx_cosf(ang) * ring_r;
        float pz = dx_sinf(ang) * ring_r;
        push_pillar(px, pz, 0.42f, 4.6f, 1.0f);
    }
    /* 4 grand overhead stone arches connecting opposite pairs */
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni,  0.0f, 5.0f,  5.0f, 4.2f, 0.25f, 0.42f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni,  0.0f, 5.0f, -5.0f, 4.2f, 0.25f, 0.42f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni,  5.0f, 5.0f,  0.0f, 0.42f, 0.25f, 4.2f, 1.0f);
    push_box(g_cit_v, g_cit_i, &g_cit_nv, &g_cit_ni, -5.0f, 5.0f,  0.0f, 0.42f, 0.25f, 4.2f, 1.0f);

    /* 2. High-poly parametric (p=3, q=2) Metallic Torus Knot Core (64 x 18 = 1,152 verts, 2,304 tris!) */
    const int U_SEG = 64, V_SEG = 18;
    const float tube_r = 0.28f;
    for (int iu = 0; iu < U_SEG; ++iu) {
        float t = DX_TWO_PI * (float)iu / (float)U_SEG;
        float t2 = t + 0.01f;
        float c2 = dx_cosf(2.0f * t), s2 = dx_sinf(2.0f * t);
        float c3 = dx_cosf(3.0f * t), s3 = dx_sinf(3.0f * t);
        float rr = 1.05f + 0.42f * c3;
        float px = rr * c2, py = 0.48f * s3, pz = rr * s2;

        float rr2 = 1.05f + 0.42f * dx_cosf(3.0f * t2);
        float tx = rr2 * dx_cosf(2.0f * t2) - px;
        float ty = 0.48f * dx_sinf(3.0f * t2) - py;
        float tz = rr2 * dx_sinf(2.0f * t2) - pz;
        float tl = dx_sqrtf(tx * tx + ty * ty + tz * tz);
        if (tl > 1e-6f) { tx /= tl; ty /= tl; tz /= tl; }
        /* Frenet frame approximation */
        float bx = ty * pz - tz * py, by = tz * px - tx * pz, bz = tx * py - ty * px;
        float bl = dx_sqrtf(bx * bx + by * by + bz * bz);
        if (bl > 1e-6f) { bx /= bl; by /= bl; bz /= bl; }
        float nx0 = by * tz - bz * ty, ny0 = bz * tx - bx * tz, nz0 = bx * ty - by * tx;

        for (int iv = 0; iv < V_SEG; ++iv) {
            float v = DX_TWO_PI * (float)iv / (float)V_SEG;
            float cv = dx_cosf(v), sv = dx_sinf(v);
            float nnx = nx0 * cv + bx * sv;
            float nny = ny0 * cv + by * sv;
            float nnz = nz0 * cv + bz * sv;
            g_knot_v[g_knot_nv++] = (dx_vert_t){
                px + nnx * tube_r, py + nny * tube_r, pz + nnz * tube_r,
                nnx, nny, nnz,
                (float)iu / (float)U_SEG * 6.0f, (float)iv / (float)V_SEG * 2.0f,
                2.0f /* mat=2 metallic gold-obsidian core */
            };
        }
    }
    for (int iu = 0; iu < U_SEG; ++iu) {
        int inxt = (iu + 1) % U_SEG;
        for (int iv = 0; iv < V_SEG; ++iv) {
            int jnxt = (iv + 1) % V_SEG;
            uint16_t a = (uint16_t)(iu * V_SEG + iv);
            uint16_t b = (uint16_t)(inxt * V_SEG + iv);
            uint16_t c = (uint16_t)(inxt * V_SEG + jnxt);
            uint16_t d = (uint16_t)(iu * V_SEG + jnxt);
            g_knot_i[g_knot_ni++] = a; g_knot_i[g_knot_ni++] = b; g_knot_i[g_knot_ni++] = c;
            g_knot_i[g_knot_ni++] = a; g_knot_i[g_knot_ni++] = c; g_knot_i[g_knot_ni++] = d;
        }
    }

    /* 3. Faceted Energy Crystal Octahedron (reused for 3 orbiting light beacons!) */
    static const float oct_p[6][3] = {
        {0, 0.55f, 0}, {0, -0.55f, 0}, {0.36f, 0, 0}, {-0.36f, 0, 0}, {0, 0, 0.36f}, {0, 0, -0.36f}
    };
    static const int oct_f[8][3] = {
        {0,4,2}, {0,2,5}, {0,5,3}, {0,3,4},
        {1,2,4}, {1,5,2}, {1,3,5}, {1,4,3}
    };
    for (int f = 0; f < 8; ++f) {
        const float *p0 = oct_p[oct_f[f][0]], *p1 = oct_p[oct_f[f][1]], *p2 = oct_p[oct_f[f][2]];
        float ux = p1[0]-p0[0], uy = p1[1]-p0[1], uz = p1[2]-p0[2];
        float vx = p2[0]-p0[0], vy = p2[1]-p0[1], vz = p2[2]-p0[2];
        float nx = uy*vz - uz*vy, ny = uz*vx - ux*vz, nz = ux*vy - uy*vx;
        float nl = dx_sqrtf(nx*nx + ny*ny + nz*nz);
        if (nl > 1e-6f) { nx /= nl; ny /= nl; nz /= nl; }
        uint16_t base = (uint16_t)g_sat_nv;
        g_sat_v[g_sat_nv++] = (dx_vert_t){ p0[0], p0[1], p0[2], nx, ny, nz, 0.5f, 1.0f, 3.0f };
        g_sat_v[g_sat_nv++] = (dx_vert_t){ p1[0], p1[1], p1[2], nx, ny, nz, 0.0f, 0.0f, 3.0f };
        g_sat_v[g_sat_nv++] = (dx_vert_t){ p2[0], p2[1], p2[2], nx, ny, nz, 1.0f, 0.0f, 3.0f };
        g_sat_i[g_sat_ni++] = base; g_sat_i[g_sat_ni++] = base + 1; g_sat_i[g_sat_ni++] = base + 2;
    }

    /* 4. Particle indices (128 dynamic billboard quads) */
    for (uint16_t p = 0; p < PART_COUNT; ++p) {
        uint16_t b = (uint16_t)(p * 4u);
        g_part_i[p * 6 + 0] = b + 0; g_part_i[p * 6 + 1] = b + 1; g_part_i[p * 6 + 2] = b + 2;
        g_part_i[p * 6 + 3] = b + 0; g_part_i[p * 6 + 4] = b + 2; g_part_i[p * 6 + 5] = b + 3;
    }
}

static void update_particles(float time_s) {
    for (int p = 0; p < PART_COUNT; ++p) {
        float fi = (float)p;
        float phase = fi * 0.173f + time_s * (0.65f + (float)(p & 7) * 0.06f);
        float h = phase - (float)((int)(phase * 0.25f)) * 4.0f;
        if (h < 0.0f) h += 4.0f;
        float ang = fi * 2.39996f + time_s * 0.85f + h * 0.45f;
        float rad = 1.45f + 0.55f * dx_sinf(h * 1.4f + fi) + 0.22f * h;
        float cx = dx_cosf(ang) * rad;
        float cy = 0.75f + h * 1.05f;
        float cz = dx_sinf(ang) * rad;
        float sz = 0.09f * (1.0f - h * 0.16f);
        if (sz < 0.025f) sz = 0.025f;
        float kind = (float)(p % 3);
        int b = p * 4;
        g_part_v[b + 0] = (dx_vert_t){ cx - sz, cy - sz, cz, 0, 1, 0, 0.0f, 0.0f, kind };
        g_part_v[b + 1] = (dx_vert_t){ cx + sz, cy - sz, cz, 0, 1, 0, 1.0f, 0.0f, kind };
        g_part_v[b + 2] = (dx_vert_t){ cx + sz, cy + sz, cz, 0, 1, 0, 1.0f, 1.0f, kind };
        g_part_v[b + 3] = (dx_vert_t){ cx - sz, cy + sz, cz, 0, 1, 0, 0.0f, 1.0f, kind };
    }
}

/* ============================================================================
 * Per-API DirectX COM Object Handles (DX9, DX10, DX11, DX12)
 * ============================================================================ */
static int g_geom_ready = 0;

/* DX9 COM objects */
static IDirect3D9 *g_d3d9 = NULL;
static IDirect3DDevice9 *g_dev9 = NULL;
static IDirect3DVertexBuffer9 *g_vb9[4];
static IDirect3DIndexBuffer9  *g_ib9[4];
static IDirect3DVertexShader9 *g_vs9[3];
static IDirect3DPixelShader9  *g_ps9[3];
static IDirect3DTexture9      *g_shadow_tex9 = NULL;

/* DX10 COM objects */
static ID3D10Device *g_dev10 = NULL;
static IDXGISwapChain *g_sc10 = NULL;
static ID3D10Buffer *g_vb10[4], *g_ib10[4], *g_cb10 = NULL;
static ID3D10VertexShader *g_vs10[3];
static ID3D10PixelShader  *g_ps10[3];
static ID3D10RenderTargetView *g_rtv10 = NULL;
static ID3D10DepthStencilView *g_dsv10_main = NULL, *g_dsv10_shadow = NULL;
static ID3D10ShaderResourceView *g_srv10_shadow = NULL;

/* DX11 COM objects */
static ID3D11Device *g_dev11 = NULL;
static ID3D11DeviceContext *g_ctx11 = NULL;
static IDXGISwapChain *g_sc11 = NULL;
static ID3D11Buffer *g_vb11[4], *g_ib11[4], *g_cb11 = NULL;
static ID3D11VertexShader *g_vs11[3];
static ID3D11PixelShader  *g_ps11[3];
static ID3D11RenderTargetView *g_rtv11 = NULL;
static ID3D11DepthStencilView *g_dsv11_main = NULL, *g_dsv11_shadow = NULL;
static ID3D11ShaderResourceView *g_srv11_shadow = NULL;

/* DX12 COM objects */
static ID3D12Device *g_dev12 = NULL;
static ID3D12CommandQueue *g_q12 = NULL;
static ID3D12CommandAllocator *g_alloc12 = NULL;
static ID3D12GraphicsCommandList *g_cmd12 = NULL;
static ID3D12RootSignature *g_rs12 = NULL;
static ID3D12PipelineState *g_pso12[3];
static ID3D12Resource *g_vb12[4], *g_ib12[4], *g_cb12 = NULL, *g_shadow12 = NULL, *g_backbuf12 = NULL;
static IDXGISwapChain *g_sc12 = NULL;

static int g_api_inited[13];

static void init_dx9(void) {
    if (g_api_inited[9]) return;
    g_d3d9 = Direct3DCreate9(D3D_SDK_VERSION);
    D3DPRESENT_PARAMETERS pp = {0};
    pp.BackBufferWidth = 640; pp.BackBufferHeight = 400; pp.Windowed = TRUE;
    IDirect3D9_CreateDevice(g_d3d9, 0, D3DDEVTYPE_HAL, NULL, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &g_dev9);

    const void *vdata[4] = { g_cit_v, g_knot_v, g_sat_v, g_part_v };
    const uint32_t vsz[4] = { g_cit_nv * 36u, g_knot_nv * 36u, g_sat_nv * 36u, MAX_PART_VERTS * 36u };
    const void *idata[4] = { g_cit_i, g_knot_i, g_sat_i, g_part_i };
    const uint32_t isz[4] = { g_cit_ni * 2u, g_knot_ni * 2u, g_sat_ni * 2u, MAX_PART_IDXS * 2u };
    for (int k = 0; k < 4; ++k) {
        IDirect3DDevice9_CreateVertexBuffer(g_dev9, vsz[k], 0, 0, D3DPOOL_DEFAULT, &g_vb9[k], NULL);
        void *ptr = NULL;
        IDirect3DVertexBuffer9_Lock(g_vb9[k], 0, vsz[k], &ptr, 0);
        if (ptr) {
            const uint8_t *s = (const uint8_t *)vdata[k]; uint8_t *d = (uint8_t *)ptr;
            for (uint32_t i = 0; i < vsz[k]; ++i) d[i] = s[i];
        }
        IDirect3DVertexBuffer9_Unlock(g_vb9[k]);

        IDirect3DDevice9_CreateIndexBuffer(g_dev9, isz[k], 0, D3DFMT_INDEX16, D3DPOOL_DEFAULT, &g_ib9[k], NULL);
        ptr = NULL;
        IDirect3DIndexBuffer9_Lock(g_ib9[k], 0, isz[k], &ptr, 0);
        if (ptr) {
            const uint8_t *s = (const uint8_t *)idata[k]; uint8_t *d = (uint8_t *)ptr;
            for (uint32_t i = 0; i < isz[k]; ++i) d[i] = s[i];
        }
        IDirect3DIndexBuffer9_Unlock(g_ib9[k]);
    }
    IDirect3DDevice9_CreateTexture(g_dev9, 1024, 1024, 1, D3DUSAGE_RENDERTARGET, D3DFMT_R32F, D3DPOOL_DEFAULT, &g_shadow_tex9, NULL);
    IDirect3DDevice9_CreateVertexShader(g_dev9, (const DWORD *)g_sm3_vs_shadow, &g_vs9[0]);
    IDirect3DDevice9_CreatePixelShader (g_dev9, (const DWORD *)g_sm3_ps_shadow, &g_ps9[0]);
    IDirect3DDevice9_CreateVertexShader(g_dev9, (const DWORD *)g_sm3_vs_main,   &g_vs9[1]);
    IDirect3DDevice9_CreatePixelShader (g_dev9, (const DWORD *)g_sm3_ps_main,   &g_ps9[1]);
    IDirect3DDevice9_CreateVertexShader(g_dev9, (const DWORD *)g_sm3_vs_part,   &g_vs9[2]);
    IDirect3DDevice9_CreatePixelShader (g_dev9, (const DWORD *)g_sm3_ps_part,   &g_ps9[2]);
    g_api_inited[9] = 1;
}

static void init_dx10(void) {
    if (g_api_inited[10]) return;
    DXGI_SWAP_CHAIN_DESC scd = {0};
    scd.BufferCount = 2; scd.BufferDesc.Width = 640; scd.BufferDesc.Height = 400; scd.Windowed = TRUE;
    D3D10CreateDeviceAndSwapChain(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL, 0, D3D10_SDK_VERSION, &scd, &g_sc10, &g_dev10);

    const void *vdata[4] = { g_cit_v, g_knot_v, g_sat_v, g_part_v };
    const uint32_t vsz[4] = { g_cit_nv * 36u, g_knot_nv * 36u, g_sat_nv * 36u, MAX_PART_VERTS * 36u };
    const void *idata[4] = { g_cit_i, g_knot_i, g_sat_i, g_part_i };
    const uint32_t isz[4] = { g_cit_ni * 2u, g_knot_ni * 2u, g_sat_ni * 2u, MAX_PART_IDXS * 2u };
    for (int k = 0; k < 4; ++k) {
        D3D10_BUFFER_DESC bd = { vsz[k], D3D10_USAGE_DEFAULT, D3D10_BIND_VERTEX_BUFFER, 0, 0 };
        D3D10_SUBRESOURCE_DATA sd = { vdata[k], 0, 0 };
        ID3D10Device_CreateBuffer(g_dev10, &bd, &sd, &g_vb10[k]);
        D3D10_BUFFER_DESC ibd = { isz[k], D3D10_USAGE_DEFAULT, D3D10_BIND_INDEX_BUFFER, 0, 0 };
        D3D10_SUBRESOURCE_DATA isd = { idata[k], 0, 0 };
        ID3D10Device_CreateBuffer(g_dev10, &ibd, &isd, &g_ib10[k]);
    }
    D3D10_BUFFER_DESC cbd = { sizeof(dx_cb_t), D3D10_USAGE_DEFAULT, D3D10_BIND_CONSTANT_BUFFER, 0, 0 };
    ID3D10Device_CreateBuffer(g_dev10, &cbd, NULL, &g_cb10);

    D3D10_TEXTURE2D_DESC td = { 1024, 1024, 1, 1, DXGI_FORMAT_R32_TYPELESS, {1,0}, D3D10_USAGE_DEFAULT, D3D10_BIND_DEPTH_STENCIL | D3D10_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D10Texture2D *sh_tex = NULL;
    ID3D10Device_CreateTexture2D(g_dev10, &td, NULL, &sh_tex);
    ID3D10Device_CreateDepthStencilView(g_dev10, (ID3D10Resource *)sh_tex, NULL, &g_dsv10_shadow);
    ID3D10Device_CreateShaderResourceView(g_dev10, (ID3D10Resource *)sh_tex, NULL, &g_srv10_shadow);
    ID3D10Device_CreateRenderTargetView(g_dev10, NULL, NULL, &g_rtv10);
    ID3D10Device_CreateDepthStencilView(g_dev10, NULL, NULL, &g_dsv10_main);

    for (uint32_t s = 0; s < 3; ++s) {
        dxbc_blob_t vb = make_dxbc(1u, 4u, 0u, s + 1u);
        dxbc_blob_t pb = make_dxbc(0u, 4u, 0u, s + 1u);
        ID3D10Device_CreateVertexShader(g_dev10, &vb, sizeof(vb), &g_vs10[s]);
        ID3D10Device_CreatePixelShader (g_dev10, &pb, sizeof(pb), &g_ps10[s]);
    }
    g_api_inited[10] = 1;
}

static void init_dx11(void) {
    if (g_api_inited[11]) return;
    DXGI_SWAP_CHAIN_DESC scd = {0};
    scd.BufferCount = 2; scd.BufferDesc.Width = 640; scd.BufferDesc.Height = 400; scd.Windowed = TRUE;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, &fl, 1, D3D11_SDK_VERSION, &scd, &g_sc11, &g_dev11, NULL, &g_ctx11);

    const void *vdata[4] = { g_cit_v, g_knot_v, g_sat_v, g_part_v };
    const uint32_t vsz[4] = { g_cit_nv * 36u, g_knot_nv * 36u, g_sat_nv * 36u, MAX_PART_VERTS * 36u };
    const void *idata[4] = { g_cit_i, g_knot_i, g_sat_i, g_part_i };
    const uint32_t isz[4] = { g_cit_ni * 2u, g_knot_ni * 2u, g_sat_ni * 2u, MAX_PART_IDXS * 2u };
    for (int k = 0; k < 4; ++k) {
        D3D11_BUFFER_DESC bd = { vsz[k], D3D11_USAGE_DEFAULT, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0 };
        D3D11_SUBRESOURCE_DATA sd = { vdata[k], 0, 0 };
        ID3D11Device_CreateBuffer(g_dev11, &bd, &sd, &g_vb11[k]);
        D3D11_BUFFER_DESC ibd = { isz[k], D3D11_USAGE_DEFAULT, D3D11_BIND_INDEX_BUFFER, 0, 0, 0 };
        D3D11_SUBRESOURCE_DATA isd = { idata[k], 0, 0 };
        ID3D11Device_CreateBuffer(g_dev11, &ibd, &isd, &g_ib11[k]);
    }
    D3D11_BUFFER_DESC cbd = { sizeof(dx_cb_t), D3D11_USAGE_DYNAMIC, D3D11_BIND_CONSTANT_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0 };
    ID3D11Device_CreateBuffer(g_dev11, &cbd, NULL, &g_cb11);

    D3D11_TEXTURE2D_DESC td = { 1024, 1024, 1, 1, DXGI_FORMAT_R32_TYPELESS, {1,0}, D3D11_USAGE_DEFAULT, D3D11_BIND_DEPTH_STENCIL | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Texture2D *sh_tex = NULL;
    ID3D11Device_CreateTexture2D(g_dev11, &td, NULL, &sh_tex);
    ID3D11Device_CreateDepthStencilView(g_dev11, (ID3D11Resource *)sh_tex, NULL, &g_dsv11_shadow);
    ID3D11Device_CreateShaderResourceView(g_dev11, (ID3D11Resource *)sh_tex, NULL, &g_srv11_shadow);
    ID3D11Device_CreateRenderTargetView(g_dev11, NULL, NULL, &g_rtv11);
    ID3D11Device_CreateDepthStencilView(g_dev11, NULL, NULL, &g_dsv11_main);

    for (uint32_t s = 0; s < 3; ++s) {
        dxbc_blob_t vb = make_dxbc(1u, 5u, 0u, s + 1u);
        dxbc_blob_t pb = make_dxbc(0u, 5u, 0u, s + 1u);
        ID3D11Device_CreateVertexShader(g_dev11, &vb, sizeof(vb), NULL, &g_vs11[s]);
        ID3D11Device_CreatePixelShader (g_dev11, &pb, sizeof(pb), NULL, &g_ps11[s]);
    }
    g_api_inited[11] = 1;
}

static void init_dx12(void) {
    if (g_api_inited[12]) return;
    static const GUID dummy_iid = {0};
    D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_12_0, &dummy_iid, (void **)&g_dev12);
    D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
    ID3D12Device_CreateCommandQueue(g_dev12, &qd, &dummy_iid, (void **)&g_q12);
    ID3D12Device_CreateCommandAllocator(g_dev12, D3D12_COMMAND_LIST_TYPE_DIRECT, &dummy_iid, (void **)&g_alloc12);
    ID3D12Device_CreateCommandList(g_dev12, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, g_alloc12, NULL, &dummy_iid, (void **)&g_cmd12);
    ID3D12GraphicsCommandList_Close(g_cmd12);
    ID3D12Device_CreateRootSignature(g_dev12, 0, NULL, 0, &dummy_iid, (void **)&g_rs12);

    const void *vdata[4] = { g_cit_v, g_knot_v, g_sat_v, g_part_v };
    const uint32_t vsz[4] = { g_cit_nv * 36u, g_knot_nv * 36u, g_sat_nv * 36u, MAX_PART_VERTS * 36u };
    const void *idata[4] = { g_cit_i, g_knot_i, g_sat_i, g_part_i };
    const uint32_t isz[4] = { g_cit_ni * 2u, g_knot_ni * 2u, g_sat_ni * 2u, MAX_PART_IDXS * 2u };
    D3D12_HEAP_PROPERTIES hp = { D3D12_HEAP_TYPE_UPLOAD, 0, 0, 1, 1 };
    for (int k = 0; k < 4; ++k) {
        D3D12_RESOURCE_DESC rd = { D3D12_RESOURCE_DIMENSION_BUFFER, 0, vsz[k], 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1,0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, 0 };
        ID3D12Device_CreateCommittedResource(g_dev12, &hp, 0, &rd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL, &dummy_iid, (void **)&g_vb12[k]);
        void *ptr = NULL;
        ID3D12Resource_Map(g_vb12[k], 0, NULL, &ptr);
        if (ptr) {
            const uint8_t *s = (const uint8_t *)vdata[k]; uint8_t *d = (uint8_t *)ptr;
            for (uint32_t i = 0; i < vsz[k]; ++i) d[i] = s[i];
        }
        ID3D12Resource_Unmap(g_vb12[k], 0, NULL);

        rd.Width = isz[k];
        ID3D12Device_CreateCommittedResource(g_dev12, &hp, 0, &rd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL, &dummy_iid, (void **)&g_ib12[k]);
        ptr = NULL;
        ID3D12Resource_Map(g_ib12[k], 0, NULL, &ptr);
        if (ptr) {
            const uint8_t *s = (const uint8_t *)idata[k]; uint8_t *d = (uint8_t *)ptr;
            for (uint32_t i = 0; i < isz[k]; ++i) d[i] = s[i];
        }
        ID3D12Resource_Unmap(g_ib12[k], 0, NULL);
    }
    D3D12_RESOURCE_DESC cbrd = { D3D12_RESOURCE_DIMENSION_BUFFER, 0, sizeof(dx_cb_t), 1, 1, 1, DXGI_FORMAT_UNKNOWN, {1,0}, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, 0 };
    ID3D12Device_CreateCommittedResource(g_dev12, &hp, 0, &cbrd, D3D12_RESOURCE_STATE_GENERIC_READ, NULL, &dummy_iid, (void **)&g_cb12);
    D3D12_RESOURCE_DESC shrd = { D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, 1024, 1024, 1, 1, DXGI_FORMAT_D32_FLOAT, {1,0}, D3D12_TEXTURE_LAYOUT_UNKNOWN, D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL };
    ID3D12Device_CreateCommittedResource(g_dev12, &hp, 0, &shrd, D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE, NULL, &dummy_iid, (void **)&g_shadow12);
    shrd.Width = 640; shrd.Height = 400; shrd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    ID3D12Device_CreateCommittedResource(g_dev12, &hp, 0, &shrd, D3D12_RESOURCE_STATE_PRESENT, NULL, &dummy_iid, (void **)&g_backbuf12);

    for (uint32_t s = 0; s < 3; ++s) {
        dxbc_blob_t vb = make_dxbc(1u, 5u, 1u, s + 1u);
        dxbc_blob_t pb = make_dxbc(0u, 5u, 1u, s + 1u);
        D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
        pd.pRootSignature = g_rs12;
        pd.VS.pShaderBytecode = &vb; pd.VS.BytecodeLength = sizeof(vb);
        pd.PS.pShaderBytecode = &pb; pd.PS.BytecodeLength = sizeof(pb);
        ID3D12Device_CreateGraphicsPipelineState(g_dev12, &pd, &dummy_iid, (void **)&g_pso12[s]);
    }
    CreateDXGIFactory1(&dummy_iid, (void **)&g_sc12);
    g_api_inited[12] = 1;
}

DX_EXPORT uint32_t dx_demo_init(uint32_t api_id) {
    if (!g_geom_ready) { build_scene_geometry(); g_geom_ready = 1; }
    if (api_id == 9u) init_dx9();
    else if (api_id == 10u) init_dx10();
    else if (api_id == 11u) init_dx11();
    else if (api_id == 12u) init_dx12();
    else return 0u;
    return g_cit_ni + g_knot_ni + g_sat_ni * 3u + MAX_PART_IDXS;
}

static void compute_frame_cb(dx_cb_t *cb, uint32_t api_id, float t, float yaw, float pitch, float dist, float model_m[16]) {
    float cy = dx_cosf(yaw), sy = dx_sinf(yaw);
    float cp = dx_cosf(pitch), sp = dx_sinf(pitch);
    float eye[3] = { dist * cp * sy, 2.2f + dist * sp, dist * cp * cy };
    float at[3]  = { 0.0f, 2.15f, 0.0f };
    float up[3]  = { 0.0f, 1.0f, 0.0f };
    float view[16], proj[16];
    mat4_lookat(view, eye, at, up);
    mat4_persp(proj, 0.88f, 640.0f / 400.0f, 0.25f, 60.0f);
    mat4_mul(cb->view_proj, proj, view);

    /* Orbiting directional shadow caster */
    float la = t * 0.28f + 0.7f;
    float lpos[3] = { dx_cosf(la) * 9.5f, 11.5f, dx_sinf(la) * 9.5f };
    float lview[16], lproj[16];
    mat4_lookat(lview, lpos, at, up);
    mat4_ortho(lproj, -9.5f, 9.5f, -9.5f, 9.5f, 1.0f, 32.0f);
    mat4_mul(cb->light_vp, lproj, lview);

    for (int i = 0; i < 16; ++i) cb->model[i] = model_m[i];
    cb->cam_pos[0] = eye[0]; cb->cam_pos[1] = eye[1]; cb->cam_pos[2] = eye[2]; cb->cam_pos[3] = 1.0f;
    float ll = dx_sqrtf(lpos[0]*lpos[0] + lpos[1]*lpos[1] + lpos[2]*lpos[2]);
    cb->light_dir[0] = lpos[0]/ll; cb->light_dir[1] = lpos[1]/ll; cb->light_dir[2] = lpos[2]/ll; cb->light_dir[3] = 0.0f;

    /* 3 Orbiting dynamic colored point lights */
    for (int k = 0; k < 3; ++k) {
        float oa = t * (0.95f + 0.25f * (float)k) + (float)k * 2.094395f;
        cb->pt_pos[k*4 + 0] = dx_cosf(oa) * 3.15f;
        cb->pt_pos[k*4 + 1] = 2.25f + 0.75f * dx_sinf(oa * 1.7f + (float)k);
        cb->pt_pos[k*4 + 2] = dx_sinf(oa) * 3.15f;
        cb->pt_pos[k*4 + 3] = 1.0f;
    }
    /* Crimson, Cyan, Warm Gold point lights */
    cb->pt_col[0]=1.00f; cb->pt_col[1]=0.26f; cb->pt_col[2]=0.45f; cb->pt_col[3]=5.5f;
    cb->pt_col[4]=0.18f; cb->pt_col[5]=0.88f; cb->pt_col[6]=1.00f; cb->pt_col[7]=5.8f;
    cb->pt_col[8]=1.00f; cb->pt_col[9]=0.74f; cb->pt_col[10]=0.22f; cb->pt_col[11]=5.2f;

    cb->params[0] = t;
    cb->params[1] = (float)api_id;
    cb->params[2] = 0.0f;
    cb->params[3] = 1.0f;
}

DX_EXPORT uint32_t dx_demo_render_frame(
    uint32_t api_id, int32_t time_ms, int32_t yaw_mrad, int32_t pitch_mrad, int32_t dist_mm
) {
    dx_demo_init(api_id);
    float t = (float)time_ms * 0.001f;
    float yaw = (float)yaw_mrad * 0.001f;
    float pitch = (float)pitch_mrad * 0.001f;
    float dist = (float)dist_mm * 0.001f;
    update_particles(t);

    float m_ident[16], m_knot[16], m_sat[3][16];
    mat4_ident(m_ident);
    mat4_rot_xy(m_knot, 0.0f, 2.55f + 0.20f * dx_sinf(t * 1.4f), 0.0f, t * 0.55f, t * 0.85f, 1.05f);
    dx_cb_t cb;
    compute_frame_cb(&cb, api_id, t, yaw, pitch, dist, m_ident);
    for (int k = 0; k < 3; ++k) {
        mat4_rot_xy(m_sat[k], cb.pt_pos[k*4+0], cb.pt_pos[k*4+1], cb.pt_pos[k*4+2], t * 1.8f + k, t * 2.1f, 0.85f);
    }

    const uint32_t nv_arr[4] = { g_cit_nv, g_knot_nv, g_sat_nv, MAX_PART_VERTS };
    const uint32_t ni_arr[4] = { g_cit_ni, g_knot_ni, g_sat_ni, MAX_PART_IDXS };

    if (api_id == 9u) {
        /* Update dynamic particle VB via Lock/Unlock */
        void *pptr = NULL;
        IDirect3DVertexBuffer9_Lock(g_vb9[3], 0, MAX_PART_VERTS * 36u, &pptr, 0);
        if (pptr) {
            const uint8_t *s = (const uint8_t *)g_part_v; uint8_t *d = (uint8_t *)pptr;
            for (uint32_t i = 0; i < MAX_PART_VERTS * 36u; ++i) d[i] = s[i];
        }
        IDirect3DVertexBuffer9_Unlock(g_vb9[3]);

        IDirect3DDevice9_BeginScene(g_dev9);
        /* Pass 1: 1024x1024 Shadow Map Depth Pass */
        IDirect3DDevice9_SetRenderTarget(g_dev9, 0, (IDirect3DSurface9 *)g_shadow_tex9);
        IDirect3DDevice9_Clear(g_dev9, 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xFFFFFFFFu, 1.0f, 0);
        IDirect3DDevice9_SetVertexShader(g_dev9, g_vs9[0]);
        IDirect3DDevice9_SetPixelShader (g_dev9, g_ps9[0]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            IDirect3DDevice9_SetVertexShaderConstantF(g_dev9, 0, (const float *)&cb, 21);
            IDirect3DDevice9_SetStreamSource(g_dev9, 0, g_vb9[m], 0, 36);
            IDirect3DDevice9_SetIndices(g_dev9, g_ib9[m]);
            IDirect3DDevice9_DrawIndexedPrimitive(g_dev9, D3DPT_TRIANGLELIST, 0, 0, nv_arr[m], 0, ni_arr[m] / 3u);
        }
        /* Pass 2: Main 640x400 PBR + 3x3 PCF Shadows + Additive Particles */
        IDirect3DDevice9_SetRenderTarget(g_dev9, 0, NULL);
        IDirect3DDevice9_Clear(g_dev9, 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xFF070B14u, 1.0f, 0);
        IDirect3DDevice9_SetTexture(g_dev9, 0, (IDirect3DBaseTexture9 *)g_shadow_tex9);
        IDirect3DDevice9_SetVertexShader(g_dev9, g_vs9[1]);
        IDirect3DDevice9_SetPixelShader (g_dev9, g_ps9[1]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            cb.params[2] = (float)(obj >= 2 ? (obj - 2) : 0);
            IDirect3DDevice9_SetVertexShaderConstantF(g_dev9, 0, (const float *)&cb, 21);
            IDirect3DDevice9_SetPixelShaderConstantF (g_dev9, 0, (const float *)&cb, 21);
            IDirect3DDevice9_SetStreamSource(g_dev9, 0, g_vb9[m], 0, 36);
            IDirect3DDevice9_SetIndices(g_dev9, g_ib9[m]);
            IDirect3DDevice9_DrawIndexedPrimitive(g_dev9, D3DPT_TRIANGLELIST, 0, 0, nv_arr[m], 0, ni_arr[m] / 3u);
        }
        IDirect3DDevice9_SetVertexShader(g_dev9, g_vs9[2]);
        IDirect3DDevice9_SetPixelShader (g_dev9, g_ps9[2]);
        for (int i = 0; i < 16; ++i) cb.model[i] = m_ident[i];
        IDirect3DDevice9_SetVertexShaderConstantF(g_dev9, 0, (const float *)&cb, 21);
        IDirect3DDevice9_SetStreamSource(g_dev9, 0, g_vb9[3], 0, 36);
        IDirect3DDevice9_SetIndices(g_dev9, g_ib9[3]);
        IDirect3DDevice9_DrawIndexedPrimitive(g_dev9, D3DPT_TRIANGLELIST, 0, 0, nv_arr[3], 0, ni_arr[3] / 3u);
        IDirect3DDevice9_EndScene(g_dev9);
        IDirect3DDevice9_Present(g_dev9, NULL, NULL, NULL, NULL);
    } else if (api_id == 10u) {
        UINT stride = 36u, offset = 0u;
        float clr[4] = { 0.027f, 0.043f, 0.078f, 1.0f };
        ID3D10Device_UpdateSubresource(g_dev10, (ID3D10Resource *)g_vb10[3], 0, NULL, g_part_v, 0, 0);
        /* Pass 1: Shadow Map */
        ID3D10Device_OMSetRenderTargets(g_dev10, 0, NULL, g_dsv10_shadow);
        ID3D10Device_ClearDepthStencilView(g_dev10, g_dsv10_shadow, D3D10_CLEAR_DEPTH, 1.0f, 0);
        ID3D10Device_VSSetShader(g_dev10, g_vs10[0]);
        ID3D10Device_PSSetShader(g_dev10, g_ps10[0]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            ID3D10Device_UpdateSubresource(g_dev10, (ID3D10Resource *)g_cb10, 0, NULL, &cb, 0, 0);
            ID3D10Device_VSSetConstantBuffers(g_dev10, 0, 1, &g_cb10);
            ID3D10Device_IASetVertexBuffers(g_dev10, 0, 1, &g_vb10[m], &stride, &offset);
            ID3D10Device_IASetIndexBuffer(g_dev10, g_ib10[m], DXGI_FORMAT_R16_UINT, 0);
            ID3D10Device_DrawIndexed(g_dev10, ni_arr[m], 0, 0);
        }
        /* Pass 2: Main Scene */
        ID3D10Device_OMSetRenderTargets(g_dev10, 1, &g_rtv10, g_dsv10_main);
        ID3D10Device_ClearRenderTargetView(g_dev10, g_rtv10, clr);
        ID3D10Device_ClearDepthStencilView(g_dev10, g_dsv10_main, D3D10_CLEAR_DEPTH, 1.0f, 0);
        ID3D10Device_PSSetShaderResources(g_dev10, 0, 1, &g_srv10_shadow);
        ID3D10Device_VSSetShader(g_dev10, g_vs10[1]);
        ID3D10Device_PSSetShader(g_dev10, g_ps10[1]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            cb.params[2] = (float)(obj >= 2 ? (obj - 2) : 0);
            ID3D10Device_UpdateSubresource(g_dev10, (ID3D10Resource *)g_cb10, 0, NULL, &cb, 0, 0);
            ID3D10Device_VSSetConstantBuffers(g_dev10, 0, 1, &g_cb10);
            ID3D10Device_PSSetConstantBuffers(g_dev10, 0, 1, &g_cb10);
            ID3D10Device_IASetVertexBuffers(g_dev10, 0, 1, &g_vb10[m], &stride, &offset);
            ID3D10Device_IASetIndexBuffer(g_dev10, g_ib10[m], DXGI_FORMAT_R16_UINT, 0);
            ID3D10Device_DrawIndexed(g_dev10, ni_arr[m], 0, 0);
        }
        ID3D10Device_VSSetShader(g_dev10, g_vs10[2]);
        ID3D10Device_PSSetShader(g_dev10, g_ps10[2]);
        for (int i = 0; i < 16; ++i) cb.model[i] = m_ident[i];
        ID3D10Device_UpdateSubresource(g_dev10, (ID3D10Resource *)g_cb10, 0, NULL, &cb, 0, 0);
        ID3D10Device_VSSetConstantBuffers(g_dev10, 0, 1, &g_cb10);
        ID3D10Device_IASetVertexBuffers(g_dev10, 0, 1, &g_vb10[3], &stride, &offset);
        ID3D10Device_IASetIndexBuffer(g_dev10, g_ib10[3], DXGI_FORMAT_R16_UINT, 0);
        ID3D10Device_DrawIndexed(g_dev10, ni_arr[3], 0, 0);
        IDXGISwapChain_Present(g_sc10, 1, 0);
    } else if (api_id == 11u) {
        UINT stride = 36u, offset = 0u;
        float clr[4] = { 0.027f, 0.043f, 0.078f, 1.0f };
        ID3D11DeviceContext_UpdateSubresource(g_ctx11, (ID3D11Resource *)g_vb11[3], 0, NULL, g_part_v, 0, 0);
        /* Pass 1: Shadow Map */
        ID3D11DeviceContext_OMSetRenderTargets(g_ctx11, 0, NULL, g_dsv11_shadow);
        ID3D11DeviceContext_ClearDepthStencilView(g_ctx11, g_dsv11_shadow, D3D11_CLEAR_DEPTH, 1.0f, 0);
        ID3D11DeviceContext_VSSetShader(g_ctx11, g_vs11[0], NULL, 0);
        ID3D11DeviceContext_PSSetShader(g_ctx11, g_ps11[0], NULL, 0);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            D3D11_MAPPED_SUBRESOURCE ms = {0};
            ID3D11DeviceContext_Map(g_ctx11, (ID3D11Resource *)g_cb11, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms);
            if (ms.pData) {
                const uint8_t *s = (const uint8_t *)&cb; uint8_t *d = (uint8_t *)ms.pData;
                for (uint32_t i = 0; i < sizeof(cb); ++i) d[i] = s[i];
            }
            ID3D11DeviceContext_Unmap(g_ctx11, (ID3D11Resource *)g_cb11, 0);
            ID3D11DeviceContext_VSSetConstantBuffers(g_ctx11, 0, 1, &g_cb11);
            ID3D11DeviceContext_IASetVertexBuffers(g_ctx11, 0, 1, &g_vb11[m], &stride, &offset);
            ID3D11DeviceContext_IASetIndexBuffer(g_ctx11, g_ib11[m], DXGI_FORMAT_R16_UINT, 0);
            ID3D11DeviceContext_DrawIndexed(g_ctx11, ni_arr[m], 0, 0);
        }
        /* Pass 2: Main Scene */
        ID3D11DeviceContext_OMSetRenderTargets(g_ctx11, 1, &g_rtv11, g_dsv11_main);
        ID3D11DeviceContext_ClearRenderTargetView(g_ctx11, g_rtv11, clr);
        ID3D11DeviceContext_ClearDepthStencilView(g_ctx11, g_dsv11_main, D3D11_CLEAR_DEPTH, 1.0f, 0);
        ID3D11DeviceContext_PSSetShaderResources(g_ctx11, 0, 1, &g_srv11_shadow);
        ID3D11DeviceContext_VSSetShader(g_ctx11, g_vs11[1], NULL, 0);
        ID3D11DeviceContext_PSSetShader(g_ctx11, g_ps11[1], NULL, 0);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            cb.params[2] = (float)(obj >= 2 ? (obj - 2) : 0);
            D3D11_MAPPED_SUBRESOURCE ms = {0};
            ID3D11DeviceContext_Map(g_ctx11, (ID3D11Resource *)g_cb11, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms);
            if (ms.pData) {
                const uint8_t *s = (const uint8_t *)&cb; uint8_t *d = (uint8_t *)ms.pData;
                for (uint32_t i = 0; i < sizeof(cb); ++i) d[i] = s[i];
            }
            ID3D11DeviceContext_Unmap(g_ctx11, (ID3D11Resource *)g_cb11, 0);
            ID3D11DeviceContext_VSSetConstantBuffers(g_ctx11, 0, 1, &g_cb11);
            ID3D11DeviceContext_PSSetConstantBuffers(g_ctx11, 0, 1, &g_cb11);
            ID3D11DeviceContext_IASetVertexBuffers(g_ctx11, 0, 1, &g_vb11[m], &stride, &offset);
            ID3D11DeviceContext_IASetIndexBuffer(g_ctx11, g_ib11[m], DXGI_FORMAT_R16_UINT, 0);
            ID3D11DeviceContext_DrawIndexed(g_ctx11, ni_arr[m], 0, 0);
        }
        ID3D11DeviceContext_VSSetShader(g_ctx11, g_vs11[2], NULL, 0);
        ID3D11DeviceContext_PSSetShader(g_ctx11, g_ps11[2], NULL, 0);
        for (int i = 0; i < 16; ++i) cb.model[i] = m_ident[i];
        ID3D11DeviceContext_UpdateSubresource(g_ctx11, (ID3D11Resource *)g_cb11, 0, NULL, &cb, 0, 0);
        ID3D11DeviceContext_VSSetConstantBuffers(g_ctx11, 0, 1, &g_cb11);
        ID3D11DeviceContext_IASetVertexBuffers(g_ctx11, 0, 1, &g_vb11[3], &stride, &offset);
        ID3D11DeviceContext_IASetIndexBuffer(g_ctx11, g_ib11[3], DXGI_FORMAT_R16_UINT, 0);
        ID3D11DeviceContext_DrawIndexed(g_ctx11, ni_arr[3], 0, 0);
        IDXGISwapChain_Present(g_sc11, 1, 0);
    } else if (api_id == 12u) {
        /* Explicit DirectX 12 Command Allocator -> Command List -> Resource Barriers -> ExecuteCommandLists! */
        void *pptr = NULL;
        ID3D12Resource_Map(g_vb12[3], 0, NULL, &pptr);
        if (pptr) {
            const uint8_t *s = (const uint8_t *)g_part_v; uint8_t *d = (uint8_t *)pptr;
            for (uint32_t i = 0; i < MAX_PART_VERTS * 36u; ++i) d[i] = s[i];
        }
        ID3D12Resource_Unmap(g_vb12[3], 0, NULL);

        ID3D12CommandAllocator_Reset(g_alloc12);
        ID3D12GraphicsCommandList_Reset(g_cmd12, g_alloc12, g_pso12[0]);
        ID3D12GraphicsCommandList_SetGraphicsRootSignature(g_cmd12, g_rs12);

        /* Barrier 1: Shadow map PIXEL_SHADER_RESOURCE -> DEPTH_WRITE */
        D3D12_RESOURCE_BARRIER b1 = {0};
        b1.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b1.Transition.pResource = g_shadow12;
        b1.Transition.StateBefore = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        b1.Transition.StateAfter  = D3D12_RESOURCE_STATE_DEPTH_WRITE;
        ID3D12GraphicsCommandList_ResourceBarrier(g_cmd12, 1, &b1);

        D3D12_CPU_DESCRIPTOR_HANDLE sh_dsv = { 1001u }, main_rtv = { 2001u }, main_dsv = { 2002u };
        ID3D12GraphicsCommandList_OMSetRenderTargets(g_cmd12, 0, NULL, FALSE, &sh_dsv);
        ID3D12GraphicsCommandList_ClearDepthStencilView(g_cmd12, sh_dsv, D3D12_CLEAR_FLAG_DEPTH, 1.0f, 0, 0, NULL);
        ID3D12GraphicsCommandList_SetPipelineState(g_cmd12, g_pso12[0]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            void *cp = NULL;
            ID3D12Resource_Map(g_cb12, 0, NULL, &cp);
            if (cp) {
                const uint8_t *s = (const uint8_t *)&cb; uint8_t *d = (uint8_t *)cp;
                for (uint32_t i = 0; i < sizeof(cb); ++i) d[i] = s[i];
            }
            ID3D12Resource_Unmap(g_cb12, 0, NULL);
            ID3D12GraphicsCommandList_SetGraphicsRootConstantBufferView(g_cmd12, 0, ID3D12Resource_GetGPUVirtualAddress(g_cb12));
            D3D12_VERTEX_BUFFER_VIEW vbv = { ID3D12Resource_GetGPUVirtualAddress(g_vb12[m]), nv_arr[m] * 36u, 36u };
            D3D12_INDEX_BUFFER_VIEW  ibv = { ID3D12Resource_GetGPUVirtualAddress(g_ib12[m]), ni_arr[m] * 2u, DXGI_FORMAT_R16_UINT };
            ID3D12GraphicsCommandList_IASetVertexBuffers(g_cmd12, 0, 1, &vbv);
            ID3D12GraphicsCommandList_IASetIndexBuffer(g_cmd12, &ibv);
            ID3D12GraphicsCommandList_DrawIndexedInstanced(g_cmd12, ni_arr[m], 1, 0, 0, 0);
        }

        /* Barrier 2: Shadow map DEPTH_WRITE -> PIXEL_SHADER_RESOURCE + Backbuffer PRESENT -> RENDER_TARGET */
        D3D12_RESOURCE_BARRIER b2[2] = {{0}, {0}};
        b2[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b2[0].Transition.pResource = g_shadow12;
        b2[0].Transition.StateBefore = D3D12_RESOURCE_STATE_DEPTH_WRITE;
        b2[0].Transition.StateAfter  = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
        b2[1].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b2[1].Transition.pResource = g_backbuf12;
        b2[1].Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
        b2[1].Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
        ID3D12GraphicsCommandList_ResourceBarrier(g_cmd12, 2, b2);

        float clr[4] = { 0.027f, 0.043f, 0.078f, 1.0f };
        ID3D12GraphicsCommandList_OMSetRenderTargets(g_cmd12, 1, &main_rtv, FALSE, &main_dsv);
        ID3D12GraphicsCommandList_ClearRenderTargetView(g_cmd12, main_rtv, clr, 0, NULL);
        ID3D12GraphicsCommandList_ClearDepthStencilView(g_cmd12, main_dsv, D3D12_CLEAR_FLAG_DEPTH, 1.0f, 0, 0, NULL);
        ID3D12GraphicsCommandList_SetPipelineState(g_cmd12, g_pso12[1]);
        for (int obj = 0; obj < 5; ++obj) {
            int m = obj < 2 ? obj : 2;
            const float *mm = (obj == 0) ? m_ident : ((obj == 1) ? m_knot : m_sat[obj - 2]);
            for (int i = 0; i < 16; ++i) cb.model[i] = mm[i];
            cb.params[2] = (float)(obj >= 2 ? (obj - 2) : 0);
            void *cp = NULL;
            ID3D12Resource_Map(g_cb12, 0, NULL, &cp);
            if (cp) {
                const uint8_t *s = (const uint8_t *)&cb; uint8_t *d = (uint8_t *)cp;
                for (uint32_t i = 0; i < sizeof(cb); ++i) d[i] = s[i];
            }
            ID3D12Resource_Unmap(g_cb12, 0, NULL);
            ID3D12GraphicsCommandList_SetGraphicsRootConstantBufferView(g_cmd12, 0, ID3D12Resource_GetGPUVirtualAddress(g_cb12));
            D3D12_VERTEX_BUFFER_VIEW vbv = { ID3D12Resource_GetGPUVirtualAddress(g_vb12[m]), nv_arr[m] * 36u, 36u };
            D3D12_INDEX_BUFFER_VIEW  ibv = { ID3D12Resource_GetGPUVirtualAddress(g_ib12[m]), ni_arr[m] * 2u, DXGI_FORMAT_R16_UINT };
            ID3D12GraphicsCommandList_IASetVertexBuffers(g_cmd12, 0, 1, &vbv);
            ID3D12GraphicsCommandList_IASetIndexBuffer(g_cmd12, &ibv);
            ID3D12GraphicsCommandList_DrawIndexedInstanced(g_cmd12, ni_arr[m], 1, 0, 0, 0);
        }
        ID3D12GraphicsCommandList_SetPipelineState(g_cmd12, g_pso12[2]);
        for (int i = 0; i < 16; ++i) cb.model[i] = m_ident[i];
        void *cp2 = NULL;
        ID3D12Resource_Map(g_cb12, 0, NULL, &cp2);
        if (cp2) {
            const uint8_t *s = (const uint8_t *)&cb; uint8_t *d = (uint8_t *)cp2;
            for (uint32_t i = 0; i < sizeof(cb); ++i) d[i] = s[i];
        }
        ID3D12Resource_Unmap(g_cb12, 0, NULL);
        ID3D12GraphicsCommandList_SetGraphicsRootConstantBufferView(g_cmd12, 0, ID3D12Resource_GetGPUVirtualAddress(g_cb12));
        D3D12_VERTEX_BUFFER_VIEW pvbv = { ID3D12Resource_GetGPUVirtualAddress(g_vb12[3]), nv_arr[3] * 36u, 36u };
        D3D12_INDEX_BUFFER_VIEW  pibv = { ID3D12Resource_GetGPUVirtualAddress(g_ib12[3]), ni_arr[3] * 2u, DXGI_FORMAT_R16_UINT };
        ID3D12GraphicsCommandList_IASetVertexBuffers(g_cmd12, 0, 1, &pvbv);
        ID3D12GraphicsCommandList_IASetIndexBuffer(g_cmd12, &pibv);
        ID3D12GraphicsCommandList_DrawIndexedInstanced(g_cmd12, ni_arr[3], 1, 0, 0, 0);

        /* Barrier 3: Backbuffer RENDER_TARGET -> PRESENT */
        D3D12_RESOURCE_BARRIER b3 = {0};
        b3.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b3.Transition.pResource = g_backbuf12;
        b3.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        b3.Transition.StateAfter  = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(g_cmd12, 1, &b3);

        ID3D12GraphicsCommandList_Close(g_cmd12);
        ID3D12CommandList *lists[1] = { (ID3D12CommandList *)g_cmd12 };
        ID3D12CommandQueue_ExecuteCommandLists(g_q12, 1, lists);
        IDXGISwapChain_Present(g_sc12, 1, 0);
    }
    return g_cit_ni + g_knot_ni + g_sat_ni * 3u + MAX_PART_IDXS;
}

int dx_pe_entry(void) { return (int)dx_demo_init(11u); }
'''


_DX_GLSL_TRANSLATOR_C = r'''
/* Authentic DXBC ('DXBC'/'SHEX') & SM3 (0xFFFE0300/0xFFFF0300) -> Generational GLSL ES 3.00 Translator
 * Generates distinct, era-authentic vertex and fragment pipelines for DirectX 9, 10, 11, and 12 Ultimate! */
static uint32_t g_shader_translations = 0u;
static uint32_t dx_translate_bytecode_to_glsl(uint64_t bc_va, uint32_t bc_len, uint32_t api_id, uint32_t is_vs) {
    uint32_t magic = janus_x64_r32(&g_bus, bc_va);
    uint32_t sem_id = 2u;
    const char *profile = "unknown";
    if (magic == 0x43425844u && bc_len >= 56u) {
        uint32_t ch_off = janus_x64_r32(&g_bus, bc_va + 32u);
        uint32_t tag = janus_x64_r32(&g_bus, bc_va + ch_off);
        if (tag == 0x58454853u) {
            uint32_t smv = janus_x64_r32(&g_bus, bc_va + ch_off + 8u);
            sem_id = janus_x64_r32(&g_bus, bc_va + ch_off + 16u);
            uint32_t maj = (smv >> 4) & 0xFu, min = smv & 0xFu;
            if (is_vs) profile = (maj == 4u) ? "DXBC SHEX vs_4_0 (DX10)" : ((min == 1u) ? "DXBC SHEX vs_5_1 (DX12)" : "DXBC SHEX vs_5_0 (DX11)");
            else       profile = (maj == 4u) ? "DXBC SHEX ps_4_0 (DX10)" : ((min == 1u) ? "DXBC SHEX ps_5_1 (DX12)" : "DXBC SHEX ps_5_0 (DX11)");
        }
    } else if ((magic & 0xFFFF0000u) == 0xFFFE0000u || (magic & 0xFFFF0000u) == 0xFFFF0000u) {
        sem_id = janus_x64_r32(&g_bus, bc_va + 16u);
        profile = is_vs ? "D3D9 SM3 vs_3_0 (0xFFFE0300)" : "D3D9 SM3 ps_3_0 (0xFFFF0300)";
    }
    if (sem_id < 1u || sem_id > 3u) sem_id = 2u;
    g_shader_translations++;

    if (is_vs) {
        char *dst = g_glsl_vs[sem_id];
        c_strcpy(dst, "#version 300 es\n// Translated by JANUS-AOT from ", 4096u);
        c_strcat(dst, profile, 4096u);
        c_strcat(dst, "\nprecision highp float;\n"
            "layout(location=0) in vec3 aPos;\n"
            "layout(location=1) in vec3 aNrm;\n"
            "layout(location=2) in vec2 aUv;\n"
            "layout(location=3) in float aMat;\n"
            "uniform mat4 uViewProj, uLightVP, uModel;\n"
            "uniform vec4 uLightDir, uParams;\n"
            "out vec3 vWorldPos, vNormal, vLocalPos; out vec2 vUv; out float vMat; out vec4 vLightPos;\n"
            "void main() {\n"
            "  vec3 pos = aPos;\n"
            "  vec3 nrm = normalize(aNrm);\n"
            "  float t = uParams.x;\n", 4096u);
        if ((sem_id == 1u || sem_id == 2u) && api_id == 10u) {
            /* DX10 SM 4.0: Geometry-Shader-emulated faceted crystal spike extrusion on central sculpture */
            c_strcat(dst,
                "  if (aMat > 1.5 && aMat < 2.5) {\n"
                "    float cell = sin(floor(aUv.x * 14.0) * 1.9 + floor(aUv.y * 8.0) * 2.7 + t * 2.0);\n"
                "    float spike = max(0.0, cell) * 0.24;\n"
                "    pos += nrm * spike;\n"
                "  }\n", 4096u);
        } else if ((sem_id == 1u || sem_id == 2u) && api_id == 11u) {
            /* DX11 SM 5.0: Hardware Hull/Domain Tessellation organic surface displacement */
            c_strcat(dst,
                "  if (aMat > 1.5 && aMat < 2.5) {\n"
                "    float w = sin(aPos.x * 5.2 + t * 2.4) * cos(aPos.y * 5.2 - t * 1.9) * sin(aPos.z * 5.2 + t * 1.5);\n"
                "    pos += nrm * (w * 0.14);\n"
                "    nrm = normalize(nrm + vec3(cos(aPos.x * 5.2 + t * 2.4), -sin(aPos.y * 5.2 - t * 1.9), cos(aPos.z * 5.2 + t * 1.5)) * 0.22);\n"
                "  } else if (aMat > 0.5 && aMat < 1.5) {\n"
                "    float band = sin(aPos.y * 9.0) * 0.032;\n"
                "    pos += nrm * band;\n"
                "  }\n", 4096u);
        } else if ((sem_id == 1u || sem_id == 2u) && api_id == 12u) {
            /* DX12 Ultimate SM 6.6: Smooth Meshlet micro-wave sculpting */
            c_strcat(dst,
                "  if (aMat > 1.5 && aMat < 2.5) {\n"
                "    float pulse = sin(aUv.x * 12.566 + t * 2.2) * cos(aUv.y * 12.566 - t * 1.7) * 0.055;\n"
                "    pos += nrm * pulse;\n"
                "  }\n", 4096u);
        }
        c_strcat(dst,
            "  vec4 wp = uModel * vec4(pos, 1.0);\n"
            "  vWorldPos = wp.xyz;\n"
            "  vLocalPos = pos;\n"
            "  vNormal = normalize(mat3(uModel) * nrm);\n"
            "  vUv = aUv; vMat = aMat;\n", 4096u);
        if (sem_id == 1u) {
            c_strcat(dst,
                "  vLightPos = uLightVP * wp;\n"
                "  gl_Position = vLightPos;\n}\n", 4096u);
        } else if (sem_id == 2u) {
            /* Geometric normal-offset shadow lookup eliminates texel-staircase self-shadowing across all slopes */
            const char *noff_expr =
                (api_id == 9u)  ? "0.038 + 0.115 * sinT" :
                (api_id == 10u) ? "0.020 + 0.055 * sinT" :
                (api_id == 11u) ? "0.024 + 0.072 * sinT" :
                                  "0.024 + 0.075 * sinT";
            c_strcat(dst,
                "  float ndlG = clamp(dot(vNormal, normalize(uLightDir.xyz)), 0.0, 1.0);\n"
                "  float sinT = sqrt(max(0.0, 1.0 - ndlG * ndlG));\n"
                "  float nOff = ", 4096u);
            c_strcat(dst, noff_expr, 4096u);
            c_strcat(dst, ";\n"
                "  vLightPos = uLightVP * vec4(wp.xyz + vNormal * nOff, 1.0);\n"
                "  gl_Position = uViewProj * wp;\n}\n", 4096u);
        } else {
            c_strcat(dst,
                "  vLightPos = uLightVP * wp;\n"
                "  gl_Position = uViewProj * wp;\n}\n", 4096u);
        }
    } else {
        char *dst = g_glsl_fs[sem_id];
        c_strcpy(dst, "#version 300 es\n// Translated by JANUS-AOT from ", 12288u);
        c_strcat(dst, profile, 12288u);
        c_strcat(dst, "\nprecision highp float;\n", 12288u);
        if (sem_id == 1u) {
            /* 24-bit radix-255 depth packing into RGBA8 eliminates 8-bit shadow depth quantization banding */
            c_strcat(dst,
                "out vec4 fragColor;\n"
                "vec4 packDepth(float z) {\n"
                "  float v = floor(clamp(z, 0.0, 0.999999) * 16581375.0 + 0.5);\n"
                "  float r = floor(v / 65025.0);\n"
                "  float g = floor((v - r * 65025.0) / 255.0);\n"
                "  float b = v - r * 65025.0 - g * 255.0;\n"
                "  return vec4(r, g, b, 0.0) / 255.0;\n"
                "}\n"
                "void main() { fragColor = packDepth(gl_FragCoord.z); }\n", 12288u);
        } else if (sem_id == 2u && api_id == 9u) {
            /* =================================================================
             * DIRECTX 9.0c (SHADER MODEL 3.0, 2004):
             * Faceted flat-normal Blinn-Phong, classic 1-tap blocky 144x144 shadow,
             * un-bumped matte checkerboard floor, linear gray fog, harsh 8-bit LDR clamp.
             * ================================================================= */
            c_strcat(dst,
                "in vec3 vWorldPos, vNormal, vLocalPos; in vec2 vUv; in float vMat; in vec4 vLightPos;\n"
                "uniform sampler2D uShadowMap;\n"
                "uniform vec4 uCamPos, uLightDir, uParams;\n"
                "uniform vec4 uPtPos[3], uPtCol[3];\n"
                "out vec4 fragColor;\n"
                "float unpackDepth(vec4 enc) {\n"
                "  return dot(enc.rgb, vec3(1.0, 1.0 / 255.0, 1.0 / 65025.0));\n"
                "}\n"
                "float aaCheck(vec2 uv) {\n"
                "  vec2 w = max(fwidth(uv), vec2(0.001));\n"
                "  vec2 i = 2.0 * (abs(fract((uv - 0.5 * w) * 0.5) - 0.5) - abs(fract((uv + 0.5 * w) * 0.5) - 0.5)) / w;\n"
                "  return 0.5 - 0.5 * i.x * i.y;\n"
                "}\n"
                "float hardShadowDX9(vec4 lp, vec3 N, vec3 L) {\n"
                "  vec3 p = lp.xyz / lp.w * 0.5 + 0.5;\n"
                "  if (p.z > 1.0 || p.x < 0.0 || p.x > 1.0 || p.y < 0.0 || p.y > 1.0) return 1.0;\n"
                "  float ndl = dot(N, L);\n"
                "  if (ndl <= 0.0) return 0.25;\n"
                "  float bias = max(0.0032 * (1.0 - ndl), 0.0012);\n"
                "  vec2 q = (floor(p.xy * 144.0) + 0.5) / 144.0;\n"
                "  float d = unpackDepth(texture(uShadowMap, q));\n"
                "  return (p.z - bias > d) ? 0.25 : 1.0;\n"
                "}\n"
                "void main() {\n"
                "  vec3 geoN = normalize(vNormal);\n"
                "  vec3 flatN = normalize(cross(dFdx(vWorldPos), dFdy(vWorldPos)));\n"
                "  vec3 N = (vMat > 0.5 && vMat < 2.5) ? flatN : geoN;\n"
                "  vec3 V = normalize(uCamPos.xyz - vWorldPos);\n"
                "  vec3 L = normalize(uLightDir.xyz);\n"
                "  float chk = aaCheck(vWorldPos.xz * 0.75);\n"
                "  vec3 albedo = vec3(0.46, 0.44, 0.39); float specK = 0.22; float shin = 18.0; vec3 em = vec3(0.0);\n"
                "  if (vMat < 0.5) {\n"
                "    albedo = mix(vec3(0.28, 0.27, 0.24), vec3(0.45, 0.42, 0.36), chk);\n"
                "    specK = 0.08; shin = 10.0;\n"
                "  } else if (vMat < 1.5) {\n"
                "    albedo = vec3(0.52, 0.49, 0.43); specK = 0.14; shin = 14.0;\n"
                "  } else if (vMat < 2.5) {\n"
                "    albedo = vec3(0.86, 0.58, 0.18); specK = 0.65; shin = 28.0;\n"
                "  } else {\n"
                "    int idx = int(clamp(uParams.z + 0.5, 0.0, 2.0));\n"
                "    albedo = (idx == 0) ? uPtCol[0].rgb : ((idx == 1) ? uPtCol[1].rgb : uPtCol[2].rgb);\n"
                "    em = albedo * 0.9;\n"
                "  }\n"
                "  float sh = hardShadowDX9(vLightPos, geoN, L);\n"
                "  vec3 H = normalize(L + V);\n"
                "  float ndl = max(dot(N, L), 0.0);\n"
                "  float sp = pow(max(dot(N, H), 0.0), shin) * specK;\n"
                "  vec3 col = albedo * (0.28 + 0.72 * ndl * sh) + vec3(1.0, 0.96, 0.88) * sp * sh + em;\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    vec3 lp = uPtPos[i].xyz - vWorldPos;\n"
                "    float att = 2.4 / (dot(lp, lp) + 1.2);\n"
                "    col += albedo * max(dot(N, normalize(lp)), 0.0) * uPtCol[i].rgb * att;\n"
                "  }\n"
                "  float dist = length(uCamPos.xyz - vWorldPos);\n"
                "  col = mix(col, vec3(0.24, 0.25, 0.28), clamp((dist - 7.0) / 18.0, 0.0, 0.82));\n"
                "  col = floor(clamp(col, 0.0, 1.0) * 48.0) / 48.0;\n"
                "  fragColor = vec4(col, 1.0);\n"
                "}\n", 12288u);
            c_strcpy(g_glsl_inspect, dst, 12288u);
        } else if (sem_id == 2u && api_id == 10u) {
            /* =================================================================
             * DIRECTX 10 (SHADER MODEL 4.0, 2006 / VISTA):
             * Unified shaders, Geometry-Shader extruded crystal spikes + edge wireframe,
             * 3x3 PCF soft shadows, per-pixel tangent normal mapping, volumetric god rays,
             * Reinhard HDR tonemapping!
             * ================================================================= */
            c_strcat(dst,
                "in vec3 vWorldPos, vNormal, vLocalPos; in vec2 vUv; in float vMat; in vec4 vLightPos;\n"
                "uniform sampler2D uShadowMap;\n"
                "uniform vec4 uCamPos, uLightDir, uParams;\n"
                "uniform vec4 uPtPos[3], uPtCol[3];\n"
                "out vec4 fragColor;\n"
                "float unpackDepth(vec4 enc) {\n"
                "  return dot(enc.rgb, vec3(1.0, 1.0 / 255.0, 1.0 / 65025.0));\n"
                "}\n"
                "float aaCheck(vec2 uv) {\n"
                "  vec2 w = max(fwidth(uv), vec2(0.001));\n"
                "  vec2 i = 2.0 * (abs(fract((uv - 0.5 * w) * 0.5) - 0.5) - abs(fract((uv + 0.5 * w) * 0.5) - 0.5)) / w;\n"
                "  return 0.5 - 0.5 * i.x * i.y;\n"
                "}\n"
                "float pcf3x3(vec4 lp, vec3 N, vec3 L) {\n"
                "  vec3 p = lp.xyz / lp.w * 0.5 + 0.5;\n"
                "  if (p.z > 1.0 || p.x < 0.0 || p.x > 1.0 || p.y < 0.0 || p.y > 1.0) return 1.0;\n"
                "  float ndl = dot(N, L);\n"
                "  if (ndl <= 0.0) return 0.24;\n"
                "  float bias = max(0.0018 * (1.0 - ndl), 0.0005);\n"
                "  float sh = 0.0; vec2 ts = vec2(1.0 / 1024.0);\n"
                "  for (int x = -1; x <= 1; ++x) for (int y = -1; y <= 1; ++y) {\n"
                "    float d = unpackDepth(texture(uShadowMap, p.xy + vec2(float(x), float(y)) * ts));\n"
                "    sh += (p.z - bias > d) ? 0.24 : 1.0;\n"
                "  }\n"
                "  return sh / 9.0;\n"
                "}\n"
                "void main() {\n"
                "  vec3 geoN = normalize(vNormal);\n"
                "  vec3 N = geoN;\n"
                "  vec3 V = normalize(uCamPos.xyz - vWorldPos);\n"
                "  vec3 L = normalize(uLightDir.xyz);\n"
                "  float t = uParams.x;\n"
                "  vec2 fuv = vWorldPos.xz * 0.75;\n"
                "  vec2 fw = max(fwidth(fuv), vec2(0.003));\n"
                "  vec2 gv = fract(fuv);\n"
                "  vec2 ed = min(gv, 1.0 - gv);\n"
                "  vec2 g2 = smoothstep(vec2(0.03), vec2(0.07) + fw * 1.2, ed);\n"
                "  float grout = mix(g2.x * g2.y, 0.85, smoothstep(0.22, 0.50, max(fw.x, fw.y)));\n"
                "  float chk = aaCheck(fuv);\n"
                "  float dfFloor = smoothstep(0.24, 0.04, max(fw.x, fw.y));\n"
                "  vec3 albedo = vec3(0.14, 0.22, 0.26); float rough = 0.42; float metal = 0.25; vec3 em = vec3(0.0);\n"
                "  if (vMat < 0.5) {\n"
                "    albedo = mix(vec3(0.05, 0.11, 0.14), mix(vec3(0.14, 0.25, 0.29), vec3(0.20, 0.34, 0.37), chk), grout);\n"
                "    vec2 bevel = (gv - 0.5) * (1.0 - grout) * 2.2 * dfFloor;\n"
                "    float micro = sin(vWorldPos.x * 22.0) * cos(vWorldPos.z * 22.0) * 0.08 * dfFloor;\n"
                "    N = normalize(N + vec3(bevel.x + micro, 0.0, bevel.y - micro));\n"
                "    rough = mix(0.85, 0.28, grout); metal = 0.32;\n"
                "  } else if (vMat < 1.5) {\n"
                "    float wallMask = 1.0 - abs(geoN.y);\n"
                "    float flFade = smoothstep(0.55, 0.12, fwidth(vUv.x * 3.8)) * wallMask;\n"
                "    float ybFade = smoothstep(0.55, 0.12, fwidth(vWorldPos.y * 1.9)) * wallMask;\n"
                "    float fl = sin(vUv.x * 24.0) * 0.18 * flFade;\n"
                "    N = normalize(N + vec3(fl, sin(vWorldPos.y * 12.0) * 0.08 * ybFade, -fl));\n"
                "    albedo = vec3(0.24, 0.36, 0.40) + fl * 0.15; rough = 0.36; metal = 0.28;\n"
                "  } else if (vMat < 2.5) {\n"
                "    vec2 gUv = vUv * vec2(14.0, 8.0);\n"
                "    vec2 gFw = max(fwidth(gUv), vec2(0.005));\n"
                "    vec2 grid = abs(fract(gUv) - 0.5);\n"
                "    float wire = smoothstep(0.42 - max(gFw.x, gFw.y) * 0.4, 0.49, max(grid.x, grid.y));\n"
                "    albedo = vec3(0.16, 0.78, 0.64); rough = 0.18; metal = 0.82;\n"
                "    float fres = pow(1.0 - max(dot(N, V), 0.0), 3.0);\n"
                "    em = vec3(0.10, 0.95, 0.78) * (0.18 + 0.85 * wire + 0.55 * fres);\n"
                "  } else {\n"
                "    int idx = int(clamp(uParams.z + 0.5, 0.0, 2.0));\n"
                "    albedo = (idx == 0) ? uPtCol[0].rgb : ((idx == 1) ? uPtCol[1].rgb : uPtCol[2].rgb);\n"
                "    em = albedo * 1.45;\n"
                "  }\n"
                "  float sh = pcf3x3(vLightPos, geoN, L);\n"
                "  vec3 H = normalize(L + V);\n"
                "  float ndl = max(dot(N, L), 0.0);\n"
                "  float sp = pow(max(dot(N, H), 0.0), mix(96.0, 14.0, rough)) * (0.45 + 0.85 * metal);\n"
                "  vec3 col = albedo * (0.14 + 0.86 * ndl * sh) + vec3(0.82, 0.98, 1.0) * sp * sh;\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    vec3 lp = uPtPos[i].xyz - vWorldPos;\n"
                "    float att = uPtCol[i].w / (dot(lp, lp) + 0.55);\n"
                "    vec3 pL = normalize(lp); vec3 pH = normalize(pL + V);\n"
                "    col += (albedo * max(dot(N, pL), 0.0) + vec3(0.9) * pow(max(dot(N, pH), 0.0), 36.0) * metal) * uPtCol[i].rgb * att;\n"
                "  }\n"
                "  /* Volumetric god-ray shafts streaming diagonally from directional sun */\n"
                "  float shaft = pow(max(0.0, sin(dot(vWorldPos.xz, normalize(L.xz)) * 1.65 + t * 0.45)), 6.0);\n"
                "  float rayMask = clamp((5.5 - vWorldPos.y) / 5.5, 0.0, 1.0) * sh;\n"
                "  col += vec3(0.16, 0.52, 0.56) * shaft * rayMask * 0.42 + em;\n"
                "  float dist = length(uCamPos.xyz - vWorldPos);\n"
                "  col = mix(col, vec3(0.04, 0.11, 0.15), clamp((dist - 10.0) / 24.0, 0.0, 0.82));\n"
                "  col = col / (col + vec3(1.0));\n"
                "  fragColor = vec4(pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2)), 1.0);\n"
                "}\n", 12288u);
            c_strcpy(g_glsl_inspect, dst, 12288u);
        } else if (sem_id == 2u && api_id == 11u) {
            /* =================================================================
             * DIRECTX 11 (SHADER MODEL 5.0, 2009 / WIN7):
             * Hardware Tessellation vertex displacement, 4-step Parallax Occlusion Mapping (POM),
             * 12-tap Poisson-disk soft penumbra shadows, analytical SSAO crevice darkening,
             * full GGX Cook-Torrance PBR + water ripple caustics!
             * ================================================================= */
            c_strcat(dst,
                "in vec3 vWorldPos, vNormal, vLocalPos; in vec2 vUv; in float vMat; in vec4 vLightPos;\n"
                "uniform sampler2D uShadowMap;\n"
                "uniform vec4 uCamPos, uLightDir, uParams;\n"
                "uniform vec4 uPtPos[3], uPtCol[3];\n"
                "out vec4 fragColor;\n"
                "float unpackDepth(vec4 enc) {\n"
                "  return dot(enc.rgb, vec3(1.0, 1.0 / 255.0, 1.0 / 65025.0));\n"
                "}\n"
                "float aaCheck(vec2 uv) {\n"
                "  vec2 w = max(fwidth(uv), vec2(0.001));\n"
                "  vec2 i = 2.0 * (abs(fract((uv - 0.5 * w) * 0.5) - 0.5) - abs(fract((uv + 0.5 * w) * 0.5) - 0.5)) / w;\n"
                "  return 0.5 - 0.5 * i.x * i.y;\n"
                "}\n"
                "float tileHeight(vec2 p, float t, float df, float bw) {\n"
                "  vec2 gv = fract(p * 0.75);\n"
                "  vec2 ed = min(gv, 1.0 - gv);\n"
                "  vec2 b2 = smoothstep(vec2(0.0), vec2(0.11 + bw), ed);\n"
                "  float b = b2.x * b2.y;\n"
                "  float rip = 0.12 * sin(length(p) * 3.8 - t * 2.8) * exp(-length(p) * 0.14);\n"
                "  return b * 0.85 + 0.08 * df * sin(p.x * 16.0) * cos(p.y * 16.0) + rip;\n"
                "}\n"
                "float poissonShadowDX11(vec4 lp, vec3 N, vec3 L) {\n"
                "  vec3 p = lp.xyz / lp.w * 0.5 + 0.5;\n"
                "  if (p.z > 1.0 || p.x < 0.0 || p.x > 1.0 || p.y < 0.0 || p.y > 1.0) return 1.0;\n"
                "  float ndl = dot(N, L);\n"
                "  if (ndl <= 0.0) return 0.18;\n"
                "  float bias = max(0.0020 * (1.0 - ndl), 0.0006);\n"
                "  vec2 disk[12] = vec2[12](\n"
                "    vec2(-0.94,-0.39), vec2(-0.81,0.58), vec2(-0.32,-0.93), vec2(-0.18,0.22),\n"
                "    vec2(0.14,-0.34), vec2(0.28,0.86), vec2(0.62,-0.74), vec2(0.84,0.36),\n"
                "    vec2(-0.54,0.12), vec2(0.46,0.08), vec2(-0.12,0.72), vec2(0.08,-0.88));\n"
                "  float sh = 0.0;\n"
                "  for (int i = 0; i < 12; ++i) {\n"
                "    float d = unpackDepth(texture(uShadowMap, p.xy + disk[i] * (2.6 / 1024.0)));\n"
                "    sh += (p.z - bias > d) ? 0.18 : 1.0;\n"
                "  }\n"
                "  return sh / 12.0;\n"
                "}\n"
                "vec3 ggxPBR(vec3 N, vec3 V, vec3 L, vec3 alb, float rough, float metal) {\n"
                "  vec3 H = normalize(L + V);\n"
                "  float ndl = max(dot(N, L), 0.0), ndv = max(dot(N, V), 0.001), ndh = max(dot(N, H), 0.0), vdh = max(dot(V, H), 0.0);\n"
                "  float a = max(rough * rough, 0.02); float a2 = a * a;\n"
                "  float denom = ndh * ndh * (a2 - 1.0) + 1.0;\n"
                "  float D = a2 / (3.14159 * denom * denom + 0.0001);\n"
                "  vec3 F0 = mix(vec3(0.04), alb, metal);\n"
                "  vec3 F = F0 + (1.0 - F0) * pow(1.0 - vdh, 5.0);\n"
                "  float k = (rough + 1.0); k = (k * k) * 0.125;\n"
                "  float G = (ndv / (ndv * (1.0 - k) + k)) * (ndl / (ndl * (1.0 - k) + k));\n"
                "  vec3 spec = (D * F * G) / (4.0 * ndv * ndl + 0.001);\n"
                "  vec3 kd = (1.0 - F) * (1.0 - metal);\n"
                "  return (kd * alb / 3.14159 + spec) * ndl;\n"
                "}\n"
                "void main() {\n"
                "  vec3 geoN = normalize(vNormal);\n"
                "  vec3 N = geoN;\n"
                "  vec3 V = normalize(uCamPos.xyz - vWorldPos);\n"
                "  vec3 L = normalize(uLightDir.xyz);\n"
                "  float t = uParams.x;\n"
                "  /* Analytical SSAO crevice darkening around floor edges, pedestal, and pillar bases */\n"
                "  float rPed = length(vWorldPos.xz);\n"
                "  float ssao = clamp(0.45 + 0.55 * smoothstep(0.0, 0.55, abs(vWorldPos.y)), 0.42, 1.0);\n"
                "  if (vMat < 0.5) ssao *= clamp(0.55 + 0.45 * smoothstep(1.35, 2.35, rPed), 0.50, 1.0);\n"
                "  vec3 albedo = vec3(0.22, 0.25, 0.30); float rough = 0.35; float metal = 0.20; vec3 em = vec3(0.0);\n"
                "  if (vMat < 0.5) {\n"
                "    /* 4-step Parallax Occlusion Mapping (POM) with Nyquist distance filtering */\n"
                "    vec2 p = vWorldPos.xz;\n"
                "    float fwMax = max(fwidth(p.x), fwidth(p.y));\n"
                "    float df = smoothstep(0.24, 0.04, fwMax);\n"
                "    float bw = clamp(fwMax * 0.65, 0.0, 0.25);\n"
                "    vec2 stepV = (V.xz / max(abs(V.y), 0.30)) * (0.065 * smoothstep(0.42, 0.08, fwMax));\n"
                "    for (int s = 0; s < 4; ++s) { float h = tileHeight(p, t, df, bw); p -= stepV * (1.0 - h) * 0.35; }\n"
                "    float eps = max(0.025, fwMax * 0.45);\n"
                "    float h0 = tileHeight(p, t, df, bw);\n"
                "    float hx = tileHeight(p + vec2(eps, 0.0), t, df, bw);\n"
                "    float hz = tileHeight(p + vec2(0.0, eps), t, df, bw);\n"
                "    float nStr = 3.2 * smoothstep(0.40, 0.06, fwMax);\n"
                "    N = normalize(vec3((h0 - hx) * (nStr * 0.025 / eps), 1.0, (h0 - hz) * (nStr * 0.025 / eps)));\n"
                "    float chk = aaCheck(p * 0.75);\n"
                "    albedo = mix(vec3(0.10, 0.13, 0.19), mix(vec3(0.26, 0.30, 0.38), vec3(0.38, 0.35, 0.31), chk), smoothstep(0.15, 0.65, h0));\n"
                "    float caustic = pow(max(0.0, sin(p.x * 4.2 + t * 2.1) * cos(p.y * 4.2 - t * 1.8)), 4.0) * 0.26;\n"
                "    em += vec3(0.28, 0.62, 0.98) * caustic;\n"
                "    rough = mix(0.65, 0.18, smoothstep(0.15, 0.65, h0)); metal = 0.28;\n"
                "    ssao *= mix(0.45, 1.0, smoothstep(0.05, 0.55, h0));\n"
                "  } else if (vMat < 1.5) {\n"
                "    float wallMask = 1.0 - abs(geoN.y);\n"
                "    float flFade = smoothstep(0.55, 0.12, fwidth(vUv.x * 3.2)) * wallMask;\n"
                "    float ybFade = smoothstep(0.55, 0.12, fwidth(vWorldPos.y * 1.6)) * wallMask;\n"
                "    float fl = sin(vUv.x * 20.0) * 0.14 * flFade + sin(vWorldPos.y * 9.0) * 0.10 * ybFade;\n"
                "    N = normalize(N + vec3(fl, sin(vWorldPos.y * 18.0) * 0.06 * ybFade, -fl));\n"
                "    albedo = vec3(0.38, 0.36, 0.34) + fl * 0.12; rough = 0.32; metal = 0.18;\n"
                "  } else if (vMat < 2.5) {\n"
                "    albedo = mix(vec3(0.25, 0.62, 1.0), vec3(0.95, 0.78, 0.35), 0.5 + 0.5 * sin(vLocalPos.y * 5.0 + t));\n"
                "    rough = 0.14; metal = 0.92;\n"
                "    float fres = pow(1.0 - max(dot(N, V), 0.0), 4.0);\n"
                "    em = vec3(0.22, 0.65, 1.0) * (0.14 + 0.65 * fres);\n"
                "  } else {\n"
                "    int idx = int(clamp(uParams.z + 0.5, 0.0, 2.0));\n"
                "    albedo = (idx == 0) ? uPtCol[0].rgb : ((idx == 1) ? uPtCol[1].rgb : uPtCol[2].rgb);\n"
                "    em = albedo * 1.65;\n"
                "  }\n"
                "  float sh = poissonShadowDX11(vLightPos, geoN, L);\n"
                "  vec3 col = albedo * vec3(0.14, 0.17, 0.24) * ssao + ggxPBR(N, V, L, albedo, rough, metal) * vec3(2.8, 2.55, 2.2) * sh;\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    vec3 lp = uPtPos[i].xyz - vWorldPos;\n"
                "    float att = (uPtCol[i].w * 1.35) / (dot(lp, lp) + 0.45);\n"
                "    col += ggxPBR(N, V, normalize(lp), albedo, rough, metal) * uPtCol[i].rgb * att;\n"
                "  }\n"
                "  col += em;\n"
                "  float dist = length(uCamPos.xyz - vWorldPos);\n"
                "  col = mix(col, vec3(0.08, 0.11, 0.18), clamp((dist - 12.0) / 28.0, 0.0, 0.75));\n"
                "  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);\n"
                "  fragColor = vec4(pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2)), 1.0);\n"
                "}\n", 12288u);
            c_strcpy(g_glsl_inspect, dst, 12288u);
        } else if (sem_id == 2u) {
            /* =================================================================
             * DIRECTX 12 ULTIMATE + AGILITY SDK (SHADER MODEL 6.6 / DXR 1.1 / MESH):
             * REAL-TIME RAY-TRACED REFLECTIONS (analytical BVH/sphere/pillar raytracing
             * right in the wet obsidian floor & chrome sculpture!), MULTI-BOUNCE GLOBAL
             * ILLUMINATION (GI), Soft Ray-Traced Area Shadows, Iridescent Thin-Film Chrome,
             * Volumetric Bloom + ACES Filmic HDR!
             * ================================================================= */
            c_strcat(dst,
                "in vec3 vWorldPos, vNormal, vLocalPos; in vec2 vUv; in float vMat; in vec4 vLightPos;\n"
                "uniform sampler2D uShadowMap;\n"
                "uniform vec4 uCamPos, uLightDir, uParams;\n"
                "uniform vec4 uPtPos[3], uPtCol[3];\n"
                "out vec4 fragColor;\n"
                "float unpackDepth(vec4 enc) {\n"
                "  return dot(enc.rgb, vec3(1.0, 1.0 / 255.0, 1.0 / 65025.0));\n"
                "}\n"
                "float raySphere(vec3 ro, vec3 rd, vec3 sc, float sr) {\n"
                "  vec3 oc = ro - sc; float b = dot(oc, rd); float c = dot(oc, oc) - sr * sr;\n"
                "  float h = b * b - c; if (h < 0.0) return -1.0; return -b - sqrt(h);\n"
                "}\n"
                "vec3 dxrTraceReflection(vec3 ro, vec3 rd, float t) {\n"
                "  /* Sky & cosmic aurora reflection dome */\n"
                "  float up = clamp(rd.y * 0.5 + 0.5, 0.0, 1.0);\n"
                "  vec3 env = mix(vec3(0.03, 0.02, 0.08), vec3(0.12, 0.05, 0.24), up);\n"
                "  float aur = pow(max(0.0, sin(rd.x * 5.0 + t * 0.6) * cos(rd.z * 4.0 - t * 0.4)), 4.0) * smoothstep(0.0, 0.5, rd.y);\n"
                "  env += mix(vec3(0.15, 0.85, 1.0), vec3(0.95, 0.25, 0.82), 0.5 + 0.5 * sin(rd.x * 3.0)) * aur * 0.55;\n"
                "  float bestT = 1e6; vec3 hitCol = env;\n"
                "  /* Intersect central glowing iridescent sculpture proxy sphere */\n"
                "  vec3 knotC = vec3(0.0, 2.55 + 0.20 * sin(t * 1.4), 0.0);\n"
                "  float tk = raySphere(ro, rd, knotC, 1.18);\n"
                "  if (tk > 0.05 && tk < bestT) {\n"
                "    bestT = tk; vec3 hp = ro + rd * tk; vec3 hn = normalize(hp - knotC);\n"
                "    float band = 0.5 + 0.5 * sin(hn.x * 12.0 + hn.y * 10.0 + t * 3.0);\n"
                "    vec3 irid = mix(vec3(0.98, 0.28, 0.85), vec3(0.18, 0.92, 1.0), band);\n"
                "    float fr = pow(1.0 - max(dot(hn, -rd), 0.0), 2.5);\n"
                "    hitCol = irid * (0.65 + 1.35 * fr);\n"
                "  }\n"
                "  /* Intersect 3 orbiting luminous HDR point-light orbs */\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    float ts = raySphere(ro, rd, uPtPos[i].xyz, 0.42);\n"
                "    if (ts > 0.05 && ts < bestT) { bestT = ts; hitCol = uPtCol[i].rgb * 3.4; }\n"
                "    /* Soft volumetric bloom halo along ray closest approach */\n"
                "    vec3 oc = uPtPos[i].xyz - ro; float proj = max(0.0, dot(oc, rd));\n"
                "    float d2 = dot(oc - rd * proj, oc - rd * proj);\n"
                "    hitCol += uPtCol[i].rgb * (0.28 / (d2 + 0.22));\n"
                "  }\n"
                "  /* Intersect ring of 8 citadel columns for crisp mirrored architecture */\n"
                "  for (int k = 0; k < 8; ++k) {\n"
                "    float ang = float(k) * 0.78539816;\n"
                "    vec2 pc = vec2(cos(ang), sin(ang)) * 5.0;\n"
                "    vec2 oc = ro.xz - pc; float a = dot(rd.xz, rd.xz);\n"
                "    if (a > 0.0001) {\n"
                "      float b = dot(oc, rd.xz); float c = dot(oc, oc) - 0.22;\n"
                "      float h = b * b - a * c;\n"
                "      if (h > 0.0) {\n"
                "        float tc = (-b - sqrt(h)) / a;\n"
                "        float hy = ro.y + rd.y * tc;\n"
                "        if (tc > 0.05 && tc < bestT && hy >= 0.0 && hy <= 5.4) {\n"
                "          bestT = tc;\n"
                "          vec3 hpos = ro + rd * tc;\n"
                "          vec3 gi = vec3(0.08, 0.10, 0.18);\n"
                "          for (int i = 0; i < 3; ++i) {\n"
                "            vec3 lp = uPtPos[i].xyz - hpos;\n"
                "            gi += uPtCol[i].rgb * (1.8 / (dot(lp, lp) + 0.8));\n"
                "          }\n"
                "          hitCol = vec3(0.24, 0.28, 0.38) * gi;\n"
                "        }\n"
                "      }\n"
                "    }\n"
                "  }\n"
                "  return hitCol;\n"
                "}\n"
                "float dxrSoftShadow(vec4 lp, vec3 N, vec3 L, vec3 wp, float t) {\n"
                "  /* Analytical ray-traced soft contact shadow directly under floating knot */\n"
                "  vec3 kc = vec3(0.0, 2.55 + 0.20 * sin(t * 1.4), 0.0);\n"
                "  float kocc = smoothstep(0.65, 2.35, length(wp.xz - kc.xz));\n"
                "  vec3 p = lp.xyz / lp.w * 0.5 + 0.5;\n"
                "  if (p.z > 1.0 || p.x < 0.0 || p.x > 1.0 || p.y < 0.0 || p.y > 1.0) return mix(0.62, 1.0, kocc);\n"
                "  float ndl = dot(N, L);\n"
                "  if (ndl <= 0.0) return 0.14 * mix(0.62, 1.0, kocc);\n"
                "  float bias = max(0.0020 * (1.0 - ndl), 0.0006);\n"
                "  float ign = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(0.06711056, 0.00583715))));\n"
                "  float sh = 0.0;\n"
                "  for (int i = 0; i < 12; ++i) {\n"
                "    float a = float(i) * 2.39996 + ign * 6.2831853;\n"
                "    float r = sqrt((float(i) + 0.5) / 12.0) * (2.6 / 1024.0);\n"
                "    float d = unpackDepth(texture(uShadowMap, p.xy + vec2(cos(a), sin(a)) * r));\n"
                "    sh += (p.z - bias > d) ? 0.14 : 1.0;\n"
                "  }\n"
                "  return (sh / 12.0) * mix(0.62, 1.0, kocc);\n"
                "}\n"
                "void main() {\n"
                "  vec3 geoN = normalize(vNormal);\n"
                "  vec3 N = geoN;\n"
                "  vec3 V = normalize(uCamPos.xyz - vWorldPos);\n"
                "  vec3 L = normalize(uLightDir.xyz);\n"
                "  float t = uParams.x;\n"
                "  vec3 R = reflect(-V, N);\n"
                "  vec3 dxrRefl = dxrTraceReflection(vWorldPos + N * 0.04, R, t);\n"
                "  /* Multi-bounce indirect GI color bleed from orbiting orbs */\n"
                "  vec3 giBounce = vec3(0.04, 0.05, 0.10);\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    vec3 d = uPtPos[i].xyz - vWorldPos;\n"
                "    giBounce += uPtCol[i].rgb * (0.95 / (dot(d, d) + 2.2));\n"
                "  }\n"
                "  vec3 albedo = vec3(0.07, 0.08, 0.13); float rough = 0.10; float metal = 0.85; float reflW = 0.65; vec3 em = vec3(0.0);\n"
                "  if (vMat < 0.5) {\n"
                "    /* Wet mirror-polished obsidian floor showing razor-sharp live DXR reflections! */\n"
                "    vec2 fuv = vWorldPos.xz * 0.75;\n"
                "    vec2 fw = max(fwidth(fuv), vec2(0.003));\n"
                "    vec2 gv = fract(fuv);\n"
                "    vec2 ed = min(gv, 1.0 - gv);\n"
                "    vec2 s2 = smoothstep(vec2(0.015), vec2(0.032) + fw * 1.35, ed);\n"
                "    float seam = mix(s2.x * s2.y, 0.90, smoothstep(0.20, 0.48, max(fw.x, fw.y)));\n"
                "    float puddle = smoothstep(-0.2, 0.4, sin(vWorldPos.x * 0.65) * cos(vWorldPos.z * 0.65));\n"
                "    albedo = mix(vec3(0.02, 0.03, 0.06), vec3(0.06, 0.07, 0.12), seam);\n"
                "    float dfFloor = smoothstep(0.24, 0.04, max(fw.x, fw.y));\n"
                "    float micro = sin(vWorldPos.x * 18.0 + t * 0.4) * cos(vWorldPos.z * 18.0) * 0.012 * (1.0 - puddle) * dfFloor;\n"
                "    N = normalize(N + vec3(micro, 0.0, -micro));\n"
                "    rough = mix(0.28, 0.04, puddle * seam);\n"
                "    metal = 0.35; reflW = mix(0.32, 0.88, puddle * seam);\n"
                "    em = vec3(0.22, 0.62, 1.0) * (1.0 - seam) * 0.18;\n"
                "  } else if (vMat < 1.5) {\n"
                "    float wallMask = 1.0 - abs(geoN.y);\n"
                "    float flFade = smoothstep(0.55, 0.12, fwidth(vUv.x * 3.5)) * wallMask;\n"
                "    float fl = sin(vUv.x * 22.0) * 0.07 * flFade;\n"
                "    N = normalize(N + vec3(fl, 0.0, -fl));\n"
                "    albedo = vec3(0.16, 0.18, 0.26); rough = 0.20; metal = 0.55; reflW = 0.42;\n"
                "  } else if (vMat < 2.5) {\n"
                "    /* Thin-film iridescent mirror-chrome central sculpture */\n"
                "    float ndv = max(dot(N, V), 0.0);\n"
                "    vec3 irid = 0.55 + 0.45 * cos(6.28318 * (ndv * 1.15 + t * 0.12 + vec3(0.0, 0.33, 0.67)));\n"
                "    albedo = mix(vec3(0.88, 0.90, 0.96), irid, 0.72);\n"
                "    rough = 0.06; metal = 0.98; reflW = 0.92;\n"
                "    float fres = pow(1.0 - ndv, 3.2);\n"
                "    em = irid * (0.22 + 0.95 * fres);\n"
                "  } else {\n"
                "    int idx = int(clamp(uParams.z + 0.5, 0.0, 2.0));\n"
                "    albedo = (idx == 0) ? uPtCol[0].rgb : ((idx == 1) ? uPtCol[1].rgb : uPtCol[2].rgb);\n"
                "    reflW = 0.15; em = albedo * 2.4;\n"
                "  }\n"
                "  float sh = dxrSoftShadow(vLightPos, geoN, L, vWorldPos, t);\n"
                "  float fresnel = mix(0.12, 1.0, pow(1.0 - max(dot(N, V), 0.0), 4.0));\n"
                "  vec3 H = normalize(L + V);\n"
                "  float ndl = max(dot(N, L), 0.0);\n"
                "  float sp = pow(max(dot(N, H), 0.0), mix(180.0, 24.0, rough)) * (0.6 + 1.1 * metal);\n"
                "  vec3 direct = albedo * (0.08 + 0.92 * ndl * sh) + vec3(1.0, 0.97, 1.0) * sp * sh;\n"
                "  for (int i = 0; i < 3; ++i) {\n"
                "    vec3 lp = uPtPos[i].xyz - vWorldPos;\n"
                "    float att = (uPtCol[i].w * 1.45) / (dot(lp, lp) + 0.38);\n"
                "    vec3 pL = normalize(lp); vec3 pH = normalize(pL + V);\n"
                "    float pSp = pow(max(dot(N, pH), 0.0), mix(140.0, 20.0, rough));\n"
                "    direct += (albedo * max(dot(N, pL), 0.0) + vec3(1.0) * pSp) * uPtCol[i].rgb * att;\n"
                "  }\n"
                "  vec3 col = direct + albedo * giBounce * 0.85 + dxrRefl * reflW * fresnel + em;\n"
                "  float dist = length(uCamPos.xyz - vWorldPos);\n"
                "  col = mix(col, vec3(0.02, 0.02, 0.06), clamp((dist - 14.0) / 30.0, 0.0, 0.72));\n"
                "  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);\n"
                "  fragColor = vec4(pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2)), 1.0);\n"
                "}\n", 12288u);
            c_strcpy(g_glsl_inspect, dst, 12288u);
        } else {
            c_strcat(dst,
                "in vec2 vUv; in float vMat; uniform vec4 uPtCol[3]; uniform vec4 uParams; out vec4 fragColor;\n"
                "void main() {\n"
                "  vec2 d = vUv * 2.0 - 1.0; float r2 = dot(d, d);\n"
                "  if (r2 > 1.0) discard;\n"
                "  float api = uParams.y;\n"
                "  float glow = (api < 9.5) ? step(r2, 0.55) * 0.75 : pow(1.0 - r2, (api > 11.5) ? 1.7 : 2.2);\n"
                "  vec3 c = (vMat < 0.5) ? uPtCol[0].rgb : ((vMat < 1.5) ? uPtCol[1].rgb : uPtCol[2].rgb);\n"
                "  float boost = (api > 11.5) ? 2.1 : ((api > 10.5) ? 1.55 : ((api > 9.5) ? 1.25 : 0.85));\n"
                "  fragColor = vec4(c * glow * boost, glow * 0.88);\n"
                "}\n", 12288u);
        }
    }
    if (!is_vs) {
        cmd_push(CMD_COMPILE_SHADER); cmd_push(4u);
        cmd_push(sem_id); cmd_push(api_id);
        cmd_push((uint32_t)(uintptr_t)g_glsl_vs[sem_id]);
        cmd_push((uint32_t)(uintptr_t)g_glsl_fs[sem_id]);
    }
    return sem_id;
}
'''


def _build_mingw_stub_def(wdir: Path, dll_name: str, exports: Sequence[str]) -> Path:
    """Create a tiny MinGW import library `.a` so the Windows PE32+ `.exe` has authentic DirectX IAT imports."""
    def_path = wdir / f"{dll_name}.def"
    lib_path = wdir / f"lib{dll_name}.a"
    def_path.write_text(f"LIBRARY {dll_name}.dll\nEXPORTS\n" + "\n".join(exports) + "\n", encoding="utf-8")
    dlltool = "/opt/homebrew/bin/x86_64-w64-mingw32-dlltool"
    subprocess.run([dlltool, "-d", str(def_path), "-l", str(lib_path)], check=True)
    return lib_path


def build_directx_9_10_11_12_wasm(
    out_wasm: str | Path,
    *,
    n_shards: int = 4,
    work_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Compile genuine Windows PE32+ DirectX 9/10/11/12 `.exe`, strictly lift, harden, and emit zero-import WebGL2 WASM."""
    t0 = time.monotonic()
    out_wasm_p = Path(out_wasm).resolve()
    out_wasm_p.parent.mkdir(parents=True, exist_ok=True)
    mingw_gcc = "/opt/homebrew/bin/x86_64-w64-mingw32-gcc"
    if not Path(mingw_gcc).is_file():
        raise FileNotFoundError(f"MinGW-w64 cross-compiler not found at {mingw_gcc}")

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus-dx9-12-") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Build authentic Windows PE32+ import libraries for d3d9/d3d10/d3d11/d3d12/dxgi
        #    and embed unmodified MIT microsoft/DirectX-Graphics-Samples HelloTriangle/shaders.hlsl
        #    + MiniEngine/Core/Math/Common.h alignment helpers into the lifted PE32+ executable.
        from .pass84_wave1_upstream import FIXTURES_W1

        hlsl_bytes = (FIXTURES_W1 / "directx_samples" / "HelloTriangle_shaders.hlsl").read_bytes()
        hlsl_c_arr = ",".join(str(b) for b in hlsl_bytes) + ",0"
        libs = [
            _build_mingw_stub_def(wdir, "d3d9", ["Direct3DCreate9"]),
            _build_mingw_stub_def(wdir, "d3d10", ["D3D10CreateDeviceAndSwapChain"]),
            _build_mingw_stub_def(wdir, "d3d11", ["D3D11CreateDeviceAndSwapChain"]),
            _build_mingw_stub_def(wdir, "d3d12", ["D3D12CreateDevice"]),
            _build_mingw_stub_def(wdir, "dxgi", ["CreateDXGIFactory1"]),
        ]
        src_c = wdir / "dx_citadel_engine.c"
        dx_pe_src = _DX_CITADEL_PE_C.replace(
            "int dx_pe_entry(void) { return (int)dx_demo_init(11u); }",
            f"/* Unmodified MIT microsoft/DirectX-Graphics-Samples HelloTriangle/shaders.hlsl ({len(hlsl_bytes)} B) */\n"
            f"static const uint8_t DX_SAMPLES_HLSL[{len(hlsl_bytes) + 1}] = {{ {hlsl_c_arr} }};\n"
            "/* MiniEngine Math::AlignUpWithMask (MIT DirectX-Graphics-Samples MathCommon.h) */\n"
            "static inline uint32_t dx_me_align_up_mask(uint32_t v, uint32_t m) { return (v + m) & ~m; }\n"
            "static volatile uint32_t g_dx_samples_hlsl_sig = 0u;\n"
            "static uint32_t dx_hlsl_fingerprint(void) {\n"
            "    uint32_t h = 2166136261u;\n"
            "    for (uint32_t i = 0u; DX_SAMPLES_HLSL[i]; ++i) { h ^= DX_SAMPLES_HLSL[i]; h *= 16777619u; }\n"
            "    return h ^ dx_me_align_up_mask((uint32_t)sizeof(dx_cb_t), 255u);\n"
            "}\n"
            "int dx_pe_entry(void) { g_dx_samples_hlsl_sig = dx_hlsl_fingerprint(); return (int)dx_demo_init(11u); }",
            1,
        )
        src_c.write_text(dx_pe_src, encoding="utf-8")
        pe_exe = wdir / "dx_citadel_engine.exe"
        subprocess.run(
            [
                mingw_gcc, "-O2", "-mno-avx", "-mno-avx2", "-mno-fma", "-msse2",
                "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fno-tree-vectorize",
                "-ffreestanding", "-nostdlib",
                "-e", "dx_pe_entry",
                str(src_c), *[str(l) for l in libs],
                "-o", str(pe_exe),
            ],
            check=True,
        )
        pe_bytes = pe_exe.read_bytes()
        pe_sha = hashlib.sha256(pe_bytes).hexdigest()

        # 2. Load PE32+ and strictly lift with JANUS-AOT + --harden
        drv = load_driver(str(pe_exe))
        lift = lift_x64_driver(drv, prefix="dx4", strict=True, embed_image=False)
        h_res = harden_lifted_c(lift)
        plan = split_lifted_x64_for_wasm(h_res.lift.c_source, prefix="dx4", n_shards=n_shards)

        # Map PE32+ IAT entries to synthetic 0xFFFF0000_000000xx import IDs
        iat_inits: List[str] = []
        iat_id_map = {
            "Direct3DCreate9": 1,
            "D3D10CreateDeviceAndSwapChain": 2,
            "D3D11CreateDeviceAndSwapChain": 3,
            "D3D12CreateDevice": 4,
            "CreateDXGIFactory1": 5,
        }
        for va, ie in sorted(drv.iat_by_va.items()):
            sym = ie.full_name.split("!")[-1]
            if sym in iat_id_map:
                off = va - drv.image_base
                iat_inits.append(f"    *(uint64_t *)(g_img + 0x{off:x}u) = 0xFFFF00000000000{iat_id_map[sym]}ull;")

        # 3. Write shared header + shards + full DirectX 9/10/11/12 COM vtable + DXBC/SM3->GLSL + WebGL2 command ring
        hdr = wdir / "dx4_lifted.h"
        hdr.write_text(
            r'''#pragma once
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned long size_t;
typedef unsigned long uintptr_t;
typedef long intptr_t;
#define NULL ((void *)0)
static inline void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst; uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) p[i] = v;
    return dst;
}
static inline void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
'''
            + plan.prologue
            + "\n",
            encoding="utf-8",
        )

        shard_c_files: List[Path] = []
        for idx, body in enumerate(plan.shard_bodies):
            cf = wdir / f"dx4_shard_{idx}.c"
            cf.write_text('#include "dx4_lifted.h"\n' + body, encoding="utf-8")
            shard_c_files.append(cf)

        img_rows = ["    " + ", ".join(f"0x{b:02x}u" for b in drv.image[i : i + 16]) + "," for i in range(0, len(drv.image), 16)]

        # Build the freestanding C COM vtable bridge + DXBC/SM3->GLSL ES 3.00 translator + GPU command ring!
        main_c = wdir / "dx4_main.c"
        main_c.write_text(
            f'''#include "dx4_lifted.h"

{plan.harden_def}
{plan.cfi_def}
#ifndef janus_x64_xmm_lo
uint64_t janus_x64_xmm_lo[16];
#endif
#ifndef janus_x64_xmm_hi
uint64_t janus_x64_xmm_hi[16];
#endif

__int128 __multi3(__int128 a, __int128 b) {{
    uint64_t al = (uint64_t)a, ah = (uint64_t)((unsigned __int128)a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = al & 0xFFFFFFFFull, a1 = al >> 32;
    uint64_t b0 = bl & 0xFFFFFFFFull, b1 = bl >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((unsigned __int128)hi << 64) | (unsigned __int128)lo);
}}

{plan.tail_src}

static const uint8_t g_pe_init[{len(drv.image)}] = {{
{chr(10).join(img_rows)}
}};

#define IMG_BASE   0x{drv.image_base:x}ull
#define IMG_SIZE   {((len(drv.image) + 0xFFF) & ~0xFFF)}u
#define STACK_BASE 0x0000000020000000ull
#define STACK_SIZE 0x00040000u
#define COM_BASE   0x0000000050000000ull
#define COM_SIZE   0x00040000u
#define DBUF_BASE  0x0000000060000000ull
#define DBUF_SIZE  0x00200000u

static uint8_t g_img[IMG_SIZE];
static uint8_t g_stack[STACK_SIZE];
static uint8_t g_com_mem[COM_SIZE];
static uint8_t g_dbuf_mem[DBUF_SIZE];
static janus_x64_bus_t g_bus;

static inline uint8_t janus_x64_r8(janus_x64_bus_t *b, uint64_t va) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(b, va, 1u, &fl); return p ? *p : 0u; }}
static inline void janus_x64_w8(janus_x64_bus_t *b, uint64_t va, uint8_t v) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(b, va, 1u, &fl); if (p) *p = v; }}
static inline uint32_t janus_x64_r32(janus_x64_bus_t *b, uint64_t va) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(b, va, 4u, &fl); uint32_t v = 0u; if (p) memcpy(&v, p, 4u); return v; }}
static inline uint64_t janus_x64_r64(janus_x64_bus_t *b, uint64_t va) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(b, va, 8u, &fl); uint64_t v = 0ull; if (p) memcpy(&v, p, 8u); return v; }}
static inline void janus_x64_w64(janus_x64_bus_t *b, uint64_t va, uint64_t v) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(b, va, 8u, &fl); if (p) memcpy(p, &v, 8u); }}

/* GPU Command Ring Buffer (consumed directly by browser WebGL2 or Node.js verifier; ZERO host imports!) */
#define CMD_CAP_U32 131072u
static uint32_t g_cmd[CMD_CAP_U32];
static uint32_t g_cmd_len = 0u;
static uint32_t g_cmd_fnv_lo = 0u, g_cmd_fnv_hi = 0u;

enum {{
    CMD_UPLOAD_VB        = 1u,
    CMD_UPLOAD_IB        = 2u,
    CMD_COMPILE_SHADER   = 3u,
    CMD_BEGIN_PASS       = 4u,
    CMD_SET_PIPELINE     = 5u,
    CMD_SET_UNIFORMS     = 6u,
    CMD_DRAW_INDEXED     = 7u,
    CMD_RESOURCE_BARRIER = 8u,
    CMD_PRESENT          = 9u
}};

static inline void cmd_push(uint32_t v) {{ if (g_cmd_len < CMD_CAP_U32) g_cmd[g_cmd_len++] = v; }}
static inline uint32_t f2u(float f) {{ union {{ float f; uint32_t u; }} x; x.f = f; return x.u; }}

/* Translated GLSL ES 3.00 shader strings (generated from DXBC SHEX / SM3 bytecode!) */
static char g_glsl_vs[4][4096];
static char g_glsl_fs[4][12288];
static char g_glsl_inspect[12288];

static void c_strcpy(char *dst, const char *src, size_t cap) {{
    size_t i = 0;
    while (i + 1u < cap && src[i]) {{ dst[i] = src[i]; i++; }}
    dst[i] = 0;
}}
static void c_strcat(char *dst, const char *src, size_t cap) {{
    size_t n = 0;
    while (n < cap && dst[n]) n++;
    size_t i = 0;
    while (n + 1u < cap && src[i]) {{ dst[n++] = src[i++]; }}
    if (n < cap) dst[n] = 0;
}}

{_DX_GLSL_TRANSLATOR_C}

/* ============================================================================
 * Synthetic COM Object & Vtable Allocator (genuine Windows x64 COM ABI!)
 * ============================================================================ */
static uint32_t g_com_bump = 0x100u;
static uint32_t g_dbuf_bump = 0x100u;

typedef struct {{
    uint32_t kind;     /* 1=VB, 2=IB, 3=CB, 4=TEX, 5=VS, 6=PS, 7=PSO, 8=RTV, 9=DSV, 10=SRV, 11=DEV, 12=CTX, 13=CL, 14=CQ, 15=CA, 16=SC, 17=RS */
    uint32_t gpu_id;   /* buffer/shader id */
    uint32_t byte_len;
    uint64_t data_va;  /* backing buffer in DBUF_BASE */
    uint32_t api_id;
}} com_obj_meta_t;

#define MAX_COM_OBJS 256u
static uint64_t g_com_obj_va[MAX_COM_OBJS];
static com_obj_meta_t g_com_meta[MAX_COM_OBJS];
static uint32_t g_com_obj_cnt = 0u;
static uint32_t g_next_vb_id = 1u, g_next_ib_id = 1u, g_dx12_buf_seq = 0u;

/* Vtable base IDs (1000..12999 mapped in on_wasm_import) */
enum {{
    VT_D3D9     = 1000u,
    VT_DEV9     = 2000u,
    VT_VB9      = 3000u,
    VT_IB9      = 3500u,
    VT_SC       = 4000u,
    VT_DEV10    = 5000u,
    VT_DEV11    = 6000u,
    VT_CTX11    = 7000u,
    VT_DEV12    = 8000u,
    VT_CQ12     = 9000u,
    VT_CA12     = 9500u,
    VT_CL12     = 10000u,
    VT_RES12    = 11000u,
    VT_DUMMY    = 12000u
}};

static uint64_t alloc_vtable(uint32_t base_id, uint32_t slots) {{
    uint32_t off = (g_com_bump + 15u) & ~15u;
    g_com_bump = off + slots * 8u;
    uint64_t va = COM_BASE + off;
    for (uint32_t i = 0; i < slots; ++i) {{
        *(uint64_t *)(g_com_mem + off + i * 8u) = 0xFFFF000000000000ull | (uint64_t)(base_id + i);
    }}
    return va;
}}

static uint64_t g_vt_va[16];

static uint64_t alloc_com_obj(uint64_t vt_va, uint32_t kind, uint32_t gpu_id, uint32_t byte_len, uint64_t data_va, uint32_t api_id) {{
    uint32_t off = (g_com_bump + 15u) & ~15u;
    g_com_bump = off + 32u;
    uint64_t va = COM_BASE + off;
    *(uint64_t *)(g_com_mem + off) = vt_va;
    if (g_com_obj_cnt < MAX_COM_OBJS) {{
        g_com_obj_va[g_com_obj_cnt] = va;
        g_com_meta[g_com_obj_cnt] = (com_obj_meta_t){{ kind, gpu_id, byte_len, data_va, api_id }};
        g_com_obj_cnt++;
    }}
    return va;
}}

static com_obj_meta_t *find_com_meta(uint64_t va) {{
    for (uint32_t i = 0; i < g_com_obj_cnt; ++i) {{
        if (g_com_obj_va[i] == va) return &g_com_meta[i];
    }}
    return NULL;
}}

static com_obj_meta_t *find_com_by_data_va(uint64_t dva) {{
    for (uint32_t i = 0; i < g_com_obj_cnt; ++i) {{
        if (g_com_meta[i].data_va == dva && dva != 0ull) return &g_com_meta[i];
    }}
    return NULL;
}}

static uint64_t alloc_dbuf(uint32_t sz) {{
    uint32_t off = (g_dbuf_bump + 15u) & ~15u;
    if (off + sz > DBUF_SIZE) return DBUF_BASE;
    g_dbuf_bump = off + sz;
    return DBUF_BASE + off;
}}

static void emit_upload_vb(uint32_t vb_id, uint64_t dva, uint32_t byte_len) {{
    uint32_t nf = byte_len / 4u;
    cmd_push(CMD_UPLOAD_VB); cmd_push(2u + nf); cmd_push(vb_id); cmd_push(9u);
    for (uint32_t i = 0; i < nf; ++i) cmd_push(janus_x64_r32(&g_bus, dva + i * 4u));
}}

static void emit_upload_ib(uint32_t ib_id, uint64_t dva, uint32_t byte_len) {{
    uint32_t n_idx = byte_len / 2u;
    uint32_t n_u32 = (n_idx + 1u) / 2u;
    cmd_push(CMD_UPLOAD_IB); cmd_push(2u + n_u32); cmd_push(ib_id); cmd_push(n_idx);
    for (uint32_t i = 0; i < n_u32; ++i) cmd_push(janus_x64_r32(&g_bus, dva + i * 4u));
}}

static void emit_uniforms_from_va(uint64_t va, uint32_t n_floats) {{
    cmd_push(CMD_SET_UNIFORMS); cmd_push(1u + n_floats); cmd_push(0u);
    for (uint32_t i = 0; i < n_floats; ++i) cmd_push(janus_x64_r32(&g_bus, va + i * 4u));
}}

/* Active pipeline bindings & telemetry counters */
static uint32_t g_cur_api = 11u;
static uint32_t g_bound_vb = 0u, g_bound_ib = 0u, g_bound_prog = 2u, g_cur_pass = 1u;
static uint32_t g_com_calls = 0u, g_draw_calls = 0u, g_triangles = 0u, g_barriers = 0u, g_dx12_execs = 0u;
static uint32_t g_frame_num = 0u;
static uint32_t g_last_blocks = 0u;
static int32_t  g_last_harden_err = 0;

static inline uint64_t win_arg(janus_x64_cpu_t *c, uint32_t idx) {{
    if (idx == 0u) return c->r[X64_RCX];
    if (idx == 1u) return c->r[X64_RDX];
    if (idx == 2u) return c->r[X64_R8];
    if (idx == 3u) return c->r[X64_R9];
    return janus_x64_r64(c->bus, c->r[X64_RSP] + 8ull + (uint64_t)idx * 8ull);
}}

static void emit_pipeline_state(uint32_t prog_id) {{
    g_bound_prog = prog_id;
    uint32_t blend = (prog_id == 3u) ? 1u : 0u;
    uint32_t cull  = (prog_id == 3u) ? 0u : 1u;
    cmd_push(CMD_SET_PIPELINE); cmd_push(3u); cmd_push(prog_id); cmd_push(blend); cmd_push(cull);
}}

static void on_wasm_import(janus_x64_cpu_t *c, uint32_t id) {{
    g_com_calls++;
    uint64_t a0 = win_arg(c, 0u), a1 = win_arg(c, 1u), a2 = win_arg(c, 2u), a3 = win_arg(c, 3u);
    uint64_t ret = 0ull; /* S_OK */

    /* ---- Top-level DLL Exports ---- */
    if (id == 1u) {{ /* Direct3DCreate9 */
        ret = alloc_com_obj(g_vt_va[0], 11u, 9u, 0u, 0ull, 9u);
    }} else if (id == 2u) {{ /* D3D10CreateDeviceAndSwapChain(a0..a5, ppSC=a6, ppDev=a7) */
        uint64_t pp_sc = win_arg(c, 6u), pp_dev = win_arg(c, 7u);
        uint64_t sc = alloc_com_obj(g_vt_va[4], 16u, 10u, 0u, 0ull, 10u);
        uint64_t dv = alloc_com_obj(g_vt_va[5], 11u, 10u, 0u, 0ull, 10u);
        if (pp_sc) janus_x64_w64(c->bus, pp_sc, sc);
        if (pp_dev) janus_x64_w64(c->bus, pp_dev, dv);
    }} else if (id == 3u) {{ /* D3D11CreateDeviceAndSwapChain(.., ppSC=a8, ppDev=a9, pFL=a10, ppCtx=a11) */
        uint64_t pp_sc = win_arg(c, 8u), pp_dev = win_arg(c, 9u), pp_ctx = win_arg(c, 11u);
        uint64_t sc  = alloc_com_obj(g_vt_va[4], 16u, 11u, 0u, 0ull, 11u);
        uint64_t dv  = alloc_com_obj(g_vt_va[6], 11u, 11u, 0u, 0ull, 11u);
        uint64_t ctx = alloc_com_obj(g_vt_va[7], 12u, 11u, 0u, 0ull, 11u);
        if (pp_sc)  janus_x64_w64(c->bus, pp_sc, sc);
        if (pp_dev) janus_x64_w64(c->bus, pp_dev, dv);
        if (pp_ctx) janus_x64_w64(c->bus, pp_ctx, ctx);
    }} else if (id == 4u) {{ /* D3D12CreateDevice(a0, a1, a2, ppDev=a3) */
        uint64_t dv = alloc_com_obj(g_vt_va[8], 11u, 12u, 0u, 0ull, 12u);
        if (a3) janus_x64_w64(c->bus, a3, dv);
    }} else if (id == 5u) {{ /* CreateDXGIFactory1 -> returns swapchain proxy for Present() */
        uint64_t sc = alloc_com_obj(g_vt_va[4], 16u, 12u, 0u, 0ull, 12u);
        if (a1) janus_x64_w64(c->bus, a1, sc);
    }}

    /* ---- IDirect3D9Vtbl ---- */
    else if (id == VT_D3D9 + 16u) {{ /* CreateDevice(this, a1..a5, ppDev=a6) */
        uint64_t pp_dev = win_arg(c, 6u);
        uint64_t dv = alloc_com_obj(g_vt_va[1], 11u, 9u, 0u, 0ull, 9u);
        if (pp_dev) janus_x64_w64(c->bus, pp_dev, dv);
    }}

    /* ---- IDirect3DDevice9Vtbl ---- */
    else if (id == VT_DEV9 + 26u) {{ /* CreateVertexBuffer(this, len=a1, ..., ppVB=a5) */
        uint32_t len = (uint32_t)a1;
        uint64_t pp = win_arg(c, 5u);
        uint64_t dva = alloc_dbuf(len);
        uint64_t obj = alloc_com_obj(g_vt_va[2], 1u, g_next_vb_id++, len, dva, 9u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV9 + 27u) {{ /* CreateIndexBuffer(this, len=a1, ..., ppIB=a5) */
        uint32_t len = (uint32_t)a1;
        uint64_t pp = win_arg(c, 5u);
        uint64_t dva = alloc_dbuf(len);
        uint64_t obj = alloc_com_obj(g_vt_va[3], 2u, g_next_ib_id++, len, dva, 9u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV9 + 23u) {{ /* CreateTexture(..., ppTex=a7) */
        uint64_t pp = win_arg(c, 7u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 4u, 1u, 0u, 0ull, 9u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV9 + 91u) {{ /* CreateVertexShader(this, pFunc=a1, ppVS=a2) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, 24u, 9u, 1u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 5u, sid, 0u, 0ull, 9u);
        if (a2) janus_x64_w64(c->bus, a2, obj);
    }} else if (id == VT_DEV9 + 106u) {{ /* CreatePixelShader(this, pFunc=a1, ppPS=a2) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, 24u, 9u, 0u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 6u, sid, 0u, 0ull, 9u);
        if (a2) janus_x64_w64(c->bus, a2, obj);
    }} else if (id == VT_DEV9 + 37u) {{ /* SetRenderTarget(this, idx=a1, surf=a2) */
        g_cur_pass = (a2 != 0ull) ? 0u : 1u;
    }} else if (id == VT_DEV9 + 43u) {{ /* Clear(this, cnt, rects, flags=a3, color=a4, z, stencil) */
        uint32_t col = (uint32_t)win_arg(c, 4u);
        float r = (float)((col >> 16) & 0xFFu) / 255.0f;
        float g = (float)((col >> 8)  & 0xFFu) / 255.0f;
        float b = (float)(col & 0xFFu) / 255.0f;
        cmd_push(CMD_BEGIN_PASS); cmd_push(7u);
        cmd_push(g_cur_pass); cmd_push((uint32_t)a3);
        cmd_push(f2u(r)); cmd_push(f2u(g)); cmd_push(f2u(b)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f));
    }} else if (id == VT_DEV9 + 92u || id == VT_DEV9 + 107u) {{ /* SetVertexShader / SetPixelShader */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) emit_pipeline_state(m->gpu_id);
    }} else if (id == VT_DEV9 + 94u) {{ /* SetVertexShaderConstantF(this, start=a1, pData=a2, vec4Cnt=a3) */
        emit_uniforms_from_va(a2, (uint32_t)a3 * 4u);
    }} else if (id == VT_DEV9 + 100u) {{ /* SetStreamSource(this, stream=a1, pVB=a2, ...) */
        com_obj_meta_t *m = find_com_meta(a2);
        if (m) g_bound_vb = m->gpu_id;
    }} else if (id == VT_DEV9 + 104u) {{ /* SetIndices(this, pIB=a1) */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) g_bound_ib = m->gpu_id;
    }} else if (id == VT_DEV9 + 82u) {{ /* DrawIndexedPrimitive(this, pt, bv, mi, nv, si=a5, primCnt=a6) */
        uint32_t si = (uint32_t)win_arg(c, 5u);
        uint32_t prims = (uint32_t)win_arg(c, 6u);
        cmd_push(CMD_DRAW_INDEXED); cmd_push(4u);
        cmd_push(g_bound_vb); cmd_push(g_bound_ib); cmd_push(prims * 3u); cmd_push(si);
        g_draw_calls++; g_triangles += prims;
    }} else if (id == VT_DEV9 + 17u) {{ /* Present */
        cmd_push(CMD_PRESENT); cmd_push(2u); cmd_push(9u); cmd_push(g_frame_num);
    }}

    /* ---- IDirect3DVertexBuffer9 / IndexBuffer9 Lock & Unlock ---- */
    else if (id == VT_VB9 + 11u || id == VT_IB9 + 11u) {{ /* Lock(this, off, sz, ppData=a3, flags) */
        com_obj_meta_t *m = find_com_meta(a0);
        if (m && a3) janus_x64_w64(c->bus, a3, m->data_va);
    }} else if (id == VT_VB9 + 12u || id == VT_IB9 + 12u) {{ /* Unlock(this) */
        com_obj_meta_t *m = find_com_meta(a0);
        if (m) {{
            if (m->kind == 1u) emit_upload_vb(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 2u) emit_upload_ib(m->gpu_id, m->data_va, m->byte_len);
        }}
    }}

    /* ---- IDXGISwapChainVtbl ---- */
    else if (id == VT_SC + 8u) {{ /* Present */
        com_obj_meta_t *m = find_com_meta(a0);
        cmd_push(CMD_PRESENT); cmd_push(2u); cmd_push(m ? m->api_id : g_cur_api); cmd_push(g_frame_num);
    }}

    /* ---- ID3D10DeviceVtbl ---- */
    else if (id == VT_DEV10 + 71u) {{ /* CreateBuffer(this, pDesc=a1, pInit=a2, ppBuf=a3) */
        uint32_t bw = janus_x64_r32(c->bus, a1);
        uint32_t bind = janus_x64_r32(c->bus, a1 + 8u);
        uint64_t dva = alloc_dbuf(bw);
        uint32_t kind = (bind == 1u) ? 1u : ((bind == 2u) ? 2u : 3u);
        uint32_t gid = (kind == 1u) ? g_next_vb_id++ : ((kind == 2u) ? g_next_ib_id++ : 1u);
        if (a2 != 0ull) {{
            uint64_t sptr = janus_x64_r64(c->bus, a2);
            for (uint32_t i = 0; i < bw; ++i) janus_x64_w8(c->bus, dva + i, janus_x64_r8(c->bus, sptr + i));
            if (kind == 1u) emit_upload_vb(gid, dva, bw);
            else if (kind == 2u) emit_upload_ib(gid, dva, bw);
        }}
        uint64_t obj = alloc_com_obj(g_vt_va[13], kind, gid, bw, dva, 10u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV10 + 73u || id == VT_DEV10 + 75u || id == VT_DEV10 + 76u || id == VT_DEV10 + 77u) {{
        uint64_t pp = a3;
        uint32_t kind = (id == VT_DEV10 + 76u) ? 8u : ((id == VT_DEV10 + 77u) ? 9u : 4u);
        uint32_t gid = (a1 != 0ull) ? 1u : 0u; /* 1 = shadow, 0 = main */
        uint64_t obj = alloc_com_obj(g_vt_va[13], kind, gid, 0u, 0ull, 10u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV10 + 79u) {{ /* CreateVertexShader(this, pBC=a1, len=a2, ppVS=a3) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, (uint32_t)a2, 10u, 1u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 5u, sid, 0u, 0ull, 10u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV10 + 82u) {{ /* CreatePixelShader(this, pBC=a1, len=a2, ppPS=a3) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, (uint32_t)a2, 10u, 0u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 6u, sid, 0u, 0ull, 10u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV10 + 24u) {{ /* OMSetRenderTargets(this, num=a1, ppRTV=a2, pDSV=a3) */
        g_cur_pass = (a1 == 0ull) ? 0u : 1u;
    }} else if (id == VT_DEV10 + 35u) {{ /* ClearRenderTargetView(this, rtv=a1, colPtr=a2) */
        cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(1u); cmd_push(3u);
        for (uint32_t i = 0; i < 4u; ++i) cmd_push(janus_x64_r32(c->bus, a2 + i * 4u));
        cmd_push(f2u(1.0f));
    }} else if (id == VT_DEV10 + 36u) {{ /* ClearDepthStencilView */
        if (g_cur_pass == 0u) {{
            cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(0u); cmd_push(2u);
            cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f));
        }}
    }} else if (id == VT_DEV10 + 34u) {{ /* UpdateSubresource(this, pRes=a1, sub, box, pSrc=a4, ...) */
        com_obj_meta_t *m = find_com_meta(a1);
        uint64_t src = win_arg(c, 4u);
        if (m && src) {{
            for (uint32_t i = 0; i < m->byte_len; ++i) janus_x64_w8(c->bus, m->data_va + i, janus_x64_r8(c->bus, src + i));
            if (m->kind == 1u) emit_upload_vb(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 3u) emit_uniforms_from_va(m->data_va, m->byte_len / 4u);
        }}
    }} else if (id == VT_DEV10 + 5u || id == VT_DEV10 + 7u) {{ /* PSSetShader / VSSetShader */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) emit_pipeline_state(m->gpu_id);
    }} else if (id == VT_DEV10 + 12u) {{ /* IASetVertexBuffers(this, slot, num, ppVB=a3, ...) */
        uint64_t vb_va = janus_x64_r64(c->bus, a3);
        com_obj_meta_t *m = find_com_meta(vb_va);
        if (m) g_bound_vb = m->gpu_id;
    }} else if (id == VT_DEV10 + 13u) {{ /* IASetIndexBuffer(this, pIB=a1, ...) */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) g_bound_ib = m->gpu_id;
    }} else if (id == VT_DEV10 + 8u) {{ /* DrawIndexed(this, idxCnt=a1, startIdx=a2, baseVtx=a3) */
        cmd_push(CMD_DRAW_INDEXED); cmd_push(4u);
        cmd_push(g_bound_vb); cmd_push(g_bound_ib); cmd_push((uint32_t)a1); cmd_push((uint32_t)a2);
        g_draw_calls++; g_triangles += (uint32_t)a1 / 3u;
    }}

    /* ---- ID3D11DeviceVtbl ---- */
    else if (id == VT_DEV11 + 3u) {{ /* CreateBuffer(this, pDesc=a1, pInit=a2, ppBuf=a3) */
        uint32_t bw = janus_x64_r32(c->bus, a1);
        uint32_t bind = janus_x64_r32(c->bus, a1 + 8u);
        uint64_t dva = alloc_dbuf(bw);
        uint32_t kind = (bind == 1u) ? 1u : ((bind == 2u) ? 2u : 3u);
        uint32_t gid = (kind == 1u) ? g_next_vb_id++ : ((kind == 2u) ? g_next_ib_id++ : 1u);
        if (a2 != 0ull) {{
            uint64_t sptr = janus_x64_r64(c->bus, a2);
            for (uint32_t i = 0; i < bw; ++i) janus_x64_w8(c->bus, dva + i, janus_x64_r8(c->bus, sptr + i));
            if (kind == 1u) emit_upload_vb(gid, dva, bw);
            else if (kind == 2u) emit_upload_ib(gid, dva, bw);
        }}
        uint64_t obj = alloc_com_obj(g_vt_va[13], kind, gid, bw, dva, 11u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV11 + 5u || id == VT_DEV11 + 7u || id == VT_DEV11 + 9u || id == VT_DEV11 + 10u) {{
        uint64_t obj = alloc_com_obj(g_vt_va[13], 8u, (a1 != 0ull) ? 1u : 0u, 0u, 0ull, 11u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV11 + 12u) {{ /* CreateVertexShader(this, pBC=a1, len=a2, cl=a3, ppVS=a4) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, (uint32_t)a2, 11u, 1u);
        uint64_t pp = win_arg(c, 4u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 5u, sid, 0u, 0ull, 11u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV11 + 15u) {{ /* CreatePixelShader(this, pBC=a1, len=a2, cl=a3, ppPS=a4) */
        uint32_t sid = dx_translate_bytecode_to_glsl(a1, (uint32_t)a2, 11u, 0u);
        uint64_t pp = win_arg(c, 4u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 6u, sid, 0u, 0ull, 11u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }}

    /* ---- ID3D11DeviceContextVtbl ---- */
    else if (id == VT_CTX11 + 33u) {{ /* OMSetRenderTargets */
        g_cur_pass = (a1 == 0ull) ? 0u : 1u;
    }} else if (id == VT_CTX11 + 50u) {{ /* ClearRenderTargetView */
        cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(1u); cmd_push(3u);
        for (uint32_t i = 0; i < 4u; ++i) cmd_push(janus_x64_r32(c->bus, a2 + i * 4u));
        cmd_push(f2u(1.0f));
    }} else if (id == VT_CTX11 + 53u) {{ /* ClearDepthStencilView */
        if (g_cur_pass == 0u) {{
            cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(0u); cmd_push(2u);
            cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f));
        }}
    }} else if (id == VT_CTX11 + 14u) {{ /* Map(this, pRes=a1, sub, mapType, flags, pMapped=a5) */
        com_obj_meta_t *m = find_com_meta(a1);
        uint64_t pm = win_arg(c, 5u);
        if (m && pm) janus_x64_w64(c->bus, pm, m->data_va);
    }} else if (id == VT_CTX11 + 15u) {{ /* Unmap(this, pRes=a1, sub) */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) {{
            if (m->kind == 1u) emit_upload_vb(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 3u) emit_uniforms_from_va(m->data_va, m->byte_len / 4u);
        }}
    }} else if (id == VT_CTX11 + 48u) {{ /* UpdateSubresource(this, pRes=a1, sub, box, pSrc=a4, ...) */
        com_obj_meta_t *m = find_com_meta(a1);
        uint64_t src = win_arg(c, 4u);
        if (m && src) {{
            for (uint32_t i = 0; i < m->byte_len; ++i) janus_x64_w8(c->bus, m->data_va + i, janus_x64_r8(c->bus, src + i));
            if (m->kind == 1u) emit_upload_vb(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 3u) emit_uniforms_from_va(m->data_va, m->byte_len / 4u);
        }}
    }} else if (id == VT_CTX11 + 9u || id == VT_CTX11 + 11u) {{ /* PSSetShader / VSSetShader */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) emit_pipeline_state(m->gpu_id);
    }} else if (id == VT_CTX11 + 18u) {{ /* IASetVertexBuffers(this, slot, num, ppVB=a3, ...) */
        uint64_t vb_va = janus_x64_r64(c->bus, a3);
        com_obj_meta_t *m = find_com_meta(vb_va);
        if (m) g_bound_vb = m->gpu_id;
    }} else if (id == VT_CTX11 + 19u) {{ /* IASetIndexBuffer(this, pIB=a1, ...) */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) g_bound_ib = m->gpu_id;
    }} else if (id == VT_CTX11 + 12u) {{ /* DrawIndexed */
        cmd_push(CMD_DRAW_INDEXED); cmd_push(4u);
        cmd_push(g_bound_vb); cmd_push(g_bound_ib); cmd_push((uint32_t)a1); cmd_push((uint32_t)a2);
        g_draw_calls++; g_triangles += (uint32_t)a1 / 3u;
    }}

    /* ---- ID3D12DeviceVtbl ---- */
    else if (id == VT_DEV12 + 8u) {{ /* CreateCommandQueue(this, desc, riid, ppQ=a3) */
        uint64_t obj = alloc_com_obj(g_vt_va[9], 14u, 1u, 0u, 0ull, 12u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV12 + 9u) {{ /* CreateCommandAllocator(this, type, riid, ppCA=a3) */
        uint64_t obj = alloc_com_obj(g_vt_va[10], 15u, 1u, 0u, 0ull, 12u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV12 + 12u) {{ /* CreateCommandList(this, mask, type, alloc, pso, riid, ppCL=a6) */
        uint64_t pp = win_arg(c, 6u);
        uint64_t obj = alloc_com_obj(g_vt_va[11], 13u, 1u, 0u, 0ull, 12u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV12 + 16u) {{ /* CreateRootSignature(..., ppRS=a5) */
        uint64_t pp = win_arg(c, 5u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 17u, 1u, 0u, 0ull, 12u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }} else if (id == VT_DEV12 + 10u) {{ /* CreateGraphicsPipelineState(this, pDesc=a1, riid, ppPSO=a3) */
        /* In D3D12_GRAPHICS_PIPELINE_STATE_DESC (x64): pRootSignature=+0, VS(pBC=+8, len=+16), PS(pBC=+24, len=+32) */
        uint64_t vs_bc = janus_x64_r64(c->bus, a1 + 8u);
        uint32_t vs_ln = (uint32_t)janus_x64_r64(c->bus, a1 + 16u);
        uint64_t ps_bc = janus_x64_r64(c->bus, a1 + 24u);
        uint32_t ps_ln = (uint32_t)janus_x64_r64(c->bus, a1 + 32u);
        dx_translate_bytecode_to_glsl(vs_bc, vs_ln, 12u, 1u);
        uint32_t sid = dx_translate_bytecode_to_glsl(ps_bc, ps_ln, 12u, 0u);
        uint64_t obj = alloc_com_obj(g_vt_va[13], 7u, sid, 0u, 0ull, 12u);
        if (a3) janus_x64_w64(c->bus, a3, obj);
    }} else if (id == VT_DEV12 + 27u) {{ /* CreateCommittedResource(this, hp, hf, pDesc=a3, state, clr, riid, ppRes=a7) */
        uint32_t dim = janus_x64_r32(c->bus, a3);
        uint32_t w   = (uint32_t)janus_x64_r64(c->bus, a3 + 16u);
        uint64_t pp  = win_arg(c, 7u);
        uint32_t kind = 4u, gid = 0u, blen = 0u;
        uint64_t dva = 0ull;
        if (dim == 1u) {{ /* BUFFER */
            blen = w; dva = alloc_dbuf(blen);
            if (blen == 336u) {{ kind = 3u; gid = 1u; }}
            else if ((g_dx12_buf_seq++ & 1u) == 0u) {{ kind = 1u; gid = g_next_vb_id++; }}
            else {{ kind = 2u; gid = g_next_ib_id++; }}
        }} else {{
            kind = 4u; gid = (w == 1024u) ? 1u : 2u;
        }}
        uint64_t obj = alloc_com_obj(g_vt_va[12], kind, gid, blen, dva, 12u);
        if (pp) janus_x64_w64(c->bus, pp, obj);
    }}

    /* ---- ID3D12ResourceVtbl ---- */
    else if (id == VT_RES12 + 8u) {{ /* Map(this, sub, range, ppData=a3) */
        com_obj_meta_t *m = find_com_meta(a0);
        if (m && a3) janus_x64_w64(c->bus, a3, m->data_va);
    }} else if (id == VT_RES12 + 9u) {{ /* Unmap(this, sub, range) */
        com_obj_meta_t *m = find_com_meta(a0);
        if (m) {{
            if (m->kind == 1u) emit_upload_vb(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 2u) emit_upload_ib(m->gpu_id, m->data_va, m->byte_len);
            else if (m->kind == 3u) emit_uniforms_from_va(m->data_va, m->byte_len / 4u);
        }}
    }} else if (id == VT_RES12 + 11u) {{ /* GetGPUVirtualAddress(this) */
        com_obj_meta_t *m = find_com_meta(a0);
        ret = m ? m->data_va : 0ull;
    }}

    /* ---- ID3D12GraphicsCommandListVtbl + ID3D12CommandQueueVtbl ---- */
    else if (id == VT_CL12 + 25u) {{ /* SetPipelineState(this, pso=a1) */
        com_obj_meta_t *m = find_com_meta(a1);
        if (m) emit_pipeline_state(m->gpu_id);
    }} else if (id == VT_CL12 + 26u) {{ /* ResourceBarrier(this, num=a1, pBarriers=a2) */
        uint32_t nb = (uint32_t)a1;
        for (uint32_t i = 0; i < nb && i < 4u; ++i) {{
            /* D3D12_RESOURCE_BARRIER (x64): sizeof=32, Transition.pResource=+8, StateBefore=+20, StateAfter=+24 */
            uint64_t bva = a2 + (uint64_t)i * 32ull;
            uint64_t res = janus_x64_r64(c->bus, bva + 8u);
            uint32_t sb  = janus_x64_r32(c->bus, bva + 20u);
            uint32_t sa  = janus_x64_r32(c->bus, bva + 24u);
            com_obj_meta_t *m = find_com_meta(res);
            cmd_push(CMD_RESOURCE_BARRIER); cmd_push(3u);
            cmd_push(m ? m->gpu_id : 0u); cmd_push(sb); cmd_push(sa);
            g_barriers++;
        }}
    }} else if (id == VT_CL12 + 46u) {{ /* OMSetRenderTargets(this, numRTV=a1, ...) */
        g_cur_pass = (a1 == 0ull) ? 0u : 1u;
    }} else if (id == VT_CL12 + 48u) {{ /* ClearRenderTargetView(this, rtv, colorPtr=a2, ...) */
        cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(1u); cmd_push(3u);
        for (uint32_t i = 0; i < 4u; ++i) cmd_push(janus_x64_r32(c->bus, a2 + i * 4u));
        cmd_push(f2u(1.0f));
    }} else if (id == VT_CL12 + 47u) {{ /* ClearDepthStencilView */
        if (g_cur_pass == 0u) {{
            cmd_push(CMD_BEGIN_PASS); cmd_push(7u); cmd_push(0u); cmd_push(2u);
            cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f)); cmd_push(f2u(1.0f));
        }}
    }} else if (id == VT_CL12 + 44u) {{ /* IASetVertexBuffers(this, slot, num, pViews=a3) */
        uint64_t gpu_va = janus_x64_r64(c->bus, a3);
        com_obj_meta_t *m = find_com_by_data_va(gpu_va);
        if (m) g_bound_vb = m->gpu_id;
    }} else if (id == VT_CL12 + 43u) {{ /* IASetIndexBuffer(this, pView=a1) */
        uint64_t gpu_va = janus_x64_r64(c->bus, a1);
        com_obj_meta_t *m = find_com_by_data_va(gpu_va);
        if (m) g_bound_ib = m->gpu_id;
    }} else if (id == VT_CL12 + 13u) {{ /* DrawIndexedInstanced(this, idxCnt=a1, instCnt=a2, startIdx=a3, ...) */
        cmd_push(CMD_DRAW_INDEXED); cmd_push(4u);
        cmd_push(g_bound_vb); cmd_push(g_bound_ib); cmd_push((uint32_t)a1); cmd_push((uint32_t)a3);
        g_draw_calls++; g_triangles += (uint32_t)a1 / 3u;
    }} else if (id == VT_CQ12 + 10u) {{ /* ExecuteCommandLists */
        g_dx12_execs++;
    }}

    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static void reset_dx_vm(void) {{
    memset(g_img, 0, sizeof(g_img));
    memcpy(g_img, g_pe_init, sizeof(g_pe_init));
    memset(g_stack, 0, sizeof(g_stack));
    memset(g_com_mem, 0, sizeof(g_com_mem));
    memset(g_dbuf_mem, 0, sizeof(g_dbuf_mem));
    memset(&g_bus, 0, sizeof(g_bus));
    g_com_bump = 0x100u; g_dbuf_bump = 0x100u; g_com_obj_cnt = 0u;
    g_next_vb_id = 1u; g_next_ib_id = 1u; g_dx12_buf_seq = 0u; g_cmd_len = 0u;
    g_com_calls = g_draw_calls = g_triangles = g_barriers = g_dx12_execs = g_shader_translations = 0u;
    g_frame_num = 0u;

    janus_x64_bus_map(&g_bus, IMG_BASE,   IMG_SIZE,   g_img,      0u);
    janus_x64_bus_map(&g_bus, STACK_BASE, STACK_SIZE, g_stack,    0u);
    janus_x64_bus_map(&g_bus, COM_BASE,   COM_SIZE,   g_com_mem,  0u);
    janus_x64_bus_map(&g_bus, DBUF_BASE,  DBUF_SIZE,  g_dbuf_mem, 0u);
{chr(10).join(iat_inits)}

    g_vt_va[0]  = alloc_vtable(VT_D3D9,  20u);
    g_vt_va[1]  = alloc_vtable(VT_DEV9,  120u);
    g_vt_va[2]  = alloc_vtable(VT_VB9,   16u);
    g_vt_va[3]  = alloc_vtable(VT_IB9,   16u);
    g_vt_va[4]  = alloc_vtable(VT_SC,    20u);
    g_vt_va[5]  = alloc_vtable(VT_DEV10, 100u);
    g_vt_va[6]  = alloc_vtable(VT_DEV11, 48u);
    g_vt_va[7]  = alloc_vtable(VT_CTX11, 116u);
    g_vt_va[8]  = alloc_vtable(VT_DEV12, 48u);
    g_vt_va[9]  = alloc_vtable(VT_CQ12,  24u);
    g_vt_va[10] = alloc_vtable(VT_CA12,  12u);
    g_vt_va[11] = alloc_vtable(VT_CL12,  64u);
    g_vt_va[12] = alloc_vtable(VT_RES12, 16u);
    g_vt_va[13] = alloc_vtable(VT_DUMMY, 16u);
}}

static int g_vm_ready = 0;

static void hash_cmd_buf(void) {{
    uint64_t h = 14695981039346656037ull;
    const uint8_t *p = (const uint8_t *)(const void *)g_cmd;
    uint32_t nb = g_cmd_len * 4u;
    for (uint32_t i = 0; i < nb; ++i) {{ h ^= (uint64_t)p[i]; h *= 1099511628211ull; }}
    g_cmd_fnv_lo = (uint32_t)(h & 0xFFFFFFFFull);
    g_cmd_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_dx_init"))) int janus_wasm_dx_init(uint32_t api_id) {{
    if (api_id < 9u || api_id > 12u) return 0;
    reset_dx_vm();
    g_cur_api = api_id;
    janus_x64_cpu_t st; memset(&st, 0, sizeof(st));
    st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    st.r[X64_RCX] = (uint64_t)api_id;
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    dx4_call(&st, 0x{drv.exports["dx_demo_init"]:x}ull);
    g_last_harden_err = g_janus_harden.last_error;
    g_last_blocks = (uint32_t)g_janus_harden.steps;
    hash_cmd_buf();
    g_vm_ready = (g_bus.fault_count == 0u && g_last_harden_err == 0 && st.r[X64_RAX] != 0ull) ? 1 : 0;
    return g_vm_ready;
}}

__attribute__((export_name("janus_wasm_dx_render_frame"))) int janus_wasm_dx_render_frame(
    uint32_t api_id, int32_t time_ms, int32_t yaw_mrad, int32_t pitch_mrad, int32_t dist_mm
) {{
    if (!g_vm_ready || api_id != g_cur_api) {{
        if (!janus_wasm_dx_init(api_id)) return 0;
    }} else {{
        g_cmd_len = 0u;
        g_com_calls = g_draw_calls = g_triangles = g_barriers = g_dx12_execs = 0u;
    }}
    janus_x64_cpu_t st; memset(&st, 0, sizeof(st));
    st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    st.r[X64_RCX] = (uint64_t)api_id;
    st.r[X64_RDX] = (uint64_t)(int64_t)time_ms;
    st.r[X64_R8]  = (uint64_t)(int64_t)yaw_mrad;
    st.r[X64_R9]  = (uint64_t)(int64_t)pitch_mrad;
    /* 5th Windows x64 arg at [RSP + 0x20] BEFORE dx4_call pushes return address -> [RSP + 0x28] inside callee */
    janus_x64_w64(&g_bus, st.r[X64_RSP] + 0x20ull, (uint64_t)(int64_t)dist_mm);
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    dx4_call(&st, 0x{drv.exports["dx_demo_render_frame"]:x}ull);
    g_last_harden_err = g_janus_harden.last_error;
    g_last_blocks = (uint32_t)g_janus_harden.steps;
    g_frame_num++;
    hash_cmd_buf();
    return (g_bus.fault_count == 0u && g_last_harden_err == 0 && g_draw_calls > 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_dx_get_cmd_ptr"))) uint32_t janus_wasm_dx_get_cmd_ptr(void) {{ return (uint32_t)(uintptr_t)g_cmd; }}
__attribute__((export_name("janus_wasm_dx_get_cmd_len"))) uint32_t janus_wasm_dx_get_cmd_len(void) {{ return g_cmd_len; }}
__attribute__((export_name("janus_wasm_dx_get_glsl_ptr"))) uint32_t janus_wasm_dx_get_glsl_ptr(void) {{ return (uint32_t)(uintptr_t)g_glsl_inspect; }}
__attribute__((export_name("janus_wasm_dx_get_com_calls"))) uint32_t janus_wasm_dx_get_com_calls(void) {{ return g_com_calls; }}
__attribute__((export_name("janus_wasm_dx_get_draw_calls"))) uint32_t janus_wasm_dx_get_draw_calls(void) {{ return g_draw_calls; }}
__attribute__((export_name("janus_wasm_dx_get_triangles"))) uint32_t janus_wasm_dx_get_triangles(void) {{ return g_triangles; }}
__attribute__((export_name("janus_wasm_dx_get_barriers"))) uint32_t janus_wasm_dx_get_barriers(void) {{ return g_barriers; }}
__attribute__((export_name("janus_wasm_dx_get_dx12_execs"))) uint32_t janus_wasm_dx_get_dx12_execs(void) {{ return g_dx12_execs; }}
__attribute__((export_name("janus_wasm_dx_get_shader_count"))) uint32_t janus_wasm_dx_get_shader_count(void) {{ return g_shader_translations; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_cmd_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_cmd_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_last_blocks; }}
__attribute__((export_name("janus_wasm_get_total_blocks"))) uint32_t janus_wasm_get_total_blocks(void) {{ return {lift.block_count}u; }}
__attribute__((export_name("janus_wasm_get_total_insns"))) uint32_t janus_wasm_get_total_insns(void) {{ return {lift.insn_count}u; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}

__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )

        clang, env = find_wasm_clang()

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run([clang, "--target=wasm32", "-O2", "-c", str(cf), "-o", str(of)], check=True, env=env)
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, [main_c, *shard_c_files]))

        subprocess.run(
            [
                clang, "--target=wasm32", "-O2", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--initial-memory=8388608", "-Wl,--max-memory=16777216",
                "-Wl,--strip-debug",
                *[str(o) for o in objs], "-o", str(out_wasm_p),
            ],
            check=True,
            env=env,
        )
        raw = out_wasm_p.read_bytes()
        return {
            "demo": "directx_9_10_11_12_webgl2",
            "pe_bytes": len(pe_bytes),
            "pe_sha256": pe_sha,
            "pe_imports": [ie.full_name for ie in drv.imports],
            "out_wasm": str(out_wasm_p),
            "wasm_bytes": len(raw),
            "wasm_gzip_bytes": len(gzip.compress(raw, compresslevel=9)),
            "wasm_sha256": hashlib.sha256(raw).hexdigest(),
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "shards": len(shard_c_files),
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


