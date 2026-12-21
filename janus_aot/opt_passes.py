"""JANUS-AOT Sprint 85: Pre-Emission IR Optimization Passes and Outlined --harden Helpers.

Implements Passes (a)-(d) for slashing lifted C and zero-import WebAssembly code bloat
without weakening any `--harden` safety invariant (traps -11 through -15):

  Pass (a) `pass_dead_flag_elimination`:
      Intra-block and inter-block backward liveness over guest condition flags
      for flag-bearing ISAs (skipping flagless ISAs such as RISC-V, MIPS, Alpha).
  Pass (b) `pass_hot_register_ssa_promotion`:
      Promotes the top `max_locals` (default 12) hot guest GPRs per function into
      C SSA locals with dirty-only spills before guest calls/traps/helpers/ret and
      live-only reloads after calls.
  Pass (c) `emit_outlined_harden_helpers_c`:
      Emits compact `noinline` checked memory accessors (`j_r8`..`j_r64`, `j_w8`..`j_w64`),
      checked divide/CFI/fuel/syscall helpers, and a single `cold, noinline` trap helper
      `j_trap(s, code, pc, addr)` covering all 10 `--harden` fault classes (`-11..-15`).
  Pass (d) `partition_cfg_functions`:
      Partitions recovered basic blocks along verified function boundaries (`.symtab`,
      `.dynsym`, `.eh_frame`, `.pdata`, `LC_FUNCTION_STARTS`, direct calls), capping
      fallback shards at 256 blocks so `wasm-ld --icf=all` and Binaryen
      `--merge-similar-functions` fold duplicate stubs.

License: Apache-2.0
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Standard condition-flag bitmask (x86 / ARM / m68k / PPC / SPARC / 6502 / Z80 / Pi32v2)
FLAG_CF = 0x01
FLAG_PF = 0x02
FLAG_AF = 0x04
FLAG_ZF = 0x08
FLAG_SF = 0x10
FLAG_OF = 0x20
FLAG_MASK_ALL = FLAG_CF | FLAG_PF | FLAG_AF | FLAG_ZF | FLAG_SF | FLAG_OF

# Deterministic --harden trap codes (all 10 fault classes map to -11..-15)
TRAP_MEM_BOUNDS = -11      # Null-page (<4096), spatial OOB, wraparound, W^X RO write, stack guard
TRAP_DIV_OVERFLOW = -12    # Division by zero or signed INT_MIN / -1
TRAP_CFI_VIOLATION = -13   # Indirect branch/call to unverified VA
TRAP_FUEL_EXHAUSTED = -14  # Loop / hardware rep / step budget exceeded
TRAP_PRIV_OR_ILLEGAL = -15 # Privileged syscall, blocked MMIO port, or illegal opcode

FLAGLESS_ISAS: frozenset[str] = frozenset({
    "riscv64",
    "mips_le",
    "mips_be",
    "alpha_le",
    "ia64",
})


@dataclass(frozen=True)
class IsaFlagSemantics:
    """Per-ISA condition-flag liveness semantics."""

    isa: str
    is_flagless: bool = False
    callee_preserved_flags: int = 0

    def abi_live_on_exit(self, term_kind: str) -> int:
        if self.is_flagless:
            return 0
        if term_kind in ("ret", "call", "tail_call"):
            return self.callee_preserved_flags
        # Indirect/unknown transfer conservatively preserves all flags
        return FLAG_MASK_ALL

    def flag_use_def(self, insn: "IrInsn") -> Tuple[int, int]:
        if self.is_flagless:
            return 0, 0
        return insn.flags_used, insn.flags_def


def get_isa_flag_semantics(isa: str) -> IsaFlagSemantics:
    key = isa.lower().strip()
    return IsaFlagSemantics(
        isa=key,
        is_flagless=(key in FLAGLESS_ISAS),
        callee_preserved_flags=0,
    )


@dataclass
class IrInsn:
    """Lifted pre-emission IR instruction node."""

    va: int
    op: str
    reads: Tuple[str, ...] = ()
    writes: Tuple[str, ...] = ()
    flags_used: int = 0
    flags_def: int = 0
    c_body: str = ""
    flag_c_stmts: Dict[int, str] = field(default_factory=dict)
    is_call_or_helper: bool = False
    is_trap_or_ret: bool = False
    emit_flags: int = 0


@dataclass
class IrBlock:
    """Basic block within a recovered `FunctionCFG`."""

    va: int
    insns: List[IrInsn] = field(default_factory=list)
    succs: Tuple[int, ...] = ()
    term_kind: str = "branch"  # branch | fallthrough | call | ret | tail_call | indirect

    @property
    def ends_with_indirect_or_call_or_ret(self) -> bool:
        return self.term_kind in ("indirect", "call", "ret", "tail_call")


@dataclass
class FunctionCFG:
    """Function-scoped CFG processed by pre-emission optimization passes."""

    entry_va: int
    name: str
    isa: str
    blocks: List[IrBlock]
    promoted_regs: List[str] = field(default_factory=list)
    live_in_flags: Dict[int, int] = field(default_factory=dict)
    live_out_flags: Dict[int, int] = field(default_factory=dict)
    live_in_regs: Dict[int, Set[str]] = field(default_factory=dict)
    live_out_regs: Dict[int, Set[str]] = field(default_factory=dict)

    @property
    def rpo_blocks(self) -> List[IrBlock]:
        """Compute deterministic Reverse Post-Order over reachable blocks."""
        by_va = {bb.va: bb for bb in self.blocks}
        visited: Set[int] = set()
        post: List[IrBlock] = []

        def dfs(va: int) -> None:
            if va in visited or va not in by_va:
                return
            visited.add(va)
            bb = by_va[va]
            for s in bb.succs:
                dfs(s)
            post.append(bb)

        dfs(self.entry_va)
        for bb in self.blocks:
            if bb.va not in visited:
                dfs(bb.va)
        post.reverse()
        return post

    def count_gpr_accesses(self) -> Counter:
        counts: Counter = Counter()
        for bb in self.blocks:
            for insn in bb.insns:
                for r in insn.reads:
                    counts[r] += 1
                for w in insn.writes:
                    counts[w] += 1
        return counts


# ---------------------------------------------------------------------------
# Pass (a): Intra-block and Inter-block Backward Dead-Flag Elimination
# ---------------------------------------------------------------------------
def pass_dead_flag_elimination(
    fn_cfg: FunctionCFG,
    isa_flag_semantics: Optional[IsaFlagSemantics] = None,
) -> Dict[str, int]:
    """Run iterative backward liveness over guest condition flags.

    Sets `insn.emit_flags = defs & live` on every instruction and returns summary
    counts (`total_flag_defs`, `eliminated_flag_defs`, `retained_flag_defs`).
    """
    sem = isa_flag_semantics or get_isa_flag_semantics(fn_cfg.isa)
    if sem.is_flagless:
        for bb in fn_cfg.blocks:
            fn_cfg.live_in_flags[bb.va] = 0
            fn_cfg.live_out_flags[bb.va] = 0
            for insn in bb.insns:
                insn.emit_flags = 0
        return {"total_flag_defs": 0, "eliminated_flag_defs": 0, "retained_flag_defs": 0}

    live_in: Dict[int, int] = {bb.va: 0 for bb in fn_cfg.blocks}
    live_out: Dict[int, int] = {bb.va: 0 for bb in fn_cfg.blocks}
    rpo = fn_cfg.rpo_blocks

    changed = True
    while changed:
        changed = False
        for bb in reversed(rpo):
            if bb.ends_with_indirect_or_call_or_ret:
                out_mask = sem.abi_live_on_exit(bb.term_kind)
                for succ_va in bb.succs:
                    out_mask |= live_in.get(succ_va, 0)
            else:
                out_mask = 0
                for succ_va in bb.succs:
                    out_mask |= live_in.get(succ_va, FLAG_MASK_ALL)
            live = out_mask
            for insn in reversed(bb.insns):
                uses, defs = sem.flag_use_def(insn)
                insn.emit_flags = defs & live
                live = (live & ~defs) | uses
            if out_mask != live_out[bb.va] or live != live_in[bb.va]:
                live_out[bb.va] = out_mask
                live_in[bb.va] = live
                changed = True

    fn_cfg.live_in_flags = live_in
    fn_cfg.live_out_flags = live_out

    total_defs = 0
    eliminated = 0
    retained = 0
    for bb in fn_cfg.blocks:
        for insn in bb.insns:
            if insn.flags_def:
                total_defs += 1
                if insn.emit_flags == 0:
                    eliminated += 1
                else:
                    retained += 1
    return {
        "total_flag_defs": total_defs,
        "eliminated_flag_defs": eliminated,
        "retained_flag_defs": retained,
    }


# ---------------------------------------------------------------------------
# Pass (b): Hot-Register SSA Local Promotion (with Dirty Spill / Live Reload)
# ---------------------------------------------------------------------------
def _compute_reg_liveness(fn_cfg: FunctionCFG) -> None:
    rpo = fn_cfg.rpo_blocks
    live_in: Dict[int, Set[str]] = {bb.va: set() for bb in fn_cfg.blocks}
    live_out: Dict[int, Set[str]] = {bb.va: set() for bb in fn_cfg.blocks}
    changed = True
    while changed:
        changed = False
        for bb in reversed(rpo):
            out_s: Set[str] = set()
            for s in bb.succs:
                out_s |= live_in.get(s, set())
            cur = set(out_s)
            for insn in reversed(bb.insns):
                cur -= set(insn.writes)
                cur |= set(insn.reads)
            if out_s != live_out[bb.va] or cur != live_in[bb.va]:
                live_out[bb.va] = out_s
                live_in[bb.va] = cur
                changed = True
    fn_cfg.live_in_regs = live_in
    fn_cfg.live_out_regs = live_out


def pass_hot_register_ssa_promotion(
    fn_cfg: FunctionCFG,
    max_locals: int = 12,
) -> Dict[str, object]:
    """Promote up to `max_locals` hot GPRs (access count >= 2) to C SSA locals."""
    counts = fn_cfg.count_gpr_accesses()
    promoted = [r for r, c in counts.most_common(max_locals) if c >= 2]
    fn_cfg.promoted_regs = promoted
    _compute_reg_liveness(fn_cfg)
    return {
        "promoted_regs": list(promoted),
        "promoted_count": len(promoted),
        "total_gpr_accesses": sum(counts.values()),
        "promoted_gpr_accesses": sum(counts[r] for r in promoted),
    }


def emit_optimized_function_c(
    fn_cfg: FunctionCFG,
    state_type: str = "janus_harden_cpu_t",
) -> str:
    """Emit compact C99 for a `FunctionCFG` applying Passes (a) and (b).

    Replaces `s-><reg>` references for promoted registers with SSA locals `_r_<reg>`,
    spilling only dirty locals before calls/helpers/traps/return and reloading only
    promoted locals live after a call.
    """
    promoted = list(fn_cfg.promoted_regs)
    promoted_set = set(promoted)
    lines: List[str] = [f"static int {fn_cfg.name}({state_type} *s) {{"]
    for reg in promoted:
        lines.append(f"    uint64_t _r_{reg} = s->{reg};")
    lines.append(f"    goto bb_{fn_cfg.entry_va:08x};")

    for bb in fn_cfg.rpo_blocks:
        lines.append(f"bb_{bb.va:08x}:")
        dirty: Set[str] = set()
        # Precompute suffix live-reg sets per instruction index for post-call reload pruning
        n = len(bb.insns)
        live_after: List[Set[str]] = [set() for _ in range(n)]
        cur_live = set(fn_cfg.live_out_regs.get(bb.va, set()))
        for idx in range(n - 1, -1, -1):
            live_after[idx] = set(cur_live)
            ins = bb.insns[idx]
            cur_live -= set(ins.writes)
            cur_live |= set(ins.reads)

        for idx, insn in enumerate(bb.insns):
            if insn.is_call_or_helper or insn.is_trap_or_ret:
                for reg in sorted(dirty):
                    lines.append(f"    s->{reg} = _r_{reg};")
                dirty.clear()

            stmt = insn.c_body
            if stmt:
                for reg in promoted:
                    stmt = stmt.replace(f"s->{reg}", f"_r_{reg}")
                lines.append(f"    {stmt}")

            for bit, flag_stmt in sorted(insn.flag_c_stmts.items()):
                if insn.emit_flags & bit:
                    f_rendered = flag_stmt
                    for reg in promoted:
                        f_rendered = f_rendered.replace(f"s->{reg}", f"_r_{reg}")
                    lines.append(f"    {f_rendered}")

            for w in insn.writes:
                if w in promoted_set:
                    dirty.add(w)

            if insn.is_call_or_helper:
                for reg in sorted(promoted_set & live_after[idx]):
                    lines.append(f"    _r_{reg} = s->{reg};")

        if bb.term_kind in ("ret", "tail_call", "indirect"):
            for reg in sorted(dirty):
                lines.append(f"    s->{reg} = _r_{reg};")
            dirty.clear()
            if bb.term_kind == "ret":
                lines.append("    return s->trap_code;")

    lines.append("    return s->trap_code;")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Pass (c): Outlined Cold --harden Helpers (Zero Trap Elision, 10 Fault Classes)
# ---------------------------------------------------------------------------
def emit_outlined_harden_helpers_c(
    size_opt: bool = True,
    null_guard_bytes: int = 4096,
) -> str:
    """Emit portable C11 `--harden` helpers covering all 10 fault classes (-11..-15).

    Under `size_opt=True` (WASM `-Oz` builds), guest memory accessors (`j_r8`..`j_w64`)
    are marked `noinline` and the unified trap handler `j_trap` is marked `cold, noinline`,
    collapsing per-access guard branches to a single compact call while preserving
    exact trap codes, fault VAs, and zero host-memory side effects on trap.
    """
    mem_attr = "__attribute__((noinline))" if size_opt else "inline"
    return f"""/* JANUS_OUTLINED_HARDEN_V1 (size_opt={int(size_opt)}, guard={null_guard_bytes}) */
#ifndef JANUS_OUTLINED_HARDEN_DEFINED
#define JANUS_OUTLINED_HARDEN_DEFINED 1
#include <stdint.h>
#include <stddef.h>

#define JANUS_TRAP_MEM_BOUNDS      ({TRAP_MEM_BOUNDS})
#define JANUS_TRAP_DIV_OVERFLOW    ({TRAP_DIV_OVERFLOW})
#define JANUS_TRAP_CFI_VIOLATION   ({TRAP_CFI_VIOLATION})
#define JANUS_TRAP_FUEL_EXHAUSTED  ({TRAP_FUEL_EXHAUSTED})
#define JANUS_TRAP_PRIV_OR_ILLEGAL ({TRAP_PRIV_OR_ILLEGAL})

#define JANUS_NULL_GUARD_BYTES     ({null_guard_bytes}ULL)
#define JANUS_PERM_NONE 0u
#define JANUS_PERM_R    1u
#define JANUS_PERM_RW   3u

typedef struct {{
    uint64_t r[32];
    uint64_t pc;
    uint64_t sp;
    uint64_t sp_limit;
    uint64_t stack_canary;
    uint64_t expected_canary;
    uint64_t flags;
    uint8_t *mem;
    uint64_t mem_len;
    const uint8_t *page_perms; /* 1 byte per 4 KB page: NONE/R/RW (strict W^X, no X) */
    uint64_t page_count;
    uint64_t fuel;
    uint64_t fuel_max;
    int32_t  trap_code;
    uint64_t fault_pc;
    uint64_t fault_addr;
    const uint64_t *cfi_sorted_vas;
    uint32_t cfi_count;
    const uint32_t *mmio_allow_ports;
    uint32_t mmio_allow_count;
}} janus_harden_cpu_t;

static __attribute__((cold, noinline)) int j_trap(
    janus_harden_cpu_t *s, int code, uint64_t pc, uint64_t addr
) {{
    if (s->trap_code == 0) {{
        s->trap_code = code;
        s->fault_pc = pc;
        s->fault_addr = addr;
    }}
    return s->trap_code;
}}

static {mem_attr} int j_check_mem(
    janus_harden_cpu_t *s, uint64_t addr, uint64_t width, int is_write, uint64_t pc
) {{
    if (s->trap_code != 0) return 0;
    if (addr < JANUS_NULL_GUARD_BYTES) {{
        j_trap(s, JANUS_TRAP_MEM_BOUNDS, pc, addr);
        return 0;
    }}
    uint64_t end = addr + width;
    if (end < addr || end > s->mem_len) {{
        j_trap(s, JANUS_TRAP_MEM_BOUNDS, pc, addr);
        return 0;
    }}
    if (s->page_perms != NULL) {{
        uint64_t p0 = addr >> 12;
        uint64_t p1 = (end - 1ULL) >> 12;
        uint8_t req = is_write ? JANUS_PERM_RW : JANUS_PERM_R;
        if (p1 >= s->page_count) {{
            j_trap(s, JANUS_TRAP_MEM_BOUNDS, pc, addr);
            return 0;
        }}
        for (uint64_t p = p0; p <= p1; ++p) {{
            if ((s->page_perms[p] & req) != req) {{
                j_trap(s, JANUS_TRAP_MEM_BOUNDS, pc, addr);
                return 0;
            }}
        }}
    }}
    return 1;
}}

static {mem_attr} uint8_t j_r8(janus_harden_cpu_t *s, uint64_t addr, uint64_t pc) {{
    if (!j_check_mem(s, addr, 1ULL, 0, pc)) return 0u;
    return s->mem[addr];
}}

static {mem_attr} uint16_t j_r16(janus_harden_cpu_t *s, uint64_t addr, uint64_t pc) {{
    if (!j_check_mem(s, addr, 2ULL, 0, pc)) return 0u;
    uint16_t v = 0u;
    __builtin_memcpy(&v, s->mem + addr, 2u);
    return v;
}}

static {mem_attr} uint32_t j_r32(janus_harden_cpu_t *s, uint64_t addr, uint64_t pc) {{
    if (!j_check_mem(s, addr, 4ULL, 0, pc)) return 0u;
    uint32_t v = 0u;
    __builtin_memcpy(&v, s->mem + addr, 4u);
    return v;
}}

static {mem_attr} uint64_t j_r64(janus_harden_cpu_t *s, uint64_t addr, uint64_t pc) {{
    if (!j_check_mem(s, addr, 8ULL, 0, pc)) return 0u;
    uint64_t v = 0ULL;
    __builtin_memcpy(&v, s->mem + addr, 8u);
    return v;
}}

static {mem_attr} void j_w8(janus_harden_cpu_t *s, uint64_t addr, uint8_t v, uint64_t pc) {{
    if (!j_check_mem(s, addr, 1ULL, 1, pc)) return;
    s->mem[addr] = v;
}}

static {mem_attr} void j_w16(janus_harden_cpu_t *s, uint64_t addr, uint16_t v, uint64_t pc) {{
    if (!j_check_mem(s, addr, 2ULL, 1, pc)) return;
    __builtin_memcpy(s->mem + addr, &v, 2u);
}}

static {mem_attr} void j_w32(janus_harden_cpu_t *s, uint64_t addr, uint32_t v, uint64_t pc) {{
    if (!j_check_mem(s, addr, 4ULL, 1, pc)) return;
    __builtin_memcpy(s->mem + addr, &v, 4u);
}}

static {mem_attr} void j_w64(janus_harden_cpu_t *s, uint64_t addr, uint64_t v, uint64_t pc) {{
    if (!j_check_mem(s, addr, 8ULL, 1, pc)) return;
    __builtin_memcpy(s->mem + addr, &v, 8u);
}}

static {mem_attr} int j_check_stack(janus_harden_cpu_t *s, uint64_t pc) {{
    if (s->trap_code != 0) return 0;
    if (s->stack_canary != s->expected_canary || (s->sp_limit != 0ULL && s->sp < s->sp_limit)) {{
        j_trap(s, JANUS_TRAP_MEM_BOUNDS, pc, s->sp);
        return 0;
    }}
    return 1;
}}

static {mem_attr} int64_t j_sdiv64(janus_harden_cpu_t *s, int64_t num, int64_t den, uint64_t pc) {{
    if (s->trap_code != 0) return 0;
    if (den == 0 || (num == (-9223372036854775807LL - 1LL) && den == -1LL)) {{
        j_trap(s, JANUS_TRAP_DIV_OVERFLOW, pc, (uint64_t)den);
        return 0;
    }}
    return num / den;
}}

static {mem_attr} uint64_t j_udiv64(janus_harden_cpu_t *s, uint64_t num, uint64_t den, uint64_t pc) {{
    if (s->trap_code != 0) return 0ULL;
    if (den == 0ULL) {{
        j_trap(s, JANUS_TRAP_DIV_OVERFLOW, pc, 0ULL);
        return 0ULL;
    }}
    return num / den;
}}

static {mem_attr} int j_check_cfi(janus_harden_cpu_t *s, uint64_t target_va, uint64_t pc) {{
    if (s->trap_code != 0) return 0;
    uint32_t lo = 0u, hi = s->cfi_count;
    while (lo < hi) {{
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint64_t v = s->cfi_sorted_vas[mid];
        if (v == target_va) return 1;
        if (v < target_va) lo = mid + 1u;
        else hi = mid;
    }}
    j_trap(s, JANUS_TRAP_CFI_VIOLATION, pc, target_va);
    return 0;
}}

static {mem_attr} int j_step_fuel(janus_harden_cpu_t *s, uint64_t cost, uint64_t pc) {{
    if (s->trap_code != 0) return 0;
    if (s->fuel > s->fuel_max || cost > (s->fuel_max - s->fuel)) {{
        j_trap(s, JANUS_TRAP_FUEL_EXHAUSTED, pc, s->fuel);
        return 0;
    }}
    s->fuel += cost;
    return 1;
}}

static {mem_attr} int j_check_mmio_port(janus_harden_cpu_t *s, uint32_t port, uint64_t pc) {{
    if (s->trap_code != 0) return 0;
    for (uint32_t i = 0u; i < s->mmio_allow_count; ++i) {{
        if (s->mmio_allow_ports[i] == port) return 1;
    }}
    j_trap(s, JANUS_TRAP_PRIV_OR_ILLEGAL, pc, (uint64_t)port);
    return 0;
}}

static {mem_attr} int j_trap_illegal_or_syscall(janus_harden_cpu_t *s, uint64_t pc, uint64_t aux) {{
    return j_trap(s, JANUS_TRAP_PRIV_OR_ILLEGAL, pc, aux);
}}
#endif /* JANUS_OUTLINED_HARDEN_DEFINED */
"""


# ---------------------------------------------------------------------------
# Pass (d): Multi-Function CFG Partitioning (<= 256 Fallback Shard Cap)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FunctionPartition:
    """A single emitted C function shard produced by Pass (d)."""

    name: str
    entry_va: int
    block_vas: Tuple[int, ...]
    source_kind: str  # "symbol" | "call_target" | "fallback_shard"


def partition_cfg_functions(
    block_vas: Sequence[int],
    *,
    symbol_entries: Iterable[int] = (),
    call_targets: Iterable[int] = (),
    direct_edges: Optional[Dict[int, Sequence[int]]] = None,
    max_fallback_blocks: int = 256,
) -> List[FunctionPartition]:
    """Split recovered basic blocks along function boundaries and cap fallback shards.

    Ensures no fallback shard exceeds `max_fallback_blocks` (default 256), preventing
    giant monolithic `switch (pc)` functions that defeat `wasm-ld --icf=all` and
    Binaryen `--merge-similar-functions`.
    """
    if max_fallback_blocks < 1:
        raise ValueError("max_fallback_blocks must be >= 1")
    all_vas = sorted(set(int(v) for v in block_vas))
    all_set = set(all_vas)
    if not all_vas:
        return []

    sym_set = {int(v) for v in symbol_entries if int(v) in all_set}
    call_set = {int(v) for v in call_targets if int(v) in all_set} - sym_set
    seeds = sorted(sym_set | call_set)

    assigned: Set[int] = set()
    partitions: List[FunctionPartition] = []

    if direct_edges is not None and seeds:
        seed_set = set(seeds)
        for entry in seeds:
            if entry in assigned:
                continue
            owned: List[int] = []
            stack = [entry]
            seen_local: Set[int] = set()
            while stack:
                va = stack.pop()
                if va in seen_local or va in assigned or va not in all_set:
                    continue
                if va != entry and va in seed_set:
                    continue
                seen_local.add(va)
                owned.append(va)
                for succ in direct_edges.get(va, ()):
                    if succ in all_set and succ not in seed_set:
                        stack.append(succ)
            owned.sort()
            if owned:
                assigned.update(owned)
                kind = "symbol" if entry in sym_set else "call_target"
                for shard_idx in range(0, len(owned), max_fallback_blocks):
                    chunk = tuple(owned[shard_idx : shard_idx + max_fallback_blocks])
                    suffix = "" if shard_idx == 0 else f"_s{shard_idx // max_fallback_blocks}"
                    partitions.append(
                        FunctionPartition(
                            name=f"fn_{entry:08x}{suffix}",
                            entry_va=chunk[0],
                            block_vas=chunk,
                            source_kind=kind if shard_idx == 0 else "fallback_shard",
                        )
                    )
    elif seeds:
        # Contiguous address-range partition between sorted function entry addresses
        for idx, entry in enumerate(seeds):
            next_entry = seeds[idx + 1] if (idx + 1) < len(seeds) else (all_vas[-1] + 1)
            owned = [v for v in all_vas if entry <= v < next_entry and v not in assigned]
            if not owned:
                continue
            assigned.update(owned)
            kind = "symbol" if entry in sym_set else "call_target"
            for shard_idx in range(0, len(owned), max_fallback_blocks):
                chunk = tuple(owned[shard_idx : shard_idx + max_fallback_blocks])
                suffix = "" if shard_idx == 0 else f"_s{shard_idx // max_fallback_blocks}"
                partitions.append(
                    FunctionPartition(
                        name=f"fn_{entry:08x}{suffix}",
                        entry_va=chunk[0],
                        block_vas=chunk,
                        source_kind=kind if shard_idx == 0 else "fallback_shard",
                    )
                )

    leftovers = [v for v in all_vas if v not in assigned]
    for shard_idx in range(0, len(leftovers), max_fallback_blocks):
        chunk = tuple(leftovers[shard_idx : shard_idx + max_fallback_blocks])
        partitions.append(
            FunctionPartition(
                name=f"shard_{chunk[0]:08x}",
                entry_va=chunk[0],
                block_vas=chunk,
                source_kind="fallback_shard",
            )
        )

    return partitions


# ---------------------------------------------------------------------------
# Pass (e): Indirect-Branch Devirtualization & Hot-Loop Hardening Gate Fusion
# ---------------------------------------------------------------------------
_CASE_DISPATCH_RE = re.compile(
    r"case\s+0x([0-9a-fA-F]+)(?:u|ul|ull)?:\s*(?:JANUS_MUSTTAIL\s+)?return\s+([A-Za-z_][A-Za-z0-9_]*)\(c\);"
)
_BB_TRIPLE_GUARD_RE = re.compile(
    r"(?P<indent>[ \t]*)if\s*\(g_janus_harden\.last_error\s*!=\s*JANUS_HARDEN_OK\)\s*\{\s*(?P<halt>[^}]+?)\s*return;\s*\}\n"
    r"[ \t]*if\s*\(g_janus_harden\.canary_enabled\s*&&\s*janus_harden_check_canary\(&g_janus_harden\.frame\)\s*!=\s*JANUS_HARDEN_OK\)\s*\{\s*(?P=halt)\s*return;\s*\}\n"
    r"[ \t]*if\s*\(g_janus_harden\.budget_enabled\s*&&\s*janus_harden_step_budget\(&g_janus_harden\.steps,\s*g_janus_harden\.max_blocks\)\s*!=\s*JANUS_HARDEN_OK\)\s*\{\s*(?P=halt)\s*return;\s*\}"
)

_FAST_BB_GATE_HELPER_C = """
#ifndef JANUS_HARDEN_FAST_BB_GATE_DEFINED
#define JANUS_HARDEN_FAST_BB_GATE_DEFINED 1
static __attribute__((cold, noinline)) int janus_harden_bb_gate_slow(void) {
    if (g_janus_harden.last_error != JANUS_HARDEN_OK) {
        return g_janus_harden.last_error;
    }
    if (g_janus_harden.canary_enabled &&
        janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK) {
        return g_janus_harden.last_error;
    }
    if (g_janus_harden.budget_enabled &&
        janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks) != JANUS_HARDEN_OK) {
        return g_janus_harden.last_error;
    }
    return JANUS_HARDEN_OK;
}

static inline int janus_harden_bb_gate_fast(void) {
    int fault_cond = (g_janus_harden.last_error != JANUS_HARDEN_OK);
    if (g_janus_harden.canary_enabled) {
        fault_cond |= (
            g_janus_harden.frame.head_canary != JANUS_HARDEN_CANARY_VALUE ||
            g_janus_harden.frame.magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) ||
            g_janus_harden.frame.tail_canary != (~JANUS_HARDEN_CANARY_VALUE)
        );
    }
    if (g_janus_harden.budget_enabled) {
        fault_cond |= (g_janus_harden.steps >= g_janus_harden.max_blocks);
    }
    if (__builtin_expect(fault_cond, 0)) {
        return janus_harden_bb_gate_slow();
    }
    if (g_janus_harden.budget_enabled) {
        g_janus_harden.steps++;
    }
    return JANUS_HARDEN_OK;
}
#endif /* JANUS_HARDEN_FAST_BB_GATE_DEFINED */
"""


def devirtualize_indirect_dispatch_c(
    c_source: str,
    *,
    fuse_bb_gates: bool = True,
    opt_dead_flags: bool = True,
    opt_reg_cache: bool = True,
    opt_simd128: bool = True,
) -> Tuple[str, Dict[str, int]]:
    """Apply semantics-preserving indirect-branch devirtualization and hot-loop hints to lifted C.

    Strictly preserves every `--harden` check (stack canary, CFI allowlist, MMIO bounds,
    loop budget) with zero trap elision:
      1. Devirtualizes static constant-target dispatch tails whose VA is present in the
         verified dispatcher case map into direct basic-block tail calls.
      2. Fuses the 3 per-block `--harden` conditionals into a single branch-predicted
         `janus_harden_bb_gate_fast()` backed by a `cold, noinline` slow trap path.
      3. Adds `__builtin_expect(..., 0)` hints to cold halt/CFI guards in hot dispatch loops.
    """
    bytes_before = len(c_source)
    out = c_source
    direct_fastpaths = 0
    bb_gates_fused = 0
    cold_hints_added = 0

    # 1. Build verified VA -> basic-block function map from dispatcher switch arms
    va_to_fn: Dict[int, str] = {}
    for m in _CASE_DISPATCH_RE.finditer(out):
        va_to_fn[int(m.group(1), 16)] = m.group(2)

    if va_to_fn:
        # Discover dispatcher function names that contain a switch over verified VAs
        disp_names: Set[str] = set()
        for dm in re.finditer(
            r"(?:static\s+|JANUS_NOINLINE\s+)*void\s+([A-Za-z_][A-Za-z0-9_]*_dispatch(?:_pc)?)\s*\([^)]*\)\s*\{",
            out,
        ):
            disp_names.add(dm.group(1))
        if disp_names:
            disp_alt = "|".join(re.escape(n) for n in sorted(disp_names))
            # Pattern A: constant PC assignment immediately followed by `return <disp>(c);`
            pat_a = re.compile(
                r"(?P<pc_assign>c->(?:rip|eip|pc|ip|r\[7\])\s*=\s*0x(?P<va>[0-9a-fA-F]+)(?:u|ul|ull)?;\s*)"
                r"(?P<mt>(?:JANUS_MUSTTAIL\s+)?)return\s+(?:" + disp_alt + r")\(c\);"
            )

            def _repl_a(m: re.Match[str]) -> str:
                nonlocal direct_fastpaths
                va = int(m.group("va"), 16)
                fn = va_to_fn.get(va)
                if not fn:
                    return m.group(0)
                direct_fastpaths += 1
                return f"{m.group('pc_assign')}{m.group('mt')}return {fn}(c);"

            out = pat_a.sub(_repl_a, out)

            # Pattern B: 2-arg constant dispatch `return <disp>(c, 0x<va>u);` when wrapper's PC assign is visible
            wrapper_pc_map: Dict[str, str] = {}
            for wm in re.finditer(
                r"void\s+(" + disp_alt + r")\s*\([^,]+,\s*[^)]*\b(?:tgt|target)\b[^)]*\)\s*\{\s*(c->[A-Za-z0-9_\[\]]+)\s*=\s*(?:tgt|target);",
                out,
            ):
                wrapper_pc_map[wm.group(1)] = wm.group(2)
            if wrapper_pc_map:
                w_alt = "|".join(re.escape(n) for n in sorted(wrapper_pc_map))
                pat_b = re.compile(
                    r"(?P<mt>(?:JANUS_MUSTTAIL\s+)?)return\s+(?P<wfn>" + w_alt + r")\(c,\s*0x(?P<va>[0-9a-fA-F]+)(?:u|ul|ull)?\);"
                )

                def _repl_b(m: re.Match[str]) -> str:
                    nonlocal direct_fastpaths
                    va = int(m.group("va"), 16)
                    fn = va_to_fn.get(va)
                    if not fn:
                        return m.group(0)
                    pc_lhs = wrapper_pc_map[m.group("wfn")]
                    direct_fastpaths += 1
                    return f"{pc_lhs} = 0x{va:x}u; {m.group('mt')}return {fn}(c);"

                out = pat_b.sub(_repl_b, out)

    # 2. Fuse 3-branch per-block --harden guard sequence into single branch-predicted fast gate
    harden_end = "#endif /* JANUS_HARDEN_RUNTIME_DEFINED */"
    if fuse_bb_gates and harden_end in out and "JANUS_HARDEN_FAST_BB_GATE_DEFINED" not in out:
        def _repl_gate(m: re.Match[str]) -> str:
            nonlocal bb_gates_fused
            bb_gates_fused += 1
            ind = m.group("indent")
            halt = m.group("halt").strip()
            return f"{ind}if (__builtin_expect(janus_harden_bb_gate_fast() != JANUS_HARDEN_OK, 0)) {{ {halt} return; }}"

        new_out = _BB_TRIPLE_GUARD_RE.sub(_repl_gate, out)
        if bb_gates_fused > 0:
            out = new_out.replace(harden_end, harden_end + _FAST_BB_GATE_HELPER_C, 1)

    # 3. Cold-path __builtin_expect hints on dispatcher halt and CFI failure guards
    for raw_cond, opt_cond in (
        ("if (c->halted)", "if (__builtin_expect(!!(c->halted), 0))"),
        ("if (!janus_harden_cfi_valid(", "if (__builtin_expect(!janus_harden_cfi_valid("),
    ):
        if raw_cond == "if (!janus_harden_cfi_valid(":
            pat_cfi = re.compile(r"if\s*\(!janus_harden_cfi_valid\(([^)]+)\)\)")
            new_out, n_sub = pat_cfi.subn(r"if (__builtin_expect(!janus_harden_cfi_valid(\1), 0))", out)
            if n_sub:
                cold_hints_added += n_sub
                out = new_out
        else:
            n_sub = out.count(raw_cond)
            if n_sub:
                cold_hints_added += n_sub
                out = out.replace(raw_cond, opt_cond)

    # 4. Pass (f) & Pass (g): Multi-ISA dead-flag elimination, block-local register caching,
    #    and self-loop lowering / loop-header register promotion (strictly preserving --harden).
    df_stats = {
        "dead_flags_eliminated": 0,
        "reg_loads_cached": 0,
        "reg_blocks_cached": 0,
        "self_loops_lowered": 0,
        "loop_regs_hoisted": 0,
    }
    if opt_dead_flags or opt_reg_cache:
        out, df_stats = optimize_lifted_c_dead_flags_and_regs(
            out,
            enable_dead_flags=opt_dead_flags,
            enable_reg_cache=opt_reg_cache,
            enable_self_loops=True,
        )

    simd_stats = {"simd128_ops_vectorized": 0}
    if opt_simd128:
        out, simd_stats = pass_wasm_simd128_vectorize_c(out)

    stats = {
        "direct_fastpaths": direct_fastpaths,
        "bb_gates_fused": bb_gates_fused,
        "cold_hints_added": cold_hints_added,
        "dead_flags_eliminated": df_stats["dead_flags_eliminated"],
        "reg_loads_cached": df_stats["reg_loads_cached"],
        "reg_blocks_cached": df_stats["reg_blocks_cached"],
        "self_loops_lowered": df_stats.get("self_loops_lowered", 0),
        "loop_regs_hoisted": df_stats.get("loop_regs_hoisted", 0),
        "multiblock_loops_hoisted": df_stats.get("multiblock_loops_hoisted", 0),
        "multiblock_loop_regs_hoisted": df_stats.get("multiblock_loop_regs_hoisted", 0),
        "simd128_ops_vectorized": simd_stats.get("simd128_ops_vectorized", 0),
        "verified_dispatch_targets": len(va_to_fn),
        "bytes_before": bytes_before,
        "bytes_after": len(out),
    }
    return out, stats


# ---------------------------------------------------------------------------
# Pass (f): Lifted-C Intra-Block Dead-Flag Elimination & Register Caching
# ---------------------------------------------------------------------------
_NOFLAG_X64_HELPERS_C = """
#ifndef JANUS_V13_NOFLAG_HELPERS_DEFINED
#define JANUS_V13_NOFLAG_HELPERS_DEFINED 1
#include <stdint.h>
#ifndef JANUS_FORCE_INLINE
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_FORCE_INLINE static __attribute__((always_inline)) inline
#else
#define JANUS_FORCE_INLINE static inline
#endif
#endif
JANUS_FORCE_INLINE uint64_t janus_x64_nf_mask(uint64_t v, int bits) {
    return (bits == 64) ? v : (v & ((1ull << bits) - 1ull));
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_add(uint64_t a, uint64_t b, int bits) {
    return janus_x64_nf_mask(a + b, bits);
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_sub(uint64_t a, uint64_t b, int bits) {
    return janus_x64_nf_mask(a - b, bits);
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_shl(uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    cnt &= (bits == 64) ? 63u : 31u;
    if (cnt == 0u) return a & mask;
    return (cnt >= (uint32_t)bits) ? 0ull : (((a & mask) << cnt) & mask);
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_shr(uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    cnt &= (bits == 64) ? 63u : 31u;
    if (cnt == 0u) return a & mask;
    return (cnt >= (uint32_t)bits) ? 0ull : ((a & mask) >> cnt);
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_sar(uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    cnt &= (bits == 64) ? 63u : 31u;
    if (cnt == 0u) return a & mask;
    int64_t sa = (bits == 8) ? (int64_t)(int8_t)a :
                 (bits == 16) ? (int64_t)(int16_t)a :
                 (bits == 32) ? (int64_t)(int32_t)a : (int64_t)a;
    if (cnt >= (uint32_t)bits) return (sa < 0) ? mask : 0ull;
    return ((uint64_t)(sa >> cnt)) & mask;
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_rol(uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    return eff ? (((ua << eff) | (ua >> (bits - eff))) & mask) : ua;
}
JANUS_FORCE_INLINE uint64_t janus_x64_nf_ror(uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    return eff ? (((ua >> eff) | (ua << (bits - eff))) & mask) : ua;
}
JANUS_FORCE_INLINE uint32_t janus_x64_in_szp(uint64_t res, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint64_t msb = 1ull << (bits - 1);
    uint64_t r = res & mask;
    uint32_t f = 0u;
    if (r == 0ull) f |= 0x40u;
    if (r & msb) f |= 0x80u;
    uint32_t lo = (uint32_t)(r & 0xFFu);
    lo ^= lo >> 4; lo ^= lo >> 2; lo ^= lo >> 1;
    if ((lo & 1u) == 0u) f |= 0x04u;
    return f;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_add_flags(uint64_t *rf, uint64_t a, uint64_t b, uint64_t cin, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint64_t msb = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask;
    uint64_t s1 = ua + ub, s2 = s1 + (cin & 1ull), res = s2 & mask;
    uint32_t cf = (bits == 64) ? ((s1 < ua) || (s2 < s1)) : ((s2 >> bits) != 0ull);
    uint32_t of = ((~(ua ^ ub) & (ua ^ res)) & msb) ? 0x800u : 0u;
    uint32_t fl = janus_x64_in_szp(res, bits) | (cf ? 0x01u : 0u) | of;
    *rf = (*rf & ~(uint64_t)0x8C5ull) | fl;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_sub_flags(uint64_t *rf, uint64_t a, uint64_t b, uint64_t cin, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint64_t msb = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask, uc = cin & 1ull;
    uint64_t res = (ua - ub - uc) & mask;
    uint32_t cf = (ua < ub) || (uc && (ua - ub) == 0ull);
    uint32_t of = (((ua ^ ub) & (ua ^ res)) & msb) ? 0x800u : 0u;
    uint32_t fl = janus_x64_in_szp(res, bits) | (cf ? 0x01u : 0u) | of;
    *rf = (*rf & ~(uint64_t)0x8C5ull) | fl;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_inc_flags(uint64_t *rf, uint64_t a, int bits) {
    uint64_t saved_cf = *rf & 0x01ull;
    uint64_t res = janus_x64_in_add_flags(rf, a, 1ull, 0ull, bits);
    *rf = (*rf & ~0x01ull) | saved_cf;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_dec_flags(uint64_t *rf, uint64_t a, int bits) {
    uint64_t saved_cf = *rf & 0x01ull;
    uint64_t res = janus_x64_in_sub_flags(rf, a, 1ull, 0ull, bits);
    *rf = (*rf & ~0x01ull) | saved_cf;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_logic_flags(uint64_t *rf, uint64_t v, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint64_t res = v & mask;
    *rf = (*rf & ~(uint64_t)0x8C5ull) | janus_x64_in_szp(res, bits);
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_rol_flags(uint64_t *rf, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint64_t res = eff ? (((ua << eff) | (ua >> (bits - eff))) & mask) : ua;
    uint32_t cf = (uint32_t)(res & 1ull);
    *rf = (*rf & ~0x01ull) | (cf ? 0x01ull : 0ull);
    if (raw_cnt == 1u) {
        uint32_t msb = (uint32_t)((res >> (bits - 1)) & 1ull);
        *rf = (*rf & ~0x800ull) | ((msb ^ cf) ? 0x800ull : 0ull);
    }
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_ror_flags(uint64_t *rf, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint64_t res = eff ? (((ua >> eff) | (ua << (bits - eff))) & mask) : ua;
    uint32_t cf = (uint32_t)((res >> (bits - 1)) & 1ull);
    *rf = (*rf & ~0x01ull) | (cf ? 0x01ull : 0ull);
    if (raw_cnt == 1u) {
        uint32_t b1 = (uint32_t)((res >> (bits - 1)) & 1ull);
        uint32_t b2 = (uint32_t)((res >> (bits - 2)) & 1ull);
        *rf = (*rf & ~0x800ull) | ((b1 ^ b2) ? 0x800ull : 0ull);
    }
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_shl_flags(uint64_t *rf, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint64_t res = (raw_cnt >= (uint32_t)bits) ? 0ull : ((ua << raw_cnt) & mask);
    uint32_t cf = (raw_cnt <= (uint32_t)bits) ? (uint32_t)((ua >> (bits - raw_cnt)) & 1ull) : 0u;
    uint32_t of = (raw_cnt == 1u) ? (((uint32_t)((res >> (bits - 1)) & 1ull) ^ cf) ? 0x800u : 0u) : 0u;
    *rf = (*rf & ~(uint64_t)0x8C5ull) | janus_x64_in_szp(res, bits) | (cf ? 0x01u : 0u) | of;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_shr_flags(uint64_t *rf, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint64_t res = (raw_cnt >= (uint32_t)bits) ? 0ull : (ua >> raw_cnt);
    uint32_t cf = (raw_cnt <= (uint32_t)bits) ? (uint32_t)((ua >> (raw_cnt - 1u)) & 1ull) : 0u;
    uint32_t of = (raw_cnt == 1u) ? (((uint32_t)((ua >> (bits - 1)) & 1ull)) ? 0x800u : 0u) : 0u;
    *rf = (*rf & ~(uint64_t)0x8C5ull) | janus_x64_in_szp(res, bits) | (cf ? 0x01u : 0u) | of;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_x64_in_sar_flags(uint64_t *rf, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    int64_t sa = (bits == 8) ? (int64_t)(int8_t)ua :
                 (bits == 16) ? (int64_t)(int16_t)ua :
                 (bits == 32) ? (int64_t)(int32_t)ua : (int64_t)ua;
    uint64_t res = (raw_cnt >= (uint32_t)bits) ? ((sa < 0) ? mask : 0ull) : (((uint64_t)(sa >> raw_cnt)) & mask);
    uint32_t cf = (raw_cnt <= (uint32_t)bits) ? (uint32_t)((ua >> (raw_cnt - 1u)) & 1ull) : (sa < 0 ? 1u : 0u);
    *rf = (*rf & ~(uint64_t)0x8C5ull) | janus_x64_in_szp(res, bits) | (cf ? 0x01u : 0u);
    return res;
}
JANUS_FORCE_INLINE int janus_x64_in_cc_o(uint64_t rf)  { return (rf & 0x800ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_b(uint64_t rf)  { return (rf & 0x001ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_e(uint64_t rf)  { return (rf & 0x040ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_be(uint64_t rf) { return (rf & 0x041ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_s(uint64_t rf)  { return (rf & 0x080ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_p(uint64_t rf)  { return (rf & 0x004ull) != 0; }
JANUS_FORCE_INLINE int janus_x64_in_cc_l(uint64_t rf)  { return (((rf & 0x080ull) != 0) != ((rf & 0x800ull) != 0)); }
JANUS_FORCE_INLINE int janus_x64_in_cc_le(uint64_t rf) { return ((rf & 0x040ull) != 0) || janus_x64_in_cc_l(rf); }
#endif /* JANUS_V13_NOFLAG_HELPERS_DEFINED */
"""

_NOFLAG_X86_HELPERS_C = """
#ifndef JANUS_V14_X86_NOFLAG_HELPERS_DEFINED
#define JANUS_V14_X86_NOFLAG_HELPERS_DEFINED 1
#include <stdint.h>
static inline uint32_t janus_x86_nf_mask(uint32_t v, int bits) {
    return (bits == 32) ? v : (v & ((1u << bits) - 1u));
}
static inline uint32_t janus_x86_nf_add(uint32_t a, uint32_t b, int bits) {
    return janus_x86_nf_mask(a + b, bits);
}
static inline uint32_t janus_x86_nf_sub(uint32_t a, uint32_t b, int bits) {
    return janus_x86_nf_mask(a - b, bits);
}
#endif /* JANUS_V14_X86_NOFLAG_HELPERS_DEFINED */
"""

_LOCAL_ARM64_FLAG_HELPERS_C = """
#ifndef JANUS_V15_A64_LOCAL_FLAGS_DEFINED
#define JANUS_V15_A64_LOCAL_FLAGS_DEFINED 1
#include <stdint.h>
#ifndef JANUS_FORCE_INLINE
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_FORCE_INLINE static __attribute__((always_inline)) inline
#else
#define JANUS_FORCE_INLINE static inline
#endif
#endif
JANUS_FORCE_INLINE uint64_t janus_a64_in_add64_flags(uint32_t *nzcv, uint64_t a, uint64_t b, uint32_t cin) {
    uint64_t s1 = a + b, res = s1 + (uint64_t)(cin & 1u);
    uint32_t carry = (s1 < a) || (res < s1);
    uint32_t ovf = (uint32_t)((((~(a ^ b)) & (a ^ res)) >> 63) & 1u);
    uint32_t f = 0u;
    if (res >> 63) f |= 0x80000000u;
    if (res == 0ull) f |= 0x40000000u;
    if (carry) f |= 0x20000000u;
    if (ovf) f |= 0x10000000u;
    *nzcv = f;
    return res;
}
JANUS_FORCE_INLINE uint32_t janus_a64_in_add32_flags(uint32_t *nzcv, uint32_t a, uint32_t b, uint32_t cin) {
    uint64_t sum = (uint64_t)a + (uint64_t)b + (uint64_t)(cin & 1u);
    uint32_t res = (uint32_t)sum;
    uint32_t carry = (uint32_t)(sum >> 32) & 1u;
    uint32_t ovf = (((~(a ^ b)) & (a ^ res)) >> 31) & 1u;
    uint32_t f = 0u;
    if (res >> 31) f |= 0x80000000u;
    if (res == 0u) f |= 0x40000000u;
    if (carry) f |= 0x20000000u;
    if (ovf) f |= 0x10000000u;
    *nzcv = f;
    return res;
}
JANUS_FORCE_INLINE uint64_t janus_a64_in_sub64_flags(uint32_t *nzcv, uint64_t a, uint64_t b) {
    return janus_a64_in_add64_flags(nzcv, a, ~b, 1u);
}
JANUS_FORCE_INLINE uint32_t janus_a64_in_sub32_flags(uint32_t *nzcv, uint32_t a, uint32_t b) {
    return janus_a64_in_add32_flags(nzcv, a, ~b, 1u);
}
JANUS_FORCE_INLINE uint64_t janus_a64_in_logic64_flags(uint32_t *nzcv, uint64_t res) {
    uint32_t f = 0u;
    if (res >> 63) f |= 0x80000000u;
    if (res == 0ull) f |= 0x40000000u;
    *nzcv = f;
    return res;
}
JANUS_FORCE_INLINE uint32_t janus_a64_in_logic32_flags(uint32_t *nzcv, uint32_t res) {
    uint32_t f = 0u;
    if (res >> 31) f |= 0x80000000u;
    if (res == 0u) f |= 0x40000000u;
    *nzcv = f;
    return res;
}
JANUS_FORCE_INLINE int janus_a64_in_cond(uint32_t nzcv, int cc) {
    int n = (nzcv & 0x80000000u) != 0, z = (nzcv & 0x40000000u) != 0;
    int cf = (nzcv & 0x20000000u) != 0, v = (nzcv & 0x10000000u) != 0;
    int r = 0;
    switch (cc & 0xE) {
        case 0x0: r = z; break;
        case 0x2: r = cf; break;
        case 0x4: r = n; break;
        case 0x6: r = v; break;
        case 0x8: r = cf && !z; break;
        case 0xA: r = (n == v); break;
        case 0xC: r = !z && (n == v); break;
        default:  r = 1; break;
    }
    return ((cc & 1) && (cc < 14)) ? !r : r;
}
#endif /* JANUS_V15_A64_LOCAL_FLAGS_DEFINED */
"""

_BB_FN_HEADER_RE = re.compile(
    r"^static\s+(?:JANUS_NOINLINE\s+)?void\s+"
    r"(?P<fn>(?:B64_[0-9a-fA-F]+|B32_[0-9a-fA-F]+|B_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*_(?:bb|blk)_[0-9a-fA-F]+))"
    r"\s*\(\s*(?P<ty>janus_(?:x64|x86|pdp11|arm64|arm32|mips(?:_be)?|ppc(?:_be)?|rv64|m68k|6502|sh4|z80|s390x)_cpu_t)\s*\*c\s*\)\s*\{$",
    re.MULTILINE,
)

_X86_FLAG_CALL_RE = re.compile(r"\b(x86_(?:logic|add|sub|inc|dec)_flags)\s*\(")
_X86_FLAG_READ_TOKENS = (
    "x86_cc_",
    "c->eflags",
    "X86_CF",
    "X86_ZF",
    "X86_SF",
    "X86_OF",
    "X86_PF",
    "x86_adc",
    "x86_sbb",
    "x86_rcl",
    "x86_rcr",
    "x86_rol",
    "x86_ror",
    "on_import",
    "return ",
    "goto ",
    "switch (",
)
_A32_FLAG_CALL_RE = re.compile(r"\b(a32_(?:logic|add|sub)_flags)\s*\(")
_A32_FLAG_READ_TOKENS = (
    "c->cpsr",
    "c->nzcv",
    "a32_cond",
    "a32_sbc",
    "a32_adc",
    "A32_FLAG_",
    "on_import",
    "return ",
    "goto ",
    "switch (",
)
_M68K_SET_NZ_RE = re.compile(r"\s*m68k_set_nz\(\s*c\s*,\s*[^;)]+\);")
_M68K_FLAG_READ_TOKENS = (
    "c->sr",
    "c->ccr",
    "m68k_cc",
    "M68K_SR_",
    "on_import",
    "return ",
    "goto ",
    "if (",
    "switch (",
)
_M6502_SET_NZ_RE = re.compile(r"\bm6502_set_nz\(\s*c\s*,")
_M6502_FLAG_READ_TOKENS = (
    "c->p",
    "M6502_",
    "m6502_adc",
    "m6502_sbc",
    "on_import",
    "return ",
    "goto ",
    "if (",
    "switch (",
)

_X64_FLAG_CALL_RE = re.compile(
    r"\b(x64_(?:logic|add|sub|inc|dec|shl|shr|sar|rol|ror)_flags)\s*\("
)
_X64_FLAG_READ_TOKENS = (
    "x64_cc_",
    "c->rflags",
    "x64_adc",
    "x64_sbb",
    "x64_rcl",
    "x64_rcr",
    "x64_bt",
    "x64_cmov",
    "x64_set",
    "on_import",
    "return ",
    "goto ",
    "switch (",
)
_PDP11_PSW_FULL_CLOBBER_RE = re.compile(
    r"c->psw\s*=\s*\(uint16_t\)\(\(c->psw\s*&\s*\(uint16_t\)~0x000Fu\)\s*\|"
)
_PDP11_SET_NZ_RE = re.compile(r"\s*pdp11_set_nz(?:8|16)\(c,\s*[^;)]+\);")
_PDP11_READ_TOKENS = (
    "pdp11_adc",
    "pdp11_sbc",
    "pdp11_rol",
    "pdp11_ror",
    "pdp11_sxt",
    "pdp11_add",
    "pdp11_sub",
    "pdp11_asl",
    "pdp11_asr",
    "on_import",
    "return ",
    "goto ",
    "if (",
    "switch (",
)


_C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/")


def _is_comment_only(s: str) -> bool:
    """Return True iff stripped C line `s` contains no executable code outside comments."""
    if not s or s.startswith("//"):
        return True
    if s.startswith("/*"):
        rem = _C_BLOCK_COMMENT_RE.sub("", s).strip()
        return not rem or rem.startswith("//")
    return False


def _strip_c_comments(s: str) -> str:
    """Strip inline `/* ... */` comments so comment text never masks or mimics C statements."""
    if "/*" in s:
        return _C_BLOCK_COMMENT_RE.sub("", s).strip()
    return s


def _find_call_span(line: str, open_paren_idx: int) -> Tuple[int, List[str]]:
    """Parse balanced C call arguments starting at `open_paren_idx` (the '(')."""
    depth = 0
    args: List[str] = []
    cur: List[str] = []
    i = open_paren_idx
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "(":
            if depth > 0:
                cur.append(ch)
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return i, args
            cur.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    return -1, []


def _optimize_x64_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_x64_cpu_t` lines."""
    out = list(body)
    flags_live = True
    eliminated = 0

    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue

        # Conservative barrier on any flag read, branch, control transfer, or unknown helper
        has_flag_read = any(tok in s for tok in _X64_FLAG_READ_TOKENS)
        if not has_flag_read and "if (" in s:
            has_flag_read = True
        if has_flag_read:
            flags_live = True
            continue

        m = _X64_FLAG_CALL_RE.search(line)
        if not m:
            # Any unknown call taking `c` (other than pure register/mem/flagless ops) is conservative
            if re.search(r"\b(?!x64_[rw](?:64|32|16|8l|8h)\b|janus_x64_mem_|janus_x64_nf_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
                flags_live = True
            continue

        # Only rewrite single flag-call statements so ordering within one line stays exact
        if len(list(_X64_FLAG_CALL_RE.finditer(line))) != 1:
            flags_live = True
            continue

        fn_name = m.group(1)
        open_idx = line.find("(", m.start())
        close_idx, args = _find_call_span(line, open_idx)
        if close_idx < 0 or not args or args[0] != "c":
            flags_live = True
            continue

        # Check whether this call reads carry/flags itself (e.g. adc/sbb non-zero cin)
        is_full_overwrite = False
        replacement: Optional[str] = None
        if fn_name == "x64_logic_flags" and len(args) == 3:
            is_full_overwrite = True
            if not flags_live:
                replacement = f"janus_x64_nf_mask({args[1]}, {args[2]})"
        elif fn_name == "x64_add_flags" and len(args) == 5:
            if args[3] in ("0ull", "0u", "0"):
                is_full_overwrite = True
                if not flags_live:
                    replacement = f"janus_x64_nf_add({args[1]}, {args[2]}, {args[4]})"
            else:
                flags_live = True
                continue
        elif fn_name == "x64_sub_flags" and len(args) == 5:
            if args[3] in ("0ull", "0u", "0"):
                is_full_overwrite = True
                if not flags_live:
                    replacement = f"janus_x64_nf_sub({args[1]}, {args[2]}, {args[4]})"
            else:
                flags_live = True
                continue
        elif fn_name == "x64_inc_flags" and len(args) == 3:
            if not flags_live:
                replacement = f"janus_x64_nf_add({args[1]}, 1ull, {args[2]})"
        elif fn_name == "x64_dec_flags" and len(args) == 3:
            if not flags_live:
                replacement = f"janus_x64_nf_sub({args[1]}, 1ull, {args[2]})"
        elif fn_name == "x64_shl_flags" and len(args) == 4:
            if not flags_live:
                replacement = f"janus_x64_nf_shl({args[1]}, {args[2]}, {args[3]})"
        elif fn_name == "x64_shr_flags" and len(args) == 4:
            if not flags_live:
                replacement = f"janus_x64_nf_shr({args[1]}, {args[2]}, {args[3]})"
        elif fn_name == "x64_sar_flags" and len(args) == 4:
            if not flags_live:
                replacement = f"janus_x64_nf_sar({args[1]}, {args[2]}, {args[3]})"
        elif fn_name == "x64_rol_flags" and len(args) == 4:
            if not flags_live:
                replacement = f"janus_x64_nf_rol({args[1]}, {args[2]}, {args[3]})"
        elif fn_name == "x64_ror_flags" and len(args) == 4:
            if not flags_live:
                replacement = f"janus_x64_nf_ror({args[1]}, {args[2]}, {args[3]})"

        if replacement is not None:
            out[idx] = line[: m.start()] + replacement + line[close_idx + 1 :]
            eliminated += 1

        if is_full_overwrite:
            flags_live = False

    return out, eliminated


def _optimize_pdp11_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_pdp11_cpu_t` lines."""
    out = list(body)
    nzv_live = True
    eliminated = 0

    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in _PDP11_READ_TOKENS):
            nzv_live = True
            continue
        if _PDP11_PSW_FULL_CLOBBER_RE.search(s):
            nzv_live = False
            continue
        if "c->psw" in s or "PDP11_" in s:
            nzv_live = True
            continue
        if "pdp11_cmp8(" in s or "pdp11_cmp16(" in s:
            nzv_live = False
            continue
        if _PDP11_SET_NZ_RE.search(line):
            if not nzv_live:
                out[idx] = _PDP11_SET_NZ_RE.sub("", line)
                eliminated += 1
            nzv_live = False
            continue
        if re.search(r"\b(?!pdp11_[rw](?:8|16)\b)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
            nzv_live = True

    return out, eliminated


def _optimize_x86_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_x86_cpu_t` lines."""
    out = list(body)
    flags_live = True
    eliminated = 0
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        has_flag_read = any(tok in s for tok in _X86_FLAG_READ_TOKENS) or ("if (" in s)
        if has_flag_read:
            flags_live = True
            continue
        m = _X86_FLAG_CALL_RE.search(line)
        if not m:
            if re.search(r"\b(?!x86_[rw](?:32|16|8l|8h)\b|janus_x86_mem_|janus_x86_nf_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
                flags_live = True
            continue
        if len(list(_X86_FLAG_CALL_RE.finditer(line))) != 1:
            flags_live = True
            continue
        fn_name = m.group(1)
        open_idx = line.find("(", m.start())
        close_idx, args = _find_call_span(line, open_idx)
        if close_idx < 0 or not args or args[0] != "c":
            flags_live = True
            continue
        is_full_overwrite = False
        replacement: Optional[str] = None
        if fn_name == "x86_logic_flags" and len(args) == 3:
            is_full_overwrite = True
            if not flags_live:
                replacement = f"janus_x86_nf_mask({args[1]}, {args[2]})"
        elif fn_name == "x86_add_flags" and len(args) == 5:
            if args[3] in ("0u", "0", "0ull"):
                is_full_overwrite = True
                if not flags_live:
                    replacement = f"janus_x86_nf_add({args[1]}, {args[2]}, {args[4]})"
            else:
                flags_live = True
                continue
        elif fn_name == "x86_sub_flags" and len(args) == 5:
            if args[3] in ("0u", "0", "0ull"):
                is_full_overwrite = True
                if not flags_live:
                    replacement = f"janus_x86_nf_sub({args[1]}, {args[2]}, {args[4]})"
            else:
                flags_live = True
                continue
        elif fn_name == "x86_inc_flags" and len(args) == 3:
            if not flags_live:
                replacement = f"janus_x86_nf_add({args[1]}, 1u, {args[2]})"
        elif fn_name == "x86_dec_flags" and len(args) == 3:
            if not flags_live:
                replacement = f"janus_x86_nf_sub({args[1]}, 1u, {args[2]})"
        if replacement is not None:
            out[idx] = line[: m.start()] + replacement + line[close_idx + 1 :]
            eliminated += 1
        if is_full_overwrite:
            flags_live = False
    return out, eliminated


def _optimize_arm32_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_arm32_cpu_t` lines."""
    out = list(body)
    flags_live = True
    eliminated = 0
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in _A32_FLAG_READ_TOKENS) or ("if (" in s):
            flags_live = True
            continue
        m = _A32_FLAG_CALL_RE.search(line)
        if not m:
            if re.search(r"\b(?!janus_arm32_mem_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
                flags_live = True
            continue
        if len(list(_A32_FLAG_CALL_RE.finditer(line))) != 1:
            flags_live = True
            continue
        fn_name = m.group(1)
        open_idx = line.find("(", m.start())
        close_idx, args = _find_call_span(line, open_idx)
        if close_idx < 0 or not args or args[0] != "c":
            flags_live = True
            continue
        is_full_overwrite = False
        replacement: Optional[str] = None
        if fn_name == "a32_add_flags" and len(args) == 4:
            if args[3] in ("0u", "0"):
                is_full_overwrite = True
                if not flags_live:
                    replacement = f"((uint32_t)(({args[1]}) + ({args[2]})))"
            else:
                flags_live = True
                continue
        elif fn_name == "a32_sub_flags" and len(args) == 3:
            is_full_overwrite = True
            if not flags_live:
                replacement = f"((uint32_t)(({args[1]}) - ({args[2]})))"
        elif fn_name == "a32_logic_flags" and len(args) == 4:
            if not flags_live and "c->cpsr" not in args[3]:
                replacement = f"((uint32_t)({args[1]}))"
        if replacement is not None:
            out[idx] = line[: m.start()] + replacement + line[close_idx + 1 :]
            eliminated += 1
        if is_full_overwrite:
            flags_live = False
    return out, eliminated


def _optimize_m68k_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_m68k_cpu_t` lines."""
    out = list(body)
    nz_live = True
    eliminated = 0
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in _M68K_FLAG_READ_TOKENS):
            nz_live = True
            continue
        if _M68K_SET_NZ_RE.search(line):
            if not nz_live:
                out[idx] = _M68K_SET_NZ_RE.sub("", line)
                eliminated += 1
            nz_live = False
            continue
        if re.search(r"\b(?!m68k_[rw](?:8|16|32)\b|janus_m68k_mem_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
            nz_live = True
    return out, eliminated


def _optimize_6502_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_6502_cpu_t` lines."""
    out = list(body)
    nz_live = True
    eliminated = 0
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;":
            continue
        if "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in _M6502_FLAG_READ_TOKENS):
            nz_live = True
            continue
        m = _M6502_SET_NZ_RE.search(line)
        if m:
            if len(list(_M6502_SET_NZ_RE.finditer(line))) == 1:
                open_idx = line.find("(", m.start())
                close_idx, args = _find_call_span(line, open_idx)
                if close_idx >= 0 and len(args) == 2 and args[0] == "c":
                    if not nz_live:
                        out[idx] = line[: m.start()] + f"((uint8_t)({args[1]}))" + line[close_idx + 1 :]
                        eliminated += 1
                    nz_live = False
                    continue
            nz_live = True
            continue
        if re.search(r"\b(?!m6502_[rw]8\b)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
            nz_live = True
    return out, eliminated


# ---------------------------------------------------------------------------
# Additional ISA Dead-Flag Eliminators (arm64, z80, s390x, ppc_be, sh4 -> 11 ISAs total)
# ---------------------------------------------------------------------------
_A64_FLAG_CALL_RE = re.compile(r"\b(a64_(?:add|sub|logic)(?:32|64)_flags)\s*\(")
_A64_FLAG_READ_TOKENS = ("c->nzcv", "a64_cond", "a64_sbc", "a64_adc", "on_import", "return ", "goto ", "switch (")


def _optimize_arm64_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_arm64_cpu_t` lines."""
    out = list(body)
    flags_live = True
    eliminated = 0
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;" or "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in _A64_FLAG_READ_TOKENS) or ("if (" in s):
            flags_live = True
            continue
        m = _A64_FLAG_CALL_RE.search(line)
        if not m:
            if re.search(r"\b(?!a64_[rw](?:32)?\b|janus_arm64_mem_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
                flags_live = True
            continue
        if len(list(_A64_FLAG_CALL_RE.finditer(line))) != 1:
            flags_live = True
            continue
        fn_name = m.group(1)
        open_idx = line.find("(", m.start())
        close_idx, args = _find_call_span(line, open_idx)
        if close_idx < 0 or not args or args[0] != "c":
            flags_live = True
            continue
        repl: Optional[str] = None
        if fn_name == "a64_add32_flags" and len(args) == 3:
            if not flags_live:
                repl = f"((uint32_t)(({args[1]}) + ({args[2]})))"
            flags_live = False
        elif fn_name == "a64_sub32_flags" and len(args) == 3:
            if not flags_live:
                repl = f"((uint32_t)(({args[1]}) - ({args[2]})))"
            flags_live = False
        elif fn_name == "a64_add64_flags" and len(args) == 3:
            if not flags_live:
                repl = f"((uint64_t)(({args[1]}) + ({args[2]})))"
            flags_live = False
        elif fn_name == "a64_sub64_flags" and len(args) == 3:
            if not flags_live:
                repl = f"((uint64_t)(({args[1]}) - ({args[2]})))"
            flags_live = False
        elif fn_name == "a64_logic32_flags" and len(args) == 2:
            if not flags_live:
                repl = f"((uint32_t)({args[1]}))"
            flags_live = False
        elif fn_name == "a64_logic64_flags" and len(args) == 2:
            if not flags_live:
                repl = f"((uint64_t)({args[1]}))"
            flags_live = False
        if repl is not None:
            out[idx] = line[: m.start()] + repl + line[close_idx + 1 :]
            eliminated += 1
    return out, eliminated


def _optimize_z80_block_dead_flags(body: List[str]) -> Tuple[List[str], int]:
    """Intra-block backward dead-flag elimination on lifted `janus_z80_cpu_t` lines."""
    out = list(body)
    flags_live = True
    eliminated = 0
    z_read = ("c->f", "z80_daa", "on_import", "return ", "goto ", "if (", "switch (")
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = line.strip()
        if _is_comment_only(s) or s == "c->block_count++;" or "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(tok in s for tok in z_read):
            flags_live = True
            continue
        m_add = re.match(r"^(?P<ind>\s*)z80_add8\(\s*c\s*,\s*(?P<v>[^,]+),\s*0u?\s*\)\s*;$", line)
        if m_add:
            if not flags_live:
                out[idx] = f"{m_add.group('ind')}c->a = (uint8_t)(c->a + ({m_add.group('v').strip()}));"
                eliminated += 1
            flags_live = False
            continue
        m_sub = re.match(r"^(?P<ind>\s*)z80_sub8\(\s*c\s*,\s*(?P<v>[^,]+),\s*0u?\s*,\s*1\s*\)\s*;$", line)
        if m_sub:
            if not flags_live:
                out[idx] = f"{m_sub.group('ind')}c->a = (uint8_t)(c->a - ({m_sub.group('v').strip()}));"
                eliminated += 1
            flags_live = False
            continue
        m_log = re.match(r"^(?P<ind>\s*)z80_(?P<op>and|or|xor)8\(\s*c\s*,\s*(?P<v>[^)]+)\)\s*;$", line)
        if m_log:
            if not flags_live:
                sym = {"and": "&", "or": "|", "xor": "^"}[m_log.group("op")]
                out[idx] = f"{m_log.group('ind')}c->a = (uint8_t)(c->a {sym} ({m_log.group('v').strip()}));"
                eliminated += 1
            flags_live = False
            continue
        if "z80_" in s:
            flags_live = True
    return out, eliminated


def _optimize_scalar_cc_block_dead_flags(body: List[str], field: str) -> Tuple[List[str], int]:
    """Dead scalar condition-code assignment elimination for s390x (`c->cc`), ppc (`c->cr`), sh4 (`c->t_bit`)."""
    out = list(body)
    cc_live = True
    eliminated = 0
    assign_re = re.compile(r"^\s*c->" + re.escape(field) + r"\s*=\s*[^;]+;$")
    tok = f"c->{field}"
    for idx in range(len(out) - 1, -1, -1):
        line = out[idx]
        s = _strip_c_comments(line.strip())
        if _is_comment_only(s) or s == "c->block_count++;" or "janus_harden_bb_gate_fast" in s or "g_janus_harden" in s:
            continue
        if any(b in s for b in ("return ", "goto ", "if (", "switch (", "on_import")):
            cc_live = True
            continue
        if assign_re.match(s) and s.count(tok) == 1:
            if not cc_live:
                out[idx] = "    /* dead-cc eliminated */"
                eliminated += 1
            cc_live = False
            continue
        if tok in s or re.search(r"[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
            cc_live = True
    return out, eliminated


_DIRECT_TAIL_CALL_RE = re.compile(
    r"(?:JANUS_MUSTTAIL\s+)?return\s+(?P<tgt>[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*c\s*\)\s*;"
)


def _optimize_multiblock_natural_loops(
    blocks: List[Tuple[str, str, str, List[str]]],
) -> Tuple[List[Tuple[str, str, str, List[str]]], int, int]:
    """Pass (g+): Detect 2-to-6 block pure-ALU natural loops (H -> B1 -> ... -> H) and fuse body
    blocks into header H with cross-block SSA register promotion and hoisted `--harden` budget.
    """
    bb_map: Dict[str, int] = {fn: idx for idx, (_hdr, fn, _ty, _body) in enumerate(blocks)}
    succs: Dict[str, List[str]] = {fn: [] for _, fn, _, _ in blocks}
    preds: Dict[str, Set[str]] = {fn: set() for _, fn, _, _ in blocks}
    for _hdr, fn, _ty, body in blocks:
        for ln in body:
            for m in _DIRECT_TAIL_CALL_RE.finditer(_strip_c_comments(ln)):
                tgt = m.group("tgt")
                if tgt in bb_map:
                    if tgt not in succs[fn]:
                        succs[fn].append(tgt)
                    preds[tgt].add(fn)

    def _is_pure_loop_bb(body: List[str], isa: str) -> bool:
        btxt = "\n".join(body)
        if any(kw in btxt for kw in ("for (", "while (", "switch (", "do {", "goto ")):
            return False
        harden_n = 0
        blk_n = 0
        for ln in body:
            s = _strip_c_comments(ln.strip())
            if _is_comment_only(s):
                continue
            if _FUSED_GATE_LINE_RE.match(ln):
                harden_n += 1
                continue
            if "janus_harden" in s or "g_janus_harden" in s:
                return False
            if s == "c->block_count++;":
                blk_n += 1
                continue
            if "c->block_count" in s:
                return False
            if any(bad in s for bad in ("mem_", "c->bus", "on_import", "&c->", "c->halted", "x64_r8", "x64_w8", "x64_r16", "x64_w16", "x64_push", "x64_pop", "a64_sp")):
                return False
            if isa in ("x64", "arm64") and ("c->r[" in s or "c->x[" in s):
                return False
        return harden_n <= 1 and blk_n <= 1

    fused_loops = 0
    hoisted_regs_total = 0
    out_blocks = list(blocks)
    consumed: Set[str] = set()

    for idx, (hdr, fn_h, cpu_ty, _body_h) in enumerate(out_blocks):
        if fn_h in consumed:
            continue
        if cpu_ty not in ("janus_x64_cpu_t", "janus_arm64_cpu_t", "janus_mips_cpu_t", "janus_mips_be_cpu_t", "janus_ppc_be_cpu_t", "janus_rv64_cpu_t"):
            continue
        isa = (
            "x64" if cpu_ty == "janus_x64_cpu_t"
            else "arm64" if cpu_ty == "janus_arm64_cpu_t"
            else "mips" if "mips" in cpu_ty
            else "ppc" if "ppc" in cpu_ty
            else "rv64"
        )
        # Dragon Book natural loop detection: only predecessors reachable from fn_h are back-edges
        reach_from_h: Set[str] = {fn_h}
        fstack = list(succs.get(fn_h, ()))
        while fstack:
            u = fstack.pop()
            if u in reach_from_h:
                continue
            reach_from_h.add(u)
            for v in succs.get(u, ()):
                if v not in reach_from_h:
                    fstack.append(v)
        back_preds = [p for p in preds.get(fn_h, ()) if p != fn_h and p in reach_from_h]
        if not back_preds:
            continue
        # Only take candidates where a back-edge predecessor is reachable from fn_h inside <=6 blocks
        loop_nodes: List[str] = [fn_h]
        seen: Set[str] = {fn_h}
        stack = list(back_preds)
        valid_natural = True
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            loop_nodes.append(cur)
            if len(loop_nodes) > 6:
                valid_natural = False
                break
            for p in preds.get(cur, ()):
                if p not in seen:
                    stack.append(p)
        if not valid_natural or len(loop_nodes) < 2:
            continue
        body_set = set(loop_nodes)
        # Single-entry natural loop: every non-header node only entered from within loop_nodes
        if any(not preds.get(nd, set()).issubset(body_set) for nd in loop_nodes[1:]):
            continue
        if any(nd in consumed or out_blocks[bb_map[nd]][2] != cpu_ty or not _is_pure_loop_bb(out_blocks[bb_map[nd]][3], isa) for nd in loop_nodes):
            continue

        is_accessor = isa in ("x64", "arm64")
        if is_accessor:
            reg_pat = re.compile(r"\bx64_(?P<rw>[rw])(?:64|32)\(\s*c\s*,\s*(?P<idx>\d+)\b") if isa == "x64" else re.compile(r"\ba64_(?P<rw>[rw])(?:32)?\(\s*c\s*,\s*(?P<idx>\d+)\b")
            field_name = "r" if isa == "x64" else "x"
            uint_ty = "uint64_t"
            skip_regs: Set[int] = set() if isa == "x64" else {31}
        else:
            field_name, uint_ty, skip_regs = _DIRECT_ARRAY_REG_ISAS[isa]
            arr_pat = re.compile(r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]")
            assign_pat = re.compile(r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)")

        counts: Counter = Counter()
        written: Set[int] = set()
        any_harden = False
        any_blks = False
        gate_halt = "c->halted = 1;"
        for nd in loop_nodes:
            for ln in out_blocks[bb_map[nd]][3]:
                gm = _FUSED_GATE_LINE_RE.match(ln)
                if gm:
                    any_harden = True
                    gate_halt = gm.group("halt").strip()
                    continue
                s = _strip_c_comments(ln.strip())
                if s == "c->block_count++;":
                    any_blks = True
                    continue
                if is_accessor:
                    for rm in reg_pat.finditer(s):
                        ridx = int(rm.group("idx"))
                        if ridx not in skip_regs:
                            counts[ridx] += 1
                            if rm.group("rw") == "w":
                                written.add(ridx)
                else:
                    for rm in arr_pat.finditer(s):
                        ridx = int(rm.group(1))
                        if ridx not in skip_regs:
                            counts[ridx] += 1
                    for wm in assign_pat.finditer(s):
                        ridx = int(wm.group(1))
                        if ridx not in skip_regs:
                            written.add(ridx)

        hot_regs = [r for r, cnt in counts.most_common(12) if cnt >= 2]
        if not hot_regs:
            continue

        # Also hoist c->rflags into local _jmb_rf for pure-ALU x64 multi-block loops
        all_loop_txt = "\n".join(
            _strip_c_comments(ln.strip()) for nd in loop_nodes for ln in out_blocks[bb_map[nd]][3]
        )
        hoist_x64_rf = (
            isa == "x64"
            and "c->rflags" not in all_loop_txt
            and bool(re.search(r"\bx64_(?:add|sub|inc|dec|logic|rol|ror|shl|shr|sar)_flags\b|\bx64_cc_[a-z]+\b", all_loop_txt))
        )

        cached = {r: f"_jmb_r{r}" for r in sorted(hot_regs)}
        dirty = sorted(r for r in hot_regs if r in written)
        flush_parts = [f"c->{field_name}[{r}] = {cached[r]};" for r in dirty]
        if hoist_x64_rf:
            flush_parts.append("c->rflags = _jmb_rf;")
        if any_harden:
            flush_parts.append("g_janus_harden.steps = _jmb_steps;")
        if any_blks:
            flush_parts.append("c->block_count = _jmb_blks;")
        flush_stmt = " ".join(flush_parts)

        new_body: List[str] = []
        if any_harden:
            new_body.append(
                "    if (__builtin_expect("
                "g_janus_harden.last_error != JANUS_HARDEN_OK || "
                "(g_janus_harden.canary_enabled && ("
                "g_janus_harden.frame.head_canary != JANUS_HARDEN_CANARY_VALUE || "
                "g_janus_harden.frame.magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) || "
                "g_janus_harden.frame.tail_canary != (~JANUS_HARDEN_CANARY_VALUE))), 0)) {"
                f" (void)janus_harden_bb_gate_slow(); {gate_halt} return; }}"
            )
            new_body.append("    uint64_t _jmb_steps = g_janus_harden.steps;")
            new_body.append("    const uint64_t _jmb_max = g_janus_harden.max_blocks;")
            new_body.append("    const int _jmb_ben = g_janus_harden.budget_enabled;")
        if any_blks:
            new_body.append("    uint64_t _jmb_blks = c->block_count;")
        for r in sorted(hot_regs):
            new_body.append(f"    {uint_ty} {cached[r]} = c->{field_name}[{r}];")
        if hoist_x64_rf:
            new_body.append("    uint64_t _jmb_rf = c->rflags;")

        for nd_idx, nd in enumerate(loop_nodes):
            new_body.append(f"  _jmb_lbl_{nd_idx}: ;")
            for ln in out_blocks[bb_map[nd]][3]:
                s = ln.strip()
                if any_harden and _FUSED_GATE_LINE_RE.match(ln):
                    new_body.append(
                        f"    if (__builtin_expect(_jmb_ben && _jmb_steps >= _jmb_max, 0)) {{"
                        f" {flush_stmt} (void)janus_harden_bb_gate_slow(); {gate_halt} return; }}"
                    )
                    new_body.append("    if (_jmb_ben) { _jmb_steps++; }")
                    continue
                if any_blks and s == "c->block_count++;":
                    new_body.append("    _jmb_blks++;")
                    continue
                if _is_comment_only(s):
                    new_body.append(ln)
                    continue
                nln = ln
                if is_accessor:
                    nln, _ = _rewrite_regcache_line(nln, cached, isa)
                    if hoist_x64_rf:
                        nln = re.sub(r"\bx64_(add|sub|inc|dec|logic|rol|ror|shl|shr|sar)_flags\(\s*c\s*,", r"janus_x64_in_\1_flags(&_jmb_rf,", nln)
                        nln = re.sub(r"\bx64_cc_(o|b|e|be|s|p|l|le)\(\s*c\s*\)", r"janus_x64_in_cc_\1(_jmb_rf)", nln)
                else:
                    nln = arr_pat.sub(lambda m: cached.get(int(m.group(1)), m.group(0)), nln)

                def _rew_ret(m: re.Match[str]) -> str:
                    mt = m.group("mt") or ""
                    rest = (m.group("rest") or "").strip()
                    mt_call = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*c\s*\)$", rest)
                    if mt_call and mt_call.group(1) in body_set:
                        t_idx = loop_nodes.index(mt_call.group(1))
                        return f"goto _jmb_lbl_{t_idx};"
                    return f"{{ {flush_stmt} {mt}return {rest}; }}" if rest else f"{{ {flush_stmt} return; }}"

                if "return" in nln:
                    nln = _NONSELF_RETURN_RE.sub(_rew_ret, nln)
                new_body.append(nln)

        out_blocks[idx] = (hdr, fn_h, cpu_ty, new_body)
        consumed.update(loop_nodes)
        fused_loops += 1
        hoisted_regs_total += len(hot_regs)

    return out_blocks, fused_loops, hoisted_regs_total


_DIRECT_ARRAY_REG_ISAS: Dict[str, Tuple[str, str, Set[int]]] = {
    # isa: (struct_field, c_uint_type, hardwired_or_special_skip_indices)
    "x86": ("r", "uint32_t", {4}),          # keep ESP untouched when push/pop may run
    "arm32": ("r", "uint32_t", {13, 15}),   # keep SP/PC direct
    "mips": ("gpr", "uint64_t", {0}),       # $zero is hardwired 0
    "ppc": ("gpr", "uint32_t", set()),
    "rv64": ("x", "uint64_t", {0}),         # x0 is hardwired 0
    "sh4": ("r", "uint32_t", {15}),         # keep R15 SP direct
}


def _is_safe_regcache_line(s: str, isa: str) -> bool:
    """Return True iff `s` never aliases or passes `c` outside whitelisted full-register accessors."""
    if _is_comment_only(s):
        return True
    s = _strip_c_comments(s)
    if s in ("{", "}") or s.count("{") != s.count("}"):
        return False
    for bad in (
        "return ", "return;", "goto ", "if (", "else", "for (", "while (", "switch (",
        "on_import", "janus_harden", "g_janus_harden", "c->block_count", "c->halted",
        "c->rip", "c->eip", "c->pc", "c->sp", "c->rflags", "c->eflags", "c->nzcv", "c->cpsr",
        "&c->",
    ):
        if bad in s:
            return False
    if isa == "x64":
        if "c->r[" in s or "c->x[" in s:
            return False
        for bad in ("x64_r8", "x64_w8", "x64_r16", "x64_w16", "x64_push", "x64_pop"):
            if bad in s:
                return False
        # Flag helpers and condition-code checks only access c->rflags, never c->r[0..15]
        if re.search(
            r"\b(?!x64_[rw](?:64|32)\b|x64_(?:add|sub|logic|inc|dec|shl|shr|sar|rol|ror)_flags\b|x64_cc_[a-z]+\b|janus_x64_nf_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]",
            s,
        ):
            return False
    elif isa == "arm64":
        if "c->r[" in s or "c->x[" in s:
            return False
        if "a64_sp" in s:
            return False
        if re.search(
            r"\b(?!a64_[rw](?:32)?\b|a64_(?:add|sub|sbc|logic)(?:32|64)_flags\b|a64_cond\b)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]",
            s,
        ):
            return False
    elif isa in _DIRECT_ARRAY_REG_ISAS:
        # Reject any function call taking `c` directly (except pure flagless helpers)
        if re.search(r"\b(?!janus_[a-z0-9]+_nf_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]", s):
            return False
        if isa == "x86" and any(b in s for b in ("X86_E", "x86_r8", "x86_w8", "x86_r16", "x86_w16", "x86_push", "x86_pop")):
            return False
    else:
        return False
    return True


def _optimize_direct_array_reg_cache(body: List[str], isa: str) -> Tuple[List[str], int, int]:
    """Promote hot direct `c->field[k]` accesses to C locals across pure ALU spans."""
    field_name, uint_ty, skip_regs = _DIRECT_ARRAY_REG_ISAS[isa]
    arr_pat = re.compile(r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]")
    assign_pat = re.compile(r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)")

    out: List[str] = []
    n = len(body)
    i = 0
    span_id = 0
    total_saved = 0
    did_cache = False

    while i < n:
        if not _is_safe_regcache_line(body[i].strip(), isa):
            out.append(body[i])
            i += 1
            continue
        start = i
        while i < n and _is_safe_regcache_line(body[i].strip(), isa):
            i += 1
        span = body[start:i]

        counts: Counter = Counter()
        written: Set[int] = set()
        for ln in span:
            s = _strip_c_comments(ln.strip())
            if _is_comment_only(s):
                continue
            for rm in arr_pat.finditer(s):
                ridx = int(rm.group(1))
                if ridx not in skip_regs:
                    counts[ridx] += 1
            for wm in assign_pat.finditer(s):
                ridx = int(wm.group(1))
                if ridx not in skip_regs:
                    written.add(ridx)

        hot_regs = [r for r, cnt in counts.most_common(12) if cnt >= 2]
        if not hot_regs:
            out.extend(span)
            continue

        span_id += 1
        cached = {r: f"_jrc{span_id}_{r}" for r in sorted(hot_regs)}
        rewritten_span: List[str] = []
        span_accesses = 0
        for ln in span:
            s = ln.strip()
            if _is_comment_only(s):
                rewritten_span.append(ln)
                continue
            def _repl_arr(m: re.Match[str]) -> str:
                nonlocal span_accesses
                ridx = int(m.group(1))
                var = cached.get(ridx)
                if not var:
                    return m.group(0)
                span_accesses += 1
                return var
            rewritten_span.append(arr_pat.sub(_repl_arr, ln))

        dirty_hot = sorted(r for r in hot_regs if r in written)
        overhead = len(hot_regs) + len(dirty_hot)
        if span_accesses > overhead:
            for r in sorted(hot_regs):
                out.append(f"    {uint_ty} {cached[r]} = c->{field_name}[{r}];")
            out.extend(rewritten_span)
            for r in dirty_hot:
                out.append(f"    c->{field_name}[{r}] = {cached[r]};")
            total_saved += span_accesses - overhead
            did_cache = True
        else:
            out.extend(span)

    return out, total_saved, (1 if did_cache else 0)


_FUSED_GATE_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]*)if\s*\(__builtin_expect\(janus_harden_bb_gate_fast\(\)\s*!=\s*JANUS_HARDEN_OK,\s*0\)\)\s*\{\s*(?P<halt>[^}]+?)\s*return;\s*\}$"
)
_NONSELF_RETURN_RE = re.compile(r"(?P<mt>(?:JANUS_MUSTTAIL\s+)?)return(?P<rest>[^;]*);")


def _optimize_self_loop_bb(fn_name: str, body: List[str], cpu_ty: str) -> Tuple[List[str], int, int]:
    """Pass (g): Lower single-block tail-recursive self-loops into native `for (;;)` loops
    with multi-ISA loop-header SSA register promotion and pure-ALU budget hoisting.

    Preserves every `--harden` invariant (stack canary `-11`, loop-budget `-15`, CFI, MMIO)
    with bit-identical trap iteration and state, while keeping hot GPRs and loop counters in
    C/WASM locals across back-edges across x64, arm64, mips, ppc, rv64, x86, arm32, and sh4.
    """
    self_call_pat = re.compile(
        r"(?:JANUS_MUSTTAIL\s+)?return\s+" + re.escape(fn_name) + r"\s*\(\s*c\s*\)\s*;"
    )
    body_text = "\n".join(body)
    if not self_call_pat.search(body_text):
        return body, 0, 0
    # Conservative: never rewrite if body contains an inner loop or switch that could hijack `continue;`
    if any(kw in body_text for kw in ("for (", "while (", "switch (", "do {")):
        return body, 0, 0

    rewritten: List[str] = ["    for (;;) {"]
    for ln in body:
        rewritten.append("    " + self_call_pat.sub("continue;", ln))
    rewritten.append("    }")

    # Determine ISA promotion mode
    _LOOP_DIRECT_MAP = {
        "janus_x86_cpu_t": "x86",
        "janus_arm32_cpu_t": "arm32",
        "janus_mips_cpu_t": "mips",
        "janus_mips_be_cpu_t": "mips",
        "janus_ppc_cpu_t": "ppc",
        "janus_ppc_be_cpu_t": "ppc",
        "janus_rv64_cpu_t": "rv64",
        "janus_sh4_cpu_t": "sh4",
    }
    is_accessor_isa = cpu_ty in ("janus_x64_cpu_t", "janus_arm64_cpu_t")
    is_direct_isa = cpu_ty in _LOOP_DIRECT_MAP
    if not (is_accessor_isa or is_direct_isa):
        return rewritten, 1, 0

    isa = (
        ("x64" if cpu_ty == "janus_x64_cpu_t" else "arm64")
        if is_accessor_isa
        else _LOOP_DIRECT_MAP[cpu_ty]
    )

    if is_accessor_isa:
        reg_pat = (
            re.compile(r"\bx64_(?P<rw>[rw])(?:64|32)\(\s*c\s*,\s*(?P<idx>\d+)\b")
            if isa == "x64"
            else re.compile(r"\ba64_(?P<rw>[rw])(?:32)?\(\s*c\s*,\s*(?P<idx>\d+)\b")
        )
        field_name = "r" if isa == "x64" else "x"
        uint_ty = "uint64_t"
        skip_regs: Set[int] = set() if isa == "x64" else {31}
        allowed_c_call_re = (
            re.compile(
                r"\b(?!x64_[rw](?:64|32)\b|x64_(?:add|sub|logic|inc|dec|shl|shr|sar|rol|ror)_flags\b|x64_cc_[a-z]+\b|janus_x64_nf_)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]"
            )
            if isa == "x64"
            else re.compile(
                r"\b(?!a64_[rw](?:32)?\b|a64_(?:add|sub|sbc|logic)(?:32|64)_flags\b|a64_cond\b)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]"
            )
        )
    else:
        field_name, uint_ty, skip_regs = _DIRECT_ARRAY_REG_ISAS[isa]
        arr_pat = re.compile(r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]")
        assign_pat = re.compile(
            r"\bc->" + re.escape(field_name) + r"\[\s*(\d+)\s*\]\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)"
        )
        allowed_c_call_re = re.compile(
            r"\b(?!janus_[a-z0-9]+_nf_|x86_(?:add|sub|logic|inc|dec)_flags\b|x86_cc_[a-z]+\b|a32_(?:add|sub|logic)_flags\b|a32_cond_[a-z]+\b)[A-Za-z_][A-Za-z0-9_]*\(\s*c\s*[,)]"
        )

    # Scan entire loop body to verify strictly pure-ALU + control-flow safety
    can_hoist = True
    counts: Counter = Counter()
    written: Set[int] = set()
    fused_gate_idx: Optional[int] = None
    fused_gate_halt: str = "c->halted = 1;"
    harden_line_count = 0
    block_count_line_count = 0
    hoist_ctr = False
    ctr_written = False
    hoist_pc = False
    pc_read = False
    brace_depth = 0

    for idx, ln in enumerate(body):
        raw_s = ln.strip()
        if _is_comment_only(raw_s):
            continue
        s = _strip_c_comments(raw_s)
        brace_depth += s.count("{") - s.count("}")
        if brace_depth < 0:
            can_hoist = False
            break
        gm = _FUSED_GATE_LINE_RE.match(ln)
        if gm:
            harden_line_count += 1
            fused_gate_idx = idx
            fused_gate_halt = gm.group("halt").strip()
            continue
        if "janus_harden" in s or "g_janus_harden" in s:
            can_hoist = False
            break
        if s == "c->block_count++;":
            block_count_line_count += 1
            continue
        if "c->block_count" in s:
            can_hoist = False
            break
        # Reject any memory/bus/import/address-taking/goto/sub-reg aliasing inside the loop
        for bad in (
            "mem_", "c->bus", "on_import", "goto ", "&c->", "c->halted",
            "x64_r8", "x64_w8", "x64_r16", "x64_w16", "x64_push", "x64_pop",
            "a64_sp",
        ):
            if bad in s:
                can_hoist = False
                break
        if not can_hoist:
            break
        if is_accessor_isa and ("c->r[" in s or "c->x[" in s):
            can_hoist = False
            break
        if isa == "x86" and any(b in s for b in ("X86_E", "x86_r8", "x86_w8", "x86_r16", "x86_w16", "x86_push", "x86_pop")):
            can_hoist = False
            break

        # Strip out self-call and exit tail-calls before checking for unknown `fn(c, ...)` calls
        s_check = self_call_pat.sub("continue;", s)
        s_check = _NONSELF_RETURN_RE.sub("return;", s_check)
        if allowed_c_call_re.search(s_check):
            can_hoist = False
            break

        # Track register usage across the line (on both ALU and branch lines!)
        if is_accessor_isa:
            for rm in reg_pat.finditer(s_check):
                ridx = int(rm.group("idx"))
                if ridx not in skip_regs:
                    counts[ridx] += 1
                    if rm.group("rw") == "w":
                        written.add(ridx)
        else:
            for rm in arr_pat.finditer(s_check):
                ridx = int(rm.group(1))
                if ridx not in skip_regs:
                    counts[ridx] += 1
            for wm in assign_pat.finditer(s_check):
                ridx = int(wm.group(1))
                if ridx not in skip_regs:
                    written.add(ridx)
            if isa == "ppc" and "c->ctr" in s_check:
                hoist_ctr = True
                if re.search(r"\bc->ctr\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", s_check):
                    ctr_written = True
            if "c->pc" in s_check:
                hoist_pc = True
                # Detect any read of c->pc (occurrence not directly on LHS of `=`)
                for pm in re.finditer(r"\bc->pc\b", s_check):
                    after = s_check[pm.end():].lstrip()
                    if not (after.startswith("=") and not after.startswith("==")):
                        pc_read = True

    if brace_depth != 0:
        can_hoist = False

    hot_regs = [r for r, cnt in counts.most_common(14) if cnt >= 1]
    if not (can_hoist and (hot_regs or hoist_ctr)):
        return rewritten, 1, 0

    hoist_harden = (harden_line_count == 1 and fused_gate_idx is not None)
    hoist_blks = (block_count_line_count == 1)
    # Only hoist c->pc when it is purely written inside the loop (e.g. MIPS/PPC back-edge PC store)
    hoist_pc = hoist_pc and (not pc_read) and is_direct_isa

    # Hoist local condition flags for pure-ALU x64 / arm64 self-loops so the loop terminator's
    # flag write + condition branch stay 100% in C/WASM locals with zero NOINLINE helper calls!
    body_joined = "\n".join(_strip_c_comments(ln.strip()) for ln in body)
    hoist_x64_rf = (
        isa == "x64"
        and "c->rflags" not in body_joined
        and bool(re.search(r"\bx64_(?:add|sub|inc|dec|logic|rol|ror|shl|shr|sar)_flags\b|\bx64_cc_[a-z]+\b", body_joined))
    )
    hoist_a64_nzcv = (
        isa == "arm64"
        and "c->nzcv" not in body_joined
        and "a64_sbc" not in body_joined
        and bool(re.search(r"\ba64_(?:add|sub|logic)(?:32|64)_flags\b|\ba64_cond\b", body_joined))
    )

    cached = {r: f"_jlh_{r}" for r in sorted(hot_regs)}
    dirty = sorted(r for r in hot_regs if r in written)
    flush_parts: List[str] = [f"c->{field_name}[{r}] = {cached[r]};" for r in dirty]
    if hoist_x64_rf:
        flush_parts.append("c->rflags = _jlh_rf;")
    if hoist_a64_nzcv:
        flush_parts.append("c->nzcv = _jlh_nzcv;")
    if hoist_ctr and ctr_written:
        flush_parts.append("c->ctr = _jlh_ctr;")
    if hoist_pc:
        flush_parts.append("c->pc = _jlh_pc;")
    if hoist_harden:
        flush_parts.append("g_janus_harden.steps = _jl_steps;")
    if hoist_blks:
        flush_parts.append("c->block_count = _jl_blks;")
    flush_stmt = " ".join(flush_parts)

    hoisted_body: List[str] = []
    if hoist_harden:
        # Check pre-existing fault and stack canaries ONCE on loop entry (pure-ALU loop cannot
        # modify g_janus_harden.frame or last_error, so bit-identical `-11` trap semantics hold).
        hoisted_body.append(
            "    if (__builtin_expect("
            "g_janus_harden.last_error != JANUS_HARDEN_OK || "
            "(g_janus_harden.canary_enabled && ("
            "g_janus_harden.frame.head_canary != JANUS_HARDEN_CANARY_VALUE || "
            "g_janus_harden.frame.magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) || "
            "g_janus_harden.frame.tail_canary != (~JANUS_HARDEN_CANARY_VALUE))), 0)) {"
            f" (void)janus_harden_bb_gate_slow(); {fused_gate_halt} return; }}"
        )
        hoisted_body.append("    uint64_t _jl_steps = g_janus_harden.steps;")
        hoisted_body.append("    const uint64_t _jl_max = g_janus_harden.max_blocks;")
        hoisted_body.append("    const int _jl_ben = g_janus_harden.budget_enabled;")
    if hoist_blks:
        hoisted_body.append("    uint64_t _jl_blks = c->block_count;")
    for r in sorted(hot_regs):
        hoisted_body.append(f"    {uint_ty} {cached[r]} = c->{field_name}[{r}];")
    if hoist_x64_rf:
        hoisted_body.append("    uint64_t _jlh_rf = c->rflags;")
    if hoist_a64_nzcv:
        hoisted_body.append("    uint32_t _jlh_nzcv = c->nzcv;")
    if hoist_ctr:
        hoisted_body.append("    uint32_t _jlh_ctr = c->ctr;")
    if hoist_pc:
        hoisted_body.append("    __typeof__(c->pc) _jlh_pc = c->pc;")

    hoisted_body.append("    for (;;) {")
    for idx, ln in enumerate(body):
        s = ln.strip()
        if hoist_harden and idx == fused_gate_idx:
            hoisted_body.append(
                f"        if (__builtin_expect(_jl_ben && _jl_steps >= _jl_max, 0)) {{"
                f" {flush_stmt} (void)janus_harden_bb_gate_slow(); {fused_gate_halt} return; }}"
            )
            hoisted_body.append("        if (_jl_ben) { _jl_steps++; }")
            continue
        if hoist_blks and s == "c->block_count++;":
            hoisted_body.append("        _jl_blks++;")
            continue
        if _is_comment_only(s):
            hoisted_body.append("    " + ln)
            continue

        # 1. Lower self-call to `continue;`
        new_ln = self_call_pat.sub("continue;", ln)

        # 2. Rewrite cached registers & local condition flags across the line
        if is_accessor_isa:
            new_ln, _ = _rewrite_regcache_line(new_ln, cached, isa)
            if hoist_x64_rf:
                new_ln = re.sub(r"\bx64_(add|sub|inc|dec|logic|rol|ror|shl|shr|sar)_flags\(\s*c\s*,", r"janus_x64_in_\1_flags(&_jlh_rf,", new_ln)
                new_ln = re.sub(r"\bx64_cc_(o|b|e|be|s|p|l|le)\(\s*c\s*\)", r"janus_x64_in_cc_\1(_jlh_rf)", new_ln)
            if hoist_a64_nzcv:
                new_ln = re.sub(r"\ba64_(add|sub|logic)(32|64)_flags\(\s*c\s*,", r"janus_a64_in_\1\2_flags(&_jlh_nzcv,", new_ln)
                new_ln = re.sub(r"\ba64_cond\(\s*c\s*,", "janus_a64_in_cond(_jlh_nzcv,", new_ln)
        else:
            def _repl_arr_loop(m: re.Match[str]) -> str:
                var = cached.get(int(m.group(1)))
                return var if var else m.group(0)

            new_ln = arr_pat.sub(_repl_arr_loop, new_ln)
            if hoist_ctr:
                new_ln = re.sub(r"\bc->ctr\b", "_jlh_ctr", new_ln)
            if hoist_pc:
                new_ln = re.sub(r"\bc->pc\b", "_jlh_pc", new_ln)

        # 3. Flush dirty locals + steps + block_count right before EVERY non-self `return`
        if flush_stmt and "return" in new_ln:
            def _wrap_ret(m: re.Match[str]) -> str:
                mt = m.group("mt") or ""
                rest = m.group("rest") or ""
                return f"{{ {flush_stmt} {mt}return{rest}; }}"

            new_ln = _NONSELF_RETURN_RE.sub(_wrap_ret, new_ln)

        hoisted_body.append("    " + new_ln)

    hoisted_body.append("    }")
    hoisted_count = len(hot_regs) + (1 if hoist_ctr else 0)
    return hoisted_body, 1, hoisted_count


def _rewrite_regcache_line(line: str, cached: Dict[int, str], isa: str) -> Tuple[str, int]:
    """Rewrite full-width register reads and writes in a single line using balanced-paren parsing."""
    if isa == "x64":
        r64_fn, r32_fn, w64_fn, w32_fn = "x64_r64", "x64_r32", "x64_w64", "x64_w32"
    else:
        r64_fn, r32_fn, w64_fn, w32_fn = "a64_r", "a64_r32", "a64_w", "a64_w32"

    accesses = 0
    s = line
    # 1. Replace reads first (simple constant-index calls with no nested commas)
    for rfn, is32 in ((r64_fn, False), (r32_fn, True)):
        pat = re.compile(r"\b" + rfn + r"\(\s*c\s*,\s*(\d+)\s*\)")

        def _repl_r(m: re.Match[str], _is32: bool = is32) -> str:
            nonlocal accesses
            reg = int(m.group(1))
            var = cached.get(reg)
            if not var:
                return m.group(0)
            accesses += 1
            return f"((uint32_t){var})" if _is32 else var

        s = pat.sub(_repl_r, s)

    # 2. Replace writes with balanced-paren value expressions
    for wfn, is32 in ((w64_fn, False), (w32_fn, True)):
        pat = re.compile(r"\b" + wfn + r"\(\s*c\s*,\s*(\d+)\s*,")
        pos = 0
        while True:
            m = pat.search(s, pos)
            if not m:
                break
            reg = int(m.group(1))
            var = cached.get(reg)
            if not var:
                pos = m.end()
                continue
            open_idx = s.find("(", m.start())
            close_idx, args = _find_call_span(s, open_idx)
            if close_idx < 0 or len(args) != 3:
                pos = m.end()
                continue
            val_expr = args[2]
            repl = (
                f"({var} = (uint64_t)(uint32_t)({val_expr}))"
                if is32
                else f"({var} = (uint64_t)({val_expr}))"
            )
            s = s[: m.start()] + repl + s[close_idx + 1 :]
            accesses += 1
            pos = m.start() + len(repl)

    return s, accesses


def _optimize_block_reg_cache(body: List[str], isa: str) -> Tuple[List[str], int, int]:
    """Promote hot `c->r[k]` / `c->x[k]` registers to C locals across pure ALU spans."""
    if isa == "x64":
        reg_pat = re.compile(r"\bx64_(?P<rw>[rw])(?:64|32)\(\s*c\s*,\s*(?P<idx>\d+)\b")
        field_name = "r"
        skip_regs: Set[int] = set()
    elif isa == "arm64":
        reg_pat = re.compile(r"\ba64_(?P<rw>[rw])(?:32)?\(\s*c\s*,\s*(?P<idx>\d+)\b")
        field_name = "x"
        skip_regs = {31}  # XZR / WZR is hardwired zero
    else:
        return body, 0, 0

    out: List[str] = []
    n = len(body)
    i = 0
    span_id = 0
    total_saved = 0
    did_cache = False

    while i < n:
        if not _is_safe_regcache_line(body[i].strip(), isa):
            out.append(body[i])
            i += 1
            continue

        start = i
        while i < n and _is_safe_regcache_line(body[i].strip(), isa):
            i += 1
        span = body[start:i]

        counts: Counter = Counter()
        written: Set[int] = set()
        for ln in span:
            s = _strip_c_comments(ln.strip())
            if _is_comment_only(s):
                continue
            for rm in reg_pat.finditer(s):
                ridx = int(rm.group("idx"))
                if ridx in skip_regs:
                    continue
                counts[ridx] += 1
                if rm.group("rw") == "w":
                    written.add(ridx)

        hot_regs = [r for r, cnt in counts.most_common(12) if cnt >= 2]
        if not hot_regs:
            out.extend(span)
            continue

        span_id += 1
        cached = {r: f"_jrc{span_id}_{r}" for r in sorted(hot_regs)}
        rewritten_span: List[str] = []
        span_accesses = 0
        for ln in span:
            s = ln.strip()
            if _is_comment_only(s):
                rewritten_span.append(ln)
                continue
            new_ln, acc = _rewrite_regcache_line(ln, cached, isa)
            rewritten_span.append(new_ln)
            span_accesses += acc

        # Net saved pointer accesses = promoted accesses minus 1 entry load per reg minus 1 exit store per dirty reg
        dirty_hot = sorted(r for r in hot_regs if r in written)
        overhead = len(hot_regs) + len(dirty_hot)
        if span_accesses > overhead:
            for r in sorted(hot_regs):
                out.append(f"    uint64_t {cached[r]} = c->{field_name}[{r}];")
            out.extend(rewritten_span)
            for r in dirty_hot:
                out.append(f"    c->{field_name}[{r}] = {cached[r]};")
            total_saved += span_accesses - overhead
            did_cache = True
        else:
            out.extend(span)

    return out, total_saved, (1 if did_cache else 0)


def optimize_lifted_c_dead_flags_and_regs(
    c_source: str,
    *,
    enable_dead_flags: bool = True,
    enable_reg_cache: bool = True,
    enable_self_loops: bool = True,
) -> Tuple[str, Dict[str, int]]:
    """Run Pass (f) & Pass (g): multi-ISA dead-flag elimination, block-local register caching,
    and single-block self-loop lowering / loop-header register promotion on lifted C.

    Strictly preserves all `--harden` guards (canary, bounds, CFI, MMIO, fuel) and flushes
    cached registers before every control transfer, helper call, or hardening gate.
    """
    lines = c_source.splitlines()
    out_lines: List[str] = []
    dead_flags_total = 0
    reg_loads_total = 0
    reg_blocks_total = 0
    self_loops_total = 0
    loop_regs_total = 0
    need_x64_nf_helpers = False
    need_x86_nf_helpers = False
    need_a64_local_flags = False

    _DIRECT_CPU_MAP = {
        "janus_x86_cpu_t": "x86",
        "janus_arm32_cpu_t": "arm32",
        "janus_mips_cpu_t": "mips",
        "janus_mips_be_cpu_t": "mips",
        "janus_ppc_cpu_t": "ppc",
        "janus_ppc_be_cpu_t": "ppc",
        "janus_rv64_cpu_t": "rv64",
        "janus_sh4_cpu_t": "sh4",
    }

    # Two-phase pass over lifted C: first collect all BB segments so Pass (g+) can inspect
    # inter-block natural loops cleanly, then run per-block dead-flag, self-loop, and reg-cache passes.
    segments: List[Tuple[str, Any]] = []  # ("raw", line) | ("bb", bb_index)
    bb_list: List[Tuple[str, str, str, List[str]]] = []

    n = len(lines)
    i = 0
    while i < n:
        ln = lines[i]
        m = _BB_FN_HEADER_RE.match(ln)
        if not m:
            segments.append(("raw", ln))
            i += 1
            continue
        fn_name = m.group("fn")
        cpu_ty = m.group("ty")
        body_start = i + 1
        j = body_start
        while j < n and lines[j] != "}":
            j += 1
        if j >= n:
            for rem in lines[i:]:
                segments.append(("raw", rem))
            break
        body = lines[body_start:j]
        if enable_dead_flags:
            if cpu_ty == "janus_x64_cpu_t":
                body, df = _optimize_x64_block_dead_flags(body)
                if df > 0:
                    dead_flags_total += df
                    need_x64_nf_helpers = True
            elif cpu_ty == "janus_x86_cpu_t":
                body, df = _optimize_x86_block_dead_flags(body)
                if df > 0:
                    dead_flags_total += df
                    need_x86_nf_helpers = True
            elif cpu_ty == "janus_pdp11_cpu_t":
                body, df = _optimize_pdp11_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_arm64_cpu_t":
                body, df = _optimize_arm64_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_arm32_cpu_t":
                body, df = _optimize_arm32_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_m68k_cpu_t":
                body, df = _optimize_m68k_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_6502_cpu_t":
                body, df = _optimize_6502_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_z80_cpu_t":
                body, df = _optimize_z80_block_dead_flags(body)
                dead_flags_total += df
            elif cpu_ty == "janus_s390x_cpu_t":
                body, df = _optimize_scalar_cc_block_dead_flags(body, "cc")
                dead_flags_total += df
            elif cpu_ty in ("janus_ppc_cpu_t", "janus_ppc_be_cpu_t"):
                body, df = _optimize_scalar_cc_block_dead_flags(body, "cr")
                dead_flags_total += df
            elif cpu_ty == "janus_sh4_cpu_t":
                body, df = _optimize_scalar_cc_block_dead_flags(body, "t_bit")
                dead_flags_total += df

        segments.append(("bb", len(bb_list)))
        bb_list.append((ln, fn_name, cpu_ty, body))
        i = j + 1

    multiblock_loops_total = 0
    multiblock_regs_total = 0
    if enable_self_loops and len(bb_list) >= 2:
        bb_list, multiblock_loops_total, multiblock_regs_total = _optimize_multiblock_natural_loops(bb_list)

    for seg_kind, seg_val in segments:
        if seg_kind == "raw":
            out_lines.append(seg_val)
            continue
        ln, fn_name, cpu_ty, body = bb_list[seg_val]
        already_fused = any("_jmb_lbl_" in _l for _l in body)
        if already_fused and cpu_ty == "janus_x64_cpu_t" and any("janus_x64_in_" in _l for _l in body):
            need_x64_nf_helpers = True
        hoisted = 0
        if enable_self_loops and not already_fused:
            body, loop_lowered, hoisted = _optimize_self_loop_bb(fn_name, body, cpu_ty)
            self_loops_total += loop_lowered
            loop_regs_total += hoisted
            if hoisted > 0:
                if cpu_ty == "janus_x64_cpu_t" and any("janus_x64_in_" in _l for _l in body):
                    need_x64_nf_helpers = True
                elif cpu_ty == "janus_arm64_cpu_t" and any("janus_a64_in_" in _l for _l in body):
                    need_a64_local_flags = True

        if enable_reg_cache and hoisted == 0 and not already_fused:
            if cpu_ty in ("janus_x64_cpu_t", "janus_arm64_cpu_t"):
                isa = "x64" if cpu_ty == "janus_x64_cpu_t" else "arm64"
                body, saved, blk = _optimize_block_reg_cache(body, isa)
                reg_loads_total += saved
                reg_blocks_total += blk
            elif cpu_ty in _DIRECT_CPU_MAP:
                body, saved, blk = _optimize_direct_array_reg_cache(body, _DIRECT_CPU_MAP[cpu_ty])
                reg_loads_total += saved
                reg_blocks_total += blk

        out_lines.append(ln)
        out_lines.extend(body)
        out_lines.append("}")

    result = "\n".join(out_lines) + ("\n" if c_source.endswith("\n") else "")
    if need_x64_nf_helpers and "JANUS_V13_NOFLAG_HELPERS_DEFINED" not in result:
        anchor = "#endif /* JANUS_X64_RUNTIME_DEFINED */"
        if anchor in result:
            result = result.replace(anchor, anchor + _NOFLAG_X64_HELPERS_C, 1)
        else:
            first_bb = _BB_FN_HEADER_RE.search(result)
            if first_bb:
                result = result[: first_bb.start()] + _NOFLAG_X64_HELPERS_C + "\n" + result[first_bb.start() :]
            else:
                result = _NOFLAG_X64_HELPERS_C + "\n" + result

    if need_x86_nf_helpers and "JANUS_V14_X86_NOFLAG_HELPERS_DEFINED" not in result:
        first_bb = _BB_FN_HEADER_RE.search(result)
        if first_bb:
            result = result[: first_bb.start()] + _NOFLAG_X86_HELPERS_C + "\n" + result[first_bb.start() :]
        else:
            result = _NOFLAG_X86_HELPERS_C + "\n" + result

    if need_a64_local_flags and "JANUS_V15_A64_LOCAL_FLAGS_DEFINED" not in result:
        first_bb = _BB_FN_HEADER_RE.search(result)
        if first_bb:
            result = result[: first_bb.start()] + _LOCAL_ARM64_FLAG_HELPERS_C + "\n" + result[first_bb.start() :]
        else:
            result = _LOCAL_ARM64_FLAG_HELPERS_C + "\n" + result

    return result, {
        "dead_flags_eliminated": dead_flags_total,
        "reg_loads_cached": reg_loads_total,
        "reg_blocks_cached": reg_blocks_total,
        "self_loops_lowered": self_loops_total,
        "loop_regs_hoisted": loop_regs_total,
        "multiblock_loops_hoisted": multiblock_loops_total,
        "multiblock_loop_regs_hoisted": multiblock_regs_total,
    }


# ---------------------------------------------------------------------------
# Pass (h): Auto-Vectorizing WebAssembly SIMD128 (`v128`) XMM Lane Lowering
# ---------------------------------------------------------------------------
_SIMD128_BITWISE_RE = re.compile(
    r"\{\s*uint64_t\s+_lo\s*=\s*(?P<lo>[^,]+),\s*_hi\s*=\s*(?P<hi>[^;]+);\s*"
    r"janus_x64_xmm_lo\[(?P<d>\d+)\]\s*(?P<op>\^=|&=|\|=)\s*_lo;\s*"
    r"janus_x64_xmm_hi\[(?P=d)\]\s*(?P=op)\s*_hi;\s*\}"
)
_SIMD128_ANDNOT_RE = re.compile(
    r"\{\s*uint64_t\s+_lo\s*=\s*(?P<lo>[^,]+),\s*_hi\s*=\s*(?P<hi>[^;]+);\s*"
    r"janus_x64_xmm_lo\[(?P<d>\d+)\]\s*=\s*\(~janus_x64_xmm_lo\[(?P=d)\]\)\s*&\s*_lo;\s*"
    r"janus_x64_xmm_hi\[(?P=d)\]\s*=\s*\(~janus_x64_xmm_hi\[(?P=d)\]\)\s*&\s*_hi;\s*\}"
)
_SIMD128_F32X4_RE = re.compile(
    r"\{\s*uint64_t\s+_slo\s*=\s*(?P<lo>[^,]+),\s*_shi\s*=\s*(?P<hi>[^;]+);\s*"
    r"for\s*\(unsigned\s+_l\s*=\s*0u;\s*_l\s*<\s*4u;\s*\+\+_l\)\s*\{\s*"
    r"uint32_t\s+_bu\s*=\s*\(uint32_t\)\(\(\(_l\s*<\s*2u\)\s*\?\s*_slo\s*:\s*_shi\)\s*>>\s*\(\(_l\s*&\s*1u\)\s*\*\s*32u\)\);\s*"
    r"float\s+_a\s*=\s*x64_u32_f32\(x64_xmm_r32\((?P<d>\d+)u,\s*_l\)\),\s*_b\s*=\s*x64_u32_f32\(_bu\);\s*"
    r"x64_xmm_w32\((?P=d)u,\s*_l,\s*x64_f32_u32\((?P<expr>[^;]+)\)\);\s*\}\s*\}"
)
_SIMD128_F64X2_RE = re.compile(
    r"\{\s*uint64_t\s+_slo\s*=\s*(?P<lo>[^,]+),\s*_shi\s*=\s*(?P<hi>[^;]+);\s*"
    r"double\s+_a\s*=\s*x64_u64_f64\(janus_x64_xmm_lo\[(?P<d>\d+)\]\),\s*_b\s*=\s*x64_u64_f64\(_slo\);\s*"
    r"janus_x64_xmm_lo\[(?P=d)\]\s*=\s*x64_f64_u64\((?P<expr>[^;]+)\);\s*"
    r"_a\s*=\s*x64_u64_f64\(janus_x64_xmm_hi\[(?P=d)\]\);\s*_b\s*=\s*x64_u64_f64\(_shi\);\s*"
    r"janus_x64_xmm_hi\[(?P=d)\]\s*=\s*x64_f64_u64\((?P=expr)\);\s*\}"
)
_SIMD128_I32X4_RE = re.compile(
    r"\{\s*uint64_t\s+_slo\s*=\s*(?P<lo>[^,]+),\s*_shi\s*=\s*(?P<hi>[^;]+);\s*"
    r"for\s*\(unsigned\s+_l\s*=\s*0u;\s*_l\s*<\s*4u;\s*\+\+_l\)\s*\{\s*"
    r"uint32_t\s+(?P<bv>_bu|_b)\s*=\s*\(uint32_t\)\(\(\(_l\s*<\s*2u\)\s*\?\s*_slo\s*:\s*_shi\)\s*>>\s*\(\(_l\s*&\s*1u\)\s*\*\s*32u\)\);\s*"
    r"x64_xmm_w32\((?P<d>\d+)u,\s*_l,\s*\(uint32_t\)\(x64_xmm_r32\((?P=d)u,\s*_l\)\s*(?P<sym>[+\-*])\s*(?P=bv)\)\);\s*\}\s*\}"
)
_SIMD128_I64X2_RE = re.compile(
    r"\{\s*uint64_t\s+(?P<lv>_slo|_lo)\s*=\s*(?P<lo>[^,]+),\s*(?P<hv>_shi|_hi)\s*=\s*(?P<hi>[^;]+);\s*"
    r"janus_x64_xmm_lo\[(?P<d>\d+)\]\s*=\s*(?:\(uint64_t\)\()?janus_x64_xmm_lo\[(?P=d)\]\s*(?P<sym>[+\-])\s*(?P=lv)\)?;\s*"
    r"janus_x64_xmm_hi\[(?P=d)\]\s*=\s*(?:\(uint64_t\)\()?janus_x64_xmm_hi\[(?P=d)\]\s*(?P=sym)\s*(?P=hv)\)?;\s*\}"
)
_SIMD128_I16X8_RE = re.compile(
    r"\{\s*uint64_t\s+_slo\s*=\s*(?P<lo>[^,]+),\s*_shi\s*=\s*(?P<hi>[^,]+),\s*_rlo\s*=\s*0ull,\s*_rhi\s*=\s*0ull;\s*"
    r"for\s*\(unsigned\s+_k\s*=\s*0u;\s*_k\s*<\s*4u;\s*\+\+_k\)\s*\{\s*unsigned\s+_sh\s*=\s*_k\s*\*\s*16u;\s*"
    r"_rlo\s*\|=\s*\(uint64_t\)\(uint16_t\)\(\(\(janus_x64_xmm_lo\[(?P<d>\d+)\]\s*>>\s*_sh\)\s*&\s*0xFFFFu\)\s*(?P<sym>[+\-])\s*\(\(_slo\s*>>\s*_sh\)\s*&\s*0xFFFFu\)\)\s*<<\s*_sh;\s*"
    r"_rhi\s*\|=\s*\(uint64_t\)\(uint16_t\)\(\(\(janus_x64_xmm_hi\[(?P=d)\]\s*>>\s*_sh\)\s*&\s*0xFFFFu\)\s*(?P=sym)\s*\(\(_shi\s*>>\s*_sh\)\s*&\s*0xFFFFu\)\)\s*<<\s*_sh;\s*\}\s*"
    r"janus_x64_xmm_lo\[(?P=d)\]\s*=\s*_rlo;\s*janus_x64_xmm_hi\[(?P=d)\]\s*=\s*_rhi;\s*\}"
)
_SIMD128_I8X16_RE = re.compile(
    r"\{\s*uint64_t\s+_slo\s*=\s*(?P<lo>[^,]+),\s*_shi\s*=\s*(?P<hi>[^,]+),\s*_rlo\s*=\s*0ull,\s*_rhi\s*=\s*0ull;\s*"
    r"for\s*\(unsigned\s+_k\s*=\s*0u;\s*_k\s*<\s*8u;\s*\+\+_k\)\s*\{\s*unsigned\s+_sh\s*=\s*_k\s*\*\s*8u;\s*"
    r"_rlo\s*\|=\s*\(uint64_t\)\(uint8_t\)\(\(\(janus_x64_xmm_lo\[(?P<d>\d+)\]\s*>>\s*_sh\)\s*&\s*0xFFu\)\s*(?P<sym>[+\-])\s*\(\(_slo\s*>>\s*_sh\)\s*&\s*0xFFu\)\)\s*<<\s*_sh;\s*"
    r"_rhi\s*\|=\s*\(uint64_t\)\(uint8_t\)\(\(\(janus_x64_xmm_hi\[(?P=d)\]\s*>>\s*_sh\)\s*&\s*0xFFu\)\s*(?P=sym)\s*\(\(_shi\s*>>\s*_sh\)\s*&\s*0xFFu\)\)\s*<<\s*_sh;\s*\}\s*"
    r"janus_x64_xmm_lo\[(?P=d)\]\s*=\s*_rlo;\s*janus_x64_xmm_hi\[(?P=d)\]\s*=\s*_rhi;\s*\}"
)


_NEON_BW_RE = re.compile(
    r"\{\s*uint64_t\s+_lo\s*=\s*\(c->v_lo\[(?P<rn>\d+)\]\s*(?P<op>&|\||\^)\s*c->v_lo\[(?P<rm>\d+)\]\);\s*"
    r"uint64_t\s+_hi\s*=\s*\(c->v_hi\[(?P=rn)\]\s*(?P=op)\s*c->v_hi\[(?P=rm)\]\);\s*"
    r"c->v_lo\[(?P<rd>\d+)\]\s*=\s*_lo;\s*c->v_hi\[(?P=rd)\]\s*=\s*_hi;\s*\}"
)
_NEON_BIC_RE = re.compile(
    r"\{\s*uint64_t\s+_lo\s*=\s*\(c->v_lo\[(?P<rn>\d+)\]\s*&\s*~\(c->v_lo\[(?P<rm>\d+)\]\)\);\s*"
    r"uint64_t\s+_hi\s*=\s*\(c->v_hi\[(?P=rn)\]\s*&\s*~\(c->v_hi\[(?P=rm)\]\)\);\s*"
    r"c->v_lo\[(?P<rd>\d+)\]\s*=\s*_lo;\s*c->v_hi\[(?P=rd)\]\s*=\s*_hi;\s*\}"
)
_NEON_INT_LINE_RE = re.compile(
    r"^\{\s*uint64_t\s+_r0\s*=\s*0ull;\s*_r0\s*\|=\s*\(\(\(\(\(c->v_lo\[(?P<rn>\d+)\]\s*>>\s*0u\)\s*&\s*(?P<mask>0x[0-9a-fA-F]+ull)\)\s*"
    r"(?P<sym>[+\-*])\s*\(\(c->v_lo\[(?P<rm>\d+)\]\s*>>\s*0u\)\s*&\s*(?P=mask)\)\)\s*&\s*(?P=mask)\)\s*<<\s*0u\);.*"
    r"uint64_t\s+_r1\s*=\s*0ull;\s*_r1\s*\|=.*"
    r"c->v_lo\[(?P<rd>\d+)\]\s*=\s*_r0;\s*c->v_hi\[(?P=rd)\]\s*=\s*_r1;\s*\}$"
)
_NEON_F32X4_LINE_RE = re.compile(
    r"^\{\s*uint64_t\s+_r0\s*=\s*0ull,\s*_r1\s*=\s*0ull;\s*union\s*\{\s*float\s+f;\s*uint32_t\s+u;\s*\}\s*_a00,\s*_b00,\s*_d00;\s*"
    r"_a00\.u\s*=\s*\(uint32_t\)\(c->v_lo\[(?P<rn>\d+)\]\s*>>\s*0u\);\s*"
    r"_b00\.u\s*=\s*\(uint32_t\)\(c->v_lo\[(?P<rm>\d+)\]\s*>>\s*0u\);\s*"
    r"_d00\.u\s*=\s*\(uint32_t\)\(c->v_lo\[(?P<rd>\d+)\]\s*>>\s*0u\);\s*"
    r"_d00\.f\s*=\s*_a00\.f\s*(?P<sym>[+\-*/])\s*_b00\.f;.*"
    r"_r1\s*\|=.*c->v_lo\[(?P=rd)\]\s*=\s*_r0;\s*c->v_hi\[(?P=rd)\]\s*=\s*_r1;\s*\}$"
)
_NEON_F64X2_LINE_RE = re.compile(
    r"^\{\s*uint64_t\s+_r0\s*=\s*0ull,\s*_r1\s*=\s*0ull;\s*union\s*\{\s*double\s+d;\s*uint64_t\s+u;\s*\}\s*_a0,\s*_b0,\s*_d0;\s*"
    r"_a0\.u\s*=\s*c->v_lo\[(?P<rn>\d+)\];\s*_b0\.u\s*=\s*c->v_lo\[(?P<rm>\d+)\];\s*_d0\.u\s*=\s*c->v_lo\[(?P<rd>\d+)\];\s*"
    r"_d0\.d\s*=\s*_a0\.d\s*(?P<sym>[+\-*/])\s*_b0\.d;.*"
    r"_r1\s*=\s*_d1\.u;\s*c->v_lo\[(?P=rd)\]\s*=\s*_r0;\s*c->v_hi\[(?P=rd)\]\s*=\s*_r1;\s*\}$"
)


def pass_wasm_simd128_vectorize_c(c_source: str) -> Tuple[str, Dict[str, int]]:
    """Pass (h): Lower lifted 128-bit XMM (x86-64 SSE2/AVX) and ARM64 NEON scalar loops
    into native WASM SIMD128 (`v128`) helpers.

    Strictly semantics-preserving: compiles to native `v128.*`, `f32x4.*`, `f64x2.*`,
    `i32x4.*`, `i64x2.*`, `i16x8.*`, and `i8x16.*` instructions under `-msimd128`,
    and falls back to exact C11 scalar lane code on non-SIMD128 hosts.
    """
    has_xmm = "janus_x64_xmm_lo[" in c_source
    has_neon = "c->v_lo[" in c_source and "c->v_hi[" in c_source
    if not has_xmm and not has_neon:
        return c_source, {"simd128_ops_vectorized": 0}

    count_xmm = 0
    count_neon = 0
    out = c_source

    if has_xmm:
        def _call(fn: str, d: str, lo: str, hi: str) -> str:
            return f"janus_xmm_v128_{fn}(&janus_x64_xmm_lo[{d}], &janus_x64_xmm_hi[{d}], {lo.strip()}, {hi.strip()});"

        bw_map = {"^=": "xor", "&=": "and", "|=": "or"}
        def _sub_bw(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            return _call(bw_map[m.group("op")], m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_BITWISE_RE.sub(_sub_bw, out)

        def _sub_andnot(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            return _call("andnot", m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_ANDNOT_RE.sub(_sub_andnot, out)

        f32_map = {
            "(_a + _b)": "add_f32x4",
            "(_a - _b)": "sub_f32x4",
            "(_a * _b)": "mul_f32x4",
            "(_a / _b)": "div_f32x4",
            "(_a < _b) ? _a : _b": "min_f32x4",
            "(_a > _b) ? _a : _b": "max_f32x4",
            "x64_sqrt_f32(_b)": "sqrt_f32x4",
        }
        def _sub_f32(m: re.Match[str]) -> str:
            nonlocal count_xmm
            fn = f32_map.get(m.group("expr").strip())
            if not fn:
                return m.group(0)
            count_xmm += 1
            return _call(fn, m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_F32X4_RE.sub(_sub_f32, out)

        f64_map = {
            "(_a + _b)": "add_f64x2",
            "(_a - _b)": "sub_f64x2",
            "(_a * _b)": "mul_f64x2",
            "(_a / _b)": "div_f64x2",
            "(_a < _b) ? _a : _b": "min_f64x2",
            "(_a > _b) ? _a : _b": "max_f64x2",
            "x64_sqrt_f64(_b)": "sqrt_f64x2",
        }
        def _sub_f64(m: re.Match[str]) -> str:
            nonlocal count_xmm
            fn = f64_map.get(m.group("expr").strip())
            if not fn:
                return m.group(0)
            count_xmm += 1
            return _call(fn, m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_F64X2_RE.sub(_sub_f64, out)

        i32_map = {"+": "add_i32x4", "-": "sub_i32x4", "*": "mul_i32x4"}
        def _sub_i32(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            return _call(i32_map[m.group("sym")], m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_I32X4_RE.sub(_sub_i32, out)

        def _sub_i64(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            fn = "add_i64x2" if m.group("sym") == "+" else "sub_i64x2"
            return _call(fn, m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_I64X2_RE.sub(_sub_i64, out)

        def _sub_i16(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            fn = "add_i16x8" if m.group("sym") == "+" else "sub_i16x8"
            return _call(fn, m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_I16X8_RE.sub(_sub_i16, out)

        def _sub_i8(m: re.Match[str]) -> str:
            nonlocal count_xmm
            count_xmm += 1
            fn = "add_i8x16" if m.group("sym") == "+" else "sub_i8x16"
            return _call(fn, m.group("d"), m.group("lo"), m.group("hi"))
        out = _SIMD128_I8X16_RE.sub(_sub_i8, out)

    if has_neon:
        def _ncall(fn: str, rd: str, rn: str, rm: str) -> str:
            return f"janus_neon_v128_{fn}(&c->v_lo[{rd}], &c->v_hi[{rd}], c->v_lo[{rn}], c->v_hi[{rn}], c->v_lo[{rm}], c->v_hi[{rm}]);"

        nbw = {"&": "and", "|": "or", "^": "xor"}
        def _sub_nbw(m: re.Match[str]) -> str:
            nonlocal count_neon
            count_neon += 1
            return _ncall(nbw[m.group("op")], m.group("rd"), m.group("rn"), m.group("rm"))
        out = _NEON_BW_RE.sub(_sub_nbw, out)

        def _sub_nbic(m: re.Match[str]) -> str:
            nonlocal count_neon
            count_neon += 1
            return _ncall("bic", m.group("rd"), m.group("rn"), m.group("rm"))
        out = _NEON_BIC_RE.sub(_sub_nbic, out)

        mask_to_int = {
            (0xFFFFFFFF, "+"): "add_i32x4",
            (0xFFFFFFFF, "-"): "sub_i32x4",
            (0xFFFFFFFF, "*"): "mul_i32x4",
            (0xFFFFFFFFFFFFFFFF, "+"): "add_i64x2",
            (0xFFFFFFFFFFFFFFFF, "-"): "sub_i64x2",
            (0xFFFF, "+"): "add_i16x8",
            (0xFFFF, "-"): "sub_i16x8",
            (0xFF, "+"): "add_i8x16",
            (0xFF, "-"): "sub_i8x16",
        }
        fp_op_map = {"+": "add", "-": "sub", "*": "mul", "/": "div"}

        if "_r0 = 0ull" in out:
            new_lines: List[str] = []
            for ln in out.splitlines():
                st = ln.strip()
                if st.startswith("{ uint64_t _r0 = 0ull") and "c->v_lo[" in st and "c->v_hi[" in st:
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    m_i = _NEON_INT_LINE_RE.match(st)
                    if m_i:
                        mval = int(m_i.group("mask").rstrip("ullULL"), 16)
                        fn = mask_to_int.get((mval, m_i.group("sym")))
                        if fn:
                            count_neon += 1
                            new_lines.append(indent + _ncall(fn, m_i.group("rd"), m_i.group("rn"), m_i.group("rm")))
                            continue
                    m_f32 = _NEON_F32X4_LINE_RE.match(st)
                    if m_f32:
                        fn = f"{fp_op_map[m_f32.group('sym')]}_f32x4"
                        count_neon += 1
                        new_lines.append(indent + _ncall(fn, m_f32.group("rd"), m_f32.group("rn"), m_f32.group("rm")))
                        continue
                    m_f64 = _NEON_F64X2_LINE_RE.match(st)
                    if m_f64:
                        fn = f"{fp_op_map[m_f64.group('sym')]}_f64x2"
                        count_neon += 1
                        new_lines.append(indent + _ncall(fn, m_f64.group("rd"), m_f64.group("rn"), m_f64.group("rm")))
                        continue
                new_lines.append(ln)
            out = "\n".join(new_lines) + ("\n" if out.endswith("\n") else "")

    if count_xmm > 0 and "JANUS_WASM_SIMD128_XMM_DEFINED" not in out:
        from .simd_lower import emit_wasm_simd128_xmm_helpers_c
        helpers = emit_wasm_simd128_xmm_helpers_c()
        anchor = "#endif /* JANUS_X64_RUNTIME_DEFINED */"
        if anchor in out:
            out = out.replace(anchor, anchor + helpers, 1)
        else:
            first_bb = _BB_FN_HEADER_RE.search(out)
            if first_bb:
                out = out[: first_bb.start()] + helpers + "\n" + out[first_bb.start() :]
            else:
                out = helpers + "\n" + out

    if count_neon > 0 and "JANUS_WASM_SIMD128_NEON_DEFINED" not in out:
        from .simd_lower import emit_wasm_simd128_neon_helpers_c
        nhelpers = emit_wasm_simd128_neon_helpers_c()
        first_bb = _BB_FN_HEADER_RE.search(out)
        if first_bb:
            out = out[: first_bb.start()] + nhelpers + "\n" + out[first_bb.start() :]
        else:
            out = nhelpers + "\n" + out

    return out, {"simd128_ops_vectorized": count_xmm + count_neon}


__all__ = [
    "FLAG_AF",
    "FLAG_CF",
    "FLAG_MASK_ALL",
    "FLAG_OF",
    "FLAG_PF",
    "FLAG_SF",
    "FLAG_ZF",
    "FLAGLESS_ISAS",
    "FunctionCFG",
    "FunctionPartition",
    "IrBlock",
    "IrInsn",
    "IsaFlagSemantics",
    "TRAP_CFI_VIOLATION",
    "TRAP_DIV_OVERFLOW",
    "TRAP_FUEL_EXHAUSTED",
    "TRAP_MEM_BOUNDS",
    "TRAP_PRIV_OR_ILLEGAL",
    "devirtualize_indirect_dispatch_c",
    "emit_optimized_function_c",
    "emit_outlined_harden_helpers_c",
    "get_isa_flag_semantics",
    "optimize_lifted_c_dead_flags_and_regs",
    "pass_dead_flag_elimination",
    "pass_hot_register_ssa_promotion",
    "pass_wasm_simd128_vectorize_c",
    "partition_cfg_functions",
]
