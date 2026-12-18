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
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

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
    "emit_optimized_function_c",
    "emit_outlined_harden_helpers_c",
    "get_isa_flag_semantics",
    "pass_dead_flag_elimination",
    "pass_hot_register_ssa_promotion",
    "partition_cfg_functions",
]
