"""Transitive Multi-Module Dynamic Linker & Relocation Closure for ELF, PE, and Mach-O (T038-T040).

Clean-room Apache-2.0 implementation; zero external dependencies; zero em/en dashes.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
import re
import struct
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple


class SymbolVersionError(ValueError):
    """Fail-closed exception raised when a required GNU versioned symbol (DT_VERNEED) cannot be satisfied."""


SYSTEM_BOUNDARY_LIBS: Set[str] = {
    "libc.so.6",
    "libc.musl-x86_64.so.1",
    "libc.musl-aarch64.so.1",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libsystem.b.dylib",
    "libobjc.a.dylib",
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "user32.dll",
    "ws2_32.dll",
}


def resolve_windows_apiset(dll_name: str) -> str:
    low = dll_name.strip().lower()
    if low.startswith("api-ms-win-crt-"):
        return "ucrtbase.dll"
    if low.startswith(("api-ms-win-core-", "api-ms-win-security-", "ext-ms-win-")):
        return "kernel32.dll"
    return dll_name


def is_host_system_library(lib_name: str) -> bool:
    norm = Path(resolve_windows_apiset(lib_name)).name.lower()
    if norm in SYSTEM_BOUNDARY_LIBS or norm.startswith("libc.musl-"):
        return True
    return False


@dataclass(frozen=True)
class ExportedSymbol:
    name: str
    offset: int
    version: str = ""
    is_default_ver: bool = True
    is_weak: bool = False


@dataclass(frozen=True)
class ImportedSymbol:
    name: str
    slot_offset: int
    required_version: str = ""
    weak: bool = False


@dataclass(frozen=True)
class RelocationRecord:
    kind: str  # RELATIVE | RELR | GLOB_DAT | JUMP_SLOT | COPY | DIR64 | CHAINED_REBASE
    offset: int
    addend: int = 0
    symbol: str = ""
    size: int = 8


@dataclass
class ModuleDescriptor:
    name: str
    fmt: str
    image_size: int
    raw_image: bytearray
    needed: List[str] = field(default_factory=list)
    rpaths: List[str] = field(default_factory=list)
    reexports: List[str] = field(default_factory=list)
    exports: List[ExportedSymbol] = field(default_factory=list)
    imports: List[ImportedSymbol] = field(default_factory=list)
    relocations: List[RelocationRecord] = field(default_factory=list)


@dataclass
class LinkedModuleInstance:
    descriptor: ModuleDescriptor
    base_va: int
    relocated_image: bytearray
    resolved_plt_calls: Dict[str, Tuple[str, int]] = field(default_factory=dict)


@dataclass
class DynamicClosurePlan:
    userland_modules: List[LinkedModuleInstance]
    host_bridged_libs: List[str]
    global_symbol_vas: Dict[str, int]
    cfi_registered_vas: Set[int]


def decode_elf_relr_offsets(entries: Sequence[int], word_size: int = 8) -> List[int]:
    bits_per_bitmap = (word_size * 8) - 1
    offsets: List[int] = []
    where = 0
    for ent in entries:
        if (ent & 1) == 0:
            where = ent
            offsets.append(where)
            where += word_size
        else:
            bitmap = ent >> 1
            for bit in range(bits_per_bitmap):
                if (bitmap >> bit) & 1:
                    offsets.append(where + bit * word_size)
            where += bits_per_bitmap * word_size
    return offsets


def parse_macho_load_dependencies(blob: bytes) -> Tuple[List[str], List[str], List[str]]:
    if len(blob) < 32 or struct.unpack_from("<I", blob, 0)[0] != 0xFEEDFACF:
        raise ValueError("Expected 64-bit little-endian Mach-O (0xFEEDFACF)")
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    needed: List[str] = []
    rpaths: List[str] = []
    reexports: List[str] = []
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            break
        if cmd in (0x0C, 0x80000018, 0x8000001F, 0x8000001C) and cmdsize >= 16:
            str_off = struct.unpack_from("<I", blob, off + 8)[0]
            if 8 <= str_off < cmdsize:
                raw_s = blob[off + str_off : off + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if cmd == 0x8000001C:
                    rpaths.append(raw_s)
                else:
                    needed.append(raw_s)
                    if cmd == 0x8000001F:
                        reexports.append(raw_s)
        off += cmdsize
    return needed, rpaths, reexports


def _align_64k(addr: int) -> int:
    return (addr + 0xFFFF) & ~0xFFFF


def _c_ident(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", raw)


def build_dynamic_closure(
    root_module: ModuleDescriptor,
    loader: Callable[[str, Sequence[str]], Optional[ModuleDescriptor]],
    base_stride: int = 0x10000000,
) -> DynamicClosurePlan:
    queue: deque[ModuleDescriptor] = deque([root_module])
    seen_userland: Set[str] = {Path(root_module.name).name}
    ordered_descriptors: List[ModuleDescriptor] = []
    host_bridged: List[str] = []
    host_seen: Set[str] = set()

    while queue:
        cur = queue.popleft()
        ordered_descriptors.append(cur)
        for dep in [*cur.needed, *cur.reexports]:
            resolved_dep = resolve_windows_apiset(dep)
            if is_host_system_library(resolved_dep):
                canon = Path(resolved_dep).name.lower()
                if canon not in host_seen:
                    host_seen.add(canon)
                    host_bridged.append(canon)
                continue
            dep_key = Path(resolved_dep.replace("@rpath/", "")).name
            if dep_key in seen_userland:
                continue
            dep_mod = loader(dep_key, cur.rpaths)
            if dep_mod is None:
                raise FileNotFoundError(f"Unresolved userland dependency {dep!r} needed by {cur.name!r}")
            seen_userland.add(dep_key)
            queue.append(dep_mod)

    instances: List[LinkedModuleInstance] = []
    next_slot = base_stride
    for idx, desc in enumerate(ordered_descriptors):
        cand_base = max(_align_64k(next_slot), _align_64k((idx + 1) * base_stride))
        assert (cand_base & 0xFFFF) == 0
        inst = LinkedModuleInstance(
            descriptor=desc,
            base_va=cand_base,
            relocated_image=bytearray(desc.raw_image),
        )
        instances.append(inst)
        next_slot = _align_64k(cand_base + max(desc.image_size, len(desc.raw_image), 0x10000))

    versioned_table: Dict[Tuple[str, str], Tuple[int, str, bool]] = {}
    default_table: Dict[str, Tuple[int, str, bool]] = {}
    cfi_vas: Set[int] = set()

    for inst in instances:
        mod_stem = _c_ident(Path(inst.descriptor.name).stem)
        for exp in inst.descriptor.exports:
            va = inst.base_va + exp.offset
            cfi_vas.add(va)
            if exp.version:
                vkey = (exp.name, exp.version)
                prev = versioned_table.get(vkey)
                if prev is None or (prev[2] and not exp.is_weak):
                    versioned_table[vkey] = (va, mod_stem, exp.is_weak)
            if exp.is_default_ver:
                prev_def = default_table.get(exp.name)
                if prev_def is None or (prev_def[2] and not exp.is_weak):
                    default_table[exp.name] = (va, mod_stem, exp.is_weak)

    def resolve_symbol(name: str, req_ver: str = "", weak: bool = False) -> Tuple[int, str]:
        if req_ver:
            hit = versioned_table.get((name, req_ver))
            if hit is None:
                if weak:
                    return 0, "null"
                raise SymbolVersionError(f"Required versioned symbol {name}@{req_ver} missing or version-mismatched")
            return hit[0], hit[1]
        hit_def = default_table.get(name)
        if hit_def is None:
            if weak:
                return 0, "null"
            raise SymbolVersionError(f"Unresolved symbol {name!r} in userland closure")
        return hit_def[0], hit_def[1]

    for inst in instances:
        img = inst.relocated_image
        base = inst.base_va
        for imp in inst.descriptor.imports:
            sym_va, owner_stem = resolve_symbol(imp.name, imp.required_version, imp.weak)
            if sym_va != 0 and imp.slot_offset + 8 <= len(img):
                struct.pack_into("<Q", img, imp.slot_offset, sym_va)
            if sym_va != 0:
                inst.resolved_plt_calls[imp.name] = (f"fn_{owner_stem}_{_c_ident(imp.name)}", sym_va)

        for rel in inst.descriptor.relocations:
            if rel.kind in ("RELATIVE", "DIR64", "CHAINED_REBASE"):
                if rel.offset + 8 <= len(img):
                    cur_val = struct.unpack_from("<Q", img, rel.offset)[0]
                    patched = (base + rel.addend) if rel.kind == "RELATIVE" else (base + cur_val + rel.addend)
                    struct.pack_into("<Q", img, rel.offset, patched & 0xFFFFFFFFFFFFFFFF)
            elif rel.kind == "RELR":
                if rel.offset + 8 <= len(img):
                    cur_val = struct.unpack_from("<Q", img, rel.offset)[0]
                    struct.pack_into("<Q", img, rel.offset, (base + cur_val) & 0xFFFFFFFFFFFFFFFF)
            elif rel.kind in ("GLOB_DAT", "JUMP_SLOT"):
                sym_va, _ = resolve_symbol(rel.symbol)
                if rel.offset + 8 <= len(img):
                    struct.pack_into("<Q", img, rel.offset, (sym_va + rel.addend) & 0xFFFFFFFFFFFFFFFF)
            elif rel.kind == "COPY":
                src_va, _ = resolve_symbol(rel.symbol)
                for provider in instances[1:]:
                    p_off = src_va - provider.base_va
                    if 0 <= p_off and p_off + rel.size <= len(provider.relocated_image):
                        img[rel.offset : rel.offset + rel.size] = provider.relocated_image[p_off : p_off + rel.size]
                        break

    global_vas = {sym: entry[0] for sym, entry in default_table.items()}
    return DynamicClosurePlan(
        userland_modules=instances,
        host_bridged_libs=host_bridged,
        global_symbol_vas=global_vas,
        cfi_registered_vas=cfi_vas,
    )


def emit_static_module_registry_c(plan: DynamicClosurePlan) -> str:
    sym_rows: List[str] = []
    mod_rows: List[str] = []
    cursor = 0
    for inst in plan.userland_modules:
        exps = [e for e in inst.descriptor.exports if e.is_default_ver]
        for e in exps:
            sym_rows.append(f'    {{ "{e.name}", 0x{inst.base_va + e.offset:016X}ULL }}')
        mod_name = Path(inst.descriptor.name).name
        mod_rows.append(f'    {{ "{mod_name}", 0x{inst.base_va:016X}ULL, {cursor}u, {len(exps)}u }}')
        cursor += len(exps)

    syms_c = ",\n".join(sym_rows) or '    { "", 0ULL }'
    mods_c = ",\n".join(mod_rows) or '    { "", 0ULL, 0u, 0u }'
    return f"""/* Static CFI-registered module registry for dlopen/dlsym & LoadLibrary/GetProcAddress (T040) */
#include <stdint.h>
#include <string.h>

typedef struct {{
    const char *sym_name;
    uint64_t    synthetic_va;
}} janus_mod_sym_t;

typedef struct {{
    const char *mod_name;
    uint64_t    base_va;
    uint32_t    sym_start;
    uint32_t    sym_count;
}} janus_module_entry_t;

static const janus_mod_sym_t g_janus_module_syms[{max(1, len(sym_rows))}] = {{
{syms_c}
}};

static const janus_module_entry_t janus_module_registry[{max(1, len(mod_rows))}] = {{
{mods_c}
}};

uint64_t janus_dlopen_handle(const char *name) {{
    if (!name) return janus_module_registry[0].base_va;
    for (unsigned i = 0u; i < {len(mod_rows)}u; ++i) {{
        if (strcmp(janus_module_registry[i].mod_name, name) == 0) {{
            return janus_module_registry[i].base_va;
        }}
    }}
    return 0ULL;
}}

uint64_t janus_dlsym_lookup(uint64_t handle_base_va, const char *sym) {{
    if (!sym) return 0ULL;
    for (unsigned i = 0u; i < {len(mod_rows)}u; ++i) {{
        if (handle_base_va == 0ULL || janus_module_registry[i].base_va == handle_base_va) {{
            uint32_t start = janus_module_registry[i].sym_start;
            uint32_t cnt   = janus_module_registry[i].sym_count;
            for (uint32_t j = 0u; j < cnt; ++j) {{
                if (strcmp(g_janus_module_syms[start + j].sym_name, sym) == 0) {{
                    return g_janus_module_syms[start + j].synthetic_va;
                }}
            }}
        }}
    }}
    return 0ULL;
}}
"""


def build_multi_dso_eh_harness_c(
    plan: DynamicClosurePlan,
    eh_tables_c: str,
    runtime_eh_header_dir: Path,
    eh_prefix: str = "dso_eh",
) -> str:
    """Emit a self-contained C11 multi-DSO dynamic closure + cross-DSO C++ EH verification unit.

    Links the static CFI-registered module registry (`janus_dlopen_handle` / `janus_dlsym_lookup`),
    the unified DWARF/Itanium EH unwind catalog, and a CFI allowlist checker covering every
    exported VA across all linked userland modules.
    """
    reg_c = emit_static_module_registry_c(plan)
    eh_clean = eh_tables_c.replace('#include "runtime_eh.h"', "")
    cfi_list = ", ".join(f"0x{va:016X}ULL" for va in sorted(plan.cfi_registered_vas)) or "0ULL"
    return f"""/* JANUS-AOT Multi-DSO Dynamic Closure + Cross-DSO C++ Exception Unwind Harness */
#include <stdint.h>
#include <stddef.h>
#include "{(runtime_eh_header_dir / "runtime_eh.h").as_posix()}"

{reg_c}

{eh_clean}

static const janus_eh_catalog_t {eh_prefix}_catalog = {{
    {eh_prefix}_fdes, {eh_prefix}_fde_count,
    {eh_prefix}_callsites, {eh_prefix}_callsite_count,
    {eh_prefix}_actions, {eh_prefix}_action_count,
    {eh_prefix}_cfi_ops, {eh_prefix}_cfi_op_count,
    {eh_prefix}_rtti_types, {eh_prefix}_rtti_type_count,
    {eh_prefix}_rtti_bases
}};

static const uint64_t g_janus_dso_cfi_allowlist[] = {{ {cfi_list} }};
static const size_t g_janus_dso_cfi_count = {len(plan.cfi_registered_vas)}u;

static int janus_dso_cfi_is_allowed(uint64_t target_va) {{
    for (size_t i = 0; i < g_janus_dso_cfi_count; ++i) {{
        if (g_janus_dso_cfi_allowlist[i] == target_va) return 1;
    }}
    return 0;
}}
"""
