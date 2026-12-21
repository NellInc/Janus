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
    base_bias: int = 0
    tls_size: int = 0
    tls_init: bytes = b""
    eh_frame: bytes = b""
    eh_frame_va: int = 0
    gcc_except_table: bytes = b""
    gcc_except_va: int = 0
    rtti_symbol_offsets: Dict[str, int] = field(default_factory=dict)


@dataclass
class LinkedModuleInstance:
    descriptor: ModuleDescriptor
    base_va: int
    relocated_image: bytearray
    resolved_plt_calls: Dict[str, Tuple[str, int]] = field(default_factory=dict)
    tls_tpoff: int = 0


@dataclass
class DynamicClosurePlan:
    userland_modules: List[LinkedModuleInstance]
    host_bridged_libs: List[str]
    global_symbol_vas: Dict[str, int]
    cfi_registered_vas: Set[int]
    total_tls_size: int = 0
    tls_init_image: bytes = b""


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
    # Variant II (x86-64 ELF) static TLS layout: negative offsets below %fs:0
    tls_cursor = 0
    tls_blocks: List[Tuple[int, bytes, int]] = []
    for idx, desc in enumerate(ordered_descriptors):
        cand_base = max(_align_64k(next_slot), _align_64k((idx + 1) * base_stride))
        assert (cand_base & 0xFFFF) == 0
        tpoff = 0
        if desc.tls_size > 0:
            aligned_sz = (desc.tls_size + 15) & ~15
            tls_cursor += aligned_sz
            tpoff = -tls_cursor
            tls_blocks.append((tpoff, desc.tls_init, aligned_sz))
        inst = LinkedModuleInstance(
            descriptor=desc,
            base_va=cand_base,
            relocated_image=bytearray(desc.raw_image),
            tls_tpoff=tpoff,
        )
        instances.append(inst)
        next_slot = _align_64k(cand_base + max(desc.image_size, len(desc.raw_image), 0x10000))

    tls_init_buf = bytearray(tls_cursor)
    for tpoff, tinit, _asz in tls_blocks:
        start = tls_cursor + tpoff
        tls_init_buf[start : start + len(tinit)] = tinit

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
                # Per System V AMD64 ABI, R_X86_64_COPY always copies initial bytes from the
                # defining shared library (instances[1:]), skipping the executable's own .bss export.
                copied = False
                for provider in instances[1:]:
                    for exp in provider.descriptor.exports:
                        if exp.name == rel.symbol:
                            p_off = exp.offset
                            if 0 <= p_off and p_off + rel.size <= len(provider.relocated_image):
                                img[rel.offset : rel.offset + rel.size] = provider.relocated_image[p_off : p_off + rel.size]
                                copied = True
                                break
                    if copied:
                        break
            elif rel.kind == "TPOFF64":
                # Resolve static TLS symbol offset relative to %fs:0
                tval = inst.tls_tpoff + rel.addend
                if rel.symbol:
                    for cand in instances:
                        for exp in cand.descriptor.exports:
                            if exp.name == rel.symbol:
                                tval = cand.tls_tpoff + exp.offset + rel.addend
                                break
                if rel.offset + 8 <= len(img):
                    struct.pack_into("<q", img, rel.offset, tval)

    global_vas = {sym: entry[0] for sym, entry in default_table.items()}
    return DynamicClosurePlan(
        userland_modules=instances,
        host_bridged_libs=host_bridged,
        global_symbol_vas=global_vas,
        cfi_registered_vas=cfi_vas,
        total_tls_size=tls_cursor,
        tls_init_image=bytes(tls_init_buf),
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
#if !defined(__wasm__) && !defined(JANUS_FREESTANDING_NO_LIBC)
#include <string.h>
#define janus_reg_strcmp strcmp
#else
static inline int janus_reg_strcmp(const char *a, const char *b) {{
    while (*a && *a == *b) {{ a++; b++; }}
    return (unsigned char)*a - (unsigned char)*b;
}}
#endif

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
        if (janus_reg_strcmp(janus_module_registry[i].mod_name, name) == 0) {{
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
                if (janus_reg_strcmp(g_janus_module_syms[start + j].sym_name, sym) == 0) {{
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


def load_elf64_module_from_disk(elf_path: Path) -> ModuleDescriptor:
    """Parse a real compiled x86-64 ELF64 executable or `.so` directly from disk.

    Extracts PT_LOAD image, PT_TLS block, DT_NEEDED/DT_RPATH/DT_RUNPATH, .dynsym exports/imports,
    .rela.dyn (RELATIVE, GLOB_DAT, COPY, TPOFF64) and .rela.plt (JUMP_SLOT), plus real
    compiler-emitted `.eh_frame` and `.gcc_except_table` sections.
    """
    raw = Path(elf_path).read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError(f"Expected 64-bit little-endian ELF64: {elf_path}")

    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", raw, 54)

    # 1. Program headers: PT_LOAD (1) & PT_TLS (7)
    loads: List[Tuple[int, int, int, int]] = []
    tls_size = 0
    tls_init = b""
    for i in range(e_phnum):
        po = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from("<IIQQQQQQ", raw, po)
        if p_type == 1 and p_memsz > 0:
            loads.append((p_vaddr, p_offset, p_filesz, p_memsz))
        elif p_type == 7:
            tls_size = p_memsz
            tls_init = raw[p_offset : p_offset + p_filesz]

    if not loads:
        raise ValueError(f"ELF64 has no PT_LOAD segments: {elf_path}")
    min_va = min(v for v, _, _, _ in loads) & ~0xFFF
    max_va = max(v + m for v, _, _, m in loads)
    image_size = ((max_va - min_va) + 0xFFF) & ~0xFFF
    image = bytearray(image_size)
    for vaddr, foff, fsz, _msz in loads:
        rel_off = vaddr - min_va
        image[rel_off : rel_off + fsz] = raw[foff : foff + fsz]

    # 2. Section headers
    sections: Dict[str, Tuple[int, int, int, int, int, int]] = {}
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sh_list: List[Tuple[str, int, int, int, int, int, int]] = []
    for i in range(e_shnum):
        so = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", raw, so
        )
        end_n = raw.index(b"\x00", shstr_off + sh_name)
        name = raw[shstr_off + sh_name : end_n].decode("utf-8", errors="replace")
        sections[name] = (sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)
        sh_list.append((name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    def _cstr(tbl: bytes, off: int) -> str:
        if off >= len(tbl):
            return ""
        end = tbl.find(b"\x00", off)
        return tbl[off : (end if end >= 0 else len(tbl))].decode("utf-8", errors="replace")

    # 3. .dynstr + .dynsym
    dynstr = b""
    if ".dynstr" in sections:
        _, _, d_off, d_sz, _, _ = sections[".dynstr"]
        dynstr = raw[d_off : d_off + d_sz]

    dynsym_entries: List[Tuple[str, int, int, int, int, int]] = []  # (name, bind, stype, shndx, val, size)
    exports: List[ExportedSymbol] = []
    rtti_offsets: Dict[str, int] = {}
    if ".dynsym" in sections:
        _, _, s_off, s_sz, _, s_ent = sections[".dynsym"]
        s_ent = s_ent or 24
        for off in range(s_off, s_off + s_sz, s_ent):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, off)
            sname = _cstr(dynstr, st_name)
            bind = st_info >> 4
            stype = st_info & 0xF
            dynsym_entries.append((sname, bind, stype, st_shndx, st_value, st_size))
            if sname and st_shndx != 0 and bind in (1, 2):
                # STT_TLS (6) keeps its offset within PT_TLS directly; others subtract min_va
                rel_v = st_value if stype == 6 else (st_value - min_va)
                exports.append(ExportedSymbol(sname, rel_v, is_weak=(bind == 2)))
                if sname.startswith("_ZTI"):
                    rtti_offsets[sname] = rel_v

    # 4. .dynamic -> DT_NEEDED (1), DT_RPATH (15), DT_RUNPATH (29)
    needed: List[str] = []
    rpaths: List[str] = []
    if ".dynamic" in sections:
        _, _, dyn_off, dyn_sz, _, _ = sections[".dynamic"]
        for off in range(dyn_off, dyn_off + dyn_sz, 16):
            d_tag, d_val = struct.unpack_from("<qQ", raw, off)
            if d_tag == 0:
                break
            if d_tag == 1:
                needed.append(_cstr(dynstr, d_val))
            elif d_tag in (15, 29):
                for rp in _cstr(dynstr, d_val).split(":"):
                    if rp:
                        rpaths.append(rp)

    # 5. .rela.dyn & .rela.plt (SHT_RELA == 4)
    relocs: List[RelocationRecord] = []
    imports: List[ImportedSymbol] = []
    seen_imp: Set[Tuple[str, int]] = set()
    rel_kind_map = {
        8: "RELATIVE",
        6: "GLOB_DAT",
        7: "JUMP_SLOT",
        5: "COPY",
        18: "TPOFF64",
    }
    for _name, sh_type, _sh_addr, sh_off, sh_sz, _sh_link, sh_ent in sh_list:
        if sh_type != 4:
            continue
        step = sh_ent or 24
        for off in range(sh_off, sh_off + sh_sz, step):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, off)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            kind = rel_kind_map.get(r_type)
            if not kind:
                continue
            sym_name = ""
            sym_size = 8
            is_weak = False
            if 0 < r_sym < len(dynsym_entries):
                sym_name, bind, _st, _shndx, _sv, ssz = dynsym_entries[r_sym]
                sym_size = ssz or 8
                is_weak = (bind == 2)
            rel_off = r_offset - min_va
            if kind == "RELATIVE":
                relocs.append(RelocationRecord("RELATIVE", rel_off, addend=r_addend - min_va))
            elif kind in ("GLOB_DAT", "JUMP_SLOT", "COPY", "TPOFF64"):
                # Skip runtime-provided Itanium C++ ABI helper imports from userland closure resolution
                if sym_name.startswith(("__cxa_", "_Unwind_", "__gxx_personality", "_ZTVN10__cxxabiv1", "_ZSt9terminatev")):
                    continue
                relocs.append(RelocationRecord(kind, rel_off, addend=r_addend, symbol=sym_name, size=sym_size))
                if kind == "JUMP_SLOT" and sym_name and (sym_name, rel_off) not in seen_imp:
                    seen_imp.add((sym_name, rel_off))
                    imports.append(ImportedSymbol(sym_name, rel_off, weak=is_weak))

    # 6. Real .eh_frame & .gcc_except_table
    eh_frame = b""
    eh_frame_va = 0
    if ".eh_frame" in sections:
        _, eh_va, eh_off, eh_sz, _, _ = sections[".eh_frame"]
        eh_frame = raw[eh_off : eh_off + eh_sz]
        eh_frame_va = eh_va - min_va

    gcc_ex = b""
    gcc_ex_va = 0
    if ".gcc_except_table" in sections:
        _, gx_va, gx_off, gx_sz, _, _ = sections[".gcc_except_table"]
        gcc_ex = raw[gx_off : gx_off + gx_sz]
        gcc_ex_va = gx_va - min_va

    return ModuleDescriptor(
        name=Path(elf_path).name,
        fmt="ELF64",
        image_size=image_size,
        raw_image=image,
        needed=needed,
        rpaths=rpaths,
        exports=exports,
        imports=imports,
        relocations=relocs,
        base_bias=min_va,
        tls_size=tls_size,
        tls_init=tls_init,
        eh_frame=eh_frame,
        eh_frame_va=eh_frame_va,
        gcc_except_table=gcc_ex,
        gcc_except_va=gcc_ex_va,
        rtti_symbol_offsets=rtti_offsets,
    )


def build_unified_eh_from_closure(plan: DynamicClosurePlan):
    """Parse real compiler-emitted `.eh_frame` & `.gcc_except_table` from every DSO in `plan`."""
    from .eh_lift import EhRttiType, UnifiedEhTables, parse_elf_macho_eh

    tables = UnifiedEhTables()
    rtti_types: List[EhRttiType] = []
    next_tid = 1
    seen_rtti: Dict[str, int] = {}
    for inst in plan.userland_modules:
        for rname, roff in sorted(inst.descriptor.rtti_symbol_offsets.items()):
            rva = inst.base_va + roff
            if rname not in seen_rtti:
                seen_rtti[rname] = next_tid
                rtti_types.append(EhRttiType(type_id=next_tid, type_va=rva, name=rname))
                next_tid += 1
            else:
                rtti_types.append(EhRttiType(type_id=seen_rtti[rname], type_va=rva, name=rname))

    for inst in plan.userland_modules:
        d = inst.descriptor
        if not d.eh_frame:
            continue
        img = inst.relocated_image
        base = inst.base_va

        def _read_ptr(va: int, _img: bytearray = img, _base: int = base) -> int:
            off = va - _base
            if 0 <= off and off + 8 <= len(_img):
                return struct.unpack_from("<Q", _img, off)[0]
            return 0

        parse_elf_macho_eh(
            d.eh_frame,
            inst.base_va + d.eh_frame_va,
            d.gcc_except_table,
            (inst.base_va + d.gcc_except_va) if d.gcc_except_table else 0,
            rtti_types=rtti_types,
            tables=tables,
            read_ptr_fn=_read_ptr,
            abs_slide=inst.base_va - d.base_bias,
        )
    return tables
