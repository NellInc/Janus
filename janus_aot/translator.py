"""JANUS-AOT v2.0.0 Cross-OS Native Userland Translator (`janus-aot translate`).

Single-command CLI & Python API translating unmodified userland binaries across operating
systems and CPU architectures with universal `--harden` containment:

  - Linux x86-64 ELF64        -> macOS ARM64 Mach-O (`macos-arm64`), Linux ARM64 ELF64 (`linux-arm64`),
                                 Linux x86-64 ELF64 (`linux-x86_64`), or Zero-Import WASM (`wasm`)
  - Windows x86-64/x86 PE     -> macOS ARM64 Mach-O (`macos-arm64`), Linux x86-64 ELF64 (`linux-x86_64`),
                                 Linux ARM64 ELF64 (`linux-arm64`), Windows ARM64 PE32+ (`win-arm64`),
                                 or Zero-Import WASM (`wasm`)
  - macOS x86-64 Mach-O       -> macOS ARM64 Mach-O (`macos-arm64`), Linux ARM64 ELF64 (`linux-arm64`),
                                 or Zero-Import WASM (`wasm`)

Supports both the portable C11 backend (`--backend c11`, default) and the direct LLVM-IR
backend (`--backend llvm-ir`, Track F.1) for freestanding / syscall-thunked x86-64 ELF64 binaries.

Clean-room Apache-2.0 implementation; zero em/en dashes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

from .formats import load_driver_bytes
from .lift_arm64 import lift_arm64_driver
from .lift_riscv64 import lift_riscv64_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver
from .llvm_ir_emit import (
    CANARY_HEAD,
    CANARY_TAIL,
    compile_llvm_ir_with_host_harness,
    find_llvm_tool,
    lift_any_to_llvm_ir,
    lift_x64_to_llvm_ir,
)
from .recomp_wasm import recomp_binary_to_wasm
from .universal_hardening_and_raw_flash import harden_lifted_c
from .userland_recompiler import _build_userland_harness_c, recompile_userland_binary
from .win_userland_recompiler import (
    _build_win_x64_host_harness_c,
    _build_win_x86_host_harness_c,
    recompile_windows_userland_pe,
)

TRANSLATE_TARGETS = ("macos-arm64", "linux-x86_64", "linux-arm64", "win-arm64", "wasm")


@dataclass
class TranslationResult:
    source_path: str
    source_format: str
    source_arch: str
    target: str
    backend: str
    output_path: str
    output_format: str
    output_size: int
    output_sha256: str
    block_count: int
    insn_count: int
    import_count: int
    hardened: bool
    elapsed_seconds: float
    verified: bool = False
    verify_stdout: str = ""
    verify_returncode: Optional[int] = None
    passed: bool = True
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _detect_output_format(path: Path) -> str:
    raw = path.read_bytes()[:24]
    if raw[:4] == b"\x00asm":
        return "WASM"
    if raw[:4] == b"\x7fELF":
        em = int.from_bytes(raw[18:20], "little") if len(raw) >= 20 else 0
        if em == 183:
            return "ELF64_AARCH64"
        if em == 62:
            return "ELF64_X86_64"
        return "ELF64"
    if raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
        return "MACHO64_ARM64"
    if raw[:2] == b"MZ":
        return "PE32+"
    return "UNKNOWN"


def _find_linux_docker_image() -> Optional[str]:
    if not shutil.which("docker"):
        return None
    r = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if r.returncode != 0:
        return None
    avail = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    for pref in ("ghcr.io/nellinc/janus-aot:", "debian:bookworm", "ubuntu:"):
        for img in avail:
            if img.startswith(pref):
                return img
    return None


def _compile_posix_c_for_linux(
    c_dir: Path,
    main_c: Path,
    out_bin: Path,
    *,
    linux_arch: str,  # "x86_64" | "arm64"
    extra_defs: Optional[List[str]] = None,
) -> str:
    """Compile a POSIX C11 harness into a real Linux ELF64 executable (x86_64 or aarch64)."""
    defs = list(extra_defs or [])
    host_os = sys.platform
    host_arch = platform.machine().lower()
    want_native = (
        host_os == "linux"
        and (
            (linux_arch == "x86_64" and host_arch in ("x86_64", "amd64"))
            or (linux_arch == "arm64" and host_arch in ("aarch64", "arm64"))
        )
    )
    if want_native:
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            raise FileNotFoundError("clang or gcc required on Linux host")
        cmd = [
            cc, "-O2", "-pthread", "-I", str(c_dir),
            "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
            *defs, str(main_c), "-lm", "-o", str(out_bin),
        ]
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120)
        return "native-linux"

    # On macOS (or cross-arch Linux), prefer cached Linux Docker toolchain for full glibc ELF64 link
    img = _find_linux_docker_image()
    if img:
        plat = "linux/amd64" if linux_arch == "x86_64" else "linux/arm64"
        def_str = " ".join(defs)
        sh_cmd = (
            f"cd /work && CC=$(command -v clang || command -v gcc) && "
            f"$CC -O2 -pthread -I/work -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable "
            f"{def_str} {main_c.name} -lm -o {out_bin.name}"
        )
        dp = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "/bin/sh", "--platform", plat, "-v", f"{c_dir.resolve()}:/work", img, "-c", sh_cmd],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if dp.returncode == 0 and out_bin.is_file():
            return f"docker:{img}({plat})"
        # Fallback if gcc/clang missing inside a slim image
        raise RuntimeError(f"Docker Linux {linux_arch} compile failed ({img}):\n{dp.stderr[-1200:]}")

    raise RuntimeError(f"No native Linux compiler or cached Linux Docker image available for linux-{linux_arch}")


def _build_llvm_ir_linux_syscall_harness_c(drv, prefix: str, harden: bool) -> str:
    """Host C11 POSIX syscall runtime shim driving an LLVM-IR lifted x86-64/ARM64/RISC-V 64 guest."""
    img_hex = ", ".join(str(b) for b in drv.image)
    max_blocks = 50000000 if harden else 0xFFFFFFFFFFFF
    if drv.arch == "arm64":
        cpu_struct = "typedef struct { uint64_t x[32]; uint64_t v[64]; uint64_t pc,n,z,c,vv,halted; } JanusLlCpu;"
        sp_setup = "cpu.x[31] = mem.base_va + mem.size - 0x1000ULL;"
        ret_reg = "cpu.x[0]"
        sc_impl = """int32_t janus_ll_arm64_syscall(JanusLlCpu *cpu, JanusLlMem *mem, JanusLlHarden *harden) {
    uint64_t nr = cpu->x[8], a0 = cpu->x[0], a1 = cpu->x[1], a2 = cpu->x[2];
    if (nr == 64ULL) {
        const uint8_t *p = resolve_guest_ptr(mem, a1, (size_t)a2);
        if (!p) { harden->last_error = -12; return -12; }
        ssize_t w = write((int)a0, p, (size_t)a2);
        cpu->x[0] = (uint64_t)w;
        return 0;
    }
    if (nr == 93ULL || nr == 94ULL) { cpu->halted = 1ULL; cpu->x[0] = a0; return 1; }
    cpu->x[0] = (uint64_t)(-38LL);
    return 0;
}"""
    elif drv.arch == "riscv64":
        cpu_struct = "typedef struct { uint64_t x[32]; uint64_t pc, halted; } JanusLlCpu;"
        sp_setup = "cpu.x[2] = mem.base_va + mem.size - 0x1000ULL;"
        ret_reg = "cpu.x[10]"
        sc_impl = """int32_t janus_ll_rv64_syscall(JanusLlCpu *cpu, JanusLlMem *mem, JanusLlHarden *harden) {
    uint64_t nr = cpu->x[17], a0 = cpu->x[10], a1 = cpu->x[11], a2 = cpu->x[12];
    if (nr == 64ULL) {
        const uint8_t *p = resolve_guest_ptr(mem, a1, (size_t)a2);
        if (!p) { harden->last_error = -12; return -12; }
        ssize_t w = write((int)a0, p, (size_t)a2);
        cpu->x[10] = (uint64_t)w;
        return 0;
    }
    if (nr == 93ULL || nr == 94ULL) { cpu->halted = 1ULL; cpu->x[10] = a0; return 1; }
    cpu->x[10] = (uint64_t)(-38LL);
    return 0;
}"""
    else:
        cpu_struct = """typedef struct {
    uint64_t gpr[16];
    uint64_t xmm[32];
    uint64_t rip;
    uint64_t flags_a;
    uint64_t flags_b;
    uint64_t cf, zf, sf, of;
    uint64_t halted;
} JanusLlCpu;"""
        sp_setup = "cpu.gpr[4] = mem.base_va + mem.size - 0x1000ULL;"
        ret_reg = "cpu.gpr[0]"
        sc_impl = """int32_t janus_ll_syscall(JanusLlCpu *cpu, JanusLlMem *mem, JanusLlHarden *harden) {
    uint64_t nr = cpu->gpr[0], a0 = cpu->gpr[7], a1 = cpu->gpr[6], a2 = cpu->gpr[2];
    if (nr == 1ULL) {
        const uint8_t *p = resolve_guest_ptr(mem, a1, (size_t)a2);
        if (!p) { harden->last_error = -12; return -12; }
        ssize_t w = write((int)a0, p, (size_t)a2);
        cpu->gpr[0] = (uint64_t)w;
        return 0;
    }
    if (nr == 60ULL || nr == 231ULL) { cpu->halted = 1ULL; cpu->gpr[0] = a0; return 1; }
    cpu->gpr[0] = (uint64_t)(-38LL);
    return 0;
}"""
    return f"""/* JANUS-AOT v2.1.0 Multi-ISA LLVM-IR Cross-OS POSIX Syscall Host Harness ({drv.arch}) */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

{cpu_struct}

typedef struct {{
    uint8_t *base;
    uint64_t base_va;
    uint64_t size;
    const uint8_t *ro_base;
    uint64_t ro_va;
    uint64_t ro_size;
}} JanusLlMem;

typedef struct {{
    uint64_t steps;
    uint64_t max_blocks;
    uint64_t canary_head;
    uint64_t canary_tail;
    int32_t  last_error;
    int32_t  pad;
}} JanusLlHarden;

extern int32_t {prefix}_entry(JanusLlCpu *cpu, JanusLlMem *mem, JanusLlHarden *harden, uint64_t start_va);

static const uint8_t g_guest_image[{max(1, len(drv.image))}] = {{ {img_hex or '0'} }};

static const uint8_t *resolve_guest_ptr(const JanusLlMem *mem, uint64_t va, size_t n) {{
    if (va >= mem->base_va && (va - mem->base_va) + n <= mem->size) {{
        return mem->base + (va - mem->base_va);
    }}
    if (va >= mem->ro_va && (va - mem->ro_va) + n <= mem->ro_size) {{
        return mem->ro_base + (va - mem->ro_va);
    }}
    return NULL;
}}

{sc_impl}

int main(void) {{
    static uint8_t guest_ram[1048576];
    memset(guest_ram, 0, sizeof(guest_ram));
    JanusLlMem mem;
    mem.base = guest_ram;
    mem.base_va = 0x20000000ULL;
    mem.size = sizeof(guest_ram);
    mem.ro_base = g_guest_image;
    mem.ro_va = 0x{drv.image_base:x}ULL;
    mem.ro_size = sizeof(g_guest_image);

    JanusLlCpu cpu;
    memset(&cpu, 0, sizeof(cpu));
    {sp_setup}

    JanusLlHarden harden;
    memset(&harden, 0, sizeof(harden));
    harden.max_blocks = {max_blocks}ULL;
    harden.canary_head = 0x{CANARY_HEAD:x}ULL;
    harden.canary_tail = 0x{CANARY_TAIL:x}ULL;

    int32_t rc = {prefix}_entry(&cpu, &mem, &harden, 0x{drv.entry_va:x}ULL);
    if (rc < 0) {{
        fprintf(stderr, "JANUS_HARDEN_TRAP %d\\n", rc);
        return 128 + (-rc);
    }}
    return (int)({ret_reg} & 0xFFu);
}}
"""


def _build_portable_posix_c11_harness(drv, pfx: str) -> str:
    """Portable C11 POSIX syscall host harness for lifted ARM64, RISC-V 64, and x86-32 guests."""
    up = pfx.upper()
    if drv.arch == "arm64":
        return f"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "{pfx}_lifted.c"
static uint8_t g_stack[262144];
static uint8_t g_img[{up}_IMAGE_SIZE];
static void on_svc(janus_arm64_cpu_t *c, uint32_t idx, const char *name) {{
    (void)idx; (void)name;
    uint64_t nr = c->x[8], a0 = c->x[0], a1 = c->x[1], a2 = c->x[2];
    if (nr == 64ULL || nr == 4ULL) {{
        uint8_t buf[4096];
        size_t n = a2 > sizeof(buf) ? sizeof(buf) : (size_t)a2;
        for (size_t i = 0; i < n; ++i) buf[i] = janus_arm64_mem_r8(c->bus, a1 + i);
        ssize_t w = write((int)a0, buf, n);
        c->x[0] = (uint64_t)w;
        return;
    }}
    if (nr == 93ULL || nr == 94ULL || nr == 1ULL) {{ c->halted = 1; c->x[0] = a0; return; }}
    c->x[0] = (uint64_t)(-38LL);
}}
int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    janus_arm64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_arm64_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x40000000ULL, sizeof(g_stack), g_stack, JANUS_MEM_RAM);
    janus_arm64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.sp = 0x4003E000ULL; cpu.on_import = on_svc;
    {pfx}_call(&cpu, {up}_ENTRY_VA);
    return (int)(cpu.x[0] & 0xFFu);
}}
"""
    if drv.arch == "riscv64":
        return f"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "{pfx}_lifted.c"
static uint8_t g_stack[262144];
static uint8_t g_img[{up}_IMAGE_SIZE];
static void on_ecall(janus_rv64_cpu_t *c, uint32_t idx, const char *name) {{
    (void)idx; (void)name;
    uint64_t nr = c->x[17], a0 = c->x[10], a1 = c->x[11], a2 = c->x[12];
    if (nr == 64ULL) {{
        uint8_t buf[4096];
        size_t n = a2 > sizeof(buf) ? sizeof(buf) : (size_t)a2;
        for (size_t i = 0; i < n; ++i) buf[i] = janus_rv64_mem_r8(c->bus, a1 + i);
        ssize_t w = write((int)a0, buf, n);
        c->x[10] = (uint64_t)w;
        return;
    }}
    if (nr == 93ULL || nr == 94ULL) {{ c->halted = 1; c->x[10] = a0; return; }}
    c->x[10] = (uint64_t)(-38LL);
}}
int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    janus_rv64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_rv64_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_rv64_bus_map(&bus, 0x40000000ULL, sizeof(g_stack), g_stack, JANUS_MEM_RAM);
    janus_rv64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.x[2] = 0x4003E000ULL; cpu.on_import = on_ecall;
    {pfx}_call(&cpu, {up}_ENTRY_VA);
    return (int)(cpu.x[10] & 0xFFu);
}}
"""
    # x86-32 Linux ELF32 (int 0x80: write=4, exit=1, exit_group=252)
    return f"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "{pfx}_lifted.c"
static uint8_t g_stack[262144];
static uint8_t g_img[{up}_IMAGE_SIZE];
static void on_int(janus_x86_cpu_t *c, uint32_t idx) {{
    if (idx != 0xFFFF0080u) {{ c->halted = 1; return; }}
    uint32_t nr = c->r[0], a0 = c->r[3], a1 = c->r[1], a2 = c->r[2];
    if (nr == 4u) {{
        uint8_t buf[4096];
        size_t n = a2 > sizeof(buf) ? sizeof(buf) : (size_t)a2;
        for (size_t i = 0; i < n; ++i) buf[i] = janus_mem_r8(c->bus, a1 + (uint32_t)i);
        ssize_t w = write((int)a0, buf, n);
        c->r[0] = (uint32_t)w;
        return;
    }}
    if (nr == 1u || nr == 252u) {{ c->halted = 1; c->r[0] = a0; return; }}
    c->r[0] = (uint32_t)(-38);
}}
int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(g_stack), g_stack, JANUS_MEM_RAM);
    janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[4] = 0x4003E000u; cpu.on_import = on_int;
    {pfx}_call(&cpu, {up}_ENTRY_VA);
    return (int)(cpu.r[0] & 0xFFu);
}}
"""


def translate_userland_binary(
    source_path: str | Path,
    *,
    target: str,
    out_path: str | Path,
    harden: bool = True,
    backend: str = "c11",
    verify: bool = False,
    with_deps_dirs: Optional[List[str | Path]] = None,
) -> TranslationResult:
    """Translate an unmodified ELF64, PE32/PE32+, or Mach-O binary into a native target executable or WASM."""
    if target not in TRANSLATE_TARGETS:
        raise ValueError(f"Unsupported translate target {target!r}; choose from {TRANSLATE_TARGETS}")
    if backend not in ("c11", "llvm-ir"):
        raise ValueError(f"Unsupported translate backend {backend!r}; choose 'c11' or 'llvm-ir'")

    src_p = Path(source_path).resolve()
    out_p = Path(out_path).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    raw = src_p.read_bytes()
    t0 = time.monotonic()

    # 1. WASM target
    if target == "wasm":
        if backend == "llvm-ir":
            rep = recomp_binary_to_wasm(
                src_p, out_p, harden=harden, backend="llvm-ir", verify_node=verify
            )
            ob = out_p.read_bytes()
            return TranslationResult(
                source_path=str(src_p),
                source_format=str(rep.get("format", "UNKNOWN")),
                source_arch=str(rep.get("arch", "unknown")),
                target=target,
                backend=backend,
                output_path=str(out_p),
                output_format=_detect_output_format(out_p),
                output_size=len(ob),
                output_sha256=hashlib.sha256(ob).hexdigest(),
                block_count=int(rep.get("blocks", 0)),
                insn_count=int(rep.get("insns", 0)),
                import_count=int(rep.get("import_count", 0)),
                hardened=harden,
                elapsed_seconds=round(time.monotonic() - t0, 3),
                verified=bool(verify and rep.get("passed")),
                verify_stdout=str((rep.get("node_verify") or {}).get("stdout", "")),
                verify_returncode=0 if rep.get("passed") else 1,
                passed=bool(rep.get("passed")),
                details={"vector_ops_emitted": int(rep.get("vector_ops_emitted", 0))},
            )
        rep = recomp_binary_to_wasm(src_p, out_p, harden=harden, size_opt=True, verify_node=verify)
        ob = out_p.read_bytes()
        return TranslationResult(
            source_path=str(src_p),
            source_format=str(rep.get("format", "UNKNOWN")),
            source_arch=str(rep.get("arch", "unknown")),
            target=target,
            backend=backend,
            output_path=str(out_p),
            output_format="WASM",
            output_size=len(ob),
            output_sha256=hashlib.sha256(ob).hexdigest(),
            block_count=int(rep.get("blocks", 0)),
            insn_count=int(rep.get("insns", 0)),
            import_count=int(rep.get("import_count", 0)),
            hardened=harden,
            elapsed_seconds=round(time.monotonic() - t0, 3),
            verified=bool(verify and rep.get("passed")),
            verify_stdout=str((rep.get("node_verify") or {}).get("stdout", "")),
            verify_returncode=0 if rep.get("passed") else 1,
            passed=bool(rep.get("passed")),
            details=rep,
        )

    is_pe = len(raw) >= 2 and raw[:2] == b"MZ"

    # 2. Direct LLVM-IR backend for native ELF64 (x86_64, arm64, riscv64) -> host native executable
    if backend == "llvm-ir":
        if is_pe:
            raise ValueError("--backend llvm-ir currently targets ELF64 syscall executables (x86_64, arm64, riscv64); use --backend c11 for Windows PE")
        drv = load_driver_bytes(raw, name=src_p.name)
        ir_res = lift_any_to_llvm_ir(drv, prefix="tr_ll", harden=harden)
        har_c = _build_llvm_ir_linux_syscall_harness_c(drv, "tr_ll", harden)
        compile_llvm_ir_with_host_harness(ir_res, har_c, out_p, target="native", opt_level="O3")
        ob = out_p.read_bytes()
        v_ok, v_out, v_rc = False, "", None
        if verify:
            vr = subprocess.run([str(out_p)], capture_output=True, text=True, timeout=30)
            v_ok = vr.returncode == 0
            v_out = vr.stdout
            v_rc = vr.returncode
        return TranslationResult(
            source_path=str(src_p),
            source_format=drv.fmt,
            source_arch=drv.arch,
            target=target,
            backend="llvm-ir",
            output_path=str(out_p),
            output_format=_detect_output_format(out_p),
            output_size=len(ob),
            output_sha256=hashlib.sha256(ob).hexdigest(),
            block_count=ir_res.block_count,
            insn_count=ir_res.insn_count,
            import_count=len(drv.imports),
            hardened=harden,
            elapsed_seconds=round(time.monotonic() - t0, 3),
            verified=v_ok,
            verify_stdout=v_out,
            verify_returncode=v_rc,
            passed=(v_ok if verify else True),
            details={"vector_ops_emitted": ir_res.vector_ops_emitted},
        )

    # 3. C11 Cross-OS Translation
    with tempfile.TemporaryDirectory(prefix="janus_translate_") as td:
        tdp = Path(td)
        compile_via = ""
        if is_pe:
            if target in ("macos-arm64", "win-arm64"):
                t_os = "macos_arm64" if target == "macos-arm64" else "win_arm64"
                wres = recompile_windows_userland_pe(raw, name=src_p.stem, target_os=t_os, out_dir=tdp, harden=harden)
                shutil.copy2(wres.output_binary, out_p)
                os.chmod(out_p, 0o755)
                src_fmt, src_arch = wres.source_format, wres.source_arch
                blocks, insns, imps = wres.block_count, wres.insn_count, wres.import_count
                compile_via = t_os
            else:
                # Windows PE32+/PE32 -> native Linux ELF64 (x86_64 or arm64) with Win32-to-POSIX thunking!
                drv = load_driver_bytes(raw, name=src_p.name)
                pfx = "tr_win"
                lift = lift_x64_driver(drv, prefix=pfx, strict=True) if drv.arch == "x86_64" else lift_x86_driver(drv, prefix=pfx, strict=True)
                if harden:
                    lift = harden_lifted_c(lift).lift
                (tdp / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
                harness = (
                    _build_win_x64_host_harness_c(drv, pfx=pfx, harden=harden)
                    if drv.arch == "x86_64"
                    else _build_win_x86_host_harness_c(drv, pfx=pfx, harden=harden)
                )
                hpath = tdp / f"{pfx}_win_linux_main.c"
                hpath.write_text(harness, encoding="utf-8")
                linux_arch = "x86_64" if target == "linux-x86_64" else "arm64"
                tmp_out = tdp / f"{pfx}_linux_{linux_arch}"
                compile_via = _compile_posix_c_for_linux(tdp, hpath, tmp_out, linux_arch=linux_arch)
                shutil.copy2(tmp_out, out_p)
                os.chmod(out_p, 0o755)
                src_fmt, src_arch = drv.fmt, drv.arch
                blocks, insns, imps = lift.block_count, lift.insn_count, len(drv.imports)
        else:
            # Multi-ISA ELF32/ELF64 or Mach-O (x86_64, arm64, riscv64, x86_32) + optional --with-deps DSO closure
            closure_info: Dict[str, Any] = {}
            merged_closure_drv = None
            if with_deps_dirs:
                from .formats import (
                    IMAGE_SCN_MEM_EXECUTE,
                    IMAGE_SCN_MEM_READ,
                    IMAGE_SCN_MEM_WRITE,
                    LoadedDriver,
                    SectionInfo,
                )
                from .linker_closure import build_dynamic_closure, load_elf64_module_from_disk
                search_dirs = [Path(d).resolve() for d in with_deps_dirs]
                root_mod = load_elf64_module_from_disk(src_p)
                mod_paths: Dict[str, Path] = {root_mod.name: src_p}

                def _dep_loader(soname: str, rpaths: List[str]):
                    for sd in list(search_dirs) + [Path(r) for r in rpaths]:
                        cand = sd / soname
                        if cand.is_file():
                            mod_paths[cand.name] = cand
                            return load_elf64_module_from_disk(cand)
                    return None

                plan = build_dynamic_closure(root_mod, _dep_loader, base_stride=0x10000)
                closure_info = {
                    "closure_modules": [m.descriptor.name for m in plan.userland_modules],
                    "host_bridged_libs": list(plan.host_bridged_libs),
                    "resolved_symbols": len(plan.global_symbol_vas),
                    "total_tls_size": plan.total_tls_size,
                }
                if len(plan.userland_modules) >= 2:
                    root_drv = load_driver_bytes(raw, name=src_p.name)
                    min_va = plan.userland_modules[0].base_va
                    max_va = max(inst.base_va + len(inst.relocated_image) for inst in plan.userland_modules)
                    merged_img = bytearray(max_va - min_va)
                    merged_secs: List[SectionInfo] = []
                    for inst in plan.userland_modules:
                        off0 = inst.base_va - min_va
                        merged_img[off0 : off0 + len(inst.relocated_image)] = inst.relocated_image
                        mp = mod_paths.get(inst.descriptor.name)
                        if mp and mp.is_file():
                            sub_drv = load_driver_bytes(mp.read_bytes(), name=inst.descriptor.name)
                            slide = inst.base_va - inst.descriptor.base_bias
                            for sec in sub_drv.sections:
                                sva = sec.vaddr + slide
                                if sva >= inst.base_va:
                                    merged_secs.append(
                                        SectionInfo(
                                            f"{inst.descriptor.name}:{sec.name}",
                                            sva,
                                            sec.vsize,
                                            sec.raw_size,
                                            sec.characteristics,
                                        )
                                    )
                        else:
                            merged_secs.append(
                                SectionInfo(
                                    inst.descriptor.name,
                                    inst.base_va,
                                    len(inst.relocated_image),
                                    len(inst.relocated_image),
                                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
                                )
                            )
                    root_slide = plan.userland_modules[0].base_va - plan.userland_modules[0].descriptor.base_bias
                    merged_closure_drv = LoadedDriver(
                        name=f"{src_p.stem}_closure",
                        source_path=str(src_p),
                        sha256=hashlib.sha256(bytes(merged_img)).hexdigest(),
                        raw_size=len(merged_img),
                        fmt="ELF64",
                        arch=root_drv.arch,
                        image_base=min_va,
                        entry_va=root_drv.entry_va + root_slide,
                        image=merged_img,
                        sections=merged_secs,
                        exports=dict(plan.global_symbol_vas),
                    )
            drv_probe = merged_closure_drv if merged_closure_drv is not None else load_driver_bytes(raw, name=src_p.name)
            if merged_closure_drv is not None and drv_probe.arch == "x86_64" and target == "macos-arm64":
                pfx = "tr_cls"
                lift = lift_x64_driver(drv_probe, prefix=pfx, strict=True)
                if harden:
                    lift = harden_lifted_c(lift).lift
                (tdp / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
                hpath = tdp / f"{pfx}_userland_main.c"
                hpath.write_text(
                    _build_userland_harness_c(drv_probe, pfx=pfx, sharded=False, harden=harden, fallback_interp=False, atomic_lock=True),
                    encoding="utf-8",
                )
                cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else (shutil.which("clang") or "clang")
                subprocess.run(
                    [cc, "-O2", "-I", str(tdp), "-DJANUS_X64_THREAD_LOCAL=1", "-DJANUS_X64_ATOMIC_LOCK=1", "-Wno-unused-function", "-Wno-unused-variable", str(hpath), "-o", str(out_p)],
                    check=True, capture_output=True, text=True, timeout=300,
                )
                os.chmod(out_p, 0o755)
                src_fmt, src_arch = drv_probe.fmt, drv_probe.arch
                blocks, insns, imps = lift.block_count, lift.insn_count, len(drv_probe.imports)
                compile_via = "macos_arm64_multi_dso_closure"
            elif drv_probe.arch in ("arm64", "riscv64", "x86_32"):
                pfx = f"tr_{drv_probe.arch}"
                if drv_probe.arch == "arm64":
                    lift = lift_arm64_driver(drv_probe, prefix=pfx, strict=True)
                elif drv_probe.arch == "riscv64":
                    lift = lift_riscv64_driver(drv_probe, prefix=pfx, strict=True)
                else:
                    lift = lift_x86_driver(drv_probe, prefix=pfx, strict=True)
                if harden:
                    lift = harden_lifted_c(lift).lift
                (tdp / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
                hpath = tdp / f"{pfx}_posix_main.c"
                hpath.write_text(_build_portable_posix_c11_harness(drv_probe, pfx), encoding="utf-8")
                if target == "macos-arm64":
                    cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else (shutil.which("clang") or "clang")
                    subprocess.run(
                        [cc, "-O2", "-I", str(tdp), "-Wno-unused-function", "-Wno-unused-variable", str(hpath), "-o", str(out_p)],
                        check=True, capture_output=True, text=True, timeout=300,
                    )
                    os.chmod(out_p, 0o755)
                    compile_via = "macos_arm64_portable_posix"
                elif target in ("linux-x86_64", "linux-arm64"):
                    linux_arch = "x86_64" if target == "linux-x86_64" else "arm64"
                    tmp_out = tdp / f"{pfx}_linux_{linux_arch}"
                    compile_via = _compile_posix_c_for_linux(tdp, hpath, tmp_out, linux_arch=linux_arch)
                    shutil.copy2(tmp_out, out_p)
                    os.chmod(out_p, 0o755)
                else:
                    raise ValueError(f"Unsupported {drv_probe.arch} translation target {target!r}")
                src_fmt, src_arch = drv_probe.fmt, drv_probe.arch
                blocks, insns, imps = lift.block_count, lift.insn_count, len(drv_probe.imports)
            elif target == "macos-arm64":
                ures = recompile_userland_binary(raw, name=src_p.stem, target_os="macos_arm64", out_dir=tdp, harden=harden)
                shutil.copy2(ures.output_binary, out_p)
                os.chmod(out_p, 0o755)
                src_fmt, src_arch = ures.source_format, ures.source_arch
                blocks, insns, imps = ures.block_count, ures.insn_count, ures.import_count
                compile_via = "macos_arm64"
            elif target in ("linux-x86_64", "linux-arm64"):
                drv = load_driver_bytes(raw, name=src_p.name, slice_arch="x86_64")
                pfx = "tr_elf"
                lift = lift_x64_driver(drv, prefix=pfx, strict=True)
                if harden:
                    lift = harden_lifted_c(lift).lift
                (tdp / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
                hpath = tdp / f"{pfx}_userland_main.c"
                hpath.write_text(
                    _build_userland_harness_c(drv, pfx=pfx, sharded=False, harden=harden, fallback_interp=False, atomic_lock=True),
                    encoding="utf-8",
                )
                linux_arch = "x86_64" if target == "linux-x86_64" else "arm64"
                tmp_out = tdp / f"{pfx}_linux_{linux_arch}"
                compile_via = _compile_posix_c_for_linux(
                    tdp, hpath, tmp_out, linux_arch=linux_arch,
                    extra_defs=["-DJANUS_X64_THREAD_LOCAL=1", "-DJANUS_X64_ATOMIC_LOCK=1"],
                )
                shutil.copy2(tmp_out, out_p)
                os.chmod(out_p, 0o755)
                src_fmt, src_arch = drv.fmt, drv.arch
                blocks, insns, imps = lift.block_count, lift.insn_count, len(drv.imports)
            else:
                raise ValueError(f"Unsupported ELF/Mach-O translation target {target!r}")

    ob = out_p.read_bytes()
    out_fmt = _detect_output_format(out_p)
    v_ok, v_out, v_rc = False, "", None
    if verify:
        if target == "macos-arm64" and sys.platform == "darwin":
            vr = subprocess.run([str(out_p)], capture_output=True, text=True, timeout=30)
            v_ok = vr.returncode == 0
            v_out = vr.stdout
            v_rc = vr.returncode
        elif target in ("linux-x86_64", "linux-arm64"):
            if sys.platform == "linux":
                vr = subprocess.run([str(out_p)], capture_output=True, text=True, timeout=30)
                v_ok, v_out, v_rc = (vr.returncode == 0), vr.stdout, vr.returncode
            else:
                img = _find_linux_docker_image()
                if img:
                    plat = "linux/amd64" if target == "linux-x86_64" else "linux/arm64"
                    vr = subprocess.run(
                        ["docker", "run", "--rm", "--entrypoint", "", "--platform", plat, "-v", f"{out_p.parent.resolve()}:/runbin", img, f"/runbin/{out_p.name}"],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    v_ok, v_out, v_rc = (vr.returncode == 0), vr.stdout, vr.returncode

    return TranslationResult(
        source_path=str(src_p),
        source_format=src_fmt,
        source_arch=src_arch,
        target=target,
        backend=backend,
        output_path=str(out_p),
        output_format=out_fmt,
        output_size=len(ob),
        output_sha256=hashlib.sha256(ob).hexdigest(),
        block_count=blocks,
        insn_count=insns,
        import_count=imps,
        hardened=harden,
        elapsed_seconds=round(time.monotonic() - t0, 3),
        verified=v_ok,
        verify_stdout=v_out,
        verify_returncode=v_rc,
        passed=(v_ok if verify else True),
        details={"compile_via": compile_via, **(closure_info if not is_pe else {})},
    )


__all__ = [
    "TRANSLATE_TARGETS",
    "TranslationResult",
    "translate_userland_binary",
]
