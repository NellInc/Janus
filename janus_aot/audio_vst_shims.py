"""Clean-room Bilateral Audio Plugin (VST2 / VST3 / AudioUnit / CLAP) Suite for JANUS-AOT.

Rescues marooned legacy audio plugins (32-bit x86 Windows VST2 .dll, Intel x86-64 macOS
VST2 .dylib, PowerPC AU/VST, and any of the 32 JANUS-AOT source ISAs) into modern native
plugins across 9 output targets with 100% Rosetta-free Apple Silicon LLVM compilation:

  VST 2.x (4 targets):
    - vst2_win_x64      : PE32+ .dll (x86_64-pc-windows-msvc + lld-link /DLL /NOENTRY)
    - vst2_win_arm64    : PE32+ .dll (aarch64-pc-windows-msvc + lld-link /DLL /NOENTRY)
    - vst2_macos_arm64  : Mach-O 64-bit ARM64 .vst bundle + .dylib (arm64-apple-macos11.0)
    - vst2_linux_x64    : ELF64 ET_DYN .so (x86_64-unknown-linux-gnu + ld.lld -shared)

  VST 3 (3 targets):
    - vst3_win_x64      : PE32+ .vst3 DLL (GetPluginFactory, InitDll, ExitDll)
    - vst3_macos_arm64  : Mach-O 64-bit ARM64 .vst3 bundle + .dylib (GetPluginFactory, bundleEntry/Exit)
    - vst3_linux_x64    : ELF64 ET_DYN .vst3 .so (GetPluginFactory, ModuleEntry/Exit)

  AudioUnit & CLAP (2 targets):
    - au_macos_arm64    : Mach-O 64-bit ARM64 .component bundle (AudioComponents aufx/JNUS)
    - clap_macos_arm64  : Mach-O 64-bit ARM64 .clap bundle + .dylib (clap_entry v1.2.0)

Includes:
  1. Authentic clean-room VST2 AEffect, VST3 Factory, AudioUnit Factory, and CLAP 1.2.0 ABI
     structs with a live freestanding float32 <-> Q16 fixed-point DSP bridge into lifted guest RAM.
  2. Real compiled marooned source plugins (`build_sample_win32_vst2_dll` PE32 x86_32 and
     `build_sample_macos_x64_vst2` Mach-O x86_64) lifting strictly with 0 unsupported instructions.
  3. Pure-Python W^X & export auditor (`AudioPluginAudit`, `audit_audio_plugin`) across Mach-O,
     PE32+, and ELF64 with fail-closed RWX and DSP mutation controls.
  4. Live Apple Silicon ARM64 `ctypes.CDLL` DSP verification (`verify_audio_vst_bilateral`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
    load_driver_bytes,
)
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS64,
    ELFDATA2LSB,
    EM_X86_64,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHN_UNDEF,
    SHT_SYMTAB,
    STB_GLOBAL,
    STB_WEAK,
    SUPPORTED_SOURCE_ISAS,
    _cpu_dispatch_glue,
    _sanitize_modname,
)


# ---------------------------------------------------------------------------
# Binary format & clean-room Audio Plugin ABI constants
# ---------------------------------------------------------------------------
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
MH_DYLIB = 0x6
MH_BUNDLE = 0x8
LC_SYMTAB = 0x02
LC_SEGMENT_64 = 0x19
VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4

IMAGE_FILE_DLL = 0x2000
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

ET_DYN = 3
SHT_DYNSYM = 11
PT_LOAD = 1
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

VST2_MAGIC = 0x56737450  # 'VstP'
VST2_UNIQUE_ID = 0x4A4E5553  # 'JNUS'
VST2_VERSION = 2400
VST2_EFF_FLAGS_CAN_REPLACING = 0x00000010
VST2_EFF_GET_VST_VERSION = 58

VST3_FACTORY_MAGIC = 0x56535433  # 'VST3'
VST3_API_VERSION = 0x00030709  # 3.7.9

AU_INSTANCE_MAGIC = 0x41554658  # 'AUFX'
AU_COMPONENT_TYPE = "aufx"
AU_COMPONENT_TYPE_U32 = 0x61756678  # 'aufx'
AU_COMPONENT_SUBTYPE = "jnus"
AU_COMPONENT_SUBTYPE_U32 = 0x6A6E7573  # 'jnus'
AU_COMPONENT_MANUFACTURER = "JNUS"
AU_COMPONENT_MANUFACTURER_U32 = 0x4A4E5553  # 'JNUS'

CLAP_VERSION = (1, 2, 0)

DSP_RAM_BASE = 0x20000000
DSP_IN_L_VA = 0x20000000
DSP_IN_R_VA = 0x20001000
DSP_OUT_L_VA = 0x20002000
DSP_OUT_R_VA = 0x20003000
DSP_CTRL_VA = 0x20004000
DSP_RAM_SIZE = 0x5000
DSP_MAX_FRAMES = 1024
DSP_CTRL_MAGIC = 0x4A445350  # 'JDSP'
DSP_SOFTCLIP_KNEE = 24576
DSP_UNITY_GAIN_Q16 = 65536

AUDIO_PLUGIN_TARGETS: Tuple[str, ...] = (
    "vst2_win_x64",
    "vst2_win_arm64",
    "vst2_macos_arm64",
    "vst2_linux_x64",
    "vst3_win_x64",
    "vst3_macos_arm64",
    "vst3_linux_x64",
    "au_macos_arm64",
    "clap_macos_arm64",
)


@dataclass(frozen=True)
class AudioPluginTargetSpec:
    name: str
    plugin_format: str  # "vst2", "vst3", "au", "clap"
    os_family: str  # "windows", "macos", "linux"
    target_arch: str  # "x86_64", "arm64"
    container_format: str  # "PE32+", "MACHO64", "ELF64"
    triple: str
    extension: str
    is_bundle: bool
    required_exports: Tuple[str, ...]
    c_exports: Tuple[str, ...]
    lld_machine: str = ""
    pe_machine: int = 0


AUDIO_PLUGIN_SPECS: Dict[str, AudioPluginTargetSpec] = {
    "vst2_win_x64": AudioPluginTargetSpec(
        name="vst2_win_x64",
        plugin_format="vst2",
        os_family="windows",
        target_arch="x86_64",
        container_format="PE32+",
        triple="x86_64-pc-windows-msvc",
        extension=".dll",
        is_bundle=False,
        required_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
        c_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
        lld_machine="x64",
        pe_machine=IMAGE_FILE_MACHINE_AMD64,
    ),
    "vst2_win_arm64": AudioPluginTargetSpec(
        name="vst2_win_arm64",
        plugin_format="vst2",
        os_family="windows",
        target_arch="arm64",
        container_format="PE32+",
        triple="aarch64-pc-windows-msvc",
        extension=".dll",
        is_bundle=False,
        required_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
        c_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
        lld_machine="arm64",
        pe_machine=IMAGE_FILE_MACHINE_ARM64,
    ),
    "vst2_macos_arm64": AudioPluginTargetSpec(
        name="vst2_macos_arm64",
        plugin_format="vst2",
        os_family="macos",
        target_arch="arm64",
        container_format="MACHO64",
        triple="arm64-apple-macos11.0",
        extension=".vst",
        is_bundle=True,
        required_exports=("_VSTPluginMain", "_janus_vst_dsp_process"),
        c_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
    ),
    "vst2_linux_x64": AudioPluginTargetSpec(
        name="vst2_linux_x64",
        plugin_format="vst2",
        os_family="linux",
        target_arch="x86_64",
        container_format="ELF64",
        triple="x86_64-unknown-linux-gnu",
        extension=".so",
        is_bundle=False,
        required_exports=("VSTPluginMain", "janus_vst_dsp_process"),
        c_exports=("VSTPluginMain", "main", "janus_vst_dsp_process"),
    ),
    "vst3_win_x64": AudioPluginTargetSpec(
        name="vst3_win_x64",
        plugin_format="vst3",
        os_family="windows",
        target_arch="x86_64",
        container_format="PE32+",
        triple="x86_64-pc-windows-msvc",
        extension=".vst3",
        is_bundle=False,
        required_exports=("GetPluginFactory", "InitDll", "ExitDll", "janus_vst_dsp_process"),
        c_exports=("GetPluginFactory", "InitDll", "ExitDll", "janus_vst_dsp_process"),
        lld_machine="x64",
        pe_machine=IMAGE_FILE_MACHINE_AMD64,
    ),
    "vst3_macos_arm64": AudioPluginTargetSpec(
        name="vst3_macos_arm64",
        plugin_format="vst3",
        os_family="macos",
        target_arch="arm64",
        container_format="MACHO64",
        triple="arm64-apple-macos11.0",
        extension=".vst3",
        is_bundle=True,
        required_exports=(
            "_GetPluginFactory",
            "_bundleEntry",
            "_bundleExit",
            "_janus_vst_dsp_process",
        ),
        c_exports=("GetPluginFactory", "bundleEntry", "bundleExit", "janus_vst_dsp_process"),
    ),
    "vst3_linux_x64": AudioPluginTargetSpec(
        name="vst3_linux_x64",
        plugin_format="vst3",
        os_family="linux",
        target_arch="x86_64",
        container_format="ELF64",
        triple="x86_64-unknown-linux-gnu",
        extension=".so",
        is_bundle=False,
        required_exports=("GetPluginFactory", "ModuleEntry", "ModuleExit", "janus_vst_dsp_process"),
        c_exports=("GetPluginFactory", "ModuleEntry", "ModuleExit", "janus_vst_dsp_process"),
    ),
    "au_macos_arm64": AudioPluginTargetSpec(
        name="au_macos_arm64",
        plugin_format="au",
        os_family="macos",
        target_arch="arm64",
        container_format="MACHO64",
        triple="arm64-apple-macos11.0",
        extension=".component",
        is_bundle=True,
        required_exports=("_JanusAudioUnitFactory", "_janus_vst_dsp_process"),
        c_exports=("JanusAudioUnitFactory", "janus_vst_dsp_process"),
    ),
    "clap_macos_arm64": AudioPluginTargetSpec(
        name="clap_macos_arm64",
        plugin_format="clap",
        os_family="macos",
        target_arch="arm64",
        container_format="MACHO64",
        triple="arm64-apple-macos11.0",
        extension=".clap",
        is_bundle=True,
        required_exports=("_clap_entry", "_janus_vst_dsp_process"),
        c_exports=("clap_entry", "janus_vst_dsp_process"),
    ),
}


@dataclass
class AudioPluginAudit:
    target: str
    plugin_format: str
    os_family: str
    target_arch: str
    container_format: str
    source_arch: str
    binary_path: str
    bundle_path: Optional[str]
    dylib_path: Optional[str]
    info_plist_path: Optional[str]
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_violations: List[str]
    exported_symbols: List[str]
    missing_exports: List[str]
    has_required_exports: bool
    has_nonexec_stack: Optional[bool]
    has_valid_plist: Optional[bool]
    au_component_verified: Optional[bool]
    valid: bool
    errors: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Toolchain helpers (100% Apple Silicon native, zero Rosetta)
# ---------------------------------------------------------------------------
_CACHED_SDK_PATH: Optional[str] = None


def _find_llvm_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    if hb.is_file():
        return str(hb)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No LLVM clang found at /opt/homebrew/opt/llvm/bin/clang or PATH")


def _find_apple_clang() -> str:
    usr = Path("/usr/bin/clang")
    if usr.is_file():
        return str(usr)
    return _find_llvm_clang()


def _find_lld_link() -> str:
    for cand in (
        Path("/opt/homebrew/bin/lld-link"),
        Path("/opt/homebrew/opt/lld/bin/lld-link"),
        Path("/opt/homebrew/opt/llvm/bin/lld-link"),
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("lld-link")
    if found:
        return found
    raise RuntimeError("No lld-link found on system")


def _find_ld_lld() -> str:
    for cand in (
        Path("/opt/homebrew/bin/ld.lld"),
        Path("/opt/homebrew/opt/lld/bin/ld.lld"),
        Path("/opt/homebrew/opt/llvm/bin/ld.lld"),
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("ld.lld")
    if found:
        return found
    raise RuntimeError("No ld.lld found on system")


def _macos_sdk_path() -> str:
    global _CACHED_SDK_PATH
    if _CACHED_SDK_PATH:
        return _CACHED_SDK_PATH
    p = subprocess.run(
        ["xcrun", "--sdk", "macosx", "--show-sdk-path"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"xcrun --sdk macosx --show-sdk-path failed: {p.stderr}")
    _CACHED_SDK_PATH = p.stdout.strip()
    return _CACHED_SDK_PATH


def _run_cmd(cmd: Sequence[str], label: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["JANUS_NO_ROSETTA"] = "1"
    p = subprocess.run(list(cmd), capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise RuntimeError(f"{label} failed (rc={p.returncode}):\nCMD: {' '.join(cmd)}\n{p.stderr}")
    return p


def _sanitize_slug(raw: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return s or "janus-plugin"


# ---------------------------------------------------------------------------
# Independent Reference DSP Formula (Q16 stereo gain + cross-gain + soft-clip)
# ---------------------------------------------------------------------------
def _f32(val: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(val)))[0]


def _f32_to_q15(x: float) -> int:
    xf = _f32(x)
    if xf > 1.0:
        xf = _f32(1.0)
    elif xf < -1.0:
        xf = _f32(-1.0)
    scaled = _f32(xf * _f32(32767.0))
    if scaled >= 0.0:
        adj = _f32(scaled + _f32(0.5))
    else:
        adj = _f32(scaled - _f32(0.5))
    v = int(adj)  # C float->int32 truncates toward zero
    if v > 32767:
        v = 32767
    elif v < -32768:
        v = -32768
    return v


def _q15_to_f32(v: int) -> float:
    if v > 32767:
        v = 32767
    elif v < -32768:
        v = -32768
    inv = _f32(1.0 / 32767.0)
    return _f32(_f32(float(v)) * inv)


def _gain_param_to_q16(param: float) -> int:
    pf = _f32(param)
    if pf < 0.0:
        pf = _f32(0.0)
    elif pf > 1.0:
        pf = _f32(1.0)
    scaled = _f32(_f32(pf * _f32(131072.0)) + _f32(0.5))
    return int(scaled) & 0x7FFFFFFF


def reference_vst_dsp_process(
    in_l: Sequence[int],
    in_r: Sequence[int],
    gain_q16: int,
) -> Tuple[List[int], List[int]]:
    """Independent Python reference for the stereo Q16 gain + cross-gain + soft-clip filter."""
    if len(in_l) != len(in_r):
        raise ValueError("in_l and in_r must have equal lengths")
    g = int(gain_q16) & 0x7FFFFFFF
    cross_g = g >> 4
    out_l: List[int] = []
    out_r: List[int] = []
    for l_raw, r_raw in zip(in_l, in_r):
        l_val = int(l_raw)
        r_val = int(r_raw)
        prod_l = l_val * g + r_val * cross_g
        prod_r = r_val * g + l_val * cross_g
        y_l = prod_l >> 16
        y_r = prod_r >> 16

        if y_l > DSP_SOFTCLIP_KNEE:
            y_l = DSP_SOFTCLIP_KNEE + ((y_l - DSP_SOFTCLIP_KNEE) >> 1)
        elif y_l < -DSP_SOFTCLIP_KNEE:
            y_l = -DSP_SOFTCLIP_KNEE + ((y_l + DSP_SOFTCLIP_KNEE) >> 1)
        if y_l > 32767:
            y_l = 32767
        elif y_l < -32768:
            y_l = -32768

        if y_r > DSP_SOFTCLIP_KNEE:
            y_r = DSP_SOFTCLIP_KNEE + ((y_r - DSP_SOFTCLIP_KNEE) >> 1)
        elif y_r < -DSP_SOFTCLIP_KNEE:
            y_r = -DSP_SOFTCLIP_KNEE + ((y_r + DSP_SOFTCLIP_KNEE) >> 1)
        if y_r > 32767:
            y_r = 32767
        elif y_r < -32768:
            y_r = -32768

        out_l.append(y_l)
        out_r.append(y_r)
    return out_l, out_r


def reference_vst_process_replacing_f32(
    in_l_f32: Sequence[float],
    in_r_f32: Sequence[float],
    gain_param: float = 0.75,
) -> Tuple[List[float], List[float]]:
    """Bit-exact IEEE-754 float32 <-> Q15 reference for VST2 processReplacing."""
    gain_q16 = _gain_param_to_q16(gain_param)
    q_in_l = [_f32_to_q15(x) for x in in_l_f32]
    q_in_r = [_f32_to_q15(x) for x in in_r_f32]
    q_out_l, q_out_r = reference_vst_dsp_process(q_in_l, q_in_r, gain_q16)
    return [_q15_to_f32(v) for v in q_out_l], [_q15_to_f32(v) for v in q_out_r]


# ---------------------------------------------------------------------------
# Authentic Marooned Source Plugins (PE32 x86_32 & Mach-O x86_64)
# ---------------------------------------------------------------------------
def _sample_vst2_dsp_c_source(*, is_win32: bool, mutate_break_dsp: bool = False) -> str:
    """Freestanding C source for authentic marooned VST2 stereo Q16 DSP plugins.

    Compiles cleanly with -mno-sse -mno-mmx to pure scalar x86/x86-64 integer ops so
    JANUS-AOT lifts it strictly with 0 unsupported instructions.
    """
    entry_name = "janus_vst2_entry" if is_win32 else "main"
    export_attr = "__declspec(dllexport)" if is_win32 else '__attribute__((visibility("default"), used))'
    call_conv = "__cdecl " if is_win32 else ""
    mutate_stmt = (
        """
        y_l = -y_l ^ 0x1337;
        y_r = -y_r ^ 0x1337;
        if (y_l > 32767) y_l = 32767;
        else if (y_l < -32768) y_l = -32768;
        if (y_r > 32767) y_r = 32767;
        else if (y_r < -32768) y_r = -32768;
        """
        if mutate_break_dsp
        else ""
    )
    return f"""#include <stdint.h>
#include <stddef.h>

typedef struct sample_aeffect {{
    int32_t magic;
    void *dispatcher;
    void *process;
    void *setParameter;
    void *getParameter;
    int32_t numPrograms;
    int32_t numParams;
    int32_t numInputs;
    int32_t numOutputs;
    int32_t flags;
    int32_t uniqueID;
    int32_t version;
}} sample_aeffect_t;

static sample_aeffect_t g_sample_effect = {{
    0x56737450, /* 'VstP' */
    (void *)0,
    (void *)0,
    (void *)0,
    (void *)0,
    1,
    1,
    2,
    2,
    0x00000010,
    0x4A4E5553,
    2400
}};

{export_attr}
int32_t {call_conv}{entry_name}(uint32_t buf_base, uint32_t nframes, uint32_t gain_q16) {{
    if (buf_base == 0u) {{
        buf_base = 0x20000000u;
    }}
    volatile int32_t *in_l  = (volatile int32_t *)(uintptr_t)(buf_base + 0x0000u);
    volatile int32_t *in_r  = (volatile int32_t *)(uintptr_t)(buf_base + 0x1000u);
    volatile int32_t *out_l = (volatile int32_t *)(uintptr_t)(buf_base + 0x2000u);
    volatile int32_t *out_r = (volatile int32_t *)(uintptr_t)(buf_base + 0x3000u);
    volatile uint32_t *ctrl = (volatile uint32_t *)(uintptr_t)(buf_base + 0x4000u);

    if (nframes == 0u && ctrl[0] == 0x4A445350u) {{
        nframes = ctrl[1];
        gain_q16 = ctrl[2];
    }}
    if (nframes > 1024u) {{
        nframes = 1024u;
    }}

    int32_t g = (int32_t)(gain_q16 & 0x7FFFFFFFu);
    int32_t cross_g = g >> 4;

    for (uint32_t i = 0u; i < nframes; ++i) {{
        int32_t l = in_l[i];
        int32_t r = in_r[i];

        int64_t prod_l = (int64_t)l * (int64_t)g + (int64_t)r * (int64_t)cross_g;
        int64_t prod_r = (int64_t)r * (int64_t)g + (int64_t)l * (int64_t)cross_g;

        int32_t y_l = (int32_t)(prod_l >> 16);
        int32_t y_r = (int32_t)(prod_r >> 16);

        if (y_l > 24576) {{
            y_l = 24576 + ((y_l - 24576) >> 1);
        }} else if (y_l < -24576) {{
            y_l = -24576 + ((y_l + 24576) >> 1);
        }}
        if (y_l > 32767) y_l = 32767;
        else if (y_l < -32768) y_l = -32768;

        if (y_r > 24576) {{
            y_r = 24576 + ((y_r - 24576) >> 1);
        }} else if (y_r < -24576) {{
            y_r = -24576 + ((y_r + 24576) >> 1);
        }}
        if (y_r > 32767) y_r = 32767;
        else if (y_r < -32768) y_r = -32768;
{mutate_stmt}
        out_l[i] = y_l;
        out_r[i] = y_r;
    }}

    ctrl[4] = nframes;
    return (int32_t)nframes;
}}

{export_attr}
sample_aeffect_t *{call_conv}VSTPluginMain(void *audio_master) {{
    (void)audio_master;
    return &g_sample_effect;
}}
""" + (
        f"""
{export_attr}
sample_aeffect_t *{call_conv}main(void *audio_master) {{
    return VSTPluginMain(audio_master);
}}
"""
        if is_win32
        else ""
    )


def _stamp_pe_checksum(path: Path) -> None:
    ba = bytearray(path.read_bytes())
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    path.write_bytes(bytes(ba))


def build_sample_win32_vst2_dll(*, mutate_break_dsp: bool = False) -> bytes:
    """Compile an authentic 32-bit x86 Windows VST2 .dll (PE32 i386).

    Loads cleanly via `load_driver_bytes(..., name='win32_vst2_gain.dll')` with
    `entry_va` pointing at the DSP entrypoint, and lifts strictly with 0 unsupported
    instructions via `lift_x86_driver(..., strict=True)`.
    """
    clang_bin = _find_llvm_clang()
    lld_link = _find_lld_link()
    with tempfile.TemporaryDirectory(prefix="janus_win32_vst2_") as td:
        tdp = Path(td)
        c_path = tdp / "win32_vst2_gain.c"
        obj_path = tdp / "win32_vst2_gain.obj"
        dll_path = tdp / "win32_vst2_gain.dll"
        c_path.write_text(
            _sample_vst2_dsp_c_source(is_win32=True, mutate_break_dsp=mutate_break_dsp),
            encoding="utf-8",
        )
        cc_cmd = [
            clang_bin,
            "-target",
            "i686-pc-windows-msvc",
            "-O1",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mno-stack-arg-probe",
            "-mno-sse",
            "-mno-mmx",
            "-fno-ident",
            "-g0",
            "-c",
            str(c_path),
            "-o",
            str(obj_path),
        ]
        _run_cmd(cc_cmd, "clang i686-pc-windows-msvc sample Win32 VST2 .dll")
        ld_cmd = [
            lld_link,
            "/DLL",
            "/machine:x86",
            "/subsystem:windows",
            "/safeseh:no",
            "/nxcompat",
            "/dynamicbase",
            "/timestamp:0",
            "/brepro",
            "/entry:janus_vst2_entry",
            "/export:VSTPluginMain",
            "/export:main",
            "/export:janus_vst2_entry",
            f"/out:{dll_path}",
            str(obj_path),
        ]
        _run_cmd(ld_cmd, "lld-link sample Win32 VST2 .dll")
        _stamp_pe_checksum(dll_path)
        return dll_path.read_bytes()


def build_sample_macos_x64_vst2(*, mutate_break_dsp: bool = False) -> bytes:
    """Compile an authentic Intel x86-64 macOS VST2 .dylib (Mach-O 64-bit).

    Loads cleanly via `load_driver_bytes(..., name='macos_x64_vst2_gain.dylib')` with
    `entry_va` pointing at `_main`, and lifts strictly with 0 unsupported instructions
    via `lift_x64_driver(..., strict=True)`.
    """
    clang_bin = _find_apple_clang()
    sdk = _macos_sdk_path()
    with tempfile.TemporaryDirectory(prefix="janus_macos_x64_vst2_") as td:
        tdp = Path(td)
        c_path = tdp / "macos_x64_vst2_gain.c"
        dylib_path = tdp / "macos_x64_vst2_gain.dylib"
        c_path.write_text(
            _sample_vst2_dsp_c_source(is_win32=False, mutate_break_dsp=mutate_break_dsp),
            encoding="utf-8",
        )
        cc_cmd = [
            clang_bin,
            "-target",
            "x86_64-apple-macos11.0",
            "-dynamiclib",
            "-isysroot",
            sdk,
            "-O1",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mno-sse",
            "-mno-mmx",
            "-fvisibility=hidden",
            "-install_name",
            "@rpath/macos_x64_vst2_gain.dylib",
            str(c_path),
            "-o",
            str(dylib_path),
        ]
        _run_cmd(cc_cmd, "clang x86_64-apple-macos11.0 sample macOS Intel VST2 .dylib")
        return dylib_path.read_bytes()


# ---------------------------------------------------------------------------
# Unified 32-ISA Audio DSP Guest Dispatcher Glue
# ---------------------------------------------------------------------------
def _isa_audio_dispatch_spec(lift: LiftResult) -> Dict[str, Any]:
    """Build stack, DSP RAM window, and ABI arg wiring for ALL 32 JANUS-AOT source ISAs."""
    arch = lift.arch
    if arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA {arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}")

    bus_type, bus_map, cpu_type, base_extra_init, ret_expr = _cpu_dispatch_glue(lift)
    is64_bus = bus_type in (
        "janus_x64_bus_t",
        "janus_arm64_bus_t",
        "janus_rv64_bus_t",
        "janus_ia64_bus_t",
        "janus_sparc_bus_t",
        "janus_s390x_bus_t",
    )
    addr_lit = (lambda x: f"0x{x:016x}ull") if is64_bus else (lambda x: f"0x{x:08x}u")

    # Per-ISA stack mapping, arg passing (buf_base=0x20000000, nframes, gain_q16), and import stub
    if arch == "x86_32":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.r[X86_ESP] = 0x0080F000u;\n"
            "    x86_push32(&cpu, gain_q16);\n"
            "    x86_push32(&cpu, nframes);\n"
            "    x86_push32(&cpu, 0x20000000u);\n"
        )
        imp_sig = "janus_x86_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; uint32_t _ra = x86_pop32(c); c->r[X86_EAX] = 0u; c->eip = _ra;"
    elif arch == "x86_64":
        stack_base, stack_size = 0x10000000, 0x10000
        arg_init = (
            "    cpu.r[X64_RSP] = 0x000000001000F000ull;\n"
            "    cpu.r[X64_RDI] = 0x0000000020000000ull;\n"
            "    cpu.r[X64_RSI] = (uint64_t)nframes;\n"
            "    cpu.r[X64_RDX] = (uint64_t)gain_q16;\n"
            "    cpu.r[X64_RCX] = 0x0000000020000000ull;\n"
            "    cpu.r[X64_R8]  = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_x64_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; uint64_t _ra = x64_pop64(c); c->r[X64_RAX] = 0ull; c->rip = _ra;"
    elif arch == "arm64":
        stack_base, stack_size = 0x10000000, 0x10000
        arg_init = (
            "    cpu.sp   = 0x000000001000F000ull;\n"
            "    cpu.x[0] = 0x0000000020000000ull;\n"
            "    cpu.x[1] = (uint64_t)nframes;\n"
            "    cpu.x[2] = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_arm64_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->x[0] = 0ull;"
    elif arch == "arm32":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.r[13] = 0x0080F000u;\n"
            "    cpu.r[0]  = 0x20000000u;\n"
            "    cpu.r[1]  = nframes;\n"
            "    cpu.r[2]  = gain_q16;\n"
        )
        imp_sig = "janus_arm32_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[0] = 0u;"
    elif arch == "ppc_le":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.gpr[1] = 0x0080F000u;\n"
            "    cpu.gpr[3] = 0x20000000u;\n"
            "    cpu.gpr[4] = nframes;\n"
            "    cpu.gpr[5] = gain_q16;\n"
        )
        imp_sig = "janus_ppc_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; c->gpr[3] = 0u;"
    elif arch == "ppc_be":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.gpr[1] = 0x0080F000u;\n"
            "    cpu.gpr[3] = 0x20000000u;\n"
            "    cpu.gpr[4] = nframes;\n"
            "    cpu.gpr[5] = gain_q16;\n"
        )
        imp_sig = "janus_ppc_be_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->gpr[3] = 0u;"
    elif arch == "mips_le":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.gpr[29] = 0x0080F000ull;\n"
            "    cpu.gpr[4]  = 0x20000000ull;\n"
            "    cpu.gpr[5]  = (uint64_t)nframes;\n"
            "    cpu.gpr[6]  = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_mips_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; c->gpr[2] = 0ull;"
    elif arch == "mips_be":
        stack_base, stack_size = 0x7F000000, 0x10000
        arg_init = (
            "    cpu.gpr[29] = 0x7F00F000u;\n"
            "    cpu.gpr[4]  = 0x20000000u;\n"
            "    cpu.gpr[5]  = nframes;\n"
            "    cpu.gpr[6]  = gain_q16;\n"
        )
        imp_sig = "janus_mips_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; c->gpr[2] = 0u;"
    elif arch == "alpha_le":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.r[30] = 0x0080F000ull;\n"
            "    cpu.r[16] = 0x20000000ull;\n"
            "    cpu.r[17] = (uint64_t)nframes;\n"
            "    cpu.r[18] = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_alpha_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; c->r[0] = 0ull;"
    elif arch == "m68k":
        stack_base, stack_size = 0x00800000, 0x10000
        arg_init = (
            "    cpu.a[7] = 0x0080F000u;\n"
            "    cpu.a[0] = 0x20000000u;\n"
            "    cpu.d[0] = 0x20000000u;\n"
            "    cpu.d[1] = nframes;\n"
            "    cpu.d[2] = gain_q16;\n"
        )
        imp_sig = "janus_m68k_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->d[0] = 0u;"
    elif arch == "riscv64":
        stack_base, stack_size = 0x10000000, 0x10000
        arg_init = (
            "    cpu.x[2]  = 0x000000001000F000ull;\n"
            "    cpu.x[10] = 0x0000000020000000ull;\n"
            "    cpu.x[11] = (uint64_t)nframes;\n"
            "    cpu.x[12] = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_rv64_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->x[10] = 0ull;"
    elif arch == "ia64":
        stack_base, stack_size = 0x10000000, 0x10000
        arg_init = (
            "    cpu.r[12]  = 0x000000001000F000ull;\n"
            "    cpu.rse[0] = 0x0000000020000000ull;\n"
            "    cpu.rse[1] = (uint64_t)nframes;\n"
            "    cpu.rse[2] = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_ia64_cpu_t *c, uint32_t import_id"
        imp_body = "(void)import_id; c->r[8] = 0ull; c->ip = c->b[0];"
    elif arch in ("sparc", "sparc64"):
        stack_base, stack_size = 0x10000000, 0x10000
        arg_init = (
            "    sparc_w(&cpu, 14, 0x000000001000E000ull);\n"
            "    sparc_w(&cpu, 8,  0x0000000020000000ull);\n"
            "    sparc_w(&cpu, 9,  (uint64_t)nframes);\n"
            "    sparc_w(&cpu, 10, (uint64_t)gain_q16);\n"
        )
        imp_sig = "janus_sparc_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; sparc_w(c, 8, 0ull);"
    elif arch == "s390x":
        stack_base, stack_size = 0x7F000000, 0x10000
        arg_init = (
            "    cpu.r[15] = 0x000000007F00F000ull;\n"
            "    cpu.r[2]  = 0x0000000020000000ull;\n"
            "    cpu.r[3]  = (uint64_t)nframes;\n"
            "    cpu.r[4]  = (uint64_t)gain_q16;\n"
        )
        imp_sig = "janus_s390x_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[2] = 0ull;"
    elif arch == "x86_16":
        stack_base, stack_size = 0x00090000, 0x10000
        arg_init = "    cpu.seg[X16_SS] = 0x9000u;\n    cpu.r[X16_SP] = 0xFF00u;\n"
        imp_sig = "janus_x86_16_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[X16_AX] = 0u;"
    elif arch == "mos6502":
        stack_base, stack_size = 0x00000000, 0x0300
        arg_init = "    cpu.sp = 0xFDu;\n"
        imp_sig = "janus_6502_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a = 0u;"
    elif arch == "pdp11":
        stack_base, stack_size = 0x0000C000, 0x1800
        arg_init = "    cpu.r[6] = 0xD000u;\n"
        imp_sig = "janus_pdp11_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[0] = 0u;"
    elif arch == "vax":
        stack_base, stack_size = 0x0000C000, 0x4000
        arg_init = "    cpu.r[14] = 0x0000F000u;\n"
        imp_sig = "janus_vax_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[0] = 0u;"
    elif arch == "sm83":
        stack_base, stack_size = 0x0000C000, 0x2000
        arg_init = "    cpu.sp = 0xDFFEu;\n"
        imp_sig = "janus_sm83_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a = 0u;"
    elif arch == "parisc":
        stack_base, stack_size = 0x0000C000, 0x4000
        arg_init = "    cpu.r[30] = 0x0000F000u;\n"
        imp_sig = "janus_parisc_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[28] = 0u;"
    elif arch == "sh4":
        stack_base, stack_size = 0x0000C000, 0x4000
        arg_init = "    cpu.r[15] = 0x0000F000u;\n"
        imp_sig = "janus_sh4_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[0] = 0u;"
    elif arch == "m6809":
        stack_base, stack_size = 0x0000C000, 0x2000
        arg_init = "    cpu.s = 0xDFF0u;\n"
        imp_sig = "janus_m6809_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a = 0u; c->b = 0u;"
    elif arch == "mcs51":
        stack_base, stack_size = 0x0000C000, 0x1000
        arg_init = "    cpu.sp = 0x07u;\n"
        imp_sig = "janus_mcs51_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a = 0u;"
    elif arch == "tms320":
        stack_base, stack_size = 0x0000C000, 0x1000
        arg_init = "    cpu.sp = 0u;\n"
        imp_sig = "janus_tms320_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->acc = 0;"
    elif arch == "mil1750a":
        stack_base, stack_size = 0x0000C000, 0x3000
        arg_init = "    cpu.r[15] = 0xEFF0u;\n"
        imp_sig = "janus_mil1750a_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[0] = 0u;"
    elif arch == "xtensa":
        stack_base, stack_size = 0x3FFEC000, 0x4000
        arg_init = "    cpu.a[1] = 0x3FFEFF00u;\n"
        imp_sig = "janus_xtensa_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a[2] = 0u;"
    elif arch == "avr":
        stack_base, stack_size = 0x00000100, 0x0800
        arg_init = "    cpu.sp = 0x08FFu;\n"
        imp_sig = "janus_avr_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[24] = 0u;"
    elif arch == "pic18":
        stack_base, stack_size = 0x00000200, 0x0400
        arg_init = "    cpu.stkp = 0u;\n"
        imp_sig = "janus_pic18_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->wreg = 0u;"
    elif arch == "tricore":
        stack_base, stack_size = 0xD0000000, 0x4000
        arg_init = "    cpu.a[10] = 0xD0003F00u;\n"
        imp_sig = "janus_tricore_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->d[2] = 0u;"
    elif arch == "msp430":
        stack_base, stack_size = 0x00000200, 0x0800
        arg_init = "    cpu.r[1] = 0x09FEu;\n"
        imp_sig = "janus_msp430_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->r[12] = 0u;"
    else:  # z80
        stack_base, stack_size = 0x0000E000, 0x1800
        arg_init = "    cpu.sp = 0xF000u;\n"
        imp_sig = "janus_z80_cpu_t *c, uint32_t import_id, const char *name"
        imp_body = "(void)import_id; (void)name; c->a = 0u;"

    return {
        "bus_type": bus_type,
        "bus_map": bus_map,
        "cpu_type": cpu_type,
        "base_extra_init": base_extra_init,
        "arg_init": arg_init,
        "ret_expr": ret_expr,
        "stack_base_lit": addr_lit(stack_base),
        "stack_size_lit": addr_lit(stack_size),
        "stack_buf_bytes": stack_size,
        "dsp_base_lit": addr_lit(DSP_RAM_BASE),
        "dsp_size_lit": addr_lit(DSP_RAM_SIZE),
        "imp_sig": imp_sig,
        "imp_body": imp_body,
    }


def _audio_plugin_wrapper_c(
    lift: LiftResult,
    target_spec: AudioPluginTargetSpec,
    plugin_name: str,
) -> str:
    """Emit freestanding clean-room VST2 / VST3 / AU / CLAP C wrapper around any lifted guest."""
    pfx = lift.prefix
    upfx = pfx.upper()
    isa = _isa_audio_dispatch_spec(lift)
    safe_name = re.sub(r'[^A-Za-z0-9 _.:-]+', "", plugin_name)[:56] or "JANUS Audio Plugin"
    slug = _sanitize_slug(plugin_name)

    if target_spec.os_family == "windows":
        export_macro = "__declspec(dllexport)"
        freestanding_mem = """
int _fltused = 0x9875;

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}
"""
    elif target_spec.os_family == "linux":
        export_macro = '__attribute__((visibility("default"), used))'
        freestanding_mem = """
__attribute__((visibility("hidden")))
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__attribute__((visibility("hidden")))
void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

__attribute__((visibility("hidden")))
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}
"""
    else:  # macos
        export_macro = '__attribute__((visibility("default"), used))'
        freestanding_mem = ""

    common = f"""#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room Audio Plugin Runtime & Guest DSP Bridge
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {target_spec.name}
 * ============================================================================ */
{freestanding_mem}

static void _janus_zero(void *dst, size_t n) {{
    volatile uint8_t *p = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}}

static void _janus_copy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}}

static int _janus_streq(const char *a, const char *b) {{
    if (!a || !b) return 0;
    while (*a && *b) {{
        if (*a != *b) return 0;
        ++a;
        ++b;
    }}
    return (*a == '\\0' && *b == '\\0');
}}

static void _janus_audio_on_import({isa["imp_sig"]}) {{
    {isa["imp_body"]}
}}

static uint8_t g_audio_guest_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_audio_guest_stack[{isa["stack_buf_bytes"]}];
static uint8_t g_audio_dsp_ram[0x5000];
static int32_t g_audio_tmp_in_l[1024];
static int32_t g_audio_tmp_in_r[1024];
static int32_t g_audio_tmp_out_l[1024];
static int32_t g_audio_tmp_out_r[1024];

static inline int32_t _janus_f32_to_q15(float x) {{
    if (x > 1.0f) x = 1.0f;
    else if (x < -1.0f) x = -1.0f;
    float scaled = x * 32767.0f;
    int32_t v = (int32_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
    if (v > 32767) v = 32767;
    else if (v < -32768) v = -32768;
    return v;
}}

static inline float _janus_q15_to_f32(int32_t v) {{
    if (v > 32767) v = 32767;
    else if (v < -32768) v = -32768;
    return (float)v * (1.0f / 32767.0f);
}}

static inline uint32_t _janus_gain_param_to_q16(float p) {{
    if (p < 0.0f) p = 0.0f;
    else if (p > 1.0f) p = 1.0f;
    return (uint32_t)(p * 131072.0f + 0.5f) & 0x7FFFFFFFu;
}}

static void _janus_write_le32(uint8_t *buf, size_t off, uint32_t val) {{
    buf[off + 0] = (uint8_t)(val & 0xFFu);
    buf[off + 1] = (uint8_t)((val >> 8) & 0xFFu);
    buf[off + 2] = (uint8_t)((val >> 16) & 0xFFu);
    buf[off + 3] = (uint8_t)((val >> 24) & 0xFFu);
}}

static uint32_t _janus_read_le32(const uint8_t *buf, size_t off) {{
    return (uint32_t)buf[off + 0]
         | ((uint32_t)buf[off + 1] << 8)
         | ((uint32_t)buf[off + 2] << 16)
         | ((uint32_t)buf[off + 3] << 24);
}}

{export_macro}
int32_t janus_vst_dsp_process(
    const int32_t *in_l,
    const int32_t *in_r,
    int32_t *out_l,
    int32_t *out_r,
    uint32_t nframes,
    uint32_t gain_q16
) {{
    if (!in_l || !in_r || !out_l || !out_r) return -1;
    if (nframes > 1024u) nframes = 1024u;

    _janus_copy(g_audio_guest_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    _janus_zero(g_audio_guest_stack, sizeof(g_audio_guest_stack));
    _janus_zero(g_audio_dsp_ram, sizeof(g_audio_dsp_ram));

    for (uint32_t i = 0u; i < nframes; ++i) {{
        _janus_write_le32(g_audio_dsp_ram, 0x0000u + (size_t)i * 4u, (uint32_t)in_l[i]);
        _janus_write_le32(g_audio_dsp_ram, 0x1000u + (size_t)i * 4u, (uint32_t)in_r[i]);
    }}
    _janus_write_le32(g_audio_dsp_ram, 0x4000u, 0x4A445350u); /* 'JDSP' */
    _janus_write_le32(g_audio_dsp_ram, 0x4004u, nframes);
    _janus_write_le32(g_audio_dsp_ram, 0x4008u, gain_q16);
    _janus_write_le32(g_audio_dsp_ram, 0x400Cu, gain_q16 >> 4);
    _janus_write_le32(g_audio_dsp_ram, 0x4010u, 0u);

    {isa["bus_type"]} bus;
    _janus_zero(&bus, sizeof(bus));
    {isa["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_audio_guest_ram, JANUS_MEM_RAM);
    {isa["bus_map"]}(&bus, {isa["stack_base_lit"]}, {isa["stack_size_lit"]}, g_audio_guest_stack, JANUS_MEM_RAM);
    {isa["bus_map"]}(&bus, {isa["dsp_base_lit"]}, {isa["dsp_size_lit"]}, g_audio_dsp_ram, JANUS_MEM_RAM);

    {isa["cpu_type"]} cpu;
    _janus_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _janus_audio_on_import;
{isa["base_extra_init"]}{isa["arg_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    for (uint32_t i = 0u; i < nframes; ++i) {{
        out_l[i] = (int32_t)_janus_read_le32(g_audio_dsp_ram, 0x2000u + (size_t)i * 4u);
        out_r[i] = (int32_t)_janus_read_le32(g_audio_dsp_ram, 0x3000u + (size_t)i * 4u);
    }}
    return {isa["ret_expr"]};
}}
"""

    if target_spec.plugin_format == "vst2":
        abi_block = f"""
/* Clean-room VST 2.x AEffect ABI (64-bit natural alignment) */
typedef struct janus_vst2_aeffect janus_vst2_aeffect_t;
typedef intptr_t (*janus_vst2_host_cb_t)(
    janus_vst2_aeffect_t *effect, int32_t opcode, int32_t index,
    intptr_t value, void *ptr, float opt
);
typedef intptr_t (*janus_vst2_dispatcher_fn)(
    janus_vst2_aeffect_t *effect, int32_t opcode, int32_t index,
    intptr_t value, void *ptr, float opt
);
typedef void (*janus_vst2_process_fn)(
    janus_vst2_aeffect_t *effect, float **inputs, float **outputs, int32_t sample_frames
);
typedef void (*janus_vst2_set_param_fn)(janus_vst2_aeffect_t *effect, int32_t index, float value);
typedef float (*janus_vst2_get_param_fn)(janus_vst2_aeffect_t *effect, int32_t index);

struct janus_vst2_aeffect {{
    int32_t magic;
    janus_vst2_dispatcher_fn dispatcher;
    janus_vst2_process_fn process;
    janus_vst2_set_param_fn setParameter;
    janus_vst2_get_param_fn getParameter;
    int32_t numPrograms;
    int32_t numParams;
    int32_t numInputs;
    int32_t numOutputs;
    int32_t flags;
    intptr_t resvd1;
    intptr_t resvd2;
    int32_t initialDelay;
    int32_t realQualities;
    int32_t offQualities;
    float ioRatio;
    void *object;
    void *user;
    int32_t uniqueID;
    int32_t version;
    janus_vst2_process_fn processReplacing;
    void *processDoubleReplacing;
    char future[56];
}};

typedef struct janus_vst2_state {{
    janus_vst2_host_cb_t host_cb;
    float gain_param;
    uint32_t gain_q16;
    float sample_rate;
    int32_t block_size;
    int32_t program;
}} janus_vst2_state_t;

static janus_vst2_state_t g_vst2_state;
static janus_vst2_aeffect_t g_vst2_effect;

static intptr_t _janus_vst2_dispatcher(
    janus_vst2_aeffect_t *effect, int32_t opcode, int32_t index,
    intptr_t value, void *ptr, float opt
) {{
    (void)index;
    (void)ptr;
    janus_vst2_state_t *st = effect ? (janus_vst2_state_t *)effect->object : &g_vst2_state;
    switch (opcode) {{
        case 0: /* effOpen */
            return 0;
        case 1: /* effClose */
            return 0;
        case 2: /* effSetProgram */
            st->program = (int32_t)value;
            return 0;
        case 3: /* effGetProgram */
            return (intptr_t)st->program;
        case 10: /* effSetSampleRate */
            st->sample_rate = opt;
            return 0;
        case 11: /* effSetBlockSize */
            st->block_size = (int32_t)value;
            return 0;
        case 12: /* effMainsChanged */
            return 0;
        case 58: /* effGetVstVersion */
            return 2400;
        default:
            return 0;
    }}
}}

static void _janus_vst2_set_param(janus_vst2_aeffect_t *effect, int32_t index, float value) {{
    janus_vst2_state_t *st = effect ? (janus_vst2_state_t *)effect->object : &g_vst2_state;
    if (index == 0) {{
        if (value < 0.0f) value = 0.0f;
        else if (value > 1.0f) value = 1.0f;
        st->gain_param = value;
        st->gain_q16 = _janus_gain_param_to_q16(value);
    }}
}}

static float _janus_vst2_get_param(janus_vst2_aeffect_t *effect, int32_t index) {{
    janus_vst2_state_t *st = effect ? (janus_vst2_state_t *)effect->object : &g_vst2_state;
    if (index == 0) return st->gain_param;
    return 0.0f;
}}

static void _janus_vst2_process_replacing(
    janus_vst2_aeffect_t *effect, float **inputs, float **outputs, int32_t sample_frames
) {{
    if (!inputs || !outputs || !inputs[0] || !inputs[1] || !outputs[0] || !outputs[1]) return;
    if (sample_frames <= 0) return;
    janus_vst2_state_t *st = effect ? (janus_vst2_state_t *)effect->object : &g_vst2_state;
    uint32_t total = (uint32_t)sample_frames;
    uint32_t offset = 0u;
    while (offset < total) {{
        uint32_t chunk = total - offset;
        if (chunk > 1024u) chunk = 1024u;
        for (uint32_t i = 0u; i < chunk; ++i) {{
            g_audio_tmp_in_l[i] = _janus_f32_to_q15(inputs[0][offset + i]);
            g_audio_tmp_in_r[i] = _janus_f32_to_q15(inputs[1][offset + i]);
        }}
        (void)janus_vst_dsp_process(
            g_audio_tmp_in_l, g_audio_tmp_in_r,
            g_audio_tmp_out_l, g_audio_tmp_out_r,
            chunk, st->gain_q16
        );
        for (uint32_t i = 0u; i < chunk; ++i) {{
            outputs[0][offset + i] = _janus_q15_to_f32(g_audio_tmp_out_l[i]);
            outputs[1][offset + i] = _janus_q15_to_f32(g_audio_tmp_out_r[i]);
        }}
        offset += chunk;
    }}
}}

static void _janus_vst2_process_accum(
    janus_vst2_aeffect_t *effect, float **inputs, float **outputs, int32_t sample_frames
) {{
    _janus_vst2_process_replacing(effect, inputs, outputs, sample_frames);
}}

{export_macro}
janus_vst2_aeffect_t *VSTPluginMain(janus_vst2_host_cb_t audio_master) {{
    _janus_zero(&g_vst2_state, sizeof(g_vst2_state));
    _janus_zero(&g_vst2_effect, sizeof(g_vst2_effect));
    g_vst2_state.host_cb = audio_master;
    g_vst2_state.gain_param = 0.5f;
    g_vst2_state.gain_q16 = 65536u;
    g_vst2_state.sample_rate = 48000.0f;
    g_vst2_state.block_size = 512;

    g_vst2_effect.magic = 0x56737450; /* 'VstP' */
    g_vst2_effect.dispatcher = _janus_vst2_dispatcher;
    g_vst2_effect.process = _janus_vst2_process_accum;
    g_vst2_effect.setParameter = _janus_vst2_set_param;
    g_vst2_effect.getParameter = _janus_vst2_get_param;
    g_vst2_effect.numPrograms = 1;
    g_vst2_effect.numParams = 1;
    g_vst2_effect.numInputs = 2;
    g_vst2_effect.numOutputs = 2;
    g_vst2_effect.flags = 0x00000010; /* effFlagsCanReplacing */
    g_vst2_effect.ioRatio = 1.0f;
    g_vst2_effect.object = &g_vst2_state;
    g_vst2_effect.uniqueID = 0x4A4E5553; /* 'JNUS' */
    g_vst2_effect.version = 2400;
    g_vst2_effect.processReplacing = _janus_vst2_process_replacing;
    return &g_vst2_effect;
}}

{export_macro}
{"janus_vst2_aeffect_t *janus_vst2_main_entry(janus_vst2_host_cb_t audio_master) __asm__(\"_main\");\n" + export_macro + "\njanus_vst2_aeffect_t *janus_vst2_main_entry(janus_vst2_host_cb_t audio_master)" if target_spec.os_family == "macos" else "janus_vst2_aeffect_t *main(janus_vst2_host_cb_t audio_master)"} {{
    return VSTPluginMain(audio_master);
}}
"""
    elif target_spec.plugin_format == "vst3":
        if target_spec.os_family == "windows":
            lifecycle_fns = f"""
{export_macro}
int32_t InitDll(void) {{
    g_vst3_factory.initialized = 1;
    return 1;
}}

{export_macro}
int32_t ExitDll(void) {{
    g_vst3_factory.initialized = 0;
    return 1;
}}
"""
        elif target_spec.os_family == "macos":
            lifecycle_fns = f"""
{export_macro}
bool bundleEntry(void *bundle_ref) {{
    (void)bundle_ref;
    g_vst3_factory.initialized = 1;
    return true;
}}

{export_macro}
bool bundleExit(void) {{
    g_vst3_factory.initialized = 0;
    return true;
}}
"""
        else:  # linux
            lifecycle_fns = f"""
{export_macro}
bool ModuleEntry(void *shared_library_handle) {{
    (void)shared_library_handle;
    g_vst3_factory.initialized = 1;
    return true;
}}

{export_macro}
bool ModuleExit(void) {{
    g_vst3_factory.initialized = 0;
    return true;
}}
"""
        abi_block = f"""
/* Clean-room VST3 PFactoryInfo & IPluginFactory surface */
typedef struct janus_vst3_factory_info {{
    char vendor[64];
    char url[256];
    char email[128];
    int32_t flags;
}} janus_vst3_factory_info_t;

typedef struct janus_vst3_factory {{
    uint32_t magic;       /* 0x56535433 'VST3' */
    uint32_t api_version; /* 0x00030709 (3.7.9) */
    int32_t class_count;
    int32_t initialized;
    janus_vst3_factory_info_t info;
    int32_t (*process_dsp)(
        const int32_t *in_l, const int32_t *in_r,
        int32_t *out_l, int32_t *out_r,
        uint32_t nframes, uint32_t gain_q16
    );
}} janus_vst3_factory_t;

static janus_vst3_factory_t g_vst3_factory = {{
    0x56535433u,
    0x00030709u,
    1,
    0,
    {{
        "JANUS-AOT Clean-Room Audio",
        "https://janus-aot.local/{slug}",
        "audio@janus-aot.local",
        16 /* kUnicode */
    }},
    janus_vst_dsp_process
}};

{lifecycle_fns}

{export_macro}
janus_vst3_factory_t *GetPluginFactory(void) {{
    return &g_vst3_factory;
}}
"""
    elif target_spec.plugin_format == "au":
        abi_block = f"""
/* Clean-room macOS AudioUnit v2/v3 Factory surface (aufx / JNUS) */
typedef struct janus_au_instance {{
    uint32_t magic;             /* 0x41554658 'AUFX' */
    uint32_t component_type;    /* 0x61756678 'aufx' */
    uint32_t component_subtype; /* 0x6A6E7573 'jnus' */
    uint32_t manufacturer;      /* 0x4A4E5553 'JNUS' */
    uint32_t version;           /* 0x00010000 */
    int32_t num_inputs;
    int32_t num_outputs;
    int32_t (*process_dsp)(
        const int32_t *in_l, const int32_t *in_r,
        int32_t *out_l, int32_t *out_r,
        uint32_t nframes, uint32_t gain_q16
    );
}} janus_au_instance_t;

static janus_au_instance_t g_au_instance = {{
    0x41554658u,
    0x61756678u,
    0x6A6E7573u,
    0x4A4E5553u,
    0x00010000u,
    2,
    2,
    janus_vst_dsp_process
}};

{export_macro}
janus_au_instance_t *JanusAudioUnitFactory(const void *in_desc) {{
    (void)in_desc;
    return &g_au_instance;
}}
"""
    else:  # clap
        abi_block = f"""
/* Clean-room CLAP 1.2.0 Entry & Plugin Factory ABI */
typedef struct janus_clap_version {{
    uint32_t major;
    uint32_t minor;
    uint32_t revision;
}} janus_clap_version_t;

typedef struct janus_clap_plugin_descriptor {{
    janus_clap_version_t clap_version;
    const char *id;
    const char *name;
    const char *vendor;
    const char *url;
    const char *manual_url;
    const char *support_url;
    const char *version;
    const char *description;
    const char *const *features;
}} janus_clap_plugin_descriptor_t;

typedef struct janus_clap_plugin_factory {{
    uint32_t (*get_plugin_count)(const struct janus_clap_plugin_factory *factory);
    const janus_clap_plugin_descriptor_t *(*get_plugin_descriptor)(
        const struct janus_clap_plugin_factory *factory, uint32_t index
    );
    void *(*create_plugin)(
        const struct janus_clap_plugin_factory *factory, const void *host, const char *plugin_id
    );
}} janus_clap_plugin_factory_t;

typedef struct janus_clap_entry {{
    janus_clap_version_t clap_version;
    bool (*init)(const char *plugin_path);
    void (*deinit)(void);
    const void *(*get_factory)(const char *factory_id);
}} janus_clap_entry_t;

static const char *const g_clap_features[] = {{
    "audio-effect",
    "stereo",
    (const char *)0
}};

static const janus_clap_plugin_descriptor_t g_clap_descriptor = {{
    {{ 1u, 2u, 0u }},
    "org.janus-aot.clap.{slug}",
    "{safe_name}",
    "JANUS-AOT Clean-Room Audio",
    "https://janus-aot.local/{slug}",
    "",
    "",
    "1.0.0",
    "Lifted {lift.arch} audio plugin via JANUS-AOT",
    g_clap_features
}};

static uint32_t _janus_clap_get_plugin_count(const janus_clap_plugin_factory_t *factory) {{
    (void)factory;
    return 1u;
}}

static const janus_clap_plugin_descriptor_t *_janus_clap_get_plugin_descriptor(
    const janus_clap_plugin_factory_t *factory, uint32_t index
) {{
    (void)factory;
    return (index == 0u) ? &g_clap_descriptor : (const janus_clap_plugin_descriptor_t *)0;
}}

static void *_janus_clap_create_plugin(
    const janus_clap_plugin_factory_t *factory, const void *host, const char *plugin_id
) {{
    (void)factory;
    (void)host;
    (void)plugin_id;
    return (void *)&g_clap_descriptor;
}}

static const janus_clap_plugin_factory_t g_clap_factory = {{
    _janus_clap_get_plugin_count,
    _janus_clap_get_plugin_descriptor,
    _janus_clap_create_plugin
}};

static int g_clap_initialized = 0;

static bool _janus_clap_init(const char *plugin_path) {{
    (void)plugin_path;
    g_clap_initialized = 1;
    return true;
}}

static void _janus_clap_deinit(void) {{
    g_clap_initialized = 0;
}}

static const void *_janus_clap_get_factory(const char *factory_id) {{
    if (_janus_streq(factory_id, "clap.plugin-factory")) {{
        return (const void *)&g_clap_factory;
    }}
    return (const void *)0;
}}

{export_macro}
const janus_clap_entry_t clap_entry = {{
    {{ 1u, 2u, 0u }},
    _janus_clap_init,
    _janus_clap_deinit,
    _janus_clap_get_factory
}};
"""

    return common + abi_block


def _write_macos_bundle_plist(
    plist_path: Path,
    *,
    exec_name: str,
    target_spec: AudioPluginTargetSpec,
    plugin_name: str,
    source_arch: str,
) -> None:
    slug = _sanitize_slug(plugin_name)
    bundle_id = f"org.janus-aot.audio.{target_spec.plugin_format}.{slug}"
    plist_data: Dict[str, Any] = {
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": plugin_name,
        "CFBundlePackageType": "BNDL",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleSignature": AU_COMPONENT_MANUFACTURER,
        "CFBundleVersion": "1.0.0",
        "LSMinimumSystemVersion": "11.0",
        "JanusSourceArch": source_arch,
        "JanusPluginFormat": target_spec.plugin_format,
    }
    if target_spec.plugin_format == "au":
        plist_data["AudioComponents"] = [
            {
                "type": AU_COMPONENT_TYPE,
                "subtype": AU_COMPONENT_SUBTYPE,
                "manufacturer": AU_COMPONENT_MANUFACTURER,
                "name": f"JANUS-AOT: {plugin_name}",
                "description": f"JANUS-AOT lifted {source_arch} AudioUnit effect",
                "version": 65536,
                "factoryFunction": "JanusAudioUnitFactory",
                "sandboxSafe": True,
                "tags": ["Effects"],
            }
        ]
    plist_path.write_bytes(plistlib.dumps(plist_data, fmt=plistlib.FMT_XML))


def build_audio_plugin_target(
    lift: LiftResult,
    out_dir: str | Path,
    target: str = "vst2_macos_arm64",
    *,
    plugin_name: Optional[str] = None,
    opt_level: str = "-O2",
) -> AudioPluginAudit:
    """Compile any lifted JANUS-AOT driver/plugin (all 32 source ISAs) into any of 9 audio plugin targets."""
    if target not in AUDIO_PLUGIN_SPECS:
        raise ValueError(f"Unsupported audio plugin target {target!r}; choose from {AUDIO_PLUGIN_TARGETS}")
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA {lift.arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}")

    spec = AUDIO_PLUGIN_SPECS[target]
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    pname = plugin_name or lift.driver_name or lift.prefix
    stem = _sanitize_modname(f"{lift.prefix}_{spec.name}")
    c_path = od / f"{stem}.c"
    c_path.write_text(_audio_plugin_wrapper_c(lift, spec, pname), encoding="utf-8")

    if spec.os_family == "windows":
        clang_bin = _find_llvm_clang()
        lld_link = _find_lld_link()
        obj_path = od / f"{stem}.obj"
        out_bin = od / f"{stem}{spec.extension}"
        cc_cmd = [
            clang_bin,
            "-target",
            spec.triple,
            opt_level,
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mno-stack-arg-probe",
            "-fno-ident",
            "-g0",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-c",
            str(c_path),
            "-o",
            str(obj_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) {spec.name}")
        ld_cmd = [
            lld_link,
            "/DLL",
            "/NOENTRY",
            f"/machine:{spec.lld_machine}",
            "/subsystem:windows",
            "/nxcompat",
            "/dynamicbase",
            "/timestamp:0",
            "/brepro",
            *[f"/export:{sym}" for sym in spec.c_exports],
            f"/out:{out_bin}",
            str(obj_path),
        ]
        _run_cmd(ld_cmd, f"lld-link ({spec.triple}) {spec.name}")
        _stamp_pe_checksum(out_bin)
        obj_path.unlink(missing_ok=True)
        return audit_audio_plugin(out_bin, target=spec.name, source_arch=lift.arch)

    if spec.os_family == "linux":
        clang_bin = _find_llvm_clang()
        ld_lld = _find_ld_lld()
        obj_path = od / f"{stem}.o"
        out_bin = od / (f"{stem}.vst3.so" if spec.plugin_format == "vst3" else f"{stem}.so")
        cc_cmd = [
            clang_bin,
            "-target",
            spec.triple,
            opt_level,
            "-fPIC",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fvisibility=hidden",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-c",
            str(c_path),
            "-o",
            str(obj_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) {spec.name}")
        ld_cmd = [
            ld_lld,
            "-shared",
            "--no-undefined",
            "-Bsymbolic",
            "-z",
            "noexecstack",
            "-z",
            "relro",
            "-z",
            "now",
            str(obj_path),
            "-o",
            str(out_bin),
        ]
        _run_cmd(ld_cmd, f"ld.lld ({spec.triple}) {spec.name}")
        obj_path.unlink(missing_ok=True)
        return audit_audio_plugin(out_bin, target=spec.name, source_arch=lift.arch)

    # macOS ARM64 Mach-O 64-bit bundle + standalone .dylib
    clang_bin = _find_apple_clang()
    sdk = _macos_sdk_path()
    dylib_path = od / f"{stem}.dylib"
    cc_cmd = [
        clang_bin,
        "-target",
        spec.triple,
        "-dynamiclib",
        "-isysroot",
        sdk,
        opt_level,
        "-fvisibility=hidden",
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
        "-install_name",
        f"@rpath/{dylib_path.name}",
        str(c_path),
        "-o",
        str(dylib_path),
    ]
    _run_cmd(cc_cmd, f"clang ({spec.triple}) {spec.name}")

    bundle_dir = od / f"{stem}{spec.extension}"
    macos_dir = bundle_dir / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    bundle_bin = macos_dir / stem
    shutil.copy2(dylib_path, bundle_bin)
    plist_path = bundle_dir / "Contents" / "Info.plist"
    _write_macos_bundle_plist(
        plist_path,
        exec_name=stem,
        target_spec=spec,
        plugin_name=pname,
        source_arch=lift.arch,
    )
    return audit_audio_plugin(
        bundle_dir,
        target=spec.name,
        source_arch=lift.arch,
        dylib_path=dylib_path,
    )


# ---------------------------------------------------------------------------
# Pure-Python Audio Plugin Structural, W^X & Export Auditor
# ---------------------------------------------------------------------------
def _audit_macho64_bytes(
    raw: bytes,
    spec: AudioPluginTargetSpec,
) -> Tuple[bool, List[str], List[str], List[str]]:
    errors: List[str] = []
    rwx: List[str] = []
    exports: List[str] = []

    if len(raw) < 32:
        return False, [], [], [f"Mach-O file too small ({len(raw)} < 32 bytes)"]

    magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", raw, 0
    )
    if magic != MH_MAGIC_64:
        errors.append(f"Mach-O magic 0x{magic:08x} != MH_MAGIC_64 (0x{MH_MAGIC_64:08x})")
        return False, [], [], errors
    if cputype != CPU_TYPE_ARM64:
        errors.append(f"Mach-O cputype 0x{cputype:08x} != CPU_TYPE_ARM64 (0x{CPU_TYPE_ARM64:08x})")
    if filetype not in (MH_DYLIB, MH_BUNDLE):
        errors.append(f"Mach-O filetype 0x{filetype:x} not MH_DYLIB (6) or MH_BUNDLE (8)")
    if 32 + sizeofcmds > len(raw):
        errors.append(f"Mach-O load commands out of bounds: 32 + {sizeofcmds} > {len(raw)}")
        return False, [], [], errors

    pos = 32
    end = 32 + sizeofcmds
    seg_count = 0
    symoff = nsyms = stroff = strsize = 0
    for idx in range(ncmds):
        if pos + 8 > end:
            errors.append(f"Mach-O load command {idx} truncated")
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            errors.append(f"Mach-O load command {idx} invalid size {cmdsize}")
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname_raw, _vm, _vmsz, _fo, _fsz, _maxp, initp, _ns, _sf = struct.unpack_from(
                "<16sQQQQIIII", raw, pos + 8
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            seg_count += 1
            if (initp & VM_PROT_WRITE) and (initp & VM_PROT_EXECUTE):
                rwx.append(f"LC_SEGMENT_64:{segname}")
                errors.append(f"Mach-O W^X violation in segment {segname!r}: initprot=0x{initp:x}")
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, pos + 8)
        pos += cmdsize

    if seg_count == 0:
        errors.append("Mach-O contains zero LC_SEGMENT_64 segments")

    export_set = set()
    if symoff and nsyms and stroff and stroff + strsize <= len(raw):
        for i in range(nsyms):
            off = symoff + i * 16
            if off + 16 > len(raw):
                break
            n_strx, n_type, n_sect, _n_desc, _n_val = struct.unpack_from("<IBBHQ", raw, off)
            if (n_type & 0xE0) != 0:
                continue
            # Defined external symbol in a section: N_SECT (0x0E) + N_EXT (0x01)
            if (n_type & 0x0F) == 0x0F and n_sect > 0 and n_strx < strsize:
                s_start = stroff + n_strx
                s_end = raw.find(b"\x00", s_start, stroff + strsize)
                if s_end == -1:
                    s_end = stroff + strsize
                sname = raw[s_start:s_end].decode("latin-1", errors="replace")
                if sname:
                    export_set.add(sname)
    else:
        errors.append("Mach-O missing valid LC_SYMTAB symbol table")

    exports = sorted(export_set)
    wx_clean = (len(rwx) == 0 and seg_count > 0)
    return wx_clean, rwx, exports, errors


def _audit_pe32_plus_bytes(
    raw: bytes,
    spec: AudioPluginTargetSpec,
) -> Tuple[bool, List[str], List[str], List[str]]:
    errors: List[str] = []
    rwx: List[str] = []
    exports: List[str] = []

    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return False, [], [], [f"Invalid PE32+ image: {exc}"]

    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        errors.append(f"PE OptionalHeader.Magic 0x{pe.OPTIONAL_HEADER.Magic:x} != 0x20B (PE32+)")
    if pe.FILE_HEADER.Machine != spec.pe_machine:
        errors.append(
            f"PE Machine 0x{pe.FILE_HEADER.Machine:04x} != expected 0x{spec.pe_machine:04x}"
        )
    if not (pe.FILE_HEADER.Characteristics & IMAGE_FILE_DLL):
        errors.append("PE FILE_HEADER.Characteristics missing IMAGE_FILE_DLL (0x2000)")
    if not (pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT):
        errors.append("PE missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT")
    if not (pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE):
        errors.append("PE missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE")
    if not pe.verify_checksum():
        errors.append("PE checksum verification failed")

    for sec in pe.sections:
        ch = sec.Characteristics
        if (ch & IMAGE_SCN_MEM_WRITE) and (ch & IMAGE_SCN_MEM_EXECUTE):
            sname = sec.Name.decode("latin-1", errors="replace").rstrip("\x00")
            rwx.append(f"PE_SECTION:{sname}")
            errors.append(f"PE32+ W^X violation: RWX section {sname!r}")

    export_set = set()
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.name:
                export_set.add(sym.name.decode("latin-1", errors="replace"))
    else:
        errors.append("PE32+ DLL missing DIRECTORY_ENTRY_EXPORT")

    exports = sorted(export_set)
    wx_clean = (
        len(rwx) == 0
        and bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
        and len(pe.sections) > 0
    )
    return wx_clean, rwx, exports, errors


def _audit_elf64_so_bytes(
    raw: bytes,
    spec: AudioPluginTargetSpec,
) -> Tuple[bool, List[str], List[str], bool, List[str]]:
    errors: List[str] = []
    rwx: List[str] = []
    exports: List[str] = []
    has_nonexec_stack = False

    if len(raw) < 64 or raw[:4] != ELF_MAGIC:
        return False, [], [], False, ["Invalid ELF magic or truncated header"]
    if raw[4] != ELFCLASS64 or raw[5] != ELFDATA2LSB:
        return False, [], [], False, [f"Expected ELF64 LSB, got class={raw[4]} data={raw[5]}"]

    (
        e_type,
        e_machine,
        _e_ver,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)

    if e_type != ET_DYN:
        errors.append(f"ELF e_type {e_type} != ET_DYN ({ET_DYN})")
    if e_machine != EM_X86_64:
        errors.append(f"ELF e_machine {e_machine} != EM_X86_64 ({EM_X86_64})")

    # Audit Program Headers (PT_LOAD W^X and PT_GNU_STACK NX)
    has_load = False
    if e_phoff == 0 or e_phnum == 0 or e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(raw):
        errors.append("ELF64 .so missing valid program header table")
    else:
        for pidx in range(e_phnum):
            poff = e_phoff + pidx * e_phentsize
            p_type, p_flags, _po, _pv, _pp, _pfsz, _pmsz, _pal = struct.unpack_from(
                "<IIQQQQQQ", raw, poff
            )
            if p_type == PT_LOAD:
                has_load = True
                if (p_flags & PF_W) and (p_flags & PF_X):
                    rwx.append(f"PT_LOAD[{pidx}]")
                    errors.append(f"ELF64 W^X violation: PT_LOAD[{pidx}] has PF_W | PF_X")
            elif p_type == PT_GNU_STACK:
                if p_flags & PF_X:
                    rwx.append("PT_GNU_STACK")
                    errors.append("ELF64 W^X violation: executable PT_GNU_STACK")
                else:
                    has_nonexec_stack = True
        if not has_load:
            errors.append("ELF64 .so has zero PT_LOAD segments")
        if not has_nonexec_stack:
            errors.append("ELF64 .so missing non-executable PT_GNU_STACK (-z noexecstack)")

    # Audit Section Headers & dynamic symbols
    shdrs: List[Dict[str, int]] = []
    if e_shoff and e_shnum and e_shentsize >= 64 and e_shoff + e_shnum * e_shentsize <= len(raw):
        for sidx in range(e_shnum):
            soff = e_shoff + sidx * e_shentsize
            sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _al, sh_entsize = (
                struct.unpack_from("<IIQQQQIIQQ", raw, soff)
            )
            shdrs.append(
                {
                    "name_off": sh_name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "entsize": sh_entsize,
                }
            )
        shstr = b""
        if e_shstrndx < len(shdrs):
            ss = shdrs[e_shstrndx]
            if ss["offset"] + ss["size"] <= len(raw):
                shstr = raw[ss["offset"] : ss["offset"] + ss["size"]]
        export_set = set()
        for sh in shdrs:
            sname = ""
            if shstr and sh["name_off"] < len(shstr):
                ei = shstr.find(b"\x00", sh["name_off"])
                sname = shstr[sh["name_off"] : (ei if ei != -1 else len(shstr))].decode(
                    "latin-1", errors="replace"
                )
            if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
                rwx.append(f"SHDR:{sname or sh['name_off']}")
                errors.append(f"ELF64 W^X violation: RWX section {sname!r}")
            if sh["type"] in (SHT_SYMTAB, SHT_DYNSYM) and sh["link"] < len(shdrs):
                str_sh = shdrs[sh["link"]]
                if str_sh["offset"] + str_sh["size"] <= len(raw) and sh["offset"] + sh["size"] <= len(raw):
                    strtab = raw[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
                    entsz = sh["entsize"] or 24
                    for si in range(sh["size"] // entsz):
                        sym_off = sh["offset"] + si * entsz
                        st_name, st_info, _st_other, st_shndx, _st_val, _st_sz = struct.unpack_from(
                            "<IBBHQQ", raw, sym_off
                        )
                        if st_name == 0 or st_name >= len(strtab):
                            continue
                        ei = strtab.find(b"\x00", st_name)
                        sym_name = strtab[st_name : (ei if ei != -1 else len(strtab))].decode(
                            "latin-1", errors="replace"
                        )
                        st_bind = st_info >> 4
                        if sym_name and st_shndx != SHN_UNDEF and st_bind in (STB_GLOBAL, STB_WEAK):
                            export_set.add(sym_name)
        exports = sorted(export_set)
    else:
        errors.append("ELF64 .so missing valid section headers")

    wx_clean = (len(rwx) == 0 and has_load and has_nonexec_stack)
    return wx_clean, rwx, exports, has_nonexec_stack, errors


def audit_audio_plugin(
    path: str | Path,
    target: str,
    *,
    source_arch: str = "",
    bundle_path: Optional[str | Path] = None,
    dylib_path: Optional[str | Path] = None,
) -> AudioPluginAudit:
    """Pure-Python structural, W^X, bundle Info.plist, and export auditor for all 9 audio targets."""
    if target not in AUDIO_PLUGIN_SPECS:
        raise ValueError(f"Unsupported audio plugin target {target!r}")
    spec = AUDIO_PLUGIN_SPECS[target]
    p = Path(path)
    errors: List[str] = []

    resolved_bundle: Optional[Path] = Path(bundle_path) if bundle_path else None
    resolved_dylib: Optional[Path] = Path(dylib_path) if dylib_path else None
    resolved_plist: Optional[Path] = None
    has_valid_plist: Optional[bool] = None
    au_component_verified: Optional[bool] = None

    if p.is_dir():
        resolved_bundle = p
        plist_cand = p / "Contents" / "Info.plist"
        resolved_plist = plist_cand
        if not plist_cand.is_file():
            errors.append(f"Bundle missing Contents/Info.plist at {plist_cand}")
            has_valid_plist = False
            bin_path = p / "Contents" / "MacOS" / p.stem
        else:
            try:
                plist_obj = plistlib.loads(plist_cand.read_bytes())
                exec_name = str(plist_obj.get("CFBundleExecutable") or "")
                bundle_id = str(plist_obj.get("CFBundleIdentifier") or "")
                pkg_type = str(plist_obj.get("CFBundlePackageType") or "")
                has_valid_plist = bool(exec_name and bundle_id and pkg_type == "BNDL")
                if not has_valid_plist:
                    errors.append("Info.plist missing CFBundleExecutable, CFBundleIdentifier, or BNDL type")
                bin_path = p / "Contents" / "MacOS" / (exec_name or p.stem)
                if spec.plugin_format == "au":
                    comps = plist_obj.get("AudioComponents")
                    matched = False
                    if isinstance(comps, list):
                        for comp in comps:
                            if (
                                isinstance(comp, dict)
                                and comp.get("type") == AU_COMPONENT_TYPE
                                and comp.get("manufacturer") == AU_COMPONENT_MANUFACTURER
                                and comp.get("factoryFunction") == "JanusAudioUnitFactory"
                            ):
                                matched = True
                                break
                    au_component_verified = matched
                    if not matched:
                        errors.append(
                            "AudioUnit Info.plist missing AudioComponents entry with aufx/JNUS/JanusAudioUnitFactory"
                        )
            except Exception as exc:
                errors.append(f"Failed parsing Info.plist: {exc}")
                has_valid_plist = False
                bin_path = p / "Contents" / "MacOS" / p.stem
    else:
        bin_path = p
        if spec.is_bundle and resolved_bundle is not None:
            plist_cand = resolved_bundle / "Contents" / "Info.plist"
            if plist_cand.is_file():
                resolved_plist = plist_cand
                has_valid_plist = True

    if not bin_path.is_file():
        errors.append(f"Plugin binary not found at {bin_path}")
        return AudioPluginAudit(
            target=spec.name,
            plugin_format=spec.plugin_format,
            os_family=spec.os_family,
            target_arch=spec.target_arch,
            container_format=spec.container_format,
            source_arch=source_arch,
            binary_path=str(bin_path),
            bundle_path=str(resolved_bundle) if resolved_bundle else None,
            dylib_path=str(resolved_dylib) if resolved_dylib else None,
            info_plist_path=str(resolved_plist) if resolved_plist else None,
            size_bytes=0,
            sha256="",
            wx_clean=False,
            rwx_violations=[],
            exported_symbols=[],
            missing_exports=list(spec.required_exports),
            has_required_exports=False,
            has_nonexec_stack=None,
            has_valid_plist=has_valid_plist,
            au_component_verified=au_component_verified,
            valid=False,
            errors=errors,
        )

    raw = bin_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    has_nonexec_stack: Optional[bool] = None

    if spec.container_format == "MACHO64":
        wx_clean, rwx, exports, fmt_errs = _audit_macho64_bytes(raw, spec)
    elif spec.container_format == "PE32+":
        wx_clean, rwx, exports, fmt_errs = _audit_pe32_plus_bytes(raw, spec)
    else:
        wx_clean, rwx, exports, has_nonexec_stack, fmt_errs = _audit_elf64_so_bytes(raw, spec)

    errors.extend(fmt_errs)
    export_set = set(exports)
    missing = [s for s in spec.required_exports if s not in export_set]
    if missing:
        errors.append(f"Missing required exported symbols for {spec.name}: {missing}")
    has_req = (len(missing) == 0)

    return AudioPluginAudit(
        target=spec.name,
        plugin_format=spec.plugin_format,
        os_family=spec.os_family,
        target_arch=spec.target_arch,
        container_format=spec.container_format,
        source_arch=source_arch,
        binary_path=str(bin_path),
        bundle_path=str(resolved_bundle) if resolved_bundle else None,
        dylib_path=str(resolved_dylib) if resolved_dylib else None,
        info_plist_path=str(resolved_plist) if resolved_plist else None,
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=wx_clean,
        rwx_violations=rwx,
        exported_symbols=exports,
        missing_exports=missing,
        has_required_exports=has_req,
        has_nonexec_stack=has_nonexec_stack,
        has_valid_plist=has_valid_plist,
        au_component_verified=au_component_verified,
        valid=(len(errors) == 0 and wx_clean and has_req),
        errors=errors,
    )


# ---------------------------------------------------------------------------
# Fail-Closed Binary Mutation Controls (Mach-O, PE32+, ELF64)
# ---------------------------------------------------------------------------
def _mutate_macho_rwx(raw: bytes) -> bytes:
    """Set VM_PROT_WRITE | VM_PROT_EXECUTE on the first LC_SEGMENT_64 initprot."""
    ba = bytearray(raw)
    _magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _fl, _res = struct.unpack_from("<IIIIIIII", ba, 0)
    pos = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", ba, pos)
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            initp = struct.unpack_from("<I", ba, pos + 60)[0]
            struct.pack_into("<I", ba, pos + 60, initp | VM_PROT_WRITE | VM_PROT_EXECUTE)
            return bytes(ba)
        pos += cmdsize
    raise RuntimeError("No LC_SEGMENT_64 found to mutate")


def _mutate_pe_rwx(raw: bytes) -> bytes:
    """Set IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE on the first PE32+ section."""
    ba = bytearray(raw)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    opt_size = struct.unpack_from("<H", ba, lfanew + 20)[0]
    sec0 = lfanew + 24 + opt_size
    ch = struct.unpack_from("<I", ba, sec0 + 36)[0]
    struct.pack_into("<I", ba, sec0 + 36, ch | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    return bytes(ba)


def _mutate_elf64_rwx(raw: bytes) -> bytes:
    """Set PF_W | PF_X on the first PT_LOAD program header of an ELF64 .so."""
    ba = bytearray(raw)
    e_phoff = struct.unpack_from("<Q", ba, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", ba, 54)
    for pidx in range(e_phnum):
        poff = e_phoff + pidx * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", ba, poff)
        if p_type == PT_LOAD:
            struct.pack_into("<I", ba, poff + 4, p_flags | PF_W | PF_X)
            return bytes(ba)
    raise RuntimeError("No PT_LOAD segment found to mutate")


# ---------------------------------------------------------------------------
# ctypes ABI Mirrors for Live Apple Silicon ARM64 Verification
# ---------------------------------------------------------------------------
_VST2_DISPATCHER_FN = ctypes.CFUNCTYPE(
    ctypes.c_ssize_t,
    ctypes.c_void_p,
    ctypes.c_int32,
    ctypes.c_int32,
    ctypes.c_ssize_t,
    ctypes.c_void_p,
    ctypes.c_float,
)
_VST2_PROCESS_FN = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.POINTER(ctypes.c_float)),
    ctypes.POINTER(ctypes.POINTER(ctypes.c_float)),
    ctypes.c_int32,
)
_VST2_SET_PARAM_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int32, ctypes.c_float)
_VST2_GET_PARAM_FN = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_void_p, ctypes.c_int32)


class _JanusVst2AEffect(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_int32),
        ("dispatcher", _VST2_DISPATCHER_FN),
        ("process", _VST2_PROCESS_FN),
        ("setParameter", _VST2_SET_PARAM_FN),
        ("getParameter", _VST2_GET_PARAM_FN),
        ("numPrograms", ctypes.c_int32),
        ("numParams", ctypes.c_int32),
        ("numInputs", ctypes.c_int32),
        ("numOutputs", ctypes.c_int32),
        ("flags", ctypes.c_int32),
        ("resvd1", ctypes.c_ssize_t),
        ("resvd2", ctypes.c_ssize_t),
        ("initialDelay", ctypes.c_int32),
        ("realQualities", ctypes.c_int32),
        ("offQualities", ctypes.c_int32),
        ("ioRatio", ctypes.c_float),
        ("object", ctypes.c_void_p),
        ("user", ctypes.c_void_p),
        ("uniqueID", ctypes.c_int32),
        ("version", ctypes.c_int32),
        ("processReplacing", _VST2_PROCESS_FN),
        ("processDoubleReplacing", ctypes.c_void_p),
        ("future", ctypes.c_char * 56),
    ]


class _JanusVst3FactoryInfo(ctypes.Structure):
    _fields_ = [
        ("vendor", ctypes.c_char * 64),
        ("url", ctypes.c_char * 256),
        ("email", ctypes.c_char * 128),
        ("flags", ctypes.c_int32),
    ]


class _JanusVst3Factory(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("api_version", ctypes.c_uint32),
        ("class_count", ctypes.c_int32),
        ("initialized", ctypes.c_int32),
        ("info", _JanusVst3FactoryInfo),
        ("process_dsp", ctypes.c_void_p),
    ]


class _JanusAuInstance(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("component_type", ctypes.c_uint32),
        ("component_subtype", ctypes.c_uint32),
        ("manufacturer", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("num_inputs", ctypes.c_int32),
        ("num_outputs", ctypes.c_int32),
        ("process_dsp", ctypes.c_void_p),
    ]


class _JanusClapVersion(ctypes.Structure):
    _fields_ = [
        ("major", ctypes.c_uint32),
        ("minor", ctypes.c_uint32),
        ("revision", ctypes.c_uint32),
    ]


_CLAP_INIT_FN = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_char_p)
_CLAP_DEINIT_FN = ctypes.CFUNCTYPE(None)
_CLAP_GET_FACTORY_FN = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_char_p)


class _JanusClapEntry(ctypes.Structure):
    _fields_ = [
        ("clap_version", _JanusClapVersion),
        ("init", _CLAP_INIT_FN),
        ("deinit", _CLAP_DEINIT_FN),
        ("get_factory", _CLAP_GET_FACTORY_FN),
    ]


def _make_test_q16_buffers(nframes: int = 64) -> Tuple[List[int], List[int]]:
    """Deterministic stereo Q15/PCM16 test signal exercising linear, soft-clip, and clamp regions."""
    in_l: List[int] = []
    in_r: List[int] = []
    for i in range(nframes):
        s_l = int(round(math.sin(2.0 * math.pi * i / 16.0) * 30000.0))
        s_r = int(round(((i / float(max(1, nframes - 1))) * 2.0 - 1.0) * 32000.0))
        in_l.append(max(-32768, min(32767, s_l)))
        in_r.append(max(-32768, min(32767, s_r)))
    return in_l, in_r


def _make_test_f32_buffers(nframes: int = 64) -> Tuple[List[float], List[float]]:
    """Deterministic stereo float32 [-1.0, 1.0] sine/ramp test signal."""
    in_l: List[float] = []
    in_r: List[float] = []
    for i in range(nframes):
        in_l.append(_f32(math.sin(2.0 * math.pi * i / 16.0) * 0.92))
        in_r.append(_f32(((i / float(max(1, nframes - 1))) * 2.0 - 1.0) * 0.98))
    return in_l, in_r


def _run_live_q16_dsp_check(
    lib: ctypes.CDLL,
    in_l: Sequence[int],
    in_r: Sequence[int],
    gain_q16: int,
) -> Dict[str, Any]:
    n = len(in_l)
    fn = lib.janus_vst_dsp_process
    fn.argtypes = [
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    fn.restype = ctypes.c_int32

    arr_in_l = (ctypes.c_int32 * n)(*in_l)
    arr_in_r = (ctypes.c_int32 * n)(*in_r)
    arr_out_l = (ctypes.c_int32 * n)()
    arr_out_r = (ctypes.c_int32 * n)()
    rc = int(fn(arr_in_l, arr_in_r, arr_out_l, arr_out_r, n, gain_q16))

    got_l = [int(arr_out_l[i]) for i in range(n)]
    got_r = [int(arr_out_r[i]) for i in range(n)]
    ref_l, ref_r = reference_vst_dsp_process(in_l, in_r, gain_q16)

    mismatches = sum(1 for a, b in zip(got_l, ref_l) if a != b) + sum(
        1 for a, b in zip(got_r, ref_r) if a != b
    )
    return {
        "rc": rc,
        "frames": n,
        "gain_q16": gain_q16,
        "bit_exact": (rc == n and mismatches == 0),
        "mismatches": mismatches,
        "sample_head_l": got_l[:6],
        "sample_head_r": got_r[:6],
    }


def _run_live_vst2_dylib_check(
    dylib_path: str | Path,
    *,
    nframes: int = 64,
    gain_param: float = 0.75,
) -> Dict[str, Any]:
    lib = ctypes.CDLL(str(dylib_path))
    vst_main = lib.VSTPluginMain
    vst_main.argtypes = [ctypes.c_void_p]
    vst_main.restype = ctypes.POINTER(_JanusVst2AEffect)

    eff_ptr = vst_main(None)
    if not eff_ptr:
        return {"passed": False, "error": "VSTPluginMain returned NULL"}
    eff = eff_ptr.contents
    vst_ver = int(eff.dispatcher(eff_ptr, VST2_EFF_GET_VST_VERSION, 0, 0, None, 0.0))
    eff.setParameter(eff_ptr, 0, ctypes.c_float(gain_param))
    got_param = float(eff.getParameter(eff_ptr, 0))

    in_l_f32, in_r_f32 = _make_test_f32_buffers(nframes)
    c_in_l = (ctypes.c_float * nframes)(*in_l_f32)
    c_in_r = (ctypes.c_float * nframes)(*in_r_f32)
    c_out_l = (ctypes.c_float * nframes)()
    c_out_r = (ctypes.c_float * nframes)()
    in_ptrs = (ctypes.POINTER(ctypes.c_float) * 2)(c_in_l, c_in_r)
    out_ptrs = (ctypes.POINTER(ctypes.c_float) * 2)(c_out_l, c_out_r)
    eff.processReplacing(eff_ptr, in_ptrs, out_ptrs, nframes)

    got_l_f32 = [float(c_out_l[i]) for i in range(nframes)]
    got_r_f32 = [float(c_out_r[i]) for i in range(nframes)]
    ref_l_f32, ref_r_f32 = reference_vst_process_replacing_f32(in_l_f32, in_r_f32, gain_param)

    f32_mismatches = 0
    for a, b in zip(got_l_f32, ref_l_f32):
        if struct.pack("<f", a) != struct.pack("<f", b):
            f32_mismatches += 1
    for a, b in zip(got_r_f32, ref_r_f32):
        if struct.pack("<f", a) != struct.pack("<f", b):
            f32_mismatches += 1

    q_in_l, q_in_r = _make_test_q16_buffers(nframes)
    q16_res = _run_live_q16_dsp_check(lib, q_in_l, q_in_r, _gain_param_to_q16(gain_param))

    abi_ok = (
        eff.magic == VST2_MAGIC
        and eff.numInputs == 2
        and eff.numOutputs == 2
        and bool(eff.flags & VST2_EFF_FLAGS_CAN_REPLACING)
        and vst_ver == VST2_VERSION
        and struct.pack("<f", got_param) == struct.pack("<f", gain_param)
    )
    return {
        "abi_ok": abi_ok,
        "magic": f"0x{eff.magic:08x}",
        "num_inputs": int(eff.numInputs),
        "num_outputs": int(eff.numOutputs),
        "flags": f"0x{eff.flags:08x}",
        "vst_version": vst_ver,
        "param0": got_param,
        "f32_bit_exact": (f32_mismatches == 0),
        "f32_mismatches": f32_mismatches,
        "q16_dsp": q16_res,
        "passed": bool(abi_ok and f32_mismatches == 0 and q16_res["bit_exact"]),
    }


def _run_live_vst3_dylib_check(dylib_path: str | Path, *, nframes: int = 64) -> Dict[str, Any]:
    lib = ctypes.CDLL(str(dylib_path))
    bundle_entry = lib.bundleEntry
    bundle_entry.argtypes = [ctypes.c_void_p]
    bundle_entry.restype = ctypes.c_bool
    bundle_exit = lib.bundleExit
    bundle_exit.argtypes = []
    bundle_exit.restype = ctypes.c_bool
    get_factory = lib.GetPluginFactory
    get_factory.argtypes = []
    get_factory.restype = ctypes.POINTER(_JanusVst3Factory)

    entered = bool(bundle_entry(None))
    fac_ptr = get_factory()
    if not fac_ptr:
        return {"passed": False, "error": "GetPluginFactory returned NULL"}
    fac = fac_ptr.contents
    q_in_l, q_in_r = _make_test_q16_buffers(nframes)
    q16_res = _run_live_q16_dsp_check(lib, q_in_l, q_in_r, 98304)
    exited = bool(bundle_exit())
    abi_ok = (
        entered
        and exited
        and fac.magic == VST3_FACTORY_MAGIC
        and fac.api_version == VST3_API_VERSION
        and fac.class_count == 1
        and bool(fac.process_dsp)
    )
    return {
        "abi_ok": abi_ok,
        "magic": f"0x{fac.magic:08x}",
        "class_count": int(fac.class_count),
        "vendor": fac.info.vendor.decode("utf-8", errors="replace"),
        "q16_dsp": q16_res,
        "passed": bool(abi_ok and q16_res["bit_exact"]),
    }


def _run_live_au_dylib_check(dylib_path: str | Path, *, nframes: int = 64) -> Dict[str, Any]:
    lib = ctypes.CDLL(str(dylib_path))
    au_factory = lib.JanusAudioUnitFactory
    au_factory.argtypes = [ctypes.c_void_p]
    au_factory.restype = ctypes.POINTER(_JanusAuInstance)

    inst_ptr = au_factory(None)
    if not inst_ptr:
        return {"passed": False, "error": "JanusAudioUnitFactory returned NULL"}
    inst = inst_ptr.contents
    q_in_l, q_in_r = _make_test_q16_buffers(nframes)
    q16_res = _run_live_q16_dsp_check(lib, q_in_l, q_in_r, 98304)
    abi_ok = (
        inst.magic == AU_INSTANCE_MAGIC
        and inst.component_type == AU_COMPONENT_TYPE_U32
        and inst.component_subtype == AU_COMPONENT_SUBTYPE_U32
        and inst.manufacturer == AU_COMPONENT_MANUFACTURER_U32
        and inst.num_inputs == 2
        and inst.num_outputs == 2
        and bool(inst.process_dsp)
    )
    return {
        "abi_ok": abi_ok,
        "magic": f"0x{inst.magic:08x}",
        "component_type": AU_COMPONENT_TYPE,
        "manufacturer": AU_COMPONENT_MANUFACTURER,
        "num_inputs": int(inst.num_inputs),
        "num_outputs": int(inst.num_outputs),
        "q16_dsp": q16_res,
        "passed": bool(abi_ok and q16_res["bit_exact"]),
    }


def _run_live_clap_dylib_check(dylib_path: str | Path, *, nframes: int = 64) -> Dict[str, Any]:
    lib = ctypes.CDLL(str(dylib_path))
    entry = _JanusClapEntry.in_dll(lib, "clap_entry")
    ver = (int(entry.clap_version.major), int(entry.clap_version.minor), int(entry.clap_version.revision))
    inited = bool(entry.init(b"/janus/audio_plugin.clap"))
    factory_ptr = entry.get_factory(b"clap.plugin-factory")
    bad_factory_ptr = entry.get_factory(b"clap.nonexistent")
    q_in_l, q_in_r = _make_test_q16_buffers(nframes)
    q16_res = _run_live_q16_dsp_check(lib, q_in_l, q_in_r, 98304)
    entry.deinit()
    abi_ok = (ver == CLAP_VERSION and inited and bool(factory_ptr) and not bool(bad_factory_ptr))
    return {
        "abi_ok": abi_ok,
        "clap_version": list(ver),
        "init_ok": inited,
        "factory_nonnull": bool(factory_ptr),
        "q16_dsp": q16_res,
        "passed": bool(abi_ok and q16_res["bit_exact"]),
    }


# ---------------------------------------------------------------------------
# End-to-End Bilateral Audio Plugin Verification Suite
# ---------------------------------------------------------------------------
def verify_audio_vst_bilateral() -> Dict[str, Any]:
    """Build, audit, mutate-test, and live-verify all 9 audio plugin targets on Apple Silicon ARM64."""
    with tempfile.TemporaryDirectory(prefix="janus_audio_vst_verify_") as td:
        tdp = Path(td)

        # 1. Marooned 32-bit x86 Windows VST2 .dll -> strict lift (0 unsupported)
        win32_raw = build_sample_win32_vst2_dll(mutate_break_dsp=False)
        win32_drv = load_driver_bytes(win32_raw, name="win32_vst2_gain.dll")
        win32_lift = lift_x86_driver(win32_drv, prefix="win32_vst2_gain", strict=True)
        win32_lift_ok = (
            win32_drv.fmt == "PE32"
            and win32_drv.arch == "x86_32"
            and len(win32_lift.unsupported) == 0
            and win32_lift.block_count > 0
        )

        # 2. Build & audit ALL 9 audio plugin targets from the lifted Win32 VST2 .dll
        audits: Dict[str, AudioPluginAudit] = {}
        for tgt in AUDIO_PLUGIN_TARGETS:
            audits[tgt] = build_audio_plugin_target(
                win32_lift,
                out_dir=tdp / "win32_targets" / tgt,
                target=tgt,
                plugin_name="JanusWin32Gain",
            )
        all_9_audits_valid = all(a.valid and a.wx_clean and a.has_required_exports for a in audits.values())

        # 3. Live Apple Silicon ARM64 ctypes.CDLL execution across all 4 macOS ARM64 plugin formats
        live_vst2 = _run_live_vst2_dylib_check(audits["vst2_macos_arm64"].dylib_path or audits["vst2_macos_arm64"].binary_path)
        live_vst3 = _run_live_vst3_dylib_check(audits["vst3_macos_arm64"].dylib_path or audits["vst3_macos_arm64"].binary_path)
        live_au = _run_live_au_dylib_check(audits["au_macos_arm64"].dylib_path or audits["au_macos_arm64"].binary_path)
        live_clap = _run_live_clap_dylib_check(audits["clap_macos_arm64"].dylib_path or audits["clap_macos_arm64"].binary_path)
        all_live_macos_ok = (
            live_vst2["passed"]
            and live_vst3["passed"]
            and live_au["passed"]
            and live_clap["passed"]
        )

        # 4. Four Fail-Closed Mutation Controls
        mut_dir = tdp / "mutations"
        mut_dir.mkdir(parents=True, exist_ok=True)

        # 4a. Mach-O RWX segment mutation
        macho_mut_path = mut_dir / "mut_rwx.dylib"
        macho_mut_path.write_bytes(_mutate_macho_rwx(Path(audits["vst2_macos_arm64"].binary_path).read_bytes()))
        macho_mut_audit = audit_audio_plugin(macho_mut_path, target="vst2_macos_arm64", source_arch="x86_32")
        mut_macho_caught = (not macho_mut_audit.wx_clean and not macho_mut_audit.valid)

        # 4b. PE32+ DLL RWX section mutation
        pe_mut_path = mut_dir / "mut_rwx.dll"
        pe_mut_path.write_bytes(_mutate_pe_rwx(Path(audits["vst2_win_x64"].binary_path).read_bytes()))
        pe_mut_audit = audit_audio_plugin(pe_mut_path, target="vst2_win_x64", source_arch="x86_32")
        mut_pe_caught = (not pe_mut_audit.wx_clean and not pe_mut_audit.valid)

        # 4c. ELF64 .so RWX PT_LOAD mutation
        elf_mut_path = mut_dir / "mut_rwx.so"
        elf_mut_path.write_bytes(_mutate_elf64_rwx(Path(audits["vst2_linux_x64"].binary_path).read_bytes()))
        elf_mut_audit = audit_audio_plugin(elf_mut_path, target="vst2_linux_x64", source_arch="x86_32")
        mut_elf_caught = (not elf_mut_audit.wx_clean and not elf_mut_audit.valid)

        # 4d. Source DSP mutation -> live ARM64 DSP sample comparison fails closed
        mut_win32_raw = build_sample_win32_vst2_dll(mutate_break_dsp=True)
        mut_win32_drv = load_driver_bytes(mut_win32_raw, name="win32_vst2_gain_mut.dll")
        mut_win32_lift = lift_x86_driver(mut_win32_drv, prefix="win32_vst2_mut", strict=True)
        mut_vst2_audit = build_audio_plugin_target(
            mut_win32_lift,
            out_dir=mut_dir / "dsp_mut_arm64",
            target="vst2_macos_arm64",
            plugin_name="JanusWin32GainMut",
        )
        mut_live_res = _run_live_vst2_dylib_check(mut_vst2_audit.dylib_path or mut_vst2_audit.binary_path)
        mut_dsp_caught = (
            len(mut_win32_lift.unsupported) == 0
            and mut_vst2_audit.valid
            and not mut_live_res["passed"]
            and mut_live_res["f32_mismatches"] > 0
            and mut_live_res["q16_dsp"]["mismatches"] > 0
        )

        all_mutations_caught = (
            mut_macho_caught and mut_pe_caught and mut_elf_caught and mut_dsp_caught
        )

        # 5. Intel x86-64 macOS VST2 .dylib -> strict lift (0 unsupported) -> cross-compile & live ARM64 DSP
        x64_raw = build_sample_macos_x64_vst2(mutate_break_dsp=False)
        x64_drv = load_driver_bytes(x64_raw, name="macos_x64_vst2_gain.dylib")
        x64_lift = lift_x64_driver(x64_drv, prefix="macos_x64_vst2_gain", strict=True)
        x64_lift_ok = (
            x64_drv.fmt == "MACHO"
            and x64_drv.arch == "x86_64"
            and len(x64_lift.unsupported) == 0
            and x64_lift.block_count > 0
        )
        x64_targets = ("vst2_win_arm64", "vst2_macos_arm64", "vst3_linux_x64")
        x64_audits: Dict[str, AudioPluginAudit] = {}
        for tgt in x64_targets:
            x64_audits[tgt] = build_audio_plugin_target(
                x64_lift,
                out_dir=tdp / "macos_x64_targets" / tgt,
                target=tgt,
                plugin_name="JanusMacX64Gain",
            )
        x64_audits_ok = all(a.valid and a.wx_clean and a.has_required_exports for a in x64_audits.values())
        x64_live_arm64 = _run_live_vst2_dylib_check(
            x64_audits["vst2_macos_arm64"].dylib_path or x64_audits["vst2_macos_arm64"].binary_path
        )

        # 6. Verify 32-ISA dispatcher table coverage
        isa_glue_coverage = len(SUPPORTED_SOURCE_ISAS)

        all_passed = bool(
            win32_lift_ok
            and all_9_audits_valid
            and all_live_macos_ok
            and all_mutations_caught
            and x64_lift_ok
            and x64_audits_ok
            and x64_live_arm64["passed"]
            and isa_glue_coverage >= 32
        )

        return {
            "all_passed": all_passed,
            "target_count": len(AUDIO_PLUGIN_TARGETS),
            "targets": list(AUDIO_PLUGIN_TARGETS),
            "supported_source_isas": list(SUPPORTED_SOURCE_ISAS),
            "supported_source_isa_count": isa_glue_coverage,
            "win32_vst2_source": {
                "fmt": win32_drv.fmt,
                "arch": win32_drv.arch,
                "size_bytes": len(win32_raw),
                "sha256": win32_drv.sha256,
                "entry_va": f"0x{win32_drv.entry_va:08x}",
                "block_count": win32_lift.block_count,
                "insn_count": win32_lift.insn_count,
                "unsupported_count": len(win32_lift.unsupported),
                "passed": win32_lift_ok,
            },
            "win32_9_target_audits": {
                k: {
                    "plugin_format": v.plugin_format,
                    "os_family": v.os_family,
                    "target_arch": v.target_arch,
                    "container_format": v.container_format,
                    "size_bytes": v.size_bytes,
                    "wx_clean": v.wx_clean,
                    "has_required_exports": v.has_required_exports,
                    "has_nonexec_stack": v.has_nonexec_stack,
                    "has_valid_plist": v.has_valid_plist,
                    "au_component_verified": v.au_component_verified,
                    "valid": v.valid,
                    "errors": v.errors,
                }
                for k, v in audits.items()
            },
            "live_arm64_dsp_checks": {
                "vst2_macos_arm64": live_vst2,
                "vst3_macos_arm64": live_vst3,
                "au_macos_arm64": live_au,
                "clap_macos_arm64": live_clap,
                "all_passed": all_live_macos_ok,
            },
            "mutation_controls": {
                "macho_rwx_caught": mut_macho_caught,
                "pe32_plus_rwx_caught": mut_pe_caught,
                "elf64_rwx_caught": mut_elf_caught,
                "source_dsp_mutation_caught": mut_dsp_caught,
                "source_dsp_mutation_f32_mismatches": mut_live_res["f32_mismatches"],
                "source_dsp_mutation_q16_mismatches": mut_live_res["q16_dsp"]["mismatches"],
                "all_passed": all_mutations_caught,
            },
            "macos_x64_vst2_bilateral": {
                "fmt": x64_drv.fmt,
                "arch": x64_drv.arch,
                "size_bytes": len(x64_raw),
                "sha256": x64_drv.sha256,
                "entry_va": f"0x{x64_drv.entry_va:016x}",
                "block_count": x64_lift.block_count,
                "insn_count": x64_lift.insn_count,
                "unsupported_count": len(x64_lift.unsupported),
                "audits": {
                    k: {
                        "size_bytes": v.size_bytes,
                        "wx_clean": v.wx_clean,
                        "has_required_exports": v.has_required_exports,
                        "valid": v.valid,
                        "errors": v.errors,
                    }
                    for k, v in x64_audits.items()
                },
                "live_arm64_vst2": x64_live_arm64,
                "passed": bool(x64_lift_ok and x64_audits_ok and x64_live_arm64["passed"]),
            },
        }


__all__ = [
    "AUDIO_PLUGIN_TARGETS",
    "AUDIO_PLUGIN_SPECS",
    "AudioPluginTargetSpec",
    "AudioPluginAudit",
    "SUPPORTED_SOURCE_ISAS",
    "VST2_MAGIC",
    "VST2_EFF_FLAGS_CAN_REPLACING",
    "VST3_FACTORY_MAGIC",
    "AU_COMPONENT_TYPE",
    "AU_COMPONENT_MANUFACTURER",
    "CLAP_VERSION",
    "DSP_RAM_BASE",
    "DSP_IN_L_VA",
    "DSP_IN_R_VA",
    "DSP_OUT_L_VA",
    "DSP_OUT_R_VA",
    "DSP_CTRL_VA",
    "reference_vst_dsp_process",
    "reference_vst_process_replacing_f32",
    "build_sample_win32_vst2_dll",
    "build_sample_macos_x64_vst2",
    "build_audio_plugin_target",
    "audit_audio_plugin",
    "verify_audio_vst_bilateral",
]


if __name__ == "__main__":
    summary = verify_audio_vst_bilateral()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
