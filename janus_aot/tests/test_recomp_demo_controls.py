"""Host-only controls for the generated memory guards and demo exporter."""
import hashlib
from pathlib import Path
import re
import subprocess

import pytest

from janus_aot import wasm_demo_builders as builders
from janus_aot.runtime_h import RUNTIME_HEADER


@pytest.mark.parametrize("name", ["second_reality", "farbrausch_ktg_v2"])
def test_verified_demo_export(tmp_path, name, monkeypatch):
    raw = b"\0asm\x01\0\0\0"
    source, output = tmp_path / "fixture.wasm", tmp_path / "out.wasm"
    monkeypatch.setitem(builders._PINNED_DEMOS, name, (source.name, hashlib.sha256(raw).hexdigest()))
    source.write_bytes(raw + b"x")
    with pytest.raises(ValueError):
        builders.build_wasm_demo(name, output, cache_dir=tmp_path)
    assert not output.exists()
    source.write_bytes(raw)
    rec = builders.build_wasm_demo(name, output, cache_dir=tmp_path)
    assert output.read_bytes() == raw and not rec["compiled_from_source"] and not rec["runtime_verified"]
    with pytest.raises(FileExistsError):
        builders.build_wasm_demo(name, output, rom_path=source)


def test_generated_decoder(tmp_path):
    root = Path(builders.__file__).parent
    src = (root / "ps4_ps5_wasm_rescue.py").read_text()
    start = src.index("static int ps5_inspect_rdna2_ps(")
    func = src[start:src.index("\n}}", start)+3]
    code = r"""
#include <stdint.h>
#include <assert.h>
#define ARENA_SIZE 256u
static uint32_t words[64], g_rdna2_ps_ops_decoded, g_rdna2_ps_shimmer;
uint32_t arena_r32(uint64_t pc) { assert(pc < ARENA_SIZE); return words[pc/4]; }
""" + func.format() + r"""
int main(void) {
    words[0]=0xd5000000; words[2]=0xbf810000;
    assert(ps5_inspect_rdna2_ps(0) && g_rdna2_ps_shimmer && g_rdna2_ps_ops_decoded==2);
    words[0]=0xdeadbeef;
    assert(!ps5_inspect_rdna2_ps(0) && !g_rdna2_ps_ops_decoded);
    for (int i=0;i<64;i++) words[i]=0xbf8c0000;
    assert(!ps5_inspect_rdna2_ps(0));
    words[63]=0xd5000000;
    assert(!ps5_inspect_rdna2_ps(252));
    assert(!ps5_inspect_rdna2_ps(UINT64_MAX));
}
"""
    exe = tmp_path / "decoder"
    subprocess.run(["clang", "-O2", "-x", "c", "-", "-o", str(exe)],
                   input=code, text=True, check=True)
    subprocess.run([str(exe)], check=True)


@pytest.mark.parametrize("console,writer,port,register", [
    ("xbox360", "ppc_w32", "0x7FC94000u", "g_audio_frames"),
    ("gamecube", "ppc_w32", "0xCC005030u", "g_ai_dma_addr"),
    ("n64", "mips_w32", "0xA4100000u", "g_dpc_start"),
    ("ps1", "mips_w32", "0x1F801C00u", "g_spu_addr"),
    ("switch", "janus_arm64_mem_w32", "0x50020000ull", "g_aud_addr"),
    ("dreamcast", "janus_mem_w32", "0x00804000u", "g_audio_frames"),
])
def test_console_bus_probe(tmp_path, console, writer, port, register):
    """Compile the real accessors and probe twice. Removing the guard must lose -14."""
    src = (Path(builders.__file__).parent / "six_consoles_wasm_rescue.py").read_text()
    section = src.split(f"def build_{console}_", 1)[1].split("\ndef ", 1)[0]
    probes = []
    for mode in (2, 4):
        begin = section.index(f"if (mode == {mode})")
        end = section.index(f"if (mode == {mode + 1})", begin)
        probes.append(section[begin:end].strip().format())

    # Stub only unrelated GPU sinks. Exercise a supported MMIO register before
    # testing the unmapped read and the rejected write with pre-existing faults.
    prelude = r"""
#include <stdint.h>
static uint32_t g_audio_frames, g_ai_dma_addr, g_ai_addr, g_spu_addr, g_dpc_start, g_aud_addr;
static int16_t g_audio_pcm[1600];
static void gx_wgp_push(uint32_t v) {}
static void xenos_pm4_word(uint32_t v) {}
static void ps1_gp0_write(uint32_t v) {}
static void rdp_execute_dl(uint32_t a, uint32_t b) {}
static void maxwell_push_u32(uint32_t v) {}
static void pvr2_ta_write(uint32_t v) {}
"""
    if console in ("switch", "dreamcast"):
        is_sw = console == "switch"
        prefix = "sw" if is_sw else "dc"
        bus_type = "janus_arm64_bus_t" if is_sw else "janus_bus_t"
        prelude += "#define JANUS_NEED_ARM64_RUNTIME 1\n" + RUNTIME_HEADER + "\n"
        prelude += f"static {bus_type} g_bus;\n"
        if is_sw:
            prelude += "#define SW_RAM_BASE 0x8000000u\n#define SW_RAM_SIZE 64u\nstatic uint8_t g_sw_ram[64];\n"
        begin = section.index(f"static void {prefix}_mmio_w(")
        access = section[begin:section.index("\n}}", begin)+3].format()
        setup = f"g_bus.mmio_write = {prefix}_mmio_w;\n"
        setup += "\n".join(line for line in section.splitlines()
                           if "bus_map(&g_bus" in line and "JANUS_MEM_MMIO" in line)
        setup += "\ng_bus.fault_count = 7; g_bus.last_fault_addr = 9;"
        unchanged = "g_bus.fault_count == 7 && g_bus.last_fault_addr == 9"
        args = "&g_bus, "
        guard = "bus->fault_count++;\n    bus->last_fault_addr = addr;"
    else:
        prelude += "static struct { int32_t halted; uint32_t fault_count; } g_cpu;\n"
        prelude += "\n".join(re.findall(r"^#define \w+_(?:RD)?RAM_(?:BASE|SIZE) .*", section, re.M)) + "\n"
        prelude += "static uint8_t g_ram[2u << 20], g_rdram[4u << 20];\n"
        helper = {"n64": "rdram_ok", "ps1": "ram_ok"}.get(console, "ram_in")
        begin = section.index(f"static inline uint32_t {helper}(")
        end = section.index(f"void {writer}(", begin)
        # N64's display-list interpreter sits between w16 and w32.
        access = section[begin:end].split("/* Authentic N64", 1)[0].format()
        access += section[end:section.index("\n}}", end)+3].format()
        setup = "g_cpu.halted = 9; g_cpu.fault_count = 7;"
        unchanged = "g_cpu.halted == 9 && g_cpu.fault_count == 7"
        args = ""
        guard = (f"if (!{helper}(a) || !{helper}(a + 3u)) "
                 "{ g_cpu.halted = -14; g_cpu.fault_count++; return; }")

    harness = f"""
static int probe(int mode) {{
    {probes[0]}
    {probes[1]}
    return 0;
}}
int main(void) {{
    {setup}
    {writer}({args}{port}, 23u);
    if ({register} != 23u || !({unchanged})) return 1;
    if (probe(2) != -12 || !({unchanged})) return 2;
    int result = probe(4);
    if ({register} != 23u || !({unchanged})) return 3;
    if (result == 0) return 4;
    return result == -14 ? 0 : 5;
}}
"""
    assert access.count(guard) == 1
    for implementation, expected in ((access, 0), (access.replace(guard, ""), 4)):
        exe = tmp_path / f"{console}-{expected}"
        subprocess.run(["clang", "-O2", "-x", "c", "-", "-o", str(exe)],
                       input=prelude + implementation + harness, text=True, check=True)
        assert subprocess.run([str(exe)], timeout=5).returncode == expected
