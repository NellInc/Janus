"""Fast regression & mutation-sensitivity tests for reproducible WASM demo builders."""
from __future__ import annotations

import struct
import subprocess
import sys

import pytest

from janus_aot.wasm_demo_builders import (
    WASM_DEMO_NAMES,
    split_lifted_x64_for_wasm,
    trim_freedoom_wad_for_e1m1,
)


def _build_synthetic_iwad() -> bytes:
    """Build a minimal synthetic Doom IWAD containing E1M1, E1M2, PNAMES, TEXTURE1, patches, and audio."""
    dummy_patch = struct.pack("<HHhh", 8, 8, 0, 0) + struct.pack("<8I", *[40 + i * 12 for i in range(8)])
    dummy_patch += bytes([0, 8, 0] + [42] * 8 + [0, 0xFF]) * 8

    # PNAMES with two patches: KEEP_P and DROP_P
    pnames = struct.pack("<I8s8s", 2, b"KEEP_P\x00\x00", b"DROP_P\x00\x00")

    # TEXTURE1 with two textures: WALL_E1 (uses patch 0) and WALL_E2 (uses patch 1)
    t1_e1 = struct.pack("<8sIHH4sH", b"WALL_E1\x00", 0, 64, 64, b"\x00\x00\x00\x00", 1) + struct.pack("<hhHHH", 0, 0, 0, 1, 0)
    t1_e2 = struct.pack("<8sIHH4sH", b"WALL_E2\x00", 0, 64, 64, b"\x00\x00\x00\x00", 1) + struct.pack("<hhHHH", 0, 0, 1, 1, 0)
    tex1 = struct.pack("<III", 2, 12, 12 + len(t1_e1)) + t1_e1 + t1_e2

    # E1M1 SIDEDEFS referencing WALL_E1
    sidedef = struct.pack("<hh8s8s8sh", 0, 0, b"WALL_E1\x00", b"-\x00\x00\x00\x00\x00\x00\x00", b"WALL_E1\x00", 0)

    lumps = [
        ("E1M1", b""),
        ("THINGS", b"\x00" * 10),
        ("SIDEDEFS", sidedef),
        ("E1M2", b""),
        ("THINGS", b"\x00" * 20),
        ("SIDEDEFS", b"\x00" * 60),
        ("PNAMES", pnames),
        ("TEXTURE1", tex1),
        ("D_E1M1", b"MUS\x1a" + b"\x55" * 1024),
        ("DSPISTOL", b"\x03\x00" + b"\x77" * 2048),
        ("P_START", b""),
        ("KEEP_P", dummy_patch),
        ("DROP_P", b"\x99" * 4096),
        ("P_END", b""),
    ]
    payload = bytearray()
    directory = bytearray()
    off = 12
    for name, data in lumps:
        directory.extend(struct.pack("<II8s", off, len(data), name.encode("ascii").ljust(8, b"\x00")))
        payload.extend(data)
        off += len(data)
    return struct.pack("<4sII", b"IWAD", len(lumps), off) + bytes(payload) + bytes(directory)


@pytest.mark.fast
def test_split_lifted_x64_for_wasm_binary_search_and_shards():
    synthetic_c = """
#include <stdint.h>
#include <stddef.h>
typedef struct { uint64_t rip; int halted; void *bus; void (*on_import)(void*, uint32_t); } janus_x64_cpu_t;
static uint64_t janus_x64_xmm_lo[16];
static uint64_t janus_x64_xmm_hi[16];
#ifdef JANUS_X64_THREAD_LOCAL
static _Thread_local janus_harden_state_t g_janus_harden = {
#else
static janus_harden_state_t g_janus_harden = {
#endif
    0, 0
};
static const uint64_t janus_harden_cfi_targets[] = { 0x1000ull, 0x2000ull, 0x3000ull };
static JANUS_NOINLINE void B64_3000(janus_x64_cpu_t *c);
static JANUS_NOINLINE void B64_1000(janus_x64_cpu_t *c);
static JANUS_NOINLINE void B64_2000(janus_x64_cpu_t *c);
static JANUS_NOINLINE void demo_dispatch(janus_x64_cpu_t *c);
static JANUS_NOINLINE void B64_3000(janus_x64_cpu_t *c) { JANUS_MUSTTAIL return demo_dispatch(c); }
static JANUS_NOINLINE void B64_1000(janus_x64_cpu_t *c) { JANUS_MUSTTAIL return B64_2000(c); }
static JANUS_NOINLINE void B64_2000(janus_x64_cpu_t *c) { c->halted = 1; return; }
static JANUS_NOINLINE void demo_dispatch(janus_x64_cpu_t *c) {
    switch (c->rip) {
        case 0x3000ull: JANUS_MUSTTAIL return B64_3000(c);
        case 0x1000ull: JANUS_MUSTTAIL return B64_1000(c);
        case 0x2000ull: JANUS_MUSTTAIL return B64_2000(c);
        default: c->halted = 1; return;
    }
}
"""
    plan = split_lifted_x64_for_wasm(synthetic_c, prefix="demo", n_shards=2)
    assert plan.block_count == 3
    assert len(plan.shard_bodies) == 2
    assert "extern janus_harden_state_t g_janus_harden;" in plan.prologue
    assert "extern const uint64_t janus_harden_cfi_targets[];" in plan.prologue
    assert "static const demo_ent_t demo_tbl[3]" in plan.tail_src
    # Entries must be strictly sorted by VA for O(log N) binary search!
    idx1 = plan.tail_src.index("0x1000ull, B64_1000")
    idx2 = plan.tail_src.index("0x2000ull, B64_2000")
    idx3 = plan.tail_src.index("0x3000ull, B64_3000")
    assert idx1 < idx2 < idx3
    assert "JANUS_MUSTTAIL" not in "".join(plan.shard_bodies)


@pytest.mark.fast
def test_trim_freedoom_wad_invariants_and_mutation_rejection():
    raw = _build_synthetic_iwad()
    trimmed, stats = trim_freedoom_wad_for_e1m1(raw)
    assert trimmed[:4] == b"IWAD"
    assert stats["dropped_maps"] == 1
    assert stats["stubbed_audio"] == 2
    assert stats["stubbed_patches"] == 1
    assert stats["trimmed_bytes"] < stats["src_bytes"]

    # Verify E1M1 + D_E1M1 + DSPISTOL exist and E1M2 was stripped
    n_lumps, dir_off = struct.unpack_from("<II", trimmed, 4)
    names = []
    sizes = {}
    for i in range(n_lumps):
        _, sz, rn = struct.unpack_from("<II8s", trimmed, dir_off + i * 16)
        nm = rn.split(b"\x00", 1)[0].decode("ascii")
        names.append(nm)
        sizes[nm] = sz
    assert "E1M1" in names
    assert "E1M2" not in names
    assert sizes["D_E1M1"] == 16
    assert sizes["DSPISTOL"] == 16
    assert sizes["DROP_P"] < 4096

    # Mutation negative control: corrupt WAD magic must fail closed
    with pytest.raises(ValueError, match="Invalid Doom WAD header"):
        trim_freedoom_wad_for_e1m1(b"BAD!" + raw[4:])


@pytest.mark.fast
def test_cli_build_wasm_demo_help():
    p = subprocess.run(
        [sys.executable, "-m", "janus_aot.cli", "build-wasm-demo", "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    for name in WASM_DEMO_NAMES:
        assert name in p.stdout
