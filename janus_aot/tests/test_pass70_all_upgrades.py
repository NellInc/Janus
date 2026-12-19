"""Pass 70 verification suite covering 3DO perspective & Genesis Battle 4Tris repairs,
universal 2,400-frame continuous looping across retro/console/esoteric/GBA/NeoGeo demos,
Switch/N64/Amiga/Classic-Mac/Vectrex/System360/C64 polish, Xbox/Neural-SR < 12 ms/f perf,
explicit app.js provenance metadata, zero em/en dashes, zero 'turbo' on Mac/Pippin,
5-mirror THIRD_PARTY_NOTICES.md parity, CRLF-safe SHA-256 fixtures, and mutation sensitivity."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

PASS70_BUILDER_FILES = [
    "pass63_real_software.py",
    "pass64_real_software_wave2.py",
    "pass65_pocketstation_n64_mac.py",
    "pass67_wave2_batch2.py",
    "pass67_wave2_retro_homebrew.py",
    "pass67_wave3_audio_and_dos.py",
    "pass68_consoles_upgrades.py",
    "pass68_esoteric_upgrades.py",
    "pass69_avionics_gpu_upgrades.py",
    "pass69_consoles_upgrades.py",
    "ps_and_gba_wasm_rescue.py",
    "console_and_directx_wasm_rescue.py",
]

# All 19 rebuilt / perf-tuned Pass 70 modules (must satisfy <= 16.0 ms/f steady-state)
PASS70_REBUILT_WASMS = [
    "arm32_3do_madam_cel_3d.wasm",
    "m68k_genesis_ym2612_vdp_stress.wasm",
    "x86_16_8088_cga_composite_pwm.wasm",
    "m68k_amiga_1000_4000_ocs_aga.wasm",
    "m68k_classic_mac_aline_traps.wasm",
    "m6809_vectrex_vector_crt.wasm",
    "z80_msx2_v9938_ay8910.wasm",
    "arm64_switch2_ampere_3d.wasm",
    "arm32_gba_arkanoid.wasm",
    "m68k_neogeo_skylance.wasm",
    "atari2600_tia_beam_racing.wasm",
    "quantum_surface_code_qec.wasm",
    "x86_roland_mt32_sc88_studio.wasm",
    "arm64_switch_tegra_maxwell_3d.wasm",
    "s390x_ibm_sys360_2250_crt.wasm",
    "m6502_c64_vic2_sid_6581_8580.wasm",
    "mips_n64_r4300i_rdp_3d.wasm",
    "x64_xbox_one_series_xs_3d.wasm",
    "x64_avx2_f16c_neural_sr_mfg.wasm",
]

# Demos subject to 2,400-frame continuous looping check (or 600f for heavy non-game procedural/streaming)
PASS70_LOOP_SIXCON = [
    ("arm32_3do_madam_cel_3d.wasm", 2400, 10),
    ("m68k_genesis_ym2612_vdp_stress.wasm", 2400, 10),
    ("z80_msx2_v9938_ay8910.wasm", 2400, 25),
    ("atari2600_tia_beam_racing.wasm", 2400, 10),
    ("quantum_surface_code_qec.wasm", 2400, 10),
    ("x86_roland_mt32_sc88_studio.wasm", 2400, 10),
    ("x86_16_8088_cga_composite_pwm.wasm", 2400, 10),
    ("m68k_amiga_1000_4000_ocs_aga.wasm", 2400, 10),
    ("m68k_classic_mac_aline_traps.wasm", 2400, 10),
    ("m6809_vectrex_vector_crt.wasm", 2400, 10),
    ("arm64_switch2_ampere_3d.wasm", 2400, 10),
    ("s390x_ibm_sys360_2250_crt.wasm", 2400, 10),
    ("m6502_c64_vic2_sid_6581_8580.wasm", 2400, 10),
    ("m6502_bbc_micro_sn76489.wasm", 2400, 10),
    ("arm32_pocketstation_lcd.wasm", 2400, 10),
    ("virtualboy_v810_stereo_3d.wasm", 2400, 10),
    ("agc_1966_apollo_dsky.wasm", 2400, 10),
    ("arm64_switch_tegra_maxwell_3d.wasm", 600, 10),
    ("mips_n64_r4300i_rdp_3d.wasm", 600, 10),
    ("huc6280_pce_vdc_psg.wasm", 600, 10),
    ("x86_reelmagic_dxr3_mpeg2.wasm", 600, 10),
]

EXPLICIT_PROVENANCE_KEYS = {
    "c64_vic2_sid_6581_8580",
    "pocketstation_arm7_lcd",
    "agc_1966_apollo_dsky",
    "atari2600_tia_beam_racing",
    "reelmagic_dxr3_mpeg2",
    "voodoo_glide_3dfx",
    "physx_rigidbody_3d",
    "switch_tegra_maxwell_3d",
    "n64_r4300i_rdp_3d",
    "ibm_sys360_2250_crt",
    "3do_arm60_madam_3d",
    "genesis_ym2612_vdp_stress",
    "msx2_z80_v9938_ay8910",
    "switch2_ampere_3d",
    "amiga_1000_4000_ocs_aga",
    "m68k_classic_mac_aline_traps",
    "m6809_vectrex_vector_crt",
    "quantum_surface_code_qec",
    "roland_mt32_sc88_studio",
    "xbox_one_series_xs_3d",
    "avx2_f16c_neural_sr_mfg",
    "gba_arkanoid",
    "neogeo_skylance",
    "tobu_gameboy",
    "ps3_rsxkit_3d",
}

TEXT_EXTS = {
    ".c", ".h", ".cpp", ".hpp", ".cuh", ".cu", ".hlsl", ".hlsli",
    ".asm", ".s", ".inc", ".inf", ".qasm", ".janus", ".py", ".txt", ".md",
    ".json", ".js", ".html", ".v", ".pcf", ".st", ".jed", ".pld",
    ".vb", ".gsu", ".lisp", ".lst", ".i432", ".stim", ".ld", "",
}


def _sha256_matches_crlf_safe(path: Path, expected: str) -> bool:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    is_text = (
        path.suffix.lower() in TEXT_EXTS
        or path.name.upper().endswith("LICENSE")
        or path.name in ("COPYING", "UNLICENSE", "LICENSE.txt", "+BUILD_INFO", "copyright", "NESL_COPYRIGHT", "Makefile")
    )
    if is_text:
        lf = raw.replace(b"\r\n", b"\n")
        if hashlib.sha256(lf).hexdigest() == expected:
            return True
        crlf = lf.replace(b"\n", b"\r\n")
        if hashlib.sha256(crlf).hexdigest() == expected:
            return True
    return False


def _validate_3do_builder_source(src: str) -> None:
    """Enforce Pass 70 3DO perspective & wider-types invariants on build_3do_small3dlib_arm60_wasm."""
    m = re.search(r"def build_3do_small3dlib_arm60_wasm\b.*?(?=\ndef |\Z)", src, re.S)
    assert m, "build_3do_small3dlib_arm60_wasm not found"
    fn = m.group(0)
    idx_wider = fn.find("#define S3L_USE_WIDER_TYPES 1")
    idx_inc = fn.find('#include "small3dlib.h"')
    assert idx_wider >= 0 and idx_inc > idx_wider, (
        "3DO builder must define S3L_USE_WIDER_TYPES 1 before #include \"small3dlib.h\""
    )
    assert re.search(r"#define\s+S3L_PERSPECTIVE_CORRECTION\s+[12]\b", fn), (
        "3DO builder must enable S3L_PERSPECTIVE_CORRECTION 1 or 2"
    )
    assert "S3L_lookAt" in fn, "3DO builder must aim camera with S3L_lookAt"
    assert "focalLength = 104" not in fn and "g_focal = 104" not in fn, (
        "3DO builder must not use 157-degree fisheye focalLength 104"
    )
    fm = re.search(r"g_focal\s*=\s*(\d+)", fn)
    assert fm and int(fm.group(1)) >= 300, "3DO builder g_focal must be >= 300 for natural perspective"


def _validate_genesis_builder_source(src: str) -> None:
    """Enforce Pass 70 Genesis Battle 4Tris VDP/DMA/joypad invariants on build_genesis_battle4tris_wasm."""
    m = re.search(r"def build_genesis_battle4tris_wasm\b.*?(?=\ndef |\Z)", src, re.S)
    assert m, "build_genesis_battle4tris_wasm not found"
    fn = m.group(0)
    assert "g_vdp_st_latched" in fn, "Genesis VDP status must latch across 16-bit byte-pair reads"
    assert re.search(r"mode\s*==\s*2u", fn) or "g_dma_fill_pend" in fn, (
        "Genesis VDP must implement DMA Fill (mode == 2)"
    )
    assert "Start" in fn and ("0x33u" in fn or "~0x20u" in fn), (
        "Genesis joypad MMIO must decode TH=0 Start button"
    )
    assert re.search(r"\(\(g_cpu\.sr\s*>>\s*8\)\s*&\s*7u\)\s*<\s*6u|\(\(g_cpu\.sr\s*>>\s*8\)\s*&\s*7u\)\s*>=\s*6u", fn), (
        "Genesis md_trigger_vblank must gate on SR interrupt priority mask < 6"
    )


def _validate_8088_builder_source(src: str) -> None:
    """Enforce Pass 70 R2 8088 CGA warm-restart invariants on _rewrite_x86_16_realmode_trampoline
    and build_pc88_cga_demo_wasm."""
    m_tr = re.search(r"def _rewrite_x86_16_realmode_trampoline\b.*?(?=\ndef |\Z)", src, re.S)
    assert m_tr, "_rewrite_x86_16_realmode_trampoline not found"
    tr = m_tr.group(0)
    assert "g_cga_restarted" in tr, "8088 trampoline must check g_cga_restarted after block dispatch"
    assert "_st = 0u" in tr and "c->ip = 0x0100u" in tr, (
        "8088 trampoline warm-restart must reset _st = 0u and c->ip = 0x0100u"
    )

    m_bld = re.search(r"def build_pc88_cga_demo_wasm\b.*?(?=\ndef |\Z)", src, re.S)
    assert m_bld, "build_pc88_cga_demo_wasm not found"
    bld = m_bld.group(0)
    assert "g_cga_restarted" in bld, "8088 builder must set and reset g_cga_restarted"
    assert re.search(r"vec\s*==\s*0x20u", bld), "8088 pc88_on_int must handle DOS INT 20h terminate"
    assert re.search(r"vec\s*==\s*0x21u[^\n]*0x4Cu[^\n]*0x00u", bld), (
        "8088 pc88_on_int must handle DOS INT 21h AH=4Ch and AH=00h terminate"
    )


def _check_3do_frame_metrics(sky_dark: int, car_center: int, car_left: int, upper_red: int) -> None:
    """Fail-closed invariant checker for 3DO perspective and car framing."""
    assert sky_dark == 0, f"3DO sky corner shard/tearing detected (sky_dark={sky_dark})"
    assert car_center >= 40, f"3DO red car not visible in center road viewport (car_center={car_center})"
    assert car_center > car_left, f"3DO red car clipped to left edge ({car_center} <= {car_left})"
    assert upper_red < 1200, f"3DO upper-viewport red polygon shard wraparound overflow (upper_red={upper_red})"


def _check_3do_r2_mode12_metrics(wireframe_px: int, depth_shades: int, diag_yellow_px: int) -> None:
    """Fail-closed invariant checker for 3DO Mode 1 crisp wireframe and Mode 2 smooth Z-depth."""
    assert wireframe_px >= 150, f"3DO Mode 1 wireframe lines invisible/missing (wireframe_px={wireframe_px})"
    assert wireframe_px < 7100, (
        f"3DO Mode 1 wireframe spiderweb overflow (>= 22% of viewport): wireframe_px={wireframe_px}"
    )
    assert depth_shades >= 40, f"3DO Mode 2 Z-depth shading too quantized (depth_shades={depth_shades})"
    assert diag_yellow_px < 1500, (
        f"3DO Mode 2 chunky diagonal edge block overflow (diag_yellow_px={diag_yellow_px})"
    )


def _check_genesis_metrics(pkts60: int, pkts120: int, distinct_colors: int, cyan_playfield_px: int, sidebar_cram_dots: int, traps: int) -> None:
    """Fail-closed invariant checker for Genesis Battle 4Tris active gameplay."""
    assert traps == 0, f"Genesis guest trapped (traps={traps})"
    assert pkts60 > 4000 and pkts120 > pkts60, (
        f"Genesis VDP packets stalled instead of active gameplay ({pkts60} -> {pkts120})"
    )
    assert distinct_colors >= 3, f"Genesis playfield palette too sparse ({distinct_colors})"
    assert cyan_playfield_px >= 200, f"Genesis Battle 4Tris cyan playfield missing ({cyan_playfield_px})"
    assert sidebar_cram_dots == 0, f"Genesis Mode 1 CRAM dots bled into sidebar ({sidebar_cram_dots})"


def _check_genesis_r2_metrics(
    well_counts: dict[int, int],
    distinct_well_hashes: int,
    distinct_hud_hashes: int,
    hud_overlap_cram_dots: int,
) -> None:
    """Fail-closed invariant checker for Genesis Battle 4Tris interior well, progression, and Mode 1 HUD safety."""
    for fnum, cnt in sorted(well_counts.items()):
        assert cnt >= 100, (
            f"Genesis interior playfield well empty at f={fnum} (interior_cyan_px={cnt} < 100)"
        )
    assert distinct_well_hashes >= 4, (
        f"Genesis playfield well stalled across f=40..1500 (distinct_well_hashes={distinct_well_hashes})"
    )
    assert distinct_hud_hashes >= 3, (
        f"Genesis HUD SCORE/LINES/LVL static across f=40..1500 (distinct_hud_hashes={distinct_hud_hashes})"
    )
    assert hud_overlap_cram_dots == 0, (
        f"Genesis Mode 1 CRAM dots overlapped HUD/playfield text area (hud_overlap_cram_dots={hud_overlap_cram_dots})"
    )


def _check_8088_r2_metrics(
    traps: int,
    faults: int,
    min_vp_non_zero: int,
    buckets600: list[int],
    spc_traps: int,
    spc_faults: int,
    spc_vp_non_zero: int,
) -> None:
    """Fail-closed invariant checker for 8088 CGA >= 6,000-frame multi-cycle loop & Space restart."""
    assert traps == 0 and faults == 0, f"8088 CGA trapped/faulted over 6000f (trp={traps}, flt={faults})"
    assert min_vp_non_zero >= 100, (
        f"8088 CGA black-screen freeze detected across [3990..6000) (min_vp_non_zero={min_vp_non_zero})"
    )
    assert len(buckets600) == 10, f"8088 CGA expected ten 600f buckets, got {len(buckets600)}"
    for idx, cnt in enumerate(buckets600):
        assert cnt >= 10, (
            f"8088 CGA stalled in 600f bucket #{idx} [{idx * 600}..{(idx + 1) * 600}): "
            f"unique={cnt} < 10 (buckets600={buckets600})"
        )
    assert spc_traps == 0 and spc_faults == 0, (
        f"8088 CGA Space advance trapped/faulted (trp={spc_traps}, flt={spc_faults})"
    )
    assert spc_vp_non_zero >= 200, (
        f"8088 CGA Space advance stalled/blanked viewport (spc_vp_non_zero={spc_vp_non_zero})"
    )


def _check_loop_buckets(name: str, buckets: list[int], min_unique: int) -> None:
    """Fail-closed invariant checker for 2,400-frame continuous looping (eight 300-frame windows)."""
    assert len(buckets) == 8, f"{name} expected eight 300-frame buckets, got {len(buckets)}"
    for idx, count in enumerate(buckets):
        assert count >= min_unique, (
            f"{name} stalled in window [{idx * 300}..{(idx + 1) * 300}): "
            f"unique={count} < {min_unique} (buckets={buckets})"
        )


@pytest.mark.fast
def test_pass70_zero_dashes_mac_pippin_no_turbo_and_notices_parity():
    """Verify zero em/en dashes across all Pass 70 builders/tests/notices/docs, CRLF-safe SHA-256
    on Pass 70 key fixtures, 5-mirror THIRD_PARTY_NOTICES.md parity, and zero 'turbo' on Mac/Pippin."""
    targets = [PKG_DIR / name for name in PASS70_BUILDER_FILES]
    targets.extend([
        PKG_DIR / "tests" / "test_pass70_all_upgrades.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
    ])
    if (DOCS_DIR / "app.js").is_file():
        for extra in [
            DOCS_DIR / "index.html",
            DOCS_DIR / "app.js",
            DOCS_DIR / "THIRD_PARTY_NOTICES.md",
            REPO_ROOT / "THIRD_PARTY_NOTICES.md",
        ]:
            if extra.is_file():
                targets.append(extra)

    for path in targets:
        assert path.is_file(), f"Expected file missing: {path}"
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em dash (U+2014) in {path}"
        assert "\u2013" not in txt, f"Found en dash (U+2013) in {path}"

    # CRLF-safe SHA-256 check across Pass 70 fixture manifests
    for rel_f, exp_sha in (
        ("fixtures_p63/tetris26.bin", "3626726ac4f77516c20f1fbc42d2a9f881da5d362663987e84d11da07d6e27c6"),
        ("fixtures_p63/Luminary099.bin", "1f5326e038de5b741b2f27b01ec949dbd688cf1906994e997402587c8628f40e"),
        ("fixtures_p65/tetris_pocketstation/built/tetris.bin", "f9d265066d0cebea152fb08d6d83ce8880d66d8d21a39903ade60a85cc18fb4e"),
    ):
        assert _sha256_matches_crlf_safe(PKG_DIR / rel_f, exp_sha), f"SHA-256 mismatch for {rel_f}"

    for dirname in (
        "fixtures_p64",
        "fixtures_p67_w2",
        "fixtures_p67_w3",
        "fixtures_p67_w4",
        "fixtures_p68_esoteric",
        "fixtures_p68_consoles",
        "fixtures_p68_pcgpu",
        "fixtures_p69_consoles",
        "fixtures_p69_avionics_gpu",
        "fixtures_p69_esoteric",
    ):
        fdir = PKG_DIR / dirname
        prov = fdir / "PROVENANCE.txt"
        assert prov.is_file(), f"Missing provenance manifest: {prov}"
        for line in prov.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^([0-9a-f]{64})\s+(\d+)\s+(.+)$", line.strip())
            if not m:
                continue
            expected_sha, _, rest = m.groups()
            rel = None
            for tok in rest.split():
                cand = fdir / tok
                if ("/" in tok or "." in tok) and cand.is_file():
                    rel = tok
                    break
            assert rel is not None, f"Could not resolve fixture path in {prov}: {line}"
            assert _sha256_matches_crlf_safe(fdir / rel, expected_sha), (
                f"CRLF-safe SHA-256 mismatch for {fdir / rel}"
            )

    notices_pkg = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert len(notices_pkg) > 10000

    if (DOCS_DIR / "app.js").is_file():
        for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
            assert mirror.is_file(), f"Missing THIRD_PARTY_NOTICES.md mirror: {mirror}"
            assert mirror.read_text(encoding="utf-8") == notices_pkg, (
                f"THIRD_PARTY_NOTICES.md out of sync with PKG_DIR: {mirror}"
            )

        from janus_aot.tests._frontend_js import read_all_frontend_js
        app_txt = read_all_frontend_js(DOCS_DIR)
        for key in ("ppc_mac_6100_g3_g4_g5", "m68k_classic_mac_aline_traps", "apple_pippin_ppc603_qd3d"):
            m = re.search(rf'^\s+"?{key}"?:\s*\{{.*?^\s+\}},', app_txt, re.M | re.S)
            assert m, f"Missing {key} in docs/app.js"
            assert "turbo" not in m.group(0).lower(), f"Forbidden 'turbo' label in docs/app.js entry {key}"

    if WASM_DIR.is_dir():
        for wf in ("ppc_mac_6100_g3_g4_g5.wasm", "m68k_classic_mac_aline_traps.wasm", "ppc32_apple_pippin_qd3d.wasm"):
            wpath = WASM_DIR / wf
            assert wpath.is_file(), f"Missing WASM binary: {wpath}"
            asc = b" ".join(re.findall(rb"[ -~]{4,}", wpath.read_bytes())).decode("ascii", errors="ignore")
            assert "turbo" not in asc.lower(), f"Forbidden 'turbo' ASCII string inside {wf}"


@pytest.mark.fast
@pytest.mark.skipif(not WASM_DIR.is_dir() or not shutil.which("node"), reason="docs/assets/wasm or node not present")
def test_pass70_docs_sync_and_explicit_provenance():
    """Verify node --check on docs/app.js, 100% SHA256SUMS.txt + WASM_MODULES SHA-256 sync,
    and explicit non-'implicit' provenance metadata on upgraded and retro/system entries."""
    node_bin = shutil.which("node")
    assert node_bin is not None
    chk = subprocess.run([node_bin, "--check", str(DOCS_DIR / "app.js")], capture_output=True, text=True)
    assert chk.returncode == 0, f"node --check docs/app.js failed:\n{chk.stderr}"

    sums_path = WASM_DIR / "SHA256SUMS.txt"
    assert sums_path.is_file(), f"Missing {sums_path}"
    sums_map = {}
    for ln in sums_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        h, fn = ln.split()
        sums_map[fn] = h
        disk_p = WASM_DIR / fn
        assert disk_p.is_file(), f"SHA256SUMS.txt references missing file: {fn}"
        assert hashlib.sha256(disk_p.read_bytes()).hexdigest() == h, f"SHA256SUMS.txt mismatch: {fn}"

    all_disk_wasms = {p.name for p in WASM_DIR.glob("*.wasm")}
    assert all_disk_wasms <= set(sums_map.keys()), (
        f"WASM files missing from SHA256SUMS.txt: {sorted(all_disk_wasms - set(sums_map.keys()))}"
    )

    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_js = read_all_frontend_js(DOCS_DIR)
    entries = re.findall(
        r'^\s*"?([\w-]+)"?:\s*\{\s*url:\s*"assets/wasm/([^"]+)"(.*?)(?=\n    "?[\w-]+"?:\s*\{\s*url:|\n  \};)',
        app_js,
        re.M | re.S,
    )
    assert len(entries) >= 85, f"Expected >= 85 WASM_MODULES entries, got {len(entries)}"

    seen_keys = {}
    for key, fname, blk in entries:
        seen_keys[key] = blk
        sm = re.search(r'sha256:\s*"([0-9a-f]{64})"', blk)
        assert sm, f"Missing sha256 for {key} in docs/app.js"
        disk_sha = hashlib.sha256((WASM_DIR / fname).read_bytes()).hexdigest()
        assert sm.group(1) == disk_sha, f"app.js SHA-256 mismatch for {key} ({fname})"
        assert sums_map.get(fname) == disk_sha, f"SHA256SUMS.txt mismatch for {fname}"
        pm = re.search(r'provenance:\s*"([^"]+)"', blk)
        if pm:
            assert pm.group(1) in ("upstream_source", "upstream_binary", "clean_room"), (
                f"Invalid provenance value for {key}: {pm.group(1)}"
            )

    missing_prov = []
    for key in sorted(EXPLICIT_PROVENANCE_KEYS):
        assert key in seen_keys, f"Expected key {key} missing from WASM_MODULES"
        pm = re.search(r'provenance:\s*"([^"]+)"', seen_keys[key])
        if not pm or pm.group(1) == "implicit":
            missing_prov.append(key)
    assert not missing_prov, f"Entries missing explicit non-'implicit' provenance in docs/app.js: {missing_prov}"


@pytest.mark.fast
@pytest.mark.skipif(not WASM_DIR.is_dir() or not shutil.which("node"), reason="docs/assets/wasm or node not present")
def test_pass70_universal_runtime_looping_domain_and_perf():
    """Run universal Node.js v24 checks across all 85 WASM_MODULES: 0 imports, --harden 5/5,
    fb_flags==1, 44100/735 audio, N/N mode divergence (including early-tick Atari 2600),
    2,400-frame continuous looping (including GBA + NeoGeo with skylance_gfx.bin.gz + Roland
    fermata window), 8088 CGA 6,000-frame multi-cycle warm restart + Space advance,
    3DO perspective & Mode 1/2 polish, Genesis Battle 4Tris interior well & Mode 1 HUD checks,
    and <= 16 ms/f perf on all 19 Pass 70 modules (< 12 ms/f median & max on Xbox Series X|S and Neural SR)."""
    node_bin = shutil.which("node")
    assert node_bin is not None

    js = r"""
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const zlib = require("zlib");
const assert = require("assert");
const { performance } = require("perf_hooks");

const wasmDir = process.argv[1];
const appJsPath = process.argv[2];
const pass70Rebuilt = new Set(JSON.parse(process.argv[3]));
const loop2400Specs = JSON.parse(process.argv[4]);

const appTxt = fs.readFileSync(appJsPath, "utf8").replace(/\r\n/g, "\n");
const mStart = appTxt.indexOf("const WASM_MODULES = {");
const mEnd = appTxt.indexOf("\n  };\n", mStart);
assert(mStart > 0 && mEnd > mStart, "Could not locate WASM_MODULES in docs/app.js");
const WASM_MODULES = vm.runInNewContext("(" + appTxt.slice(mStart + "const WASM_MODULES = ".length, mEnd + 4) + ")");

function fnvFb(memBufRef, ex, ptr, byteLen) {
  if (memBufRef.u8 === null || memBufRef.buf !== ex.memory.buffer) {
    memBufRef.buf = ex.memory.buffer;
    memBufRef.u8 = new Uint8Array(memBufRef.buf);
  }
  const u8 = memBufRef.u8;
  const end = ptr + byteLen;
  let h1 = 0x811c9dc5 >>> 0;
  let h2 = 0x9e3779b9 >>> 0;
  for (let i = ptr; i + 3 < end; i += 64) {
    h1 ^= u8[i] | (u8[i + 1] << 8) | (u8[i + 2] << 16) | (u8[i + 3] << 24);
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 = (h2 ^ (h1 + i)) >>> 0;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16)}:${h2.toString(16)}`;
}

function measurePerf(stepFn, warmup, sample) {
  for (let f = 0; f < warmup; f++) stepFn();
  const wall = [];
  const eff = [];
  for (let f = 0; f < sample; f++) {
    const c0 = process.cpuUsage();
    const t0 = performance.now();
    stepFn();
    const dt = performance.now() - t0;
    const dc = process.cpuUsage(c0);
    const cpu = (dc.user + dc.system) / 1000.0;
    wall.push(dt);
    eff.push(Math.min(dt, cpu));
  }
  wall.sort((a, b) => a - b);
  eff.sort((a, b) => a - b);
  return {
    medWallMs: wall[Math.floor(wall.length / 2)],
    medEffMs: eff[Math.floor(eff.length / 2)],
    maxEffMs: eff[eff.length - 1],
  };
}

(async () => {
  const failures = [];
  const check = (cond, msg) => {
    if (!cond) failures.push(msg);
  };
  const keys = Object.keys(WASM_MODULES);
  check(keys.length >= 85, `Expected >= 85 WASM_MODULES, got ${keys.length}`);
  const keepCache = new Set([
    "atari2600_tia_beam_racing.wasm",
    "arm32_gba_arkanoid.wasm",
    "m68k_neogeo_skylance.wasm",
    "arm32_3do_madam_cel_3d.wasm",
    "m68k_genesis_ym2612_vdp_stress.wasm",
    "x86_16_8088_cga_composite_pwm.wasm",
    ...loop2400Specs.map(([f]) => f),
  ]);
  const compiledCache = new Map();

  // 1. Universal compliance, perf, and mode divergence across all 85 modules
  for (const key of keys) {
    const spec = WASM_MODULES[key];
    const fname = spec.file;
    const buf = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(buf);
    if (keepCache.has(fname)) compiledCache.set(fname, mod);
    check(WebAssembly.Module.imports(mod).length === 0, `${fname} must have 0 host imports`);

    const { exports: hEx } = await WebAssembly.instantiate(mod, {});
    const hardenFn = typeof hEx.janus_wasm_inject_fault === "function"
      ? hEx.janus_wasm_inject_fault
      : hEx.janus_harden_probe;
    if (spec.mode === "six_console_3d" || typeof hardenFn === "function") {
      if (typeof hardenFn !== "function") {
        failures.push(`${fname} missing harden fault injection export`);
      } else {
        const got = [1, 2, 3, 4, 5].map((k) => hardenFn(k) | 0);
        const okNew = JSON.stringify(got) === JSON.stringify([-2147483647, -2147483646, -2147483645, -2147483644, -2147483643]);
        const okOld = JSON.stringify(got) === JSON.stringify([-11, -12, -13, -14, -15]);
        check(okNew || okOld, `${fname} --harden 5/5 failed: ${JSON.stringify(got)}`);
      }
    }

    if (spec.mode === "six_console_3d") {
      const { exports: ex } = await WebAssembly.instantiate(mod, {});
      check((ex.janus_wasm_init() | 0) === 1, `${fname} init failed`);

      const p = measurePerf(() => ex.janus_wasm_step_frame(0), 20, 24);
      if (fname !== "x64_farbrausch_ktg_v2.wasm") {
        const limit = pass70Rebuilt.has(fname) ? 16.0 : 25.0;
        check(
          p.medEffMs <= limit,
          `${fname} steady frame time ${p.medEffMs.toFixed(2)} ms/f exceeds ${limit} ms/f (wall=${p.medWallMs.toFixed(2)})`
        );
      }
      if (fname === "x64_xbox_one_series_xs_3d.wasm" || fname === "x64_avx2_f16c_neural_sr_mfg.wasm") {
        check(
          p.medEffMs < 12.0 && p.maxEffMs < 12.0,
          `${fname} perf target < 12.0 ms/f missed (med=${p.medEffMs.toFixed(2)}, max=${p.maxEffMs.toFixed(2)})`
        );
      }

      check((ex.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} had guest faults`);
      check((ex.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} had guest traps`);
      check((ex.janus_wasm_get_fb_flags() >>> 0) === 1, `${fname} must report fb_flags === 1`);
      check((ex.janus_wasm_get_audio_rate() >>> 0) === 44100, `${fname} audioRate !== 44100`);
      check((ex.janus_wasm_get_audio_frames() >>> 0) === 735, `${fname} audioFrames !== 735`);

      const nModes = spec.modelButtons ? spec.modelButtons.length : 1;
      const modeHashes = new Set();
      for (let m = 0; m < nModes; m++) {
        for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
        modeHashes.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
      }
      check(modeHashes.size === nModes, `${fname} modes did not diverge (${modeHashes.size}/${nModes})`);
    }
  }

  // 1b. Early-tick mode divergence check for Atari 2600 (fresh instance per mode at f=4 and f=60)
  {
    const aMod = compiledCache.get("atari2600_tia_beam_racing.wasm");
    const early = new Set();
    const steady = new Set();
    for (let m = 0; m < 3; m++) {
      const { exports: ex } = await WebAssembly.instantiate(aMod, {});
      check((ex.janus_wasm_init() | 0) === 1, "atari2600 init failed");
      for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
      early.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
      for (let f = 0; f < 56; f++) ex.janus_wasm_step_frame(m << 5);
      steady.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
    }
    check(early.size === 3, `atari2600 early-tick f=4 modes did not diverge (${early.size}/3)`);
    check(steady.size === 3, `atari2600 steady f=60 modes did not diverge (${steady.size}/3)`);
  }

  // 2. Continuous looping across Pass 70 + retro/console/esoteric six_console_3d demos
  for (const [fname, totalFrames, minUnique] of loop2400Specs) {
    const mod = compiledCache.get(fname);
    if (!mod) { failures.push(`Missing compiled module ${fname}`); continue; }
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, `${fname} init failed`);
    const w = ex.janus_wasm_get_fb_w() >>> 0;
    const h = ex.janus_wasm_get_fb_h() >>> 0;
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    const byteLen = w * h * 4;
    const memRef = { buf: null, u8: null };
    const buckets = [];
    let cur = new Set();
    const rolandFermata = new Set();
    for (let f = 0; f < totalFrames; f++) {
      ex.janus_wasm_step_frame(0);
      const sig = fnvFb(memRef, ex, ptr, byteLen);
      cur.add(sig);
      if (fname === "x86_roland_mt32_sc88_studio.wasm" && f >= 600 && f < 660) rolandFermata.add(sig);
      if ((f % 300) === 299) {
        buckets.push(cur.size);
        cur = new Set();
      }
    }
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faulted during ${totalFrames}f loop`);
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} trapped during ${totalFrames}f loop`);
    const expBuckets = Math.floor(totalFrames / 300);
    for (let i = 0; i < expBuckets; i++) {
      check(
        buckets[i] >= minUnique,
        `${fname} stalled in 300f bucket #${i} [${i * 300}..${(i + 1) * 300}): unique=${buckets[i]} < ${minUnique} (buckets=${JSON.stringify(buckets)})`
      );
    }
    if (fname === "x86_roland_mt32_sc88_studio.wasm") {
      check(rolandFermata.size >= 5, `Roland MT-32/SC-88 froze during [600..660) fermata (unique=${rolandFermata.size})`);
    }
  }

  // 2b. GBA Arkanoid 2,400-frame auto-gameplay looping + <= 16 ms/f
  {
    const mod = compiledCache.get("arm32_gba_arkanoid.wasm");
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_gba_init() | 0) === 1, "GBA init failed");
    const p = measurePerf(() => ex.janus_wasm_gba_step_frame(0), 15, 20);
    check(p.medEffMs <= 16.0, `GBA steady frame time too slow: ${p.medEffMs.toFixed(2)} ms/f`);
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    const memRef = { buf: null, u8: null };
    const buckets = [];
    let cur = new Set();
    let okAll = true;
    for (let f = 0; f < 2400; f++) {
      if ((ex.janus_wasm_gba_step_frame(0) | 0) !== 1) okAll = false;
      cur.add(fnvFb(memRef, ex, ptr, 240 * 160 * 4));
      if ((f % 300) === 299) { buckets.push(cur.size); cur = new Set(); }
    }
    check(okAll, "GBA step_frame returned != 1 during 2400f loop");
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, "GBA had guest faults");
    for (let i = 0; i < 8; i++) {
      check(buckets[i] >= 20, `GBA stalled in bucket #${i}: unique=${buckets[i]} < 20 (buckets=${JSON.stringify(buckets)})`);
    }
  }

  // 2c. Neo Geo Sky Lance with skylance_gfx.bin.gz: fast boot (< 1.5s) + 2,400-frame looping (>= 25/bucket)
  {
    const mod = compiledCache.get("m68k_neogeo_skylance.wasm");
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    const gfx = zlib.gunzipSync(fs.readFileSync(path.join(wasmDir, "skylance_gfx.bin.gz")));
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_gfx_ptr() >>> 0, gfx.length).set(gfx);
    const tBoot0 = performance.now();
    check((ex.janus_wasm_neogeo_start(gfx.length, 1) | 0) === 1, "NeoGeo start failed");
    const bootMs = performance.now() - tBoot0;
    check(bootMs < 1500.0, `NeoGeo boot stalled > 1500 ms (got ${bootMs.toFixed(1)} ms)`);
    const p = measurePerf(() => ex.janus_wasm_neogeo_step(), 15, 20);
    check(p.medEffMs <= 16.0, `NeoGeo steady frame time too slow: ${p.medEffMs.toFixed(2)} ms/f`);
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    const memRef = { buf: null, u8: null };
    const buckets = [];
    let cur = new Set();
    let okAll = true;
    for (let f = 0; f < 2400; f++) {
      if ((ex.janus_wasm_neogeo_step() | 0) !== 1) okAll = false;
      cur.add(fnvFb(memRef, ex, ptr, 320 * 224 * 4));
      if ((f % 300) === 299) { buckets.push(cur.size); cur = new Set(); }
    }
    check(okAll, "NeoGeo step returned != 1 during 2400f loop");
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, "NeoGeo had guest faults");
    for (let i = 0; i < 8; i++) {
      check(buckets[i] >= 25, `NeoGeo stalled in bucket #${i}: unique=${buckets[i]} < 25 (buckets=${JSON.stringify(buckets)})`);
    }
  }

  // 3. Domain Proof A: 3DO perspective + non-tearing sky + centered red car framing
  {
    const mod = compiledCache.get("arm32_3do_madam_cel_3d.wasm");
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, "3DO init failed");
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    let maxUpperRed = 0, maxSkyDark = 0, carCtr30 = 0, carLeft30 = 0;
    for (let f = 0; f <= 180; f++) {
      ex.janus_wasm_step_frame(0);
      const fb = new Uint8Array(ex.memory.buffer, ptr, 320 * 180 * 4);
      let skyDark = 0;
      for (let y = 19; y <= 24; y++) {
        for (let x = 8; x < 54; x++) {
          const o = (y * 320 + x) * 4;
          if (fb[o + 2] < 100 || fb[o] > fb[o + 2] + 25) skyDark++;
        }
        for (let x = 166; x < 212; x++) {
          const o = (y * 320 + x) * 4;
          if (fb[o + 2] < 100 || fb[o] > fb[o + 2] + 25) skyDark++;
        }
      }
      let carCtr = 0, carLeft = 0, upperRed = 0;
      for (let y = 70; y < 172; y++) {
        for (let x = 6; x < 214; x++) {
          const o = (y * 320 + x) * 4;
          if (fb[o] > 140 && fb[o] > fb[o + 1] + 50 && fb[o] > fb[o + 2] + 50) {
            if (y < 110) upperRed++;
            if (x >= 65 && x <= 165) carCtr++;
            else if (x < 55) carLeft++;
          }
        }
      }
      if (upperRed > maxUpperRed) maxUpperRed = upperRed;
      if (f <= 30 && skyDark > maxSkyDark) maxSkyDark = skyDark;
      if (f === 30) { carCtr30 = carCtr; carLeft30 = carLeft; }
    }
    check(maxUpperRed < 1200, `3DO upper-viewport polygon shard overflow across f=0..180: maxUpperRed=${maxUpperRed}`);
    check(maxSkyDark === 0, `3DO sky corner shard/tearing across f=0..30: maxSkyDark=${maxSkyDark}`);
    check(carCtr30 >= 40, `3DO red car missing from center viewport at f=30 (carCtr=${carCtr30})`);
    check(carCtr30 > carLeft30, `3DO red car clipped to left edge at f=30 (carCtr=${carCtr30} <= carLeft=${carLeft30})`);

    // Mode 1: general bright-wireframe pixel predicate (< 22% of 208x156 viewport = < 7100 px, >= 150 px)
    const { exports: ex1 } = await WebAssembly.instantiate(mod, {});
    check((ex1.janus_wasm_init() | 0) === 1, "3DO Mode 1 init failed");
    for (let f = 0; f < 30; f++) ex1.janus_wasm_step_frame(1 << 5);
    const fb1 = new Uint8Array(ex1.memory.buffer, ex1.janus_wasm_get_fb_ptr() >>> 0, 320 * 180 * 4);
    let wfBright = 0;
    for (let y = 18; y < 163; y++) {
      for (let x = 6; x < 214; x++) {
        const o = (y * 320 + x) * 4;
        const r = fb1[o], g = fb1[o + 1], b = fb1[o + 2];
        const maxc = Math.max(r, g, b);
        const minc = Math.min(r, g, b);
        if (maxc >= 120 && (maxc - minc >= 40 || maxc >= 180)) wfBright++;
      }
    }
    check(wfBright >= 150 && wfBright < 7100, `3DO Mode 1 wireframe out of [150..7100): wfBright=${wfBright}`);

    // Mode 2: smooth Z-depth (>= 40 distinct depth shades, < 1500 chunky yellow/white diagonal pixels)
    const { exports: ex2 } = await WebAssembly.instantiate(mod, {});
    check((ex2.janus_wasm_init() | 0) === 1, "3DO Mode 2 init failed");
    for (let f = 0; f < 30; f++) ex2.janus_wasm_step_frame(2 << 5);
    const fb2 = new Uint8Array(ex2.memory.buffer, ex2.janus_wasm_get_fb_ptr() >>> 0, 320 * 180 * 4);
    const depthShades = new Set();
    let diagYellow = 0;
    for (let y = 18; y < 163; y++) {
      for (let x = 6; x < 214; x++) {
        const o = (y * 320 + x) * 4;
        const r = fb2[o], g = fb2[o + 1], b = fb2[o + 2];
        depthShades.add((r << 16) | (g << 8) | b);
        if (r >= 200 && g >= 200 && b >= 140) diagYellow++;
      }
    }
    check(depthShades.size >= 40, `3DO Mode 2 depth shades too sparse: ${depthShades.size} < 40`);
    check(diagYellow < 1500, `3DO Mode 2 diagonal yellow block overflow: diagYellow=${diagYellow} >= 1500`);
  }

  // 4. Domain Proof B: Genesis Battle 4Tris active interior gameplay (f=1..1500), live HUD, clean Mode 1/2
  {
    const mod = compiledCache.get("m68k_genesis_ym2612_vdp_stress.wasm");
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, "Genesis init failed");
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    let pkts60 = 0, pkts120 = 0;
    const wellHashes = new Set();
    const hudHashes = new Set();
    const interiorWell = {};
    for (let f = 1; f <= 1500; f++) {
      ex.janus_wasm_step_frame(0);
      if (f === 60) pkts60 = ex.janus_wasm_get_gpu_packets() >>> 0;
      if (f === 120) pkts120 = ex.janus_wasm_get_gpu_packets() >>> 0;
      if (f === 40 || f === 120 || f === 300 || f === 600 || f === 900 || f === 1500) {
        const fb = new Uint8Array(ex.memory.buffer, ptr, 320 * 180 * 4);
        // Interior playfield well strictly excluding walls, floor, R1 wall (x=66..71), and NEXT box
        let interiorCyan = 0;
        for (let y = 36; y <= 138; y++) {
          for (let x = 20; x <= 62; x++) {
            const o = (y * 320 + x) * 4;
            if (fb[o] < 30 && fb[o + 1] > 200 && fb[o + 2] > 200) interiorCyan++;
          }
          if (y >= 50) {
            for (let x = 74; x <= 92; x++) {
              const o = (y * 320 + x) * 4;
              if (fb[o] < 30 && fb[o + 1] > 200 && fb[o + 2] > 200) interiorCyan++;
            }
          }
        }
        if (f === 120 || f === 300 || f === 600 || f === 900) {
          interiorWell[f] = interiorCyan;
          check(interiorCyan >= 100, `Genesis interior well empty at f=${f}: interiorCyan=${interiorCyan}`);
        }
        if (f === 40 || f === 300 || f === 900 || f === 1500) {
          let hW = 2166136261 >>> 0, hH = 2166136261 >>> 0;
          for (let y = 36; y <= 146; y++) {
            for (let x = 20; x <= 92; x++) {
              const o = (y * 320 + x) * 4;
              hW = Math.imul(hW ^ ((fb[o] << 16) | (fb[o + 1] << 8) | fb[o + 2]), 16777619) >>> 0;
            }
          }
          for (let y = 55; y <= 95; y++) {
            for (let x = 115; x <= 205; x++) {
              const o = (y * 320 + x) * 4;
              hH = Math.imul(hH ^ ((fb[o] << 16) | (fb[o + 1] << 8) | fb[o + 2]), 16777619) >>> 0;
            }
          }
          wellHashes.add(hW >>> 0);
          hudHashes.add(hH >>> 0);
        }
      }
    }
    check(pkts60 > 4000 && pkts120 > pkts60, `Genesis VDP packets stalled (${pkts60} -> ${pkts120})`);
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, "Genesis trapped in gameplay");
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, "Genesis faulted in gameplay");
    check(wellHashes.size >= 4, `Genesis playfield did not progress across f=40,300,900,1500 (unique=${wellHashes.size})`);
    check(hudHashes.size >= 3, `Genesis HUD SCORE/LINES/LVL did not progress across f=40,300,900,1500 (unique=${hudHashes.size})`);

    const fb0 = new Uint8Array(ex.memory.buffer, ptr, 320 * 180 * 4);
    const sig0 = fnvFb({ buf: null, u8: null }, ex, ptr, 320 * 180 * 4);
    const colors = new Set();
    let cyanPlayfieldPx = 0;
    for (let y = 18; y < 174; y += 2) {
      for (let x = 6; x < 214; x += 2) {
        const o = (y * 320 + x) * 4;
        colors.add((fb0[o] << 16) | (fb0[o + 1] << 8) | fb0[o + 2]);
        if (fb0[o] < 20 && fb0[o + 1] > 220 && fb0[o + 2] > 220) cyanPlayfieldPx++;
      }
    }
    check(colors.size >= 3, `Genesis playfield palette too sparse (${colors.size} colors)`);
    check(cyanPlayfieldPx >= 200, `Genesis Battle 4Tris cyan playfield missing (${cyanPlayfieldPx} px)`);

    // Mode 1 CRAM dots must stay clipped inside x < 216 AND outside HUD/text area (x < 210)
    for (let f = 0; f < 6; f++) ex.janus_wasm_step_frame(1 << 5);
    const fb1 = new Uint8Array(ex.memory.buffer, ptr, 320 * 180 * 4);
    const sig1 = fnvFb({ buf: null, u8: null }, ex, ptr, 320 * 180 * 4);
    let sidebarBleed = 0;
    let hudOverlapDots = 0;
    for (let y = 18; y < 174; y++) {
      for (let x = 6; x < 320; x++) {
        const o = (y * 320 + x) * 4;
        if (fb1[o] === 252 && fb1[o + 1] === 186 && fb1[o + 2] === 64) {
          if (x >= 216) sidebarBleed++;
          else if (x < 210) hudOverlapDots++;
        }
      }
    }
    check(sidebarBleed === 0, `Genesis Mode 1 CRAM dots bled into sidebar (${sidebarBleed})`);
    check(hudOverlapDots === 0, `Genesis Mode 1 CRAM dots overlapped HUD/text x < 210 (${hudOverlapDots})`);

    // Mode 2 Composite step must stay trap/fault free and distinct from Modes 0 and 1
    for (let f = 0; f < 6; f++) ex.janus_wasm_step_frame(2 << 5);
    const sig2 = fnvFb({ buf: null, u8: null }, ex, ptr, 320 * 180 * 4);
    check(sig2 !== sig0 && sig2 !== sig1, "Genesis Mode 2 did not diverge from Modes 0 and 1");
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, "Genesis trapped across Modes 0/1/2");
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, "Genesis faulted across Modes 0/1/2");
  }

  // 5. Domain Proof C: 8088 CGA >= 6,000-frame warm-restart loop (past frame 3,997) + Space manual advance
  {
    const mod = compiledCache.get("x86_16_8088_cga_composite_pwm.wasm");
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, "8088 CGA init failed");
    const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
    const memRef = { buf: null, u8: null };
    const buckets600 = [];
    let cur = new Set();
    let minVp = 1e9, minVpF = -1;
    for (let f = 0; f < 6000; f++) {
      ex.janus_wasm_step_frame(0);
      cur.add(fnvFb(memRef, ex, ptr, 320 * 180 * 4));
      if (f >= 3990) {
        const fb = new Uint8Array(ex.memory.buffer, ptr, 320 * 180 * 4);
        let nz = 0;
        for (let y = 18; y < 174; y++) {
          for (let x = 5; x < 223; x++) {
            const o = (y * 320 + x) * 4;
            if (fb[o] > 8 || fb[o + 1] > 8 || fb[o + 2] > 8) nz++;
          }
        }
        if (nz < minVp) { minVp = nz; minVpF = f; }
      }
      if ((f % 600) === 599) {
        buckets600.push(cur.size);
        cur = new Set();
      }
    }
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, "8088 CGA trapped during 6000f loop");
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, "8088 CGA faulted during 6000f loop");
    check(minVp >= 100, `8088 CGA black-screen freeze at f=${minVpF}: vpNonZero=${minVp} < 100`);
    for (let i = 0; i < 10; i++) {
      check(
        buckets600[i] >= 10,
        `8088 CGA stalled in 600f bucket #${i} [${i * 600}..${(i + 1) * 600}): unique=${buckets600[i]} < 10 (buckets600=${JSON.stringify(buckets600)})`
      );
    }

    // Space (input_mask = 16) manual advance past Part 5 must warm-restart cleanly to Part 1
    const { exports: exSpc } = await WebAssembly.instantiate(mod, {});
    check((exSpc.janus_wasm_init() | 0) === 1, "8088 CGA Space init failed");
    const ptrS = exSpc.janus_wasm_get_fb_ptr() >>> 0;
    for (let f = 0; f < 400; f++) {
      exSpc.janus_wasm_step_frame((f % 40) === 10 ? 16 : 0);
    }
    const fbS = new Uint8Array(exSpc.memory.buffer, ptrS, 320 * 180 * 4);
    let nzS = 0;
    for (let y = 18; y < 174; y++) {
      for (let x = 5; x < 223; x++) {
        const o = (y * 320 + x) * 4;
        if (fbS[o] > 8 || fbS[o + 1] > 8 || fbS[o + 2] > 8) nzS++;
      }
    }
    check((exSpc.janus_wasm_get_trap_count() >>> 0) === 0, "8088 CGA Space advance trapped past Part 5");
    check((exSpc.janus_wasm_get_fault_count() >>> 0) === 0, "8088 CGA Space advance faulted past Part 5");
    check(nzS >= 200, `8088 CGA Space advance left viewport blank: vpNonZero=${nzS}`);
  }

  if (failures.length > 0) {
    console.error("PASS70_FAILURES (" + failures.length + "):\n - " + failures.join("\n - "));
  }
  assert.strictEqual(failures.length, 0, `${failures.length} Pass 70 runtime failure(s)`);
  console.log("PASS70_UNIVERSAL_85_WASMS_VERIFIED_OK");
})();
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            js,
            str(WASM_DIR),
            str((DOCS_DIR / "js" / "wasm_catalog.js") if (DOCS_DIR / "js" / "wasm_catalog.js").is_file() else (DOCS_DIR / "app.js")),
            json.dumps(PASS70_REBUILT_WASMS),
            json.dumps(PASS70_LOOP_SIXCON),
        ],
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert proc.returncode == 0, f"Node Pass 70 verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "PASS70_UNIVERSAL_85_WASMS_VERIFIED_OK" in proc.stdout


@pytest.mark.fast
def test_pass70_mutation_sensitivity(tmp_path: Path):
    """Demonstrate mutation sensitivity on both Pass 70 builder C-source invariants (3DO wider-types
    & perspective correction, Genesis VDP status latch & DMA Fill & TH=0 Start), runtime defect
    checkers, and Windows CRLF normalization for .i432/.stim fixtures and docs/app.js."""
    p68_src = (PKG_DIR / "pass68_consoles_upgrades.py").read_text(encoding="utf-8")
    _validate_3do_builder_source(p68_src)

    # Reintroduce each 3DO defect in scratch copy and verify validator fails closed
    for mut_name, mut_src in [
        ("drop_wider_types", p68_src.replace("#define S3L_USE_WIDER_TYPES 1", "#define S3L_USE_WIDER_TYPES 0")),
        ("restore_persp_0", re.sub(r"#define\s+S3L_PERSPECTIVE_CORRECTION\s+[12]", "#define S3L_PERSPECTIVE_CORRECTION 0", p68_src)),
        ("drop_lookat", p68_src.replace("S3L_lookAt", "S3L_noopLookAt")),
        ("restore_focal_104", re.sub(r"g_focal\s*=\s*\d+", "g_focal = 104", p68_src)),
    ]:
        with pytest.raises(AssertionError):
            _validate_3do_builder_source(mut_src)
        assert mut_name

    p67_src = (PKG_DIR / "pass67_wave2_batch2.py").read_text(encoding="utf-8")
    _validate_genesis_builder_source(p67_src)

    # Reintroduce each Genesis defect in scratch copy and verify validator fails closed
    for mut_name, mut_src in [
        ("drop_status_latch", p67_src.replace("g_vdp_st_latched", "g_unlatched_st")),
        ("drop_dma_fill", re.sub(r"mode\s*==\s*2u", "mode == 99u", p67_src).replace("g_dma_fill_pend", "g_unused_pend")),
        ("drop_th0_start", p67_src.replace("Start", "UnusedBtn")),
        ("drop_vblank_sr_gate", re.sub(r"\(\(g_cpu\.sr\s*>>\s*8\)\s*&\s*7u\)\s*[<>]=?\s*6u", "1", p67_src)),
    ]:
        with pytest.raises(AssertionError):
            _validate_genesis_builder_source(mut_src)
        assert mut_name

    p67_w3_src = (PKG_DIR / "pass67_wave3_audio_and_dos.py").read_text(encoding="utf-8")
    _validate_8088_builder_source(p67_w3_src)

    # Reintroduce each 8088 warm-restart defect in scratch copy and verify validator fails closed
    for mut_name, mut_src in [
        ("drop_restarted_flag", p67_w3_src.replace("g_cga_restarted", "g_cga_unused")),
        ("drop_st_reset", p67_w3_src.replace("_st = 0u;", "/* no reset */")),
        ("drop_int20_handler", p67_w3_src.replace("vec == 0x20u", "vec == 0xFFu")),
        ("drop_int21_4c", p67_w3_src.replace("0x4Cu", "0xFEu")),
        ("drop_int21_00", p67_w3_src.replace("ah == 0x00u", "ah == 0xFDu")),
    ]:
        with pytest.raises(AssertionError):
            _validate_8088_builder_source(mut_src)
        assert mut_name

    # Runtime metric checker mutation sensitivity (healthy passes, injected defect fails)
    _check_3do_frame_metrics(sky_dark=0, car_center=2800, car_left=0, upper_red=884)
    for bad_3do in [(137, 2800, 0, 884), (0, 20, 40, 884), (0, 143, 347, 496), (0, 200, 0, 2406)]:
        with pytest.raises(AssertionError):
            _check_3do_frame_metrics(*bad_3do)

    _check_3do_r2_mode12_metrics(wireframe_px=2700, depth_shades=176, diag_yellow_px=0)
    for mut_name, bad_3do_r2 in [
        ("3do_mode1_spiderweb", (11374, 176, 0)),
        ("3do_mode1_empty", (0, 176, 0)),
        ("3do_mode2_yellow_blocks", (2700, 108, 8244)),
        ("3do_mode2_flat_depth", (2700, 8, 0)),
    ]:
        with pytest.raises(AssertionError):
            _check_3do_r2_mode12_metrics(*bad_3do_r2)
        assert mut_name

    _check_genesis_metrics(pkts60=2041318, pkts120=3176350, distinct_colors=3, cyan_playfield_px=1200, sidebar_cram_dots=0, traps=0)
    for bad_gen in [(3160, 3160, 3, 0, 0, 0), (5200, 5200, 3, 1200, 0, 0), (5200, 8400, 2, 1200, 0, 0), (5200, 8400, 3, 0, 0, 0), (5200, 8400, 3, 1200, 12, 0), (5200, 8400, 3, 1200, 0, 1)]:
        with pytest.raises(AssertionError):
            _check_genesis_metrics(*bad_gen)

    _check_genesis_r2_metrics({120: 605, 300: 293, 600: 733, 900: 1307}, distinct_well_hashes=4, distinct_hud_hashes=4, hud_overlap_cram_dots=0)
    for mut_name, bad_gen_r2 in [
        ("genesis_empty_well_300_900", ({120: 0, 300: 0, 600: 0, 900: 0}, 4, 1, 484)),
        ("genesis_static_well", ({120: 605, 300: 293, 600: 733, 900: 1307}, 1, 4, 0)),
        ("genesis_static_hud", ({120: 605, 300: 293, 600: 733, 900: 1307}, 4, 1, 0)),
        ("genesis_hud_cram_overlap", ({120: 605, 300: 293, 600: 733, 900: 1307}, 4, 4, 484)),
    ]:
        with pytest.raises(AssertionError):
            _check_genesis_r2_metrics(*bad_gen_r2)
        assert mut_name

    _check_8088_r2_metrics(
        traps=0,
        faults=0,
        min_vp_non_zero=170,
        buckets600=[571, 600, 599, 600, 600, 587, 323, 584, 600, 599],
        spc_traps=0,
        spc_faults=0,
        spc_vp_non_zero=2822,
    )
    for mut_name, bad_8088_r2 in [
        ("8088_cga_3997_trap", (1, 0, 0, [571, 600, 599, 600, 600, 587, 127, 1, 1, 1], 1, 0, 0)),
        ("8088_cga_tail_stall", (0, 0, 170, [571, 600, 599, 600, 600, 587, 127, 1, 1, 1], 0, 0, 2822)),
        ("8088_cga_black_freeze", (0, 0, 0, [571, 600, 599, 600, 600, 587, 323, 584, 600, 599], 0, 0, 2822)),
        ("8088_cga_space_trap", (0, 0, 170, [571, 600, 599, 600, 600, 587, 323, 584, 600, 599], 1, 0, 0)),
    ]:
        with pytest.raises(AssertionError):
            _check_8088_r2_metrics(*bad_8088_r2)
        assert mut_name

    _check_loop_buckets("healthy", [60] * 8, 25)
    with pytest.raises(AssertionError):
        _check_loop_buckets("msx2_highscore_stall", [207, 289, 150, 11, 10, 10, 10, 10], 25)
    with pytest.raises(AssertionError):
        _check_loop_buckets("gba_title_freeze", [1] * 8, 20)

    # Windows CRLF simulation: .i432 & .stim fixtures must pass _sha256_matches_crlf_safe under CRLF
    for rel_text in (
        "fixtures_p67_w4/iapx432/pi.i432",
        "fixtures_p68_esoteric/qec/surface_code_rotated_memory_x_5_0.005.stim",
    ):
        src_p = PKG_DIR / rel_text
        lf_bytes = src_p.read_bytes().replace(b"\r\n", b"\n")
        lf_sha = hashlib.sha256(lf_bytes).hexdigest()
        crlf_copy = tmp_path / src_p.name
        crlf_copy.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))
        assert _sha256_matches_crlf_safe(crlf_copy, lf_sha), f"CRLF check failed for {src_p.name}"

    if (DOCS_DIR / "app.js").is_file() and shutil.which("node"):
        crlf_app = tmp_path / "app_crlf.js"
        _cat_src = (DOCS_DIR / "js" / "wasm_catalog.js") if (DOCS_DIR / "js" / "wasm_catalog.js").is_file() else (DOCS_DIR / "app.js")
        crlf_app.write_bytes(_cat_src.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        probe_js = (
            'const fs=require("fs"),vm=require("vm"),assert=require("assert");'
            'const t=fs.readFileSync(process.argv[1],"utf8").replace(/\\r\\n/g,"\\n");'
            'const s=t.indexOf("const WASM_MODULES = {");'
            'const e=t.indexOf("\\n  };\\n",s);'
            'assert(s>0 && e>s);'
            'const obj=vm.runInNewContext("("+t.slice(s+"const WASM_MODULES = ".length,e+4)+")");'
            'assert(Object.keys(obj).length>=85);'
        )
        chk = subprocess.run([shutil.which("node"), "-e", probe_js, str(crlf_app)], capture_output=True, text=True, timeout=15)
        assert chk.returncode == 0, f"CRLF app.js parse failed: {chk.stderr}"
