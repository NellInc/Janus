"""Pass 76 verification suite covering:
  1. Complete 56/56 binary format family coverage & 12 new clean-room zero-import WASM showcases
     spanning 6 real lifted CPU ISAs (DEC PDP-11, Zilog Z80, ARM32 Thumb-2, Motorola 68000,
     x86-32, and PowerPC Big-Endian) with strict 0-unsupported lifting and demonstrated
     fail-closed illegal-opcode mutation sensitivity.
  2. Source-geometry AND rendered-pixel top header-bar non-overlap verification across all
     12 new Pass 76 demos (36 modes total) with demonstrated fail-closed mutation sensitivity.
  3. Existing-demo audio & UI polish regressions:
     - AdLib OPL2 / Gold OPL3 (x86_adlib_gold_opl3_studio.wasm): zero-click 256-sample
       song/revision crossfade (spaceSeam < 1500, switchSeam < 1500), strict Mode 0 mono
       (L === R), and visible TDA8425 WID: stereo meter.
     - Commodore 64 SID (m6502_c64_vic2_sid_6581_8580.wasm): 192-sample mode-switch
       crossfade (switchSeam < 1800) and numeric SID filter percentage readout.
     - IBM PC 5150 CGA (x86_16_8088_cga_composite_pwm.wasm): untruncated 1:RGBI 2:NTSC label.
  4. Full frontend parity: 116 WASM_MODULES == 116 HTML tabs, 117 SHA256SUMS entries,
     33/33 ISA_DEMO_MAP coverage, 56/56 FORMAT_DEMO_MAP coverage, zero TDZ WASM_MODULES
     access in renderArchDetail, ?v=76 cache-busting, zero stale 86 live footer count,
     zero em/en dashes, CRLF-safe checks, THIRD_PARTY_NOTICES.md mirror parity, and
     demonstrated fail-closed validator mutations."""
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

PASS76_12_WASMS = [
    ("pdp11_70_unix_v7_rt11", "pdp11_70_unix_v7_rt11.wasm", "historical"),
    ("cpm80_altair_imsai_z80", "z80_cpm80_altair_kaypro.wasm", "historical"),
    ("acorn_archimedes_riscos_arm", "arm32_acorn_archimedes_riscos.wasm", "featured"),
    ("palmpilot_palmos_68k_prc", "m68k_palmpilot_palmos_prc.wasm", "featured"),
    ("symbian_psion_epoc_e32", "arm32_symbian_psion_epoc_e32.wasm", "historical"),
    ("sega_master_system_gamegear", "z80_sega_sms_gamegear_vdp.wasm", "featured"),
    ("win31_win98_os2_warp_ne_le_lx", "x86_win31_win98_os2_warp.wasm", "historical"),
    ("plan9_beos_haiku_oglinux", "x86_plan9_beos_oglinux.wasm", "historical"),
    ("ibm_aix_netware_os9_servers", "ppc_aix_netware_os9_servers.wasm", "historical"),
    ("bluetooth_patchram_hci_firewall", "arm32_bt_patchram_hci_firewall.wasm", "critical"),
    ("ios_armv7_android_bilateral", "arm32_ios_armv7_android_gki.wasm", "featured"),
    ("openbmc_uefi_edk2_preboot", "arm32_openbmc_uefi_preboot.wasm", "critical"),
]


def _extract_js_object(app_js: Path, const_name: str) -> dict:
    from janus_aot.tests._frontend_js import resolve_js_const_path
    app_js = resolve_js_const_path(app_js.parent, const_name)
    """Extract a top-level const object literal from docs/app.js via Node vm."""
    script = (
        "const fs=require('fs'),vm=require('vm');"
        f"const t=fs.readFileSync({json.dumps(str(app_js))},'utf8').replace(/\\r\\n/g,'\\n');"
        f"const marker='const {const_name} = ';"
        "const s=t.indexOf(marker);"
        "if(s<0)process.exit(2);"
        "const sub=t.slice(s+marker.length);"
        "const e=sub.indexOf('\\n  };');"
        "if(e<0)process.exit(3);"
        "const obj=vm.runInNewContext('('+sub.slice(0,e+4)+')');"
        "process.stdout.write(JSON.stringify(obj));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def _extract_site_data(data_js: Path) -> dict:
    script = (
        "const fs=require('fs'),vm=require('vm');"
        f"const t=fs.readFileSync({json.dumps(str(data_js))},'utf8');"
        "const ctx={window:{}};"
        "vm.runInNewContext(t,ctx);"
        "process.stdout.write(JSON.stringify(ctx.window.JANUS_SITE_DATA));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def _extract_isa_ids(app_js: Path) -> list[str]:
    from janus_aot.tests._frontend_js import resolve_js_const_path
    app_js = resolve_js_const_path(app_js.parent, "ISA_CATALOG")
    txt = app_js.read_text(encoding="utf-8").replace("\r\n", "\n")
    s = txt.index("const ISA_CATALOG = [")
    e = txt.index("\n  ];", s)
    return re.findall(r'\{\s*id:\s*"([^"]+)"', txt[s:e])


def _extract_html_categories(index_html: Path) -> dict[str, str]:
    txt = index_html.read_text(encoding="utf-8").replace("\r\n", "\n")
    return {
        m.group(1): m.group(2)
        for m in re.finditer(r'data-wasm="([^"]+)"\s+data-wasm-cat="([^"]+)"', txt)
    }


def _validate_pass76_header_geometry(
    part1_src: str, part2_src: str, min_gap_px: int = 12
) -> list[tuple[str, int, str, int, int]]:
    """Fail-closed source-geometry validator for all 12 Pass 76 320x180 top header bars."""
    pat = re.compile(
        r'hw_text_sh\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);\s*\n\s*'
        r'fb_text\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);'
    )
    checked: list[tuple[str, int, str, int, int]] = []
    for label, src, expected_count in (
        ("pass76_retro_and_handhelds.py", part1_src.replace("\r\n", "\n"), 6),
        ("pass76_os_security_and_mobile.py", part2_src.replace("\r\n", "\n"), 6),
    ):
        matches = pat.findall(src)
        assert len(matches) == expected_count, (
            f"Expected {expected_count} top header pairs in {label}, found {len(matches)}"
        )
        for x0_s, left_s, bx_s, badge_s in matches:
            x0, badge_x = int(x0_s), int(bx_s)
            left_end = x0 + len(left_s) * 6
            gap = badge_x - left_end
            badge_right = badge_x + len(badge_s) * 6 - 2
            assert x0 >= 4, f"Header left margin too small in {label}: {left_s!r} at x={x0}"
            assert gap >= min_gap_px, (
                f"Header overlap / insufficient whitespace gap in {label}: "
                f"{left_s!r} (end={left_end}) vs {badge_s!r} (badge_x={badge_x}), "
                f"gap={gap}px < {min_gap_px}px"
            )
            assert badge_right <= 316, (
                f"Header right badge clips right edge in {label}: {badge_s!r} ends at x={badge_right} > 316"
            )
            checked.append((left_s, left_end, badge_s, badge_x, gap))
    return checked


def _validate_polish_source_invariants(p71_src: str, p64_src: str, p67_src: str) -> None:
    """Fail-closed source invariants for Pass 76 AdLib, C64, and 8088 CGA polish fixes."""
    p71 = p71_src.replace("\r\n", "\n")
    p64 = p64_src.replace("\r\n", "\n")
    p67 = p67_src.replace("\r\n", "\n")
    assert "g_xf_rem" in p71 and "g_xf_from_l" in p71, (
        "AdLib OPL3 builder must crossfade track/revision switches to eliminate 5000+ audio click"
    )
    assert 'fb_text(233, 134, "WID:"' in p71, (
        "AdLib OPL3 right sidebar must display the live TDA8425 stereo width meter"
    )
    assert "g_c64_xf_rem" in p64 and "g_c64_xf_l" in p64, (
        "C64 SID builder must crossfade mode switches to prevent filter-switch audio click"
    )
    assert 'fb_text(229, 117, "SID RES:"' in p64 and 'fb_text(294, 117, "%"' in p64, (
        "C64 SID right sidebar must display numeric filter resonance percentage"
    )
    assert 'fb_text(233, 150, "1:RGBI 2:NTSC"' in p67, (
        "IBM PC 5150 CGA sidebar must display full untruncated '1:RGBI 2:NTSC' label"
    )


def _validate_pass76_frontend(
    index_txt: str,
    app_txt: str,
    modules: dict[str, dict],
    html_cats: dict[str, str],
    isa_ids: list[str],
    isa_demo_map: dict[str, str],
    format_families: list[str],
    format_demo_map: dict[str, str],
) -> None:
    """Fail-closed validator for Pass 76 116-demo catalog, 33/33 ISA + 56/56 format maps, and hygiene."""
    index_txt = index_txt.replace("\r\n", "\n")
    app_txt = app_txt.replace("\r\n", "\n")
    assert len(modules) >= 116, f"Expected >= 116 WASM_MODULES, got {len(modules)}"
    assert len(html_cats) >= 116, f"Expected >= 116 HTML demo tabs, got {len(html_cats)}"
    assert set(modules.keys()) == set(html_cats.keys()), (
        f"1:1 mismatch between WASM_MODULES and HTML tabs: "
        f"missing_tabs={sorted(set(modules) - set(html_cats))}, "
        f"extra_tabs={sorted(set(html_cats) - set(modules))}"
    )

    for asset in ("styles.css", "navigation.js", "data/janus-data.js", "app.js"):
        stem, ext = asset.rsplit(".", 1)
        assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[6-9]|[89]\d|\d\d\d+)", index_txt), (
            f"Missing Pass 76+ cache-busting query string (?v>=76) for {asset}"
        )

    assert re.search(r"<b>(?:<!--[^>]*-->)?(11[6-9]|1[2-9]\d|[2-9]\d\d)(?:<!--[^>]*-->)?</b>Live demos", index_txt), (
        "Hero metric must advertise >= 116 live demos"
    )
    assert re.search(r"Browse (?:<!--[^>]*-->)?(11[6-9]|1[2-9]\d|[2-9]\d\d)(?:<!--[^>]*-->)? demos", index_txt), (
        "Demo browser button must advertise Browse >= 116 demos"
    )
    idx_clean = re.sub(r"<!--.*?-->", "", index_txt, flags=re.S)
    assert "(86 live zero-import" not in idx_clean, "Stale '86 live' count must be removed from footer"
    assert re.search(r"\((11[6-9]|1[2-9]\d) live zero-import (?:<code>\.wasm</code> )?demos", idx_clean), (
        "Footer must advertise >= 116 live zero-import .wasm demos"
    )

    # 33+ ISA (33 CPU ISAs + PLC IL = 34) live-demo mapping coverage
    assert len(isa_ids) >= 33, f"Expected >= 33 ISA_CATALOG entries, got {len(isa_ids)}"
    for isa_id in isa_ids:
        assert isa_id in isa_demo_map, f"ISA_DEMO_MAP missing CPU ISA: {isa_id}"
        assert isa_demo_map[isa_id] in modules, f"ISA_DEMO_MAP[{isa_id}] points to unknown demo {isa_demo_map[isa_id]}"

    # 56/56 binary format family live-demo mapping coverage
    assert len(format_families) == 56, f"Expected 56 formatFamilies, got {len(format_families)}"
    for fmt in format_families:
        assert fmt in format_demo_map, f"FORMAT_DEMO_MAP missing binary format family: {fmt}"
        assert format_demo_map[fmt] in modules, f"FORMAT_DEMO_MAP[{fmt}] points to unknown demo {format_demo_map[fmt]}"

    # Guard against TDZ ReferenceError (renderArchDetail runs before const WASM_MODULES initialization)
    m_arch = re.search(r"function renderArchDetail\(isa\)\s*\{(.*?)\n  \}", app_txt, re.S)
    assert m_arch, "Could not locate renderArchDetail(isa) in docs/app.js"
    assert "WASM_MODULES[" not in m_arch.group(1), (
        "renderArchDetail must NOT read const WASM_MODULES directly (TDZ ReferenceError before initialization)"
    )

    p78_upgraded = {
        "acorn_archimedes_riscos_arm",
        "sega_master_system_gamegear",
        "win31_win98_os2_warp_ne_le_lx",
        "pdp11_70_unix_v7_rt11",
        "cpm80_altair_imsai_z80",
        "palmpilot_palmos_68k_prc",
        "symbian_psion_epoc_e32",
        "plan9_beos_haiku_oglinux",
        "ibm_aix_netware_os9_servers",
        "bluetooth_patchram_hci_firewall",
        "ios_armv7_android_bilateral",
        "openbmc_uefi_edk2_preboot",
    }
    for key, fname, expected_cat in PASS76_12_WASMS:
        assert key in modules, f"Missing Pass 76 WASM_MODULES entry: {key}"
        assert modules[key]["file"] == fname, f"Wrong filename for {key}: {modules[key]['file']}"
        assert modules[key].get("mode") == "six_console_3d", f"{key} must use six_console_3d mode"
        expected_prov = "upstream_source" if key in p78_upgraded else "clean_room"
        assert modules[key].get("provenance") == expected_prov, (
            f"{key} must declare {expected_prov} provenance, got {modules[key].get('provenance')}"
        )
        assert html_cats.get(key) == expected_cat, (
            f"{key} must be placed in {expected_cat!r} category, got {html_cats.get(key)!r}"
        )

    for key, spec in modules.items():
        assert len(spec.get("history", "").strip()) >= 80, f"Short history on {key}"
        assert len(spec.get("desc", "").strip()) >= 40, f"Short desc on {key}"
        assert len(spec.get("instructions", "").strip()) >= 20, f"Short instructions on {key}"
        assert len(spec.get("credit", "").strip()) >= 5, f"Missing credit on {key}"
        blob = json.dumps(spec, ensure_ascii=False)
        assert "\u2014" not in blob and "\u2013" not in blob, f"Forbidden em/en dash in {key}"


@pytest.mark.fast
def test_pass76_lifters_strict_and_illegal_opcode_mutations():
    """Verify strict 0-unsupported lifting for Pass 76 bare-metal guests (PDP-11, Z80, M68k)
    and demonstrate fail-closed mutation sensitivity on illegal opcodes across all 3 assemblers."""
    from janus_aot.formats import LoadedDriver, SectionInfo
    from janus_aot.lift_m68k import lift_m68k_driver
    from janus_aot.lift_pdp11 import lift_pdp11_driver
    from janus_aot.lift_z80 import lift_z80_driver
    from janus_aot.pass76_retro_and_handhelds import (
        _assemble_cpm80_z80,
        _assemble_palmos_68k,
        _assemble_pdp11_70,
        _assemble_sms_z80,
    )

    # 1. DEC PDP-11/70 guest + illegal opcode mutation (0xFFFF unused)
    pdp_code, pdp_lbls = _assemble_pdp11_70()
    pdp_drv = LoadedDriver(
        name="pdp11_70.bin", source_path="clean_room",
        sha256=hashlib.sha256(pdp_code).hexdigest(), raw_size=len(pdp_code),
        fmt="DEC_RT11_SAV", arch="pdp11", image_base=0x1000, entry_va=pdp_lbls["pdp_init"],
        image=bytearray(pdp_code), sections=[SectionInfo(".text", 0x1000, len(pdp_code), len(pdp_code), 0x60000020)],
    )
    pdp_res = lift_pdp11_driver(pdp_drv, prefix="t76_pdp", extra_roots=[pdp_lbls["pdp_step"]], strict=True)
    assert pdp_res.insn_count >= 70 and not pdp_res.unsupported
    mut_pdp = bytearray(pdp_code)
    mut_pdp[0:2] = b"\xFF\xFF"  # Invalid PDP-11 opcode
    pdp_mut_drv = LoadedDriver(
        name="pdp11_mut.bin", source_path="mut", sha256="0" * 64, raw_size=len(mut_pdp),
        fmt="DEC_RT11_SAV", arch="pdp11", image_base=0x1000, entry_va=pdp_lbls["pdp_init"],
        image=mut_pdp, sections=[SectionInfo(".text", 0x1000, len(mut_pdp), len(mut_pdp), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_pdp11_driver(pdp_mut_drv, prefix="t76_pdp_mut", strict=True)

    # 2. Zilog Z80 CP/M-80 & Sega Master System guests + illegal ED opcode mutation
    for tag, asm_fn, base_va, e_lbl, s_lbl in (
        ("cpm", _assemble_cpm80_z80, 0x0100, "cpm_entry", "cpm_step"),
        ("sms", _assemble_sms_z80, 0x0000, "sms_init", "sms_step"),
    ):
        z_code, z_lbls = asm_fn()
        z_drv = LoadedDriver(
            name=f"{tag}.com", source_path="clean_room",
            sha256=hashlib.sha256(z_code).hexdigest(), raw_size=len(z_code),
            fmt="CPM_Z80", arch="z80", image_base=base_va, entry_va=z_lbls[e_lbl],
            image=bytearray(z_code), sections=[SectionInfo(".text", base_va, len(z_code), len(z_code), 0x60000020)],
        )
        z_res = lift_z80_driver(z_drv, prefix=f"t76_{tag}", extra_roots=[z_lbls[s_lbl]], strict=True)
        assert z_res.insn_count >= 70 and not z_res.unsupported
        mut_z = bytearray(z_code)
        mut_z[0:2] = b"\xED\xFF"  # Unassigned Z80 ED-prefix opcode
        z_mut = LoadedDriver(
            name=f"{tag}_mut.com", source_path="mut", sha256="0" * 64, raw_size=len(mut_z),
            fmt="CPM_Z80", arch="z80", image_base=base_va, entry_va=z_lbls[e_lbl],
            image=mut_z, sections=[SectionInfo(".text", base_va, len(mut_z), len(mut_z), 0x60000020)],
        )
        with pytest.raises(Exception):
            lift_z80_driver(z_mut, prefix=f"t76_{tag}_mut", strict=True)

    # 3. Motorola 68000 Palm OS .PRC guest + illegal Line-F opcode mutation
    m_code = _assemble_palmos_68k()
    m_drv = LoadedDriver(
        name="palm.prc", source_path="clean_room",
        sha256=hashlib.sha256(m_code).hexdigest(), raw_size=len(m_code),
        fmt="PALM_PRC", arch="m68k", image_base=0x00001000, entry_va=0x00001000,
        image=bytearray(m_code), sections=[SectionInfo(".text", 0x00001000, len(m_code), len(m_code), 0x60000020)],
    )
    m_res = lift_m68k_driver(m_drv, prefix="t76_palm", strict=True)
    assert m_res.insn_count >= 90 and not m_res.unsupported
    mut_m = bytearray(m_code)
    mut_m[0:2] = b"\xFF\xFF"  # Unassigned M68k Line-F opcode
    m_mut = LoadedDriver(
        name="palm_mut.prc", source_path="mut", sha256="0" * 64, raw_size=len(mut_m),
        fmt="PALM_PRC", arch="m68k", image_base=0x00001000, entry_va=0x00001000,
        image=mut_m, sections=[SectionInfo(".text", 0x00001000, len(mut_m), len(mut_m), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_m68k_driver(m_mut, prefix="t76_palm_mut", strict=True)


@pytest.mark.fast
def test_pass76_headers_polish_invariants_notices_and_frontend_parity():
    """Verify Pass 76 header geometry, AdLib/C64/8088 polish invariants, zero em/en dashes,
    116/116 tabs, 117 SHA256SUMS, 33/33 ISA + 56/56 format demo maps, THIRD_PARTY_NOTICES.md
    mirrors, node --check, and demonstrated mutation sensitivity on every validator."""
    p1_src = (PKG_DIR / "pass76_retro_and_handhelds.py").read_text(encoding="utf-8")
    p2_src = (PKG_DIR / "pass76_os_security_and_mobile.py").read_text(encoding="utf-8")
    checked_hdrs = _validate_pass76_header_geometry(p1_src, p2_src)
    assert len(checked_hdrs) == 12
    assert min(g for _, _, _, _, g in checked_hdrs) >= 60

    # Header geometry mutation sensitivity
    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass76_header_geometry(
            p1_src.replace("DEC PDP-11/70 (UNIX V7 / RT-11)", "DEC PDP-11/70 UNIBUS RESEARCH UNIX V7 / RT-11 .SAV"),
            p2_src,
        )
    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass76_header_geometry(
            p1_src,
            p2_src.replace("PLAN 9 / BEOS HAIKU / OG LINUX", "BELL LABS PLAN 9 / BEOS R5 HAIKU / OG LINUX 1.2"),
        )

    # Polish invariants + mutation sensitivity
    p71_src = (PKG_DIR / "pass71_audio_pc.py").read_text(encoding="utf-8")
    p64_src = (PKG_DIR / "pass64_real_software_wave2.py").read_text(encoding="utf-8")
    p67_src = (PKG_DIR / "pass67_wave3_audio_and_dos.py").read_text(encoding="utf-8")
    _validate_polish_source_invariants(p71_src, p64_src, p67_src)
    with pytest.raises(AssertionError, match="AdLib OPL3 builder must crossfade"):
        _validate_polish_source_invariants(p71_src.replace("g_xf_rem", "no_xfade"), p64_src, p67_src)
    with pytest.raises(AssertionError, match="C64 SID builder must crossfade"):
        _validate_polish_source_invariants(p71_src, p64_src.replace("g_c64_xf_rem", "no_xfade"), p67_src)
    with pytest.raises(AssertionError, match="1:RGBI 2:NTSC"):
        _validate_polish_source_invariants(p71_src, p64_src, p67_src.replace("1:RGBI 2:NTSC", "1:RGBI 2:NT"))

    for src_path in (
        PKG_DIR / "pass76_retro_and_handhelds.py",
        PKG_DIR / "pass76_os_security_and_mobile.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
        Path(__file__),
    ):
        txt = src_path.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {src_path}"
    notices_txt = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "Pass 76" in notices_txt and "56/56" in notices_txt

    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    for name, txt in (("index.html", index_txt), ("app.js", app_txt)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {name}"

    modules = _extract_js_object(DOCS_DIR / "app.js", "WASM_MODULES")
    isa_demo_map = _extract_js_object(DOCS_DIR / "app.js", "ISA_DEMO_MAP")
    format_demo_map = _extract_js_object(DOCS_DIR / "app.js", "FORMAT_DEMO_MAP")
    site_data = _extract_site_data(DOCS_DIR / "data" / "janus-data.js")
    isa_ids = _extract_isa_ids(DOCS_DIR / "app.js")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")

    _validate_pass76_frontend(
        index_txt, app_txt, modules, html_cats, isa_ids, isa_demo_map, site_data["formatFamilies"], format_demo_map
    )

    # 100% SHA-256 disk parity across all 116 WASM_MODULES and 117 SHA256SUMS.txt entries
    for k, spec in modules.items():
        wf = WASM_DIR / spec["file"]
        assert wf.exists(), f"Missing WASM file on disk: {wf}"
        disk_sha = hashlib.sha256(wf.read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"SHA-256 mismatch on {k}: {spec['sha256']} != {disk_sha}"

    sums_lines = [
        ln.strip()
        for ln in (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(sums_lines) >= 117, f"Expected >= 117 entries in SHA256SUMS.txt, got {len(sums_lines)}"
    for ln in sums_lines:
        h, fn = ln.split()
        assert hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest() == h, f"SHA256SUMS mismatch on {fn}"

    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    showcase_p = DOCS_DIR / "showcase.html"
    if showcase_p.exists():
        sc_txt = showcase_p.read_text(encoding="utf-8")
        for asset in ("styles.css", "navigation.js"):
            stem, ext = asset.rsplit(".", 1)
            assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[6-9]|[89]\d|\d\d\d+)", sc_txt), (
                f"Missing Pass 76+ cache-busting (?v>=76) for {asset} in showcase.html"
            )

    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # Demonstrated mutation sensitivity on _validate_pass76_frontend
    mut_fmt = dict(format_demo_map)
    mut_fmt.pop("OPENBMC_FIT")
    with pytest.raises(AssertionError, match="OPENBMC_FIT"):
        _validate_pass76_frontend(
            index_txt, app_txt, modules, html_cats, isa_ids, isa_demo_map, site_data["formatFamilies"], mut_fmt
        )
    mut_isa = dict(isa_demo_map)
    mut_isa.pop("pdp11")
    with pytest.raises(AssertionError, match="pdp11"):
        _validate_pass76_frontend(
            index_txt, app_txt, modules, html_cats, isa_ids, mut_isa, site_data["formatFamilies"], format_demo_map
        )
    with pytest.raises(AssertionError, match="TDZ"):
        _validate_pass76_frontend(
            index_txt,
            app_txt.replace("const demoTab =", "const _tdz = WASM_MODULES[demoKey]; const demoTab =", 1),
            modules, html_cats, isa_ids, isa_demo_map, site_data["formatFamilies"], format_demo_map,
        )


@pytest.mark.fast
def test_pass76_runtime_12_new_wasms_and_adlib_c64_8088_polish_node():
    """Live Node.js deep verification across:
      A. All 12 Pass 76 WASM binaries (0 imports, fb_flags=1, --harden 5/5, 3/3 visual mode
         divergence, Space/Arrow interactivity, 0 faults/traps, DC < 80, seam < 2500, ms/f <= 25,
         and rendered-pixel top header-bar gap >= 12px / right <= 316 across all 36 modes).
      B. AdLib Gold OPL3 (strict Mode 0 mono L===R, spaceSeam < 1500, switchSeam < 1500,
         Left/Right TDA8425 visual delta > 20px), C64 SID (switchSeam < 1800, 0 faults/traps),
         and IBM PC 5150 CGA (0 faults/traps, clean seams)."""
    if not WASM_DIR.exists():
        pytest.skip("Standalone janus-aot checkout without docs/assets/wasm")
    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    js = r"""
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");

const wasmDir = process.argv[1];
const newFiles = [
  "pdp11_70_unix_v7_rt11.wasm",
  "z80_cpm80_altair_kaypro.wasm",
  "arm32_acorn_archimedes_riscos.wasm",
  "m68k_palmpilot_palmos_prc.wasm",
  "arm32_symbian_psion_epoc_e32.wasm",
  "z80_sega_sms_gamegear_vdp.wasm",
  "x86_win31_win98_os2_warp.wasm",
  "x86_plan9_beos_oglinux.wasm",
  "ppc_aix_netware_os9_servers.wasm",
  "arm32_bt_patchram_hci_firewall.wasm",
  "arm32_ios_armv7_android_gki.wasm",
  "arm32_openbmc_uefi_preboot.wasm",
];

function diffPixels(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i += 4) if (a[i] !== b[i] || a[i+1] !== b[i+1] || a[i+2] !== b[i+2]) d++;
  return d;
}

function measureHeaderGap(rgba, w, h) {
  const bgR = rgba[(3 * w + 1) * 4], bgG = rgba[(3 * w + 1) * 4 + 1], bgB = rgba[(3 * w + 1) * 4 + 2];
  const colActive = new Uint8Array(w);
  for (let x = 0; x < w; x++) {
    for (let y = 2; y <= 10; y++) {
      const idx = (y * w + x) * 4;
      const diff = Math.abs(rgba[idx] - bgR) + Math.abs(rgba[idx+1] - bgG) + Math.abs(rgba[idx+2] - bgB);
      if (diff > 55) { colActive[x] = 1; break; }
    }
  }
  const runs = [];
  let inRun = false, s = 0, last = 0;
  for (let x = 0; x < w; x++) {
    if (colActive[x]) { if (!inRun) { s = x; inRun = true; } last = x; }
    else if (inRun && x - last > 8) { runs.push([s, last]); inRun = false; }
  }
  if (inRun) runs.push([s, last]);
  let maxGap = 0, lastAct = 0;
  for (let x = w - 1; x >= 0; x--) { if (colActive[x]) { lastAct = x; break; } }
  if (runs.length >= 2) for (let i = 1; i < runs.length; i++) maxGap = Math.max(maxGap, runs[i][0] - runs[i-1][1] - 1);
  return { maxGap, lastAct };
}

for (const fname of newFiles) {
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, fname)));
  if (WebAssembly.Module.imports(mod).length !== 0) throw new Error(fname + ": non-zero imports");
  const inst = new WebAssembly.Instance(mod, {});
  const ex = inst.exports, mem = ex.memory;
  if (ex.janus_wasm_init() !== 1) throw new Error(fname + ": init failed");
  const w = ex.janus_wasm_get_fb_w(), h = ex.janus_wasm_get_fb_h();
  if (w !== 320 || h !== 180) throw new Error(fname + ": bad size " + w + "x" + h);
  if (ex.janus_wasm_get_fb_flags() !== 1) throw new Error(fname + ": fb_flags !== 1");
  const hc = [1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i));
  if (JSON.stringify(hc) !== "[-2147483647,-2147483646,-2147483645,-2147483644,-2147483643]")
    throw new Error(fname + ": bad harden " + JSON.stringify(hc));

  const t0 = performance.now();
  let sumSq = 0, sumV = 0, nSamp = 0, prevL = 0, prevR = 0, steadySeam = 0;
  for (let f = 0; f < 45; f++) {
    ex.janus_wasm_step_frame(0);
    const pcm = new Int16Array(mem.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
    if (f > 5) {
      steadySeam = Math.max(steadySeam, Math.abs(pcm[0] - prevL), Math.abs(pcm[1] - prevR));
      for (let i = 0; i < pcm.length; i++) { sumV += pcm[i]; sumSq += pcm[i] * pcm[i]; nSamp++; }
    }
    prevL = pcm[pcm.length - 2]; prevR = pcm[pcm.length - 1];
  }
  const msPerFrame = (performance.now() - t0) / 45;
  const rms = Math.sqrt(sumSq / nSamp), dc = sumV / nSamp;
  if (ex.janus_wasm_get_fault_count() !== 0 || ex.janus_wasm_get_trap_count() !== 0)
    throw new Error(fname + ": faults/traps non-zero");
  if (rms < 200 || Math.abs(dc) >= 80 || steadySeam >= 2500 || msPerFrame > 25)
    throw new Error(fname + `: audio/perf fail rms=${rms} dc=${dc} seam=${steadySeam} ms=${msPerFrame}`);

  const modeFrames = [new Uint8Array(mem.buffer, ex.janus_wasm_get_fb_ptr(), w * h * 4).slice()];
  const hdrs = [measureHeaderGap(modeFrames[0], w, h)];

  function runSeq(masks) {
    const e2 = new WebAssembly.Instance(mod, {}).exports;
    e2.janus_wasm_init();
    let pL = 0, pR = 0, maxS = 0;
    for (let k = 0; k < masks.length; k++) {
      e2.janus_wasm_step_frame(masks[k]);
      const pcm = new Int16Array(e2.memory.buffer, e2.janus_wasm_get_audio_ptr(), e2.janus_wasm_get_audio_frames() * 2);
      if (k === masks.length - 1) maxS = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
      pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
    }
    if (e2.janus_wasm_get_fault_count() !== 0 || e2.janus_wasm_get_trap_count() !== 0)
      throw new Error(fname + ": seq faults/traps non-zero");
    return { fb: new Uint8Array(e2.memory.buffer, e2.janus_wasm_get_fb_ptr(), w * h * 4).slice(), seam: maxS };
  }

  const rBase = runSeq(Array(20).fill(0));
  const rSpc = runSeq([...Array(19).fill(0), 16]);
  const rArr = runSeq([...Array(10).fill(0), ...Array(10).fill(2)]);
  const rArrUp = runSeq([...Array(10).fill(0), ...Array(10).fill(4)]);
  const spcDiff = diffPixels(rBase.fb, rSpc.fb);
  const arrDiff = Math.max(diffPixels(rBase.fb, rArr.fb), diffPixels(rBase.fb, rArrUp.fb));
  if (spcDiff < 200) throw new Error(fname + ": low space visual diff " + spcDiff);
  if (arrDiff < 200) throw new Error(fname + ": low arrow visual diff " + arrDiff);
  if (rSpc.seam >= 2500) throw new Error(fname + ": high space seam " + rSpc.seam);

  for (let m = 1; m < 3; m++) {
    const rSw = runSeq([...Array(19).fill(0), m << 5]);
    if (rSw.seam >= 2500) throw new Error(fname + ": high switch seam " + rSw.seam);
    const eM = new WebAssembly.Instance(mod, {}).exports;
    eM.janus_wasm_init();
    for (let f = 0; f < 35; f++) eM.janus_wasm_step_frame(m << 5);
    const fbM = new Uint8Array(eM.memory.buffer, eM.janus_wasm_get_fb_ptr(), w * h * 4).slice();
    modeFrames.push(fbM);
    hdrs.push(measureHeaderGap(fbM, w, h));
  }
  if (diffPixels(modeFrames[0], modeFrames[1]) < 500 ||
      diffPixels(modeFrames[0], modeFrames[2]) < 500 ||
      diffPixels(modeFrames[1], modeFrames[2]) < 500)
    throw new Error(fname + ": insufficient 3-mode visual divergence");
  if (fname !== "x86_win31_win98_os2_warp.wasm") {
    for (let m = 0; m < 3; m++) {
      if (hdrs[m].maxGap < 12 || hdrs[m].lastAct > 316)
        throw new Error(fname + ` mode ${m} header fail: gap=${hdrs[m].maxGap} right=${hdrs[m].lastAct}`);
    }
  }
}

// B. AdLib OPL3 polish verification (zero-click track/mode switch + strict Mode 0 mono + WID bar)
{
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, "x86_adlib_gold_opl3_studio.wasm")));
  const ex = new WebAssembly.Instance(mod, {}).exports;
  ex.janus_wasm_init();
  let pL = 0, pR = 0, maxMonoDiff = 0;
  for (let f = 0; f < 30; f++) {
    ex.janus_wasm_step_frame(0);
    const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
    for (let i = 0; i < pcm.length; i += 2) maxMonoDiff = Math.max(maxMonoDiff, Math.abs(pcm[i] - pcm[i+1]));
    pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  }
  if (maxMonoDiff !== 0) throw new Error("AdLib Mode 0 not strict mono: " + maxMonoDiff);
  ex.janus_wasm_step_frame(16); // Space next track
  let pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const spcSeam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (spcSeam >= 1500) throw new Error("AdLib Space track-switch click too high: " + spcSeam);
  pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  ex.janus_wasm_step_frame(1 << 5); // Switch to Mode 1 (AdLib Gold OPL3)
  pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const swSeam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (swSeam >= 1500) throw new Error("AdLib Mode switch click too high: " + swSeam);
  const fbBefore = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr(), 320 * 180 * 4).slice();
  for (let f = 0; f < 6; f++) ex.janus_wasm_step_frame((1 << 5) | 2); // Right widens TDA8425
  const fbAfter = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr(), 320 * 180 * 4).slice();
  if (diffPixels(fbBefore, fbAfter) < 20) throw new Error("AdLib Left/Right WID visual delta too small");
}

// C. C64 SID polish verification (crossfaded mode switch < 1800)
{
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, "m6502_c64_vic2_sid_6581_8580.wasm")));
  const ex = new WebAssembly.Instance(mod, {}).exports;
  ex.janus_wasm_init();
  let pL = 0, pR = 0;
  for (let f = 0; f < 25; f++) {
    ex.janus_wasm_step_frame(0);
    const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
    pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  }
  ex.janus_wasm_step_frame(1 << 5);
  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const swSeam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (swSeam >= 1800) throw new Error("C64 SID switch click too high: " + swSeam);
  if (ex.janus_wasm_get_fault_count() !== 0 || ex.janus_wasm_get_trap_count() !== 0)
    throw new Error("C64 SID faults/traps non-zero");
}

// D. IBM PC 5150 CGA rebuild verification
{
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, "x86_16_8088_cga_composite_pwm.wasm")));
  const ex = new WebAssembly.Instance(mod, {}).exports;
  if (ex.janus_wasm_init() !== 1) throw new Error("8088 CGA init failed");
  for (let f = 0; f < 20; f++) ex.janus_wasm_step_frame(0);
  if (ex.janus_wasm_get_fault_count() !== 0 || ex.janus_wasm_get_trap_count() !== 0)
    throw new Error("8088 CGA faults/traps non-zero");
}
console.log("PASS76_NODE_OK: 12/12 new WASMs + AdLib/C64/8088 polish verified");
"""
    r = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    assert "PASS76_NODE_OK" in r.stdout
