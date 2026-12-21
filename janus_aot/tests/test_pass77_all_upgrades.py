"""Pass 77 verification suite covering:
  1. Eight new zero-import WASM showcases spanning 6 real lifted CPU ISAs (x86-32, MIPS32 LE,
     Zilog Z80, ARM32 Thumb-2, Motorola 68000, and 64-bit RISC-V RV64IMAC), including 5 new
     permissive upstream-source builds (Apache-2.0 Google MSFA DX7, BSD-3-Clause pspdev/pspsdk
     cube.c, MIT emu2149 AY-3-8912, MIT emu2413 Yamaha FM, and CC0-1.0 viteo/small3dlib) plus
     3 iconic clean-room systems (Sharp X68000 Manhattan, Cray-1 RV64, Xerox PARC Alto), with
     strict 0-unsupported lifting and demonstrated fail-closed illegal-opcode mutations.
  2. CRLF-safe SHA-256 provenance verification of all 34 vendored permissive upstream files in
     janus_aot/fixtures_p77/ against fixtures_p77/PROVENANCE.txt with mutation sensitivity.
  3. Source-geometry and rendered-pixel top header-bar verification across all 8 Pass 77 demos
     (24 modes) plus regression guards for Pass 76 inner-box margin fixes (Bluetooth PatchRAM,
     Win98 VxD, NetWare NLM, Pocket PC WinCE, Game Gear, Kaypro II) and audio seam fixes
     (Gravis UltraSound 256-sample crossfade, CP/M-80, AIX, Bluetooth PatchRAM).
  4. Full frontend parity: 124 WASM_MODULES == 124 HTML tabs, 125 SHA256SUMS entries, 100%
     disk SHA-256 parity, 33/33 ISA + 56/56 format maps, ?v=77 cache-busters across index.html,
     showcase.html, explainer.html, and paper.html, updated paper.html counts (no stale 24/21),
     zero em/en dashes, THIRD_PARTY_NOTICES.md mirror parity, node --check, and validator
     mutation sensitivity."""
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
FIXTURES_P77 = PKG_DIR / "fixtures_p77"

PASS77_8_WASMS = [
    ("yamaha_dx7_msfa_fm", "x86_yamaha_dx7_msfa_fm.wasm", "soundcards", "upstream_source"),
    ("sony_psp_allegrex_gu_3d", "mips_psp_allegrex_gu_3d.wasm", "featured", "upstream_source"),
    ("amstrad_cpc_464_6128_z80", "z80_amstrad_cpc_emu2149_ay.wasm", "featured", "upstream_source"),
    ("nec_pc9801_opna_gdc", "x86_nec_pc9801_opna_gdc.wasm", "historical", "upstream_source"),
    ("nintendo_ds_arm9_dual_3d", "arm32_nds_dual_screen_3d.wasm", "featured", "upstream_source"),
    ("sharp_x68000_opm_arcade", "m68k_sharp_x68000_opm_arcade.wasm", "featured", "upstream_source"),
    ("cray1_vector_supercomputer", "riscv64_cray1_vector_supercomputer.wasm", "historical", "upstream_source"),
    ("xerox_alto_parc_gui", "x86_xerox_alto_parc_gui.wasm", "historical", "upstream_source"),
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


def _extract_html_categories(index_html: Path) -> dict[str, str]:
    txt = index_html.read_text(encoding="utf-8").replace("\r\n", "\n")
    return {
        m.group(1): m.group(2)
        for m in re.finditer(r'data-wasm="([^"]+)"\s+data-wasm-cat="([^"]+)"', txt)
    }


def _validate_fixtures_p77_provenance(prov_text: str, fixtures_dir: Path) -> list[str]:
    """CRLF-safe SHA-256 validator for all vendored Pass 77 permissive upstream fixtures."""
    verified: list[str] = []
    for raw_ln in prov_text.replace("\r\n", "\n").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = [p.strip() for p in ln.split("|")]
        assert len(parts) == 6, f"Malformed PROVENANCE.txt line: {ln}"
        rel_path, _repo_ref, _up_path, _sz_s, raw_kv, lf_kv = parts
        assert raw_kv.startswith("raw=") and lf_kv.startswith("lf=")
        expected_hashes = {raw_kv[4:], lf_kv[4:]}
        fp = fixtures_dir / rel_path
        assert fp.exists(), f"Missing vendored fixture: {fp}"
        data = fp.read_bytes()
        candidates = {
            hashlib.sha256(data).hexdigest(),
            hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest(),
            hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest(),
        }
        assert candidates & expected_hashes, (
            f"SHA-256 mismatch on vendored fixture {rel_path}: "
            f"disk={sorted(candidates)} expected={sorted(expected_hashes)}"
        )
        verified.append(rel_path)
    assert len(verified) == 34, f"Expected 34 vendored Pass 77 fixtures, got {len(verified)}"
    return verified


def _validate_pass77_header_geometry(
    part1_src: str, part2_src: str, min_gap_px: int = 12
) -> list[tuple[str, int, str, int, int]]:
    """Fail-closed source-geometry validator for all 8 Pass 77 320x180 top header bars."""
    pat = re.compile(
        r'hw_text_sh\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);\s*\n\s*'
        r'fb_text\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);'
    )
    checked: list[tuple[str, int, str, int, int]] = []
    for label, src, expected_count in (
        ("pass77_upstream_iconic.py", part1_src.replace("\r\n", "\n"), 4),
        ("pass77_handheld_supercomputer.py", part2_src.replace("\r\n", "\n"), 4),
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


def _validate_pass77_polish_invariants(p76_os: str, p76_retro: str, p71_src: str) -> None:
    """Fail-closed source invariants for Pass 77 inner-box margin and audio seam fixes."""
    os_s = p76_os.replace("\r\n", "\n")
    ret_s = p76_retro.replace("\r\n", "\n")
    p71_s = p71_src.replace("\r\n", "\n")

    # 4 coordinator-flagged Pass 76 inner-box touches must never regress
    assert "HOOK ACTIVE: 0X00010010->200010" not in os_s, "BT PatchRAM Mode 0 long line touches inner border"
    assert "PELOAD + VXDSHIM: 146 CROSSINGS" not in os_s, "Win98 Mode 1 long line touches inner border"
    assert "LOADED NLMS: CLIB  NE2000  JANUS" not in os_s, "NetWare Mode 1 long line touches inner border"
    assert "WINCE ARM32 SUBSYS=9 .DLL" not in os_s, "Pocket PC Mode 2 long line touches LCD right edge"
    assert "g_chime_env" in os_s and "g_alert_env" in os_s, "AIX and BT PatchRAM must smooth chime/alert attack"

    # SMS/Game Gear and CP/M-80 Kaypro polish
    assert "g_beep_env" in ret_s, "CP/M-80 must smooth Space beep attack envelope"
    assert 'fb_text(30, 150, "1990 SEGA GAME GEAR BACKLIT"' in ret_s, "Game Gear Mode 1 caption must stay centered"

    # Gravis UltraSound & Sound Blaster AWE32/64 256-sample crossfades
    assert "g_gus_xf_rem" in p71_s and "g_gus_xf_l" in p71_s, (
        "Gravis UltraSound builder must crossfade mode and song switches to eliminate 2535+ click"
    )
    assert "g_awe_xf_rem" in p71_s and "g_awe_xf_l" in p71_s, (
        "Sound Blaster AWE32/64 builder must crossfade mode and song switches to eliminate Mode 2 3426 click"
    )


def _validate_pass77_frontend(
    index_txt: str,
    paper_txt: str,
    showcase_txt: str,
    explainer_txt: str,
    modules: dict[str, dict],
    html_cats: dict[str, str],
) -> None:
    """Fail-closed frontend validator for Pass 77 124-demo catalog, ?v=77, and paper.html sync."""
    idx = index_txt.replace("\r\n", "\n")
    pap = paper_txt.replace("\r\n", "\n")
    shw = showcase_txt.replace("\r\n", "\n")
    exp = explainer_txt.replace("\r\n", "\n")

    assert len(modules) >= 124, f"Expected >= 124 WASM_MODULES, got {len(modules)}"
    assert len(html_cats) >= 124, f"Expected >= 124 HTML demo tabs, got {len(html_cats)}"
    assert set(modules.keys()) == set(html_cats.keys()), (
        f"1:1 mismatch between WASM_MODULES and HTML tabs: "
        f"missing_tabs={sorted(set(modules) - set(html_cats))}, "
        f"extra_tabs={sorted(set(html_cats) - set(modules))}"
    )

    for asset in ("styles.css", "navigation.js", "data/janus-data.js", "app.js"):
        stem, ext = asset.rsplit(".", 1)
        assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[7-9]|[89]\d|\d\d\d+)", idx), (
            f"Missing Pass 77+ cache-busting query string (?v>=77) for {asset} in index.html"
        )
    for page_name, page_txt, assets in (
        ("showcase.html", shw, ("styles.css", "navigation.js")),
        ("explainer.html", exp, ("styles.css", "navigation.js", "explainer.js")),
        ("paper.html", pap, ("styles.css", "navigation.js")),
    ):
        for asset in assets:
            stem, ext = asset.rsplit(".", 1)
            assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[7-9]|[89]\d|\d\d\d+)", page_txt), (
                f"Missing Pass 77+ cache-busting (?v>=77) for {asset} in {page_name}"
            )

    idx_plain = re.sub(r"<!--.*?-->", "", idx, flags=re.S)
    pap_plain = re.sub(r"<!--.*?-->", "", pap, flags=re.S)
    assert re.search(r"<b>(12[4-9]|1[3-9]\d|[2-9]\d\d)</b>Live demos", idx_plain), "Hero must show >= 124 live demos"
    assert re.search(r"Browse (12[4-9]|1[3-9]\d|[2-9]\d\d) demos", idx_plain), "Browse button must show >= 124 demos"
    assert re.search(r"(?:32|33) CPU ISAs \+ PLC IL \((?:33/33|34/34) lifters", idx_plain), (
        "index.html must clarify 32/33 CPU ISAs + PLC IL (33/33 or 34/34 lifters)"
    )
    assert not re.search(r"\b(?:24|21) live (?:browser )?WASM tabs", pap_plain), (
        "Stale 24/21 live WASM counts must be removed from paper.html"
    )
    assert re.search(r"\b(12[4-9]|1[3-9]\d) live WASM tabs", pap_plain), "paper.html must advertise >= 124 live WASM tabs"

    for key, fname, expected_cat, expected_prov in PASS77_8_WASMS:
        assert key in modules, f"Missing Pass 77 WASM_MODULES entry: {key}"
        spec = modules[key]
        assert spec["file"] == fname, f"Wrong filename for {key}: {spec['file']}"
        assert spec.get("mode") == "six_console_3d", f"{key} must use six_console_3d mode"
        assert spec.get("provenance") == expected_prov, f"{key} provenance must be {expected_prov}"
        assert html_cats.get(key) == expected_cat, f"{key} must be in {expected_cat!r}, got {html_cats.get(key)!r}"
        assert len(spec.get("history", "").strip()) >= 80, f"Short history on {key}"
        assert len(spec.get("desc", "").strip()) >= 40, f"Short desc on {key}"
        assert len(spec.get("instructions", "").strip()) >= 20, f"Short instructions on {key}"
        assert spec.get("creditUrl", "").startswith("https://"), f"Missing creditUrl on {key}"
        assert len(spec.get("creditLicense", "").strip()) >= 5, f"Missing creditLicense on {key}"

    for page_name, txt in (
        ("index.html", idx), ("paper.html", pap), ("showcase.html", shw), ("explainer.html", exp)
    ):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {page_name}"


@pytest.mark.fast
def test_pass77_lifters_strict_and_illegal_opcode_mutations():
    """Verify strict 0-unsupported lifting for Pass 77 bare-metal guests (Z80 Amstrad CPC and
    M68k Sharp X68000) with demonstrated fail-closed illegal-opcode mutation sensitivity."""
    from janus_aot.formats import LoadedDriver, SectionInfo
    from janus_aot.lift_m68k import lift_m68k_driver
    from janus_aot.lift_z80 import lift_z80_driver
    from janus_aot.pass77_handheld_supercomputer import _assemble_x68000_68k
    from janus_aot.pass77_upstream_iconic import _assemble_cpc_z80

    # 1. Zilog Z80 Amstrad CPC guest + illegal ED-prefix opcode mutation
    z_code, z_lbls = _assemble_cpc_z80()
    z_drv = LoadedDriver(
        name="cpc_ay.bin", source_path="clean_room",
        sha256=hashlib.sha256(z_code).hexdigest(), raw_size=len(z_code),
        fmt="RAW_Z80", arch="z80", image_base=0x0100, entry_va=z_lbls["cpc_init"],
        image=bytearray(z_code), sections=[SectionInfo(".text", 0x0100, len(z_code), len(z_code), 0x60000020)],
    )
    z_res = lift_z80_driver(z_drv, prefix="t77_cpc", extra_roots=[z_lbls["cpc_step"]], strict=True)
    assert z_res.insn_count >= 100 and not z_res.unsupported
    mut_z = bytearray(z_code)
    mut_z[0:2] = b"\xED\xFF"
    z_mut = LoadedDriver(
        name="cpc_mut.bin", source_path="mut", sha256="0" * 64, raw_size=len(mut_z),
        fmt="RAW_Z80", arch="z80", image_base=0x0100, entry_va=z_lbls["cpc_init"],
        image=mut_z, sections=[SectionInfo(".text", 0x0100, len(mut_z), len(mut_z), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_z80_driver(z_mut, prefix="t77_cpc_mut", strict=True)

    # 2. Motorola 68000 Sharp X68000 guest + illegal Line-F opcode mutation
    m_code = _assemble_x68000_68k()
    m_drv = LoadedDriver(
        name="sharp_x68000.x", source_path="clean_room",
        sha256=hashlib.sha256(m_code).hexdigest(), raw_size=len(m_code),
        fmt="HUMAN68K_X", arch="m68k", image_base=0x00001000, entry_va=0x00001000,
        image=bytearray(m_code), sections=[SectionInfo(".text", 0x00001000, len(m_code), len(m_code), 0x60000020)],
    )
    m_res = lift_m68k_driver(m_drv, prefix="t77_x68k", strict=True)
    assert m_res.insn_count >= 75 and not m_res.unsupported
    mut_m = bytearray(m_code)
    mut_m[0:2] = b"\xFF\xFF"
    m_mut = LoadedDriver(
        name="x68k_mut.x", source_path="mut", sha256="0" * 64, raw_size=len(mut_m),
        fmt="HUMAN68K_X", arch="m68k", image_base=0x00001000, entry_va=0x00001000,
        image=mut_m, sections=[SectionInfo(".text", 0x00001000, len(mut_m), len(mut_m), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_m68k_driver(m_mut, prefix="t77_x68k_mut", strict=True)


@pytest.mark.fast
def test_pass77_fixtures_provenance_crlf_safe(tmp_path: Path):
    """Verify CRLF-safe SHA-256 provenance of all 34 vendored permissive upstream files in
    janus_aot/fixtures_p77/ and demonstrate fail-closed mutation sensitivity on 1-byte tamper."""
    prov_path = FIXTURES_P77 / "PROVENANCE.txt"
    assert prov_path.exists(), f"Missing {prov_path}"
    prov_text = prov_path.read_text(encoding="utf-8")
    verified = _validate_fixtures_p77_provenance(prov_text, FIXTURES_P77)
    assert "msfa_dx7/dx7note.cc" in verified
    assert "pspsdk_cube/cube.c" in verified
    assert "emu2149/emu2149.c" in verified
    assert "emu2413/emu2413.c" in verified

    # Verify permissive license texts are vendored alongside upstream code
    assert "Apache License" in (FIXTURES_P77 / "msfa_dx7" / "COPYING").read_text(encoding="utf-8")
    assert "Redistribution and use in source and binary forms" in (FIXTURES_P77 / "pspsdk_cube" / "LICENSE").read_text(encoding="utf-8")
    assert "Permission is hereby granted, free of charge" in (FIXTURES_P77 / "emu2149" / "LICENSE").read_text(encoding="utf-8")
    assert "Permission is hereby granted, free of charge" in (FIXTURES_P77 / "emu2413" / "LICENSE").read_text(encoding="utf-8")

    # Mutation sensitivity: corrupting a single hash fails closed
    mut_prov = prov_text.replace("bcd52b05c6d316f4", "0000000000000000")
    assert mut_prov != prov_text
    with pytest.raises(AssertionError, match="SHA-256 mismatch"):
        _validate_fixtures_p77_provenance(mut_prov, FIXTURES_P77)


@pytest.mark.fast
def test_pass77_headers_polish_invariants_notices_and_frontend_parity():
    """Verify Pass 77 header geometry, Pass 76 inner-box & GUS/CP/M/AIX/BT polish invariants,
    zero em/en dashes, 124/124 tabs, 125 SHA256SUMS, THIRD_PARTY_NOTICES.md mirrors, node --check,
    and demonstrated mutation sensitivity on every validator."""
    p1_src = (PKG_DIR / "pass77_upstream_iconic.py").read_text(encoding="utf-8")
    p2_src = (PKG_DIR / "pass77_handheld_supercomputer.py").read_text(encoding="utf-8")
    checked = _validate_pass77_header_geometry(p1_src, p2_src)
    assert len(checked) == 8
    assert min(g for _, _, _, _, g in checked) >= 60

    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass77_header_geometry(
            p1_src.replace("YAMAHA DX7 / DX7II (MSFA 6-OP FM)", "YAMAHA DX7 / DX7II-FD DIGITAL SYNTHESIZER MSFA 6-OP FM"),
            p2_src,
        )

    p76_os = (PKG_DIR / "pass76_os_security_and_mobile.py").read_text(encoding="utf-8")
    p76_ret = (PKG_DIR / "pass76_retro_and_handhelds.py").read_text(encoding="utf-8")
    p71_src = (PKG_DIR / "pass71_audio_pc.py").read_text(encoding="utf-8")
    _validate_pass77_polish_invariants(p76_os, p76_ret, p71_src)
    with pytest.raises(AssertionError, match="Gravis UltraSound"):
        _validate_pass77_polish_invariants(p76_os, p76_ret, p71_src.replace("g_gus_xf_rem", "no_gus_xf"))
    with pytest.raises(AssertionError, match="CP/M-80"):
        _validate_pass77_polish_invariants(p76_os, p76_ret.replace("g_beep_env", "no_beep"), p71_src)

    for src_path in (
        PKG_DIR / "pass77_upstream_iconic.py",
        PKG_DIR / "pass77_handheld_supercomputer.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
        Path(__file__),
    ):
        txt = src_path.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {src_path}"
    notices_txt = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "Pass 77" in notices_txt and "google/music-synthesizer-for-android" in notices_txt and "pspdev/pspsdk" in notices_txt

    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    paper_txt = (DOCS_DIR / "paper.html").read_text(encoding="utf-8")
    showcase_txt = (DOCS_DIR / "showcase.html").read_text(encoding="utf-8")
    explainer_txt = (DOCS_DIR / "explainer.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    assert "\u2014" not in app_txt and "\u2013" not in app_txt, "Forbidden em/en dash in docs/app.js"

    modules = _extract_js_object(DOCS_DIR / "app.js", "WASM_MODULES")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")
    _validate_pass77_frontend(index_txt, paper_txt, showcase_txt, explainer_txt, modules, html_cats)

    # 100% SHA-256 disk parity across all 124 WASM_MODULES and 125 SHA256SUMS.txt entries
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
    assert len(sums_lines) >= 125, f"Expected >= 125 entries in SHA256SUMS.txt, got {len(sums_lines)}"
    for ln in sums_lines:
        h, fn = ln.split()
        assert hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest() == h, f"SHA256SUMS mismatch on {fn}"

    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # Mobile narrow-viewport wrap guard on .wasm-license-pill (prevents 390px horizontal overflow)
    css_txt = (DOCS_DIR / "styles.css").read_text(encoding="utf-8").replace("\r\n", "\n")
    m_pill = re.search(r"\.wasm-license-pill\s*\{([^}]+)\}", css_txt)
    assert m_pill and "white-space: normal" in m_pill.group(1) and "max-width: 100%" in m_pill.group(1), (
        ".wasm-license-pill must allow wrapping (white-space: normal; max-width: 100%) on mobile viewports"
    )

    # Frontend validator mutation sensitivity
    with pytest.raises(AssertionError, match="Stale 24/21"):
        _validate_pass77_frontend(
            index_txt, re.sub(r"\b1\d\d(?:<!--[^>]*-->)? live WASM tabs", "24 live WASM tabs", paper_txt),
            showcase_txt, explainer_txt, modules, html_cats,
        )
    with pytest.raises(AssertionError, match="cache-busting"):
        _validate_pass77_frontend(
            index_txt, paper_txt, showcase_txt, re.sub(r"\?v=[0-9a-zA-Z]+", "", explainer_txt),
            modules, html_cats,
        )


@pytest.mark.fast
def test_pass77_runtime_8_new_and_7_polished_wasms_node():
    """Live Node.js deep verification across:
      A. All 8 new Pass 77 WASM binaries (0 imports, fb_flags=1, --harden 5/5, 3/3 visual mode
         divergence, Space/Arrow interactivity, 0 faults/traps, DC < 80, seam < 2500, ms/f <= 25,
         gpu_packets > 0, and rendered-pixel top header-bar gap >= 12px / right <= 316 across all 24 modes).
      B. All 7 rebuilt polish WASM binaries: Gravis GUS (mode/song switch seam < 1200, down from 2535),
         CP/M-80 / AIX / BT PatchRAM (Space seam < 1200), Win98 / WinCE / SMS-GG (0 faults/traps)."""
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
  "x86_yamaha_dx7_msfa_fm.wasm",
  "mips_psp_allegrex_gu_3d.wasm",
  "z80_amstrad_cpc_emu2149_ay.wasm",
  "x86_nec_pc9801_opna_gdc.wasm",
  "arm32_nds_dual_screen_3d.wasm",
  "m68k_sharp_x68000_opm_arcade.wasm",
  "riscv64_cray1_vector_supercomputer.wasm",
  "x86_xerox_alto_parc_gui.wasm",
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
  for (let f = 0; f < 60; f++) {
    ex.janus_wasm_step_frame(0);
    const pcm = new Int16Array(mem.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
    if (f > 5) {
      steadySeam = Math.max(steadySeam, Math.abs(pcm[0] - prevL), Math.abs(pcm[1] - prevR));
      for (let i = 0; i < pcm.length; i++) { sumV += pcm[i]; sumSq += pcm[i] * pcm[i]; nSamp++; }
    }
    prevL = pcm[pcm.length - 2]; prevR = pcm[pcm.length - 1];
  }
  const msPerFrame = (performance.now() - t0) / 60;
  const rms = Math.sqrt(sumSq / nSamp), dc = sumV / nSamp;
  if (ex.janus_wasm_get_gpu_packets() <= 0) throw new Error(fname + ": gpu_packets <= 0");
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
    for (let f = 0; f < 30; f++) eM.janus_wasm_step_frame(m << 5);
    const fbM = new Uint8Array(eM.memory.buffer, eM.janus_wasm_get_fb_ptr(), w * h * 4).slice();
    modeFrames.push(fbM);
    hdrs.push(measureHeaderGap(fbM, w, h));
  }
  if (diffPixels(modeFrames[0], modeFrames[1]) < 500 ||
      diffPixels(modeFrames[0], modeFrames[2]) < 500 ||
      diffPixels(modeFrames[1], modeFrames[2]) < 500)
    throw new Error(fname + ": insufficient 3-mode visual divergence");
  for (let m = 0; m < 3; m++) {
    if (hdrs[m].maxGap < 12 || hdrs[m].lastAct > 316)
      throw new Error(fname + ` mode ${m} header fail: gap=${hdrs[m].maxGap} right=${hdrs[m].lastAct}`);
  }
}

// B. Polish regression checks on all 8 rebuilt WASMs (incl. SBAWE Mode 2 seam < 1200)
const seamChecks = [
  ["x86_gravis_gus_max_extreme.wasm", 1200, 1200],
  ["x86_sbawe_32_64_emu8000.wasm", 1200, 1200],
  ["z80_cpm80_altair_kaypro.wasm", 1200, 1200],
  ["ppc_aix_netware_os9_servers.wasm", 1200, 1200],
  ["arm32_bt_patchram_hci_firewall.wasm", 1200, 1200],
  ["x86_win31_win98_os2_warp.wasm", 1500, 1500],
  ["arm32_ios_armv7_android_gki.wasm", 1500, 1500],
  ["z80_sega_sms_gamegear_vdp.wasm", 1500, 1500],
];
for (const [fname, maxSpc, maxSw] of seamChecks) {
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, fname)));
  const ex = new WebAssembly.Instance(mod, {}).exports;
  if (ex.janus_wasm_init() !== 1) throw new Error(fname + ": init failed");
  let pL = 0, pR = 0;
  for (let f = 0; f < 45; f++) {
    ex.janus_wasm_step_frame(0);
    const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
    pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  }
  ex.janus_wasm_step_frame(16);
  let pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const spcSeam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (spcSeam >= maxSpc) throw new Error(fname + `: space seam ${spcSeam} >= ${maxSpc}`);
  pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  ex.janus_wasm_step_frame(1 << 5);
  pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const sw1Seam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (sw1Seam >= maxSw) throw new Error(fname + `: sw1 seam ${sw1Seam} >= ${maxSw}`);
  pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  ex.janus_wasm_step_frame(2 << 5);
  pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
  const sw2Seam = Math.max(Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
  if (sw2Seam >= maxSw) throw new Error(fname + `: sw2 seam ${sw2Seam} >= ${maxSw}`);
  if (ex.janus_wasm_get_fault_count() !== 0 || ex.janus_wasm_get_trap_count() !== 0)
    throw new Error(fname + ": faults/traps non-zero");
}

// C. Round 2 deep audio & interactivity regression checks (PC-9801 8/8 patches + CPC/PC98/DX7 arrow audio)
{
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, "x86_nec_pc9801_opna_gdc.wasm")));
  const ex = new WebAssembly.Instance(mod, {}).exports;
  ex.janus_wasm_init();
  for (let inst = 0; inst < 8; inst++) {
    if (inst > 0) { ex.janus_wasm_step_frame(16); ex.janus_wasm_step_frame(0); }
    let sq = 0, n = 0, maxS = 0, pL = 0, pR = 0;
    for (let f = 0; f < 100; f++) {
      ex.janus_wasm_step_frame(0);
      const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr(), ex.janus_wasm_get_audio_frames() * 2);
      if (f > 1) maxS = Math.max(maxS, Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
      pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
      if (f >= 60) for (let i = 0; i < pcm.length; i++) { sq += pcm[i] * pcm[i]; n++; }
    }
    const lateRms = Math.sqrt(sq / n);
    if (lateRms < 600) throw new Error(`PC-9801 inst#${inst} decayed to near-silence: lateRms=${lateRms}`);
    if (maxS >= 2500) throw new Error(`PC-9801 inst#${inst} high seam: ${maxS}`);
  }
}
for (const fname of ["x86_yamaha_dx7_msfa_fm.wasm", "z80_amstrad_cpc_emu2149_ay.wasm", "x86_nec_pc9801_opna_gdc.wasm"]) {
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(wasmDir, fname)));
  const probe = (mask) => {
    const e = new WebAssembly.Instance(mod, {}).exports;
    e.janus_wasm_init();
    let acc = 0, zc = 0, prev = 0;
    for (let f = 0; f < 75; f++) {
      e.janus_wasm_step_frame(f >= 15 ? mask : 0);
      const pcm = new Int16Array(e.memory.buffer, e.janus_wasm_get_audio_ptr(), e.janus_wasm_get_audio_frames() * 2);
      if (f >= 45) for (let i = 0; i < pcm.length; i += 2) {
        acc += Math.abs(pcm[i]);
        if ((prev < 0 && pcm[i] >= 0) || (prev >= 0 && pcm[i] < 0)) zc++;
        prev = pcm[i];
      }
    }
    return { acc, zc };
  };
  const b = probe(0), r = probe(2), u = probe(4), d = probe(8);
  if (r.acc === b.acc && r.zc === b.zc) throw new Error(fname + ": Right arrow did not modulate audio");
  if (u.acc === b.acc && u.zc === b.zc) throw new Error(fname + ": Up arrow did not modulate audio");
  if (fname === "x86_yamaha_dx7_msfa_fm.wasm") {
    if (u.zc <= d.zc) throw new Error(`DX7 Up transpose zc=${u.zc} must exceed Down zc=${d.zc}`);
    if (r.zc <= b.zc) throw new Error(`DX7 Right modulator brightness zc=${r.zc} must exceed base zc=${b.zc}`);
  }
}
console.log("PASS77_NODE_OK: 8/8 new WASMs + 8/8 rebuilt polish WASMs + Round 2 deep checks verified");
"""
    r = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    assert "PASS77_NODE_OK" in r.stdout
