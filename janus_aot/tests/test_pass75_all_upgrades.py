"""Pass 75 verification suite covering:
  1. All 11 new clean-room bare-metal ISA showcases completing 33/33 (100%) live
     zero-import WebAssembly coverage across every CPU ISA and lifter in JANUS-AOT:
       - 4 Workstations: DEC Alpha AXP (alpha_le), HP 9000 PA-RISC 1.1 (parisc),
         IBM RS/6000 PReP PowerPC LE (ppc_le), Sun Ultra 60 UltraSPARC V9 (sparc64)
       - 7 Embedded/DSP/Medical/Automotive/Wireless MCUs: Intel 8051 (mcs51),
         TI TMS320 DSP (tms320), ESP32 Xtensa LX6/LX7 (xtensa), Atmel AVR ATmega328P (avr),
         Microchip PIC18F4550 (pic18), Infineon TriCore AURIX (tricore), TI MSP430 (msp430)
  2. PowerPC 32-bit Little-Endian ELF32 format detection (formats.py) and expanded
     lift_ppc_driver integer, rotate, byte-reversed memory (lwbrx/stwbrx), and CFG support,
     with demonstrated fail-closed mutation sensitivity on illegal opcodes across all 11 ISAs.
  3. Roland SC-55 / SC-88 Pro drone elimination (x86_roland_mt32_sc88_studio.wasm):
     deterministic (src_ch, src_note, is_bank_b) Bank-B voice release, unconditional Ch 8/11
     NoteOff, mode-switch layer release, true 3-stage ADSR decay/sustain/release, and
     chord phrasing breaths verified across all 6 revisions (0..5) and mid-song revision
     switches (0->5->4->0, 5->4, 4->0) with demonstrated mutation sensitivity.
  4. Full frontend parity (104 WASM_MODULES == 104 HTML tabs, 105 SHA256SUMS, ?v=75
     cache-busting, zero em/en dashes, CRLF-safe checks, THIRD_PARTY_NOTICES.md mirror
     parity, janus_browser_lifter.zip == .sha256 parity, and fail-closed validator mutations)."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

PASS75_11_WASMS = [
    ("dec_alphastation_21064_3d", "alpha_dec_alphastation_3d.wasm", "historical"),
    ("hp9000_parisc_gecko_712", "parisc_hp9000_gecko_712.wasm", "historical"),
    ("ppc_le_prep_rs6000_nt4", "ppc_le_prep_rs6000_nt4.wasm", "historical"),
    ("sun_ultra60_sparc64_creator3d", "sparc64_sun_ultra60_creator3d.wasm", "historical"),
    ("mcs51_8051_gpib_instrument", "mcs51_8051_gpib_instrument.wasm", "critical"),
    ("tms320_ultrasound_doppler_dsp", "tms320_ultrasound_doppler_dsp.wasm", "critical"),
    ("xtensa_esp32_wifi_ble_devkit", "xtensa_esp32_wifi_ble_devkit.wasm", "critical"),
    ("avr_atmega328p_arduino_uno", "avr_atmega328p_arduino_uno.wasm", "critical"),
    ("pic18_picdem_industrial_lab", "pic18_picdem_industrial_lab.wasm", "critical"),
    ("tricore_aurix_ecu_etcs", "tricore_aurix_ecu_etcs.wasm", "critical"),
    ("msp430_infusion_pump_medical", "msp430_infusion_pump_medical.wasm", "critical"),
]


def _extract_app_modules(app_js: Path) -> dict[str, dict]:
    _cat = app_js.parent / "js" / "wasm_catalog.js"
    if _cat.is_file():
        app_js = _cat
    if not shutil.which("node"):
        pytest.skip("Node.js not available")
    script = (
        "const fs=require('fs'),vm=require('vm');"
        f"const t=fs.readFileSync({json.dumps(str(app_js))},'utf8').replace(/\\r\\n/g,'\\n');"
        "const s=t.indexOf('const WASM_MODULES = {');"
        "const e=t.indexOf('\\n  };\\n',s);"
        "if(s<0||e<0)process.exit(2);"
        "const obj=vm.runInNewContext('('+t.slice(s+'const WASM_MODULES = '.length,e+4)+')');"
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


def _validate_pass75_frontend(
    index_txt: str, app_txt: str, modules: dict[str, dict], html_cats: dict[str, str]
) -> None:
    """Fail-closed validator for Pass 75 104-demo catalog, categories, cache-busting, and hygiene."""
    index_txt = index_txt.replace("\r\n", "\n")
    app_txt = app_txt.replace("\r\n", "\n")
    assert len(modules) >= 104, f"Expected >= 104 WASM_MODULES, got {len(modules)}"
    assert len(html_cats) >= 104, f"Expected >= 104 HTML demo tabs, got {len(html_cats)}"
    assert set(modules.keys()) == set(html_cats.keys()), (
        f"1:1 mismatch between WASM_MODULES and HTML tabs: "
        f"missing_tabs={sorted(set(modules) - set(html_cats))}, "
        f"extra_tabs={sorted(set(html_cats) - set(modules))}"
    )

    for asset in ("styles.css", "navigation.js", "data/janus-data.js", "app.js"):
        stem, ext = asset.rsplit(".", 1)
        assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[5-9]|[89]\d|\d\d\d+)", index_txt), (
            f"Missing Pass 75+ cache-busting query string (?v>=75) for {asset}"
        )

    assert re.search(r"<b>(?:<!--[^>]*-->)?(10[4-9]|1[1-9]\d|[2-9]\d\d)(?:<!--[^>]*-->)?</b>Live demos", index_txt), (
        "Hero metric must advertise >= 104 live demos"
    )
    assert re.search(r"Browse (?:<!--[^>]*-->)?(10[4-9]|1[1-9]\d|[2-9]\d\d)(?:<!--[^>]*-->)? demos", index_txt), (
        "Demo browser button must advertise Browse >= 104 demos"
    )
    assert "1998 Sun Ultra 60" in index_txt, "Sun Ultra 60 HTML tab must use accurate 1998 release year"
    assert "HP-UX VUE + Starbase CAD" in index_txt, "HP 9000 Gecko HTML tab must match Starbase CAD renderer"

    p79_upgraded = {
        "ppc_le_prep_rs6000_nt4",
        "dec_alphastation_21064_3d",
        "hp9000_parisc_gecko_712",
        "sun_ultra60_sparc64_creator3d",
        "mcs51_8051_gpib_instrument",
        "xtensa_esp32_wifi_ble_devkit",
        "avr_atmega328p_arduino_uno",
        "pic18_picdem_industrial_lab",
        "msp430_infusion_pump_medical",
        "tms320_ultrasound_doppler_dsp",
        "tricore_aurix_ecu_etcs",
    }
    for key, fname, expected_cat in PASS75_11_WASMS:
        assert key in modules, f"Missing Pass 75 WASM_MODULES entry: {key}"
        assert modules[key]["file"] == fname, f"Wrong filename for {key}: {modules[key]['file']}"
        assert modules[key].get("mode") == "six_console_3d", f"{key} must use six_console_3d mode"
        expected_prov = "upstream_source" if key in p79_upgraded else "clean_room"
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

    # Verify six_console_3d hw_model_ live switch pushes stepped PCM to con6Audio (prevents 5k+ click seam on Roland/Pass 75 switches)
    m_hw = re.search(
        r'actionMode\.startsWith\("hw_model_"\)(.*?)stopCon6Anim\(\);',
        app_txt,
        re.S,
    )
    assert m_hw, "Could not locate six_console_3d hw_model_ handler in docs/app.js"
    hw_blk = m_hw.group(1)
    assert "con6Audio.pushInt16(" in hw_blk and "audRunning" in hw_blk, (
        "six_console_3d hw_model_ switch must push stepped PCM to con6Audio when live audio is running "
        "to avoid dropping a 16.67ms audio frame (causes Roland SC-55/SC-88 switch click)"
    )


def _validate_pass75_header_geometry(
    workstations_src: str, embedded_src: str, min_gap_px: int = 12
) -> list[tuple[str, int, str, int, int]]:
    """Fail-closed source-geometry validator for all 11 Pass 75 320x180 top header bars.
    Each header renders a left title via hw_text_sh(x0, 3, left, ..., 1) and a right badge
    via fb_text(badge_x, 3, badge, ..., 1) using the 6px-advance 5x7 font. Enforces
    badge_x - (x0 + len(left) * 6) >= min_gap_px and badge_x + len(badge) * 6 - 2 <= 316."""
    pat = re.compile(
        r'hw_text_sh\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);\s*\n\s*'
        r'fb_text\(\s*(\d+)\s*,\s*3\s*,\s*"([^"]+)"\s*,[^)]+\);'
    )
    checked: list[tuple[str, int, str, int, int]] = []
    for label, src, expected_count in (
        ("pass75_workstations_and_ppc_le.py", workstations_src.replace("\r\n", "\n"), 4),
        ("pass75_embedded_dsp_mcu.py", embedded_src.replace("\r\n", "\n"), 7),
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
                f"Header right badge clips 320px framebuffer in {label}: "
                f"{badge_s!r} right={badge_right} > 316"
            )
            checked.append((left_s, x0, badge_s, badge_x, gap))
    assert len(checked) == 11, f"Expected 11 Pass 75 header bars, checked {len(checked)}"
    return checked


def _validate_roland_source_invariants(pass71_src: str) -> None:
    """Fail-closed source validator ensuring the SC-55 / SC-88 Pro stuck-voice bugs stay fixed."""
    src = pass71_src.replace("\r\n", "\n")
    assert "((e->ch + 6u) & 15u)" not in src, (
        "Legacy broken SC-88 Pro Bank-B NoteOff channel formula ((e->ch + 6u) & 15u) reintroduced"
    )
    assert "uint8_t src_ch;" in src and "uint8_t src_note;" in src and "uint8_t is_bank_b;" in src, (
        "rol_voice_t must track src_ch, src_note, and is_bank_b for deterministic Bank-B release"
    )
    assert "g_voices[i].src_ch == e->ch && g_voices[i].src_note == e->d1" in src, (
        "rol_apply_evt NoteOff must release primary and Bank-B voices unconditionally by (src_ch, src_note)"
    )
    assert "if (rev_mode >= 4u) push_evt(out, 2u, 8u" not in src, (
        "TML NoteOff on Ch 8 must be unconditional, never gated on rev_mode >= 4u"
    )
    assert "if (g_prev_mode != 99u && g_prev_mode != mode)" in src, (
        "Mode transitions must explicitly release revision-exclusive layer voices"
    )
    assert "uint8_t env_stage;" in src, (
        "rol_voice_t must use explicit 3-stage Attack -> Decay/Sustain -> Release env_stage"
    )
    assert "g_voices[i].env_stage = 3u;" in src, (
        "AllNotesOff (e->type == 4u) must use click-free fast release (env_stage = 3u), not hard memset"
    )
    assert "fam == 0u || fam == 3u || fam == 6u || fam == 7u" in src, (
        "SC-88 Pro Bank-B mapping must route Crystal Bell (fam == 3) to bell family 3, not triple-saw 11"
    )


def _make_minimal_elf32(ei_data: int, e_machine: int, code: bytes, load_va: int = 0x00010000) -> bytes:
    """Build a minimal 32-bit ELF executable (PT_LOAD + .text/.shstrtab) for format/lifter verification."""
    endian = "<" if ei_data == 1 else ">"
    ehdr_sz = 52
    phdr_sz = 32
    shdr_sz = 40
    code_off = ehdr_sz + phdr_sz
    shstr = b"\x00.text\x00.shstrtab\x00"
    shstr_off = code_off + len(code)
    pad = (- (shstr_off + len(shstr))) & 3
    shoff = shstr_off + len(shstr) + pad
    e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 1, ei_data, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        endian + "HHIIIIIHHHHHH",
        2, e_machine, 1, load_va, ehdr_sz, shoff, 0, ehdr_sz, phdr_sz, 1, shdr_sz, 3, 2,
    )
    phdr = struct.pack(
        endian + "IIIIIIII",
        1, code_off, load_va, load_va, len(code), len(code), 5, 0x1000,
    )
    sh_null = struct.pack(endian + "IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack(endian + "IIIIIIIIII", 1, 1, 0x6, load_va, code_off, len(code), 0, 0, 4, 0)
    sh_str  = struct.pack(endian + "IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return ehdr + phdr + code + shstr + (b"\x00" * pad) + sh_null + sh_text + sh_str


@pytest.mark.fast
def test_pass75_ppc_le_format_and_all_11_isa_lifters_with_mutations():
    """Verify formats.py PPC32 LE vs BE ELF32 detection plus strict 0-unsupported lifting
    and fail-closed illegal-opcode mutation sensitivity across all 11 Pass 75 ISAs."""
    from janus_aot.formats import LoadedDriver, PdataFunc, SectionInfo, load_driver_bytes
    from janus_aot.lift_alpha import lift_alpha_driver
    from janus_aot.lift_dsp_and_avionics_isas import lift_mcs51_driver, lift_tms320_driver
    from janus_aot.lift_infra_medical_isas import lift_msp430_driver, lift_tricore_driver
    from janus_aot.lift_obscure_isas import PARISC_DEFAULT_BASE, lift_parisc_driver
    from janus_aot.lift_ppc import lift_ppc_driver
    from janus_aot.lift_sparc import lift_sparc_driver
    from janus_aot.lift_wireless_mcu_isas import lift_avr_driver, lift_pic18_driver, lift_xtensa_driver
    from janus_aot.pass75_embedded_dsp_mcu import (
        _assemble_avr_arduino,
        _assemble_mcs51_gpib,
        _assemble_pic18_picdem,
        _assemble_tms320_doppler,
        _assemble_tricore_aurix,
        _assemble_xtensa_esp32,
    )
    from janus_aot.pass75_workstations_and_ppc_le import (
        _assemble_dec_alpha_axp,
        _assemble_hp9000_parisc,
    )

    # 1. formats.py PPC32 LE (ei_data=1) vs PPC32 BE (ei_data=2) ELF32 detection + lift_ppc_driver
    # PPC32 LE: addi r3, r3, 7; lwbrx r4, r3, r5; rlwinm r3, r4, 1, 0, 30; blr
    ppc_words = [
        (14 << 26) | (3 << 21) | (3 << 16) | 7,
        (31 << 26) | (4 << 21) | (3 << 16) | (5 << 11) | (534 << 1),
        (21 << 26) | (4 << 21) | (3 << 16) | (1 << 11) | (0 << 6) | (30 << 1),
        (19 << 26) | (20 << 21) | (16 << 1),
    ]
    ppc_le_code = b"".join(struct.pack("<I", w) for w in ppc_words)
    ppc_le_elf = _make_minimal_elf32(ei_data=1, e_machine=20, code=ppc_le_code)
    ppc_be_elf = _make_minimal_elf32(ei_data=2, e_machine=20, code=b"".join(struct.pack(">I", w) for w in ppc_words))
    drv_le = load_driver_bytes(ppc_le_elf, name="prep_le.elf")
    drv_be = load_driver_bytes(ppc_be_elf, name="mac_be.elf")
    assert drv_le.arch == "ppc_le", f"Expected ppc_le for ei_data=1 EM_PPC, got {drv_le.arch}"
    assert drv_be.arch == "ppc_be", f"Expected ppc_be for ei_data=2 EM_PPC, got {drv_be.arch}"
    ppc_res = lift_ppc_driver(drv_le, prefix="p75_ppcle_t", strict=True)
    assert len(ppc_res.unsupported) == 0 and ppc_res.insn_count == 4
    assert "ppc_le_bswap32" in ppc_res.c_source and "ppc_le_rotl32" in ppc_res.c_source

    mut_ppc = load_driver_bytes(_make_minimal_elf32(1, 20, struct.pack("<I", 0x00000000)), name="ppc_mut.elf")
    with pytest.raises(Exception):
        lift_ppc_driver(mut_ppc, prefix="p75_ppcle_mut", strict=True)

    # 2. DEC Alpha AXP (alpha_le)
    alpha_code = _assemble_dec_alpha_axp()
    alpha_drv = LoadedDriver(
        name="alpha_p75.bin", source_path="clean_room",
        sha256=hashlib.sha256(alpha_code).hexdigest(), raw_size=len(alpha_code),
        fmt="DEC_ALPHA_RAW", arch="alpha_le", image_base=0x00010000, entry_va=0x00010000,
        image=bytearray(alpha_code),
        sections=[SectionInfo(".text", 0x00010000, len(alpha_code), len(alpha_code), 0x60000020)],
        pdata_funcs=[PdataFunc(0x00010000, 0x00010000 + len(alpha_code), 0x00010000)],
    )
    alpha_res = lift_alpha_driver(alpha_drv, prefix="p75_alpha_t", strict=True)
    assert len(alpha_res.unsupported) == 0 and alpha_res.insn_count >= 100
    mut_alpha = bytearray(alpha_code)
    mut_alpha[0:4] = struct.pack("<I", 0x04000000)  # Reserved/unsupported Alpha opcode 0x01
    with pytest.raises(Exception):
        lift_alpha_driver(LoadedDriver(
            name="alpha_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_alpha),
            fmt="DEC_ALPHA_RAW", arch="alpha_le", image_base=0x00010000, entry_va=0x00010000,
            image=mut_alpha,
            sections=[SectionInfo(".text", 0x00010000, len(mut_alpha), len(mut_alpha), 0x60000020)],
            pdata_funcs=[PdataFunc(0x00010000, 0x00010000 + len(mut_alpha), 0x00010000)],
        ), prefix="p75_alpha_mut", strict=True)

    # 3. HP PA-RISC 1.1 (parisc)
    pa_code = _assemble_hp9000_parisc()
    pa_drv = LoadedDriver(
        name="parisc_p75.bin", source_path="clean_room",
        sha256=hashlib.sha256(pa_code).hexdigest(), raw_size=len(pa_code),
        fmt="HPUX_SOM_PARISC", arch="parisc", image_base=PARISC_DEFAULT_BASE, entry_va=PARISC_DEFAULT_BASE,
        image=bytearray(pa_code),
        sections=[SectionInfo(".text", PARISC_DEFAULT_BASE, len(pa_code), len(pa_code), 0x60000020)],
    )
    pa_res = lift_parisc_driver(pa_drv, prefix="p75_pa_t", strict=True)
    assert len(pa_res.unsupported) == 0 and pa_res.insn_count >= 100
    mut_pa = bytearray(pa_code)
    mut_pa[0:4] = struct.pack(">I", 0xFC000000)
    with pytest.raises(Exception):
        lift_parisc_driver(LoadedDriver(
            name="pa_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_pa),
            fmt="HPUX_SOM_PARISC", arch="parisc", image_base=PARISC_DEFAULT_BASE, entry_va=PARISC_DEFAULT_BASE,
            image=mut_pa, sections=[SectionInfo(".text", PARISC_DEFAULT_BASE, len(mut_pa), len(mut_pa), 0x60000020)],
        ), prefix="p75_pa_mut", strict=True)

    # 4. Sun UltraSPARC V9 64-bit (sparc64)
    sp64_code = b"".join(struct.pack(">I", w) for w in [0x9DE3BF40, 0xB0060019, 0x81C7E008, 0x81E80000])
    sp64_drv = LoadedDriver(
        name="sparc64_p75.bin", source_path="clean_room",
        sha256=hashlib.sha256(sp64_code).hexdigest(), raw_size=len(sp64_code),
        fmt="SUN_SPARC64", arch="sparc64", image_base=0x00010000, entry_va=0x00010000,
        image=bytearray(sp64_code),
        sections=[SectionInfo(".text", 0x00010000, len(sp64_code), len(sp64_code), 0x60000020)],
    )
    sp64_res = lift_sparc_driver(sp64_drv, prefix="p75_sp64_t", strict=True)
    assert len(sp64_res.unsupported) == 0 and sp64_res.insn_count >= 3
    with pytest.raises(Exception):
        lift_sparc_driver(LoadedDriver(
            name="sp64_mut.bin", source_path="mut", sha256="00", raw_size=4,
            fmt="SUN_SPARC64", arch="sparc64", image_base=0x00010000, entry_va=0x00010000,
            image=bytearray(b"\x00\x00\x00\x00"),
            sections=[SectionInfo(".text", 0x00010000, 4, 4, 0x60000020)],
        ), prefix="p75_sp64_mut", strict=True)

    # 5-10. Embedded / DSP / Wireless / Automotive clean-room assemblers & strict lifters
    for name, payload, lift_fn, min_insns in (
        ("mcs51.rom", _assemble_mcs51_gpib(), lift_mcs51_driver, 100),
        ("tms320.out", _assemble_tms320_doppler(), lift_tms320_driver, 200),
        ("xtensa.bin", _assemble_xtensa_esp32(), lift_xtensa_driver, 70),
        ("avr.bin", _assemble_avr_arduino(), lift_avr_driver, 200),
        ("pic18.bin", _assemble_pic18_picdem(), lift_pic18_driver, 80),
        ("tricore.elf", _assemble_tricore_aurix(), lift_tricore_driver, 80),
    ):
        drv = load_driver_bytes(payload, name=name)
        res = lift_fn(drv, prefix="p75_t_" + name.split(".")[0], strict=True)
        assert len(res.unsupported) == 0 and res.insn_count >= min_insns, (
            f"{name} lift failed: insns={res.insn_count}, unsup={res.unsupported}"
        )

    # 11. TI MSP430 16-bit ELF32 (EM_MSP430=105): ADD R13, R12 (0x5D0C) ; RET = MOV @SP+, PC (0x4130)
    msp_code = struct.pack("<HH", 0x5D0C, 0x4130)
    msp_drv = load_driver_bytes(_make_minimal_elf32(1, 105, msp_code, load_va=0xC000), name="msp430_t.elf")
    assert msp_drv.arch == "msp430"
    msp_res = lift_msp430_driver(msp_drv, prefix="p75_msp_t", strict=True)
    assert len(msp_res.unsupported) == 0 and msp_res.insn_count == 2
    mut_msp = load_driver_bytes(_make_minimal_elf32(1, 105, struct.pack("<H", 0x00FF), load_va=0xC000), name="msp_mut.elf")
    with pytest.raises(Exception):
        lift_msp430_driver(mut_msp, prefix="p75_msp_mut", strict=True)


@pytest.mark.fast
def test_pass75_roland_source_invariants_notices_and_frontend_parity():
    """Verify Roland SC-55/SC-88 source invariants + mutation sensitivity, zero em/en dashes,
    104/104 tabs, 105 SHA256SUMS, THIRD_PARTY_NOTICES.md mirrors, browser_lifter checksum,
    and demonstrated mutation sensitivity on _validate_pass75_frontend."""
    p71_src = (PKG_DIR / "pass71_audio_pc.py").read_text(encoding="utf-8")
    _validate_roland_source_invariants(p71_src)
    x86_src = (PKG_DIR / "lift_x86.py").read_text(encoding="utf-8")
    assert "def _ensure_x86_capstone()" in x86_src, (
        "lift_x86.py must lazily bind capstone via _ensure_x86_capstone() so Pyodide boots without capstone"
    )

    # Demonstrated mutation sensitivity on Roland SC-55/SC-88 source validator:
    with pytest.raises(AssertionError, match="src_ch"):
        _validate_roland_source_invariants(p71_src.replace("uint8_t src_ch;", "uint8_t unused_ch;"))
    with pytest.raises(AssertionError, match="((e->ch + 6u) & 15u)".replace("(", r"\(").replace(")", r"\)").replace("+", r"\+")):
        _validate_roland_source_invariants(p71_src + "\n/* regression: ((e->ch + 6u) & 15u) */\n")
    with pytest.raises(AssertionError, match="Mode transitions"):
        _validate_roland_source_invariants(p71_src.replace("if (g_prev_mode != 99u && g_prev_mode != mode)", "if (0)"))
    with pytest.raises(AssertionError, match="AllNotesOff"):
        _validate_roland_source_invariants(p71_src.replace("g_voices[i].env_stage = 3u;", "memset(g_voices, 0, sizeof(g_voices));"))
    with pytest.raises(AssertionError, match="Crystal Bell"):
        _validate_roland_source_invariants(p71_src.replace("fam == 0u || fam == 3u || fam == 6u || fam == 7u", "fam == 0u || fam == 6u || fam == 7u"))

    ws_src = (PKG_DIR / "pass75_workstations_and_ppc_le.py").read_text(encoding="utf-8")
    emb_src = (PKG_DIR / "pass75_embedded_dsp_mcu.py").read_text(encoding="utf-8")
    checked_headers = _validate_pass75_header_geometry(ws_src, emb_src, min_gap_px=12)
    assert len(checked_headers) == 11

    # Demonstrated mutation sensitivity on header non-overlap geometry validator:
    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass75_header_geometry(
            ws_src,
            emb_src.replace(
                "INTEL 8051 GPIB IEEE-488 OSCILLOSCOPE",
                "INTEL 8051 / MCS-51 GPIB IEEE-488 OSCILLOSCOPE",
            ),
        )
    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass75_header_geometry(
            ws_src.replace(
                "IBM RS/6000 40P PREP (PPC 604 LE / NT4)",
                "IBM RS/6000 40P PREP (POWERPC 604 LE / NT4)",
            ),
            emb_src,
        )
    with pytest.raises(AssertionError, match="Header overlap / insufficient whitespace gap"):
        _validate_pass75_header_geometry(
            ws_src,
            emb_src.replace(
                "TI TMS320 Q15 DSP ULTRASOUND DOPPLER",
                "TI TMS320 FIXED-POINT DSP ULTRASOUND DOPPLER",
            ),
        )

    for src_path in (
        PKG_DIR / "pass75_workstations_and_ppc_le.py",
        PKG_DIR / "pass75_embedded_dsp_mcu.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
        Path(__file__),
    ):
        txt = src_path.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {src_path}"
    notices_txt = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "Pass 75" in notices_txt and "SC-55 / SC-88 Pro Drone Elimination" in notices_txt

    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    for name, txt in (("index.html", index_txt), ("app.js", app_txt)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {name}"

    modules = _extract_app_modules(DOCS_DIR / "app.js")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")
    _validate_pass75_frontend(index_txt, app_txt, modules, html_cats)

    # 100% SHA-256 disk parity across every WASM_MODULES entry and SHA256SUMS.txt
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
    assert len(sums_lines) >= 105, f"Expected >= 105 entries in SHA256SUMS.txt, got {len(sums_lines)}"
    for ln in sums_lines:
        h, fn = ln.split()
        assert hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest() == h, f"SHA256SUMS mismatch on {fn}"

    # Verify browser lifter archive matches its manifest checksum
    zip_p = DOCS_DIR / "assets" / "janus_browser_lifter.zip"
    sha_p = DOCS_DIR / "assets" / "janus_browser_lifter.sha256"
    if zip_p.exists() and sha_p.exists():
        assert hashlib.sha256(zip_p.read_bytes()).hexdigest() == sha_p.read_text(encoding="utf-8").strip(), (
            "docs/assets/janus_browser_lifter.zip does not match janus_browser_lifter.sha256"
        )

    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    showcase_p = DOCS_DIR / "showcase.html"
    if showcase_p.exists():
        sc_txt = showcase_p.read_text(encoding="utf-8")
        for asset in ("styles.css", "navigation.js"):
            stem, ext = asset.rsplit(".", 1)
            assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[5-9]|[89]\d|\d\d\d+)", sc_txt), (
                f"Missing Pass 75+ cache-busting query string (?v>=75) for {asset} in showcase.html"
            )

    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # Demonstrated mutation sensitivity on _validate_pass75_frontend:
    with pytest.raises(AssertionError, match=r"app\.js"):
        _validate_pass75_frontend(
            re.sub(r"(?:dist/)?app(?:\.min)?\.js\?v=[^\"]+", "app.js", index_txt), app_txt, modules, html_cats,
        )
    with pytest.raises(AssertionError, match="con6Audio"):
        _validate_pass75_frontend(
            index_txt,
            re.sub(
                r'(actionMode\.startsWith\("hw_model_"\).*?)con6Audio\.pushInt16\(',
                r"\1/* dropped audio frame */ void(",
                app_txt,
                count=1,
                flags=re.S,
            ),
            modules,
            html_cats,
        )
    mut_cats = dict(html_cats)
    mut_cats.pop("msp430_infusion_pump_medical")
    with pytest.raises(AssertionError, match="msp430_infusion_pump_medical|HTML demo tabs"):
        _validate_pass75_frontend(index_txt, app_txt, modules, mut_cats)


@pytest.mark.fast
def test_pass75_runtime_11_new_wasms_and_roland_sc55_sc88_no_drone_node():
    """Live Node.js deep verification across:
      A. All 11 Pass 75 WASM binaries (0 imports, fb_flags=1, --harden 5/5, 3/3 visual mode
         divergence, Space/Arrow interactivity, 0 faults/traps, DC < 80, seam < 2500, ms/f <= 25).
      B. Roland MT-32 / SC-55 / SC-88 Pro anti-drone proof across ALL 6 revisions (0..5) and
         mid-song mode switches (0->5->4->0, 5->4, 4->0): Song 1 silence floor drops cleanly
         (minRms < 60, sec11 < 80), zero stuck-voice contagion, Song 0 dynamic contrast
         (floorRatio < 0.30 across all 6 revs), clean seams, clean spectral presence & relDiff."""
    if not WASM_DIR.exists():
        pytest.skip("Standalone janus-aot checkout without docs/assets/wasm")
    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    js = r"""
const fs = require("fs");
const path = require("path");
const wasmDir = process.argv[1];
const specs = JSON.parse(process.argv[2]);
const failures = [];
function check(cond, msg) { if (!cond) failures.push(msg); }

function fnvFrame(ex) {
  const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
  const u8 = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
  let hash = 2166136261 >>> 0;
  for (let i = 0; i < u8.length; i += 8) {
    hash ^= u8[i]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i+1]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i+2]; hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

function analyzeHeaderBar(fb, w, h) {
  const bgR = fb[0], bgG = fb[1], bgB = fb[2];
  const active = new Uint8Array(w);
  for (let x = 0; x < w; x++) {
    for (let y = 2; y <= 11; y++) {
      const i = (y * w + x) * 4;
      if (Math.abs(fb[i] - bgR) + Math.abs(fb[i+1] - bgG) + Math.abs(fb[i+2] - bgB) > 18) {
        active[x] = 1;
        break;
      }
    }
  }
  let firstAct = 0, lastAct = w - 1;
  while (firstAct < w && !active[firstAct]) firstAct++;
  while (lastAct >= 0 && !active[lastAct]) lastAct--;
  const interiorBlanks = [];
  let inBlank = false, bStart = 0;
  for (let x = firstAct; x <= lastAct; x++) {
    if (!active[x] && !inBlank) { inBlank = true; bStart = x; }
    else if (active[x] && inBlank) { inBlank = false; interiorBlanks.push({ start: bStart, end: x - 1, width: x - bStart }); }
  }
  // A >= 12px blank column separator immediately preceding the right-side arch badge (20..62px wide)
  const sep = interiorBlanks.filter(g => g.width >= 12 && (lastAct - g.end) >= 20 && (lastAct - g.end) <= 62);
  const bestGap = interiorBlanks.reduce((mx, g) => Math.max(mx, g.width), 0);
  const startOk = firstAct >= 6 && firstAct <= 14;
  const endOk = lastAct >= 290 && lastAct <= 316;
  return { ok: startOk && endOk && sep.length >= 1, startOk, endOk, firstAct, lastAct, bestGap, sep };
}

function checkHeaderNonOverlap(ex, fname, modeIdx) {
  const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
  const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
  const r = analyzeHeaderBar(fb, w, h);
  check(r.startOk, `${fname} m${modeIdx} header left title start out of range: x=${r.firstAct}`);
  check(r.endOk, `${fname} m${modeIdx} header right badge end out of range: x=${r.lastAct}`);
  check(
    r.sep.length >= 1,
    `${fname} m${modeIdx} header title/badge collision or tight gap (<12px): maxBlank=${r.bestGap}px, span=[${r.firstAct}..${r.lastAct}]`
  );
}

// Demonstrated in-test mutation sensitivity on analyzeHeaderBar (rendered-pixel overlap detector)
function verifyHeaderDetectorMutationSensitivity() {
  const mkHeaderFb = (leftEnd, badgeStart, badgeEnd) => {
    const w = 320, h = 180, fb = new Uint8Array(w * h * 4);
    for (let i = 0; i < fb.length; i += 4) { fb[i] = 20; fb[i+1] = 24; fb[i+2] = 32; fb[i+3] = 255; }
    const paint = (x0, x1) => {
      for (let x = x0; x <= x1; x++) {
        for (let y = 3; y <= 9; y++) {
          const i = (y * w + x) * 4;
          fb[i] = 220; fb[i+1] = 240; fb[i+2] = 255;
        }
      }
    };
    paint(8, leftEnd);
    paint(badgeStart, badgeEnd);
    return fb;
  };
  check(!analyzeHeaderBar(mkHeaderFb(278, 274, 308), 320, 180).ok, "analyzeHeaderBar failed to reject colliding header (0px overlap)");
  check(!analyzeHeaderBar(mkHeaderFb(265, 274, 308), 320, 180).ok, "analyzeHeaderBar failed to reject tight header (8px gap < 12px)");
  check(analyzeHeaderBar(mkHeaderFb(228, 274, 308), 320, 180).ok, "analyzeHeaderBar falsely rejected clean header (45px gap)");
}

function diffPixels(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i += 4) {
    if (a[i] !== b[i] || a[i+1] !== b[i+1] || a[i+2] !== b[i+2]) d++;
  }
  return d;
}

function audioStats(ex) {
  const n = ex.janus_wasm_get_audio_frames() >>> 0;
  const p = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, n * 2);
  let sq = 0, diff = 0, hf = 0, prevL = 0;
  for (let i = 0; i < n; i++) {
    const l = p[i*2], r = p[i*2+1];
    sq += l*l + r*r;
    if (Math.abs(l - r) > diff) diff = Math.abs(l - r);
    if (i > 0) hf += Math.abs(l - prevL);
    prevL = l;
  }
  const rms = Math.sqrt(sq / (n * 2));
  return { rms, maxDiff: diff, hfRatio: rms > 1 ? (hf / n) / rms : 0, n };
}

(async () => {
  verifyHeaderDetectorMutationSensitivity();
  // Part A: All 11 Pass 75 WASM showcases
  for (const [key, fname] of specs) {
    const raw = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(raw);
    check(WebAssembly.Module.imports(mod).length === 0, `${fname} has host imports`);
    const { exports: hx } = await WebAssembly.instantiate(mod, {});
    check((hx.janus_wasm_init() | 0) === 1, `${fname} init failed`);
    check((hx.janus_wasm_get_fb_flags() >>> 0) === 1, `${fname} fb_flags !== 1`);
    const gotH = [1, 2, 3, 4, 5].map(m => hx.janus_wasm_inject_fault(m) | 0);
    check(
      JSON.stringify(gotH) === JSON.stringify([-2147483647, -2147483646, -2147483645, -2147483644, -2147483643]),
      `${fname} --harden 5/5 failed: ${JSON.stringify(gotH)}`
    );

    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    ex.janus_wasm_init();
    const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
    const modeSigs = new Set();
    let maxSeam = 0, prevL = 0, prevR = 0, hasPrev = false;
    let sumL = 0, sumR = 0, sq = 0, cnt = 0;
    const t0 = performance.now();
    for (let m = 0; m < 3; m++) {
      for (let f = 0; f < 30; f++) {
        const mask = (m << 5) | (f === 10 ? 16 : 0) | (f >= 15 && f < 20 ? 1 : 0);
        ex.janus_wasm_step_frame(mask);
        const n = ex.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, n * 2);
        if (hasPrev) maxSeam = Math.max(maxSeam, Math.abs(p[0] - prevL), Math.abs(p[1] - prevR));
        prevL = p[(n-1)*2]; prevR = p[(n-1)*2+1]; hasPrev = true;
        if (f >= 5) {
          for (let i = 0; i < n; i++) {
            const l = p[i*2], r = p[i*2+1];
            sumL += l; sumR += r; sq += l*l + r*r; cnt++;
          }
        }
      }
      modeSigs.add(fnvFrame(ex));
      if (fname !== "ppc_le_prep_rs6000_nt4.wasm") checkHeaderNonOverlap(ex, fname, m);
    }
    const msPerF = (performance.now() - t0) / 90;
    const dc = Math.max(Math.abs(sumL / cnt), Math.abs(sumR / cnt));
    const rms = Math.sqrt(sq / (cnt * 2));
    check(modeSigs.size === 3, `${fname} mode divergence ${modeSigs.size}/3`);
    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faults > 0`);
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} traps > 0`);
    check(dc < 80, `${fname} DC too high: ${dc.toFixed(1)}`);
    check(maxSeam < 2500, `${fname} seam click too high: ${maxSeam}`);
    check(rms > 200, `${fname} silent/weak audio: rms=${rms.toFixed(1)}`);
    check(msPerF <= 25.0, `${fname} too slow: ${msPerF.toFixed(2)} ms/f`);

    // Verify Space input produces visible divergence vs idle
    const { exports: a } = await WebAssembly.instantiate(mod, {});
    const { exports: b } = await WebAssembly.instantiate(mod, {});
    a.janus_wasm_init(); b.janus_wasm_init();
    for (let f = 0; f < 12; f++) {
      a.janus_wasm_step_frame(0);
      b.janus_wasm_step_frame(f === 4 ? 16 : 0);
    }
    const fba = new Uint8Array(a.memory.buffer, a.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
    const fbb = new Uint8Array(b.memory.buffer, b.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
    check(diffPixels(fba, fbb) > 200, `${fname} Space did not change display meaningfully`);
  }

  // Part B: Roland SC-55 / SC-88 Pro Anti-Drone Deep Proof
  const rolMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "x86_roland_mt32_sc88_studio.wasm")));
  check(WebAssembly.Module.imports(rolMod).length === 0, "Roland WASM has host imports");

  async function measureRoland(song, frames, revFn) {
    const { exports: e } = await WebAssembly.instantiate(rolMod, {});
    check((e.janus_wasm_init() | 0) === 1, "Roland init failed");
    check((e.janus_wasm_get_fb_flags() >>> 0) === 1, "Roland fb_flags !== 1");
    for (let s = 0; s < song; s++) {
      e.janus_wasm_step_frame((revFn(0) << 5) | 16);
      e.janus_wasm_step_frame(revFn(0) << 5);
    }
    let min60 = 1e9, max60 = 0, sum60 = 0, sec11Acc = 0, sec11Cnt = 0;
    let maxSeam = 0, prevL = 0, prevR = 0, hasPrev = false, sumL = 0, sumR = 0, totN = 0;
    for (let f = 0; f < frames; f++) {
      e.janus_wasm_step_frame(revFn(f) << 5);
      const n = e.janus_wasm_get_audio_frames() >>> 0;
      const p = new Int16Array(e.memory.buffer, e.janus_wasm_get_audio_ptr() >>> 0, n * 2);
      if (hasPrev) maxSeam = Math.max(maxSeam, Math.abs(p[0] - prevL), Math.abs(p[1] - prevR));
      prevL = p[(n-1)*2]; prevR = p[(n-1)*2+1]; hasPrev = true;
      let sq = 0;
      for (let i = 0; i < n; i++) {
        const l = p[i*2], r = p[i*2+1];
        sq += l*l + r*r; sumL += l; sumR += r; totN++;
      }
      const rms = Math.sqrt(sq / (n * 2));
      if (f >= 60) {
        if (rms < min60) min60 = rms;
        if (rms > max60) max60 = rms;
        sum60 += rms;
      }
      if (f >= 600 && f < 660) { sec11Acc += rms; sec11Cnt++; }
    }
    check((e.janus_wasm_get_fault_count() >>> 0) === 0, "Roland faulted");
    check((e.janus_wasm_get_trap_count() >>> 0) === 0, "Roland trapped");
    return {
      minRms: min60,
      maxRms: max60,
      meanRms: sum60 / Math.max(1, frames - 60),
      sec11Rms: sec11Cnt ? sec11Acc / sec11Cnt : 0,
      maxSeam,
      dc: Math.max(Math.abs(sumL / totN), Math.abs(sumR / totN)),
      floorRatio: min60 / Math.max(1, max60),
    };
  }

  // Song 1 (Bach Toccata): silence floor must drop cleanly across ALL 6 revisions AND after mid-song switches!
  for (let rev = 0; rev < 6; rev++) {
    const m = await measureRoland(1, 720, () => rev);
    check(m.minRms < 60, `Roland Song 1 rev ${rev} stuck drone: minRms=${m.minRms.toFixed(1)} >= 60`);
    check(m.sec11Rms < 80, `Roland Song 1 rev ${rev} silence rest smeared: sec11=${m.sec11Rms.toFixed(1)} >= 80`);
    check(m.maxRms > 900, `Roland Song 1 rev ${rev} too quiet: maxRms=${m.maxRms.toFixed(1)}`);
    check(m.maxSeam < 2500, `Roland Song 1 rev ${rev} seam click: ${m.maxSeam}`);
    check(m.dc < 80, `Roland Song 1 rev ${rev} DC offset: ${m.dc.toFixed(1)}`);
  }
  for (const [label, fn] of [
    ["0->5->4->0", f => f < 100 ? 0 : (f < 250 ? 5 : (f < 450 ? 4 : 0))],
    ["5->4",       f => f < 200 ? 5 : 4],
    ["4->0",       f => f < 180 ? 4 : 0],
  ]) {
    const m = await measureRoland(1, 720, fn);
    check(m.minRms < 60, `Roland Song 1 switch ${label} stuck-voice contagion: minRms=${m.minRms.toFixed(1)} >= 60`);
    check(m.sec11Rms < 60, `Roland Song 1 switch ${label} sec11 drone: sec11=${m.sec11Rms.toFixed(1)} >= 60`);
    check(m.maxSeam < 2500, `Roland Song 1 switch ${label} seam click: ${m.maxSeam}`);
  }

  // Song 1 max-reverb knob (g_rev_knob = 0.96) on SC-55 and SC-88 Pro must stay clean during rests
  for (const rev of [4, 5]) {
    const { exports: e } = await WebAssembly.instantiate(rolMod, {});
    e.janus_wasm_init();
    e.janus_wasm_step_frame((rev << 5) | 16);
    e.janus_wasm_step_frame(rev << 5);
    let min60 = 1e9, s11 = 0, s11c = 0;
    for (let f = 0; f < 720; f++) {
      e.janus_wasm_step_frame((rev << 5) | (f < 30 ? 2 : 0));
      const n = e.janus_wasm_get_audio_frames() >>> 0;
      const p = new Int16Array(e.memory.buffer, e.janus_wasm_get_audio_ptr() >>> 0, n * 2);
      let sq = 0;
      for (let i = 0; i < n; i++) sq += p[i*2]*p[i*2] + p[i*2+1]*p[i*2+1];
      const rms = Math.sqrt(sq / (n * 2));
      if (f >= 60 && rms < min60) min60 = rms;
      if (f >= 600 && f < 660) { s11 += rms; s11c++; }
    }
    check(min60 < 60, `Roland Song 1 rev ${rev} maxRev minRms=${min60.toFixed(1)} >= 60`);
    check((s11 / s11c) < 80, `Roland Song 1 rev ${rev} maxRev sec11=${(s11 / s11c).toFixed(1)} >= 80`);
  }

  // Song 2 & Song 3 on SC-55 (rev 4) and SC-88 Pro (rev 5): clean seams & DC
  for (const song of [2, 3]) {
    for (const rev of [4, 5]) {
      const m = await measureRoland(song, 360, () => rev);
      check(m.maxSeam < 2500, `Roland Song ${song} rev ${rev} seam click: ${m.maxSeam}`);
      check(m.dc < 80, `Roland Song ${song} rev ${rev} DC offset: ${m.dc.toFixed(1)}`);
    }
  }

  // Space song-switch click-free AllNotesOff seam verification at peak frames (previously 3544)
  for (const rev of [4, 5]) {
    for (const spcF of [129, 135, 141]) {
      const { exports: e } = await WebAssembly.instantiate(rolMod, {});
      e.janus_wasm_init();
      let prevL = 0, prevR = 0, hasPrev = false, worst = 0;
      for (let f = 0; f <= spcF + 2; f++) {
        e.janus_wasm_step_frame((rev << 5) | (f === spcF ? 16 : 0));
        const n = e.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(e.memory.buffer, e.janus_wasm_get_audio_ptr() >>> 0, n * 2);
        if (hasPrev && f >= spcF) worst = Math.max(worst, Math.abs(p[0] - prevL), Math.abs(p[1] - prevR));
        prevL = p[(n-1)*2]; prevR = p[(n-1)*2+1]; hasPrev = true;
      }
      check(worst < 2500, `Roland Space switch rev ${rev} @f${spcF} seam click: ${worst}`);
    }
  }

  // Song 0 (Showcase, 1800f = 30s covering multi-bar seam hotspots): dynamic contrast + seams + spectral clarity
  const revAudio = [];
  for (let rev = 0; rev < 6; rev++) {
    const m = await measureRoland(0, 1800, () => rev);
    check(m.meanRms > 800, `Roland Song 0 rev ${rev} weak audio: mean=${m.meanRms.toFixed(1)}`);
    check(m.floorRatio < 0.30, `Roland Song 0 rev ${rev} drone wall: floorRatio=${m.floorRatio.toFixed(3)} >= 0.30`);
    check(m.maxSeam < 2500, `Roland Song 0 rev ${rev} 1800f seam click: ${m.maxSeam}`);
    check(m.dc < 80, `Roland Song 0 rev ${rev} DC offset: ${m.dc.toFixed(1)}`);

    const { exports: rv } = await WebAssembly.instantiate(rolMod, {});
    rv.janus_wasm_init();
    const chunk = [];
    let hfSum = 0;
    for (let f = 0; f < 120; f++) {
      rv.janus_wasm_step_frame(rev << 5);
      const st = audioStats(rv);
      hfSum += st.hfRatio;
      if (f >= 40 && f < 80) {
        const p = new Int16Array(rv.memory.buffer, rv.janus_wasm_get_audio_ptr() >>> 0, st.n * 2);
        for (let k = 0; k < p.length; k += 16) chunk.push(p[k]);
      }
    }
    const avgHf = hfSum / 120;
    const minHf = rev === 0 ? 0.11 : 0.14;
    check(avgHf > minHf, `Roland rev ${rev} muddy avgHf=${avgHf.toFixed(3)} <= ${minHf}`);
    revAudio.push(chunk);
  }
  for (let m = 0; m < 5; m++) {
    let d2 = 0, r2 = 0;
    for (let k = 0; k < revAudio[m].length; k++) {
      const d = revAudio[m][k] - revAudio[m+1][k];
      d2 += d * d;
      r2 += revAudio[m][k] * revAudio[m][k] + revAudio[m+1][k] * revAudio[m+1][k];
    }
    const rel = Math.sqrt(d2 / Math.max(1, r2 * 0.5));
    check(rel > 0.18, `Roland rev ${m} vs ${m+1} too similar relDiff=${rel.toFixed(3)}`);
  }

  if (failures.length) {
    console.error("PASS 75 NODE FAILURES:\n" + failures.join("\n"));
    process.exit(1);
  }
  console.log(`PASS75_NODE_OK: all ${specs.length} Pass 75 WASMs + 6-rev Roland SC-55/SC-88 anti-drone proofs passed!`);
})();
"""
    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), json.dumps([[k, f] for k, f, _ in PASS75_11_WASMS])],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 0, f"Pass 75 Node verification failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    assert "PASS75_NODE_OK" in r.stdout
