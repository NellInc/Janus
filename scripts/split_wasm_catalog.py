#!/usr/bin/env python3
"""Split `docs/js/wasm_catalog.js` (344 KB) into a slim eager startup catalog
(`docs/js/wasm_catalog_core.js`, ~48 KB) and a lazy-loaded prose/details bundle
(`docs/data/wasm_catalog_details.json`, ~245 KB) for <350 KB eager JS boot.

Guarantees lossless reconstruction: merging `wasm_catalog_core.js` +
`wasm_catalog_details.json` reproduces every key and field of `wasm_catalog.js`
byte-for-byte in JavaScript object equality.

License: Apache-2.0
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
SRC_CATALOG = DOCS_DIR / "js" / "wasm_catalog.js"
OUT_CORE = DOCS_DIR / "js" / "wasm_catalog_core.js"
OUT_DETAILS = DOCS_DIR / "data" / "wasm_catalog_details.json"

# Fields kept eagerly for all 139 entries so boot, drawer filter/search, and
# SHA-256 verification work synchronously without blocking first paint.
EAGER_FIELDS = (
    "url",
    "sha256",
    "provenance",
    "title",
    "mode",
    "codec",
    "audioLowpassHz",
    "audioGain",
    "holdPulse",
    "connectedPad",
    "defaultFilter",
    "modelButtons",
)

# Default landing demo stays 100% inline so frame-0 paint has zero text pop-in.
FULL_INLINE_KEYS = frozenset({"directx_9_10_11_12"})


def _classify_demo(key: str, spec: dict, cat: str) -> dict:
    title = str(spec.get("title", ""))
    desc = str(spec.get("desc", ""))
    hist = str(spec.get("history", ""))
    tag = str(spec.get("consoleTag", ""))
    mode = str(spec.get("mode", ""))
    hay = f"{key} {title} {desc} {tag}".lower()
    era_hay = f"{title} {hist} {desc}".lower()

    yrs = [int(y) for y in re.findall(r"\b(18\d\d|19\d\d|20[0-2]\d)\b", era_hay)]
    first_yr = yrs[0] if yrs else 0
    if 0 < first_yr < 1970:
        era = "pre1970"
    elif 1970 <= first_yr < 1980:
        era = "1970s"
    elif 1980 <= first_yr < 1990:
        era = "1980s"
    elif 1990 <= first_yr < 2000:
        era = "1990s"
    elif 2000 <= first_yr < 2010:
        era = "2000s"
    elif first_yr >= 2010:
        era = "2010s_plus"
    elif re.search(r"babbage|bombe|setun|apollo|system/360|s360", hay):
        era = "pre1970"
    elif re.search(r"pdp11|vax|cray|alto|2600|cpm|altair|apple ii", hay):
        era = "1970s"
    elif re.search(r"nes|c64|bbc|amiga|msx|genesis|game boy|vectrex|mac|pc engine|adlib|mt-32|i860|transputer|cm-2|symbolics|iapx", hay):
        era = "1980s"
    elif re.search(r"ps1|n64|saturn|dreamcast|snes|3do|jaguar|cd-i|pippin|pocketstation|virtual boy|neogeo|glide|voodoo|reelmagic|awe|gus|sc-55|sc-88|second reality|doom|win98|win31|palm", hay):
        era = "1990s"
    elif re.search(r"ps2|ps3|xbox|gamecube|wii|gba|psp|nintendo ds|itanium|farbrausch", hay):
        era = "2000s"
    else:
        era = "2010s_plus"

    if re.search(r"x86|x64|8088|i386|win64|win31|win98|dos|directx|physx|glide|voodoo|adlib|awe|gus|roland|reelmagic|doom|second_reality|farbrausch|mda_jx10|alpine_bc|alpine_jq|alpine_lua|alpine_sqlite|alpine_zstd|alpine_libpng|alpine_x64|macos_minisign", hay):
        isa = "x86_x64"
    elif re.search(r"arm64|arm32|armv7|arm7|arm9|arm60|switch|gba|pocketstation|3do|archimedes|symbian|nintendo_ds|ios_|alpine_gzip|alpine_armv7|win64_minisign_arm64", hay):
        isa = "arm_arm64"
    elif re.search(r"mips|ppc|powerpc|sparc|ps1|ps2|ps3|psp|n64|gamecube|wii|xbox360|pippin|sgi_indy|sun_|rs6000", hay):
        isa = "mips_ppc_sparc"
    elif re.search(r"m68k|68000|68030|68070|6809|6502|6507|65c816|2a03|z80|sm83|huc6280|genesis|amiga|neogeo|jaguar|cd-i|palm|nextcube|atari|c64|bbc|apple2|nes|snes|msx|zx_spectrum|amstrad|x68000|vectrex|pce_|tobu|cpm80|master_system", hay):
        isa = "m68k_6502_z80"
    elif re.search(r"riscv|s390x|sys360|pdp11|cray1", hay):
        isa = "riscv_s390x_pdp11"
    else:
        isa = "dsp_mcu_esoteric"

    is_game = (
        mode in ("doomgeneric_freedoom", "gba_arkanoid", "neogeo_skylance", "tobu_gameboy")
        or bool(re.search(r"tetris|invaders|breakout|2048|crater|anarch|coin dash|vbeat|chroma|4tris|c0man|fallingblocks|brick-out|skylance|tobu|freedoom|arkanoid|onslaught|minesweeper|maze war|thwaite|breathing earth", hay))
    )
    is_audio = (
        cat == "soundcards"
        or mode == "mda_jx10"
        or bool(re.search(r"roland|adlib|opl|gus|ultrasound|awe32|awe64|dx7|pi32v2|fm-1|synth|sid|ym2612|ym2149|sn76489", hay))
    )
    is_gpu_3d = (
        cat == "pcgpu"
        or mode in ("directx_9_10_11_12", "ps5_prospero_3d", "ps4_orbis_gnm_3d", "ps3_rsxkit_3d", "ps2_cubes_3d", "second_reality", "farbrausch_ktg_v2", "x64_sdl2")
        or bool(re.search(r"3d|webgl|glide|voodoo|verite|cuda|physx|iris gl|creator3d|directx|rdna|gnm|rsx|xenos|nv2a|ampere|tegra|superfx|i860", hay))
    )
    if is_game:
        demo_type = "game"
    elif is_audio:
        demo_type = "audio"
    elif is_gpu_3d:
        demo_type = "gpu_3d"
    else:
        demo_type = "systems_cli"
    return {"era": era, "isa": isa, "demoType": demo_type}


def main() -> int:
    if not SRC_CATALOG.is_file():
        raise SystemExit(f"Missing {SRC_CATALOG}")

    raw_json = subprocess.check_output(
        [
            "node",
            "-e",
            (
                "const fs=require('fs'), vm=require('vm');"
                "const sb={window:{}};"
                "vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'), sb);"
                "process.stdout.write(JSON.stringify(sb.window.JANUS_WASM_MODULES));"
            ),
            str(SRC_CATALOG),
        ],
        text=True,
    )
    modules: dict[str, dict] = json.loads(raw_json)

    # Extract category mapping from docs/index.html for pre-classified filters
    idx_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    cat_by_key = {
        m.group(1): m.group(2)
        for m in re.finditer(r'data-wasm="([^"]+)"\s+data-wasm-cat="([^"]+)"', idx_txt)
    }

    core: dict[str, dict] = {}
    details: dict[str, dict] = {}
    for key, spec in modules.items():
        if key in FULL_INLINE_KEYS:
            c_entry = dict(spec)
            d_entry: dict = {}
        else:
            c_entry = {}
            d_entry = {}
            for fk, fv in spec.items():
                if fk in EAGER_FIELDS:
                    c_entry[fk] = fv
                elif fk == "file" and spec.get("url", "").endswith("/" + str(fv)):
                    continue
                else:
                    d_entry[fk] = fv
        cls = _classify_demo(key, spec, cat_by_key.get(key, ""))
        c_entry["_era"] = cls["era"]
        c_entry["_isa"] = cls["isa"]
        c_entry["_type"] = cls["demoType"]
        core[key] = c_entry
        if d_entry:
            details[key] = d_entry

    # Verify zero em/en dashes
    details_json = json.dumps(details, separators=(",", ":"), ensure_ascii=True) + "\n"
    core_json = json.dumps(core, separators=(",", ":"), ensure_ascii=True)
    core_js = (
        "/* JANUS-AOT Slim Startup Demo Catalog (auto-generated by scripts/split_wasm_catalog.py).\n"
        " * Full prose descriptions, histories, instructions, credits, and presets hydrate lazily\n"
        " * from docs/data/wasm_catalog_details.json after first paint.\n"
        " */\n"
        "(function () {\n"
        '  "use strict";\n'
        f"  const WASM_MODULES = {core_json};\n"
        "  for (const s of Object.values(WASM_MODULES)) {\n"
        '    if (!s.file && s.url) s.file = s.url.split("/").pop();\n'
        "  }\n"
        "  window.JANUS_WASM_MODULES = WASM_MODULES;\n"
        "  window.JANUS_WASM_CATALOG_SLIM = true;\n"
        "})();\n"
    )
    if "\u2014" in core_js or "\u2013" in core_js or "\u2014" in details_json or "\u2013" in details_json:
        raise SystemExit("ERROR: em/en dash found in split catalog outputs")

    OUT_CORE.write_text(core_js, encoding="utf-8")
    OUT_DETAILS.parent.mkdir(parents=True, exist_ok=True)
    OUT_DETAILS.write_text(details_json, encoding="utf-8")

    # Lossless roundtrip assertion via Node
    check_js = (
        "const fs=require('fs'), vm=require('vm');"
        "const sb1={window:{}}, sb2={window:{}};"
        "vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'), sb1);"
        "vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'), sb2);"
        "const det=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));"
        "const orig=sb1.window.JANUS_WASM_MODULES, merged=sb2.window.JANUS_WASM_MODULES;"
        "for (const [k, d] of Object.entries(det)) Object.assign(merged[k], d);"
        "for (const k of Object.keys(orig)) {"
        "  for (const [fk, fv] of Object.entries(orig[k])) {"
        "    if (JSON.stringify(merged[k][fk]) !== JSON.stringify(fv)) {"
        "      throw new Error('Mismatch on ' + k + '.' + fk);"
        "    }"
        "  }"
        "}"
        "console.log('ROUNDTRIP_OK', Object.keys(orig).length);"
    )
    subprocess.run(["node", "-e", check_js, str(SRC_CATALOG), str(OUT_CORE), str(OUT_DETAILS)], check=True)

    core_b = OUT_CORE.read_bytes()
    det_b = OUT_DETAILS.read_bytes()
    report = {
        "entries": len(modules),
        "src_wasm_catalog_bytes": SRC_CATALOG.stat().st_size,
        "wasm_catalog_core_bytes": len(core_b),
        "wasm_catalog_core_gzip_bytes": len(gzip.compress(core_b, 9)),
        "wasm_catalog_details_bytes": len(det_b),
        "wasm_catalog_details_gzip_bytes": len(gzip.compress(det_b, 9)),
        "eager_bytes_saved": SRC_CATALOG.stat().st_size - len(core_b),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
