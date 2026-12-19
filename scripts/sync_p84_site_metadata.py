#!/usr/bin/env python3
"""JANUS Pass 84: Synchronize Site Metadata, Provenance Pills, SHA-256 Digests,
THIRD_PARTY_NOTICES.md (all 5 mirrors), Manifests, and Offline Bundle.

Updates:
  1. `docs/app.js`: Updates `sha256` and file size in `meta` for EVERY `.wasm` in
     `docs/assets/wasm/`, and upgrades all 27 Wave-1 demos from `clean_room` to
     `upstream_source` with exact upstream credits, URLs, and permissive licenses.
  2. `docs/index.html`, `explainer.html`, `paper.html`, `showcase.html`:
     Updates `#demo-prov-pills` counts (52 Upstream Binary / 76 Upstream Source /
     11 Clean-Room) and bumps `?v=83` -> `?v=84` cache-busters.
  3. `THIRD_PARTY_NOTICES.md`: Appends Pass 84 Wave 1 permissive upstream notices
     (strictly zero em/en dashes) covering all 27 upgraded demos, and mirrors
     byte-for-byte to all 5 notice paths (`Janus/THIRD_PARTY_NOTICES.md`,
     `Janus/docs/THIRD_PARTY_NOTICES.md`, `Janus/janus_aot/THIRD_PARTY_NOTICES.md`,
     `janus-aot/THIRD_PARTY_NOTICES.md`, and `PA/.../THIRD_PARTY_NOTICES.md`).
  4. Regenerates `docs/assets/wasm/SHA256SUMS.txt`, `docs/data/catalog_manifest.json`,
     `docs/data/cat_*.json`, and `docs/dist/app.offline.js`.

License: Apache-2.0
"""
from __future__ import annotations

import gzip
import hashlib
from pathlib import Path
import re
import subprocess
import sys
from typing import Dict, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

# Exact 27 Pass 84 Wave-1 Permissive Upstream Upgrades
WAVE1_META: Dict[str, Tuple[str, str, str, str]] = {
    # key: (wasm_file, credit, creditUrl, creditLicense)
    "directx_9_10_11_12": (
        "win64_directx_9_10_11_12.wasm",
        "Microsoft DirectX-Graphics-Samples (HelloTriangle HLSL + MiniEngine MathCommon.h) + JANUS DXBC/WebGL2 Bridge",
        "https://github.com/microsoft/DirectX-Graphics-Samples",
        "MIT",
    ),
    "saturn_sh2_vdp1_3d": (
        "sh2_saturn_vdp1_quads_3d.wasm",
        "Johannes Fetz (Jo Sega Saturn Engine jo_math.c) & buhman/saturn-examples (cube.cpp / raytracing.cpp)",
        "https://github.com/johannes-fetz/joengine",
        "BSD-3-Clause / MIT",
    ),
    "jieli_pi32v2_fm1_synth": (
        "pi32v2_jieli_fm1_pocket_synth.wasm",
        "Google Music Synthesizer for Android (MSFA DX7 sin.cc / exp2.cc) + JANUS JieLi Pi32v2 ELF32",
        "https://github.com/google/music-synthesizer-for-android",
        "Apache-2.0",
    ),
    "sgi_indy_mips_iris_gl": (
        "mips_be_sgi_indy_iris_gl.wasm",
        "Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c)",
        "https://gitlab.freedesktop.org/mesa/demos",
        "MIT / Public Domain / Zlib",
    ),
    "nextcube_m68k_dps_www": (
        "m68k_nextcube_dps_dsp56k.wasm",
        "Sean Barrett (nothings/stb stb_truetype.h), Tristan Grimmer (ProggyClean.ttf) & Mark Adler (zlib)",
        "https://github.com/nothings/stb",
        "MIT / Zlib",
    ),
    "sun_sparcstation_gx_v8": (
        "sparc_sun_sparcstation_gx.wasm",
        "Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c)",
        "https://gitlab.freedesktop.org/mesa/demos",
        "MIT / Public Domain / Zlib",
    ),
    "dec_alphastation_21064_3d": (
        "alpha_dec_alphastation_3d.wasm",
        "Miloslav Ciz (drummyfish/small3dlib) & Brian Paul / Mesa Demos (gears.c)",
        "https://gitlab.com/drummyfish/small3dlib",
        "CC0-1.0 / Public Domain",
    ),
    "hp9000_parisc_gecko_712": (
        "parisc_hp9000_gecko_712.wasm",
        "JuliaMath / SunSoft FDLIBM (openlibm k_sin.c / k_cos.c) & Mark Adler (zlib adler32.c)",
        "https://github.com/JuliaMath/openlibm",
        "MIT / Zlib",
    ),
    "sun_ultra60_sparc64_creator3d": (
        "sparc64_sun_ultra60_creator3d.wasm",
        "Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c)",
        "https://gitlab.freedesktop.org/mesa/demos",
        "MIT / Public Domain / Zlib",
    ),
    "mcs51_8051_gpib_instrument": (
        "mcs51_8051_gpib_instrument.wasm",
        "Jan Breuer (j123b567/scpi-parser scpi_utils.c) + JANUS Intel 8051 ROM",
        "https://github.com/j123b567/scpi-parser",
        "BSD-2-Clause",
    ),
    "xtensa_esp32_wifi_ble_devkit": (
        "xtensa_esp32_wifi_ble_devkit.wasm",
        "FreeRTOS-Kernel (list.c / list.h) & Espressif ESP-IDF (esp_rom_crc.h)",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel",
        "MIT / Apache-2.0",
    ),
    "avr_atmega328p_arduino_uno": (
        "avr_atmega328p_arduino_uno.wasm",
        "FreeRTOS-Kernel (list.c / list.h) & Mark Adler (zlib adler32.c)",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel",
        "MIT / Zlib",
    ),
    "pic18_picdem_industrial_lab": (
        "pic18_picdem_industrial_lab.wasm",
        "FreeRTOS-Kernel (list.c / list.h) & Yann Collet (Cyan4973/xxHash xxhash.h)",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel",
        "MIT / BSD-2-Clause",
    ),
    "msp430_infusion_pump_medical": (
        "msp430_infusion_pump_medical.wasm",
        "FreeRTOS-Kernel (list.c / list.h) + JANUS TI MSP430 ELF32",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel",
        "MIT",
    ),
    "pdp11_70_unix_v7_rt11": (
        "pdp11_70_unix_v7_rt11.wasm",
        "Mark Adler (madler/zlib adler32.c) & Yann Collet (Cyan4973/xxHash xxhash.h)",
        "https://github.com/madler/zlib",
        "Zlib / BSD-2-Clause",
    ),
    "cpm80_altair_imsai_z80": (
        "z80_cpm80_altair_kaypro.wasm",
        "Marcelo Dantas (MockbaTheBorg/RunCPM cpm.h BDOS spec) & Mark Adler (zlib adler32.c)",
        "https://github.com/MockbaTheBorg/RunCPM",
        "MIT / Zlib",
    ),
    "palmpilot_palmos_68k_prc": (
        "m68k_palmpilot_palmos_prc.wasm",
        "Sean Barrett (nothings/stb stb_truetype.h), Tristan Grimmer (ProggyClean.ttf) & Mark Adler (zlib)",
        "https://github.com/nothings/stb",
        "MIT / Zlib",
    ),
    "symbian_psion_epoc_e32": (
        "arm32_symbian_psion_epoc_e32.wasm",
        "Sean Barrett (nothings/stb stb_perlin.h) & Mark Adler (madler/zlib adler32.c)",
        "https://github.com/nothings/stb",
        "MIT / Zlib",
    ),
    "plan9_beos_haiku_oglinux": (
        "x86_plan9_beos_oglinux.wasm",
        "Rob Pike & Ken Thompson / 9fans (plan9port rune.c UTF-8 codec)",
        "https://github.com/9fans/plan9port",
        "MIT",
    ),
    "ibm_aix_netware_os9_servers": (
        "ppc_aix_netware_os9_servers.wasm",
        "Yann Collet (Cyan4973/xxHash xxhash.h) & Mark Adler (madler/zlib adler32.c)",
        "https://github.com/Cyan4973/xxHash",
        "BSD-2-Clause / Zlib",
    ),
    "bluetooth_patchram_hci_firewall": (
        "arm32_bt_patchram_hci_firewall.wasm",
        "Apache Mynewt NimBLE (hci_common.h Bluetooth LE HCI protocol) & Mark Adler (zlib)",
        "https://github.com/apache/mynewt-nimble",
        "Apache-2.0 / Zlib",
    ),
    "ios_armv7_android_bilateral": (
        "arm32_ios_armv7_android_gki.wasm",
        "Sean Barrett (nothings/stb stb_perlin.h) & Mark Adler (madler/zlib adler32.c)",
        "https://github.com/nothings/stb",
        "MIT / Zlib",
    ),
    "openbmc_uefi_edk2_preboot": (
        "arm32_openbmc_uefi_preboot.wasm",
        "TianoCore EDK II (MdePkg BaseLib CheckSum.c UEFI checksum & CRC-32)",
        "https://github.com/tianocore/edk2",
        "BSD-2-Clause-Patent",
    ),
    "s390x": (
        "s390x_crc32_userspace.wasm",
        "Mark Adler (madler/zlib crc32.c compiled natively to IBM s390x ELF64)",
        "https://github.com/madler/zlib",
        "Zlib",
    ),
    "arm64": (
        "arm64_chacha20_modern.wasm",
        "Frank Denis / Daniel J. Bernstein (jedisct1/libsodium chacha20_ref.c compiled natively to ARM64 ELF64)",
        "https://github.com/jedisct1/libsodium",
        "ISC",
    ),
    "linux_x64": (
        "linux_x64_cli_syscall.wasm",
        "Rob Pike & Ken Thompson (9fans/plan9port rune.c) & Mark Adler (madler/zlib crc32.c) on Linux x86-64 ELF64",
        "https://github.com/9fans/plan9port",
        "MIT / Zlib",
    ),
    "pdp11": (
        "pdp11_v7_1975.wasm",
        "Mark Adler (madler/zlib adler32.c) + 1975 DEC PDP-11 UNIBUS DP8390 Kernel",
        "https://github.com/madler/zlib",
        "Zlib / Apache-2.0",
    ),
}


def _fmt_size(n: int) -> str:
    if n >= 1048576:
        return f"{n / 1048576:.2f} MB"
    return f"{n / 1024:.1f} KB"


def update_app_js() -> Tuple[int, int, int]:
    app_p = (DOCS_DIR / "js" / "wasm_catalog.js") if (DOCS_DIR / "js" / "wasm_catalog.js").is_file() else (DOCS_DIR / "app.js")
    txt = app_p.read_text(encoding="utf-8")

    # Build map of file -> (sha256, raw_bytes, gz_bytes) from disk
    disk_info: Dict[str, Tuple[str, int, int]] = {}
    for wp in WASM_DIR.glob("*.wasm"):
        raw = wp.read_bytes()
        disk_info[wp.name] = (
            hashlib.sha256(raw).hexdigest(),
            len(raw),
            len(gzip.compress(raw, compresslevel=6)),
        )

    # Locate WASM_MODULES block
    s = txt.index("const WASM_MODULES = {")
    e = txt.index("\n  };\n", s)
    head = txt[:s]
    body = txt[s : e + 5]
    tail = txt[e + 5 :]

    # Split per top-level entry in WASM_MODULES: `    <key>: { ...    },` or `    "<key>": { ...    },`
    entry_re = re.compile(r'(^    "?([A-Za-z0-9_]+)"?: \{\n[\s\S]*?^    \},)', re.M)

    def _patch_entry(m: re.Match[str]) -> str:
        blk = m.group(1)
        key = m.group(2)
        mf = re.search(r'file:\s*"([^"]+)"', blk)
        if not mf:
            return blk
        fname = mf.group(1)
        if fname in disk_info:
            sha, sz, gz = disk_info[fname]
            blk = re.sub(r'sha256:\s*"[0-9a-f]{64}"', f'sha256: "{sha}"', blk, count=1)
            blk, n_full = re.subn(
                rf'(meta:\s*"{re.escape(fname)}\s*(?:·|\\u00b7)\s*)[0-9.]+\s*(?:KB|MB)\s*\([0-9.]+\s*(?:KB|MB)\s*gzip\)',
                rf'\g<1>{_fmt_size(sz)} ({_fmt_size(gz)} gzip)',
                blk,
                count=1,
            )
            if n_full == 0:
                blk = re.sub(
                    rf'(meta:\s*"{re.escape(fname)}\s*(?:·|\\u00b7)\s*)[0-9.]+\s*(?:KB|MB)',
                    rf'\g<1>{_fmt_size(sz)}',
                    blk,
                    count=1,
                )
        if key in WAVE1_META:
            _, credit, curl, clic = WAVE1_META[key]
            blk = re.sub(r'provenance:\s*"clean_room"', 'provenance: "upstream_source"', blk, count=1)
            blk = re.sub(r'credit:\s*"[^"]*"', f'credit: "{credit}"', blk, count=1)
            blk = re.sub(r'creditUrl:\s*"[^"]*"', f'creditUrl: "{curl}"', blk, count=1)
            blk = re.sub(r'creditLicense:\s*"[^"]*"', f'creditLicense: "{clic}"', blk, count=1)
        return blk

    new_body = entry_re.sub(_patch_entry, body)
    new_txt = head + new_body + tail
    assert "\u2014" not in new_body and "\u2013" not in new_body, "Dash introduced in WASM_MODULES!"
    app_p.write_text(new_txt, encoding="utf-8")

    n_ub = len(re.findall(r'provenance:\s*"upstream_binary"', new_body))
    n_us = len(re.findall(r'provenance:\s*"upstream_source"', new_body))
    n_cr = len(re.findall(r'provenance:\s*"clean_room"', new_body))
    print(f"[app.js] Updated all SHA-256/sizes & 27 Wave-1 entries -> upstream_binary={n_ub}, upstream_source={n_us}, clean_room={n_cr} (total={n_ub+n_us+n_cr})")
    return n_ub, n_us, n_cr


def update_html_pages(n_ub: int, n_us: int, n_cr: int) -> None:
    for page in ("index.html", "explainer.html", "paper.html", "showcase.html"):
        p = DOCS_DIR / page
        if not p.is_file():
            continue
        t = p.read_text(encoding="utf-8")
        t = re.sub(r"\?v=8[0-3]\b", "?v=84", t)
        t = t.replace("app.js?v=104", "app.js?v=105").replace("js/main.js?v=104", "js/main.js?v=105")
        if page == "index.html":
            t = re.sub(
                r'(data-prov-filter="upstream_binary"[^>]*>Upstream Binary <span class="prov-pill-count">)\d+(</span>)',
                rf"\g<1>{n_ub}\g<2>",
                t,
            )
            t = re.sub(
                r'(data-prov-filter="upstream_source"[^>]*>Upstream Source <span class="prov-pill-count">)\d+(</span>)',
                rf"\g<1>{n_us}\g<2>",
                t,
            )
            t = re.sub(
                r'(data-prov-filter="clean_room"[^>]*>Clean-Room <span class="prov-pill-count">)\d+(</span>)',
                rf"\g<1>{n_cr}\g<2>",
                t,
            )
        assert "\u2014" not in t and "\u2013" not in t, f"Em/en dash in {page}"
        p.write_text(t, encoding="utf-8")
    print(f"[HTML] Updated cache-busters (?v=84) and provenance pills ({n_ub}/{n_us}/{n_cr}).")


def update_notices() -> None:
    notice_p = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    txt = notice_p.read_text(encoding="utf-8")
    marker = "## Pass 84 Wave 1 Permissive Upstream Swaps (27 Showcases)"
    if marker in txt:
        txt = txt[: txt.index(marker)].rstrip() + "\n"

    lines = [
        "",
        marker,
        "",
        "The 27 live WebAssembly demos below compile and execute unmodified permissive open-source or public-domain",
        "upstream C/C++ sources vendored under `janus_aot/fixtures_p84_wave1/` (with full root `LICENSE.txt` files and",
        "SHA-256 `PROVENANCE.txt`), `janus_aot/fixtures_p64/`, and `janus_aot/fixtures_p77/msfa_dx7/`.",
        "Zero proprietary vendor ROMs, BIOSes, keys, GPL-3.0, AGPL, BSD-4 advertising clauses, or non-commercial code.",
        "",
    ]
    for key, (wfile, credit, curl, clic) in WAVE1_META.items():
        lines.append(f"- `{key}` (`{wfile}`): {credit} ({clic}; {curl}).")
    lines.append("")
    new_txt = txt.rstrip() + "\n" + "\n".join(lines)
    assert "\u2014" not in new_txt and "\u2013" not in new_txt, "Em/en dash in THIRD_PARTY_NOTICES.md!"

    mirrors = [
        REPO_ROOT / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT / "docs" / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT / "janus_aot" / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT.parent / "janus-aot" / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT.parent / "janus-aot" / "janus_aot" / "THIRD_PARTY_NOTICES.md",
        Path("/Users/nellwatson/.gemini/antigravity/worktrees/PA/janus_binary_rewriting/research/win98-dvd-fix/ntmini/janus_aot/THIRD_PARTY_NOTICES.md"),
    ]
    synced = 0
    for mp in mirrors:
        if mp.parent.is_dir():
            mp.write_text(new_txt, encoding="utf-8")
            synced += 1
    print(f"[NOTICES] Updated and synced THIRD_PARTY_NOTICES.md across {synced} mirrors.")


def regenerate_sums_and_manifests() -> None:
    rows = []
    tot = 0
    for wp in sorted(WASM_DIR.glob("*.wasm")):
        raw = wp.read_bytes()
        tot += len(raw)
        rows.append(f"{hashlib.sha256(raw).hexdigest()}  {wp.name}")
    (WASM_DIR / "SHA256SUMS.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"[SHA256SUMS] Regenerated {len(rows)} entries; total raw WASM = {tot:,} B ({tot/1048576:.2f} MB).")
    subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "build_catalog_manifest.py")], cwd=REPO_ROOT, check=True)
    subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "split_app_modules.py")], cwd=REPO_ROOT, check=True)


def main() -> int:
    n_ub, n_us, n_cr = update_app_js()
    update_html_pages(n_ub, n_us, n_cr)
    update_notices()
    regenerate_sums_and_manifests()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
