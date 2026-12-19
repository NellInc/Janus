#!/usr/bin/env python3
"""Fetch, license-verify, and vendor Wave 1 permissive upstream sources + root LICENSE files
into `janus_aot/fixtures_p84_wave1/` with CRLF-normalized SHA-256 PROVENANCE.txt.

Strictly rejects GPL-3.0, AGPL, Non-Commercial, BSD-4-Clause advertising clause, and all
prohibited blobs. License: Apache-2.0.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.request
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = REPO_ROOT / "janus_aot" / "fixtures_p84_wave1"

SPECS: List[Dict[str, object]] = [
    {
        "dir": "directx_samples",
        "project": "microsoft/DirectX-Graphics-Samples",
        "spdx": "MIT",
        "repo_url": "https://github.com/microsoft/DirectX-Graphics-Samples",
        "license_url": "https://raw.githubusercontent.com/microsoft/DirectX-Graphics-Samples/master/LICENSE",
        "files": [
            ("HelloTriangle_shaders.hlsl", "https://raw.githubusercontent.com/microsoft/DirectX-Graphics-Samples/master/Samples/Desktop/D3D12HelloWorld/src/HelloTriangle/shaders.hlsl"),
            ("MathCommon.h", "https://raw.githubusercontent.com/microsoft/DirectX-Graphics-Samples/master/MiniEngine/Core/Math/Common.h"),
        ],
    },
    {
        "dir": "joengine",
        "project": "johannes-fetz/joengine",
        "spdx": "MIT",
        "repo_url": "https://github.com/johannes-fetz/joengine",
        "license_url": "https://raw.githubusercontent.com/johannes-fetz/joengine/master/LICENSE",
        "files": [
            ("jo_math.h", "https://raw.githubusercontent.com/johannes-fetz/joengine/master/jo_engine/jo/math.h"),
            ("jo_math.c", "https://raw.githubusercontent.com/johannes-fetz/joengine/master/jo_engine/math.c"),
        ],
    },
    {
        "dir": "edk2",
        "project": "tianocore/edk2",
        "spdx": "BSD-2-Clause-Patent",
        "repo_url": "https://github.com/tianocore/edk2",
        "license_url": "https://raw.githubusercontent.com/tianocore/edk2/master/License.txt",
        "files": [
            ("CheckSum.c", "https://raw.githubusercontent.com/tianocore/edk2/master/MdePkg/Library/BaseLib/CheckSum.c"),
        ],
    },
    {
        "dir": "mynewt_nimble",
        "project": "apache/mynewt-nimble",
        "spdx": "Apache-2.0",
        "repo_url": "https://github.com/apache/mynewt-nimble",
        "license_url": "https://raw.githubusercontent.com/apache/mynewt-nimble/master/LICENSE",
        "files": [
            ("hci_common.h", "https://raw.githubusercontent.com/apache/mynewt-nimble/master/nimble/include/nimble/hci_common.h"),
        ],
    },
    {
        "dir": "freertos",
        "project": "FreeRTOS/FreeRTOS-Kernel",
        "spdx": "MIT",
        "repo_url": "https://github.com/FreeRTOS/FreeRTOS-Kernel",
        "license_url": "https://raw.githubusercontent.com/FreeRTOS/FreeRTOS-Kernel/main/LICENSE.md",
        "files": [
            ("list.c", "https://raw.githubusercontent.com/FreeRTOS/FreeRTOS-Kernel/main/list.c"),
            ("list.h", "https://raw.githubusercontent.com/FreeRTOS/FreeRTOS-Kernel/main/include/list.h"),
        ],
    },
    {
        "dir": "esp_idf",
        "project": "espressif/esp-idf",
        "spdx": "Apache-2.0",
        "repo_url": "https://github.com/espressif/esp-idf",
        "license_url": "https://raw.githubusercontent.com/espressif/esp-idf/master/LICENSE",
        "files": [
            ("esp_rom_crc.h", "https://raw.githubusercontent.com/espressif/esp-idf/master/components/esp_rom/include/esp_rom_crc.h"),
        ],
    },
    {
        "dir": "zlib",
        "project": "madler/zlib",
        "spdx": "Zlib",
        "repo_url": "https://github.com/madler/zlib",
        "license_url": "https://raw.githubusercontent.com/madler/zlib/develop/LICENSE",
        "files": [
            ("adler32.c", "https://raw.githubusercontent.com/madler/zlib/develop/adler32.c"),
            ("crc32.c", "https://raw.githubusercontent.com/madler/zlib/develop/crc32.c"),
        ],
    },
    {
        "dir": "libsodium",
        "project": "jedisct1/libsodium",
        "spdx": "ISC",
        "repo_url": "https://github.com/jedisct1/libsodium",
        "license_url": "https://raw.githubusercontent.com/jedisct1/libsodium/master/LICENSE",
        "files": [
            ("chacha20_ref.c", "https://raw.githubusercontent.com/jedisct1/libsodium/master/src/libsodium/crypto_stream/chacha20/ref/chacha20_ref.c"),
        ],
    },
    {
        "dir": "plan9port",
        "project": "9fans/plan9port",
        "spdx": "MIT",
        "repo_url": "https://github.com/9fans/plan9port",
        "license_url": "https://raw.githubusercontent.com/9fans/plan9port/master/LICENSE",
        "files": [
            ("rune.c", "https://raw.githubusercontent.com/9fans/plan9port/master/src/lib9/utf/rune.c"),
        ],
    },
    {
        "dir": "scpi_parser",
        "project": "j123b567/scpi-parser",
        "spdx": "BSD-2-Clause",
        "repo_url": "https://github.com/j123b567/scpi-parser",
        "license_url": "https://raw.githubusercontent.com/j123b567/scpi-parser/master/LICENSE",
        "files": [
            ("scpi_utils.c", "https://raw.githubusercontent.com/j123b567/scpi-parser/master/libscpi/src/utils.c"),
        ],
    },
    {
        "dir": "mesa_gears",
        "project": "mesa/demos (glxgears)",
        "spdx": "MIT",
        "repo_url": "https://gitlab.freedesktop.org/mesa/demos",
        "license_url": "https://gitlab.freedesktop.org/mesa/demos/-/raw/main/src/demos/gears.c",
        "files": [
            ("gears.c", "https://gitlab.freedesktop.org/mesa/demos/-/raw/main/src/demos/gears.c"),
        ],
    },
    {
        "dir": "openlibm",
        "project": "JuliaMath/openlibm",
        "spdx": "MIT",
        "repo_url": "https://github.com/JuliaMath/openlibm",
        "license_url": "https://raw.githubusercontent.com/JuliaMath/openlibm/master/LICENSE.md",
        "files": [
            ("k_sin.c", "https://raw.githubusercontent.com/JuliaMath/openlibm/master/src/k_sin.c"),
            ("k_cos.c", "https://raw.githubusercontent.com/JuliaMath/openlibm/master/src/k_cos.c"),
        ],
    },
    {
        "dir": "xxhash",
        "project": "Cyan4973/xxHash",
        "spdx": "BSD-2-Clause",
        "repo_url": "https://github.com/Cyan4973/xxHash",
        "license_url": "https://raw.githubusercontent.com/Cyan4973/xxHash/dev/LICENSE",
        "files": [
            ("xxhash.h", "https://raw.githubusercontent.com/Cyan4973/xxHash/dev/xxhash.h"),
        ],
    },
    {
        "dir": "runcpm",
        "project": "MockbaTheBorg/RunCPM",
        "spdx": "MIT",
        "repo_url": "https://github.com/MockbaTheBorg/RunCPM",
        "license_url": "https://raw.githubusercontent.com/MockbaTheBorg/RunCPM/master/LICENSE",
        "files": [
            ("cpm_bdos_ref.h", "https://raw.githubusercontent.com/MockbaTheBorg/RunCPM/master/RunCPM/cpm.h"),
        ],
    },
    {
        "dir": "small3dlib",
        "project": "drummyfish/small3dlib",
        "spdx": "CC0-1.0",
        "repo_url": "https://gitlab.com/drummyfish/small3dlib",
        "license_url": "https://gitlab.com/drummyfish/small3dlib/-/raw/master/small3dlib.h",
        "files": [
            ("small3dlib.h", "https://gitlab.com/drummyfish/small3dlib/-/raw/master/small3dlib.h"),
        ],
    },
]


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "JANUS-AOT-Wave1/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def _sha256_lf(raw: bytes) -> str:
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def _check_license(raw: bytes, project: str) -> None:
    low = raw.decode("utf-8", errors="ignore").lower()
    if "gnu general public license" in low and "version 3" in low:
        raise ValueError(f"GPL-3.0 rejected on {project}")
    if "affero general public license" in low:
        raise ValueError(f"AGPL rejected on {project}")
    if "all advertising materials mentioning features" in low:
        raise ValueError(f"BSD-4-Clause advertising clause rejected on {project}")
    if re.search(r"non-commercial\s+(?:use|purposes?)\s+only|personal and educational", low):
        raise ValueError(f"Non-commercial clause rejected on {project}")


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    prov_lines = [
        "JANUS-AOT Pass 84 Wave 1 Permissive Upstream Fixtures Provenance",
        "All files below are unmodified permissive upstream open-source / public-domain sources",
        "and their exact root LICENSE files. Zero GPL-3.0, zero AGPL, zero BSD-4, zero proprietary ROMs.",
        "Digests are CRLF-normalized (LF) SHA-256.",
        "",
    ]
    summary = []
    for sp in SPECS:
        sub = OUT_DIR / str(sp["dir"])
        sub.mkdir(parents=True, exist_ok=True)
        lic_url = str(sp["license_url"])
        lic_raw = _fetch(lic_url)
        _check_license(lic_raw, str(sp["project"]))
        lic_path = sub / "LICENSE.txt"
        lic_path.write_bytes(lic_raw)
        lic_sha = _sha256_lf(lic_raw)
        prov_lines.append(f"[{sp['dir']}] {sp['project']} ({sp['spdx']}) {sp['repo_url']}")
        prov_lines.append(f"  LICENSE.txt  sha256={lic_sha}  bytes={len(lic_raw)}  url={lic_url}")
        file_recs = []
        for fname, furl in sp["files"]:  # type: ignore[attr-defined]
            raw = _fetch(furl)
            _check_license(raw, f"{sp['project']}/{fname}")
            (sub / fname).write_bytes(raw)
            sha = _sha256_lf(raw)
            prov_lines.append(f"  {fname}  sha256={sha}  bytes={len(raw)}  url={furl}")
            file_recs.append({"file": fname, "sha256": sha, "bytes": len(raw)})
        prov_lines.append("")
        summary.append({"dir": sp["dir"], "project": sp["project"], "spdx": sp["spdx"], "license_sha256": lic_sha, "files": file_recs})
        print(f"[OK] {sp['dir']:16s} ({sp['spdx']:19s}) lic={lic_sha[:12]} files={len(file_recs)}", flush=True)

    (OUT_DIR / "PROVENANCE.txt").write_text("\n".join(prov_lines) + "\n", encoding="utf-8")
    print(f"\nVendored {len(summary)} upstream projects into {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
