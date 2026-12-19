# JANUS 5-Profile Cold-Cache Launch QA Report

Generated: 2026-12-19T00:07:59.756Z

> **Evidence Boundary:** Headless Playwright engines run in clean ephemeral contexts (`Cache-Control: no-store`) against local `docs/`. Mobile iOS and Android rows test WebKit (`390x844`) and Chromium (`412x915`) mobile viewports; physical iOS Safari and Android Chrome device checks remain tagged `[unverified on physical mobile hardware]`.

| Profile | Status | Load (ms) | LCP (ms) | CLS | Overflow | Min Enh Btn (px) | Console/HTTP Errors |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Chromium Desktop (1440x900) | PASS | 1412 | 232 | 0.0076 | false | 44 | 0 |
| Firefox Desktop (1440x900) | PASS | 2300 | 952 | 0 | false | 44 | 0 |
| WebKit Desktop macOS (1440x900) | PASS | 1722 | 1681 | 0 | false | 44 | 0 |
| WebKit iOS Viewport (390x844) | PASS | 1644 | 680 | 0 | false | 44 | 0 |
| Chromium Android Viewport (412x915) | PASS | 1338 | 140 | 0 | false | 44 | 0 |

## Highlights Tour WebCrypto Verification

### Chromium Desktop (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): cef002cbd62bc5d6aa71d61fe09016e4b61c97a0553b778355dba3e4ef73b10a [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): a5ebf5a100bc1549c1b78d4ef2ae8b5d3dd611f7976ab9f8218b42af50b40a59 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): ecf46ec57bb5710c4d06eb4db4f4b5dbd69689e76d3d9ef1c19d1c3cea3790e5 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): 7b27881ad3a1dfa5634bc38979982265c5013fd76c148e656f71952b30714d01 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): a0a409b8598513d5bfb4dbac26a87992f1961bb2320f2d5cb58659c3c558f668 [matches pinned diges`

### Firefox Desktop (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): cef002cbd62bc5d6aa71d61fe09016e4b61c97a0553b778355dba3e4ef73b10a [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): a5ebf5a100bc1549c1b78d4ef2ae8b5d3dd611f7976ab9f8218b42af50b40a59 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): ecf46ec57bb5710c4d06eb4db4f4b5dbd69689e76d3d9ef1c19d1c3cea3790e5 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 59 FPS`, verify=`SHA-256 (live browser WebCrypto): 7b27881ad3a1dfa5634bc38979982265c5013fd76c148e656f71952b30714d01 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 59 FPS`, verify=`SHA-256 (live browser WebCrypto): a0a409b8598513d5bfb4dbac26a87992f1961bb2320f2d5cb58659c3c558f668 [matches pinned diges`

### WebKit Desktop macOS (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): cef002cbd62bc5d6aa71d61fe09016e4b61c97a0553b778355dba3e4ef73b10a [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): a5ebf5a100bc1549c1b78d4ef2ae8b5d3dd611f7976ab9f8218b42af50b40a59 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): ecf46ec57bb5710c4d06eb4db4f4b5dbd69689e76d3d9ef1c19d1c3cea3790e5 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): 7b27881ad3a1dfa5634bc38979982265c5013fd76c148e656f71952b30714d01 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 59 FPS`, verify=`SHA-256 (live browser WebCrypto): a0a409b8598513d5bfb4dbac26a87992f1961bb2320f2d5cb58659c3c558f668 [matches pinned diges`

### WebKit iOS Viewport (390x844)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): cef002cbd62bc5d6aa71d61fe09016e4b61c97a0553b778355dba3e4ef73b10a [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): a5ebf5a100bc1549c1b78d4ef2ae8b5d3dd611f7976ab9f8218b42af50b40a59 [matches pinned diges`

### Chromium Android Viewport (412x915)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): cef002cbd62bc5d6aa71d61fe09016e4b61c97a0553b778355dba3e4ef73b10a [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): a5ebf5a100bc1549c1b78d4ef2ae8b5d3dd611f7976ab9f8218b42af50b40a59 [matches pinned diges`
