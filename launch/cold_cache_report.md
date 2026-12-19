# JANUS 5-Profile Cold-Cache Launch QA Report

Generated: 2026-12-18T21:30:14.793Z

> **Evidence Boundary:** Headless Playwright engines run in clean ephemeral contexts (`Cache-Control: no-store`) against local `docs/`. Mobile iOS and Android rows test WebKit (`390x844`) and Chromium (`412x915`) mobile viewports; physical iOS Safari and Android Chrome device checks remain tagged `[unverified on physical mobile hardware]`.

| Profile | Status | Load (ms) | LCP (ms) | CLS | Overflow | Min Enh Btn (px) | Console/HTTP Errors |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Chromium Desktop (1440x900) | PASS | 1394 | 220 | 0.0076 | false | 44 | 0 |
| Firefox Desktop (1440x900) | PASS | 1452 | 289 | 0 | false | 44 | 0 |
| WebKit Desktop macOS (1440x900) | PASS | 1680 | 1641 | 0 | false | 44 | 0 |
| WebKit iOS Viewport (390x844) | PASS | 1576 | 688 | 0 | false | 44 | 0 |
| Chromium Android Viewport (412x915) | PASS | 1338 | 156 | 0 | false | 44 | 0 |

## Highlights Tour WebCrypto Verification

### Chromium Desktop (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): 2bec51e13e700f62b2644ce15fa530bfbaf055835c6d3619217d21a9f78d5110 [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): ca5973f282fc1ef8164e6132431a4f012e13abbefa67e5d1c5190c7765c19e06 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): 9ca175ba99415af67bd6f7fee3ed8d1c1d6349b104dc3385190a5be86c563c67 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): cae18fc89eb6d20339a4b9d8044cf3931a668c0b6f98c43d4248fc4c3705e529 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): c06e3236a8d2f32b468547fa1ce35af905c71a70d26837cd7d386d7a23907f3e [matches pinned diges`

### Firefox Desktop (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): 2bec51e13e700f62b2644ce15fa530bfbaf055835c6d3619217d21a9f78d5110 [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): ca5973f282fc1ef8164e6132431a4f012e13abbefa67e5d1c5190c7765c19e06 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): 9ca175ba99415af67bd6f7fee3ed8d1c1d6349b104dc3385190a5be86c563c67 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): cae18fc89eb6d20339a4b9d8044cf3931a668c0b6f98c43d4248fc4c3705e529 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): c06e3236a8d2f32b468547fa1ce35af905c71a70d26837cd7d386d7a23907f3e [matches pinned diges`

### WebKit Desktop macOS (1440x900)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): 2bec51e13e700f62b2644ce15fa530bfbaf055835c6d3619217d21a9f78d5110 [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): ca5973f282fc1ef8164e6132431a4f012e13abbefa67e5d1c5190c7765c19e06 [matches pinned diges`
- `directx_9_10_11_12`: pill=`4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE · Ready`, verify=`SHA-256 (live browser WebCrypto): 9ca175ba99415af67bd6f7fee3ed8d1c1d6349b104dc3385190a5be86c563c67 [matches pinned diges`
- `jieli_pi32v2_fm1_synth`: pill=`M-VAVE FM-1 (4-OP POCKET FM) · 320x180 LIVE · 60 FPS`, verify=`SHA-256 (live browser WebCrypto): cae18fc89eb6d20339a4b9d8044cf3931a668c0b6f98c43d4248fc4c3705e529 [matches pinned diges`
- `roland_mt32_sc88_studio`: pill=`ROLAND MT-32 OLD (1987 REV 0) · 320x180 LIVE · 59 FPS`, verify=`SHA-256 (live browser WebCrypto): c06e3236a8d2f32b468547fa1ce35af905c71a70d26837cd7d386d7a23907f3e [matches pinned diges`

### WebKit iOS Viewport (390x844)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): 2bec51e13e700f62b2644ce15fa530bfbaf055835c6d3619217d21a9f78d5110 [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): ca5973f282fc1ef8164e6132431a4f012e13abbefa67e5d1c5190c7765c19e06 [matches pinned diges`

### Chromium Android Viewport (412x915)
- `alpine_bc`: pill=`GNU BC 1.08.2 OK · LINUX x64 WASM`, verify=`SHA-256 (live browser WebCrypto): 2bec51e13e700f62b2644ce15fa530bfbaf055835c6d3619217d21a9f78d5110 [matches pinned diges`
- `doomgeneric_freedoom`: pill=`PLAYABLE DOOM LIVE · 35.0 FPS`, verify=`SHA-256 (live browser WebCrypto): ca5973f282fc1ef8164e6132431a4f012e13abbefa67e5d1c5190c7765c19e06 [matches pinned diges`
