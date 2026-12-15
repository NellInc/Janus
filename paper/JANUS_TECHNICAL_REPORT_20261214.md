# JANUS: Fail-Closed Cross-Era and Cross-ISA Windows Driver Compatibility Engine

**Technical Programme Report & Evidence Synthesis**  
**Source Ledger:** `B382-FINAL-MASTER-LEDGER-v1.json` (`schema: janus.b382.final_master_programme_closure.v1`)  
**Timestamp (UTC):** `2026-12-15T02:56:45Z`  
**Standalone T5 Evaluator SHA-256:** `c8d1f3834688bef0e1f0c74f0b64dd5e69d16c5517ab0a45607ce52e88ab55a2`  
**Modal Compute Spend (Waves 5 to latest):** `$0.00` (Google Colab CPU High-RAM + local QEMU)  

---

## Abstract

JANUS is a fail-closed binary compatibility engine, static AOT cross-ISA driver lifter, and independent adversarial verification corpus for Windows kernel drivers spanning 30+ years of Windows releases (1994 Windows NT 3.5 through Windows 11 24H2 Build 26100.1742 on x64 and ARM64) and all **10/10 (`100.0%`) catalog processor architectures**.

Across **38 independently two-lens-cleared waves**, JANUS achieves **420 `L5-default-config`** and **26 strictly separated `L6-lab-relaxed`** (`446` combined) full `B295` T5 acceptances across all **20/20 (`100.0%`) device classes** (`20/20` multi-OS verified), with **`20/20` (`100.0%`) across ALL FOUR major tiers**: `x86`, `amd64`, `win11_x64` `L5`, and `win11_arm64` `L5` (+ `1` `L6-lab-relaxed` native Ring-0 `.sys`) under default-config Microsoft UEFI Secure Boot ON + `swtpm` TPM 2.0 ON + `testsigning=OFF`, **`20/20` (`100.0%`) zero-kernel-signing Path B Ring-3 `L5` device classes** (`foreign_driver_ran_in_ring0=False`, zero third-party Ring-0 `.sys`; **`13/20` full causal foreign `.sys` hardware I/O**, **`3/20` deepened lifted PnP + hardware port/config callbacks + Ring-3 payload**, **`4/20` lifted `DriverEntry` + clean-room Ring-3 I/O**; Wave 42 `60/60` on-disk candidate PE32+ SHA-256 parity and `7/7` local `skip_io=1` causal mutations going RED), live bidirectional wire-only Ethernet **RX + TX breaking `Wall E11` across 5 OSes and 3 architectures (`10/10` positive + `5/5` `NEGCTL`)**, turnkey HVCI-clean `T22` Microsoft Partner Center `.cab` bundles (`x64` + `ARM64`), **10/10 (`100.0%`) live catalog architectures**, **13 live Cross-ISA pairs** (`114` `L5` pairs), and **4 full-system QEMU + 1 user-mode `ski`** native historical ISA emulators (`microsoft_historical_os_boot_credit=False`). Every external third-party gate (`T22` EV/WHQL signing, `T23` physical silicon, `T24` legal/public release, and proprietary historical retail OS boot) remains strictly `False`.

---

## 1. Wave 42 Highlights (`B381`: Deepened Causal Foreign `.sys` Hardware I/O `13/20` + `100%` On-Disk SHA Parity)

- **Deepened Path B Ring-3 Execution (`+40` `L5` pairs, `+26` Cross-ISA `L5` pairs, `60/60` live boots on Google AI Ultra Colab; `$0.00` Modal):**
  - **`13/20` Full Causal Foreign `.sys` Hardware I/O:** `camera_imaging, display, filesystem, filter, human_interface, input, network, power_battery, sensor, storage, usb, virtualization, wireless` (7 newly deepened in Wave 42: `vioscsi.sys`, `IPMIDrv.sys`, `CmBatt.sys`, `vgapnp.sys`, `i8042prt.sys`, `WpdUpFltr.sys`, `usb8023.sys`, all 7 verified with local `skip_io=1` causal mutations RED and live `N1`/`N2` `causal=1` vs `NEGCTL` `causal=0`).
  - **`3/20` Deepened Lifted PnP + Hardware Port/Config Callbacks + Ring-3 Payload:** `audio, bus_system, kernel_service` (`es1370mp.sys`, `pciide.sys`, `pvpanic.sys`).
  - **`4/20` Lifted `DriverEntry` + Clean-Room Ring-3 I/O (`B379`):** `bluetooth, printer, serial_parallel, smartcard_security` (`BthMini.SYS`, `parport.sys`, `serial.sys`, `viorng.sys`).
  - **`60/60` (`100.0%`) On-Disk Candidate PE32+ SHA-256 Parity:** All 40 compiled Wave 42 PE32+ binaries (`20` x64 + `20` ARM64) verified `zero_rwx=True` and matched across all 60 live boots, cleanly superseding all `4/48` earlier `B379` ARM64 rebuild-mismatch arms (`audio`, `display`, `virtualization`).
  - **Bidirectional Swap-Mutation Rejection:** `20/20` cells (`40/40` directional swaps) rejected by unmodified `B295` `evaluators.py` (`require_process_isolation=True`).

---

## 2. Headline Verified Programme Metrics

| Programme Dimension | Verified Value | Scope & Honesty Boundary |
| :--- | :--- | :--- |
| Two-lens-cleared waves | **`38 / 38`** | Every wave cleared (`refuted: false`, `findings: []`) |
| `L5-default-config` `B295` T5 acceptances | **`420`** | Real OS boots, post-seal 32-byte nonces, `N1 + N2` vs `NEGCTL` |
| `L6-lab-relaxed` `B295` T5 acceptances | **`26`** | Strictly separated (`default_config_l5_claimed=False`) |
| Combined `B295` T5 acceptances (`L5 + L6`) | **`446`** | Zero cross-arm swap-mutation escapes across all waves |
| Zero-Kernel-Signing Path B Ring-3 (`L5`) | **`20 / 20 (100.0%)`** | `13/20` full causal foreign `.sys` I/O + `3/20` lifted PnP/HW callbacks + `4/20` lifted `DriverEntry` (`foreign_driver_ran_in_ring0=False`) |
| Wall E11 Bidirectional Network RX + TX | **`BROKEN` (`10/10` pairs, `5` OSes, `3` arches)** | Wire-only `0x88B5` -> foreign `ne2000.sys` RX -> causal `0x0806` ARP |
| Four-tier `20/20` completeness (`L5`) | **`x86` `20/20`**, **`amd64` `20/20`**, **`win11_x64` `20/20`**, **`win11_arm64` `20/20`** | Across `21` unique default-config `L5` OS SKUs |
| Live Cross-ISA pairs (`Wall E4`, `L5`) | **`13` pairs (`114` `L5` acceptances)** | `alpha_axp_nt32->amd64, alpha_axp_nt32->arm64, amd64->arm64, arm32->amd64, arm32->arm64, ia64->amd64, ia64->arm64, mips_nt32->amd64, mips_nt32->arm64, ppc_nt32->amd64, ppc_nt32->arm64, x86->amd64, x86->arm64` |
| Deep causal lifted Cross-ISA `-> arm64` | **`5 / 5` historical ISAs + `amd64`/`x86` -> `arm64` Path B** | `alpha_axp_nt32->arm64, arm32->arm64, ia64->arm64, mips_nt32->arm64, ppc_nt32->arm64` |
| Cryptographic integrity (`SHA256SUMS`) | **`6599` entries re-verified across `40` dirs** | `0` private keys, `0` files `> 100 MB`, `0` `__pycache__` |
| Private engine CI (`NellInc/janus-engine`) | Commit `f8d6b5f709` (`isPrivate: true`) | `JANUS-AOT CI` (`49025412061`) + `Ubicloud CI` (`49025412024`) `success` |

---

## 3. Complete 20-Class Device Matrix (`L5` + `L6` + Deepened `20/20` Path B Ring-3)

| Device Class | `L5` | `L6` | Path B Execution Depth | Path B Transport | Target Arches | Target OSes (`count`) |
| :--- | ---: | ---: | :--- | :--- | :--- | :--- |
| `storage` | `28` | `4` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `8` (reactos_x86, srv2003_x64, srv2003r2_x64, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `network` | `60` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86, x86_16_pm, x86_16_real` | `18` (nt4_x86, reactos_x86, srv2003_x86, srv2008_x86, vista_x86, win10_x86, win11_arm64, win11_x64, win2000_x86, win7_x86, win81_x86, win8_x86, win95_x86, win98_dos71_realmode, win98_x86, winme_x86, winxp_x86, xp_x64) |
| `display` | `22` | `2` | `full_causal_foreign_sys_hardware_io` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `audio` | `18` | `0` | `lifted_pnp_hw_callbacks_plus_ring3_io` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `input` | `20` | `2` | `full_causal_foreign_sys_hardware_io` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `usb` | `30` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86, xp_x64) |
| `serial_parallel` | `22` | `2` | `lifted_driverentry_plus_clean_room_ring3_io` | `winusb_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `filesystem` | `18` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win2000_x86, win7_x86, xp_x64) |
| `bus_system` | `20` | `2` | `lifted_pnp_hw_callbacks_plus_ring3_io` | `wmiacpi_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `printer` | `14` | `0` | `lifted_driverentry_plus_clean_room_ring3_io` | `winusb_only` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `camera_imaging` | `22` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `bluetooth` | `16` | `0` | `lifted_driverentry_plus_clean_room_ring3_io` | `winusb_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `wireless` | `16` | `0` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `power_battery` | `16` | `0` | `full_causal_foreign_sys_hardware_io` | `wmiacpi_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `sensor` | `16` | `0` | `full_causal_foreign_sys_hardware_io` | `wmiacpi_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `smartcard_security` | `12` | `0` | `lifted_driverentry_plus_clean_room_ring3_io` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `4` (win10_x86, win11_arm64, win11_x64, win81_x86) |
| `virtualization` | `20` | `2` | `full_causal_foreign_sys_hardware_io` | `wmiacpi_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |
| `human_interface` | `18` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86, xp_x64) |
| `kernel_service` | `16` | `0` | `lifted_pnp_hw_callbacks_plus_ring3_io` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) |
| `filter` | `16` | `2` | `full_causal_foreign_sys_hardware_io` | `winusb_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) |

---

## 4. Wave-by-Wave Ledger Provenance (`38` Cleared Waves)

| Wave | `L5` | `L6` | Evidence Tier | Substrate | Ledger SHA-256 (12) |
| :--- | ---: | ---: | :--- | :--- | :--- |
| `B319` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `3d4d38f4755d` |
| `B320` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `c52810eebae7` |
| `B321` | `6` | `0` | `L5-default-config` | `stock_qemu_822` | `56a8d5d973f4` |
| `B322` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `720a47642da8` |
| `B323` | `6` | `0` | `L5-default-config` | `stock_qemu_822` | `32a4355bc4c4` |
| `B324` | `12` | `0` | `L5-default-config` | `stock_qemu_822` | `fe79c0301a67` |
| `B325` | `8` | `0` | `L5-default-config` | `stock_qemu_822` | `a5b60351b684` |
| `B327` | `8` | `0` | `L5-default-config` | `stock_qemu_822` | `26bf4b676fea` |
| `B328` | `2` | `0` | `L5-default-config` | `stock_qemu_822` | `8da1005722c4` |
| `B330` | `12` | `0` | `L5-default-config` | `stock_qemu_822` | `8adfa4774cdd` |
| `B331` | `20` | `0` | `L5-default-config` | `stock_qemu_822` | `697a6f30a65e` |
| `B332` | `0` | `2` | `L6-lab-relaxed` | `stock_qemu_822` | `cd2e4542769d` |
| `B334` | `14` | `0` | `L5-default-config` | `stock_qemu_822` | `cc053e9ccd30` |
| `B335` | `0` | `14` | `L6-lab-relaxed` | `stock_qemu_822` | `aa384b4dbc0b` |
| `B336` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `7b0a14d369a2` |
| `B338` | `10` | `4` | `L5-default-config + L6-lab-relaxed` | `stock_qemu_822` | `da3e3508beec` |
| `B339` | `2` | `2` | `L5-default-config + L6-lab-relaxed` | `stock_qemu_822` | `ebc3328db864` |
| `B341` | `8` | `0` | `L5-default-config` | `stock_qemu_822` | `505f90196db6` |
| `B343` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `1c19981795ab` |
| `B345` | `6` | `2` | `L5-default-config + L6-lab-relaxed` | `stock_qemu_822` | `a03e58cca712` |
| `B347` | `4` | `0` | `L5-default-config` | `stock_qemu_822` | `d21c72a20bf6` |
| `B349` | `8` | `0` | `L5-default-config` | `stock_qemu_822` | `cc64ded1bc1b` |
| `B351` | `4` | `0` | `L5-default-config` | `custom_qemu_822_plus_extern_bmc` | `4aa002c3899a` |
| `B353` | `2` | `0` | `L5-default-config` | `stock_qemu_822` | `b765dcaf0888` |
| `B355` | `8` | `0` | `L5-default-config` | `custom_qemu_822_plus_extern_bmc` | `b0f013db521f` |
| `B357` | `10` | `0` | `L5-default-config` | `stock_and_custom_qemu_822_plus_e12_pmemsave` | `55d9d11c0ace` |
| `B359` | `8` | `0` | `L5-default-config` | `stock_qemu_822` | `3f12c70dbec3` |
| `B361` | `10` | `0` | `L5-default-config` | `stock_qemu_822_tcg_and_nested_kvm` | `fd6223128628` |
| `B363` | `6` | `0` | `L5-default-config` | `stock_qemu_822` | `5649184a2b24` |
| `B365` | `22` | `2` | `L5-default-config + L6-lab-relaxed` | `stock_qemu_822_plus_e12_pmemsave` | `56a40376774d` |
| `B367` | `10` | `0` | `L5-default-config + native_historical_isa_cleanroom_nt_executive` | `stock_and_custom_qemu_822_aha1542_plus_native_qemu11_and_ski` | `4881bb539068` |
| `B369` | `14` | `0` | `L5-default-config` | `stock_qemu_822` | `9e9028e9652f` |
| `B371` | `22` | `0` | `L5-default-config` | `stock_qemu_822_and_macos_1114` | `7198db9216eb` |
| `B373` | `28` | `0` | `L5-default-config` | `custom_qemu_822_v5_win11_universal` | `e8291aa09d17` |
| `B375` | `6` | `0` | `L5-default-config` | `stock_qemu_822_ne2k_isa_socket_wire` | `62c59343e348` |
| `B377` | `20` | `0` | `L5-default-config` | `custom_qemu_822_v5_win11_universal_plus_usbnet_socket_wire` | `ec2fa1b4347b` |
| `B379` | `64` | `0` | `L5-default-config` | `custom_qemu_822_v5_win11_universal` | `e5ae890207d4` |
| `B381` | `40` | `0` | `L5-default-config` | `custom_qemu_822_v5_win11_universal` | `e2389736eaa4` |

---

## 5. Evidence Non-Promotion Ladder & External Boundaries

Every credit flag requiring external third-party authority remains strictly `False` in `B382-FINAL-MASTER-LEDGER-v1.json`:

- `hardware_credit: False` (`T23`: physical silicon / SLICES-RI access).
- `signing_credit: False` and `arm64_ring0_l5_default_config_credit: False` (`T22`: Microsoft Partner Center EV / WHQL attestation signing).
- `legal_credit: False`, `publication_credit: False`, `public_repo_pushed: False` (`T24`: legal counsel sign-off and separate human authorization).
- `microsoft_historical_os_boot_credit: False` (proprietary Microsoft retail OS media/firmware for NT MIPS/Alpha/PPC, Server 2003/2008 IA-64, and Windows RT 8.1).

Local programme pass complete. Universal runtime compatibility remains incomplete.
