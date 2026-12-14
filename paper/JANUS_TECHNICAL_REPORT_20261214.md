# JANUS: Fail-Closed Cross-Era and Cross-ISA Windows Driver Compatibility Engine

**Technical Programme Report & Evidence Synthesis**  
**Source Ledger:** `B380-FINAL-MASTER-LEDGER-v1.json` (`schema: janus.b380.final_master_programme_closure.v1`)  
**Timestamp (UTC):** `2026-12-14T18:45:01Z`  
**Standalone T5 Evaluator SHA-256:** `c8d1f3834688bef0e1f0c74f0b64dd5e69d16c5517ab0a45607ce52e88ab55a2`  
**Modal Compute Spend (Waves 5 to latest):** `$0.00` (Google Colab CPU High-RAM + local QEMU)  

---

## Abstract

JANUS is a fail-closed binary compatibility engine, static AOT cross-ISA driver lifter, and independent adversarial verification corpus for Windows kernel drivers spanning 30+ years of Windows releases (1994 Windows NT 3.5 and 1995-1998 Windows 95 / MS-DOS 7.10 through Windows 11 24H2 Build 26100.1742, released October 2024, on x64 and ARM64) and all **10/10 (`100.0%`) catalog processor architectures**. JANUS enforces a strict 9-level Evidence Non-Promotion Ladder (`L0` through `L8`), an isolated standalone 20-class host-oracle predicate library (`B295`, zero imports from engine code), mandatory post-seal 32-byte host-drawn dynamic nonces, differential negative controls (`NEGCTL`), bidirectional cross-arm swap-mutation rejections, and independent Two-Lens adversarial verification (`Truth-Lens` + `Landed-Lens`, defaulting to `refuted: true`).

Across **37 independently two-lens-cleared waves**, JANUS achieves **380 `L5-default-config`** and **26 strictly separated `L6-lab-relaxed`** (`406` combined) full `B295` T5 acceptances across all **20/20 (`100.0%`) device classes** (`20/20` multi-OS verified), with **`20/20` (`100.0%`) across ALL FOUR major tiers**: **`20/20` `x86`**, **`20/20` `amd64`**, **`20/20` `win11_x64` `L5`** and **`20/20` `win11_arm64` `L5`** (+ `1` `L6-lab-relaxed` native Ring-0 `.sys`) under default-config Microsoft UEFI Secure Boot ON + `swtpm` TPM 2.0 ON + `testsigning=OFF`, **`20/20` (`100.0%`) zero-kernel-signing Path B Ring-3 `L5` device classes** (`foreign_driver_ran_in_ring0=False`; `6/20` routing live hardware I/O through unmodified W^X or AOT-lifted foreign `.sys` code and `14/20` pairing AOT-lifted foreign `.sys` `DriverEntry` execution with clean-room Ring-3 I/O; inbox transport split: `11/20` `WinUSB.sys`-only, `4/20` `WmiAcpi.sys` `PNP0C14`-only, `5/20` inbox OS subsystems), live bidirectional wire-only Ethernet **RX + TX breaking `Wall E11` across 5 OSes and 3 architectures (`x86`, `amd64`, and Cross-ISA `amd64 -> arm64` on Windows 11 UEFI Secure Boot; `10/10` positive + `5/5` `NEGCTL`, zero COM2 delivery)**, turnkey HVCI-clean `T22` Microsoft Partner Center `.cab` submission bundles (`x64` + `ARM64`), **10/10 (`100.0%`) live catalog architectures**, **13 live Cross-ISA pairs** (`88` `L5` pairs), and **4 full-system QEMU + 1 user-mode `ski`** native historical ISA emulators (`microsoft_historical_os_boot_credit=False`). Every external third-party gate (`T22` EV/WHQL signing, `T23` physical silicon, `T24` legal/public release, and proprietary historical retail OS boot) remains explicitly `False`.

---

## 1. Headline Verified Programme Metrics

| Programme Dimension | Verified Value | Scope & Honesty Boundary |
| :--- | :--- | :--- |
| Two-lens-cleared waves | **`37 / 37`** | Every wave cleared (`refuted: false`, `findings: []`) |
| `L5-default-config` `B295` T5 acceptances | **`380`** | Real OS boots, host-drawn post-seal 32-byte nonces, `N1 + N2` vs `NEGCTL` |
| `L6-lab-relaxed` `B295` T5 acceptances | **`26`** | Strictly separated (`default_config_l5_claimed=False`) |
| Combined `B295` T5 acceptances (`L5 + L6`) | **`406`** | Zero cross-arm swap-mutation escapes across all waves |
| Zero-Kernel-Signing Path B Ring-3 (`L5`) | **`20 / 20 (100.0%)`** | `6/20` full foreign `.sys` I/O + `14/20` lifted `DriverEntry` + clean-room Ring-3 I/O (`foreign_driver_ran_in_ring0=False`); `11` WinUSB, `4` WmiAcpi, `5` inbox OS |
| Wall E11 Bidirectional Network RX + TX | **`BROKEN` (`10/10` pairs, `5` OSes, `3` arches)** | Wire-only `0x88B5` -> foreign `ne2000.sys` RX -> causal `0x0806` ARP (`x86`, `amd64`, Win11 x64 + Cross-ISA `amd64->arm64`, `0` COM2) |
| Catalog architectures proven live | **`10 / 10 (100.0%)`** | `alpha_axp_nt32, amd64, arm32, arm64, ia64, mips_nt32, ppc_nt32, x86, x86_16_pm, x86_16_real` |
| Stock QEMU 8.2.2 emulatable classes (`L5`) | **`15 / 15 (100.0%)`** | Unmodified stock QEMU 8.2.2 devices |
| Hardware device classes (`L5`) | **`19 / 19 (100.0%)`** | Includes Custom QEMU `8.2.2` `v5` + `ipmi-bmc-extern` |
| All `B295` device classes (`L5`) | **`20 / 20 (100.0%)`** | Includes operator-adopted `E12` QMP `pmemsave` oracle for `kernel_service` |
| Multi-OS verified `L5` classes (`>= 2` OSes) | **`20 / 20 (100.0%)`** | Every proven class verified on at least two distinct OS releases |
| Four-tier `20/20` completeness (`L5`) | **`x86` `20/20`**, **`amd64` `20/20`**, **`win11_x64` `20/20`**, **`win11_arm64` `20/20`** | Across `21` unique default-config `L5` OS SKUs |
| Turnkey `T22` Partner Center `.cab` bundles | **`2 / 2` (`x64` + `ARM64`, HVCI-clean `ExAllocatePool2`)** | Deterministic `MSCF v1.3`, `cabextract` verified (`signing_credit=False`) |
| `V78` Tracked-Source Pin Re-Seal | **`VERIFIED` (`T19 6/6` + live `ES1370` `win7_x86`)** | `aullrem_slow64` + `cfg_reg=0x80002004` + `772,499` WAV samples; `PA` pins preserved |
| Windows 11 x64 (`Build 26100.1742`, SB + TPM 2.0) | **`20/20 (100.0%)` `L5`** (`20/20` Path B Ring-3) | UEFI Secure Boot ON, `testsigning=OFF`, `win11_x64_vbs_hvci_live_hypervisor=True` |
| Windows 11 ARM64 (`Build 26100.1742`, SB + TPM 2.0) | **`20/20 (100.0%)` `L5`** (`20/20` Path B Ring-3) + **`1` `L6`** | Microsoft `AAVMF_CODE.ms.fd` SB ON; `arm64_ring0_l5_default_config_credit=False` |
| Live Cross-ISA pairs (`Wall E4`, `L5`) | **`13` pairs (`88` `L5` acceptances)** | `alpha_axp_nt32->amd64, alpha_axp_nt32->arm64, amd64->arm64, arm32->amd64, arm32->arm64, ia64->amd64, ia64->arm64, mips_nt32->amd64, mips_nt32->arm64, ppc_nt32->amd64, ppc_nt32->arm64, x86->amd64, x86->arm64` |
| Deep causal lifted Cross-ISA `-> arm64` | **`5 / 5` historical ISAs + `amd64`/`x86` -> `arm64` Path B** | `alpha_axp_nt32->arm64, arm32->arm64, ia64->arm64, mips_nt32->arm64, ppc_nt32->arm64` |
| Native historical ISA emulators | **`4` full-system QEMU + `1` user-mode `ski`** | `MIPS Magnum`, `Alpha Clipper`, `PPC 40p`, `ARM32 UEFI virt`, `HPE ski bski -forceuser` (`microsoft_historical_os_boot_credit=False`) |
| Cryptographic integrity (`SHA256SUMS`) | **`6165` entries re-verified across `38` dirs** | `0` private keys, `0` files `> 100 MB`, `0` `__pycache__` |
| Private engine CI (`NellInc/janus-engine`) | Commit `f8d6b5f709` (`isPrivate: true`) | `JANUS-AOT CI` (`49025412061`) + `Ubicloud CI` (`49025412024`) `success` |

---

## 2. System Architecture & Verification Pipeline

```mermaid
flowchart LR
    A["Legacy Driver Binary (PE32 / PE32+ / LE / NE / MZ)<br/>All 10/10 Catalog ISAs"] --> B["JANUS Static AOT Lifter & ABI Shims<br/>Zero-RWX C -> Native x64 / ARM64 / VxD"]
    B --> C1["Path A: Native Ring-0 .sys<br/>HVCI-Clean PE32+ / Partner Center CAB"]
    B --> C2["Path B: Ring-3 User-Mode Executive<br/>20/20 Classes (6/20 Foreign .sys I/O + 14/20 Lifted Entry), Zero Kernel Signing"]
    B --> C3["Native Historical Emulators<br/>QEMU Magnum/Clipper/40p/Virt + HPE Ski"]
    C1 --> D["Real OS Guest + Emulated Hardware<br/>Host-Drawn Post-Seal 32-Byte Nonce"]
    C2 --> D
    C3 --> D
    D --> E["Standalone B295 T5 + E11 Bidir Oracles<br/>N1 + N2 vs NEGCTL + Swap Reject"]
    E --> F["Two-Lens Adversarial Review<br/>Truth-Lens + Landed-Lens (refuted=false)"]
```

### Dual Deployment Paths on Modern Windows 11 (Secure Boot + HVCI)

1. **Path A (Kernel Mode, HVCI-Compliant + Attestation Ready):** Emits freestanding PE32+ (`0x8664` or `0xAA64`) `.sys` images with zero RWX sections, `SectionAlignment=4096`, `NX_COMPAT`, `ExAllocatePool2(POOL_FLAG_NON_PAGED)`, zero forbidden HVCI/BYOVD imports, and deterministic uncompressed `MSCF v1.3` Partner Center `.cab` packages (turnkey `x64` and `ARM64` bundles delivered in `B375`). Production default-config Ring-0 loading for custom `.sys` binaries awaits `T22` EV/WHQL signing.
2. **Path B (Zero-Kernel-Signing Ring-3 User-Mode NT Executive: `20/20` Complete):** Runs completely in Ring 3 across **all `20/20` (`100.0%`) device classes** on default-config Windows 11 24H2 (`x64` + `ARM64`) under guest-attested UEFI Secure Boot ON and `testsigning=OFF` (`CODE_INTEGRITY 0x0000C005`) plus `swtpm` TPM 2.0 ON, with **`foreign_driver_ran_in_ring0=False`**, **zero third-party Ring-0 `.sys` drivers**, and **zero unsigned `.sys` drivers** (`6/20` classes route live hardware I/O through unmodified W^X or AOT-lifted foreign `.sys` code; `14/20` execute statically AOT-lifted foreign `.sys` `DriverEntry` in an isolated Ring-3 sandbox paired with clean-room Ring-3 hardware/OS-subsystem executives):
   - `11/20` classes route all hardware I/O exclusively through inbox `WinUSB.sys` with native class drivers disabled (`Start=4`): `bluetooth`, `camera_imaging`, `filesystem`, `filter`, `human_interface`, `network`, `printer`, `serial_parallel`, `storage`, `usb`, `wireless`.
   - `4/20` classes route hardware I/O exclusively through inbox `WmiAcpi.sys` `PNP0C14` WMI methods: `bus_system`, `power_battery` (`CmBatt=4`), `sensor` (`IPMIDRV=4`), `virtualization` (`ring0_vioscsi=0`).
   - `5/20` classes pair Ring-3 lifted foreign `.sys` execution with inbox Windows OS subsystems: `audio` (WASAPI HDA), `display` (BasicDisplay GDI), `input` (RawInput), `kernel_service` (KsecDD), `smartcard_security` (TBS TPM 2.0).

### Wave 41 Highlights (`B379`: `20/20` Zero-Kernel-Signing Path B Ring-3 `L5` on Default-Config Windows 11)

- **Complete `20/20` (`100.0%`) Zero-Kernel-Signing Path B Ring-3 `L5` Coverage:** Across **32 Wave 41 cells (`96` live QEMU boots on credit-funded Google AI Ultra Colab High-Mem CPU VMs; `$0.00` Modal, `$0.00` Ubicloud)** on default-config Windows 11 24H2 (`Build 26100.1742`, guest-attested Microsoft UEFI Secure Boot ON and `testsigning=OFF` via `NtQuerySystemInformation(103/145)`, `CODE_INTEGRITY 0x0000C005`, host `swtpm` TPM 2.0 ON, `foreign_driver_ran_in_ring0=False`, zero unsigned `.sys`, zero third-party Ring-0 `.sys`, `64/64` on-disk PE32+ binaries verified zero-RWX, `92/96` boots matching current on-disk candidate EXE SHA-256 with `4/48` earlier-passing ARM64 arms explicitly marked `candidate_on_disk_sha_match=false`), JANUS added `+64` `L5-default-config` pairs (`+40` Cross-ISA `L5` pairs) with `32/32` bidirectional swap-mutation rejections under unmodified `B295` `evaluators.py` (`require_process_isolation=True`).
- **Honest Execution-Depth & Ring-0 Transport Split (`20/20` Path B Classes):** Across all `20/20` Path B classes: **`6/20`** route the live hardware I/O datapath through unmodified W^X or statically AOT-lifted foreign `.sys` code in Ring 3 (`filesystem`, `filter` lower, `human_interface`, `network`, `storage`, `usb`), while **`14/20`** execute a statically AOT-lifted foreign `.sys` `DriverEntry` in an isolated Ring-3 sandbox alongside a clean-room Ring-3 C hardware/OS-subsystem executive (`audio`, `bluetooth`, `bus_system`, `camera_imaging`, `display`, `input`, `kernel_service`, `power_battery`, `printer`, `sensor`, `serial_parallel`, `smartcard_security`, `virtualization`, `wireless`; in Wave 41, `2/32` cells use unmodified W^X `usbstor.sys` and `30/32` use AOT-lifted reconstructions). Inbox Ring-0 transport split: **`11/20`** `WinUSB.sys`-only (`Start=4` native drivers: `bluetooth, camera_imaging, filesystem, filter, human_interface, network, printer, serial_parallel, storage, usb, wireless`); **`4/20`** `WmiAcpi.sys` `PNP0C14`-only (`bus_system, power_battery, sensor, virtualization`); and **`5/20`** inbox Windows OS subsystems (`audio, display, input, kernel_service, smartcard_security`).

### Wave 40 Highlights (`B377`: Windows 11 `Wall E11` Bidirectional RX+TX incl. Cross-ISA `amd64->arm64`)

- **Windows 11 `Wall E11` Bidirectional Wire-Only Ethernet `RX + TX`:** Extended live wire-only `0x88B5` -> `0x0806` bidirectional Ethernet RX+TX onto default-config Windows 11 24H2 across BOTH `win11_x64` (unmodified 2005 XP x64 `ne2000.sys`, W^X zero-RWX + Ring-3 VEH, RX caller RVA `+0x22d4`) AND `win11_arm64` (**Cross-ISA `amd64 -> arm64`** statically AOT-lifted `ne2000.sys`, RX caller RVA `+0x22d4`) over clean-room DP8390 -> inbox `WinUSB.sys` -> QEMU `usb-net` RNDIS -> `-netdev socket` -> host PCAP (`com2_nonce_delivery_used=False`). Cumulative `Wall E11`: **`10/10` positive + `5/5` `NEGCTL` across `5` OSes and `3` architectures (`x86`, `amd64`, `arm64`)**.

### Wave 39 Highlights (`B375`: Wall E11 Broken, Turnkey T22 Partner Center CABs, and V78 Re-Seal)

- **Wall E11 Broken (Ring-0 Multi-OS Dual-Arch):** Windows 7 x86 (`7600`), Windows 10 Build 19044 x86 (1994 NT 3.5 `ne2000.sys`), and Windows XP x64 (`3790`), adjudicated by unmodified `b375_e11_rx_oracle.py` (`+6 L5`, `5/5` expected-red mutations).
- **Turnkey `T22` Microsoft Partner Center `.cab` Bundles (`x64` + `ARM64`):** Freestanding HVCI-clean Ring-0 `.sys` (`ExAllocatePool2`, `0` RWX, `SectionAlignment=4096`, `NX_COMPAT`) + deterministic `MSCF v1.3` `.cab` archives (`x64`: `f4195457b0bc0564...`, `ARM64`: `1c8203368d6f62b2...`), `cabextract`-verified (`signing_credit=False`, `arm64_ring0_l5_default_config_credit=False`).
- **`V78` Tracked-Source Pin Re-Seal (`ES1370` + `T19`):** `T19` `6/6` incl. `aullrem_slow64` + live `win7_x86` `ES1370` (`cfg_reg=0x80002004`, `772,499` non-zero WAV samples; `PA` pins preserved).

### Wave 38 & Wave 37 Highlights (`B373` & `B371`)

- **Complete `20/20` Across All Four Major Tiers (`B373`):** `x86` (`20/20`), `amd64` (`20/20`), `win11_x64` (`20/20`), and `win11_arm64` (`20/20`) under default-config UEFI Secure Boot + TPM 2.0.
- **`10/10` (`100.0%`) Live Catalog Architectures & Deep Causal ARM64 Cross-ISA (`B371`):** Including 16-bit Real-Mode DOS `MZ` (`x86_16_real`, `CR0.PE == 0`) and all `5/5` historical ISAs `alpha_axp_nt32->arm64, arm32->arm64, ia64->arm64, mips_nt32->arm64, ppc_nt32->arm64` (`13` live Cross-ISA pairs, `88` `L5` pairs).

---

## 3. Complete 20-Class Device Matrix (`L5` + `L6` + `20/20` Path B Ring-3)

| Device Class | `L5` Pairs | `L6` Pairs | Path B Transport | Target Arches | Target OSes (`count`) | Emulation Substrates |
| :--- | ---: | ---: | :--- | :--- | :--- | :--- |
| `storage` | `28` | `4` | `winusb_only` | `amd64, arm64, x86` | `8` (reactos_x86, srv2003_x64, srv2003r2_x64, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_aha1542, custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `network` | `60` | `2` | `winusb_only` | `amd64, arm64, x86, x86_16_pm, x86_16_real` | `18` (nt4_x86, reactos_x86, srv2003_x86, srv2008_x86, vista_x86, win10_x86, win11_arm64, win11_x64, win2000_x86, win7_x86, win81_x86, win8_x86, win95_x86, win98_dos71_realmode, win98_x86, winme_x86, winxp_x86, xp_x64) | `custom_qemu_822_v5_win11_usbnet_socket_wire, stock_qemu_1114_macos, stock_qemu_822, stock_qemu_822_ne2k_isa_socket_wire` |
| `display` | `18` | `2` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `audio` | `14` | `0` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `input` | `16` | `2` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `usb` | `30` | `2` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86, xp_x64) | `stock_qemu_822` |
| `serial_parallel` | `22` | `2` | `winusb_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `filesystem` | `18` | `2` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win2000_x86, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `bus_system` | `16` | `2` | `wmiacpi_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `printer` | `14` | `0` | `winusb_only` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `camera_imaging` | `18` | `2` | `winusb_only` | `amd64, arm64, x86` | `5` (win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `bluetooth` | `16` | `0` | `winusb_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_plus_extern_bmc, custom_qemu_822_v5_win11_universal` |
| `wireless` | `12` | `0` | `winusb_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_plus_extern_bmc, custom_qemu_822_v5_win11_universal` |
| `power_battery` | `12` | `0` | `wmiacpi_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_plus_extern_bmc, custom_qemu_822_v5_win11_universal` |
| `sensor` | `12` | `0` | `wmiacpi_only` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_plus_extern_bmc, custom_qemu_822_v5_win11_universal, stock_ipmi_bmc_extern_on_custom_qemu_822_v5` |
| `smartcard_security` | `12` | `0` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `4` (win10_x86, win11_arm64, win11_x64, win81_x86) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `virtualization` | `16` | `2` | `wmiacpi_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |
| `human_interface` | `18` | `2` | `winusb_only` | `amd64, arm64, x86` | `7` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_sp1_x64, win7_x86, xp_x64) | `stock_qemu_822, stock_qemu_822_nested_kvm` |
| `kernel_service` | `12` | `0` | `inbox_os_subsystem_ring3` | `amd64, arm64, x86` | `4` (win11_arm64, win11_x64, win7_sp1_x64, win7_x86) | `custom_qemu_822_v5_win11_universal, stock_qemu_822_e12_pmemsave_oracle` |
| `filter` | `16` | `2` | `winusb_only` | `amd64, arm64, x86` | `6` (reactos_x86, win10_x86, win11_arm64, win11_x64, win7_x86, xp_x64) | `custom_qemu_822_v5_win11_universal, stock_qemu_822` |

---

## 4. Wave-by-Wave Ledger Provenance (`37` Cleared Waves)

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

---

## 5. Evidence Non-Promotion Ladder & External Boundaries

Every credit flag requiring external third-party authority remains strictly `False` in `B380-FINAL-MASTER-LEDGER-v1.json`:

- `hardware_credit: False` (`T23`: physical silicon / SLICES-RI access pending admin approval).
- `signing_credit: False` and `arm64_ring0_l5_default_config_credit: False` (`T22`: Microsoft Partner Center EV / WHQL attestation signing required for custom Ring-0 `.sys` binaries on default-config Secure Boot + HVCI Windows 11; turnkey `x64` and `ARM64` `.cab` bundles are ready for upload).
- `legal_credit: False`, `publication_credit: False`, `public_repo_pushed: False` (`T24`: legal counsel sign-off on the clean `B347-T24` release packet and separate human authorization required before publishing `NellInc/janus-engine`).
- `microsoft_historical_os_boot_credit: False` (proprietary Microsoft retail OS media/firmware for NT MIPS/Alpha/PPC, Server 2003/2008 IA-64, and Windows RT 8.1 remain outside autonomous acquisition; all 5 historical ISAs are proven via both live deep causal Cross-ISA AOT on real Microsoft Windows and native QEMU/`ski` clean-room NT-ABI executives).

---

## 6. Reproducibility & Verification

```bash
cd research/win98-dvd-fix/ntmini/work/b380-final-master-closure-waves1-to-41-20261214-v1
python3 -B build_b380_master_closure.py && shasum -a 256 -c SHA256SUMS
```

Local programme pass complete. Universal runtime compatibility remains incomplete.
