# Lift a Legacy Kernel Driver Safely

Running unpatched ring-0 drivers directly on modern kernels breaks W^X, HVCI, and DMA isolation. JANUS separates driver lifting from hardware privilege using three guardrails: static C lifting, `--harden` bounds/MMIO checks, and IOMMU containment.

## 1. Check the Structured Clean-Room Shim Registry

JANUS organizes kernel ABI shims across four tiers (`P0_WDM`, `P1_VXD`, `P2_BSD_DDI`, `P3_MAC_DRVR`) in `janus_aot.shims`. Unknown kernel imports fail closed at lift time.

```python
from janus_aot.shims import assert_all_shims_wx_clean, list_shims_by_tier

assert_all_shims_wx_clean()
wdm = list_shims_by_tier("P0_WDM")
print(f"Verified {len(wdm)} W^X-clean P0 WDM/NDIS shims")
```

## 2. Lift a Legacy Driver to a W^X-Clean Target

```bash
JANUS_NO_ROSETTA=1 janus-aot convert unix_v7_pdp11_aout \
  --to linux_kmod_arm64 \
  --harden \
  --out-dir /tmp/janus_kmod_out
```

## 3. Validate Under Linux KASAN / Windows Driver Verifier / DriverKit

- **Linux (`packaging/dkms/dkms.conf` + `scripts/qa_linux_kasan_qemu.sh`):** Boot the lifted `.ko` in QEMU with KASAN and lockdep enabled, run the absent-device negative control (`-ENODEV`), and confirm an injected 1-byte OOB write triggers `BUG: KASAN:`.
- **Windows 11 (`scripts/qa_win11_verifier.ps1`):** Verify zero RWX PE32+ sections and arm Driver Verifier (`0x001209bb`) without weakening Secure Boot or HVCI.
- **macOS DriverKit (`scripts/qa_macos_dext_tart.sh`):** Verify Mach-O W^X segments (`initprot != 0x07`) and virtualized IOKit lifecycle in Tart; test physical PCIe hardware on a bare-metal Mac.
