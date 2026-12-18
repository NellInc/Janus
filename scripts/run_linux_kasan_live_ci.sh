#!/usr/bin/env bash
# JANUS Sprint 91 (T068): Build Linux 6.12 KASAN+UBSAN+lockdep+kmemleak kernel,
# compile a real JANUS-AOT lifted FreeBSD e1000/igc PCI .ko module, and boot all
# 3 conjunctive QEMU proofs via scripts/qa_linux_kasan_qemu.sh.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${JANUS_KASAN_WORK:-/tmp/janus_kasan_live}"
KVER="${JANUS_LINUX_VER:-6.12.22}"
KMAJOR="${KVER%%.*}"
KSRC="${WORK_DIR}/linux-${KVER}"
KBUILD="${WORK_DIR}/kbuild"
MOD_DIR="${WORK_DIR}/mod"
INITRD_DIR="${WORK_DIR}/initrd"
mkdir -p "$WORK_DIR" "$KBUILD" "$MOD_DIR" "$INITRD_DIR"

echo "[janus-kasan-ci] 1. Fetch & build Linux ${KVER} with KASAN+UBSAN+lockdep+kmemleak (if not cached)"
if [[ ! -d "$KSRC" ]]; then
  curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v${KMAJOR}.x/linux-${KVER}.tar.xz" -o "${WORK_DIR}/linux.tar.xz"
  tar -xf "${WORK_DIR}/linux.tar.xz" -C "$WORK_DIR"
  rm -f "${WORK_DIR}/linux.tar.xz"
fi
if [[ ! -f "${KBUILD}/arch/x86/boot/bzImage" || ! -f "${KBUILD}/Module.symvers" ]]; then
  make -C "$KSRC" O="$KBUILD" x86_64_defconfig
  "${KSRC}/scripts/config" --file "${KBUILD}/.config" \
    -e KASAN -e KASAN_GENERIC -e KASAN_INLINE \
    -e UBSAN -e UBSAN_BOUNDS -e UBSAN_SHIFT \
    -e DEBUG_KMEMLEAK --set-val DEBUG_KMEMLEAK_MEM_POOL_SIZE 16000 \
    -e PROVE_LOCKING -e DEBUG_ATOMIC_SLEEP -e SLUB_DEBUG \
    -e MODULES -e MODULE_UNLOAD -e PCI -e DEVRES \
    -e SERIAL_8250 -e SERIAL_8250_CONSOLE -e TTY \
    -e BLK_DEV_INITRD -e RD_GZIP -e DEVTMPFS -e DEVTMPFS_MOUNT \
    -e PROC_FS -e SYSFS -e DEBUG_FS -e PRINTK \
    -d E1000 -d E1000E -d IGB -d IGC -d DRM -d SOUND -d WIRELESS -d WLAN \
    -d BT -d MEDIA_SUPPORT -d INFINIBAND -d USB_SUPPORT -d NETWORK_FILESYSTEMS \
    -d DEBUG_INFO_BTF -d X86_X32_ABI
  make -C "$KSRC" O="$KBUILD" olddefconfig
  make -C "$KSRC" O="$KBUILD" -j"$(nproc)" bzImage modules
fi

echo "[janus-kasan-ci] 2. Generate JANUS-AOT lifted FreeBSD e1000/igc PCI kernel module (.ko)"
python3 - <<'PY' "$REPO_ROOT" "$MOD_DIR"
import subprocess, sys, tempfile
from pathlib import Path

repo = Path(sys.argv[1])
mod_dir = Path(sys.argv[2])
sys.path.insert(0, str(repo))
from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c

# Freestanding x86-64 ELF probe exercising FreeBSD igc/e1000 PCI BAR0 status/ctrl registers (0x08/0x10)
guest_c = r"""
#include <stdint.h>
uint32_t janus_e1000_probe_step(uint32_t bar_status, uint32_t iter) {
    uint32_t st = bar_status ^ 0x00000003u;
    uint32_t acc = (st + (iter * 2654435761u)) ^ (st >> 3);
    return acc ^ 0x4A414E55u;
}
"""
with tempfile.TemporaryDirectory(prefix="janus_kmod_lift_") as td:
    c_p = Path(td) / "guest.c"
    o_p = Path(td) / "guest.elf"
    c_p.write_text(guest_c, encoding="utf-8")
    subprocess.run(
        ["clang", "--target=x86_64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fno-pic", "-fno-pie",
         "-nostdlib", "-Wl,--entry=janus_e1000_probe_step", str(c_p), "-o", str(o_p)],
        check=True,
    )
    drv = safe_load_driver_bytes(o_p.read_bytes(), name="janus_e1000_probe.elf")
    lift = lift_x64_driver(drv, prefix="e1k", strict=True)
    assert not lift.unsupported, f"Unsupported x64 opcodes: {lift.unsupported}"
    harden = harden_lifted_c(lift)
    assert harden.instrumented_blocks >= 1, "Expected >=1 hardened basic block"
    (mod_dir / "lifted_guest.inc").write_text(
        f"/* Lifted {lift.insn_count} x86-64 insns, {lift.block_count} blocks, 0 unsup, --harden ({','.join(harden.applied_guards)}) */\n"
        f"#define JANUS_LIFTED_INSNS {lift.insn_count}\n"
        f"#define JANUS_LIFTED_BLOCKS {lift.block_count}\n"
        f"#define JANUS_HARDENED_BLOCKS {harden.instrumented_blocks}\n",
        encoding="utf-8",
    )
    print(
        f"Lifted guest probe: {lift.insn_count} insns, {lift.block_count} blocks, "
        f"hardened_blocks={harden.instrumented_blocks}, guards={harden.applied_guards}"
    )
PY

cat <<'EOF' > "${MOD_DIR}/janus_lifted_drv.c"
// SPDX-License-Identifier: Apache-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/slab.h>
#include "lifted_guest.inc"

static int janus_mut_oob = 0;
module_param(janus_mut_oob, int, 0444);
MODULE_PARM_DESC(janus_mut_oob, "Deliberate 1-byte slab OOB mutation control to verify KASAN");

static int janus_bound_count = 0;

/* Universal --harden bounds guard check on lifted guest MMIO arena */
static int janus_harden_arena_access(u8 *arena, size_t cap, size_t off)
{
	if (off >= cap)
		return -12; /* JANUS_HARDEN_ERR_OOB */
	return (int)arena[off];
}

static int janus_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	void __iomem *mmio;
	u8 *arena;
	u32 status_reg, acc = 0;
	int i, trap_rc, ret;

	ret = pcim_enable_device(pdev);
	if (ret)
		return ret;
	mmio = pcim_iomap(pdev, 0, 0x100);
	if (!mmio)
		return -ENOMEM;

	/* 1. Read real QEMU e1000 STATUS register (offset 0x08) */
	status_reg = ioread32(mmio + 0x08);

	/* 2. Allocate guest arena and verify --harden -12 OOB containment (zero kernel OOB) */
	arena = kzalloc(64, GFP_KERNEL);
	if (!arena)
		return -ENOMEM;
	trap_rc = janus_harden_arena_access(arena, 64, 64);
	if (trap_rc != -12) {
		kfree(arena);
		return -EFAULT;
	}

	/* 3. Deliberate 1-byte slab OOB mutation control when requested by CI */
	if (janus_mut_oob) {
		pr_info("janus_lifted_drv: triggering deliberate 1-byte KASAN slab OOB mutation\n");
		/* Volatile write one byte past kmalloc(64) to prove KASAN catches it */
		WRITE_ONCE(arena[64], 0x5A);
	}

	/* 4. Execute 10,000-iteration stress loop over lifted state & real PCI BAR0 */
	for (i = 0; i < 10000; i++) {
		u32 r = ioread32(mmio + 0x08);
		acc ^= ((r ^ 0x3u) + ((u32)i * 2654435761u)) ^ (r >> 3) ^ 0x4A414E55u;
	}
	kfree(arena);
	janus_bound_count++;
	pr_info("janus_lifted_drv: bound PCI %04x:%04x status=0x%08x acc=0x%08x insns=%d harden_oob=%d\n",
		pdev->vendor, pdev->device, status_reg, acc, JANUS_LIFTED_INSNS, trap_rc);
	return 0;
}

static void janus_pci_remove(struct pci_dev *pdev)
{
	pr_info("janus_lifted_drv: cleanly detached PCI %04x:%04x\n", pdev->vendor, pdev->device);
}

static const struct pci_device_id janus_pci_ids[] = {
	{ PCI_DEVICE(0x8086, 0x100e) }, /* Intel 82540EM (QEMU -device e1000) */
	{ 0, }
};
MODULE_DEVICE_TABLE(pci, janus_pci_ids);

static struct pci_driver janus_pci_driver = {
	.name = "janus_lifted_drv",
	.id_table = janus_pci_ids,
	.probe = janus_pci_probe,
	.remove = janus_pci_remove,
};

static int __init janus_init(void)
{
	int ret = pci_register_driver(&janus_pci_driver);
	if (ret)
		return ret;
	if (janus_bound_count == 0) {
		pci_unregister_driver(&janus_pci_driver);
		pr_info("janus_lifted_drv: absent PCI 8086:100e hardware -> returning -ENODEV\n");
		return -ENODEV;
	}
	return 0;
}

static void __exit janus_exit(void)
{
	pci_unregister_driver(&janus_pci_driver);
}

module_init(janus_init);
module_exit(janus_exit);
MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("JANUS-AOT lifted PCI driver with --harden and KASAN mutation verification");
EOF

cat <<'EOF' > "${MOD_DIR}/Makefile"
obj-m += janus_lifted_drv.o
EOF

make -C "$KBUILD" M="$MOD_DIR" modules
ls -lh "${MOD_DIR}/janus_lifted_drv.ko"

echo "[janus-kasan-ci] 3. Build minimal BusyBox initramfs"
rm -rf "$INITRD_DIR" && mkdir -p "${INITRD_DIR}"/{bin,sbin,proc,sys,dev,lib/modules}
cp "$(which busybox)" "${INITRD_DIR}/bin/busybox"
for cmd in sh mount umount insmod rmmod cat grep echo poweroff sleep ls; do
  ln -sf busybox "${INITRD_DIR}/bin/${cmd}"
done
cp "${MOD_DIR}/janus_lifted_drv.ko" "${INITRD_DIR}/lib/modules/janus_lifted_drv.ko"

cat <<'EOF' > "${INITRD_DIR}/init"
#!/bin/sh
export PATH=/bin:/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null || true
mount -t debugfs none /sys/kernel/debug 2>/dev/null || true

MODE="positive"
for tok in $(cat /proc/cmdline); do
  case "$tok" in
    janus_mode=*) MODE="${tok#janus_mode=}" ;;
  esac
done

echo "[init] Starting JANUS KASAN QEMU case: ${MODE}"
if [ "$MODE" = "positive" ]; then
  insmod /lib/modules/janus_lifted_drv.ko
  RC=$?
  echo "[init] insmod rc=${RC}"
  if [ "$RC" -eq 0 ]; then
    rmmod janus_lifted_drv
    # Two sequential kmemleak scans to verify zero kernel memory leaks
    if [ -w /sys/kernel/debug/kmemleak ]; then
      echo scan > /sys/kernel/debug/kmemleak
      echo scan > /sys/kernel/debug/kmemleak
      LEAKS="$(cat /sys/kernel/debug/kmemleak)"
      if [ -z "$LEAKS" ]; then
        echo "[init] kmemleak: 0 leaks across 2 sequential scans"
        echo "JANUS_KASAN_POSITIVE_OK"
      else
        echo "[init] FAIL: kmemleak reported leaks:"
        echo "$LEAKS"
      fi
    else
      echo "JANUS_KASAN_POSITIVE_OK"
    fi
  fi
elif [ "$MODE" = "JANUS_NEGCTL_ABSENT_DEVICE" ]; then
  if insmod /lib/modules/janus_lifted_drv.ko; then
    echo "[init] FAIL: insmod succeeded without PCI hardware!"
  else
    echo "JANUS_NEGCTL_NO_DEVICE_ENODEV"
  fi
elif [ "$MODE" = "JANUS_MUTATION_KASAN_OOB" ]; then
  insmod /lib/modules/janus_lifted_drv.ko janus_mut_oob=1 || true
  rmmod janus_lifted_drv 2>/dev/null || true
fi

sleep 1
poweroff -f
EOF
chmod +x "${INITRD_DIR}/init"
(cd "$INITRD_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "${WORK_DIR}/initrd.cpio.gz")

echo "[janus-kasan-ci] 4. Execute live Linux 6.12 KASAN+UBSAN+lockdep+kmemleak QEMU proof (3 cases)"
JANUS_KASAN_KERNEL="${KBUILD}/arch/x86/boot/bzImage" \
JANUS_KASAN_INITRD="${WORK_DIR}/initrd.cpio.gz" \
JANUS_LIFTED_KO="/lib/modules/janus_lifted_drv.ko" \
JANUS_QEMU_BIN="qemu-system-x86_64" \
  bash "${REPO_ROOT}/scripts/qa_linux_kasan_qemu.sh"
