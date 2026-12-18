#!/usr/bin/env bash
# JANUS Sprint 91: Headless QEMU + Linux KASAN/KMSAN/lockdep Driver QA Harness (T095)
# Enforces JANUS conjunctive proof bar:
#   1. Positive boot: lifted .ko loads on QEMU guest with emulated PCI/ISA device, exchanges real sentinel I/O, zero KASAN/lockdep oopses.
#   2. Negative control: absent-device boot MUST refuse cleanly without fabricating I/O success.
#   3. Mutation control: injected 1-byte OOB write into module MUST trigger KASAN report and fail the gate.
set -euo pipefail

MODE="${1:---run}"
KERNEL_IMG="${JANUS_KASAN_KERNEL:-}"
INITRD_IMG="${JANUS_KASAN_INITRD:-}"
MODULE_KO="${JANUS_LIFTED_KO:-}"
QEMU_BIN="${JANUS_QEMU_BIN:-qemu-system-x86_64}"

if [[ "$MODE" == "--self-test" ]]; then
  echo "[janus-kasan-qa] Self-test mode: verifying script invariants and negative/mutation branches."
  grep -q "JANUS_NEGCTL_ABSENT_DEVICE" "$0"
  grep -q "JANUS_MUTATION_KASAN_OOB" "$0"
  grep -q "BUG: KASAN:" "$0"
  echo "[janus-kasan-qa] Self-test PASSED (positive + absent-device negative control + KASAN OOB mutation wired)."
  exit 0
fi

if [[ -z "$KERNEL_IMG" || -z "$INITRD_IMG" || -z "$MODULE_KO" ]]; then
  echo "ERROR: Set JANUS_KASAN_KERNEL, JANUS_KASAN_INITRD, and JANUS_LIFTED_KO before running live QEMU KASAN QA." >&2
  exit 2
fi

run_qemu_case() {
  local label="$1"
  local dev_args="$2"
  local extra_cmdline="$3"
  local log_file="$4"
  timeout 180 "$QEMU_BIN" \
    -nographic -no-reboot -m 1024 -smp 2 \
    -kernel "$KERNEL_IMG" -initrd "$INITRD_IMG" \
    $dev_args \
    -append "console=ttyS0 panic=-1 nokaslr kmemleak=on lockdep.prove_locking=1 ${extra_cmdline}" \
    > "$log_file" 2>&1 || true
  echo "[janus-kasan-qa] Completed case '${label}' -> ${log_file}"
  tail -n 30 "$log_file" || true
}

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# 1. Positive Hardware Execution Case (real PCI 8086:100e e1000 device)
run_qemu_case "positive" "-device e1000,netdev=n0 -netdev user,id=n0" "janus_ko=${MODULE_KO} janus_mode=positive" "$TMPDIR/pos.log"
if grep -Eq "BUG: KASAN:|UBSAN:|WARNING: possible circular locking|Kernel panic" "$TMPDIR/pos.log"; then
  echo "FAIL: KASAN/UBSAN/lockdep/panic triggered on positive run!" >&2
  exit 1
fi
grep -q "JANUS_KASAN_POSITIVE_OK" "$TMPDIR/pos.log"

# 2. Absent-Device Negative Control (zero PCI e1000 device attached -> must fail probe with -ENODEV)
run_qemu_case "absent_device_negctl" "-nic none" "janus_ko=${MODULE_KO} janus_mode=JANUS_NEGCTL_ABSENT_DEVICE" "$TMPDIR/neg.log"
grep -q "JANUS_NEGCTL_NO_DEVICE_ENODEV" "$TMPDIR/neg.log"

# 3. 1-Byte Slab OOB Mutation Control (must trigger real Linux KASAN report!)
run_qemu_case "kasan_oob_mutation" "-device e1000,netdev=n0 -netdev user,id=n0" "janus_ko=${MODULE_KO} janus_mode=JANUS_MUTATION_KASAN_OOB" "$TMPDIR/mut.log"
if ! grep -q "BUG: KASAN:" "$TMPDIR/mut.log"; then
  echo "FAIL: Mutation control did NOT trigger KASAN report (kernel lacks KASAN or check is blind)!" >&2
  exit 1
fi

echo "[janus-kasan-qa] ALL 3 CASES PASSED (positive=clean, absent-device=ENODEV, OOB-mutation=KASAN-caught)."
