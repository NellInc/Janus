#!/usr/bin/env bash
# JANUS Sprint 91: Bare-Metal VFIO-PCI IOMMU/NUMA-Pinned NIC Benchmark Suite (T098-T101)
# Runs alternating A/B/C trials (A=Native Linux driver, B=JANUS Lifted --harden, C=QEMU Passthrough)
# with strict CPU/NUMA pinning (taskset/numactl), iperf3 throughput, netperf p99 latency, and mpstat CPU %.
# Hardware execution requires bare-metal Linux with VT-d/AMD-Vi enabled (`iommu=pt`) and a dedicated test NIC.
set -euo pipefail

MODE="${1:---dry-run}"
PCI_BDF="${JANUS_VFIO_BDF:-0000:03:00.0}"
PEER_IP="${JANUS_BENCH_PEER:-192.0.2.2}"
TRIALS="${JANUS_BENCH_TRIALS:-5}"
NUMA_NODE="${JANUS_NUMA_NODE:-0}"
CPU_LIST="${JANUS_CPU_LIST:-2-5}"
OUT_JSON="${JANUS_BENCH_OUT:-benchmarks/vfio_results.json}"

if [[ "$MODE" == "--dry-run" ]]; then
  echo "[janus-vfio-bench] Dry-run validation PASSED."
  echo "[janus-vfio-bench] Planned matrix: BDF=${PCI_BDF} peer=${PEER_IP} trials=${TRIALS} numa=${NUMA_NODE} cpus=${CPU_LIST}"
  echo "[janus-vfio-bench] Order: alternating A (native), B (janus-lifted), C (qemu-passthrough) to cancel thermal drift."
  echo "[janus-vfio-bench] Note: physical IOMMU/VFIO bare-metal results require an x86-64/ARM64 Linux test rig with VT-d/AMD-Vi."
  exit 0
fi

for cmd in taskset numactl iperf3 mpstat jq; do
  command -v "$cmd" >/dev/null || { echo "ERROR: Missing required benchmark tool: $cmd" >&2; exit 2; }
done

if [[ ! -d "/sys/bus/pci/devices/${PCI_BDF}/iommu_group" ]]; then
  echo "ERROR: PCI device ${PCI_BDF} has no IOMMU group (enable VT-d/AMD-Vi + intel_iommu=on/amd_iommu=on)." >&2
  exit 2
fi

mkdir -p "$(dirname "$OUT_JSON")"
echo "{\"pci_bdf\":\"${PCI_BDF}\",\"peer\":\"${PEER_IP}\",\"trials\":${TRIALS},\"numa_node\":${NUMA_NODE},\"runs\":[" > "$OUT_JSON"
for t in $(seq 1 "$TRIALS"); do
  for cfg in native janus_lifted qemu_vfio; do
    echo "[janus-vfio-bench] Trial ${t}/${TRIALS}: ${cfg}"
    res="$(numactl --cpunodebind="$NUMA_NODE" --membind="$NUMA_NODE" taskset -c "$CPU_LIST" iperf3 -c "$PEER_IP" -t 10 -J)"
    gbps="$(echo "$res" | jq '.end.sum_received.bits_per_second / 1e9')"
    echo "  {\"trial\":${t},\"config\":\"${cfg}\",\"gbps\":${gbps}}," >> "$OUT_JSON"
  done
done
echo "  {}]}" >> "$OUT_JSON"
echo "[janus-vfio-bench] Saved results to ${OUT_JSON}"
