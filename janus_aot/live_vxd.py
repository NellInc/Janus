"""Live native ARM64 execution harness for AOT-lifted Win98 LE VxD ESDI_506.PDR.

Lifts the real 24,430-byte Windows 98 LE-format IOS port driver `ESDI_506.PDR`
(DDB = "ESDI_506", control proc = 0x00100000, 111 INT 20h VMM call sites) into
portable C, compiles it to native Apple Silicon ARM64 machine code, and invokes
its lifted VxD control procedure with Win9x lifecycle messages
(SYS_CRITICAL_INIT = 0x0000, DEVICE_INIT = 0x0001, SYS_DYNAMIC_DEVICE_INIT = 0x001B),
recording every authentic INT 20h VMM service call made by the lifted VxD's own code!

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict

from .formats import load_driver
from .lift_x86 import lift_x86_driver


VXD_HARNESS_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define GUEST_HEAP_BASE  0x00200000u
#define GUEST_HEAP_SIZE  0x00040000u
#define GUEST_STACK_BASE 0x00300000u
#define GUEST_STACK_SIZE 0x00010000u

static uint8_t g_img_ram[ESDI506_VXD_IMAGE_SIZE];
static uint8_t g_heap_ram[GUEST_HEAP_SIZE];
static uint8_t g_stack_ram[GUEST_STACK_SIZE];

static uint32_t g_vmm_calls = 0;
static uint32_t g_vmm_log[64];
static uint32_t g_vmm_log_n = 0;
static uint32_t g_port_ops = 0;

static uint32_t vxd_port_in(janus_bus_t *bus, uint16_t port, int width) {
    (void)bus; (void)port; (void)width;
    g_port_ops++;
    return 0x50u; /* DRDY | DSC */
}

static void vxd_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {
    (void)bus; (void)port; (void)val; (void)width;
    g_port_ops++;
}

static void vxd_on_vmm(janus_x86_cpu_t *c, uint32_t service_id) {
    g_vmm_calls++;
    if (g_vmm_log_n < 64) g_vmm_log[g_vmm_log_n++] = service_id;
    /* Standard Win9x VMM convention: CF=0 means success, EAX=0/handle */
    uint16_t vxd_id = (uint16_t)(service_id >> 16);
    uint16_t ord    = (uint16_t)(service_id & 0x7FFFu);
    c->eflags &= ~X86_CF;
    if (vxd_id == 0x0001u && ord == 0x0001u) {
        /* VMM_Get_Cur_VM_Handle -> EBX = VM handle */
        c->r[X86_EBX] = 0x00200400u;
    } else if (vxd_id == 0x0010u) {
        /* IOS_Register -> return 0 (success) */
        c->r[X86_EAX] = 0u;
    } else {
        c->r[X86_EAX] = 0u;
    }
}

int main(void) {
    memcpy(g_img_ram, esdi506_vxd_image_bytes, ESDI506_VXD_IMAGE_SIZE);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.port_in = vxd_port_in;
    bus.port_out = vxd_port_out;
    janus_bus_map(&bus, ESDI506_VXD_IMAGE_BASE, ESDI506_VXD_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_HEAP_BASE, GUEST_HEAP_SIZE, g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, GUEST_STACK_BASE, GUEST_STACK_SIZE, g_stack_ram, JANUS_MEM_RAM);

    /* Invoke lifted ESDI_506 control proc with SYS_DYNAMIC_DEVICE_INIT (0x1B) and DEVICE_INIT (0x01) */
    uint32_t msgs[3] = { 0x0000u, 0x0001u, 0x001Bu };
    uint32_t cf_results[3] = { 1, 1, 1 };
    uint64_t total_blocks = 0;

    for (int i = 0; i < 3; ++i) {
        janus_x86_cpu_t cpu;
        memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus;
        cpu.on_vmm = vxd_on_vmm;
        cpu.r[X86_EAX] = msgs[i];
        cpu.r[X86_EBX] = 0x00200400u; /* System VM handle */
        cpu.r[X86_ESP] = GUEST_STACK_BASE + GUEST_STACK_SIZE - 0x400u;
        cpu.r[X86_EBP] = cpu.r[X86_ESP];
        esdi506_vxd_call(&cpu, ESDI506_VXD_ENTRY_VA);
        cf_results[i] = (cpu.eflags & X86_CF) ? 1u : 0u;
        total_blocks += cpu.block_count;
    }

    printf("{\"driver\":\"esdi506_pdr\",\"fmt\":\"LE\",\"src_arch\":\"x86_32\",\"host_arch\":\"arm64\","
           "\"blocks_executed\":%llu,\"vmm_calls\":%u,\"port_ops\":%u,"
           "\"cf_sys_crit\":%u,\"cf_dev_init\":%u,\"cf_dyn_init\":%u,"
           "\"trap_count\":%u,\"fault_count\":%u,\"vmm_services\":[",
           (unsigned long long)total_blocks, g_vmm_calls, g_port_ops,
           cf_results[0], cf_results[1], cf_results[2],
           bus.trap_count, bus.fault_count);
    for (uint32_t i = 0; i < g_vmm_log_n; ++i) {
        printf("%s\"0x%08x\"", i ? "," : "", g_vmm_log[i]);
    }
    printf("]}\n");
    return (total_blocks > 0 && g_vmm_calls > 0 && bus.trap_count == 0) ? 0 : 1;
}
'''


def run_live_esdi506_vxd(
    pdr_path: str | Path,
    mutate_break_vmm: bool = False,
) -> Dict[str, Any]:
    """Lift real Win98 LE ESDI_506.PDR and execute its control proc natively on ARM64."""
    drv = load_driver(pdr_path, name="esdi506_vxd")
    lift = lift_x86_driver(drv, prefix="esdi506_vxd", strict=False)
    full_c = lift.c_source + "\n" + VXD_HARNESS_C
    if mutate_break_vmm:
        mutated_c = full_c.replace("cpu.on_vmm = vxd_on_vmm;", "cpu.on_vmm = 0; /* MUTATED */", 1)
        assert mutated_c != full_c, "ESDI_506 VMM mutation control replacement did not match!"
        full_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_live_vxd_") as td:
        c_file = Path(td) / "live_vxd.c"
        bin_file = Path(td) / "live_vxd"
        c_file.write_text(full_c)
        p = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable",
             str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"ESDI_506 live harness compile failed:\n{p.stderr}")
        r = subprocess.run([str(bin_file)], capture_output=True, text=True)
        out_line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "{}"
        data = json.loads(out_line)
        data["exit_code"] = r.returncode
        data["ddb_name"] = drv.ddb_name
        data["control_proc_va"] = f"0x{drv.control_proc_va:08x}" if drv.control_proc_va else None
        data["input_sha256"] = drv.sha256
        data["lifted_blocks"] = lift.block_count
        data["lifted_insns"] = lift.insn_count
        data["static_vmm_sites"] = len(drv.vmm_calls)
        return data
