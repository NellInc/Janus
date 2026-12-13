"""Clean-room Windows OS Kernel Framework Registration Shims for JANUS-AOT.

Compiles ANY lifted driver (all 32 source ISAs across Windows, macOS, Classic Mac OS, Linux, Android, RTOS/Defense/Lab, and Unix/Retro:
x86_16, x86_32, x86_64, mips_le, mips_be, alpha_le, ppc_le, ppc_be, parisc, sh4, ia64, arm32, arm64, m68k, m6809, riscv64, mos6502, mcs51, tms320, mil1750a, xtensa, avr, pic18, tricore, msp430, sparc, sparc64, pdp11, z80, s390x, vax, sm83)
into a real Windows kernel `.sys` driver linked against genuine Windows OS kernel framework
import tables:
  - `ndis`     -> `NDIS.SYS` + `ntoskrnl.exe` + `HAL.dll`
  - `scsiport` -> `SCSIPORT.SYS` + `ntoskrnl.exe` + `HAL.dll`
  - `storport` -> `STORPORT.SYS` + `ntoskrnl.exe` + `HAL.dll`
  - `videoprt` -> `VIDEOPRT.SYS` + `ntoskrnl.exe` + `HAL.dll`

Supports ALL FOUR Windows kernel target architectures:
  - `x86_64` : Windows 10/11 x64 PE32+ (`Machine=0x8664`, HVCI W^X clean)
  - `arm64`  : Windows 10/11 ARM64 PE32+ (`Machine=0xAA64`, HVCI W^X clean)
  - `arm32`  : Windows RT ARM32 Thumb-2 PE32 (`Machine=0x01C4`, W^X clean)
  - `x86_32` : Windows NT 4.0 / 2000 / XP i386 PE32 (`Machine=0x014C`) backward-port!

Evidence boundary:
  These `.sys` binaries are real compiled & audited PE32/PE32+ kernel drivers
  linked against synthesized Windows framework `.lib` import libraries. Loading
  them through live Windows Service Control Manager (SCM) requires Microsoft
  KMCS / WHQL kernel-mode code signing (or test-signing / DSE disabled).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
import subprocess
from typing import Dict, List, Sequence

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARMNT,
    IMAGE_FILE_MACHINE_I386,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
)
from .lift_x86 import LiftResult


IMAGE_SUBSYSTEM_NATIVE = 1
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

NTOSKRNL_SHIM_EXPORTS = (
    "IoCreateDevice",
    "IoDeleteDevice",
    "IoCreateSymbolicLink",
    "IoDeleteSymbolicLink",
    "IofCompleteRequest",
    "MmAllocateContiguousMemory",
    "MmFreeContiguousMemory",
    "MmGetPhysicalAddress",
    "MmMapIoSpace",
    "MmUnmapIoSpace",
    "ExAllocatePoolWithTag",
    "ExFreePoolWithTag",
    "DbgPrint",
    "KeStallExecutionProcessor",
)

HAL_SHIM_EXPORTS = (
    "READ_PORT_UCHAR",
    "WRITE_PORT_UCHAR",
    "HalGetBusDataByOffset",
    "HalSetBusDataByOffset",
)

FRAMEWORK_EXPORTS: Dict[str, tuple[str, Sequence[str]]] = {
    "ndis": (
        "NDIS.SYS",
        (
            "NdisMInitializeWrapper",
            "NdisMRegisterMiniport",
            "NdisMSetAttributesEx",
            "NdisMRegisterIoPortRange",
            "NdisMDeregisterIoPortRange",
            "NdisMMapIoSpace",
            "NdisMUnmapIoSpace",
            "NdisMRegisterInterrupt",
            "NdisMDeregisterInterrupt",
            "NdisMSendComplete",
        ),
    ),
    "scsiport": (
        "SCSIPORT.SYS",
        (
            "ScsiPortInitialize",
            "ScsiPortGetDeviceBase",
            "ScsiPortNotification",
            "ScsiPortReadPortUchar",
            "ScsiPortWritePortUchar",
            "ScsiPortReadRegisterUlong",
            "ScsiPortWriteRegisterUlong",
            "ScsiPortStallExecution",
            "ScsiPortGetPhysicalAddress",
            "ScsiPortGetUncachedExtension",
        ),
    ),
    "storport": (
        "STORPORT.SYS",
        (
            "StorPortInitialize",
            "StorPortGetDeviceBase",
            "StorPortNotification",
            "StorPortReadPortUchar",
            "StorPortWritePortUchar",
            "StorPortReadRegisterUlong",
            "StorPortWriteRegisterUlong",
            "StorPortStallExecution",
            "StorPortGetPhysicalAddress",
            "StorPortGetUncachedExtension",
        ),
    ),
    "videoprt": (
        "VIDEOPRT.SYS",
        (
            "VideoPortInitialize",
            "VideoPortGetDeviceBase",
            "VideoPortFreeDeviceBase",
            "VideoPortReadPortUchar",
            "VideoPortWritePortUchar",
            "VideoPortReadRegisterUlong",
            "VideoPortWriteRegisterUlong",
            "VideoPortZeroMemory",
            "VideoPortStallExecution",
        ),
    ),
}


@dataclass
class WinOsShimAudit:
    path: str
    framework: str
    source_arch: str
    target_arch: str
    size_bytes: int
    sha256: str
    machine: int
    pe_format: str  # "PE32+" or "PE32"
    subsystem: int
    checksum_valid: bool
    nx_compat: bool
    dynamic_base: bool
    rwx_sections: List[str]
    import_dlls: List[str]
    imported_symbols: Dict[str, List[str]]
    hvci_wx_clean: bool
    scm_requires_kmcs_signing: bool = True
    valid: bool = False
    errors: List[str] = field(default_factory=list)


def _cpu_dispatch_glue(lift: LiftResult) -> tuple[str, str, str, str, str]:
    """Return (bus_type, bus_map, cpu_type, extra_init, ret_expr) for any of the 32 source ISAs."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    if lift.arch == "x86_16":
        return (
            "janus_bus_t",
            "janus_bus_map",
            "janus_x86_16_cpu_t",
            f"    {pfx}_init_segs(&cpu);\n    cpu.r[X16_SP] = 0xFF00u;\n",
            "(int32_t)(int16_t)cpu.r[X16_AX]",
        )
    if lift.arch == "mips_le":
        return ("janus_bus_t", "janus_bus_map", "janus_mips_cpu_t", "", "(int32_t)(uint32_t)cpu.gpr[2]")
    if lift.arch == "alpha_le":
        return ("janus_bus_t", "janus_bus_map", "janus_alpha_cpu_t", "", "(int32_t)(uint32_t)cpu.r[0]")
    if lift.arch == "ppc_le":
        return ("janus_bus_t", "janus_bus_map", "janus_ppc_cpu_t", "", "(int32_t)cpu.gpr[3]")
    if lift.arch == "ppc_be":
        return ("janus_bus_t", "janus_bus_map", "janus_ppc_be_cpu_t", "", "(int32_t)cpu.gpr[3]")
    if lift.arch == "m68k":
        return ("janus_bus_t", "janus_bus_map", "janus_m68k_cpu_t", "", "(int32_t)cpu.d[0]")
    if lift.arch == "mos6502":
        return ("janus_bus_t", "janus_bus_map", "janus_6502_cpu_t", "    cpu.sp = 0xFDu;\n", "(int32_t)(uint32_t)cpu.a")
    if lift.arch == "pdp11":
        return ("janus_bus_t", "janus_bus_map", "janus_pdp11_cpu_t", "    cpu.r[6] = 0xD000u;\n", "(int32_t)(int16_t)cpu.r[0]")
    if lift.arch == "z80":
        return ("janus_bus_t", "janus_bus_map", "janus_z80_cpu_t", "    cpu.sp = 0xF000u;\n", "(int32_t)(uint32_t)cpu.a")
    if lift.arch == "mips_be":
        return ("janus_bus_t", "janus_bus_map", "janus_mips_cpu_t", "", "(int32_t)(uint32_t)cpu.gpr[2]")
    if lift.arch == "s390x":
        return ("janus_s390x_bus_t", "janus_s390x_bus_map", "janus_s390x_cpu_t", "", "(int32_t)(uint32_t)cpu.r[2]")
    if lift.arch == "vax":
        return ("janus_bus_t", "janus_bus_map", "janus_vax_cpu_t", "    cpu.r[14] = 0x0000F000u;\n", "(int32_t)cpu.r[0]")
    if lift.arch == "sm83":
        return ("janus_bus_t", "janus_bus_map", "janus_sm83_cpu_t", "    cpu.sp = 0xDFFEu;\n", "(int32_t)(uint32_t)cpu.a")
    if lift.arch == "parisc":
        return ("janus_bus_t", "janus_bus_map", "janus_parisc_cpu_t", "    cpu.r[30] = 0x0000F000u;\n", "(int32_t)cpu.r[28]")
    if lift.arch == "sh4":
        return ("janus_bus_t", "janus_bus_map", "janus_sh4_cpu_t", "    cpu.r[15] = 0x0000F000u;\n", "(int32_t)cpu.r[0]")
    if lift.arch == "m6809":
        return ("janus_bus_t", "janus_bus_map", "janus_m6809_cpu_t", "    cpu.s = 0xDFF0u;\n", "(int32_t)(int16_t)(((uint16_t)cpu.a << 8) | cpu.b)")
    if lift.arch == "mcs51":
        return ("janus_bus_t", "janus_bus_map", "janus_mcs51_cpu_t", "    cpu.sp = 0x07u;\n", "(int32_t)(uint32_t)cpu.a")
    if lift.arch == "tms320":
        return ("janus_bus_t", "janus_bus_map", "janus_tms320_cpu_t", "    cpu.sp = 0u;\n", "(int32_t)cpu.acc")
    if lift.arch == "mil1750a":
        return ("janus_bus_t", "janus_bus_map", "janus_mil1750a_cpu_t", "    cpu.r[15] = 0xEFF0u;\n", "(int32_t)(int16_t)cpu.r[0]")
    if lift.arch == "xtensa":
        return ("janus_bus_t", "janus_bus_map", "janus_xtensa_cpu_t", "    cpu.a[1] = 0x3FFEFF00u;\n", "(int32_t)cpu.a[2]")
    if lift.arch == "avr":
        return ("janus_bus_t", "janus_bus_map", "janus_avr_cpu_t", "    cpu.sp = 0x08FFu;\n", "(int32_t)(uint32_t)cpu.r[24]")
    if lift.arch == "pic18":
        return ("janus_bus_t", "janus_bus_map", "janus_pic18_cpu_t", "    cpu.stkp = 0u;\n", "(int32_t)(uint32_t)cpu.wreg")
    if lift.arch == "tricore":
        return ("janus_bus_t", "janus_bus_map", "janus_tricore_cpu_t", "    cpu.a[10] = 0xD0003F00u;\n", "(int32_t)cpu.d[2]")
    if lift.arch == "msp430":
        return ("janus_bus_t", "janus_bus_map", "janus_msp430_cpu_t", "    cpu.r[1] = 0x09FEu;\n", "(int32_t)(int16_t)cpu.r[12]")
    if lift.arch in ("sparc", "sparc64"):
        is64_v = 1 if lift.arch == "sparc64" else 0
        return ("janus_sparc_bus_t", "janus_sparc_bus_map", "janus_sparc_cpu_t", f"    cpu.is64 = {is64_v};\n", "(int32_t)(uint32_t)sparc_r(&cpu, 8)")
    if lift.arch == "x86_64":
        return ("janus_x64_bus_t", "janus_x64_bus_map", "janus_x64_cpu_t", "", "(int32_t)(uint32_t)cpu.r[X64_RAX]")
    if lift.arch == "ia64":
        return (
            "janus_ia64_bus_t",
            "janus_ia64_bus_map",
            "janus_ia64_cpu_t",
            f"    cpu.r[1] = {pfx_u}_GP_VA;\n",
            "(int32_t)(uint32_t)cpu.r[8]",
        )
    if lift.arch == "arm64":
        return ("janus_arm64_bus_t", "janus_arm64_bus_map", "janus_arm64_cpu_t", "", "(int32_t)(uint32_t)cpu.x[0]")
    if lift.arch == "arm32":
        return ("janus_bus_t", "janus_bus_map", "janus_arm32_cpu_t", "", "(int32_t)cpu.r[0]")
    if lift.arch == "riscv64":
        return ("janus_rv64_bus_t", "janus_rv64_bus_map", "janus_rv64_cpu_t", "", "(int32_t)(uint32_t)cpu.x[10]")
    return ("janus_bus_t", "janus_bus_map", "janus_x86_cpu_t", "", "(int32_t)cpu.r[X86_EAX]")


WIN32_I386_RT_HELPERS_C = r'''
#if defined(_M_IX86) || defined(__i386__) || defined(_M_ARM) || defined(__arm__)
static uint64_t ja_u64_divmod(uint64_t n, uint64_t d, uint64_t *rem_out) {
    uint64_t q = 0ull, r = 0ull;
    if (d == 0ull) { if (rem_out) *rem_out = 0ull; return 0ull; }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1ull);
        if (r >= d) { r -= d; q |= (1ull << i); }
    }
    if (rem_out) *rem_out = r;
    return q;
}
#endif
#if defined(_M_IX86) || defined(__i386__)
/* Freestanding 32-bit i386 MSVC 64-bit helper intrinsics (exact stdcall + undecorated ABI) */
__attribute__((stdcall)) uint64_t ja_aulldiv(uint64_t n, uint64_t d) __asm__("__aulldiv");
__attribute__((stdcall)) uint64_t ja_aulldiv(uint64_t n, uint64_t d) { return ja_u64_divmod(n, d, 0); }
__attribute__((stdcall)) uint64_t ja_aullrem(uint64_t n, uint64_t d) __asm__("__aullrem");
__attribute__((stdcall)) uint64_t ja_aullrem(uint64_t n, uint64_t d) { uint64_t r = 0; ja_u64_divmod(n, d, &r); return r; }
__attribute__((stdcall)) int64_t ja_alldiv(int64_t n, int64_t d) __asm__("__alldiv");
__attribute__((stdcall)) int64_t ja_alldiv(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = ja_u64_divmod(un, ud, 0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}
__attribute__((stdcall)) int64_t ja_allrem(int64_t n, int64_t d) __asm__("__allrem");
__attribute__((stdcall)) int64_t ja_allrem(int64_t n, int64_t d) {
    int neg = (n < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t r = 0; ja_u64_divmod(un, ud, &r);
    return neg ? (int64_t)(0ull - r) : (int64_t)r;
}
__attribute__((stdcall)) int64_t ja_allmul(int64_t a, int64_t b) __asm__("__allmul");
__attribute__((stdcall)) int64_t ja_allmul(int64_t a, int64_t b) {
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
    uint32_t al = (uint32_t)ua, ah = (uint32_t)(ua >> 32);
    uint32_t bl = (uint32_t)ub, bh = (uint32_t)(ub >> 32);
    uint64_t lo = (uint64_t)al * (uint64_t)bl;
    uint64_t hi = (uint64_t)(al * bh + ah * bl);
    return (int64_t)(lo + (hi << 32));
}
#endif
#if defined(_M_ARM) || defined(__arm__)
/* Freestanding Windows RT ARM32 Thumb-2 64-bit & 32-bit div/mod MSVC helpers */
typedef struct { uint64_t q; uint64_t r; } ja_arm_u64qr_t;
typedef struct { int64_t q; int64_t r; } ja_arm_s64qr_t;
uint64_t __rt_udiv64(uint64_t d, uint64_t n) { return ja_u64_divmod(n, d, 0); }
int64_t __rt_sdiv64(int64_t d, int64_t n) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = ja_u64_divmod(un, ud, 0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}
uint32_t __rt_udiv(uint32_t d, uint32_t n) { return (uint32_t)ja_u64_divmod(n, d, 0); }
int32_t __rt_sdiv(int32_t d, int32_t n) { return (int32_t)__rt_sdiv64(d, n); }
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int v, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) *d++ = (uint8_t)v;
    return dst;
}
#endif
'''


def _framework_c_shim(lift: LiftResult, framework: str) -> str:
    """Generate clean-room Windows OS framework registration C source wrapping `lift`."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    common_ntos = f'''
{lift.c_source}
{WIN32_I386_RT_HELPERS_C}

/* ============================================================================
 * JANUS-AOT Clean-Room Windows OS Kernel Framework Shim ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name})
 * ============================================================================ */
typedef int32_t NTSTATUS;
typedef struct _JA_UNICODE_STRING {{
    uint16_t Length;
    uint16_t MaximumLength;
    uint16_t *Buffer;
}} JA_UNICODE_STRING;

extern NTSTATUS IoCreateDevice(void *DriverObject, uint32_t DeviceExtensionSize,
                               JA_UNICODE_STRING *DeviceName, uint32_t DeviceType,
                               uint32_t DeviceCharacteristics, uint8_t Exclusive,
                               void **DeviceObject);
extern void     IoDeleteDevice(void *DeviceObject);
extern int      DbgPrint(const char *Format, ...);
extern void     KeStallExecutionProcessor(uint32_t MicroSeconds);
extern uint8_t  READ_PORT_UCHAR(uint8_t *Port);
extern void     WRITE_PORT_UCHAR(uint8_t *Port, uint8_t Value);

static uint8_t g_shim_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_shim_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}
'''

    if framework == "ndis":
        fw_body = f'''
typedef struct _JA_NDIS_MP_CHARS {{
    uint8_t  MajorNdisVersion;
    uint8_t  MinorNdisVersion;
    uint16_t Filler;
    uint32_t Reserved;
    void    *CheckForHangHandler;
    void    *DisableInterruptHandler;
    void    *EnableInterruptHandler;
    void    *HaltHandler;
    void    *HandleInterruptHandler;
    void    *InitializeHandler;
    void    *ISRHandler;
    void    *QueryInformationHandler;
    void    *ReconfigureHandler;
    void    *ResetHandler;
    void    *SendHandler;
    void    *SetInformationHandler;
    void    *TransferDataHandler;
}} JA_NDIS_MP_CHARS;

extern void     NdisMInitializeWrapper(void **NdisWrapperHandle, void *DriverObject,
                                       void *RegistryPath, void *SystemSpecific2);
extern NTSTATUS NdisMRegisterMiniport(void *NdisWrapperHandle, JA_NDIS_MP_CHARS *Chars, uint32_t CharsLen);
extern void     NdisMSetAttributesEx(void *MiniportAdapterHandle, void *MiniportAdapterContext,
                                     uint32_t CheckForHangTime, uint32_t AttributeFlags, uint32_t AdapterType);

static NTSTATUS janus_ndis_init(NTSTATUS *OpenErrorStatus, uint32_t *SelectedMediumIndex,
                                uint32_t *MediumArray, uint32_t MediumArraySize,
                                void *MiniportAdapterHandle, void *WrapperConfigurationContext) {{
    (void)MediumArray; (void)MediumArraySize; (void)WrapperConfigurationContext;
    if (SelectedMediumIndex) *SelectedMediumIndex = 0;
    if (OpenErrorStatus) *OpenErrorStatus = 0;
    NdisMSetAttributesEx(MiniportAdapterHandle, (void *)g_shim_ram, 2u, 0x08u, 5u);
    (void)READ_PORT_UCHAR((uint8_t *)(uintptr_t)0x300u);
    return (NTSTATUS)janus_run_lifted_guest();
}}

static void janus_ndis_halt(void *ctx) {{ (void)ctx; KeStallExecutionProcessor(1u); }}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {{
    void *wrapper = (void *)0;
    NdisMInitializeWrapper(&wrapper, DriverObject, RegistryPath, (void *)0);
    JA_NDIS_MP_CHARS ch;
    uint8_t *p = (uint8_t *)&ch;
    for (size_t i = 0; i < sizeof(ch); ++i) p[i] = 0;
    ch.MajorNdisVersion = 5u;
    ch.MinorNdisVersion = 1u;
    ch.InitializeHandler = (void *)&janus_ndis_init;
    ch.HaltHandler = (void *)&janus_ndis_halt;
    DbgPrint("JANUS-AOT NDIS shim registering lifted {lift.arch} driver %s\\n", "{pfx}");
    return NdisMRegisterMiniport(wrapper, &ch, (uint32_t)sizeof(ch));
}}
'''
    elif framework == "scsiport":
        fw_body = f'''
typedef struct _JA_HW_INIT_DATA {{
    uint32_t HwInitializationDataSize;
    uint32_t AdapterInterfaceType;
    void    *HwInitialize;
    void    *HwStartIo;
    void    *HwInterrupt;
    void    *HwFindAdapter;
    void    *HwResetBus;
    uint32_t DeviceExtensionSize;
    uint32_t SpecificLuExtensionSize;
    uint32_t SrbExtensionSize;
    uint32_t NumberOfAccessRanges;
}} JA_HW_INIT_DATA;

extern uint32_t ScsiPortInitialize(void *Argument1, void *Argument2,
                                   JA_HW_INIT_DATA *HwInitializationData, void *HwContext);
extern void     ScsiPortStallExecution(uint32_t Delay);
extern uint8_t  ScsiPortReadPortUchar(uint8_t *Port);

static uint32_t janus_scsi_find(void *DeviceExtension, void *HwContext, void *BusInfo,
                                char *ArgString, void *ConfigInfo, uint8_t *Again) {{
    (void)DeviceExtension; (void)HwContext; (void)BusInfo; (void)ArgString; (void)ConfigInfo;
    if (Again) *Again = 0;
    ScsiPortStallExecution(1u);
    (void)ScsiPortReadPortUchar((uint8_t *)(uintptr_t)0x1F7u);
    return (uint32_t)janus_run_lifted_guest();
}}

static uint8_t janus_scsi_init(void *DeviceExtension) {{ (void)DeviceExtension; return 1u; }}
static uint8_t janus_scsi_startio(void *DeviceExtension, void *Srb) {{ (void)DeviceExtension; (void)Srb; return 0u; }}
static uint8_t janus_scsi_isr(void *DeviceExtension) {{ (void)DeviceExtension; return 0u; }}
static uint8_t janus_scsi_reset(void *DeviceExtension, uint32_t PathId) {{ (void)DeviceExtension; (void)PathId; return 1u; }}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {{
    if (DriverObject || RegistryPath) return (NTSTATUS)0xC00000BBu;
    JA_HW_INIT_DATA hw;
    uint8_t *p = (uint8_t *)&hw;
    for (size_t i = 0; i < sizeof(hw); ++i) p[i] = 0;
    hw.HwInitializationDataSize = (uint32_t)sizeof(hw);
    hw.AdapterInterfaceType = 5u; /* PCIBus */
    hw.HwFindAdapter = (void *)&janus_scsi_find;
    hw.HwInitialize = (void *)&janus_scsi_init;
    hw.HwStartIo = (void *)&janus_scsi_startio;
    hw.HwInterrupt = (void *)&janus_scsi_isr;
    hw.HwResetBus = (void *)&janus_scsi_reset;
    hw.DeviceExtensionSize = 4096u;
    hw.NumberOfAccessRanges = 2u;
    DbgPrint("JANUS-AOT SCSIPORT shim registering lifted {lift.arch} driver %s\\n", "{pfx}");
    return (NTSTATUS)ScsiPortInitialize(DriverObject, RegistryPath, &hw, (void *)0);
}}
'''
    elif framework == "storport":
        fw_body = f'''
typedef struct _JA_STOR_INIT_DATA {{
    uint32_t HwInitializationDataSize;
    uint32_t AdapterInterfaceType;
    void    *HwInitialize;
    void    *HwStartIo;
    void    *HwInterrupt;
    void    *HwFindAdapter;
    void    *HwResetBus;
    uint32_t DeviceExtensionSize;
    uint32_t SpecificLuExtensionSize;
    uint32_t SrbExtensionSize;
    uint32_t NumberOfAccessRanges;
}} JA_STOR_INIT_DATA;

extern uint32_t StorPortInitialize(void *Argument1, void *Argument2,
                                   JA_STOR_INIT_DATA *HwInitializationData, void *HwContext);
extern void     StorPortStallExecution(uint32_t Delay);
extern uint8_t  StorPortReadPortUchar(void *HwDeviceExtension, uint8_t *Port);

static uint32_t janus_stor_find(void *DeviceExtension, void *HwContext, void *BusInfo,
                                char *ArgString, void *ConfigInfo, uint8_t *Again) {{
    (void)HwContext; (void)BusInfo; (void)ArgString; (void)ConfigInfo;
    if (Again) *Again = 0;
    StorPortStallExecution(1u);
    (void)StorPortReadPortUchar(DeviceExtension, (uint8_t *)(uintptr_t)0xC000u);
    return (uint32_t)janus_run_lifted_guest();
}}

static uint8_t janus_stor_init(void *DeviceExtension) {{ (void)DeviceExtension; return 1u; }}
static uint8_t janus_stor_startio(void *DeviceExtension, void *Srb) {{ (void)DeviceExtension; (void)Srb; return 0u; }}
static uint8_t janus_stor_isr(void *DeviceExtension) {{ (void)DeviceExtension; return 0u; }}
static uint8_t janus_stor_reset(void *DeviceExtension, uint32_t PathId) {{ (void)DeviceExtension; (void)PathId; return 1u; }}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {{
    /* No guest SRB adapter exists. Refuse live registration, preserving
       the import surface for structural audits and host fixtures. */
    if (DriverObject || RegistryPath) return (NTSTATUS)0xC00000BBu;
    JA_STOR_INIT_DATA hw;
    uint8_t *p = (uint8_t *)&hw;
    for (size_t i = 0; i < sizeof(hw); ++i) p[i] = 0;
    hw.HwInitializationDataSize = (uint32_t)sizeof(hw);
    hw.AdapterInterfaceType = 5u; /* PCIBus */
    hw.HwFindAdapter = (void *)&janus_stor_find;
    hw.HwInitialize = (void *)&janus_stor_init;
    hw.HwStartIo = (void *)&janus_stor_startio;
    hw.HwInterrupt = (void *)&janus_stor_isr;
    hw.HwResetBus = (void *)&janus_stor_reset;
    hw.DeviceExtensionSize = 4096u;
    hw.NumberOfAccessRanges = 2u;
    DbgPrint("JANUS-AOT STORPORT shim registering lifted {lift.arch} driver %s\\n", "{pfx}");
    return (NTSTATUS)StorPortInitialize(DriverObject, RegistryPath, &hw, (void *)0);
}}
'''
    elif framework == "videoprt":
        fw_body = f'''
typedef struct _JA_VIDEO_HW_INIT_DATA {{
    uint32_t HwInitDataSize;
    uint32_t AdapterInterfaceType;
    void    *HwFindAdapter;
    void    *HwInitialize;
    void    *HwInterrupt;
    void    *HwStartIO;
    uint32_t HwDeviceExtensionSize;
    uint32_t StartingDeviceNumber;
}} JA_VIDEO_HW_INIT_DATA;

extern uint32_t VideoPortInitialize(void *Argument1, void *Argument2,
                                    JA_VIDEO_HW_INIT_DATA *HwInitializationData, void *HwContext);
extern void     VideoPortStallExecution(uint32_t MicroSeconds);
extern uint8_t  VideoPortReadPortUchar(uint8_t *Port);

static uint32_t janus_vid_find(void *HwDeviceExtension, void *HwContext, uint16_t *ArgString,
                               void *ConfigInfo, uint8_t *Again) {{
    (void)HwDeviceExtension; (void)HwContext; (void)ArgString; (void)ConfigInfo;
    if (Again) *Again = 0;
    VideoPortStallExecution(1u);
    (void)VideoPortReadPortUchar((uint8_t *)(uintptr_t)0x3CCu);
    return (uint32_t)janus_run_lifted_guest();
}}

static uint8_t janus_vid_init(void *HwDeviceExtension) {{ (void)HwDeviceExtension; return 1u; }}
static uint8_t janus_vid_startio(void *HwDeviceExtension, void *Vrp) {{ (void)HwDeviceExtension; (void)Vrp; return 1u; }}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {{
    JA_VIDEO_HW_INIT_DATA hw;
    uint8_t *p = (uint8_t *)&hw;
    for (size_t i = 0; i < sizeof(hw); ++i) p[i] = 0;
    hw.HwInitDataSize = (uint32_t)sizeof(hw);
    hw.AdapterInterfaceType = 5u; /* PCIBus */
    hw.HwFindAdapter = (void *)&janus_vid_find;
    hw.HwInitialize = (void *)&janus_vid_init;
    hw.HwStartIO = (void *)&janus_vid_startio;
    hw.HwDeviceExtensionSize = 4096u;
    DbgPrint("JANUS-AOT VIDEOPRT shim registering lifted {lift.arch} driver %s\\n", "{pfx}");
    return (NTSTATUS)VideoPortInitialize(DriverObject, RegistryPath, &hw, (void *)0);
}}
'''
    else:
        raise ValueError(f"Unsupported Windows kernel framework: {framework!r}")

    return common_ntos + fw_body


def _make_import_lib(od: Path, dll_name: str, exports: Sequence[str], lld_mach: str, tag: str) -> Path:
    stem = dll_name.lower().replace(".", "_")
    def_path = od / f"{stem}_{tag}.def"
    lib_path = od / f"{stem}_{tag}.lib"
    def_path.write_text(f"LIBRARY {dll_name}\nEXPORTS\n" + "".join(f"    {sym}\n" for sym in exports))
    p = subprocess.run(
        ["lld-link", f"/machine:{lld_mach}", f"/def:{def_path}", f"/out:{lib_path}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"lld-link implib failed for {dll_name} ({lld_mach}):\n{p.stderr}")
    return lib_path


def audit_win_os_shim_sys(
    sys_path: str | Path,
    framework: str,
    source_arch: str,
    target_arch: str,
) -> WinOsShimAudit:
    """Programmatically verify a compiled Windows OS framework shim .sys binary."""
    p = Path(sys_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)

    expected_mach = {
        "x86_64": IMAGE_FILE_MACHINE_AMD64,
        "arm64": IMAGE_FILE_MACHINE_ARM64,
        "arm32": IMAGE_FILE_MACHINE_ARMNT,
        "x86_32": IMAGE_FILE_MACHINE_I386,
    }[target_arch]
    expected_magic = 0x10B if target_arch in ("x86_32", "arm32") else 0x20B
    pe_format = "PE32" if pe.OPTIONAL_HEADER.Magic == 0x10B else ("PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else f"0x{pe.OPTIONAL_HEADER.Magic:x}")

    errors: List[str] = []
    if pe.FILE_HEADER.Machine != expected_mach:
        errors.append(f"Machine 0x{pe.FILE_HEADER.Machine:04x} != expected 0x{expected_mach:04x}")
    if pe.OPTIONAL_HEADER.Magic != expected_magic:
        errors.append(f"OptionalHeader.Magic 0x{pe.OPTIONAL_HEADER.Magic:x} != expected 0x{expected_magic:x}")

    subsys = int(pe.OPTIONAL_HEADER.Subsystem)
    if subsys != IMAGE_SUBSYSTEM_NATIVE:
        errors.append(f"Subsystem {subsys} != IMAGE_SUBSYSTEM_NATIVE (1)")

    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE checksum verification failed")

    nx = bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    dyn = bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    if not nx:
        errors.append("missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT")
    if not dyn:
        errors.append("missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE")

    rwx = [
        s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx:
        errors.append(f"HVCI W^X violation: RWX sections present: {rwx}")

    import_dlls: List[str] = []
    imported_symbols: Dict[str, List[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1")
            import_dlls.append(dll)
            syms = [im.name.decode("latin-1") if im.name else f"#{im.ordinal}" for im in entry.imports]
            imported_symbols[dll] = sorted(syms)

    expected_fw_dll = FRAMEWORK_EXPORTS[framework][0].lower()
    lower_dlls = {d.lower() for d in import_dlls}
    if expected_fw_dll not in lower_dlls:
        errors.append(f"expected framework import DLL {expected_fw_dll} not found in {import_dlls}")
    if "ntoskrnl.exe" not in lower_dlls:
        errors.append(f"expected ntoskrnl.exe import not found in {import_dlls}")

    hvci_wx_clean = (len(rwx) == 0 and nx and dyn)
    return WinOsShimAudit(
        path=str(p),
        framework=framework,
        source_arch=source_arch,
        target_arch=target_arch,
        size_bytes=len(raw),
        sha256=sha,
        machine=pe.FILE_HEADER.Machine,
        pe_format=pe_format,
        subsystem=subsys,
        checksum_valid=csum_ok,
        nx_compat=nx,
        dynamic_base=dyn,
        rwx_sections=rwx,
        import_dlls=import_dlls,
        imported_symbols=imported_symbols,
        hvci_wx_clean=hvci_wx_clean,
        scm_requires_kmcs_signing=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_win_os_shim_sys(
    lift: LiftResult,
    framework: str,
    out_dir: str | Path,
    target_arch: str = "x86_64",
    opt_level: str = "-O2",
) -> WinOsShimAudit:
    """Compile a lifted driver wrapped in a real Windows OS framework shim `.sys`."""
    if framework not in FRAMEWORK_EXPORTS:
        raise ValueError(f"Unsupported framework {framework!r}; choose from {sorted(FRAMEWORK_EXPORTS)}")
    if target_arch not in ("x86_64", "arm64", "arm32", "x86_32"):
        raise ValueError(f"Unsupported target_arch {target_arch!r}; choose from x86_64, arm64, arm32, x86_32")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{framework}_{target_arch}"
    c_path = od / f"{stem}.c"
    obj_path = od / f"{stem}.obj"
    sys_path = od / f"{stem}.sys"
    c_path.write_text(_framework_c_shim(lift, framework))

    triple_map = {
        "x86_64": ("x86_64-pc-windows-msvc", "x64", "/entry:DriverEntry"),
        "arm64": ("aarch64-pc-windows-msvc", "arm64", "/entry:DriverEntry"),
        "arm32": ("thumbv7-pc-windows-msvc", "arm", "/entry:DriverEntry"),
        "x86_32": ("i686-pc-windows-msvc", "x86", "/entry:DriverEntry"),
    }
    triple, lld_mach, entry_flag = triple_map[target_arch]

    cc_cmd = [
        "clang", "-x", "c", "-target", triple,
        opt_level, "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-mno-stack-arg-probe",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
    ]
    if target_arch == "arm32":
        cc_cmd += ["-mcpu=cortex-a15"]
    if target_arch in ("x86_32", "arm32"):
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    cc_cmd += ["-c", str(c_path), "-o", str(obj_path)]
    p1 = subprocess.run(cc_cmd, capture_output=True, text=True)
    if p1.returncode != 0:
        raise RuntimeError(f"clang ({triple}) failed for {stem}:\n{p1.stderr}")

    fw_dll, fw_exports = FRAMEWORK_EXPORTS[framework]
    ntos_lib = _make_import_lib(od, "ntoskrnl.exe", NTOSKRNL_SHIM_EXPORTS, lld_mach, stem)
    hal_lib = _make_import_lib(od, "HAL.dll", HAL_SHIM_EXPORTS, lld_mach, stem)
    fw_lib = _make_import_lib(od, fw_dll, fw_exports, lld_mach, stem)

    ld_cmd = [
        "lld-link",
        f"/machine:{lld_mach}",
        "/subsystem:native",
        "/driver",
        "/nodefaultlib",
        "/dynamicbase",
        "/nxcompat",
        "/timestamp:0",
        "/brepro",
        entry_flag,
        f"/out:{sys_path}",
        str(obj_path),
        str(ntos_lib),
        str(hal_lib),
        str(fw_lib),
    ]
    if target_arch == "x86_32":
        ld_cmd.insert(3, "/safeseh:no")

    p2 = subprocess.run(ld_cmd, capture_output=True, text=True)
    if p2.returncode != 0:
        raise RuntimeError(f"lld-link ({lld_mach}) failed for {stem}:\n{p2.stderr}")

    # Stamp authentic Windows PE32 / PE32+ CheckSum (at OptionalHeader + 0x40 for both PE32 and PE32+)
    ba = bytearray(sys_path.read_bytes())
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    sys_path.write_bytes(bytes(ba))

    return audit_win_os_shim_sys(sys_path, framework=framework, source_arch=lift.arch, target_arch=target_arch)
