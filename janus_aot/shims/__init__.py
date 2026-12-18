"""JANUS Sprint 92: Structured Kernel & Classic OS ABI Shim Registry (`janus_aot/shims/`) (T102-T106).

Organizes clean-room W^X-clean ABI shims by priority tier:
  - P0: Windows WDM / KMDF / NDIS 5.x-6.x kernel symbols
  - P1: Windows 9x VxD (VMM, VPICD, VTD, IOS) service shims
  - P2: BSD bus_space / Solaris DDI kernel symbols
  - P3: Classic Mac OS 68k/PPC DRVR / A-Line trap shims

Every shim entry declares its exact calling convention, W^X safety invariant,
and IOMMU/DMA containment requirement so lifters fail closed on unknown imports.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class ShimSymbol:
    name: str
    tier: str          # "P0_WDM", "P1_VXD", "P2_BSD_DDI", "P3_MAC_DRVR"
    module: str        # e.g. "ntoskrnl.exe", "ndis.sys", "VMM.VXD", "kernel", "Toolbox"
    signature: str
    wx_clean: bool = True
    requires_iommu: bool = False
    notes: str = ""


SHIM_REGISTRY: Dict[str, ShimSymbol] = {
    # P0: Windows WDM / KMDF / NDIS 5.x-6.x
    "IoCreateDevice": ShimSymbol("IoCreateDevice", "P0_WDM", "ntoskrnl.exe", "NTSTATUS(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, DEVICE_TYPE, ULONG, BOOLEAN, PDEVICE_OBJECT*)"),
    "IoDeleteDevice": ShimSymbol("IoDeleteDevice", "P0_WDM", "ntoskrnl.exe", "VOID(PDEVICE_OBJECT)"),
    "IoCallDriver": ShimSymbol("IoCallDriver", "P0_WDM", "ntoskrnl.exe", "NTSTATUS(PDEVICE_OBJECT, PIRP)"),
    "IofCompleteRequest": ShimSymbol("IofCompleteRequest", "P0_WDM", "ntoskrnl.exe", "VOID(PIRP, CCHAR)"),
    "ExAllocatePool2": ShimSymbol("ExAllocatePool2", "P0_WDM", "ntoskrnl.exe", "PVOID(POOL_FLAGS, SIZE_T, ULONG)", notes="Strictly non-executable NX pool allocation"),
    "ExFreePoolWithTag": ShimSymbol("ExFreePoolWithTag", "P0_WDM", "ntoskrnl.exe", "VOID(PVOID, ULONG)"),
    "KeAcquireSpinLockRaiseToDpc": ShimSymbol("KeAcquireSpinLockRaiseToDpc", "P0_WDM", "ntoskrnl.exe", "KIRQL(PKSPIN_LOCK)"),
    "KeReleaseSpinLock": ShimSymbol("KeReleaseSpinLock", "P0_WDM", "ntoskrnl.exe", "VOID(PKSPIN_LOCK, KIRQL)"),
    "MmMapIoSpace": ShimSymbol("MmMapIoSpace", "P0_WDM", "ntoskrnl.exe", "PVOID(PHYSICAL_ADDRESS, SIZE_T, MEMORY_CACHING_TYPE)", requires_iommu=True),
    "MmUnmapIoSpace": ShimSymbol("MmUnmapIoSpace", "P0_WDM", "ntoskrnl.exe", "VOID(PVOID, SIZE_T)", requires_iommu=True),
    "NdisMRegisterMiniportDriver": ShimSymbol("NdisMRegisterMiniportDriver", "P0_WDM", "ndis.sys", "NDIS_STATUS(PDRIVER_OBJECT, PUNICODE_STRING, NDIS_HANDLE, PNDIS_MINIPORT_DRIVER_CHARACTERISTICS, PNDIS_HANDLE)", requires_iommu=True),
    "NdisMIndicateReceiveNetBufferLists": ShimSymbol("NdisMIndicateReceiveNetBufferLists", "P0_WDM", "ndis.sys", "VOID(NDIS_HANDLE, PNET_BUFFER_LIST, NDIS_PORT_NUMBER, ULONG, ULONG)", requires_iommu=True),
    "WdfDriverCreate": ShimSymbol("WdfDriverCreate", "P0_WDM", "wdf01000.sys", "NTSTATUS(PDRIVER_OBJECT, PUNICODE_STRING, PWDF_OBJECT_ATTRIBUTES, PWDF_DRIVER_CONFIG, WDFDRIVER*)"),

    # P1: Windows 9x VxD (VMM / VPICD / VTD / IOS)
    "VMM_Get_Cur_VM_Handle": ShimSymbol("VMM_Get_Cur_VM_Handle", "P1_VXD", "VMM.VXD", "uint32_t(void)"),
    "VMM_PageAllocate": ShimSymbol("VMM_PageAllocate", "P1_VXD", "VMM.VXD", "uint32_t(uint32_t nPages, uint32_t pType, uint32_t hVM, uint32_t flags)"),
    "VMM_LinPageLock": ShimSymbol("VMM_LinPageLock", "P1_VXD", "VMM.VXD", "uint32_t(uint32_t page, uint32_t npages, uint32_t flags)", requires_iommu=True),
    "VPICD_Virtualize_IRQ": ShimSymbol("VPICD_Virtualize_IRQ", "P1_VXD", "VPICD.VXD", "uint32_t(const void* irq_desc)"),
    "VTD_Get_Real_Time": ShimSymbol("VTD_Get_Real_Time", "P1_VXD", "VTD.VXD", "uint64_t(void)"),
    "IOS_Register": ShimSymbol("IOS_Register", "P1_VXD", "IOS.VXD", "uint32_t(void* drp)", requires_iommu=True),

    # P2: BSD bus_space & Solaris DDI
    "bus_space_read_4": ShimSymbol("bus_space_read_4", "P2_BSD_DDI", "bsd_kernel", "uint32_t(bus_space_tag_t, bus_space_handle_t, bus_size_t)", requires_iommu=True),
    "bus_space_write_4": ShimSymbol("bus_space_write_4", "P2_BSD_DDI", "bsd_kernel", "void(bus_space_tag_t, bus_space_handle_t, bus_size_t, uint32_t)", requires_iommu=True),
    "bus_dmamap_sync": ShimSymbol("bus_dmamap_sync", "P2_BSD_DDI", "bsd_kernel", "void(bus_dma_tag_t, bus_dmamap_t, bus_dmasync_op_t)", requires_iommu=True),
    "ddi_regs_map_setup": ShimSymbol("ddi_regs_map_setup", "P2_BSD_DDI", "solaris_ddi", "int(dev_info_t*, uint_t, caddr_t*, offset_t, offset_t, ddi_device_acc_attr_t*, ddi_acc_handle_t*)", requires_iommu=True),
    "kmem_alloc": ShimSymbol("kmem_alloc", "P2_BSD_DDI", "solaris_ddi", "void*(size_t, int)"),

    # P3: Classic Mac OS DRVR / Toolbox Traps
    "PBControlSync": ShimSymbol("PBControlSync", "P3_MAC_DRVR", "MacOS_DeviceMgr", "OSErr(ParmBlkPtr)"),
    "NewPtrSysClear": ShimSymbol("NewPtrSysClear", "P3_MAC_DRVR", "MacOS_MemMgr", "Ptr(Size)"),
    "BlockMoveData": ShimSymbol("BlockMoveData", "P3_MAC_DRVR", "MacOS_MemMgr", "void(const void*, void*, Size)"),
    "SIntInstall": ShimSymbol("SIntInstall", "P3_MAC_DRVR", "MacOS_SlotMgr", "OSErr(SQElemPtr, short)", requires_iommu=True),
}


def lookup_shim(symbol_name: str) -> Optional[ShimSymbol]:
    """Resolve a kernel/OS ABI symbol against the clean-room W^X-safe shim registry."""
    return SHIM_REGISTRY.get(symbol_name)


def list_shims_by_tier(tier: Optional[str] = None) -> List[ShimSymbol]:
    """Return all registered shims, optionally filtered by priority tier."""
    items = list(SHIM_REGISTRY.values())
    if tier:
        items = [s for s in items if s.tier == tier]
    return sorted(items, key=lambda s: (s.tier, s.module, s.name))


def assert_all_shims_wx_clean() -> None:
    """Fail closed if any registered shim violates the W^X invariant."""
    bad = [s.name for s in SHIM_REGISTRY.values() if not s.wx_clean]
    if bad:
        raise RuntimeError(f"Non-W^X shim symbols detected: {bad}")
