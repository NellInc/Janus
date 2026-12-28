window.JANUS_SITE_DATA = {
  "targets": [
    {
      "id": "win_x86_64",
      "family": "windows",
      "label": "Windows 10/11 x64 (.sys)",
      "era": "2003-2026+",
      "arch": "x86_64",
      "format": "PE32+ .sys",
      "notes": "Native Windows x86-64 kernel driver (HVCI W^X clean; NDIS/SCSIPORT/STORPORT/VIDEOPRT or freestanding)"
    },
    {
      "id": "win_arm64",
      "family": "windows",
      "label": "Windows 10/11 ARM64 (.sys)",
      "era": "2017-2026+",
      "arch": "arm64",
      "format": "PE32+ .sys",
      "notes": "Native Windows ARM64 kernel driver (HVCI W^X clean; NDIS/SCSIPORT/STORPORT/VIDEOPRT or freestanding)"
    },
    {
      "id": "win_arm32",
      "family": "windows",
      "label": "Windows RT ARM32 Thumb-2 (.sys)",
      "era": "2012-2017",
      "arch": "arm32",
      "format": "PE32 .sys",
      "notes": "Native Windows RT ARM32 Thumb-2 PE32 kernel driver (W^X clean; OS framework shim or freestanding)"
    },
    {
      "id": "win_x86_32",
      "family": "windows",
      "label": "Windows NT 4.0/2000/XP i386 (.sys)",
      "era": "1996-2009",
      "arch": "x86_32",
      "format": "PE32 .sys",
      "notes": "Backward-port Windows NT/2000/XP i386 PE32 kernel driver (W^X clean; OS framework shim or freestanding)"
    },
    {
      "id": "os2_warp_lx",
      "family": "windows",
      "label": "IBM OS/2 Warp 3/4 32-bit LX (.ADD)",
      "era": "1992-2006",
      "arch": "x86_32",
      "format": "OS2_LX (TargetOS=1)",
      "notes": "IBM OS/2 2.x/Warp 3/4 32-bit Linear Executable (LX) device driver natively compiled i386"
    },
    {
      "id": "os2_16_ne_sys",
      "family": "windows",
      "label": "IBM OS/2 1.x 16-bit 80286 NE (.SYS)",
      "era": "1987-1991",
      "arch": "x86_16",
      "format": "NE (TargetOS=1)",
      "notes": "IBM/Microsoft OS/2 1.0-1.3 16-bit 80286 NE (TargetOS=1) device driver completing full OS/2 lineage"
    },
    {
      "id": "wince_arm32_dll",
      "family": "windows",
      "label": "Windows CE / Pocket PC ARM32 Stream (.dll)",
      "era": "1996-2013",
      "arch": "arm32",
      "format": "PE32 WinCE (Subsys=9)",
      "notes": "Windows CE / Windows Mobile ARM32 Thumb-2 PE32 stream driver (.dll, Subsystem=9, JAN_Init/Deinit/Open/IOControl, W^X clean)"
    },
    {
      "id": "wince_x86_32_dll",
      "family": "windows",
      "label": "Windows CE / Embedded x86-32 Stream (.dll)",
      "era": "1996-2013",
      "arch": "x86_32",
      "format": "PE32 WinCE (Subsys=9)",
      "notes": "Windows CE / Embedded i386 PE32 stream driver (.dll, Subsystem=9, JAN_Init/Deinit/Open/IOControl, W^X clean)"
    },
    {
      "id": "ibm5150_dos_sys",
      "family": "windows",
      "label": "IBM PC 5150 (1981) 8088 MS-DOS (.SYS)",
      "era": "1981-1995",
      "arch": "x86_16",
      "format": "DOS_SYS (CPU 8086)",
      "notes": "1981 IBM PC 5150 pure CPU 8086 16-bit Real-Mode MS-DOS CONFIG.SYS device driver (directly recompiled from Win10/11 x64/ARM64)"
    },
    {
      "id": "ibm5150_option_rom",
      "family": "windows",
      "label": "IBM PC 5150 (1981) 8088 ISA Option ROM (.rom)",
      "era": "1981-1990",
      "arch": "x86_16",
      "format": "IBM5150_ROM (CPU 8086)",
      "notes": "1981 IBM PC 5150 pure CPU 8086 ISA Expansion Option ROM (55 AA + 8-bit checksum, directly recompiled from Win10/11 x64/ARM64)"
    },
    {
      "id": "nextstep_m68k_driver",
      "family": "macos",
      "label": "NeXTSTEP / OPENSTEP 68030/68040 (.driver)",
      "era": "1989-1997",
      "arch": "m68k",
      "format": "NEXTSTEP_MACHO_68K",
      "notes": "NeXTSTEP 32-bit Big-Endian Mach-O (FEEDFACE, CPU_TYPE_MC680x0=6) .driver bundle with Default.table (natively recompiled from ARM64)"
    },
    {
      "id": "apple2_6502",
      "family": "macos",
      "label": "Apple II (1977) MOS 6502 (B-file + Slot 3 ROM)",
      "era": "1977-1993",
      "arch": "mos6502",
      "format": "APPLE2_6502",
      "notes": "1977 Apple II MOS 6502 DOS 3.3 B-file + Pascal 1.1 Slot 3 ROM (directly recompiled from Apple Silicon M-series ARM64)"
    },
    {
      "id": "macos_classic_68k",
      "family": "macos",
      "label": "Classic Mac OS System 1-7.5 68k (DRVR)",
      "era": "1984-1996",
      "arch": "m68k",
      "format": "DRVR + MacBinary II",
      "notes": "Classic Mac OS System 1-7.5 Motorola 68k DRVR resource and MacBinary II container"
    },
    {
      "id": "macos_classic_ppc_pef",
      "family": "macos",
      "label": "Classic Mac OS 7.5-9 PowerPC (PEF ndrv)",
      "era": "1994-2001",
      "arch": "ppc_be",
      "format": "CFM/PEF ndrv",
      "notes": "Classic Mac OS 7.5-9 PowerPC CFM/PEF (Joy!peff) native driver"
    },
    {
      "id": "macos_kext_ppc",
      "family": "macos",
      "label": "Mac OS X 10.0-10.5 PowerPC (.kext)",
      "era": "2001-2009",
      "arch": "ppc_be",
      "format": "Mach-O 32-bit BE .kext",
      "notes": "Mac OS X 10.0-10.5 PowerPC big-endian IOKit kernel extension bundle"
    },
    {
      "id": "macos_kext_i386",
      "family": "macos",
      "label": "Mac OS X 10.4-10.7 Intel 32-bit (.kext)",
      "era": "2006-2012",
      "arch": "x86_32",
      "format": "Mach-O 32-bit LE .kext",
      "notes": "Mac OS X 10.4-10.7 Intel i386 IOKit kernel extension bundle"
    },
    {
      "id": "macos_kext_x86_64",
      "family": "macos",
      "label": "Mac OS X 10.6-15 Intel 64-bit (.kext)",
      "era": "2009-2025",
      "arch": "x86_64",
      "format": "Mach-O 64-bit .kext",
      "notes": "Mac OS X 10.6 through macOS 15 Intel x86-64 IOKit kernel extension bundle"
    },
    {
      "id": "macos_kext_arm64",
      "family": "macos",
      "label": "macOS 11+ Apple Silicon (.kext)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "Mach-O 64-bit .kext",
      "notes": "macOS 11+ Apple Silicon ARM64 IOKit kernel extension bundle"
    },
    {
      "id": "macos_kext_universal",
      "family": "macos",
      "label": "macOS Universal Fat (.kext)",
      "era": "2006-2026+",
      "arch": "universal",
      "format": "Universal Fat Mach-O .kext",
      "notes": "macOS Universal Fat multi-architecture IOKit kernel extension bundle"
    },
    {
      "id": "macos_dext_arm64",
      "family": "macos",
      "label": "macOS DriverKit Apple Silicon (.dext)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "DriverKit Mach-O .dext",
      "notes": "Modern Apple Silicon DriverKit C++20 userspace driver extension bundle"
    },
    {
      "id": "macos_dext_x86_64",
      "family": "macos",
      "label": "macOS DriverKit Intel (.dext)",
      "era": "2019-2025",
      "arch": "x86_64",
      "format": "DriverKit Mach-O .dext",
      "notes": "Modern Intel x86-64 DriverKit C++20 userspace driver extension bundle"
    },
    {
      "id": "macos_dext_universal",
      "family": "macos",
      "label": "macOS DriverKit Universal Fat (.dext)",
      "era": "2020-2026+",
      "arch": "arm64+x86_64",
      "format": "Universal Fat DriverKit .dext",
      "notes": "Modern Universal Fat (Apple Silicon + Intel) DriverKit C++20 userspace driver bundle"
    },
    {
      "id": "macos_arm64",
      "family": "macos",
      "label": "macOS Native Apple Silicon (.dylib)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "Mach-O 64-bit .dylib",
      "notes": "Native Apple Silicon ARM64 Mach-O driver library (100% Rosetta-free)"
    },
    {
      "id": "macos_x86_64",
      "family": "macos",
      "label": "macOS Native Intel x86-64 (.dylib)",
      "era": "2009-2025",
      "arch": "x86_64",
      "format": "Mach-O 64-bit .dylib",
      "notes": "Native Intel x86-64 Mach-O driver library"
    },
    {
      "id": "macos_universal",
      "family": "macos",
      "label": "macOS Native Universal Fat (.dylib)",
      "era": "2020-2026+",
      "arch": "arm64+x86_64",
      "format": "Universal Fat Mach-O .dylib",
      "notes": "Universal Fat (ARM64 + x86-64) Mach-O driver library"
    },
    {
      "id": "linux_x86_64",
      "family": "linux",
      "label": "Linux x86-64 (.ko)",
      "era": "2003-2026+",
      "arch": "x86_64",
      "format": "ELF64 LSB .ko",
      "notes": "Linux x86-64 relocatable kernel module with .modinfo and W^X compliance"
    },
    {
      "id": "linux_arm64",
      "family": "linux",
      "label": "Linux ARM64 (.ko)",
      "era": "2012-2026+",
      "arch": "arm64",
      "format": "ELF64 LSB .ko",
      "notes": "Linux AArch64 relocatable kernel module with .modinfo and W^X compliance"
    },
    {
      "id": "linux_x86_32",
      "family": "linux",
      "label": "Linux x86-32 i686 (.ko)",
      "era": "1991-2026+",
      "arch": "x86_32",
      "format": "ELF32 LSB .ko",
      "notes": "Linux 32-bit x86 relocatable kernel module with .modinfo and W^X compliance"
    },
    {
      "id": "linux_arm32",
      "family": "linux",
      "label": "Linux ARM32 (.ko)",
      "era": "1998-2026+",
      "arch": "arm32",
      "format": "ELF32 LSB .ko",
      "notes": "Linux 32-bit ARMv7 hard-float relocatable kernel module"
    },
    {
      "id": "linux_riscv64",
      "family": "linux",
      "label": "Linux RISC-V 64-bit (.ko)",
      "era": "2018-2026+",
      "arch": "riscv64",
      "format": "ELF64 LSB .ko",
      "notes": "Linux RISC-V 64-bit relocatable kernel module"
    },
    {
      "id": "linux_ppc_be",
      "family": "linux",
      "label": "Linux PowerPC BE (.ko)",
      "era": "1995-2026+",
      "arch": "ppc_be",
      "format": "ELF32 MSB .ko",
      "notes": "Linux 32-bit PowerPC big-endian relocatable kernel module"
    },
    {
      "id": "linux_mips_be",
      "family": "linux",
      "label": "Linux MIPS Big-Endian (.ko)",
      "era": "1995-2026+",
      "arch": "mips_be",
      "format": "ELF32 MSB .ko",
      "notes": "Linux 32-bit big-endian MIPS relocatable kernel module with .modinfo and W^X compliance"
    },
    {
      "id": "ibm_s390x_ko",
      "family": "linux",
      "label": "IBM Mainframe z/Architecture s390x (.ko)",
      "era": "2000-2026+",
      "arch": "s390x",
      "format": "ELF64 MSB EM_S390 .ko",
      "notes": "IBM Mainframe z/Architecture 64-bit big-endian Linux kernel module (.ko) with W^X compliance"
    },
    {
      "id": "og_linux_aout",
      "family": "linux",
      "label": "OG Linux 0.99/1.x i386 a.out (.o)",
      "era": "1993-1996",
      "arch": "x86_32",
      "format": "AOUT_I386 OMAGIC",
      "notes": "Original Linux 0.99/1.0/1.2.13 i386 a.out OMAGIC (0x00640107) loadable kernel module with kernel_version, _init_module, _cleanup_module"
    },
    {
      "id": "android_legacy_armv5",
      "family": "android",
      "label": "Android 1.0-2.3 Base-Gingerbread ARMv5TE (.ko)",
      "era": "2008-2011",
      "arch": "arm32",
      "format": "ELF32 Android 2.6 .ko",
      "notes": "Android 1.0-2.3 (Linux 2.6.25-2.6.35) ARMv5TE EABI kernel module (.ko) with classic vermagic and W^X compliance"
    },
    {
      "id": "android_legacy_armv7",
      "family": "android",
      "label": "Android 3.0-7.1 Honeycomb-Nougat ARMv7-A (.ko)",
      "era": "2011-2017",
      "arch": "arm32",
      "format": "ELF32 Android 3.x .ko",
      "notes": "Android 3.0-7.1 (Linux 3.0-3.18) ARMv7-A Thumb-2 kernel module (.ko) with ION/DT era vermagic and W^X compliance"
    },
    {
      "id": "android_legacy_x86_32",
      "family": "android",
      "label": "Android 2.3-7.1 Android-x86 / Atom i686 (.ko)",
      "era": "2011-2017",
      "arch": "x86_32",
      "format": "ELF32 Android i686 .ko",
      "notes": "Android 2.3-7.1 32-bit x86 i686 (Android-x86 / Intel Atom Medfield-Bay Trail) kernel module (.ko) with W^X compliance"
    },
    {
      "id": "android_legacy_mips32",
      "family": "android",
      "label": "Android 2.2-4.4 Froyo-KitKat MIPS32 LE (.ko)",
      "era": "2010-2014",
      "arch": "mips_le",
      "format": "ELF32 Android MIPS32 .ko",
      "notes": "Android 2.2-4.4 MIPS32 little-endian kernel module (.ko) with MIPS32_R2 vermagic and W^X compliance"
    },
    {
      "id": "android_treble_arm64",
      "family": "android",
      "label": "Android 8.0-11 Project Treble ARM64 (.ko)",
      "era": "2017-2021",
      "arch": "arm64",
      "format": "ELF64 Android 4.19 .ko",
      "notes": "Android 8.0-11 Project Treble /vendor/lib/modules/ AArch64 kernel module (.ko) with Linux 4.19 vermagic and W^X compliance"
    },
    {
      "id": "android_gki_arm64",
      "family": "android",
      "label": "Android 12-16+ GKI 2.0 ARM64 (.ko)",
      "era": "2021-2026+",
      "arch": "arm64",
      "format": "ELF64 Android GKI .ko",
      "notes": "Android 12-16+ GKI 2.0 AArch64 kernel module (.ko) with selectable android12-android16 vermagic, scmversion, GKI import_ns, and W^X compliance"
    },
    {
      "id": "android_gki_arm32",
      "family": "android",
      "label": "Android 12-14 GKI ARM32 ARMv7a (.ko)",
      "era": "2021-2024",
      "arch": "arm32",
      "format": "ELF32 Android GKI .ko",
      "notes": "Android 32-bit ARMv7a GKI kernel module (.ko) with android15 vermagic, scmversion, and W^X compliance"
    },
    {
      "id": "android_gki_x86_64",
      "family": "android",
      "label": "Android 12-16+ GKI 2.0 x86-64 Emulator/PC (.ko)",
      "era": "2021-2026+",
      "arch": "x86_64",
      "format": "ELF64 Android GKI .ko",
      "notes": "Android GKI 2.0 x86-64 kernel module (.ko) for Cuttlefish/Goldfish emulators and x86 devices (verified live in clean-room Ring-0 QEMU harness)"
    },
    {
      "id": "android_gki_riscv64",
      "family": "android",
      "label": "Android 15-16+ GKI 2.0 RISC-V 64-bit (.ko)",
      "era": "2023-2026+",
      "arch": "riscv64",
      "format": "ELF64 Android GKI .ko",
      "notes": "Android 15-16+ GKI 2.0 RISC-V 64-bit kernel module (.ko) with android15/16 vermagic, scmversion, and W^X compliance"
    },
    {
      "id": "android_hal_legacy_armv5",
      "family": "android",
      "label": "Android 1.0-2.3 Pre-Treble HAL ARMv5TE (.so)",
      "era": "2008-2011",
      "arch": "arm32",
      "format": "ELF32 ET_DYN HAL .so",
      "notes": "Freestanding Android 1.0-2.3 /system/lib/hw/ ARMv5TE HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_legacy_x86_32",
      "family": "android",
      "label": "Android 2.3-7.1 Pre-Treble HAL i686 (.so)",
      "era": "2011-2017",
      "arch": "x86_32",
      "format": "ELF32 ET_DYN HAL .so",
      "notes": "Freestanding Android 2.3-7.1 /system/lib/hw/ 32-bit x86 HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_legacy_mips32",
      "family": "android",
      "label": "Android 2.2-4.4 Pre-Treble HAL MIPS32 LE (.so)",
      "era": "2010-2014",
      "arch": "mips_le",
      "format": "ELF32 ET_DYN HAL .so",
      "notes": "Freestanding Android 2.2-4.4 /system/lib/hw/ MIPS32 LE HAL shared library exporting HMI (HWMT) with W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_treble_hidl_arm64",
      "family": "android",
      "label": "Android 8.0-11 Project Treble HIDL HAL ARM64 (.so)",
      "era": "2017-2021",
      "arch": "arm64",
      "format": "ELF64 ET_DYN HIDL .so",
      "notes": "Freestanding Android 8.0-11 Treble HIDL /vendor/lib64/hw/ HAL exporting HIDL_FETCH_IJanusDriver + HMI (HWMT) with W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_arm32",
      "family": "android",
      "label": "Android 5.0-16 Vendor HAL ARM32 ARMv7a (.so)",
      "era": "2014-2026+",
      "arch": "arm32",
      "format": "ELF32 ET_DYN HAL .so",
      "notes": "Freestanding Android 32-bit ARMv7a Vendor HAL (/vendor/lib/hw/, Wear/TV/Go/Auto) exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_arm64",
      "family": "android",
      "label": "Android 5.0-16+ Vendor HAL ARM64 (.so)",
      "era": "2014-2026+",
      "arch": "arm64",
      "format": "ELF64 ET_DYN HAL .so",
      "notes": "Freestanding Android Bionic Vendor HAL shared library (/vendor/lib64/hw/*.default.so) exporting HMI (HWMT) + AIDL entry and W^X clean PT_LOAD"
    },
    {
      "id": "android_hal_x86_64",
      "family": "android",
      "label": "Android 5.0-16+ Vendor HAL x86-64 (.so)",
      "era": "2014-2026+",
      "arch": "x86_64",
      "format": "ELF64 ET_DYN HAL .so",
      "notes": "Freestanding Android Bionic x86-64 Vendor HAL shared library exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD and non-exec PT_GNU_STACK"
    },
    {
      "id": "android_hal_riscv64",
      "family": "android",
      "label": "Android 15-16+ Vendor HAL RISC-V 64 (.so)",
      "era": "2024-2026+",
      "arch": "riscv64",
      "format": "ELF64 ET_DYN HAL .so",
      "notes": "Freestanding Android 15-16+ RISC-V 64 Vendor HAL shared library exporting HMI (HWMT) + AIDL entry with W^X clean PT_LOAD and non-exec PT_GNU_STACK"
    },
    {
      "id": "solaris_sparc",
      "family": "unix",
      "label": "Sun Solaris / illumos SPARC V8 32-bit (.o)",
      "era": "1992-2006",
      "arch": "sparc",
      "format": "ELF32 MSB DDI/DKI",
      "notes": "Sun Solaris SPARC V8 32-bit big-endian DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance"
    },
    {
      "id": "solaris_sparc64",
      "family": "unix",
      "label": "Sun Solaris / illumos UltraSPARC V9 64-bit (.o)",
      "era": "1998-2026+",
      "arch": "sparc64",
      "format": "ELF64 MSB DDI/DKI",
      "notes": "Sun Solaris / illumos UltraSPARC V9 64-bit big-endian DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance"
    },
    {
      "id": "solaris_x86_32",
      "family": "unix",
      "label": "Sun Solaris x86 32-bit (.o)",
      "era": "1993-2011",
      "arch": "x86_32",
      "format": "ELF32 LSB DDI/DKI",
      "notes": "Sun Solaris x86 32-bit i386 DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance"
    },
    {
      "id": "solaris_x86_64",
      "family": "unix",
      "label": "Sun Solaris / illumos x86-64 (.o)",
      "era": "2005-2026+",
      "arch": "x86_64",
      "format": "ELF64 LSB DDI/DKI",
      "notes": "Sun Solaris / illumos x86-64 DDI/DKI kernel driver module exporting _init/_info/_fini with W^X compliance"
    },
    {
      "id": "freebsd_x86_64",
      "family": "unix",
      "label": "FreeBSD x86-64 (.ko)",
      "era": "2003-2026+",
      "arch": "x86_64",
      "format": "ELF64 FreeBSD .ko",
      "notes": "FreeBSD amd64 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance"
    },
    {
      "id": "freebsd_arm64",
      "family": "unix",
      "label": "FreeBSD ARM64 (.ko)",
      "era": "2015-2026+",
      "arch": "arm64",
      "format": "ELF64 FreeBSD .ko",
      "notes": "FreeBSD AArch64 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance"
    },
    {
      "id": "freebsd_x86_32",
      "family": "unix",
      "label": "FreeBSD i386 32-bit (.ko)",
      "era": "1993-2026+",
      "arch": "x86_32",
      "format": "ELF32 FreeBSD .ko",
      "notes": "FreeBSD i386 kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance"
    },
    {
      "id": "freebsd_riscv64",
      "family": "unix",
      "label": "FreeBSD RISC-V 64-bit (.ko)",
      "era": "2018-2026+",
      "arch": "riscv64",
      "format": "ELF64 FreeBSD .ko",
      "notes": "FreeBSD RISC-V 64-bit kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, set_sysinit_set, and W^X compliance"
    },
    {
      "id": "freebsd_ppc_be",
      "family": "unix",
      "label": "FreeBSD PowerPC BE (.ko)",
      "era": "2004-2026+",
      "arch": "ppc_be",
      "format": "ELF32 MSB FreeBSD .ko",
      "notes": "FreeBSD 32-bit PowerPC big-endian kernel module (.ko) with ELFOSABI_FREEBSD, set_modmetadata_set, and W^X compliance"
    },
    {
      "id": "dec_ultrix_mips",
      "family": "unix",
      "label": "DEC ULTRIX MIPS ECOFF (.ecoff)",
      "era": "1989-1995",
      "arch": "mips_le",
      "format": "ECOFF 0x0162",
      "notes": "DECstation ULTRIX MIPS little-endian ECOFF (0x0162) natively cross-compiled via LLVM clang mipsel"
    },
    {
      "id": "dec_tru64_alpha",
      "family": "unix",
      "label": "DEC Tru64 / Digital UNIX Alpha ECOFF (.ecoff)",
      "era": "1992-2012",
      "arch": "alpha_le",
      "format": "ECOFF 0x0183",
      "notes": "DEC Tru64 / OSF/1 Alpha AXP 64-bit ECOFF (0x0183) (natively recompiled from ARM64; envelope + portable lifted C for other ISAs)"
    },
    {
      "id": "gem_pc_8086",
      "family": "unix",
      "label": "Digital Research PC GEM (1985) 8086 (.SYS)",
      "era": "1985-1992",
      "arch": "x86_16",
      "format": "DOS_SYS (GEM VDI 8086)",
      "notes": "Digital Research PC GEM (1985) strict CPU 8086 MS-DOS/VDI driver (directly recompiled from Win10/11 x64/ARM64)"
    },
    {
      "id": "gem_atari_68k",
      "family": "unix",
      "label": "Atari ST TOS/GEM (1985) 68000 (.PRG)",
      "era": "1985-1994",
      "arch": "m68k",
      "format": "GEMDOS_PRG 0x601A",
      "notes": "Atari ST 1985 TOS/GEM GEMDOS 0x601A Motorola 68000 .PRG (natively recompiled from ARM64; TRAP #2 envelope + portable C for other ISAs)"
    },
    {
      "id": "pdp11_unix_v7",
      "family": "unix",
      "label": "1975 Research Unix V7 DEC PDP-11 (a.out 0407)",
      "era": "1975-1983",
      "arch": "pdp11",
      "format": "PDP11_AOUT 0407",
      "notes": "1975 Bell Labs Research Unix V7 DEC PDP-11 0407 a.out UNIBUS driver (directly recompiled from modern ARM64)"
    },
    {
      "id": "cpm80_z80",
      "family": "unix",
      "label": "1974 Digital Research CP/M-80 Zilog Z80 (.COM)",
      "era": "1974-1986",
      "arch": "z80",
      "format": "CPM_Z80 (.COM TPA)",
      "notes": "1974 Digital Research CP/M-80 Zilog Z80 .COM driver (directly recompiled from modern ARM64)"
    },
    {
      "id": "amiga_hunk_68k",
      "family": "unix",
      "label": "Commodore AmigaOS (1985) 68000 Hunk (.device)",
      "era": "1985-1996",
      "arch": "m68k",
      "format": "AMIGA_HUNK 0x03F3",
      "notes": "1985 Commodore AmigaOS Hunk 68000 .device with RomTag 0x4AFC (natively recompiled from ARM64)"
    },
    {
      "id": "sgi_irix_mips",
      "family": "unix",
      "label": "SGI IRIX Big-Endian MIPS (.o)",
      "era": "1988-2006",
      "arch": "mips_be",
      "format": "ELF32 MSB IRIX",
      "notes": "Silicon Graphics IRIX Big-Endian MIPS ELF32 driver natively cross-compiled via LLVM clang"
    },
    {
      "id": "ibm_aix_xcoff",
      "family": "unix",
      "label": "IBM AIX PowerPC XCOFF32 (.xcoff)",
      "era": "1990-2026+",
      "arch": "ppc_be",
      "format": "AIX_XCOFF 0x01DF",
      "notes": "IBM AIX PowerPC big-endian XCOFF32 kernel driver natively compiled via LLVM powerpc-ibm-aix"
    },
    {
      "id": "plan9_386",
      "family": "unix",
      "label": "Bell Labs Plan 9 8l i386 (a.out)",
      "era": "1992-2026+",
      "arch": "x86_32",
      "format": "PLAN9_AOUT 0x01EB",
      "notes": "Bell Labs Plan 9 from Bell Labs 8l i386 a.out driver natively compiled and packaged"
    },
    {
      "id": "haiku_x86_64",
      "family": "unix",
      "label": "BeOS / Haiku x86-64 Kernel Add-on (.so)",
      "era": "1995-2026+",
      "arch": "x86_64",
      "format": "ELF64 Haiku",
      "notes": "BeOS / Haiku x86-64 ELF64 kernel driver add-on exporting api_version, init_hardware, init_driver, publish_devices"
    },
    {
      "id": "wasm32_sandbox",
      "family": "unix",
      "label": "WebAssembly 32-bit Sandbox (.wasm)",
      "era": "2017-2026+",
      "arch": "wasm32",
      "format": "WASM32 MVP",
      "notes": "Freestanding zero-import WebAssembly 32-bit MVP module executable live in Node v24 and web browsers"
    },
    {
      "id": "vax_bsd43_aout",
      "family": "unix",
      "label": "DEC VAX-11/780 4.3BSD (a.out 0407)",
      "era": "1977-1994",
      "arch": "vax",
      "format": "VAX_AOUT 0407",
      "notes": "DEC VAX 32-bit CISC 4.3BSD a.out driver (natively recompiled from ARM64; UNIBUS MMIO)"
    },
    {
      "id": "openvms_vax_exe",
      "family": "unix",
      "label": "DEC OpenVMS VAX (.EXE EIH)",
      "era": "1977-1999",
      "arch": "vax",
      "format": "VMS_VAX_EXE",
      "notes": "DEC OpenVMS VAX .EXE with 512 B Image Header (natively recompiled from ARM64)"
    },
    {
      "id": "gameboy_sm83_rom",
      "family": "unix",
      "label": "Nintendo Game Boy DMG/GBC Sharp SM83 (.gb)",
      "era": "1989-2003",
      "arch": "sm83",
      "format": "GB_ROM (SM83)",
      "notes": "Nintendo Game Boy Sharp LR35902/SM83 32 KiB .gb ROM with valid Nintendo header/global checksums and Link Cable peripheral support (Singer IZEK / GB Printer / Sonar)"
    },
    {
      "id": "bbc_micro_6502",
      "family": "unix",
      "label": "BBC Micro / Acorn Electron MOS 6502 Sideways ROM",
      "era": "1981-1994",
      "arch": "mos6502",
      "format": "BBC_ROM (&8000)",
      "notes": "Acorn BBC Micro Model B / Master / Electron 16 KiB Sideways ROM with 1 MHz Bus (&FC00) I/O (natively recompiled from ARM64)"
    },
    {
      "id": "c64_6502_cart",
      "family": "unix",
      "label": "Commodore 64 / 128 MOS 6510 Cartridge (CBM80)",
      "era": "1982-1994",
      "arch": "mos6502",
      "format": "C64_CART (CBM80)",
      "notes": "Commodore 64 8 KiB CBM80 Cartridge ROM targeting $DE00 I/O1 Expansion Port (RR-Net/REU; natively recompiled from ARM64)"
    },
    {
      "id": "riscos_arm_rmf",
      "family": "unix",
      "label": "Acorn Archimedes / RISC OS ARM Module (&FFA)",
      "era": "1987-2026+",
      "arch": "arm32",
      "format": "RISCOS_RMF (&FFA)",
      "notes": "Acorn Archimedes / RISC OS Relocatable Module Format (&FFA) with SWI chunk table, natively compiled ARM32"
    },
    {
      "id": "zx_spectrum_z80",
      "family": "unix",
      "label": "Sinclair ZX Spectrum Zilog Z80 (.TAP)",
      "era": "1982-1992",
      "arch": "z80",
      "format": "ZX_Z80 (.TAP)",
      "notes": "Sinclair ZX Spectrum 48K/128K Z80 .TAP CODE driver (natively recompiled from ARM64)"
    },
    {
      "id": "msx_z80_rom",
      "family": "unix",
      "label": "MSX / MSX2 Zilog Z80 Cartridge ROM (AB)",
      "era": "1983-1995",
      "arch": "z80",
      "format": "MSX_ROM (AB)",
      "notes": "MSX / MSX2 16 KiB Z80 Cartridge ROM with AB header at $4000 (natively recompiled from ARM64)"
    },
    {
      "id": "sgi_irix64_mips",
      "family": "unix",
      "label": "SGI IRIX 6.5 64-bit MIPS Big-Endian (.o)",
      "era": "1994-2006",
      "arch": "mips_be",
      "format": "ELF64 MSB IRIX64",
      "notes": "Silicon Graphics IRIX 6.5 64-bit Big-Endian MIPS ELF64 driver for Indigo2/Octane/Origin/Onyx (W^X clean)"
    },
    {
      "id": "vst2_win_x64",
      "family": "audio",
      "label": "VST 2.x Windows x64 Audio Plugin (.dll)",
      "era": "1999-2026+",
      "arch": "x86_64",
      "format": "PE32+ VST2 .dll",
      "notes": "Clean-room Windows x64 VST 2.x plugin exporting VSTPluginMain (AEffect 'VstP') + processReplacing, W^X clean"
    },
    {
      "id": "vst2_win_arm64",
      "family": "audio",
      "label": "VST 2.x Windows ARM64 Audio Plugin (.dll)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "PE32+ VST2 .dll",
      "notes": "Clean-room Windows 11 ARM64 VST 2.x plugin exporting VSTPluginMain (AEffect 'VstP') + processReplacing, W^X clean"
    },
    {
      "id": "vst2_macos_arm64",
      "family": "audio",
      "label": "VST 2.x macOS Apple Silicon ARM64 (.vst)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "Mach-O VST2 .vst",
      "notes": "Clean-room Apple Silicon ARM64 VST 2.x bundle exporting _VSTPluginMain + processReplacing (live DSP verified)"
    },
    {
      "id": "vst2_linux_x64",
      "family": "audio",
      "label": "VST 2.x Linux x86-64 Audio Plugin (.so)",
      "era": "2005-2026+",
      "arch": "x86_64",
      "format": "ELF64 VST2 .so",
      "notes": "Clean-room Linux x64 VST 2.x shared object exporting VSTPluginMain (AEffect 'VstP'), W^X clean"
    },
    {
      "id": "vst3_win_x64",
      "family": "audio",
      "label": "VST 3 Windows x64 Audio Plugin (.vst3)",
      "era": "2008-2026+",
      "arch": "x86_64",
      "format": "PE32+ VST3 .vst3",
      "notes": "Clean-room Windows x64 VST3 plugin exporting GetPluginFactory, InitDll, ExitDll, W^X clean"
    },
    {
      "id": "vst3_macos_arm64",
      "family": "audio",
      "label": "VST 3 macOS Apple Silicon ARM64 (.vst3)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "Mach-O VST3 .vst3",
      "notes": "Clean-room Apple Silicon ARM64 VST3 bundle exporting _GetPluginFactory, _bundleEntry, _bundleExit (live DSP verified)"
    },
    {
      "id": "vst3_linux_x64",
      "family": "audio",
      "label": "VST 3 Linux x86-64 Audio Plugin (.vst3)",
      "era": "2015-2026+",
      "arch": "x86_64",
      "format": "ELF64 VST3 .so",
      "notes": "Clean-room Linux x64 VST3 plugin exporting GetPluginFactory, ModuleEntry, ModuleExit, W^X clean"
    },
    {
      "id": "au_macos_arm64",
      "family": "audio",
      "label": "AudioUnit (AU) macOS Apple Silicon (.component)",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "Mach-O AU .component",
      "notes": "Clean-room Apple Silicon AudioUnit .component bundle with Info.plist AudioComponents (aufx/JNUS, live DSP verified)"
    },
    {
      "id": "clap_macos_arm64",
      "family": "audio",
      "label": "CLAP 1.2 macOS Apple Silicon (.clap)",
      "era": "2022-2026+",
      "arch": "arm64",
      "format": "Mach-O CLAP .clap",
      "notes": "Clean-room Apple Silicon CLAP 1.2.0 bundle exporting _clap_entry (live DSP verified)"
    },
    {
      "id": "qnx_neutrino_x86_64",
      "family": "embedded",
      "label": "QNX Neutrino RTOS x86-64 Resource Manager (.so)",
      "era": "2001-2026+",
      "arch": "x86_64",
      "format": "ELF64 QNX .so",
      "notes": "QNX Neutrino x86-64 ELF64 resource manager with .note.qnx (medical/robotics/industrial, W^X clean)"
    },
    {
      "id": "qnx_neutrino_arm64",
      "family": "embedded",
      "label": "QNX Neutrino RTOS ARM64 Resource Manager (.so)",
      "era": "2015-2026+",
      "arch": "arm64",
      "format": "ELF64 QNX .so",
      "notes": "QNX Neutrino ARM64 ELF64 resource manager with .note.qnx (automotive/medical/robotics, W^X clean)"
    },
    {
      "id": "vxworks_dkm_arm64",
      "family": "embedded",
      "label": "Wind River VxWorks ARM64 DKM (.out)",
      "era": "2014-2026+",
      "arch": "arm64",
      "format": "ELF64 VxWorks DKM",
      "notes": "VxWorks Downloadable Kernel Module (.out) for ARM64 ultrasound/aerospace/telecom controllers (W^X clean)"
    },
    {
      "id": "vxworks_dkm_ppc_be",
      "family": "embedded",
      "label": "Wind River VxWorks PowerPC BE DKM (.out)",
      "era": "1995-2026+",
      "arch": "ppc_be",
      "format": "ELF32 MSB VxWorks DKM",
      "notes": "VxWorks Big-Endian PowerPC DKM (.out) for Tektronix/Agilent oscilloscopes, RAD750, and lab instruments (W^X clean)"
    },
    {
      "id": "netware_nlm_i386",
      "family": "embedded",
      "label": "Novell NetWare Loadable Module i386 (.NLM)",
      "era": "1989-2009",
      "arch": "x86_32",
      "format": "NETWARE_NLM",
      "notes": "Novell NetWare 3.x/4.x/5.x/6.x i386 Loadable Module with _Prelude/_Stop entrypoints"
    },
    {
      "id": "openvms_alpha_exe",
      "family": "embedded",
      "label": "DEC / HPE OpenVMS Alpha (.EXE EIHD)",
      "era": "1992-2026+",
      "arch": "alpha_le",
      "format": "OPENVMS_ALPHA_EXE",
      "notes": "OpenVMS Alpha 64-bit .EXE with 512 B EIHD header (natively recompiled Alpha AXP from ARM64)"
    },
    {
      "id": "openvms_ia64_elf",
      "family": "embedded",
      "label": "HPE OpenVMS Itanium IA-64 (ELF64)",
      "era": "2005-2026+",
      "arch": "ia64",
      "format": "ELF64 OpenVMS IA64",
      "notes": "OpenVMS Integrity IA-64 ELF64 LSB image (EI_OSABI=13, EM_IA_64=50, W^X clean)"
    },
    {
      "id": "hpux_ia64_elf",
      "family": "embedded",
      "label": "HP-UX 11i Itanium IA-64 (ELF64 MSB)",
      "era": "2001-2026+",
      "arch": "ia64",
      "format": "ELF64 HP-UX IA64",
      "notes": "HP-UX 11i Integrity IA-64 ELF64 big-endian image (EI_OSABI=1, EM_IA_64=50, W^X clean)"
    },
    {
      "id": "palmos_68k_prc",
      "family": "embedded",
      "label": "Palm OS 68000 Shared Library / Driver (.PRC)",
      "era": "1996-2007",
      "arch": "m68k",
      "format": "PALM_PRC (68k)",
      "notes": "Palm OS 68k .PRC database with code#1 resource (natively recompiled 68000 from ARM64)"
    },
    {
      "id": "symbian_arm_e32",
      "family": "embedded",
      "label": "Symbian OS ARM32 E32Image Kernel LDD (.ldd)",
      "era": "1998-2013",
      "arch": "arm32",
      "format": "SYMBIAN_E32",
      "notes": "Symbian OS / EPOC ARM32 E32Image (UID1=0x10000079, EPOC signature, Thumb-2 native code)"
    },
    {
      "id": "embedded_arm_cortex_m",
      "family": "embedded",
      "label": "Bare-Metal ARM Cortex-M4 Firmware (ELF32)",
      "era": "2005-2026+",
      "arch": "arm32",
      "format": "ELF32 Cortex-M",
      "notes": "Bare-metal ARM Cortex-M4 Thumb-2 ELF32 firmware with .isr_vector table for PLCs/CNCs/lab MCUs"
    },
    {
      "id": "embedded_riscv32_bare",
      "family": "embedded",
      "label": "Bare-Metal RISC-V 32-bit MCU Firmware (ELF32)",
      "era": "2018-2026+",
      "arch": "riscv32",
      "format": "ELF32 RV32IMAC",
      "notes": "Bare-metal RISC-V 32-bit (rv32imac/ilp32) ELF32 firmware for embedded controllers and open-silicon instruments"
    },
    {
      "id": "hpux_parisc_som",
      "family": "unix",
      "label": "HP-UX PA-RISC 1.1 SOM (HP 9000 / Test Equipment)",
      "era": "1986-2008",
      "arch": "parisc",
      "format": "HPUX_SOM (0x0210)",
      "notes": "HP-UX PA-RISC 1.1 SOM binary for HP 9000 workstations and Agilent/HP GPIB test instruments (natively recompiled from ARM64)"
    },
    {
      "id": "superh_sh4_elf",
      "family": "embedded",
      "label": "Hitachi/Renesas SuperH SH-4 (Automotive / ECU / Dreamcast)",
      "era": "1998-2020",
      "arch": "sh4",
      "format": "SH4_ELF (EM_SH=42)",
      "notes": "SuperH SH-4 16-bit fixed-width RISC ELF32 binary for automotive ECUs, industrial controllers, and Dreamcast (natively recompiled from ARM64)"
    },
    {
      "id": "os9_6809_mod",
      "family": "embedded",
      "label": "Microware OS-9/6809 Module ($87CD Lab / Radio / CoCo)",
      "era": "1980-1996",
      "arch": "m6809",
      "format": "OS9_6809_MOD ($87CD)",
      "notes": "Microware OS-9 Level 1/2 Motorola 6809 module with $87CD parity & CRC-24 for lab gear and telemetry (natively recompiled from ARM64)"
    },
    {
      "id": "mcs51_8051_rom",
      "family": "embedded",
      "label": "Intel 8051 / MCS-51 Firmware ROM (GPIB / CNC / USB)",
      "era": "1980-2026+",
      "arch": "mcs51",
      "format": "MCS51_ROM (8051)",
      "notes": "Intel 8051 / MCS-51 firmware ROM targeting legacy lab GPIB bridges, CNC panels, and USB/serial controllers (natively recompiled from ARM64)"
    },
    {
      "id": "tms320_dsp_coff",
      "family": "embedded",
      "label": "TI TMS320 Fixed-Point DSP COFF (Medical Ultrasound)",
      "era": "1983-2018",
      "arch": "tms320",
      "format": "TI_COFF_TMS320 (0x0099)",
      "notes": "Texas Instruments TMS320 DSP COFF binary for medical ultrasound Doppler/beamforming and sonar/radar front-ends (natively recompiled from ARM64)"
    },
    {
      "id": "mil1750a_avionics",
      "family": "embedded",
      "label": "MIL-STD-1750A Defense Avionics (MIL-STD-1553B)",
      "era": "1980-2026+",
      "arch": "mil1750a",
      "format": "MIL1750A_BIN",
      "notes": "MIL-STD-1750A 16-bit big-endian radiation-hardened avionics & satellite binary driving MIL-STD-1553B mux bus (natively recompiled from ARM64)"
    },
    {
      "id": "os9_68k_mod",
      "family": "embedded",
      "label": "Microware OS-9/68000 Real-Time Module ($4AFC)",
      "era": "1983-2010",
      "arch": "m68k",
      "format": "OS9_68K_MOD ($4AFC)",
      "notes": "Microware OS-9/68000 module ($4AFC sync + 48 B parity + CRC-24) for industrial SCADA/VMEbus/Philips CD-i (natively recompiled 68k from ARM64)"
    },
    {
      "id": "psos_ppc_be",
      "family": "embedded",
      "label": "Wind River / ISI pSOS+ PowerPC BE RTOS (.elf)",
      "era": "1988-2010",
      "arch": "ppc_be",
      "format": "ELF32 MSB pSOS+",
      "notes": "ISI/Wind River pSOS+ PowerPC big-endian RTOS binary for telecom switches, MRI/ultrasound scanners, and defense comms (W^X clean)"
    },
    {
      "id": "rtems_sparc_leon",
      "family": "embedded",
      "label": "RTEMS SPARC LEON V8 Rad-Hard Spacecraft RTOS (.elf)",
      "era": "1993-2026+",
      "arch": "sparc",
      "format": "ELF32 MSB RTEMS",
      "notes": "RTEMS SPARC LEON V8 ELF32 binary for ESA/NASA spacecraft, satellites, and radiation-hardened instruments (W^X clean)"
    },
    {
      "id": "lynxos_178_x64",
      "family": "embedded",
      "label": "LynxOS-178 ARINC 653 Partitioned Avionics x64 (.elf)",
      "era": "2005-2026+",
      "arch": "x86_64",
      "format": "ELF64 ARINC 653",
      "notes": "DO-178C / ARINC 653 time/space partitioned LynxOS-178 x86-64 ELF64 avionics partition (W^X clean)"
    },
    {
      "id": "integrity_178_arm64",
      "family": "embedded",
      "label": "Green Hills INTEGRITY-178 ARINC 653 ARM64 (.elf)",
      "era": "2010-2026+",
      "arch": "arm64",
      "format": "ELF64 INTEGRITY-178",
      "notes": "DO-178C / ARINC 653 Green Hills INTEGRITY-178 ARM64 ELF64 defense/flight-control partition (W^X clean)"
    },
    {
      "id": "freertos_cortex_m",
      "family": "embedded",
      "label": "FreeRTOS ARM Cortex-M4 Task Image (.elf)",
      "era": "2003-2026+",
      "arch": "arm32",
      "format": "ELF32 FreeRTOS",
      "notes": "FreeRTOS ARM Cortex-M4 Thumb-2 ELF32 firmware for SAR beacons, drones, medical monitors, and industrial MCUs (W^X clean)"
    },
    {
      "id": "zephyr_riscv32",
      "family": "embedded",
      "label": "Zephyr RTOS RISC-V 32-bit Driver Image (.elf)",
      "era": "2016-2026+",
      "arch": "riscv32",
      "format": "ELF32 Zephyr RV32",
      "notes": "Zephyr RTOS RISC-V 32-bit (rv32imac/ilp32) ELF32 open-source RTOS driver image for hardened rescue & field telemetry (W^X clean)"
    },
    {
      "id": "dec_rt11_sav",
      "family": "unix",
      "label": "DEC RT-11 PDP-11 Real-Time Lab Image (.SAV)",
      "era": "1973-1998",
      "arch": "pdp11",
      "format": "DEC_RT11_SAV",
      "notes": "DEC RT-11 PDP-11 512 B Block-0 .SAV real-time lab image for NMR/mass-spec/CAMAC instrumentation (natively recompiled PDP-11 from ARM64)"
    },
    {
      "id": "dec_rsx11_tsk",
      "family": "unix",
      "label": "DEC RSX-11M PDP-11 Multi-Task Image (.TSK)",
      "era": "1974-2002",
      "arch": "pdp11",
      "format": "DEC_RSX11_TSK",
      "notes": "DEC RSX-11M PDP-11 .TSK task image with 512 B RAD50 Task Label Block for industrial plant & reactor telemetry (natively recompiled PDP-11 from ARM64)"
    },
    {
      "id": "pharlap_ets_x86",
      "family": "embedded",
      "label": "Phar Lap ETS 32-bit Real-Time DOS / LabVIEW RT (.exe)",
      "era": "1992-2016",
      "arch": "x86_32",
      "format": "PE32 Phar Lap ETS",
      "notes": "Phar Lap ETS / NI LabVIEW RT 32-bit i386 PE32 real-time image exporting ETS_Main for PXI/DAQ lab instruments (W^X clean)"
    },
    {
      "id": "sunos4_sparc_aout",
      "family": "unix",
      "label": "SunOS 4 SPARC V8 Classic Workstation (a.out)",
      "era": "1988-1996",
      "arch": "sparc",
      "format": "SUNOS4_AOUT (0x0107)",
      "notes": "SunOS 4 SPARC V8 32-bit big-endian a.out binary for SPARCstation/Sun-4 VMEbus & SBus lab/observatory hardware"
    },
    {
      "id": "nonstop_guardian_mips",
      "family": "unix",
      "label": "Tandem / HPE NonStop Guardian TNS/R MIPS (.elf)",
      "era": "1991-2012",
      "arch": "mips_be",
      "format": "ELF32 MSB NonStop",
      "notes": "Tandem/HPE NonStop fault-tolerant Guardian TNS/R big-endian MIPS binary for 911/banking/ATC five-nines systems (W^X clean)"
    },
    {
      "id": "nonstop_guardian_ia64",
      "family": "unix",
      "label": "HPE NonStop Guardian TNS/E Itanium IA-64 (.elf)",
      "era": "2005-2026+",
      "arch": "ia64",
      "format": "ELF64 MSB NonStop",
      "notes": "HPE NonStop Guardian TNS/E Integrity IA-64 ELF64 big-endian (EI_OSABI=0x61) mission-critical server binary (W^X clean)"
    },
    {
      "id": "ibm_zos_goff",
      "family": "unix",
      "label": "IBM z/OS Mainframe GOFF s390x (.goff)",
      "era": "1999-2026+",
      "arch": "s390x",
      "format": "IBM_ZOS_GOFF (0x03)",
      "notes": "IBM z/OS Generalized Object File Format (80-byte 0x03 PTV HDR/ESD/TXT/END records) wrapping LLVM-compiled s390x code"
    },
    {
      "id": "ibm_i_os400_ppc",
      "family": "unix",
      "label": "IBM i / OS/400 AS/400 PowerPC BE (.elf)",
      "era": "1995-2026+",
      "arch": "ppc_be",
      "format": "ELF32 MSB IBM i",
      "notes": "IBM i / OS/400 / AS/400 TIMI PowerPC big-endian binary for banking, hospital, and municipal big-iron workloads (W^X clean)"
    },
    {
      "id": "dsp56300_tetra_p25",
      "family": "embedded",
      "label": "Motorola DSP56300 TETRA / APCO P25 Radio (.cld)",
      "era": "1995-2026+",
      "arch": "dsp56300",
      "format": "DSP56300_CLD (0x02C6)",
      "notes": "Motorola/Freescale DSP56300 24-bit fixed-point COFF/CLD image for emergency-services TETRA / APCO P25 radio baseband & audio"
    },
    {
      "id": "bt_bcm_hcd_patch",
      "family": "embedded",
      "label": "Broadcom / Cypress Bluetooth PatchRAM (.hcd)",
      "era": "2008-2026+",
      "arch": "arm32",
      "format": "BCM_HCD (ARM Thumb-2)",
      "notes": "Hardened Broadcom/Cypress/Infineon .hcd PatchRAM image (0xFC2E/0xFC4C/0xFC4E) with KNOB 16-byte lock & post-boot InternalBlue 0xFC4C lockdown"
    },
    {
      "id": "bt_intel_sfi_patch",
      "family": "embedded",
      "label": "Intel Wireless Bluetooth Patch Container (.sfi)",
      "era": "2014-2026+",
      "arch": "arm32",
      "format": "INTEL_BT_SFI (SHA-256)",
      "notes": "Hardened Intel Wireless Bluetooth .sfi ARM Thumb-2 controller patch container with SHA-256 integrity header and W^X compliance"
    },
    {
      "id": "bt_nrf52_ble_fw",
      "family": "embedded",
      "label": "Nordic nRF52 Cortex-M4 BLE Link-Layer (.fw)",
      "era": "2015-2026+",
      "arch": "arm32",
      "format": "NRF52_BLE_FW (CRC-32)",
      "notes": "Hardened Nordic nRF52840 Cortex-M4 Thumb-2 BLE Link-Layer firmware with vector table, CRC-32, and KNOB/L2CAP/BLE length guards"
    },
    {
      "id": "bt_linux_hci_ko",
      "family": "linux",
      "label": "Hardened Linux BlueZ HCI Driver (.ko)",
      "era": "2010-2026+",
      "arch": "x86_64",
      "format": "ELF64 BT-HCI .ko",
      "notes": "Hardened Linux ELF64 BlueZ HCI driver (.ko) wrapping any of 32 ISAs with KNOB/BlueFrag/SweynTooth/BIAS/InternalBlue HCI firewall (W^X clean)"
    },
    {
      "id": "bt_win_bthport_sys",
      "family": "windows",
      "label": "Hardened Windows BTHPORT Transport Driver (.sys)",
      "era": "2012-2026+",
      "arch": "x86_64",
      "format": "PE32+ BTHPORT .sys",
      "notes": "Hardened Windows PE32+ x64 BTHPORT.SYS Bluetooth transport driver wrapping any of 32 ISAs with HCI/L2CAP/SMP/KNOB firewall (HVCI W^X clean)"
    },
    {
      "id": "bt_hci_firewall_wasm",
      "family": "embedded",
      "label": "WebAssembly Bluetooth HCI/L2CAP Firewall (.wasm)",
      "era": "2020-2026+",
      "arch": "wasm32",
      "format": "WASM32 BT-Firewall",
      "notes": "Zero-import WebAssembly 32-bit Bluetooth HCI/L2CAP/SMP/KNOB/InternalBlue packet-inspection firewall verified live in Node v24"
    },
    {
      "id": "ipados_dext_arm64",
      "family": "macos",
      "label": "iPadOS 16+ DriverKit ARM64 (.dext)",
      "era": "2022-2026+",
      "arch": "arm64",
      "format": "iPadOS DriverKit .dext",
      "notes": "Official iPadOS 16+ ARM64 DriverKit (.dext, UIDeviceFamily=2, USBDriverKit) for external USB-C lab/serial/audio hardware (W^X clean)"
    },
    {
      "id": "ios_auv3_arm64",
      "family": "audio",
      "label": "iOS / iPadOS Audio Unit v3 AUv3 (.appex + XCFramework)",
      "era": "2016-2026+",
      "arch": "arm64",
      "format": "iOS AUv3 .appex",
      "notes": "Stock un-jailbroken iOS/iPadOS ARM64 Audio Unit v3 (.appex + XCFramework, aufx/jnus/JNUS, live ARM64 DSP bit-exact)"
    },
    {
      "id": "ios_netext_firewall_arm64",
      "family": "macos",
      "label": "iOS Network Extension Protocol Firewall (.appex + XCFramework)",
      "era": "2016-2026+",
      "arch": "arm64",
      "format": "iOS NetExt XCFramework",
      "notes": "iOS NEFilterDataProvider / NEPacketTunnelProvider ARM64 XCFramework sanitizing DICOM/HL7/Modbus/printer/BT protocol traffic (W^X clean)"
    },
    {
      "id": "ios_ble_companion_xcfw",
      "family": "macos",
      "label": "iOS CoreBluetooth Companion Hardened XCFramework",
      "era": "2016-2026+",
      "arch": "arm64",
      "format": "iOS BLE XCFramework",
      "notes": "iOS CoreBluetooth companion ARM64 XCFramework with strict GATT/TLV bounds guard and lifted legacy sensor/calibration logic (W^X clean)"
    },
    {
      "id": "printer_ps_raster_wasm",
      "family": "embedded",
      "label": "WebAssembly PostScript / PCL Printer Rasterizer (.wasm)",
      "era": "2020-2026+",
      "arch": "wasm32",
      "format": "WASM32 PS-Rasterizer",
      "notes": "Zero-import WebAssembly 32-bit PostScript/PCL-to-dumb-raster sanitizer blocking file/deletefile/run RCE and PCL overflows (live Node v24)"
    },
    {
      "id": "esp32_xtensa_bin",
      "family": "embedded",
      "label": "Espressif ESP32 Xtensa LX6/LX7 Firmware (.bin)",
      "era": "2016-2026+",
      "arch": "xtensa",
      "format": "ESP32_BIN",
      "notes": "Native Espressif ESP32 Xtensa LX6/LX7 firmware (0xE9 header, XOR checksum, IRAM/DRAM segments) with Zigbee/BLE/Wi-Fi coex hardening"
    },
    {
      "id": "avr_mcu_fw",
      "family": "embedded",
      "label": "Atmel / Microchip AVR 8-bit MCU Firmware (.avr)",
      "era": "1997-2026+",
      "arch": "avr",
      "format": "AVR_FW_BIN",
      "notes": "Native Atmel AVR ATmega/ATtiny 16-bit word-addressed flash firmware container with CRC-32 integrity"
    },
    {
      "id": "pic18_mcu_fw",
      "family": "embedded",
      "label": "Microchip PIC18 8-bit Industrial/Lab MCU Firmware (.pic18)",
      "era": "2000-2026+",
      "arch": "pic18",
      "format": "PIC18_FW_BIN",
      "notes": "Native Microchip PIC18 16-bit instruction-word flash firmware container with SFR/FSR indirect bus and CRC-32"
    },
    {
      "id": "tricore_ecu_elf",
      "family": "embedded",
      "label": "Infineon TriCore AURIX Automotive / ECU ELF32 (.elf)",
      "era": "1999-2026+",
      "arch": "tricore",
      "format": "TRICORE_ELF",
      "notes": "Native Infineon TriCore ELF32 (EM_TRICORE=44) automotive/industrial ECU firmware with CAN-FD/NMEA 2000 guard"
    },
    {
      "id": "msp430_pump_elf",
      "family": "embedded",
      "label": "TI MSP430 Ultra-Low-Power Medical / Sensor ELF32 (.elf)",
      "era": "1992-2026+",
      "arch": "msp430",
      "format": "MSP430_ELF",
      "notes": "Native TI MSP430 16-bit orthogonal ELF32 (EM_MSP430=105) infusion pump / medical telemetry firmware"
    },
    {
      "id": "plc_iec61131_wasm",
      "family": "embedded",
      "label": "IEC 61131-3 PLC Safety Interlock WebAssembly (.wasm)",
      "era": "1993-2026+",
      "arch": "wasm32",
      "format": "WASM32 PLC-Interlock",
      "notes": "Zero-import WebAssembly 32-bit W^X-clean safety interlock compiled directly from IEC 61131-3 PLC Instruction List"
    },
    {
      "id": "uefi_dxe_option_rom",
      "family": "embedded",
      "label": "UEFI DXE / PCI Option ROM Boot Driver (.efi)",
      "era": "2006-2026+",
      "arch": "x86_64",
      "format": "UEFI PE32+ DXE",
      "notes": "Authentic PE32+ x86-64 UEFI Boot Service Driver (Subsystem=11, NX_COMPAT, DYNAMIC_BASE, 0 RWX, efi_main)"
    },
    {
      "id": "openbmc_ast_fit",
      "family": "embedded",
      "label": "Aspeed OpenBMC Flattened Image Tree (.itb)",
      "era": "2015-2026+",
      "arch": "arm32",
      "format": "OPENBMC_FIT",
      "notes": "Aspeed AST2500/AST2600 OpenBMC Flattened Image Tree (0xD00DFEED FDT v17) with SHA-256 verified ARM32 payload"
    },
    {
      "id": "peripheral_twain_uvc_bridge",
      "family": "embedded",
      "label": "TWAIN/SANE Scanner + UVC Webcam + FireWire Isochronous Bridge (.dylib)",
      "era": "1998-2026+",
      "arch": "arm64",
      "format": "Mach-O 64 .dylib",
      "notes": "W^X-clean native ARM64 Mach-O bridge sanitizing legacy TWAIN/SANE scanner lines, UVC video frames, and IEEE 1394 FireWire packets"
    }
  ],
  "builtins": [
    {
      "key": "apple2_6502_ne2000",
      "label": "Apple II (1977) MOS 6502 Slot 3 NE2000 (.rom)",
      "family": "macos",
      "era": "1977-1993",
      "arch": "mos6502",
      "format": "APPLE2_6502",
      "framework": "network",
      "notes": "1977 Apple II Slot 3 ($C300) Pascal 1.1 MOS 6502 peripheral card ROM driving DP8390/Uthernet"
    },
    {
      "key": "mseries_arm64_ne2000",
      "label": "Apple Silicon M-Series ARM64 NE2000 (reversible to Apple II)",
      "family": "macos",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "MACHO",
      "framework": "network",
      "notes": "Current Apple Silicon M-series ARM64 Mach-O KEXT hardware driver directly reversible to 1977 Apple II MOS 6502"
    },
    {
      "key": "ibm5150_8088_dos_sys",
      "label": "IBM PC 5150 (1981) 8088 MS-DOS NE2000 (.SYS)",
      "family": "windows",
      "era": "1981-1995",
      "arch": "x86_16",
      "format": "DOS_SYS",
      "framework": "network",
      "notes": "1981 IBM PC 5150 pure CPU 8086 MS-DOS CONFIG.SYS NE2000 device driver"
    },
    {
      "key": "win11_x64_ne2000_reversible",
      "label": "Windows 10/11 x64 NE2000 (reversible to IBM 5150)",
      "family": "windows",
      "era": "2021-2026+",
      "arch": "x86_64",
      "format": "PE32+",
      "framework": "network",
      "notes": "Current Windows 10/11 x64 PE32+ .sys driver directly reversible to 1981 IBM PC 5150 8088 Real Mode"
    },
    {
      "key": "win11_arm64_ne2000_reversible",
      "label": "Windows 11 ARM64 NE2000 (reversible to IBM 5150)",
      "family": "windows",
      "era": "2021-2026+",
      "arch": "arm64",
      "format": "PE32+",
      "framework": "network",
      "notes": "Current Windows 11 ARM64 PE32+ .sys driver directly reversible to 1981 IBM PC 5150 8088 Real Mode"
    },
    {
      "key": "sys7_68k_ne2000",
      "label": "Classic Mac System 7 68k NE2000 (DRVR)",
      "family": "macos",
      "era": "1984-1996",
      "arch": "m68k",
      "format": "MAC_DRVR",
      "framework": "network",
      "notes": "Classic Mac OS System 7 Motorola 68k DP8390/NE2000 DRVR resource"
    },
    {
      "key": "macos9_ppc_pef_ne2000",
      "label": "Classic Mac OS 9 PowerPC NE2000 (PEF ndrv)",
      "family": "macos",
      "era": "1994-2001",
      "arch": "ppc_be",
      "format": "PEF",
      "framework": "network",
      "notes": "Classic Mac OS 9 PowerPC CFM/PEF (Joy!peff) DP8390/NE2000 ndrv"
    },
    {
      "key": "macosx_ppc_kext_ne2000",
      "label": "Mac OS X 10.0-10.5 PowerPC NE2000 (.kext)",
      "family": "macos",
      "era": "2001-2009",
      "arch": "ppc_be",
      "format": "MACHO",
      "framework": "network",
      "notes": "Mac OS X 10.0-10.5 PowerPC big-endian Mach-O KEXT sample"
    },
    {
      "key": "macosx_i386_kext_ne2000",
      "label": "Mac OS X 10.4-10.7 Intel 32-bit NE2000 (.kext)",
      "family": "macos",
      "era": "2006-2012",
      "arch": "x86_32",
      "format": "MACHO",
      "framework": "network",
      "notes": "Mac OS X 10.4-10.7 Intel i386 Mach-O KEXT sample"
    },
    {
      "key": "macos_x64_kext_ne2000",
      "label": "macOS Intel 64-bit NE2000 (.kext)",
      "family": "macos",
      "era": "2009-2025",
      "arch": "x86_64",
      "format": "MACHO",
      "framework": "network",
      "notes": "macOS Intel x86-64 Mach-O KEXT sample"
    },
    {
      "key": "macos_arm64_kext_ne2000",
      "label": "macOS Apple Silicon ARM64 NE2000 (.kext)",
      "family": "macos",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "MACHO",
      "framework": "network",
      "notes": "macOS Apple Silicon ARM64 Mach-O KEXT sample"
    },
    {
      "key": "win31_ne_ne2000",
      "label": "Windows 3.1 16-bit NE NE2000 (.DRV)",
      "family": "windows",
      "era": "1992-1995",
      "arch": "x86_16",
      "format": "NE",
      "framework": "network",
      "notes": "Windows 3.1 16-bit New Executable (NE) DP8390/NE2000 driver"
    },
    {
      "key": "win98_le_esdi506",
      "label": "Windows 98 LE VxD ESDI_506 (.PDR)",
      "family": "windows",
      "era": "1995-2000",
      "arch": "x86_32",
      "format": "LE",
      "framework": "scsi",
      "notes": "Windows 98 LE VxD IOS port driver ESDI_506.PDR (uses strict=False fallback for 1 x87 FILD)"
    },
    {
      "key": "winnt_mips_aha154x",
      "label": "Windows NT 4.0 MIPS R4000 AHA154X (.sys)",
      "family": "windows",
      "era": "1993-1996",
      "arch": "mips_le",
      "format": "PE32",
      "framework": "scsi",
      "notes": "Windows NT 4.0 MIPS R4000 Adaptec AHA-154x SCSI miniport"
    },
    {
      "key": "winnt_alpha_aha154x",
      "label": "Windows NT 4.0 DEC Alpha AXP AHA154X (.sys)",
      "family": "windows",
      "era": "1993-1999",
      "arch": "alpha_le",
      "format": "PE32",
      "framework": "scsi",
      "notes": "Windows NT 4.0 DEC Alpha AXP Adaptec AHA-154x SCSI miniport"
    },
    {
      "key": "winnt_ppc_joyport",
      "label": "Windows NT 4.0 PowerPC LE JOYPORT (.sys)",
      "family": "windows",
      "era": "1995-1997",
      "arch": "ppc_le",
      "format": "PE32",
      "framework": "generic",
      "notes": "Windows NT 4.0 PowerPC little-endian gameport driver"
    },
    {
      "key": "winxp_x86_ne2000",
      "label": "Windows XP x86-32 NE2000 (.sys)",
      "family": "windows",
      "era": "2001-2009",
      "arch": "x86_32",
      "format": "PE32",
      "framework": "network",
      "notes": "Windows XP i386 NDIS NE2000 Ethernet miniport"
    },
    {
      "key": "win7_x64_vgapnp",
      "label": "Windows 7 x64 VGAPNP (.sys)",
      "family": "windows",
      "era": "2009-2020",
      "arch": "x86_64",
      "format": "PE32+",
      "framework": "video",
      "notes": "Windows 7 x86-64 VIDEOPRT VGA PnP display miniport"
    },
    {
      "key": "win_ia64_ne2000",
      "label": "Windows Intel Itanium IA-64 NE2000 (.sys)",
      "family": "windows",
      "era": "2001-2010",
      "arch": "ia64",
      "format": "PE32+",
      "framework": "network",
      "notes": "Windows Server Itanium IA-64 NDIS NE2000 Ethernet miniport"
    },
    {
      "key": "winrt_arm32_rtl8029",
      "label": "Windows RT ARM32 Thumb-2 RTL8029 (.sys)",
      "family": "windows",
      "era": "2012-2017",
      "arch": "arm32",
      "format": "PE32",
      "framework": "network",
      "notes": "Windows RT ARM32 Thumb-2 DP8390/RTL8029 PCI Ethernet driver"
    },
    {
      "key": "win11_arm64_ne2000",
      "label": "Windows 11 ARM64 NE2000 (.sys)",
      "family": "windows",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "PE32+",
      "framework": "network",
      "notes": "Windows 11 ARM64 DP8390/NE2000 Ethernet driver"
    },
    {
      "key": "linux_x64_ne2000",
      "label": "Linux x86-64 NE2000 (.ko)",
      "family": "linux",
      "era": "2003-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Freestanding Linux x86-64 ELF64 DP8390/NE2000 kernel module"
    },
    {
      "key": "linux_arm64_ne2000",
      "label": "Linux ARM64 NE2000 (.ko)",
      "family": "linux",
      "era": "2012-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Freestanding Linux AArch64 ELF64 DP8390/NE2000 kernel module"
    },
    {
      "key": "linux_riscv64_ne2000",
      "label": "Linux RISC-V 64-bit NE2000 (.ko)",
      "family": "linux",
      "era": "2018-2026+",
      "arch": "riscv64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Freestanding Linux RISC-V 64-bit ELF64 DP8390/NE2000 kernel module"
    },
    {
      "key": "og_linux_1x_aout_ne2000",
      "label": "OG Linux 1.2.13 i386 a.out NE2000 (.o)",
      "family": "linux",
      "era": "1993-1996",
      "arch": "x86_32",
      "format": "AOUT_I386",
      "framework": "network",
      "notes": "Original Linux 1.2.13 i386 a.out OMAGIC (0x00640107) NE2000 ISA kernel module (verified live in 32-bit QEMU)"
    },
    {
      "key": "solaris_sparc_ne2000",
      "label": "Sun Solaris SPARC V8 32-bit NE2000 (.o)",
      "family": "unix",
      "era": "1992-2006",
      "arch": "sparc",
      "format": "ELF32",
      "framework": "network",
      "notes": "Sun Solaris SPARC V8 32-bit big-endian DDI/DKI DP8390/NE2000 driver module"
    },
    {
      "key": "solaris_sparc64_ne2000",
      "label": "Sun Solaris UltraSPARC V9 64-bit NE2000 (.o)",
      "family": "unix",
      "era": "1998-2026+",
      "arch": "sparc64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Sun Solaris / illumos UltraSPARC V9 64-bit big-endian DDI/DKI DP8390/NE2000 driver module"
    },
    {
      "key": "freebsd_x64_ne2000",
      "label": "FreeBSD x86-64 NE2000 (.ko)",
      "family": "unix",
      "era": "2003-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "FreeBSD amd64 ELF64 (ELFOSABI_FREEBSD) DP8390/NE2000 kernel module"
    },
    {
      "key": "dec_ultrix_mips_ecoff",
      "label": "DEC ULTRIX MIPS ECOFF NE2000 (.ecoff)",
      "family": "unix",
      "era": "1989-1995",
      "arch": "mips_le",
      "format": "ECOFF",
      "framework": "network",
      "notes": "DECstation ULTRIX MIPS little-endian ECOFF (0x0162) DP8390/NE2000 driver"
    },
    {
      "key": "dec_tru64_alpha_ecoff",
      "label": "DEC Tru64 Alpha AXP ECOFF NE2000 (.ecoff)",
      "family": "unix",
      "era": "1992-2012",
      "arch": "alpha_le",
      "format": "ECOFF",
      "framework": "network",
      "notes": "DEC Tru64 / Digital UNIX Alpha AXP 64-bit ECOFF (0x0183) DP8390/NE2000 driver"
    },
    {
      "key": "gem_pc_8086_vdi",
      "label": "Digital Research PC GEM (1985) 8086 VDI (.SYS)",
      "family": "unix",
      "era": "1985-1992",
      "arch": "x86_16",
      "format": "DOS_SYS",
      "framework": "network",
      "notes": "Digital Research PC GEM (1985) strict CPU 8086 MS-DOS/VDI driver (verified live in 16-bit Real-Mode QEMU)"
    },
    {
      "key": "gem_atari_68k_prg",
      "label": "Atari ST TOS/GEM (1985) 68000 (.PRG)",
      "family": "unix",
      "era": "1985-1994",
      "arch": "m68k",
      "format": "GEMDOS_PRG",
      "framework": "network",
      "notes": "Atari ST 1985 TOS/GEM GEMDOS 0x601A Motorola 68000 driver with TRAP #2 AES/VDI + DP8390"
    },
    {
      "key": "unix_v7_pdp11_aout",
      "label": "1975 Research Unix V7 DEC PDP-11 UNIBUS (a.out 0407)",
      "family": "unix",
      "era": "1975-1983",
      "arch": "pdp11",
      "format": "PDP11_AOUT",
      "framework": "network",
      "notes": "1975 Bell Labs Research Unix V7 DEC PDP-11 0407 a.out UNIBUS DP8390/NE2000 driver"
    },
    {
      "key": "modern_arm64_unix_ne2000",
      "label": "Modern ARM64 Unix NE2000 (reversible to 1975 PDP-11)",
      "family": "unix",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Modern ARM64 ELF64 Unix hardware driver directly reversible to 1975 Research Unix V7 DEC PDP-11 a.out"
    },
    {
      "key": "ibm5150_8088_option_rom",
      "label": "IBM PC 5150 (1981) 8088 ISA Option ROM (.rom)",
      "family": "windows",
      "era": "1981-1990",
      "arch": "x86_16",
      "format": "IBM5150_ROM",
      "framework": "network",
      "notes": "1981 IBM PC 5150 pure CPU 8086 ISA Expansion Option ROM (55 AA + 8-bit zero-sum checksum)"
    },
    {
      "key": "cpm80_z80_ne2000",
      "label": "1974 Digital Research CP/M-80 Zilog Z80 NE2000 (.COM)",
      "family": "unix",
      "era": "1974-1986",
      "arch": "z80",
      "format": "CPM_Z80",
      "framework": "network",
      "notes": "1974 CP/M-80 Zilog Z80 .COM S-100/RC2014 NE2000 driver with BDOS CALL 0x0005"
    },
    {
      "key": "modern_arm64_cpm_ne2000",
      "label": "Modern ARM64 NE2000 (reversible to 1974 CP/M Z80)",
      "family": "unix",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Modern ARM64 ELF64 hardware driver directly reversible to 1974 CP/M-80 Zilog Z80 .COM"
    },
    {
      "key": "amiga_hunk_68k_device",
      "label": "Commodore AmigaOS (1985) 68000 Hunk NE2000 (.device)",
      "family": "unix",
      "era": "1985-1996",
      "arch": "m68k",
      "format": "AMIGA_HUNK",
      "framework": "network",
      "notes": "1985 Commodore AmigaOS Hunk (0x000003F3) Motorola 68000 .device with Resident RomTag 0x4AFC"
    },
    {
      "key": "os2_warp_lx_ne2000",
      "label": "IBM OS/2 Warp 3/4 32-bit LX NE2000 (.ADD)",
      "family": "windows",
      "era": "1992-2006",
      "arch": "x86_32",
      "format": "OS2_LX",
      "framework": "network",
      "notes": "IBM OS/2 Warp 32-bit Linear Executable (LX, TargetOS=1) DP8390/NE2000 driver"
    },
    {
      "key": "sgi_irix_mips_be_ne2000",
      "label": "SGI IRIX Big-Endian MIPS NE2000 (.o)",
      "family": "unix",
      "era": "1988-2006",
      "arch": "mips_be",
      "format": "ELF32",
      "framework": "network",
      "notes": "Silicon Graphics IRIX Big-Endian MIPS ELF32 MSB DP8390/NE2000 driver"
    },
    {
      "key": "ibm_aix_xcoff_ppc_ne2000",
      "label": "IBM AIX PowerPC XCOFF32 NE2000 (.xcoff)",
      "family": "unix",
      "era": "1990-2026+",
      "arch": "ppc_be",
      "format": "AIX_XCOFF",
      "framework": "network",
      "notes": "IBM AIX PowerPC big-endian XCOFF32 (0x01DF) DP8390/NE2000 kernel driver"
    },
    {
      "key": "ibm_s390x_zarch_ne2000",
      "label": "IBM Mainframe z/Architecture s390x NE2000 (.ko)",
      "family": "linux",
      "era": "2000-2026+",
      "arch": "s390x",
      "format": "ELF64",
      "framework": "network",
      "notes": "IBM Mainframe z/Architecture 64-bit big-endian ELF64 (EM_S390=22) DP8390/NE2000 kernel module"
    },
    {
      "key": "plan9_386_aout_ne2000",
      "label": "Bell Labs Plan 9 8l i386 NE2000 (a.out)",
      "family": "unix",
      "era": "1992-2026+",
      "arch": "x86_32",
      "format": "PLAN9_AOUT",
      "framework": "network",
      "notes": "Bell Labs Plan 9 8l i386 a.out (I_MAGIC=0x000001EB) DP8390/NE2000 driver"
    },
    {
      "key": "haiku_x64_ne2000",
      "label": "BeOS / Haiku x86-64 NE2000 Add-on (.so)",
      "family": "unix",
      "era": "1995-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "BeOS / Haiku x86-64 ELF64 kernel driver add-on"
    },
    {
      "key": "android_1_0_armv5_ne2000",
      "label": "Android 1.0 (2008) Linux 2.6 ARMv5TE NE2000 (.ko)",
      "family": "android",
      "era": "2008-2011",
      "arch": "arm32",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic Android 1.0 (G1/Cupcake, Linux 2.6.25) ARMv5TE EABI kernel module driving DP8390/NE2000"
    },
    {
      "key": "android_4_4_mips32_ne2000",
      "label": "Android 4.4 KitKat (2013) MIPS32 LE NE2000 (.ko)",
      "family": "android",
      "era": "2010-2014",
      "arch": "mips_le",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic Android 4.4 KitKat (Linux 3.10) MIPS32 little-endian kernel module driving DP8390/NE2000"
    },
    {
      "key": "android_4_4_x86_32_ne2000",
      "label": "Android 4.4 KitKat Android-x86 i686 NE2000 (.ko)",
      "family": "android",
      "era": "2011-2017",
      "arch": "x86_32",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic Android 4.4 KitKat Android-x86 / Intel Atom i686 ELF32 kernel module driving DP8390/NE2000"
    },
    {
      "key": "android_11_treble_hidl_arm64_ne2000",
      "label": "Android 11 Project Treble HIDL HAL ARM64 NE2000 (.so)",
      "family": "android",
      "era": "2017-2021",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Authentic Android 11 Project Treble HIDL Vendor HAL (.so) exporting HIDL_FETCH_IJanusDriver + HMI (HWMT)"
    },
    {
      "key": "android_gki_arm64_ne2000",
      "label": "Android 15 GKI ARM64 NE2000 (.ko)",
      "family": "android",
      "era": "2020-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Android 15 GKI 2.0 AArch64 ELF64 kernel module with android15 vermagic and scmversion"
    },
    {
      "key": "android_gki_x64_ne2000",
      "label": "Android 15 GKI x86-64 NE2000 (.ko)",
      "family": "android",
      "era": "2020-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Android 15 GKI 2.0 x86-64 ELF64 kernel module (Cuttlefish/emulator & x86 Android)"
    },
    {
      "key": "android_hal_arm64_ne2000",
      "label": "Android Vendor HAL ARM64 NE2000 (.so, reversible to PDP-11/Z80)",
      "family": "android",
      "era": "2017-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Freestanding Android Bionic ARM64 Vendor HAL (.so) exporting HMI (HWMT) reversible to 1975 PDP-11 and 1974 Z80"
    },
    {
      "key": "android_16_gki_riscv64_ne2000",
      "label": "Android 16 Baklava (2026+) GKI 6.12 RISC-V 64 NE2000 (.ko)",
      "family": "android",
      "era": "2025-2026+",
      "arch": "riscv64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Authentic Android 16 Baklava GKI 2.0 (Linux 6.12.23, scmversion=android16-6.12) RISC-V 64 kernel module"
    },
    {
      "key": "vax_bsd43_ne2000_aout",
      "label": "DEC VAX-11/780 4.3BSD (1986) UNIBUS NE2000 (a.out)",
      "family": "unix",
      "era": "1977-1994",
      "arch": "vax",
      "format": "VAX_AOUT",
      "framework": "network",
      "notes": "Authentic DEC VAX 32-bit CISC 4.3BSD 0407 a.out UNIBUS NE2000 driver"
    },
    {
      "key": "openvms_vax_ne2000_exe",
      "label": "DEC OpenVMS VAX (1977) UNIBUS NE2000 (.EXE)",
      "family": "unix",
      "era": "1977-1999",
      "arch": "vax",
      "format": "VMS_VAX_EXE",
      "framework": "network",
      "notes": "Authentic DEC OpenVMS VAX .EXE (512 B EIH + CALLS/RET) UNIBUS NE2000 driver"
    },
    {
      "key": "gameboy_sm83_izek_rom",
      "label": "Nintendo Game Boy DMG/GBC Sharp SM83 Link Cable (.gb)",
      "family": "unix",
      "era": "1989-2003",
      "arch": "sm83",
      "format": "GB_ROM",
      "framework": "generic",
      "notes": "Authentic Nintendo Game Boy Sharp SM83 .gb ROM driving Link Cable Serial ($FF01/$FF02, Singer IZEK / GB Printer protocol)"
    },
    {
      "key": "bbc_micro_6502_rom",
      "label": "BBC Micro / Acorn Electron (1981) 6502 Sideways ROM",
      "family": "unix",
      "era": "1981-1994",
      "arch": "mos6502",
      "format": "BBC_ROM",
      "framework": "network",
      "notes": "Authentic Acorn BBC Micro / Electron 16 KiB Sideways ROM driving 1 MHz Bus (&FC00)"
    },
    {
      "key": "c64_6502_cbm80_cart",
      "label": "Commodore 64 (1982) MOS 6510 CBM80 Cartridge",
      "family": "unix",
      "era": "1982-1994",
      "arch": "mos6502",
      "format": "C64_CART",
      "framework": "network",
      "notes": "Authentic Commodore 64 CBM80 Cartridge ROM driving $DE00 I/O1 Expansion Port (RR-Net/REU)"
    },
    {
      "key": "riscos_arm_rmf_mod",
      "label": "Acorn Archimedes / RISC OS (1987) ARM Module (&FFA)",
      "family": "unix",
      "era": "1987-2026+",
      "arch": "arm32",
      "format": "RISCOS_RMF",
      "framework": "network",
      "notes": "Authentic Acorn Archimedes / RISC OS &FFA Relocatable Module driving NE2000 MMIO"
    },
    {
      "key": "zx_spectrum_z80_tap",
      "label": "Sinclair ZX Spectrum (1982) Z80 Driver (.TAP)",
      "family": "unix",
      "era": "1982-1992",
      "arch": "z80",
      "format": "ZX_Z80",
      "framework": "network",
      "notes": "Authentic Sinclair ZX Spectrum Z80 .TAP CODE driver driving Z80 I/O ports"
    },
    {
      "key": "msx_z80_ne2000_rom",
      "label": "MSX / MSX2 (1983) Z80 Cartridge ROM (AB)",
      "family": "unix",
      "era": "1983-1995",
      "arch": "z80",
      "format": "MSX_ROM",
      "framework": "network",
      "notes": "Authentic MSX / MSX2 16 KiB Z80 Cartridge ROM (AB header) driving Z80 I/O ports"
    },
    {
      "key": "nextstep_68k_driver",
      "label": "NeXTSTEP / OPENSTEP (1989) 68k Mach-O (.driver)",
      "family": "macos",
      "era": "1989-1997",
      "arch": "m68k",
      "format": "NEXTSTEP_MACHO_68K",
      "framework": "network",
      "notes": "Authentic NeXTSTEP Big-Endian 68k Mach-O (FEEDFACE, CPU_TYPE_MC680x0=6) driver"
    },
    {
      "key": "os2_1x_16bit_ne_sys",
      "label": "IBM OS/2 1.x (1987) 16-bit 80286 NE Driver (.SYS)",
      "family": "windows",
      "era": "1987-1991",
      "arch": "x86_16",
      "format": "NE",
      "framework": "network",
      "notes": "Authentic IBM/Microsoft OS/2 1.x 16-bit NE (TargetOS=1) device driver"
    },
    {
      "key": "vst2_win32_x86_dsp_dll",
      "label": "Marooned Win32 x86 VST 2.x Stereo DSP Plugin (.dll)",
      "family": "audio",
      "era": "1999-2015",
      "arch": "x86_32",
      "format": "PE32",
      "framework": "audio",
      "notes": "Authentic 32-bit x86 Windows VST 2.x stereo Q16 gain+saturation DSP plugin (live ARM64 VST2/VST3/AU/CLAP verified)"
    },
    {
      "key": "vst2_macos_x64_dsp",
      "label": "Intel macOS x86-64 VST 2.x Stereo DSP Plugin (.dylib)",
      "family": "audio",
      "era": "2009-2024",
      "arch": "x86_64",
      "format": "MACHO",
      "framework": "audio",
      "notes": "Authentic Intel x86-64 macOS VST 2.x DSP plugin for Rosetta-free Apple Silicon & Win11 ARM64 rescue"
    },
    {
      "key": "qnx_neutrino_x64_drv",
      "label": "QNX Neutrino RTOS x86-64 Driver (.so)",
      "family": "embedded",
      "era": "2001-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Authentic QNX Neutrino x86-64 ELF64 resource manager driver driving NE2000"
    },
    {
      "key": "vxworks_arm64_dkm",
      "label": "Wind River VxWorks ARM64 DKM (.out)",
      "family": "embedded",
      "era": "2014-2026+",
      "arch": "arm64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Authentic VxWorks ARM64 Downloadable Kernel Module (.out) driving NE2000"
    },
    {
      "key": "wince_arm32_stream_dll",
      "label": "Windows CE / Pocket PC ARM32 Stream Driver (.dll)",
      "family": "windows",
      "era": "1996-2013",
      "arch": "arm32",
      "format": "PE32",
      "framework": "network",
      "notes": "Authentic Windows CE PE32 (Subsystem=9) ARM32 Thumb-2 stream driver DLL"
    },
    {
      "key": "netware_nlm_i386_drv",
      "label": "Novell NetWare i386 Loadable Module (.NLM)",
      "family": "embedded",
      "era": "1989-2009",
      "arch": "x86_32",
      "format": "NETWARE_NLM",
      "framework": "network",
      "notes": "Authentic Novell NetWare i386 .NLM module driving NE2000"
    },
    {
      "key": "palmos_68k_prc_lib",
      "label": "Palm OS (1996) 68k Shared Library (.PRC)",
      "family": "embedded",
      "era": "1996-2007",
      "arch": "m68k",
      "format": "PALM_PRC",
      "framework": "network",
      "notes": "Authentic Palm OS 68000 .PRC library driving NE2000 MMIO"
    },
    {
      "key": "symbian_arm_e32_ldd",
      "label": "Symbian OS ARM32 E32Image Kernel LDD (.ldd)",
      "family": "embedded",
      "era": "1998-2013",
      "arch": "arm32",
      "format": "SYMBIAN_E32",
      "framework": "network",
      "notes": "Authentic Symbian OS EPOC E32Image ARM32 LDD kernel driver"
    },
    {
      "key": "cortex_m4_bare_elf",
      "label": "Bare-Metal ARM Cortex-M4 Firmware (ELF32)",
      "family": "embedded",
      "era": "2005-2026+",
      "arch": "arm32",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic bare-metal ARM Cortex-M4 Thumb-2 ELF32 firmware with .isr_vector table"
    },
    {
      "key": "hpux_parisc_som_drv",
      "label": "HP-UX PA-RISC 1.1 (1986) SOM Lab Instrument Driver (.som)",
      "family": "unix",
      "era": "1986-2008",
      "arch": "parisc",
      "format": "HPUX_SOM",
      "framework": "network",
      "notes": "Authentic HP-UX PA-RISC 1.1 SOM (0x0210/0x0107) DP8390/GPIB instrument driver"
    },
    {
      "key": "superh_sh4_ecu_elf",
      "label": "Hitachi/Renesas SuperH SH-4 (1998) ECU Driver (.elf)",
      "family": "embedded",
      "era": "1998-2020",
      "arch": "sh4",
      "format": "SH4_ELF",
      "framework": "network",
      "notes": "Authentic SuperH SH-4 ELF32 (EM_SH=42) automotive/industrial controller driver"
    },
    {
      "key": "os9_6809_lab_mod",
      "label": "Microware OS-9/6809 (1980) Lab Telemetry Module (.mod)",
      "family": "embedded",
      "era": "1980-1996",
      "arch": "m6809",
      "format": "OS9_6809_MOD",
      "framework": "network",
      "notes": "Authentic Microware OS-9/6809 module ($87CD header parity + CRC-24 0x800063)"
    },
    {
      "key": "mcs51_8051_gpib_rom",
      "label": "Intel 8051 / MCS-51 (1980) GPIB/Lab Firmware (.rom)",
      "family": "embedded",
      "era": "1980-2026+",
      "arch": "mcs51",
      "format": "MCS51_ROM",
      "framework": "network",
      "notes": "Authentic Intel 8051 / MCS-51 firmware ROM with LJMP reset vector and XDATA MMIO"
    },
    {
      "key": "tms320_ultrasound_coff",
      "label": "TI TMS320 Medical Ultrasound Doppler DSP (.out)",
      "family": "embedded",
      "era": "1983-2018",
      "arch": "tms320",
      "format": "TI_COFF_TMS320",
      "framework": "generic",
      "notes": "Authentic TI TMS320 COFF (0x0099/0x0092) Medical Ultrasound Doppler envelope MAC DSP driver"
    },
    {
      "key": "mil1750a_1553b_avionics",
      "label": "MIL-STD-1750A Defense Avionics MIL-STD-1553B (.1750a)",
      "family": "embedded",
      "era": "1980-2026+",
      "arch": "mil1750a",
      "format": "MIL1750A_BIN",
      "framework": "network",
      "notes": "Authentic MIL-STD-1750A 16-bit BE radiation-hardened avionics driver driving MIL-STD-1553B + DP8390"
    },
    {
      "key": "os9_68k_lab_mod",
      "label": "Microware OS-9/68000 (1984) SCADA/VME Module (.mod)",
      "family": "embedded",
      "era": "1983-2010",
      "arch": "m68k",
      "format": "OS9_68K_MOD",
      "framework": "network",
      "notes": "Authentic Microware OS-9/68000 module ($4AFC sync + 48 B parity + CRC-24)"
    },
    {
      "key": "rtems_sparc_leon_drv",
      "label": "RTEMS SPARC LEON V8 Spacecraft RTOS Driver (.elf)",
      "family": "embedded",
      "era": "1993-2026+",
      "arch": "sparc",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic RTEMS SPARC LEON V8 ELF32 MSB spacecraft telemetry driver"
    },
    {
      "key": "lynxos_178_arinc653_x64",
      "label": "LynxOS-178 ARINC 653 Avionics Partition x64 (.elf)",
      "family": "embedded",
      "era": "2005-2026+",
      "arch": "x86_64",
      "format": "ELF64",
      "framework": "network",
      "notes": "Authentic LynxOS-178 ARINC 653 x86-64 partitioned flight-control driver"
    },
    {
      "key": "dec_rt11_pdp11_nmr_sav",
      "label": "DEC RT-11 (1975) PDP-11 NMR/CAMAC Lab Image (.SAV)",
      "family": "unix",
      "era": "1973-1998",
      "arch": "pdp11",
      "format": "DEC_RT11_SAV",
      "framework": "network",
      "notes": "Authentic DEC RT-11 PDP-11 512 B Block-0 .SAV real-time laboratory instrument image"
    },
    {
      "key": "nonstop_guardian_mips_drv",
      "label": "Tandem/HPE NonStop Guardian TNS/R MIPS (.elf)",
      "family": "unix",
      "era": "1991-2012",
      "arch": "mips_be",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic Tandem/HPE NonStop Guardian TNS/R big-endian MIPS five-nines driver"
    },
    {
      "key": "ibm_zos_goff_s390x_drv",
      "label": "IBM z/OS Mainframe GOFF s390x Driver (.goff)",
      "family": "unix",
      "era": "1999-2026+",
      "arch": "s390x",
      "format": "IBM_ZOS_GOFF",
      "framework": "network",
      "notes": "Authentic IBM z/OS Generalized Object File Format (80-byte 0x03 PTV records) s390x driver"
    },
    {
      "key": "bcm_hcd_patchram_sample",
      "label": "Broadcom / Cypress Bluetooth PatchRAM (.hcd)",
      "family": "embedded",
      "era": "2008-2026+",
      "arch": "arm32",
      "format": "BCM_HCD",
      "framework": "network",
      "notes": "Authentic Broadcom/Cypress .hcd ARM Thumb-2 PatchRAM (0xFC2E/0xFC4C/0xFC4E) enforcing KNOB 16 B key & post-boot VSC lock"
    },
    {
      "key": "intel_bt_sfi_sample",
      "label": "Intel Wireless Bluetooth Controller Patch (.sfi)",
      "family": "embedded",
      "era": "2014-2026+",
      "arch": "arm32",
      "format": "INTEL_BT_SFI",
      "framework": "network",
      "notes": "Authentic Intel Wireless Bluetooth .sfi ARM Thumb-2 controller patch with SHA-256 header"
    },
    {
      "key": "nrf52_ble_ll_sample",
      "label": "Nordic nRF52 Cortex-M4 BLE Link-Layer (.fw)",
      "family": "embedded",
      "era": "2015-2026+",
      "arch": "arm32",
      "format": "NRF52_BLE_FW",
      "framework": "network",
      "notes": "Authentic Nordic nRF52 Cortex-M4 Thumb-2 BLE Link-Layer firmware with vector table & CRC-32"
    },
    {
      "key": "ios_armv7_legacy_app_sample",
      "label": "Legacy iOS 9.3 32-bit ARMv7 Mach-O App/Library (App Apocalypse)",
      "family": "macos",
      "era": "2008-2017",
      "arch": "arm32",
      "format": "IOS_ARMV7_MACHO",
      "framework": "generic",
      "notes": "Authentic 32-bit ARMv7 iOS Mach-O (0xFEEDFACE, CPU_TYPE_ARM=12, LC_VERSION_MIN_IPHONEOS) rescued to ARM64/WASM"
    },
    {
      "key": "brcmfmac_wifi_fw_sample",
      "label": "Broadcom brcmfmac Wi-Fi FullMAC ARM Firmware (.elf)",
      "family": "embedded",
      "era": "2012-2026+",
      "arch": "arm32",
      "format": "ELF32",
      "framework": "network",
      "notes": "Authentic Broadcom brcmfmac ARM Thumb-2 Wi-Fi FullMAC firmware sample for KRACK/Broadpwn/DMA hardening"
    },
    {
      "key": "esp32_xtensa_sample",
      "label": "Espressif ESP32 Xtensa LX6/LX7 Wi-Fi/BLE Firmware (.bin)",
      "family": "embedded",
      "era": "2016-2026+",
      "arch": "xtensa",
      "format": "ESP32_BIN",
      "framework": "network",
      "notes": "Authentic Espressif ESP32 Xtensa LX6/LX7 firmware image (0xE9 magic, IRAM/DRAM segments, XOR checksum)"
    },
    {
      "key": "avr_atmega_sample",
      "label": "Atmel AVR ATmega328P Industrial Controller Firmware (.avr)",
      "family": "embedded",
      "era": "1997-2026+",
      "arch": "avr",
      "format": "AVR_FW_BIN",
      "framework": "network",
      "notes": "Authentic Atmel AVR 8-bit Harvard MCU firmware (AVR_FW_BIN, CRC-32 verified)"
    },
    {
      "key": "pic18_mcu_sample",
      "label": "Microchip PIC18F4550 Lab Controller Firmware (.pic18)",
      "family": "embedded",
      "era": "2000-2026+",
      "arch": "pic18",
      "format": "PIC18_FW_BIN",
      "framework": "network",
      "notes": "Authentic Microchip PIC18 8-bit MCU firmware with FSR/INDF indirect bus and CRC-32 integrity"
    },
    {
      "key": "tricore_ecu_sample",
      "label": "Infineon TriCore AURIX Automotive ECU Firmware (.elf)",
      "family": "embedded",
      "era": "1999-2026+",
      "arch": "tricore",
      "format": "TRICORE_ELF",
      "framework": "network",
      "notes": "Authentic Infineon TriCore ELF32 (EM_TRICORE=44) automotive/powertrain ECU binary"
    },
    {
      "key": "msp430_infusion_pump_sample",
      "label": "TI MSP430 Ultra-Low-Power Medical Infusion Pump Firmware (.elf)",
      "family": "embedded",
      "era": "1992-2026+",
      "arch": "msp430",
      "format": "MSP430_ELF",
      "framework": "network",
      "notes": "Authentic TI MSP430 16-bit ELF32 (EM_MSP430=105) medical infusion pump telemetry firmware"
    },
    {
      "key": "plc_iec61131_safety_sample",
      "label": "IEC 61131-3 Industrial PLC Safety Interlock Program (.il)",
      "family": "embedded",
      "era": "1993-2026+",
      "arch": "plc_iec61131",
      "format": "PLC_IEC61131",
      "framework": "generic",
      "notes": "Authentic IEC 61131-3 Instruction List pressure/overtemp/E-STOP safety interlock lifted directly to W^X-clean C/WASM"
    }
  ],
  "androidVersions": [
    "1.0",
    "1.5",
    "1.6",
    "2.0",
    "2.2",
    "2.3",
    "3.0",
    "4.0",
    "4.4",
    "5.0",
    "6.0",
    "7.1",
    "8.0",
    "9",
    "10",
    "11",
    "12",
    "13",
    "14",
    "15",
    "16"
  ],
  "fwdTiers": [
    {
      "tier": "win95",
      "family": "9x",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "STO",
        "NIC",
        "USB",
        "LPT",
        "AUD",
        "DIS",
        "SER"
      ],
      "open": {
        "HID": "boot timed out, harness hang, NOT a cell verdict"
      },
      "note": "substrate required the patcher9x fast-CPU offline patch; CoA/ProductType install wall broken [0629f]"
    },
    {
      "tier": "win98",
      "family": "9x",
      "arch": "x86",
      "of8": 8,
      "crossed": [
        "STO",
        "NIC",
        "USB",
        "LPT",
        "AUD",
        "DIS",
        "SER",
        "HID"
      ],
      "open": {},
      "note": "THE ONLY 8/8 TIER IN THE PROGRAMME. Audio is present here and absent on every NT tier."
    },
    {
      "tier": "winme",
      "family": "9x",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "STO",
        "NIC",
        "USB",
        "LPT",
        "AUD",
        "DIS",
        "SER"
      ],
      "open": {
        "HID": "hidusb sub-crossing / INT-IN routing wall"
      },
      "note": ""
    },
    {
      "tier": "nt4",
      "family": "NT4",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "win2000",
      "family": "NT5.0",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "xp32",
      "family": "NT5.1",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "19+ driver-level cells"
    },
    {
      "tier": "srv2003x86",
      "family": "NT5.2",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "RECONCILIATION RESOLVED [0818]: 7/8, \u270512. The L216 section HEADER ('\u270510 across 6 of 8') is stale and is superseded 11-12 lines below by L227 ([0624d] parport \ud83d\udd0e\u2192\u2705 = \u270511/7) and L228 ([0625d-FLIP] i8042 \ud83d\udd0e\u2192\u2705, Nell-authorized = \u270512 across 7/8). The 0704 programme doc was CORRECT; this register was wrong."
    },
    {
      "tier": "vista32",
      "family": "NT6.0",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "srv2008x86",
      "family": "NT6.0",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "win7",
      "family": "NT6.1",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "win8",
      "family": "NT6.2",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": ""
    },
    {
      "tier": "win81",
      "family": "NT6.3",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "usbstor NT6.3 is separately Nell-gated"
    },
    {
      "tier": "win10x86",
      "family": "NT10",
      "arch": "x86",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "TIER-UNLOCK OF RECORD: an UNSIGNED Start=1 shim loads on a default Win10-32. x86 Windows has never enforced KMCS. This is why the entire 32-bit column is reachable and why x64 past NT5.2 is not."
    },
    {
      "tier": "xp64",
      "family": "NT5.2",
      "arch": "x64",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "pre-mandatory-KMCS x64. One of only TWO non-gated x64 tiers."
    },
    {
      "tier": "srv2003x64",
      "family": "NT5.2",
      "arch": "x64",
      "of8": 7,
      "crossed": [
        "SER",
        "LPT",
        "STO",
        "HID",
        "DIS",
        "NIC",
        "USB"
      ],
      "open": {
        "AUD": "programme-wide NT audio hole"
      },
      "note": "pre-mandatory-KMCS x64. The other non-gated x64 tier."
    }
  ],
  "bwdCells": [
    {
      "cls": "STO",
      "driver": "ATAPI.SYS",
      "srcEra": "NT3.51",
      "status": "crossed",
      "targets": [
        "nt4",
        "win2000",
        "xp32",
        "srv2003x86",
        "vista32",
        "srv2008x86",
        "win7",
        "win8",
        "win81",
        "win10x86"
      ],
      "effect": "own ATAPI-PACKET PIO rep insw 0x1F0 read of a host-seeded CD sentinel",
      "ceiling": ""
    },
    {
      "cls": "NIC",
      "driver": "ne2000 + e100b",
      "srcEra": "NT3.51 / NT4",
      "status": "crossed",
      "targets": [
        "nt4",
        "win2000",
        "xp32",
        "srv2003x86",
        "vista32",
        "srv2008x86",
        "win7",
        "win8",
        "win81",
        "win10x86"
      ],
      "effect": "own MiniportSend TX of an own-MAC ARP sentinel",
      "ceiling": "TX-DIRECTION ONLY. RX is not proven."
    },
    {
      "cls": "AUD",
      "driver": "es1370mp.sys",
      "srcEra": "Win2K SP4",
      "status": "crossed",
      "targets": [
        "win7",
        "xp32",
        "srv2003x86",
        "vista32",
        "srv2008x86",
        "win8",
        "win81",
        "win10x86"
      ],
      "effect": "foreign SetState armed QEMU DAC1; device-computed SCOUNT moved",
      "ceiling": "LOWER register-DAC edge only. The audio KS UPPER edge (DAC2_EN) is Nell-gated."
    },
    {
      "cls": "USB",
      "driver": "usbstor.sys",
      "srcEra": "Win2K / NT5.0",
      "status": "crossed",
      "targets": [
        "win7"
      ],
      "effect": "foreign USBSTOR built and submitted a SCSI READ(10) CBW for LBA 0x10; QEMU mass-storage consumed it and exact data returned",
      "ceiling": "the shim supplies the EHCI/qTD transport scaffold; credit is the class driver's own CBW/CSW handling"
    },
    {
      "cls": "DIS",
      "driver": "VGA.SYS",
      "srcEra": "NT3.51",
      "status": "crossed",
      "targets": [
        "win7",
        "vista32",
        "srv2008x86",
        "srv2003x86",
        "win8",
        "win81",
        "win10x86"
      ],
      "effect": "one OUT 0x3C8=0xF0 followed by exactly 48 ordered palette writes, QEMU exact trace",
      "ceiling": "QEMU stdvga only. Does NOT clear the separate S3 wall and does not license inbox-VGA claims."
    },
    {
      "cls": "LPT",
      "driver": "parport.sys + parallel.sys",
      "srcEra": "NT4",
      "status": "crossed",
      "targets": [
        "win7"
      ],
      "effect": "two-driver stack, ParallelPort0 namespace resolved, caller WRITE byte 0xA5 reached authentic QEMU LPT I/O",
      "ceiling": "ASYNCHRONOUS READ COMPLETION AND CALLER-BUFFER UPDATE ARE NOT PROVEN. The READ dispatch returns 0x103 PENDING with caller destination still zero at dispatch return. Do not state 'LPT crosses' without this."
    },
    {
      "cls": "HID",
      "driver": "i8042prt.sys",
      "srcEra": "NT4",
      "status": "crossed",
      "targets": [
        "win7"
      ],
      "effect": "running-HMP seeded key reached the foreign IRQ1 ISR; exact make code consumed",
      "ceiling": "keyboard only; no mouse, no USB"
    },
    {
      "cls": "SER",
      "driver": "serial.sys",
      "srcEra": "NT4",
      "status": "gated",
      "targets": [],
      "effect": "",
      "ceiling": ""
    }
  ],
  "revCells": [
    {
      "cls": "NIC",
      "driver": "am1500t.PDR",
      "chipset": "AMD LANCE ISA",
      "effect": "TX frame on the wire, confirmed by pcap",
      "note": "the operational trigger was SYNTHESIZED by the shim; am1500t reaches it through LOW ordinals (~3), a simple single-service-trigger class",
      "status": "crossed"
    },
    {
      "cls": "BUS",
      "driver": "PCI.VXD",
      "chipset": "",
      "effect": "PCI config dword read via the VxD's own C2 service",
      "note": "config-WRITE is byte-identical, so it opens no new function class",
      "status": "crossed"
    }
  ],
  "formatFamilies": [
    "PE32/PE32+",
    "LE",
    "OS2_LX",
    "NE",
    "DOS_SYS",
    "IBM5150_ROM",
    "APPLE2_6502",
    "MAC_DRVR",
    "PEF",
    "MACHO",
    "ELF32/ELF64",
    "AOUT_I386",
    "ECOFF",
    "GEMDOS_PRG",
    "PDP11_AOUT",
    "CPM_Z80",
    "AMIGA_HUNK",
    "AIX_XCOFF",
    "PLAN9_AOUT",
    "VAX_AOUT",
    "VMS_VAX_EXE",
    "OPENVMS_ALPHA_EXE",
    "GB_ROM",
    "BBC_ROM",
    "C64_CART",
    "RISCOS_RMF",
    "ZX_Z80",
    "MSX_ROM",
    "NEXTSTEP_MACHO_68K",
    "NETWARE_NLM",
    "PALM_PRC",
    "SYMBIAN_E32",
    "HPUX_SOM",
    "SH4_ELF",
    "OS9_6809_MOD",
    "MCS51_ROM",
    "TI_COFF_TMS320",
    "MIL1750A_BIN",
    "OS9_68K_MOD",
    "DEC_RT11_SAV",
    "DEC_RSX11_TSK",
    "SUNOS4_AOUT",
    "IBM_ZOS_GOFF",
    "BCM_HCD",
    "INTEL_BT_SFI",
    "NRF52_BLE_FW",
    "IOS_ARMV7_MACHO",
    "ESP32_BIN",
    "AVR_FW_BIN",
    "PIC18_FW_BIN",
    "TRICORE_ELF",
    "MSP430_ELF",
    "PLC_IEC61131",
    "OPENBMC_FIT",
    "INTEL_HEX",
    "MOTOROLA_SREC"
  ],
  "proxyProtocols": [
    "bt_hci",
    "dicom_hl7_medical",
    "scada_modbus",
    "usb_hid",
    "printer_ps_pcl"
  ]
};
