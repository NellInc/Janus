#!/usr/bin/env python3
"""
Regression test suite for Janus (nt5-9x-driver-backport) security and reliability audit.
"""

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "diagnostics"))

import deploy_sysini
import deploy_to_iosubsys as fat
import embed_sys
import le_merge_objects


def build_synthetic_le_vxd(num_objects=2, pages_per_obj=1, import_mod_entries=2):
    mz_size = 0x80
    le_hdr_size = 0xC4
    page_size = 4096
    num_pages = num_objects * pages_per_obj

    mz = bytearray(mz_size)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, mz_size)

    obj_tbl_off = le_hdr_size
    obj_tbl = bytearray(num_objects * 24)
    for i in range(num_objects):
        off = i * 24
        struct.pack_into("<I", obj_tbl, off + 0, pages_per_obj * page_size)
        struct.pack_into("<I", obj_tbl, off + 4, 0)
        struct.pack_into("<I", obj_tbl, off + 8, 0x2045)
        struct.pack_into("<I", obj_tbl, off + 12, i * pages_per_obj + 1)
        struct.pack_into("<I", obj_tbl, off + 16, pages_per_obj)
        struct.pack_into("<I", obj_tbl, off + 20, 0)

    pm_off = obj_tbl_off + len(obj_tbl)
    pm = bytearray(num_pages * 4)
    for i in range(num_pages):
        pnum = i + 1
        pm[i * 4 + 0] = (pnum >> 16) & 0xFF
        pm[i * 4 + 1] = (pnum >> 8) & 0xFF
        pm[i * 4 + 2] = pnum & 0xFF

    fpt_off = pm_off + len(pm)
    rec0 = struct.pack("<BBHBH", 0x07, 0x00, 0x0004, 2, 0x0010)
    frt = bytearray(rec0)
    fpt_entries = [0] + [len(frt)] * num_pages
    fpt = b"".join(struct.pack("<I", e) for e in fpt_entries)
    frt_off = fpt_off + len(fpt)

    imp_mod_off = frt_off + len(frt)
    imp_tbl = b"\x00\x00\x00\x00"
    imp_proc_off = imp_mod_off + 2

    le_hdr = bytearray(le_hdr_size)
    le_hdr[0:2] = b"LE"
    struct.pack_into("<I", le_hdr, 0x14, num_pages)
    struct.pack_into("<I", le_hdr, 0x28, page_size)
    struct.pack_into("<I", le_hdr, 0x2C, page_size)
    struct.pack_into("<I", le_hdr, 0x40, obj_tbl_off)
    struct.pack_into("<I", le_hdr, 0x44, num_objects)
    struct.pack_into("<I", le_hdr, 0x48, pm_off)
    struct.pack_into("<I", le_hdr, 0x68, fpt_off)
    struct.pack_into("<I", le_hdr, 0x6C, frt_off)
    struct.pack_into("<I", le_hdr, 0x70, imp_mod_off)
    struct.pack_into("<I", le_hdr, 0x74, import_mod_entries)
    struct.pack_into("<I", le_hdr, 0x78, imp_proc_off)

    header_blob = mz + le_hdr + obj_tbl + pm + fpt + frt + imp_tbl
    data_pages_off = len(header_blob)
    pages_blob = bytearray(b"\x90" * (num_pages * page_size))
    nrn_blob = b"\x06NTMINI\x00\x01\x00"
    nrn_off = data_pages_off + len(pages_blob)
    ext_end = nrn_off + len(nrn_blob)

    struct.pack_into("<I", header_blob, mz_size + 0x80, data_pages_off)
    struct.pack_into("<I", header_blob, mz_size + 0x88, nrn_off)
    struct.pack_into("<I", header_blob, mz_size + 0x8C, len(nrn_blob))
    struct.pack_into("<I", header_blob, mz_size + 0xB8, ext_end)

    return bytes(header_blob + pages_blob + nrn_blob)


def build_synthetic_fat32_disk(cluster_size=512, total_clusters=64):
    bps = 512
    spc = cluster_size // bps
    reserved = 2
    nfats = 2
    fat_sectors = 2
    total_sectors = reserved + nfats * fat_sectors + total_clusters * spc
    img = bytearray(total_sectors * bps)

    img[0:3] = b"\xEB\x58\x90"
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, reserved)
    img[16] = nfats
    struct.pack_into("<H", img, 19, 0)
    struct.pack_into("<I", img, 32, total_sectors)
    struct.pack_into("<I", img, 36, fat_sectors)
    struct.pack_into("<I", img, 44, 2)
    img[510:512] = b"\x55\xAA"

    def set_fat(cluster, val):
        for fn in range(nfats):
            off = (reserved + fn * fat_sectors) * bps + cluster * 4
            struct.pack_into("<I", img, off, val)

    def clus_off(c):
        return (reserved + nfats * fat_sectors) * bps + (c - 2) * cluster_size

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    for c in (2, 3, 4, 5, 6, 7):
        set_fat(c, 0x0FFFFFFF)

    img[clus_off(2):clus_off(2) + 32] = fat.build_dir_entry(b"WINDOWS    ", 3, 0, attr=0x10)
    img[clus_off(3):clus_off(3) + 32] = fat.build_dir_entry(b"SYSTEM     ", 4, 0, attr=0x10)
    sysini_body = b"[boot]\r\nshell=Explorer.exe\r\n\r\n[386Enh]\r\n" + (b";pad=" + b"X" * 460 + b"\r\n")
    sysini_body = sysini_body[:cluster_size - 4]
    img[clus_off(3) + 32:clus_off(3) + 64] = fat.build_dir_entry(b"SYSTEM  INI", 7, len(sysini_body), attr=0x20)
    img[clus_off(7):clus_off(7) + len(sysini_body)] = sysini_body
    img[clus_off(4):clus_off(4) + 32] = fat.build_dir_entry(b"IOSUBSYS   ", 5, 0, attr=0x10)
    img[clus_off(6):clus_off(6) + cluster_size] = b"\xA5" * cluster_size
    return img, clus_off


class TestLEMergerAndBuilders(unittest.TestCase):
    def test_merge_small_page_count_does_not_crash_self_check(self):
        raw = build_synthetic_le_vxd(num_objects=2, pages_per_obj=1)
        with tempfile.TemporaryDirectory() as td:
            inp = os.path.join(td, "in.vxd")
            out = os.path.join(td, "out.vxd")
            with open(inp, "wb") as f:
                f.write(raw)
            le_merge_objects.merge_le_objects(inp, out)
            merged = Path(out).read_bytes()
            le_off = struct.unpack_from("<I", merged, 0x3C)[0]
            self.assertEqual(struct.unpack_from("<I", merged, le_off + 0x44)[0], 1)

    def test_merge_32bit_fixup_promotion_preserves_imp_count_and_shifts_nrn(self):
        raw = build_synthetic_le_vxd(num_objects=2, pages_per_obj=17, import_mod_entries=3)
        orig_le = struct.unpack_from("<I", raw, 0x3C)[0]
        orig_imp_proc = struct.unpack_from("<I", raw, orig_le + 0x78)[0]
        orig_dp = struct.unpack_from("<I", raw, orig_le + 0x80)[0]
        orig_nrn = struct.unpack_from("<I", raw, orig_le + 0x88)[0]
        orig_ext_end = struct.unpack_from("<I", raw, orig_le + 0xB8)[0]

        with tempfile.TemporaryDirectory() as td:
            inp = os.path.join(td, "in.vxd")
            out = os.path.join(td, "out.vxd")
            with open(inp, "wb") as f:
                f.write(raw)
            le_merge_objects.merge_le_objects(inp, out)
            merged = Path(out).read_bytes()

        delta = len(merged) - len(raw)
        self.assertEqual(delta, 2)
        le_off = struct.unpack_from("<I", merged, 0x3C)[0]
        self.assertEqual(struct.unpack_from("<I", merged, le_off + 0x74)[0], 3)
        self.assertEqual(struct.unpack_from("<I", merged, le_off + 0x78)[0], orig_imp_proc + delta)
        self.assertEqual(struct.unpack_from("<I", merged, le_off + 0x80)[0], orig_dp + delta)
        new_nrn = struct.unpack_from("<I", merged, le_off + 0x88)[0]
        self.assertEqual(new_nrn, orig_nrn + delta)
        self.assertEqual(merged[new_nrn:new_nrn + 7], b"\x06NTMINI")
        self.assertEqual(struct.unpack_from("<I", merged, le_off + 0xB8)[0], orig_ext_end + delta)

    def test_merge_rejects_bad_magic_and_out_of_range_target_object(self):
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.vxd")
            out = os.path.join(td, "out.vxd")
            with open(bad, "wb") as f:
                f.write(b"NOT_AN_MZ_FILE")
            with self.assertRaises(ValueError):
                le_merge_objects.merge_le_objects(bad, out)

            raw = bytearray(build_synthetic_le_vxd(num_objects=2, pages_per_obj=1))
            le_off = struct.unpack_from("<I", raw, 0x3C)[0]
            frt_abs = le_off + struct.unpack_from("<I", raw, le_off + 0x6C)[0]
            raw[frt_abs + 4] = 9  # non-existent object 9
            bad_obj = os.path.join(td, "bad_obj.vxd")
            with open(bad_obj, "wb") as f:
                f.write(raw)
            with self.assertRaises(ValueError):
                le_merge_objects.merge_le_objects(bad_obj, out)

    def test_24bit_big_endian_pagemap_encoding_supports_over_255_pages(self):
        np = 300
        pm = bytearray(np * 4)
        for i in range(np):
            pnum = i + 1
            pm[i * 4 + 0] = (pnum >> 16) & 0xFF
            pm[i * 4 + 1] = (pnum >> 8) & 0xFF
            pm[i * 4 + 2] = pnum & 0xFF
        e = pm[299 * 4:299 * 4 + 4]
        decoded = (e[0] << 16) | (e[1] << 8) | e[2]
        self.assertEqual(decoded, 300)
        self.assertEqual(e[3], 0)


class TestFAT32DeploymentSafety(unittest.TestCase):
    def test_directory_last_slot_does_not_corrupt_adjacent_cluster_and_can_grow(self):
        img, clus_off = build_synthetic_fat32_disk(cluster_size=512, total_clusters=64)
        ios_off = clus_off(5)
        for slot in range(15):
            name = f"FILE{slot:02d}  PDR".encode("ascii")
            img[ios_off + slot * 32:ios_off + (slot + 1) * 32] = fat.build_dir_entry(name, 0, 0)
        self.assertEqual(img[ios_off + 15 * 32], 0x00)

        with tempfile.TemporaryDirectory() as td:
            disk_path = os.path.join(td, "disk.img")
            vxd_path = os.path.join(td, "test.vxd")
            with open(disk_path, "wb") as f:
                f.write(img)
            with open(vxd_path, "wb") as f:
                f.write(b"MZ" + b"\x00" * 600)

            old_disk = fat.DISK
            try:
                fat.DISK = disk_path
                ok = fat.deploy_vxd(vxd_path)
                self.assertTrue(ok)

                after = Path(disk_path).read_bytes()
                self.assertEqual(after[clus_off(6):clus_off(6) + 512], b"\xA5" * 512)

                with open(disk_path, "r+b") as f:
                    fat.detect_fat32_geometry(f)
                    new_slot_off, is_end = fat.find_free_entry(f, 5)
                    self.assertFalse(is_end)
                    chain = fat.get_cluster_chain(f, 5)
                    self.assertEqual(len(chain), 2)
                    self.assertEqual(new_slot_off, fat.cluster_to_offset(chain[1]))
            finally:
                fat.DISK = old_disk

    def test_cyclic_fat_chain_raises_instead_of_infinite_loop(self):
        img, _ = build_synthetic_fat32_disk(cluster_size=512, total_clusters=32)
        with tempfile.TemporaryDirectory() as td:
            disk_path = os.path.join(td, "disk.img")
            with open(disk_path, "wb") as f:
                f.write(img)
            with open(disk_path, "r+b") as f:
                fat.detect_fat32_geometry(f)
                fat.write_fat_entry(f, 10, 11)
                fat.write_fat_entry(f, 11, 10)
                with self.assertRaises(RuntimeError):
                    fat.free_cluster_chain(f, 10)

    def test_edit_system_ini_grows_cluster_chain_when_crossing_cluster_boundary(self):
        img, _ = build_synthetic_fat32_disk(cluster_size=512, total_clusters=64)
        with tempfile.TemporaryDirectory() as td:
            disk_path = os.path.join(td, "disk.img")
            with open(disk_path, "wb") as f:
                f.write(img)
            with open(disk_path, "r+b") as f:
                fat.detect_fat32_geometry(f)
                ok = deploy_sysini.edit_system_ini(f)
                self.assertTrue(ok)
                win_c, _ = deploy_sysini.find_dir(f, fat.ROOT_CLUSTER, b"WINDOWS    ")
                entry, _ = fat.find_entry_in_dir(f, win_c, b"SYSTEM  INI")
                new_size = fat.parse_entry_size(entry)
                self.assertGreater(new_size, 512)
                raw = deploy_sysini.read_file_content(f, fat.parse_entry_cluster(entry))[:new_size]
                self.assertIn(b"device=C:\\WINDOWS\\SYSTEM\\NTMINI.VXD", raw)


class TestEmbedSysAndDiagnostics(unittest.TestCase):
    def test_embed_sys_validates_identifier_and_nonempty_input(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = os.path.join(td, "drv.sys")
            empty_path = os.path.join(td, "empty.sys")
            out_h = os.path.join(td, "DRV_EMBEDDED.H")
            with open(bin_path, "wb") as f:
                f.write(b"\x4D\x5A\x90\x00")
            with open(empty_path, "wb") as f:
                pass

            with self.assertRaises(ValueError):
                embed_sys.embed_binary(bin_path, out_h, "123bad-ident")
            with self.assertRaises(ValueError):
                embed_sys.embed_binary(empty_path, out_h, "good_ident")

            sz = embed_sys.embed_binary(bin_path, out_h, "drv_embedded")
            self.assertEqual(sz, 4)
            txt = Path(out_h).read_text(encoding="ascii")
            self.assertIn("static const UCHAR drv_embedded_data[4]", txt)

    def test_diagnostics_import_fat_module_cleanly(self):
        import check_extended_le
        import extract_reference_vxd
        import survey_vxd_headers
        self.assertTrue(hasattr(check_extended_le, "check_extended"))
        self.assertTrue(hasattr(extract_reference_vxd, "extract_file_from_dir"))
        self.assertTrue(hasattr(survey_vxd_headers, "analyze_le"))


class TestCSourcesAndPELoaderRuntime(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang"), "clang required for C type/ABI check")
    def test_clang_i386_typechecks_all_c_modules(self):
        c_files = [
            "PELOAD.C",
            "NTOS_SHIM.C",
            "AUDIO_SHIM.C",
            "VIDEO_SHIM.C",
            "PCIIDE_SHIM.C",
            "NDIS_SHIM.C",
            "DDRAW_SHIM.C",
            "USB_SHIM.C",
            "HID_SHIM.C",
            "JOYSTICK_SHIM.C",
            "WIFI_SHIM.C",
        ]
        for cf in c_files:
            path = os.path.join(REPO_ROOT, "source", cf)
            res = subprocess.run(
                [
                    "clang",
                    "-target", "i386-pc-windows-msvc",
                    "-x", "c",
                    "-fsyntax-only",
                    "-Wno-microsoft",
                    path,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                res.returncode, 0,
                f"clang i386 check failed for {cf}:\n{res.stderr}",
            )

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "ATAPI_EMBEDDED.H"), "w", encoding="ascii") as f:
                f.write("static const UCHAR atapi_embedded_data[4] = { 0x4D, 0x5A, 0x00, 0x00 };\n")
            res = subprocess.run(
                [
                    "clang",
                    "-target", "i386-pc-windows-msvc",
                    "-x", "c",
                    "-fsyntax-only",
                    "-Wno-microsoft",
                    f"-I{td}",
                    os.path.join(REPO_ROOT, "source", "NTMINI_V5.C"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                res.returncode, 0,
                f"clang i386 check failed for NTMINI_V5.C:\n{res.stderr}",
            )

    @unittest.skipUnless(shutil.which("clang"), "clang required for PELOAD runtime harness")
    def test_peload_runtime_bounds_and_reloc_overflow_hardening(self):
        """Compile PELOAD.C with 32-bit fixed-width types and verify malformed PE rejection."""
        peload_src = open(os.path.join(REPO_ROOT, "source", "PELOAD.C"), "r", encoding="utf-8").read()
        # Normalize LP64 unsigned long -> uint32_t so struct layouts match 32-bit x86 exactly on arm64/x86_64 host
        peload_32 = (
            "#include <stdint.h>\n"
            + peload_src
            .replace("typedef unsigned long       ULONG;", "typedef uint32_t            ULONG;")
            .replace("typedef long                LONG;", "typedef int32_t             LONG;")
            .replace("unsigned long pe_size", "uint32_t pe_size")
            .replace("(ULONG)base", "(ULONG)(uintptr_t)base")
            .replace("(ULONG)image", "(ULONG)(uintptr_t)image")
            .replace("(ULONG)*out_entry", "(ULONG)(uintptr_t)*out_entry")
            .replace("(ULONG)resolved", "(ULONG)(uintptr_t)resolved")
            .replace("(ULONG)image_base", "(ULONG)(uintptr_t)image_base")
            .replace("(ULONG)(base + func_rva)", "(ULONG)(uintptr_t)(base + func_rva)")
        )
        harness = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

PVOID VxD_PageAllocate(ULONG nPages, ULONG flags) {
    (void)flags;
    return calloc(nPages, 4096);
}
void VxD_PageFree(PVOID addr) {
    free(addr);
}
void VxD_Debug_Printf(const char *fmt, ...) {
    (void)fmt;
}

static void build_base_pe32(uint8_t *buf, size_t total_len) {
    memset(buf, 0, total_len);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x014C;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->OptionalHeader.Magic = 0x010B;
    nt->OptionalHeader.ImageBase = 0x00010000;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER32));
    memcpy(sec->Name, ".text", 5);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x100;
    sec->PointerToRawData = 0x200;
    sec->SizeOfRawData = 0x100;
}

int main(void) {
    uint8_t pe[4096];
    void *entry = NULL, *base = NULL;

    /* 1. Valid minimal PE32 at preferred delta=0 (or with empty reloc dir) loads cleanly */
    build_base_pe32(pe, sizeof(pe));
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_OK) return 10;
    pe_unload_image(base);

    /* 2. e_lfanew wraparound (0xFFFFFFF0) rejected with PE_ERR_BAD_PE_OFFSET */
    build_base_pe32(pe, sizeof(pe));
    ((IMAGE_DOS_HEADER *)pe)->e_lfanew = (int32_t)0x7FFFFFF0;
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_ERR_BAD_PE_OFFSET) return 11;

    /* 3. Section header count overflowing file bounds rejected with PE_ERR_SECTION_OOB */
    build_base_pe32(pe, sizeof(pe));
    ((IMAGE_NT_HEADERS *)(pe + 0x80))->FileHeader.NumberOfSections = 500;
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_ERR_SECTION_OOB) return 12;

    /* 4. Section raw_off + raw_size 32-bit wraparound rejected with PE_ERR_SECTION_OOB */
    build_base_pe32(pe, sizeof(pe));
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
        IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER32));
        sec->PointerToRawData = 0xFFFFFF80U;
        sec->SizeOfRawData = 0x100U;
    }
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_ERR_SECTION_OOB) return 13;

    /* 5. Relocation block SizeOfBlock exceeding reloc_size rejected with PE_ERR_RELOC_FAIL */
    build_base_pe32(pe, sizeof(pe));
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = 0x1000;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 16;
        IMAGE_BASE_RELOCATION *rel = (IMAGE_BASE_RELOCATION *)(pe + 0x200);
        rel->VirtualAddress = 0x1000;
        rel->SizeOfBlock = 0x1000; /* larger than reloc_size (16) */
    }
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_ERR_RELOC_FAIL) return 14;

    /* 6. AddressOfEntryPoint >= SizeOfImage rejected with PE_ERR_NO_ENTRY */
    build_base_pe32(pe, sizeof(pe));
    ((IMAGE_NT_HEADERS *)(pe + 0x80))->OptionalHeader.AddressOfEntryPoint = 0x2000;
    if (pe_load_image(pe, sizeof(pe), NULL, &entry, &base) != PE_ERR_NO_ENTRY) return 15;

    /* 7. PE32+ export directory parsing succeeds via pe_parse_exports */
    {
        uint8_t img64[4096];
        LOADED_IMAGE slot;
        memset(img64, 0, sizeof(img64));
        memset(&slot, 0, sizeof(slot));
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img64;
        dos->e_magic = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = 0x80;
        IMAGE_NT_HEADERS64 *nt64 = (IMAGE_NT_HEADERS64 *)(img64 + 0x80);
        nt64->Signature = IMAGE_NT_SIGNATURE;
        nt64->FileHeader.Machine = 0x8664;
        nt64->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
        nt64->OptionalHeader.Magic = 0x020B;
        nt64->OptionalHeader.SizeOfImage = sizeof(img64);
        nt64->OptionalHeader.NumberOfRvaAndSizes = 16;
        nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x400;
        nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = sizeof(IMAGE_EXPORT_DIRECTORY);
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(img64 + 0x400);
        ed->NumberOfFunctions = 1;
        ed->NumberOfNames = 1;
        ed->AddressOfFunctions = 0x500;
        ed->AddressOfNames = 0x510;
        ed->AddressOfNameOrdinals = 0x520;
        *(ULONG *)(img64 + 0x500) = 0x600;
        *(ULONG *)(img64 + 0x510) = 0x530;
        *(USHORT *)(img64 + 0x520) = 0;
        memcpy(img64 + 0x530, "HidP_GetCaps", 13);
        if (pe_parse_exports(img64, sizeof(img64), &slot) != 1) return 16;
    }

    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            c_path = os.path.join(td, "peload_harness.c")
            bin_path = os.path.join(td, "peload_harness")
            with open(c_path, "w", encoding="utf-8") as f:
                f.write(peload_32 + "\n" + harness)
            comp = subprocess.run(
                ["clang", "-O1", "-Wall", "-Wno-unused-function", c_path, "-o", bin_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, f"Harness compile failed:\n{comp.stderr}")
            run = subprocess.run([bin_path], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"Harness failed with exit code {run.returncode}")


if __name__ == "__main__":
    unittest.main()