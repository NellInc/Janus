"""Build the public browser archive from the same sources tested in this tree."""
import argparse
import hashlib
import io
from pathlib import Path
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs/assets"
ARCHIVE = ASSETS / "janus_browser_lifter.zip"
MANIFEST = ARCHIVE.with_suffix(".sha256")
# Deliberate allowlist: no host-only helpers, tests, credentials or other data.
MODULES = """__init__ _browser_capstone_shim browser_lifter capsule decompiler formats formats_jieli
lift_6502 lift_alpha lift_arm32 lift_arm64 lift_dsp_and_avionics_isas lift_ia64
lift_infra_medical_isas lift_m68k lift_mips lift_mips_be lift_obscure_isas
lift_pdp11 lift_pi32v2 lift_pi32v2_ext lift_ppc lift_ppc_be lift_riscv64
lift_s390x lift_sparc lift_vax lift_wireless_mcu_isas lift_x64 lift_x86
lift_x86_16 lift_z80 llvm_ir_emit opt_passes runtime_h security_audit sourcemap
universal_hardening_and_raw_flash wasm_direct_emit""".split()


def package(root):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for module in sorted(MODULES):
            name = f"janus_aot/{module}.py"
            path = root / name
            if path.is_symlink() or path.resolve().parent != root / "janus_aot":
                raise ValueError(f"Unsafe module path: {name}")
            source = path.read_bytes()
            compile(source, name, "exec")
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, source, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return data.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check every module and the download hash")
    args = parser.parse_args()
    expected = package(ROOT)
    if args.check:
        current = ARCHIVE.read_bytes()
        with zipfile.ZipFile(io.BytesIO(current)) as got, zipfile.ZipFile(io.BytesIO(expected)) as want:
            if got.namelist() != want.namelist() or any(got.read(n) != want.read(n) for n in want.namelist()):
                raise SystemExit("Browser archive drift: run python3 tools/build_browser_lifter.py")
        if MANIFEST.read_text().strip() != hashlib.sha256(current).hexdigest():
            raise SystemExit("Browser archive checksum mismatch")
    else:
        with tempfile.TemporaryDirectory(dir=ASSETS) as td:
            for file, data in ((ARCHIVE, expected), (MANIFEST, (hashlib.sha256(expected).hexdigest() + "\n").encode())):
                staged = Path(td) / file.name
                staged.write_bytes(data)
                staged.replace(file)
    print(f"{len(MODULES)} browser modules: {MANIFEST.read_text().strip()}")


if __name__ == "__main__":
    main()
