#!/usr/bin/env python3
"""Convert a .sys/.vxd/.mpd binary file to a C header with embedded byte array.

Usage: python3 embed_sys.py <input.sys> <output.h> <varname>
Example: python3 embed_sys.py sym_hi.sys SYM_HI_EMBEDDED.H sym_hi_embedded
"""
import os
import re
import sys

_VALID_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def embed_binary(infile: str, outfile: str, varname: str) -> int:
    if not _VALID_IDENT.match(varname):
        raise ValueError(f"Invalid C identifier for varname: {varname!r}")

    with open(infile, "rb") as f:
        data = f.read()

    if len(data) == 0:
        raise ValueError(f"Input binary is empty: {infile}")

    safe_label = os.path.basename(infile).replace("*/", "*_/")
    with open(outfile, "w", encoding="ascii") as f:
        f.write(f"/* {safe_label} - embedded binary */\n")
        f.write(f"/* Size: {len(data)} bytes */\n")
        f.write(f"static const UCHAR {varname}_data[{len(data)}] = {{\n")
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hex_vals = ", ".join(f"0x{b:02X}" for b in chunk)
            f.write(f"    {hex_vals},\n")
        f.write("};\n")

    return len(data)


def main() -> None:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <input.sys> <output.h> <varname>")
        sys.exit(1)

    infile, outfile, varname = sys.argv[1], sys.argv[2], sys.argv[3]
    size = embed_binary(infile, outfile, varname)
    print(f"Wrote {outfile}: {size} bytes as {varname}_data")


if __name__ == "__main__":
    main()
