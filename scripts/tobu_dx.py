"""Rebuild Tangram's Deluxe cartridge from the pinned local release."""

from hashlib import sha256
from pathlib import Path

from janus_aot.console_and_directx_wasm_rescue import build_tobu_gameboy_sm83_wasm

rom = Path("artifacts/freeware-20261216/inputs/tobudx.gb")
if (
    sha256(rom.read_bytes()).hexdigest()
    != "0a0e8018dbbc8d7f8cd99f05e7cdc7b4cc9e358ecfe9377ebfb2291a84c6e310"
):
    raise ValueError("Recheck bank switches, callbacks and HRAM code for this revision")
# _main loads bank 10 before _sgb_check2. _sgb_init and _initRAM use the
# same window after conditional control flow. Runtime dispatch still uses MBC1.
result = build_tobu_gameboy_sm83_wasm(
    rom,
    Path("docs/assets/wasm/sm83_tobudx.wasm"),
    gbdk_dma=0x3BE8,
    fixed_call_banks={0x021B: 10, 0x0221: 10},
    # _vbl_update, _updateMusic and GBDK interrupt routines.
    extra_roots=[(0, pc) for pc in (0x200, 0xB72, 0x3BA9, 0x3BBA, 0x3BF2)],
)
print(result)
