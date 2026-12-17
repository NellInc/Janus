"""Translate RCD's release ROM. No testing edition, recompilation or ROM patch."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

from janus_aot.formats import LoadedDriver, SectionInfo
from janus_aot.lift_z80 import lift_z80_driver
from janus_aot.pass73_micros_and_polish import _adapt_lifted_z80_for_wasm
from janus_aot.pass78_retro_upstream_upgrades import FIXTURES_P78, _write_p78_extra_shims
from janus_aot.pass81_console_games import _compile_wasm_multi, _WASM_PRELUDE_C

from janus_aot.pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from janus_aot.pass78_retro_upstream_upgrades import _HW_UI_C, _P74_UI_HELPERS_C

OUT = Path("docs/assets/balloon")
PSG = FIXTURES_P78 / "emu76489"
PIN = "25ff474107fdfb879b11a65c696a4e29c31b1a8f4ca9939ef52ac1e54429ae13"


def build(path, tmp, board=Path("janus_aot/balloon_board.h")):
    rom = path.read_bytes()
    if len(rom) != 262144 or sha256(rom).hexdigest() != PIN:
        raise ValueError("Expected Balloon Master v0.2.2-beta release cartridge")
    # Only the two fixed banks contain executable code. The callbacks
    # registered by main at $4983 and $4989 are reached through JP (HL).
    drv = LoadedDriver(name="balloon.sms", source_path="balloon-master-beta.sms",
                       sha256=PIN, raw_size=len(rom), fmt="SMS", arch="z80",
                       image_base=0, entry_va=0, image=bytearray(rom[:32768]),
                       sections=[SectionInfo(".text", 0, 32768, 32768, 0x60000020)],
                       exports={"reset": 0, "irq": 56, "nmi": 102})
    res = lift_z80_driver(drv, prefix="sms", extra_roots=[8, 24, 0x58, 0x1204, 0x1245],
                          strict=True, embed_image=False)
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "sms", max_steps=18)
    inc = tmp/"inc"
    _write_p78_extra_shims(inc)
    source = "\n".join([
        _WASM_PRELUDE_C, fb_canvas_c(320, 180, 1), studio_reverb_dsp_c(),
        _HW_UI_C, _P74_UI_HELPERS_C, lifted,
        "static const unsigned char rom[]={" + ",".join(map(str, rom)) + "};",
        board.read_text(), board.with_name("balloon_display.h").read_text(),
        fb_exports_c(res.block_count),
    ])
    result = tmp/"balloon.wasm"
    _compile_wasm_multi(source, [PSG/"emu76489.c"], [inc, PSG], result, tmp, "balloon", opt_flag="-O1")
    print(res.insn_count, "instructions,", res.block_count, "blocks,", sha256(result.read_bytes()).hexdigest())
    return result.read_bytes()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as td:
        (OUT/"flight.wasm").write_bytes(build(Path(sys.argv[1]), Path(td)))
