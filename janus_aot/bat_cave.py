"""Build with python -m janus_aot.bat_cave Bat.Cave.v1.02.zip LakeSnes.tar.gz.

https://github.com/undisbeliever/bat-cave/releases/download/v1.02/Bat.Cave.v1.02.zip
https://codeload.github.com/angelo-wf/LakeSnes/tar.gz/9db90b86e46a377609305e298dd92d71cd1d4c8a
"""

from hashlib import sha256
from pathlib import Path
import sys, tarfile, tempfile, zipfile
from .lorom_aot import translate
from .pass81_console_games import (
    _WASM_PRELUDE_C,
    studio_reverb_dsp_c,
    fb_canvas_c,
    fb_exports_c,
    _HW_UI_C,
    _P74_UI_HELPERS_C,
    _write_p78_extra_shims,
    _compile_wasm_multi,
)


def build(archive, lake, out, tmp):
    with zipfile.ZipFile(archive) as z:
        (rom,) = [z.read(n) for n in z.namelist() if n.endswith(".sfc")]
    if (
        sha256(rom).hexdigest()
        != "ec0b3518dc1d388da6451f6dd5f87afa7153000b4ed8070d951799504e81d8f1"
    ):
        raise ValueError("Expected Bat Cave v1.02")
    if (
        sha256(lake.read_bytes()).hexdigest()
        != "9cddcb8ebf233856b02c27d2b79e9e4d115ca866c114ab6a8e0bf31184249cfb"
    ):
        raise ValueError("Expected LakeSnes 9db90b86e46a377609305e298dd92d71cd1d4c8a")
    inc = tmp / "inc"
    _write_p78_extra_shims(inc)
    (inc / "stdio.h").write_text("#define printf(...) ((void)0)\n")
    with tarfile.open(lake) as tar:
        for item in tar:
            path = Path(item.name)
            if path.parent.name == "snes" and path.suffix in (".c", ".h"):
                (inc / path.name).write_bytes(tar.extractfile(item).read())
    cpu = inc / "cpu.c"
    cpu.write_text(translate(rom, cpu.read_text()))
    src = "\n".join(
        [
            _WASM_PRELUDE_C,
            fb_canvas_c(320, 180, 1),
            studio_reverb_dsp_c(),
            _HW_UI_C,
            _P74_UI_HELPERS_C,
            "static const unsigned char rom[]={" + ",".join(map(str, rom)) + "};",
            Path(__file__).with_name("bat_cave.h").read_text(),
            fb_exports_c(8192),
        ]
    )
    # Keep the larger SNES heap local to this module. The video buffer
    # alone is nearly 1 MiB. This module has a single cartridge lifetime.
    with (inc / "stdlib.h").open("a") as f:
        f.write("\nvoid *bat_alloc(size_t);\n#define malloc bat_alloc\n")
    return _compile_wasm_multi(
        src,
        sorted(set(inc.glob("*.c")) - {inc / "statehandler.c"}),
        [inc],
        out,
        tmp,
        "bat",
        opt_flag="-O2",
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(
            build(
                Path(sys.argv[1]),
                Path(sys.argv[2]),
                Path("docs/assets/bat-cave/flight.wasm"),
                Path(tmp),
            )
        )
