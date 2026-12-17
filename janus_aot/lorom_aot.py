"""Cycle-aware 65C816 backend for small, fixed first-bank LoROM programs.

Use the JANUS instruction lengths to link straight-line paths. For unknown
lengths, indirect transfers and changing width, resume at the exact next PC.
Every byte in the code window is a possible entry, including indirect jumps.
The pinned LakeSnes operation bodies supply cycle-accurate bus side effects.
The CPU interpreter and its opcode switch are omitted from the build.
"""

from .pass72_consoles_bbc_nes_snes import OPCODES_65C816
import re


def translate(rom, source, end=0xA000):
    head, tail = source.split("static void cpu_doOpcode(Cpu* cpu, uint8_t opcode) {")
    head = head.replace(
        "static void cpu_doOpcode(Cpu* cpu, uint8_t opcode);",
        "static void lorom_run(Cpu* cpu);",
    )
    head = head.replace(
        "uint8_t opcode = cpu_readOpcode(cpu);\n    cpu_doOpcode(cpu, opcode);",
        "lorom_run(cpu);",
    )
    assert "cpu_doOpcode" not in head
    ops = re.findall(r"case 0x([0-9a-f]+): (\{.*?\n      break;\n    \})", tail, re.S)
    assert len(ops) == 256
    out = [head, "unsigned lorom_steps;"]
    for op, body in ops:
        out.append(
            f"static void op_{op}(Cpu *cpu) " + body.replace("break;", "return;")
        )
    # Keep dispatch pages bounded for WebAssembly br_table lowering.
    sizes = dict(imp=1, acc=1, dp=2, dpx=2, imm8=2, abs=3, abx=3, aby=3, long=4)
    for page in range(0x8000, end, 256):
        out.append(
            f"static void page_{page}(Cpu* cpu) {{ Snes *bus=cpu->mem; unsigned frame=bus->frames; bool blank=bus->inVblank; switch(cpu->pc) {{"
        )
        for pc in range(page, page + 256):
            out.append(f"case {pc}: goto pc_{pc};")
        out.append("default: __builtin_trap(); }")
        for pc in range(page, page + 256):
            op = rom[pc - 0x8000]
            name, mode, _ = OPCODES_65C816.get(op, ("", "", None))
            out.append(
                f"pc_{pc}: lorom_steps++; (void)cpu_readOpcode(cpu); op_{op:02x}(cpu);"
            )
            n = sizes.get(mode, 0)
            if (
                n
                and pc + n < page + 256
                and name
                not in (
                    "JML",
                    "JSL",
                    "JSR",
                    "JMP",
                    "WAI",
                    "STP",
                    "RTI",
                    "RTS",
                    "RTL",
                    "BRK",
                )
            ):
                out.append(
                    f"if(cpu->pc=={pc + n} && !cpu->intWanted && !cpu->waiting && !cpu->stopped && !(cpu->k&127) && bus->inVblank==blank && bus->frames==frame) goto pc_{pc + n};"
                )
            out.append("return;")
        out.append("}")
    out.append("static void lorom_run(Cpu* cpu) {")
    out.append("if ((cpu->k & 127) != 0) __builtin_trap();")
    out.append("switch(cpu->pc & 0xff00) {")
    for page in range(0x8000, end, 256):
        out.append(f"case {page}: page_{page}(cpu); return;")
    out.append("default: __builtin_trap(); }")
    return '#include "snes.h"\n' + "\n".join(out) + "\n}\n"
