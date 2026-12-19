"""Pass 75 (Part 2): All Seven Remaining Embedded, DSP, Medical, Automotive & Wireless MCU ISAs
(1980 Intel 8051/MCS-51, TI TMS320 Fixed-Point DSP, Tensilica Xtensa LX6/LX7 ESP32,
 Atmel AVR ATmega328P / Arduino Uno, Microchip PIC18F4550 PICDEM 2 Plus,
 Infineon TriCore AURIX Automotive ECU / Rail ETCS, TI MSP430 Clinical Infusion Pump).

Completes 33/33 (100%) live zero-import WebAssembly coverage across every CPU ISA
and lifter in JANUS-AOT (zero proprietary firmware/ROM/SDK bytes, Apache-2.0 clean-room):

  5. mcs51_8051_gpib_instrument.wasm (mcs51):
     Intel 8051 / MCS-51 ROM assembled via Mcs51Asm + package_mcs51_rom, lifted strictly
     via lift_mcs51_driver (0 unsupported), driving an IEEE-488 GPIB Benchtop Oscilloscope
     & DDS Signal Generator with live MOVC lookup, XDATA trace buffer, and 7-segment LEDs.

  6. tms320_ultrasound_doppler_dsp.wasm (tms320):
     TI TMS320C2x/C5x TI COFF binary assembled via Tms320Asm + package_ti_coff_tms320,
     lifted strictly via lift_tms320_driver (0 unsupported), running single-cycle LT/MPY/APAC
     4-channel phased-array ultrasound Doppler beamformer & Q15 spectral FIR filter.

  7. xtensa_esp32_wifi_ble_devkit.wasm (xtensa):
     ESP32 Tensilica Xtensa LX6/LX7 binary assembled via XtensaAsm + package_esp32_bin,
     lifted strictly via lift_xtensa_driver (0 unsupported), running a 2.4 GHz Wi-Fi/BLE
     waterfall spectrum analyzer & SweynTooth/KNOB packet-hardening firewall on an ESP32 PCB.

  8. avr_atmega328p_arduino_uno.wasm (avr):
     Atmel AVR ATmega328P firmware assembled via AvrAsm + package_avr_fw_bin, lifted strictly
     via lift_avr_driver (0 unsupported), driving a playable SSD1306 OLED Starfield Dodger,
     8x8 NeoPixel / Timer1 PWM pin scope, and AVR Harvard register monitor on an Arduino Uno R3.

  9. pic18_picdem_industrial_lab.wasm (pic18):
     Microchip PIC18F4550 firmware assembled via Pic18Asm + package_pic18_fw_bin, lifted
     strictly via lift_pic18_driver (0 unsupported), driving a ruby-red PICDEM 2 Plus board
     with 16x2 HD44780 LCD, 4-LED RB0..RB3 stepper, ECCP PWM servo gauge, and logic scope.

 10. tricore_aurix_ecu_etcs.wasm (tricore):
     Infineon TriCore AURIX ELF32 (EM_TRICORE=44) assembled via TriCoreAsm + package_tricore_elf,
     lifted strictly via lift_tricore_driver (0 unsupported), driving an ASIL-D automotive ECU
     tachometer / CAN-FD cluster and European Rail ETCS Level 2 DMI cab signalling display.

 11. msp430_infusion_pump_medical.wasm (msp430):
     TI MSP430 16-bit ELF32 (EM_MSP430=105) compiled with LLVM clang (--target=msp430-none-elf -O2)
     and lifted strictly via lift_msp430_driver (0 unsupported), running a clinical PID infusion
     pump with hard dose-ceiling safety interlock, live ECG Lead-II / SpO2 monitor, and LPM0-4 profiler.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .formats import load_driver, load_driver_bytes
from .lift_dsp_and_avionics_isas import (
    Mcs51Asm,
    Tms320Asm,
    lift_mcs51_driver,
    lift_tms320_driver,
    package_mcs51_rom,
    package_ti_coff_tms320,
)
from .lift_infra_medical_isas import (
    TRICORE_DEFAULT_BASE,
    TriCoreAsm,
    lift_msp430_driver,
    lift_tricore_driver,
    package_tricore_elf,
)
from .lift_wireless_mcu_isas import (
    AVR_LOAD_VA,
    ESP32_IRAM_BASE,
    PIC18_LOAD_VA,
    AvrAsm,
    Pic18Asm,
    XtensaAsm,
    lift_avr_driver,
    lift_pic18_driver,
    lift_xtensa_driver,
    package_avr_fw_bin,
    package_esp32_bin,
    package_pic18_fw_bin,
)
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import compile_wave1_with_upstream
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes


def _adapt_switch_trampoline(
    c_source: str,
    prefix: str,
    cpu_type: str,
    pc_expr: str,
    pc_type: str,
    sentinel: str,
    halt_check: str,
    entry_cast: str = "",
    call_extra_init: str = "",
    bb_pat: str = "bb",
) -> str:
    """Convert switch-based JANUS_MUSTTAIL dispatch into an iterative O(1) trampoline loop."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_{bb_pat}_([0-9a-fA-F]+)\(c\);",
        lambda m: f"{pc_expr} = ({pc_type})0x{m.group(1)}u; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch\(c\);",
        "return;",
        lifted,
    )
    lifted = re.sub(
        rf"if\s*\(([^;{{}}]+==\s*{re.escape(sentinel)})\)\s*return;",
        lambda m: f"if ({m.group(1)}) {{ {pc_expr} = ({pc_type}){sentinel}; return; }}",
        lifted,
    )
    marker = f"static void {prefix}_dispatch({cpu_type} *c) {{"
    idx = lifted.index(marker)
    call_marker = f"static void {prefix}_call({cpu_type} *c,"
    cidx = lifted.index(call_marker, idx)
    disp_orig = lifted[idx:cidx]
    # Extract all `case 0x...: ...` VA targets from original switch
    cases = re.findall(r"case\s+(0x[0-9a-fA-F]+u):\s*([^\n]+)", disp_orig)
    case_lines = []
    for hex_va, stmt in cases:
        m_fn = re.search(rf"({re.escape(prefix)}_{bb_pat}_[0-9a-fA-F]+)\(c\)", stmt)
        if m_fn:
            case_lines.append(f"        case {hex_va}: {m_fn.group(1)}(c); break;")
        else:
            # Already rewritten above? Recover fn name from hex_va
            val = int(hex_va[:-1], 16)
            width = len(hex_va) - 3
            fn = f"{prefix}_{bb_pat}_{val:0{width}X}"
            if fn not in lifted[:idx]:
                fn = f"{prefix}_{bb_pat}_{val:0{width}x}"
            case_lines.append(f"        case {hex_va}: {fn}(c); break;")

    # Recover call signature
    call_end = lifted.index(")", cidx)
    call_sig = lifted[cidx : call_end + 1]
    arg_name = call_sig.split(",")[-1].strip().rstrip(")").split()[-1]

    trampoline = (
        f"static void {prefix}_dispatch({cpu_type} *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 500000u{halt_check}; _st++) {{\n"
        f"        {pc_type} target = {pc_expr};\n"
        f"        if (target == {sentinel}) return;\n"
        f"        switch (target) {{\n"
        + "\n".join(case_lines) + "\n"
        f"        default:\n"
        f"            c->fault++;\n"
        f"            return;\n"
        f"        }}\n"
        f"    }}\n"
        f"}}\n"
        f"{call_sig} {{\n"
        f"{call_extra_init}"
        f"    {pc_expr} = {entry_cast}{arg_name};\n"
        f"    {prefix}_dispatch(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


# =============================================================================
# 5. 1980 INTEL 8051 / MCS-51 IEEE-488 GPIB BENCHTOP OSCILLOSCOPE (mcs51)
# =============================================================================

def _assemble_mcs51_gpib() -> bytes:
    """Assemble real 8-bit Harvard Intel 8051 / MCS-51 DDS & GPIB instrument firmware.

    IRAM layout:
      0x20: frame_lo    0x21: mode (0..2)   0x22: wave_id (0..3: SIN/SQR/SAW/CHIRP)
      0x23: freq_idx (8..120)               0x24: amp (20..96)
      0x25: phase_lo    0x26: prev_spc      0x27: burst
      0x28: gpib_state (bit0=TALK, bit1=LISTEN, bit2=SRQ)
      0x29: input_mask (written by host before call)
      0x2A: note_idx (0..7)
      0x2B: meas_peak
    XDATA (bus 0x0000..0x003F): 64-sample live waveform trace written via MOVX @DPTR, A!
    CODE ROM table (`sin_lut`): 32-byte sine table read via MOVC A, @A+DPTR!
    """
    m = Mcs51Asm(origin=0x0020)
    m.label("entry")
    # frame_lo++
    m.mov_a_dir(0x20).inc_a().mov_dir_a(0x20)

    # mode = (input_mask >> 5) & 7; clamp % 3
    m.mov_a_dir(0x29)
    m.rr_a().rr_a().rr_a().rr_a().rr_a()
    m.anl_a_imm(0x07)
    m.cjne_a_imm(3, "m_ne3")
    m.clr_a()
    m.sjmp("m_ok")
    m.label("m_ne3")
    m.jc("m_ok")
    m.clr_c().subb_a_imm(3)
    m.label("m_ok")
    m.mov_dir_a(0x21)

    # Space edge (bit 4 of input_mask) -> cycle wave_id 0..3 & burst=36
    m.mov_a_dir(0x29).anl_a_imm(0x10).mov_rn_a(2)
    m.mov_a_dir(0x26).mov_rn_a(3)
    m.mov_a_rn(2).mov_dir_a(0x26)
    m.jz("no_spc")
    m.mov_a_rn(3).jnz("no_spc")
    m.mov_a_dir(0x22).inc_a().anl_a_imm(0x03).mov_dir_a(0x22)
    m.mov_dir_imm(0x27, 36)
    m.sjmp("after_spc")

    m.label("no_spc")
    m.mov_a_dir(0x27).jz("after_spc").dec_a().mov_dir_a(0x27)

    m.label("after_spc")
    # Left/Right tune freq_idx (0x23, clamped 12..112)
    m.mov_a_dir(0x29).anl_a_imm(0x01).jz("chk_r")
    m.mov_a_dir(0x23).cjne_a_imm(12, "f_dec_go")
    m.sjmp("chk_ud")
    m.label("f_dec_go")
    m.jc("chk_ud")
    m.dec_a().dec_a().mov_dir_a(0x23)
    m.sjmp("chk_ud")

    m.label("chk_r")
    m.mov_a_dir(0x29).anl_a_imm(0x02).jz("chk_ud")
    m.mov_a_dir(0x23).cjne_a_imm(112, "f_inc_go")
    m.sjmp("chk_ud")
    m.label("f_inc_go")
    m.jnc("chk_ud")
    m.inc_a().inc_a().mov_dir_a(0x23)

    m.label("chk_ud")
    # Up/Down tune amp (0x24, clamped 24..96)
    m.mov_a_dir(0x29).anl_a_imm(0x04).jz("chk_dn")
    m.mov_a_dir(0x24).cjne_a_imm(94, "a_inc_go")
    m.sjmp("dds_run")
    m.label("a_inc_go")
    m.jnc("dds_run")
    m.inc_a().inc_a().mov_dir_a(0x24)
    m.sjmp("dds_run")

    m.label("chk_dn")
    m.mov_a_dir(0x29).anl_a_imm(0x08).jz("dds_run")
    m.mov_a_dir(0x24).cjne_a_imm(26, "a_dec_go")
    m.sjmp("dds_run")
    m.label("a_dec_go")
    m.jc("dds_run")
    m.dec_a().dec_a().mov_dir_a(0x24)

    # DDS phase advance: phase_lo += (freq_idx >> 3) + 2
    m.label("dds_run")
    m.mov_a_dir(0x23).rr_a().rr_a().rr_a().anl_a_imm(0x1F)
    m.add_a_imm(2).add_a_dir(0x25).mov_dir_a(0x25)

    # Generate 64-byte waveform trace into XDATA[0x0000..0x003F] using real MOVC & MOVX!
    m.mov_rn_imm(0, 0)          # R0 = sample index 0..63
    m.mov_rn_imm(1, 64)         # R1 = loop count
    m.mov_dir_imm(0x2B, 0)      # meas_peak = 0
    m.label("trace_loop")
    # idx = (phase_lo + R0 * step) & 31
    m.mov_a_rn(0).add_a_dir(0x25)
    m.mov_rn_a(4)               # R4 = phase + i
    m.mov_a_dir(0x22)           # wave_id
    m.jnz("w_not0")
    # Wave 0: Sine from CODE ROM LUT via MOVC A, @A+DPTR!
    m.mov_dptr("sin_lut")
    m.mov_a_rn(4).anl_a_imm(0x1F)
    m.movc_a_adptr()
    m.sjmp("w_store")

    m.label("w_not0")
    m.cjne_a_imm(1, "w_not1")
    # Wave 1: Square wave
    m.mov_a_rn(4).anl_a_imm(0x10).jz("sq_lo")
    m.mov_a_imm(0xE0).sjmp("w_store")
    m.label("sq_lo")
    m.mov_a_imm(0x20).sjmp("w_store")

    m.label("w_not1")
    m.cjne_a_imm(2, "w_chirp")
    # Wave 2: Sawtooth
    m.mov_a_rn(4).anl_a_imm(0x1F).rl_a().rl_a().rl_a()
    m.sjmp("w_store")

    m.label("w_chirp")
    # Wave 3: Dual-harmonic chirp (MOVC XOR phase)
    m.mov_dptr("sin_lut")
    m.mov_a_rn(4).add_a_rn(0).anl_a_imm(0x1F)
    m.movc_a_adptr()
    m.xrl_a_imm(0x30)

    m.label("w_store")
    # Write sample to XDATA[R0] via DPTR + MOVX @DPTR, A
    m.mov_rn_a(5)               # save sample in R5
    m.mov_dir_imm(0x83, 0x00)   # DPH = 0
    m.mov_a_rn(0).mov_dir_a(0x82)  # DPL = R0
    m.mov_a_rn(5)
    m.movx_dptr_a()
    # Update peak tracker
    m.mov_a_rn(5).orl_a_dir(0x2B).mov_dir_a(0x2B)
    m.inc_rn(0)
    m.djnz(1, "trace_loop")

    # Update GPIB bus state & note_idx = (frame_lo >> 5) & 7
    m.mov_a_dir(0x20).anl_a_imm(0x07).orl_a_dir(0x27).anl_a_imm(0x07).mov_dir_a(0x28)
    m.mov_a_dir(0x20).rr_a().rr_a().rr_a().rr_a().rr_a().anl_a_imm(0x07).mov_dir_a(0x2A)
    m.mov_a_dir(0x20)
    m.ret()

    # 32-byte Quarter/Full Sine Wave Table in 8051 CODE ROM (range 0x18..0xE8)
    m.label("sin_lut")
    m.db([
        128, 148, 168, 186, 202, 215, 224, 230,
        232, 230, 224, 215, 202, 186, 168, 148,
        128, 108,  88,  70,  54,  41,  32,  26,
         24,  26,  32,  41,  54,  70,  88, 108,
    ])
    raw, _ = m.finish()
    return package_mcs51_rom(raw, entry_va=0x0020)


def build_mcs51_gpib_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build 1980 Intel 8051 / MCS-51 IEEE-488 GPIB Oscilloscope zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_mcs51_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        rom = _assemble_mcs51_gpib()
        obj_sha = hashlib.sha256(rom).hexdigest()
        drv = load_driver_bytes(rom, name="mcs51_gpib_scope.rom")
        res = lift_mcs51_driver(drv, prefix="m51p75", strict=True)
        assert len(res.unsupported) == 0, f"MCS51 lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "m51p75", "janus_mcs51_cpu_t", "c->pc", "uint16_t",
            "MCS51_RET_SENTINEL", " && !c->halt_flag",
            call_extra_init="    c->halt_flag = 0u;\n    c->sp = 0x50u;\n    c->iram[0x51] = (uint8_t)(MCS51_RET_SENTINEL & 0xFFu);\n    c->iram[0x52] = (uint8_t)(MCS51_RET_SENTINEL >> 8);\n    c->sp = 0x52u;\n",
        )

        host_c = f'''
static uint8_t g_m51_code[M51P75_IMAGE_SIZE];
static uint8_t g_m51_xdata[0x1000];
static janus_bus_t g_bus;
static janus_mcs51_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_m51_xdata, 0, sizeof(g_m51_xdata));
    memcpy(g_m51_code, m51p75_image_bytes, M51P75_IMAGE_SIZE);
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_m51_xdata), g_m51_xdata, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, MCS51_CODE_BUS_BASE + M51P75_IMAGE_BASE, M51P75_IMAGE_SIZE, g_m51_code, JANUS_MEM_RO);
    g_cpu.bus = &g_bus;
    g_cpu.iram[0x23] = 44u;   /* initial freq_idx */
    g_cpu.iram[0x24] = 74u;   /* initial amp */
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 329.63f; g_fcur[1] = 493.88f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.iram[0x29] = (uint8_t)(input_mask & 0xFFu);
    m51p75_call(&g_cpu, M51P75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode  = (uint32_t)g_cpu.iram[0x21] % 3u;
    uint32_t wave  = (uint32_t)g_cpu.iram[0x22] & 3u;
    uint32_t freq  = (uint32_t)g_cpu.iram[0x23];
    uint32_t amp   = (uint32_t)g_cpu.iram[0x24];
    uint32_t burst = (uint32_t)g_cpu.iram[0x27];
    uint32_t gpib  = (uint32_t)g_cpu.iram[0x28];
    uint32_t ni    = (uint32_t)g_cpu.iram[0x2A] & 7u;
    static const char *WNAMES[4] = {{"SINE LUT", "SQUARE", "SAWTOOTH", "CHIRP"}};

    /* 1980 Intel 8051 IEEE-488 GPIB Steel Benchtop Instrument Faceplate */
    hw_vgrad(0, 0, 320, 180, 40, 44, 48, 22, 26, 30);
    fb_rect(0, 0, 320, 14, 24, 30, 34);
    fb_rect(0, 14, 320, 1, 74, 224, 132);
    hw_text_sh(8, 3, "INTEL 8051 GPIB IEEE-488 OSCILLOSCOPE", 196, 250, 214, 1);
    fb_text(274, 3, "MCS-51", 112, 242, 162, 1);

    /* Left Instrument CRT + Controls Bezel */
    hw_rrect_shaded(6, 17, 200, 158, 4, 92, 98, 104, 62, 68, 74, 42, 46, 52);
    fb_rect(10, 21, 192, 126, 8, 20, 12);
    fb_rect_outline(10, 21, 192, 126, 52, 142, 86);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: Strictly Monochrome P31 Green Phosphor Dual-Trace CRT Oscilloscope from XDATA[0..63] */
        fb_rect(vx, vy, vw, vh, 4, 18, 9);
        for (int32_t gx = vx + 18; gx < vx + vw; gx += 22) fb_rect(gx, vy + 2, 1, vh - 4, 14, 52, 24);
        for (int32_t gy = vy + 18; gy < vy + vh; gy += 20) fb_rect(vx + 2, gy, vw - 4, 1, 14, 52, 24);
        fb_rect(vx + 2, vy + 62, vw - 4, 1, 24, 92, 42);
        int32_t px_prev = vx + 4, py_prev = vy + 62;
        for (int i = 0; i < 64; i++) {{
            int32_t s = (int32_t)g_m51_xdata[i] - 128;
            int32_t px = vx + 4 + (i * 180) / 63;
            int32_t py = vy + 62 - ((s * (int32_t)amp) / 250);
            if (py < vy + 14) py = vy + 14;
            if (py > vy + vh - 14) py = vy + vh - 14;
            if (i > 0) {{
                fb_line(px_prev, py_prev + 1, px, py + 1, 24, 118, 48, 0);
                fb_line(px_prev, py_prev, px, py, 108, 255, 134, 0);
            }}
            /* Channel B inverted reference trace in dimmer P31 green phosphor */
            int32_t pyb = vy + 62 + ((s * (int32_t)amp) / 380);
            if (pyb >= vy + 14 && pyb <= vy + vh - 14) fb_px(px, pyb, 56, 178, 84);
            px_prev = px; py_prev = py;
        }}
        fb_text(vx + 5, vy + 4, "CH1:", 108, 236, 128, 1);
        fb_text(vx + 32, vy + 4, WNAMES[wave], 168, 255, 176, 1);
        fb_text(vx + 116, vy + 4, "HZ:", 108, 236, 128, 1);
        fb_num(vx + 136, vy + 4, (int32_t)(freq * 11u + 110u), 168, 255, 176, 1);
        fb_text(vx + 5, vy + 111, "8051 MOVC+MOVX LIVE", 96, 224, 116, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: IEEE-488 GPIB Bus Protocol Analyzer & Red 7-Segment Counter */
        fb_rect(vx, vy, vw, vh, 12, 16, 20);
        fb_text(vx + 6, vy + 5, "IEEE-488 GPIB BUS ANALYZER", 132, 244, 178, 1);
        /* Crimson LED Frequency Display Window */
        fb_rect(vx + 6, vy + 18, vw - 12, 26, 24, 8, 8);
        fb_rect_outline(vx + 6, vy + 18, vw - 12, 26, 168, 42, 42);
        fb_num(vx + 16, vy + 24, (int32_t)(freq * 110u + 1100u), 255, 76, 68, 2);
        fb_text(vx + 130, vy + 28, "HZ", 255, 132, 112, 1);
        /* 5 GPIB Handshake Lines: ATN, DAV, NRFD, NDAC, SRQ */
        static const char *GL[5] = {{"ATN ","DAV ","NRFD","NDAC","SRQ "}};
        for (int b = 0; b < 5; b++) {{
            int32_t ly = vy + 50 + b * 13;
            fb_text(vx + 6, ly, GL[b], 172, 208, 186, 1);
            for (int x = 0; x < 34; x++) {{
                uint8_t hi = (uint8_t)(((g_m51_xdata[(x + b * 7) & 63] >> (b & 3)) ^ gpib) & 1u);
                fb_rect(vx + 40 + x * 4, ly + (hi ? 0 : 6), 4, 2, hi ? 104 : 42, hi ? 248 : 112, hi ? 156 : 74);
            }}
        }}
    }} else {{
        /* Mode 2: Strictly Monochrome P31 Green Intel 8051 Harvard Core Monitor */
        fb_rect(vx, vy, vw, vh, 4, 18, 9);
        fb_text(vx + 6, vy + 5, "8051 HARVARD CORE", 156, 255, 168, 1);
        fb_text(vx + 6, vy + 20, "ACC:$", 78, 198, 98, 1);  hw_hex2(vx + 38, vy + 20, g_cpu.a, 168, 255, 178);
        fb_text(vx + 62, vy + 20, "PSW:$", 78, 198, 98, 1); hw_hex2(vx + 94, vy + 20, g_cpu.psw, 156, 250, 168);
        fb_text(vx + 118, vy + 20, "SP:$", 78, 198, 98, 1); hw_hex2(vx + 144, vy + 20, g_cpu.sp, 144, 246, 158);
        fb_text(vx + 6, vy + 34, "DPTR:$", 78, 198, 98, 1); hw_hex4(vx + 44, vy + 34, g_cpu.dptr, 168, 255, 178);
        fb_text(vx + 86, vy + 34, "BANK0 R0-R7:", 78, 198, 98, 1);
        for (int r = 0; r < 8; r++) {{
            int32_t rx = vx + 6 + (r & 3) * 45, ry = vy + 48 + (r >> 2) * 14;
            fb_text(rx, ry, "R", 78, 198, 98, 1);
            fb_num(rx + 6, ry, r, 78, 198, 98, 1);
            hw_hex2(rx + 18, ry, g_cpu.r[r], 152, 248, 164);
        }}
        fb_text(vx + 6, vy + 80, "XDATA TRACE [00..07]:", 112, 238, 132, 1);
        for (int i = 0; i < 8; i++) {{
            hw_hex2(vx + 6 + i * 22, vy + 94, g_m51_xdata[i], 148, 252, 162);
            fb_rect(vx + 6 + i * 22, vy + 106, 16, 4 + (g_m51_xdata[i] >> 5), 48, 176, 78);
        }}
    }}

    /* Lower Steel Instrument Strip: Ceramic DIP-40 8051 Badge + GPIB Status LEDs + Rotary Dials */
    fb_rect(10, 150, 192, 21, 52, 58, 64);
    fb_rect_outline(10, 150, 192, 21, 118, 128, 138);
    fb_rect(15, 154, 34, 13, 30, 26, 24);
    fb_rect_outline(15, 154, 34, 13, 196, 162, 82);
    fb_text(19, 157, "8051", 242, 214, 116, 1);
    fb_text(56, 157, "TALK", 184, 198, 206, 1); p74_led(88, 160, 2, 74, 248, 132, (gpib & 1u) ? 1 : 0);
    fb_text(98, 157, "LSTN", 184, 198, 206, 1); p74_led(130, 160, 2, 255, 204, 72, (gpib & 2u) ? 1 : 0);
    fb_text(140, 157, "SRQ", 184, 198, 206, 1); p74_led(166, 160, 2, 255, 86, 86, burst > 0u ? 1 : 0);
    fb_circle(188, 160, 6, 132, 138, 146, 1); fb_circle(188, 160, 4, 42, 46, 52, 1);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 16, 28, 24, 62, 186, 116);
    hw_text_sh(217, 22, "INTEL 8051", 128, 250, 172, 1);
    fb_rect(216, 31, 96, 1, 62, 186, 116);
    fb_text(217, 35, "8B HARVARD", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "WAVE:", 164, 196, 182, 1);  fb_num(253, 68, (int32_t)wave, 255, 224, 112, 1);
    fb_text(217, 80, "FREQ:", 164, 196, 182, 1);  fb_num(253, 80, (int32_t)(freq * 11u + 110u), 124, 242, 255, 1);
    fb_text(217, 92, "AMP:", 164, 196, 182, 1);   fb_num(247, 92, (int32_t)amp, 130, 245, 175, 1);
    fb_text(217, 104, "DPTR:$", 164, 196, 182, 1); hw_hex4(255, 104, g_cpu.dptr, 252, 206, 98);
    fb_text(217, 116, "ACC:$", 164, 196, 182, 1);  hw_hex2(251, 116, g_cpu.a, 224, 232, 248);
    fb_text(217, 132, "ARROWS: TUNE", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: WAVE", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: LAB MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 OEM ROM", 128, 238, 184, 1);

    /* Authentic 1980 Benchtop DDS Test-Signal Output (pure steady waveform matching live freq & wave + 60Hz hum) */
    (void)ni;
    float base_f = 150.0f + (float)freq * 3.2f;
    if (wave == 3u) base_f += fb_sinf((float)(g_frame_num & 127u) * 0.049087385f) * 45.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (base_f - g_fcur[0]) * 0.004f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.9994f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += 60.0f / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s0 = fb_sinf(g_ph[0] * 6.2831853f);
        if (wave == 1u) s0 = (s0 > 0.0f ? 0.55f : -0.55f) * 0.45f + s0 * 0.55f;
        else if (wave == 2u) s0 = (g_ph[0] * 2.0f - 1.0f) * 0.40f + s0 * 0.60f;
        float v0 = s0 * (0.042f + (float)amp * 0.00042f);
        float hum = fb_sinf(g_ph[1] * 6.2831853f) * 0.028f + g_chime * fb_sinf(g_ph[0] * 12.56637f) * 0.024f;
        dsp_write_sample(i, v0 + hum, v0 * 0.96f + hum, 0.14f, 0.18f, 0.36f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("mcs51_8051_gpib_instrument", full_c, Path(out_wasm), td, "p75_mcs51")
        return {
            "key": "mcs51_8051_gpib_instrument",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Intel 8051 / MCS-51 ROM ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1980 Intel 8051 / MCS-51 (8-Bit Harvard IEEE-488 GPIB Oscilloscope & DDS Lab)",
            "desc": (
                f"Bare-metal clean-room 8-bit Harvard Intel 8051 / MCS-51 ROM ({res.insn_count} MCS-51 "
                f"instructions using live MOVC A,@A+DPTR ROM tables, MOVX @DPTR,A XDATA trace buffers, "
                f"and DJNZ loops, {res.block_count} basic blocks, 0 unsupported) lifted strictly via "
                f"lift_mcs51_driver into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Intel in 1980, the 8-bit Harvard MCS-51 (8051) microcontroller became one "
                "of the most prolific silicon architectures in history, powering IEEE-488 GPIB benchtop "
                "oscilloscopes, industrial controllers, keyboard encoders, and telecom line cards for "
                "more than four decades."
            ),
            "instructions": (
                "Use Left/Right arrows (or A/D) to tune signal frequency, Up/Down (or W/S) to adjust "
                "amplitude, press Space to cycle Sine / Square / Sawtooth / Chirp waveforms, or press "
                "keys 1-3 (or click below) to switch CRT Scope, IEEE-488 GPIB Analyzer, and 8051 Core."
            ),
            "runLabel": "Boot Intel 8051 GPIB Lab",
            "pulseLabel": "Cycle Waveform / SRQ (Space)",
            "modelButtons": ["P31 CRT Oscilloscope", "IEEE-488 GPIB Bus", "8051 Harvard Core"],
            "modelTags": ["INTEL 8051 (CRT SCOPE)", "INTEL 8051 (GPIB IEEE-488)", "INTEL 8051 (HARVARD CORE)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1980 Intel 8051 / MCS-51 GPIB Instrument)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "INTEL 8051 (MCS-51 GPIB)",
            "gpuTag": "MOVC LUT + MOVX XDATA Scope",
            "audioTag": "8051 DDS Signal Gen 44.1 kHz",
            "defaultInput": "MCS51_GPIB",
            "inputLabel": "Arrows tune freq/amp, Space cycles waveform, keys 1-3 switch CRT Scope / GPIB Bus / 8051 Core",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 6. TI TMS320 FIXED-POINT DSP MEDICAL ULTRASOUND DOPPLER BEAMFORMER (tms320)
# =============================================================================

def _assemble_tms320_doppler() -> bytes:
    """Assemble real TI TMS320C2x/C5x fixed-point DSP binary with LT/MPY/APAC FIR MAC!

    DMEM word layout (byte offset = word * 2):
      w0: frame        w1: input_mask   w2: mode (0..2)   w3: steer_ang (-32..+32)
      w4: gain (24..96) w5: pw_gate (0/1) w6: prev_spc    w7: burst
      w8: doppler_env  w9: peak_vel     w10: mac_acc_lo   w11: mac_acc_hi
      w12: note_idx
      w16..w23: 8 echo input samples (seeded per frame by DSP)
      w24..w31: 8 Q12 FIR filter coefficients (symmetric Hamming window)
      w32..w47: 16 computed Doppler spectrum bins!
    """
    t = Tms320Asm(origin_word=0x0000)

    def ld(w: int) -> None:
        t.lrlk(7, w).larp(7).lacl("*")

    def st(w: int) -> None:
        t.lrlk(7, w).larp(7).sacl("*")

    def st_hi(w: int) -> None:
        t.lrlk(7, w).larp(7).sach("*")

    def add_m(w: int) -> None:
        t.lrlk(7, w).larp(7).add("*")

    t.label("entry")
    # frame++
    ld(0)
    t.addk(1)
    st(0)

    # mode = (input_mask >> 5) & 7; clamp < 3
    ld(1)
    t.sfr().sfr().sfr().sfr().sfr().andk(7)
    st(2)
    ld(2)
    t.subk(3).blz("m_ok")
    st(2)
    t.label("m_ok")

    # Space edge (bit 4) -> toggle pw_gate & burst = 36
    ld(1)
    t.andk(16)
    st(13)                           # w13 = cur_spc
    ld(6)
    st(14)                           # w14 = prev_spc
    ld(13)
    st(6)
    ld(13)
    t.bz("no_spc")
    ld(14)
    t.bnz("no_spc")
    ld(5)
    t.xork(1)
    st(5)
    t.lack(36)
    st(7)
    t.b("after_spc")

    t.label("no_spc")
    ld(7)
    t.bz("after_spc").subk(1)
    st(7)

    t.label("after_spc")
    # Left/Right steer phased-array beam angle w3 (0..64, center 32)
    ld(1)
    t.andk(1).bz("chk_r")
    ld(3)
    t.subk(2).bgez("st_l_ok")
    t.zac()
    t.label("st_l_ok")
    st(3)
    t.b("chk_gain")

    t.label("chk_r")
    ld(1)
    t.andk(2).bz("chk_gain")
    ld(3)
    t.addk(2)
    st(3)
    ld(3)
    t.subk(64).blz("chk_gain")
    t.lack(64)
    st(3)

    t.label("chk_gain")
    # Up/Down adjust gain w4 (24..96)
    ld(1)
    t.andk(4).bz("chk_dn")
    ld(4)
    t.addk(2)
    st(4)
    ld(4)
    t.subk(96).blz("dsp_mac")
    t.lack(96)
    st(4)
    t.b("dsp_mac")

    t.label("chk_dn")
    ld(1)
    t.andk(8).bz("dsp_mac")
    ld(4)
    t.subk(2)
    st(4)
    ld(4)
    t.subk(24).bgez("dsp_mac")
    t.lack(24)
    st(4)

    # Real TMS320 single-cycle hardware MAC (LT / MPY / APAC / BANZ) over 8 taps!
    t.label("dsp_mac")
    # Load 8-tap symmetric FIR weights at w24..w31
    t.lrlk(0, 24).larp(0)
    for wv in (12, 28, 48, 64, 64, 48, 28, 12):
        t.lack(wv).sacl("*+")
    # Seed 8 dynamic ultrasound echo samples at w16..w23 from frame, steer_ang, gain
    t.lrlk(0, 16)             # AR0 -> echo[0]
    t.lark(1, 7)              # AR1 = loop counter (8 iterations via BANZ)
    ld(0)
    add_m(3)
    st(15)                    # phase seed in w15
    t.label("seed_loop")
    ld(15)
    t.addk(19).andk(63)
    st(15)
    ld(15)
    add_m(4)
    t.larp(0).sacl("*+", next_arp=1)
    t.banz("seed_loop")

    # 8-tap FIR MAC: ACC = sum_{k=0..7} echo[k] * coeff[k] via real LT + MPY + APAC!
    t.zac()
    t.lrlk(0, 16)             # AR0 -> echo[0]
    t.lrlk(2, 24)             # AR2 -> coeff[0]
    t.lark(1, 7)              # AR1 = 7 -> 8 MAC taps!
    t.label("mac_loop")
    t.larp(0).lt("*+", next_arp=2)
    t.mpy("*+", next_arp=1)
    t.apac()
    t.banz("mac_loop")
    st(10)                    # mac_acc_lo
    st_hi(11)                 # mac_acc_hi
    # Doppler envelope = (ACC >> 8) & 255
    t.sfr().sfr().sfr().sfr().sfr().sfr().sfr().sfr()
    t.andk(255)
    st(8)

    # Generate 16 Doppler spectral bins at w32..w47
    t.lrlk(0, 32)
    t.lark(1, 15)
    ld(8)
    add_m(0)
    st(15)
    t.label("spec_loop")
    ld(15)
    t.addk(13).xork(0x15).andk(63).addk(10)
    t.larp(0).sacl("*+", next_arp=1)
    ld(15)
    t.addk(7)
    st(15)
    t.larp(1)
    t.banz("spec_loop")

    # note_idx = (frame >> 5) & 7
    ld(0)
    t.sfr().sfr().sfr().sfr().sfr().andk(7)
    st(12)
    ld(8)
    t.ret()
    raw, _ = t.finish()
    return package_ti_coff_tms320(raw, b"", entry_word=0x0000)


def build_tms320_ultrasound_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build TI TMS320 Fixed-Point DSP Medical Ultrasound Doppler Beamformer zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_tms320_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        coff = _assemble_tms320_doppler()
        obj_sha = hashlib.sha256(coff).hexdigest()
        drv = load_driver_bytes(coff, name="tms320_doppler.out")
        res = lift_tms320_driver(drv, prefix="tm75", strict=True)
        assert len(res.unsupported) == 0, f"TMS320 lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "tm75", "janus_tms320_cpu_t", "c->pc", "uint16_t",
            "TMS320_RET_SENTINEL", " && !c->halt_flag",
            call_extra_init="    c->halt_flag = 0u;\n    c->sp = 1u;\n    c->stack[0] = TMS320_RET_SENTINEL;\n",
        )

        host_c = f'''
static uint8_t g_tms_dmem[0x1000];
static janus_bus_t g_bus;
static janus_tms320_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;
static uint8_t g_pw_spec[168][48];
static uint8_t g_pw_env[168];
static int8_t  g_ecg_hist[168];

static inline float tms_exp_approx(float x) {{
    /* Smooth positive bell curve e^(-x) for x >= 0 */
    if (x <= 0.0f) return 1.0f;
    if (x > 9.0f) return 0.0f;
    float t = 1.0f + x * (0.25f + x * (0.03125f + x * 0.0026f));
    float t2 = t * t;
    return 1.0f / (t2 * t2);
}}

static inline float tms_ell(float x, float y, float cx, float cy, float rx, float ry) {{
    float dx = (x - cx) / rx;
    float dy = (y - cy) / ry;
    return dx * dx + dy * dy;
}}

static inline float tms_speckle(int32_t x, int32_t y, uint32_t seed) {{
    /* Coherent B-mode acoustic speckle (spatially correlated 2x2 grain) */
    uint32_t gx = (uint32_t)(x >> 1), gy = (uint32_t)(y >> 1);
    uint32_t h0 = (gx * 374761393u + gy * 668265263u + seed * 1442695041u);
    h0 = (h0 ^ (h0 >> 13)) * 1274126177u;
    uint32_t h1 = ((gx + 1u) * 374761393u + gy * 668265263u + seed * 1442695041u);
    h1 = (h1 ^ (h1 >> 13)) * 1274126177u;
    float v0 = (float)((h0 >> 16) & 255u) * (1.0f / 255.0f);
    float v1 = (float)((h1 >> 16) & 255u) * (1.0f / 255.0f);
    return 0.65f * v0 + 0.35f * v1;
}}

static inline float tms_ecg_sample(float ph) {{
    /* Realistic clinical Lead-II ECG waveform (P wave, Q dip, tall R spike, S dip, T wave) */
    float p = tms_exp_approx(((ph - 0.14f) * (ph - 0.14f)) / 0.0018f) * 0.18f;
    float q = -tms_exp_approx(((ph - 0.24f) * (ph - 0.24f)) / 0.00035f) * 0.22f;
    float r = tms_exp_approx(((ph - 0.27f) * (ph - 0.27f)) / 0.00045f) * 1.00f;
    float s = -tms_exp_approx(((ph - 0.30f) * (ph - 0.30f)) / 0.00040f) * 0.32f;
    float t = tms_exp_approx(((ph - 0.48f) * (ph - 0.48f)) / 0.0042f) * 0.34f;
    return p + q + r + s + t;
}}

static uint16_t tms_rdw(uint32_t w) {{
    return (uint16_t)g_tms_dmem[w * 2u] | ((uint16_t)g_tms_dmem[w * 2u + 1u] << 8);
}}
static void tms_wrw(uint32_t w, uint16_t v) {{
    g_tms_dmem[w * 2u] = (uint8_t)(v & 0xFFu);
    g_tms_dmem[w * 2u + 1u] = (uint8_t)(v >> 8);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_tms_dmem, 0, sizeof(g_tms_dmem));
    memset(g_pw_spec, 0, sizeof(g_pw_spec));
    memset(g_pw_env, 0, sizeof(g_pw_env));
    memset(g_ecg_hist, 0, sizeof(g_ecg_hist));
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_tms_dmem), g_tms_dmem, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    tms_wrw(3u, 32u); /* steer center */
    tms_wrw(4u, 64u); /* gain */
    /* Pre-fill spectral Doppler & ECG buffers so Mode 0/1 look clinically rich on frame 1 */
    for (int col = 0; col < 168; col++) {{
        float ph = (float)((col * 2) % 50) * (1.0f / 50.0f);
        g_ecg_hist[col] = (int8_t)(tms_ecg_sample(ph) * 14.0f);
        float sys = tms_exp_approx(((ph - 0.36f) * (ph - 0.36f)) / 0.0055f);
        float e_w = tms_exp_approx(((ph - 0.64f) * (ph - 0.64f)) / 0.0065f);
        float a_w = tms_exp_approx(((ph - 0.84f) * (ph - 0.84f)) / 0.0040f) * 0.62f;
        float v_vel = (e_w + a_w) * 0.86f - sys * 0.78f;
        int cbin = 24 + (int)(v_vel * 20.0f);
        if (cbin < 2) cbin = 2; if (cbin > 45) cbin = 45;
        g_pw_env[col] = (uint8_t)cbin;
        for (int b = 0; b < 48; b++) {{
            int d = b - cbin; if (d < 0) d = -d;
            int iv = (d <= 2) ? (220 - d * 48) : ((b >= 24 && b < cbin) || (b <= 24 && b > cbin) ? (115 - d * 4) : 0);
            if (iv < 0) iv = 0;
            g_pw_spec[col][b] = (uint8_t)iv;
        }}
    }}
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 196.0f; g_fcur[1] = 293.66f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    tms_wrw(1u, (uint16_t)(input_mask & 0xFFFFu));
    tm75_call(&g_cpu, TM75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode  = (uint32_t)tms_rdw(2u) % 3u;
    int32_t  steer = (int32_t)tms_rdw(3u) - 32;
    uint32_t gain  = (uint32_t)tms_rdw(4u);
    uint32_t gate  = (uint32_t)tms_rdw(5u) & 1u; /* 0 = Apical 4-Chamber Heart, 1 = Obstetric Fetal Profile */
    uint32_t burst = (uint32_t)tms_rdw(7u);
    uint32_t env   = (uint32_t)tms_rdw(8u);
    uint32_t acc_l = (uint32_t)tms_rdw(10u);
    uint32_t acc_h = (uint32_t)tms_rdw(11u);
    uint32_t ni    = (uint32_t)tms_rdw(12u) & 7u;

    /* Cardiac cycle phase: 72 BPM (~50 frames/beat @ 60 fps) for adult heart, 144 BPM (~25 f/beat) for fetal */
    float period = gate ? 25.0f : 50.0f;
    float cph = (float)(g_frame_num % (uint32_t)period) / period;
    float systole = tms_exp_approx(((cph - 0.36f) * (cph - 0.36f)) / 0.0060f);
    float e_wave  = tms_exp_approx(((cph - 0.64f) * (cph - 0.64f)) / 0.0068f);
    float a_wave  = tms_exp_approx(((cph - 0.84f) * (cph - 0.84f)) / 0.0042f) * 0.62f;
    float diastole = e_wave + a_wave;
    float gain_f = 0.58f + (float)gain * (0.84f / 128.0f);
    float fir_mod = 0.88f + (float)(env & 63u) * (0.24f / 63.0f);

    /* Advance scrolling clinical PW Spectral Doppler waterfall + Lead-II ECG buffer */
    for (int col = 0; col < 167; col++) {{
        g_ecg_hist[col] = g_ecg_hist[col + 1];
        g_pw_env[col] = g_pw_env[col + 1];
        for (int b = 0; b < 48; b++) g_pw_spec[col][b] = g_pw_spec[col + 1][b];
    }}
    g_ecg_hist[167] = (int8_t)(tms_ecg_sample(cph) * 14.0f);
    float steer_f = 1.0f + (float)steer * 0.008f;
    float vel_norm = (diastole * 0.88f - systole * 0.82f) * steer_f * fir_mod;
    if (vel_norm > 0.96f) vel_norm = 0.96f;
    if (vel_norm < -0.96f) vel_norm = -0.96f;
    int cbin = 24 + (int)(vel_norm * 20.0f);
    if (cbin < 2) cbin = 2; if (cbin > 45) cbin = 45;
    g_pw_env[167] = (uint8_t)cbin;
    for (int b = 0; b < 48; b++) {{
        int d = b - cbin; if (d < 0) d = -d;
        uint32_t sp_bin = tms_rdw(32u + (uint32_t)(b % 16)) & 63u;
        int inside = ((cbin >= 24 && b >= 24 && b <= cbin) || (cbin < 24 && b <= 24 && b >= cbin));
        int iv = 0;
        if (d <= 2) iv = 225 - d * 42 + (int)(sp_bin >> 1);
        else if (inside) iv = 72 + (int)sp_bin - d * 2;
        else if (b == 24) iv = 28;
        if (iv < 0) iv = 0; if (iv > 255) iv = 255;
        g_pw_spec[167][b] = (uint8_t)iv;
    }}

    /* Clinical Dark-Slate TI TMS320 Medical Ultrasound Console Bezel */
    hw_vgrad(0, 0, 320, 180, 20, 26, 36, 10, 14, 22);
    fb_rect(0, 0, 320, 14, 14, 20, 30);
    fb_rect(0, 14, 320, 1, 52, 188, 228);
    hw_text_sh(8, 3, "TI TMS320 Q15 DSP ULTRASOUND DOPPLER", 192, 238, 255, 1);
    fb_text(274, 3, "TMS320", 88, 218, 252, 1);

    hw_rrect_shaded(6, 17, 200, 158, 5, 58, 66, 78, 34, 40, 50, 74, 92, 114);
    fb_rect(10, 21, 192, 126, 4, 7, 12);
    fb_rect_outline(10, 21, 192, 126, 56, 142, 174);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: True Clinical Curvilinear B-Mode + BART Color-Flow Doppler Anatomy */
        fb_rect(vx, vy, vw, vh, 3, 5, 9);
        int32_t ox = vx + vw / 2 - 4, oy = vy + 6;
        float steer_ang = (float)steer * 0.008f;
        uint32_t sp_seed = (g_frame_num >> 2) + (env & 15u);

        /* Render full curvilinear phased-array sector pixel-by-pixel with true anatomical shape */
        for (int32_t py = vy + 10; py < vy + vh - 16; py++) {{
            float dy = (float)(py - oy);
            for (int32_t px = vx + 6; px < vx + vw - 14; px++) {{
                float dx = (float)(px - ox);
                float r2 = dx * dx + dy * dy;
                if (r2 < 144.0f || r2 > 10201.0f) continue; /* r in [12, 101] */
                /* Phased-array sector wedge: |dx| <= dy * tan(43 deg) ~= 0.93 */
                float sx_lim = dy * 0.94f;
                if (dx < -sx_lim || dx > sx_lim) continue;

                /* Subtle probe near-field tissue & coherent B-mode ultrasound speckle */
                float sp = tms_speckle(px, py, sp_seed);
                float r_norm = dy * (1.0f / 101.0f);
                float tgc = 0.85f + 0.30f * r_norm;
                float bmode = (18.0f + 16.0f * sp) * tgc; /* soft surrounding mediastinum/parenchyma */
                float doppler_v = 0.0f;
                int in_doppler = 0;

                /* Local coordinates centered on anatomical organ inside sector */
                float ux = dx - steer_ang * dy * 0.35f;
                float uy = dy - 56.0f;

                if (gate == 0u) {{
                    /* === APICAL 4-CHAMBER CARDIAC ECHOCARDIOGRAM (BEATING HEART) === */
                    float squeeze = 1.0f - 0.16f * systole;
                    /* Outer pear/teardrop cardiac contour (narrow apex at top uy=-32, wider base at uy=+26) */
                    float w_taper = 1.0f + 0.30f * (uy * (1.0f / 34.0f));
                    if (w_taper < 0.56f) w_taper = 0.56f;
                    float h_rx = 34.0f * w_taper * (uy < 4.0f ? (0.92f + 0.08f * squeeze) : 1.0f);
                    float h_ry = 36.0f;
                    float outer_e = tms_ell(ux, uy, 0.0f, 0.0f, h_rx, h_ry);

                    if (outer_e <= 1.24f) {{
                        /* Bright hyperechoic pericardial rim + thick muscular myocardium */
                        if (outer_e > 0.86f && outer_e <= 1.18f) {{
                            float rim = 1.0f - fabsf(outer_e - 1.00f) * 5.2f;
                            if (rim < 0.0f) rim = 0.0f;
                            bmode = 72.0f + 148.0f * rim * (0.68f + 0.50f * sp);
                        }} else if (outer_e <= 0.86f) {{
                            /* Myocardial wall base luminance (bright tissue between chambers) */
                            bmode = 108.0f + 78.0f * sp;
                            /* 4 distinct dark anechoic blood-filled chambers! */
                            float lv = tms_ell(ux, uy,  13.5f, -11.5f, 12.2f * squeeze, 17.5f * (0.94f + 0.06f * squeeze));
                            float rv = tms_ell(ux, uy, -13.0f, -10.0f, 10.2f * squeeze, 15.8f * (0.94f + 0.06f * squeeze));
                            float la = tms_ell(ux, uy,  12.0f,  17.5f, 12.5f, 11.2f);
                            float ra = tms_ell(ux, uy, -12.0f,  17.0f, 11.2f, 10.6f);
                            /* Feathered interventricular septum & AV valve crux highlights */
                            float sep_d = fabsf(ux);
                            float ann_d = fabsf(uy - 5.5f);
                            if (lv < 1.0f || rv < 1.0f || la < 1.0f || ra < 1.0f) {{
                                float edge = 1.0f;
                                if (lv < 1.0f && lv > 0.72f) edge = (lv - 0.72f) * 3.5f;
                                else if (rv < 1.0f && rv > 0.72f) edge = (rv - 0.72f) * 3.5f;
                                else if (la < 1.0f && la > 0.72f) edge = (la - 0.72f) * 3.5f;
                                else if (ra < 1.0f && ra > 0.72f) edge = (ra - 0.72f) * 3.5f;
                                else edge = 0.0f;
                                /* Dark anechoic blood pool with bright endocardial border */
                                bmode = 9.0f + 12.0f * sp + edge * 112.0f;
                            }}
                            if (sep_d < 3.6f && uy > -27.0f && uy < 27.0f) {{
                                float sw = 1.0f - sep_d * (1.0f / 3.6f);
                                float s_val = (146.0f + 68.0f * sp) * sw + bmode * (1.0f - sw);
                                if (s_val > bmode) bmode = s_val;
                            }}
                            if (ann_d < 3.1f && fabsf(ux) < 25.0f) {{
                                float aw = 1.0f - ann_d * (1.0f / 3.1f);
                                float a_val = (160.0f + 62.0f * sp) * aw + bmode * (1.0f - aw);
                                if (a_val > bmode) bmode = a_val;
                            }}

                            /* Animated hinged Mitral & Tricuspid Valve Leaflets (open upward into ventricles in diastole!) */
                            float v_open = diastole * 7.5f;
                            if (ux > 4.0f && ux < 21.0f) {{
                                float vy_mv = 5.5f - v_open * (1.0f - fabsf(ux - 12.5f) * 0.11f);
                                if (fabsf(uy - vy_mv) < 1.7f && fabsf(ux - 12.5f) > 1.8f * diastole) {{
                                    bmode = 232.0f;
                                }}
                            }}
                            if (ux < -4.0f && ux > -20.0f) {{
                                float vy_tv = 5.5f - v_open * 0.85f * (1.0f - fabsf(ux + 12.0f) * 0.11f);
                                if (fabsf(uy - vy_tv) < 1.6f && fabsf(ux + 12.0f) > 1.6f * diastole) {{
                                    bmode = 220.0f;
                                }}
                            }}

                            /* Pulsatile BART Color-Flow Doppler transvalvular blood jet inside LV/LA & RV */
                            float jet_lv = tms_ell(ux, uy, 12.8f, -1.0f - diastole * 5.0f, 6.4f, 14.5f);
                            float jet_rv = tms_ell(ux, uy, -12.0f, 0.5f - diastole * 4.0f, 4.8f, 11.5f);
                            if (jet_lv < 1.0f && (diastole > 0.18f || systole > 0.18f)) {{
                                float prof = (1.0f - jet_lv);
                                doppler_v = (diastole > systole) ? (diastole * prof * 1.15f) : (-systole * prof * 1.10f);
                                in_doppler = 1;
                            }} else if (jet_rv < 1.0f && (diastole > 0.22f || systole > 0.22f)) {{
                                float prof = (1.0f - jet_rv);
                                doppler_v = (diastole > systole) ? (diastole * prof * 0.85f) : (-systole * prof * 0.80f);
                                in_doppler = 1;
                            }}
                        }}
                    }}
                }} else {{
                    /* === 2ND-TRIMESTER OBSTETRIC FETAL PROFILE SCAN (ORGANIC CLINICAL SILHOUETTE) === */
                    /* Curved dark anechoic amniotic sac bounded by echogenic uterine wall & anterior placenta */
                    float sac = tms_ell(ux, uy, 0.0f, 3.5f, 54.0f, 39.0f);
                    if (sac > 0.90f && sac < 1.16f) {{
                        float rim = 1.0f - fabsf(sac - 1.01f) * 5.0f;
                        if (rim < 0.0f) rim = 0.0f;
                        bmode = 76.0f + (105.0f + 60.0f * sp) * rim;
                    }} else if (sac <= 0.90f) {{
                        bmode = 6.0f + 9.0f * sp; /* Dark anechoic amniotic fluid */
                        /* Anterior echogenic placenta cushion along upper uterine rim */
                        float plac = tms_ell(ux, uy, 4.0f, -33.0f, 32.0f, 9.5f);
                        if (plac < 1.0f) {{
                            bmode = 68.0f + (72.0f + 56.0f * sp) * (1.0f - plac * 0.65f);
                        }}
                        float breath = fb_sinf((float)g_frame_num * 0.07f) * 0.85f;
                        /* Organic tilted cranial vault (head left, natural supine mid-sagittal profile facing up-right) */
                        float hx = (ux + 17.5f) * 0.95f + (uy + 5.5f - breath * 0.4f) * 0.31f;
                        float hy = -(ux + 17.5f) * 0.31f + (uy + 5.5f - breath * 0.4f) * 0.95f;
                        float skull = (hx * hx) * (1.0f / (14.2f * 14.2f)) + (hy * hy) * (1.0f / (12.0f * 12.0f));
                        /* Smooth anatomical facial profile (forehead -> nasal bridge -> delicate nose tip -> lips -> chin) */
                        float brow = tms_ell(ux, uy, -15.5f, -15.2f + breath * 0.4f, 6.2f, 4.0f);
                        float nose = tms_ell(ux, uy, -10.8f, -16.2f + breath * 0.4f, 3.0f, 2.2f);
                        float lips = tms_ell(ux, uy,  -7.6f, -13.6f + breath * 0.4f, 3.2f, 2.3f);
                        float chin = tms_ell(ux, uy,  -6.8f, -10.2f + breath * 0.4f, 4.2f, 3.0f);
                        float neck = tms_ell(ux, uy,  -5.5f,  -1.5f + breath * 0.6f, 6.8f, 6.2f);
                        /* Curved natural C-shaped fetal thorax, abdomen, and rump */
                        float tx = (ux - 9.5f) * 0.96f - (uy - 5.5f - breath) * 0.28f;
                        float ty = (ux - 9.5f) * 0.28f + (uy - 5.5f - breath) * 0.96f;
                        float torso = (tx * tx) * (1.0f / (21.5f * 21.5f)) + (ty * ty) * (1.0f / (13.0f * 13.0f));
                        /* Natural tucked fetal forearm/hand near chin and bent knee/thigh at right */
                        float arm  = tms_ell(ux, uy,   0.5f,  -7.5f + breath, 5.4f, 2.8f);
                        float hand = tms_ell(ux, uy,  -3.5f, -10.0f + breath, 2.6f, 2.2f);
                        float thigh = tms_ell(ux, uy, 25.0f,  -3.5f + breath, 7.2f, 3.8f);
                        float calf  = tms_ell(ux, uy, 20.5f,  -8.8f + breath, 5.6f, 2.5f);

                        /* Soft tissue shading first (neck, torso, limbs) */
                        if (neck <= 1.0f) {{
                            bmode = 68.0f + 44.0f * sp + (neck > 0.72f ? 32.0f : 0.0f);
                        }}
                        if (torso <= 1.0f) {{
                            float edge_t = (torso > 0.76f) ? ((torso - 0.76f) * 4.0f) : 0.0f;
                            bmode = 68.0f + 54.0f * sp + edge_t * 54.0f;
                            /* Soft dark anechoic fetal stomach bubble in abdomen */
                            float stom = tms_ell(ux, uy, 14.5f, 4.0f + breath, 4.0f, 3.0f);
                            if (stom < 1.0f) bmode = 18.0f + 16.0f * sp + (stom > 0.68f ? 32.0f : 0.0f);
                            /* Smooth organic echogenic dorsal spine curve along lower fetal back */
                            float sp_y = 13.8f + breath - (ux - 9.0f) * (ux - 9.0f) * 0.014f;
                            float d_sp = fabsf(uy - sp_y);
                            if (ux > -6.0f && ux < 24.0f && d_sp < 2.6f) {{
                                float sp_w = (1.0f - d_sp * (1.0f / 2.6f)) * (0.76f + 0.24f * fb_sinf(ux * 1.4f));
                                bmode += (96.0f + 46.0f * sp) * sp_w;
                            }}
                            /* Pulsing 144 BPM fetal heart with Color-Flow Doppler */
                            float fheart = tms_ell(ux, uy, 2.0f, 1.5f + breath, 4.2f, 3.6f);
                            if (fheart < 1.0f) {{
                                bmode = 20.0f + 18.0f * sp;
                                doppler_v = (diastole > systole) ? (0.95f * (1.0f - fheart)) : (-0.90f * (1.0f - fheart));
                                in_doppler = 1;
                            }}
                        }}
                        if (arm <= 1.0f || hand <= 1.0f || thigh <= 1.0f || calf <= 1.0f) {{
                            float lm = arm;
                            if (hand < lm) lm = hand;
                            if (thigh < lm) lm = thigh;
                            if (calf < lm) lm = calf;
                            bmode = 84.0f + 50.0f * sp + (lm > 0.68f ? 42.0f : 0.0f);
                        }}
                        /* Anatomical cranium: soft intracranial tissue + open posterior-superior calvarium bone arc
                         * leaving the anterior facial aspect continuous with brow, nasal bone, lips, and chin */
                        if (skull <= 1.0f) {{
                            float is_face_arc = (hx > 3.5f && hy < 5.0f) ? 1.0f : 0.0f;
                            if (skull > 0.78f && is_face_arc < 0.5f) {{
                                float sr = 1.0f - fabsf(skull - 0.90f) * 7.2f;
                                if (sr < 0.0f) sr = 0.0f;
                                bmode = 104.0f + (108.0f + 36.0f * sp) * sr;
                            }} else {{
                                float falx_d = fabsf(hy - 0.8f);
                                float falx = (falx_d < 1.2f && fabsf(hx) < 8.0f) ? (22.0f * (1.0f - falx_d * 0.8f)) : 0.0f;
                                bmode = 34.0f + 36.0f * sp + falx;
                            }}
                        }}
                        /* Smooth anatomical mid-sagittal facial profile seamlessly bridging forehead -> nose -> lips -> chin */
                        if (brow <= 1.0f || nose <= 1.0f || lips <= 1.0f || chin <= 1.0f) {{
                            float fm = brow;
                            if (nose < fm) fm = nose;
                            if (lips < fm) fm = lips;
                            if (chin < fm) fm = chin;
                            float f_rim = (fm > 0.66f) ? ((fm - 0.66f) * 2.8f) : 0.0f;
                            float f_val = 76.0f + 46.0f * sp + f_rim * 82.0f;
                            if (f_val > bmode) bmode = f_val;
                        }}
                        /* Subtle pulsing umbilical cord loop floating in amniotic fluid */
                        float umb = tms_ell(ux, uy, 11.5f, -12.0f, 5.2f, 2.6f);
                        if (umb < 1.0f) {{
                            doppler_v = (ux > 11.5f ? 0.82f : -0.82f) * (0.45f + 0.55f * systole);
                            in_doppler = 1;
                        }}
                    }}
                }}

                bmode *= gain_f * fir_mod;
                uint8_t gv = fb_clamp8((int32_t)bmode);
                if (in_doppler && fabsf(doppler_v) > 0.12f) {{
                    float dv = doppler_v;
                    if (dv > 1.0f) dv = 1.0f; if (dv < -1.0f) dv = -1.0f;
                    uint8_t cr, cg, cb;
                    if (dv > 0.0f) {{
                        /* BART Red -> Orange -> Yellow (flow TOWARD transducer) */
                        cr = fb_clamp8(120 + (int32_t)(dv * 135.0f));
                        cg = fb_clamp8((int32_t)(dv * dv * 210.0f));
                        cb = 26u;
                    }} else {{
                        /* BART Deep Blue -> Cyan (flow AWAY from transducer) */
                        float nd = -dv;
                        cr = 22u;
                        cg = fb_clamp8((int32_t)(nd * nd * 215.0f));
                        cb = fb_clamp8(130 + (int32_t)(nd * 125.0f));
                    }}
                    fb_px(px, py, (uint8_t)((cr * 3 + gv) >> 2), (uint8_t)((cg * 3 + gv) >> 2), (uint8_t)((cb * 3 + gv) >> 2));
                }} else {{
                    /* Subtle cool-blue clinical phosphor tint on crisp grayscale B-mode */
                    fb_px(px, py, gv, fb_clamp8((int32_t)gv + 4), fb_clamp8((int32_t)gv + 11));
                }}
            }}
        }}

        /* Clinical Sector Arc Outline, cm Depth Ticks (right), BART Color Bar, TGC Curve (left) */
        for (int s = 0; s < 24; s++) {{
            float a = -0.75f + (float)s * (1.50f / 23.0f);
            fb_px(ox + (int32_t)(fb_sinf(a) * 101.0f), oy + (int32_t)(fb_cosf(a) * 101.0f), 68, 128, 152);
        }}
        for (int cm = 1; cm <= 4; cm++) {{
            int32_t ty = oy + cm * 22;
            fb_hline(vx + vw - 13, vx + vw - 9, ty, 124, 206, 232);
            fb_num(vx + vw - 26, ty - 3, cm * 4, 118, 186, 212, 1);
        }}
        /* BART Color-Flow Legend Bar on right edge */
        for (int k = 0; k < 44; k++) {{
            float t = 1.0f - (float)k * (2.0f / 43.0f);
            uint8_t lr = (t > 0.0f) ? fb_clamp8(130 + (int32_t)(t * 125.0f)) : 18u;
            uint8_t lg = fb_clamp8((int32_t)(t * t * 210.0f));
            uint8_t lb = (t < 0.0f) ? fb_clamp8(135 + (int32_t)(-t * 120.0f)) : 24u;
            fb_rect(vx + vw - 7, vy + 20 + k, 4, 1, lr, lg, lb);
        }}
        /* Left-margin Time-Gain Compensation (TGC) curve */
        for (int k = 0; k < 5; k++) {{
            int32_t gy = vy + 26 + k * 14;
            int32_t gx = vx + 4 + (int32_t)(((gain >> 4) + (uint32_t)k) & 7u);
            fb_hline(vx + 3, gx + 2, gy, 74, 146, 178);
            fb_rect(gx, gy - 1, 3, 3, 132, 236, 255);
        }}
        /* Chamber / Anatomy micro-labels + live green Lead-II ECG trace along bottom */
        if (gate == 0u) {{
            fb_text(vx + 4, vy + 3, "APICAL 4-CH HEART", 132, 242, 255, 1);
            fb_text(vx + vw - 44, vy + 3, "72 BPM", 112, 248, 148, 1);
            fb_text(ox + 16, oy + 42, "LV", 196, 236, 255, 1);
            fb_text(ox - 26, oy + 42, "RV", 176, 218, 242, 1);
            fb_text(ox + 15, oy + 71, "LA", 176, 218, 242, 1);
            fb_text(ox - 25, oy + 71, "RA", 162, 206, 232, 1);
        }} else {{
            fb_text(vx + 4, vy + 3, "OB FETAL PROFILE", 255, 224, 118, 1);
            fb_text(vx + vw - 46, vy + 3, "144 BPM", 112, 248, 148, 1);
        }}
        /* Live Synchronized Green Clinical Lead-II ECG Strip */
        int32_t ecg_y0 = vy + vh - 7;
        for (int col = 1; col < 168; col++) {{
            int32_t y1 = ecg_y0 - (int32_t)g_ecg_hist[col - 1] / 2;
            int32_t y2 = ecg_y0 - (int32_t)g_ecg_hist[col] / 2;
            fb_line(vx + 10 + col - 1, y1, vx + 10 + col, y2, 72, 248, 138, 0);
        }}
    }} else if (mode == 1u) {{
        /* Mode 1: Clinical Pulsed-Wave (PW) Spectral Doppler Velocity Waterfall + Synced ECG */
        fb_rect(vx, vy, vw, vh, 4, 7, 13);
        fb_text(vx + 5, vy + 4, "PW SPECTRAL DOPPLER", 124, 240, 255, 1);
        fb_text(vx + vw - 42, vy + 4, "+120", 255, 188, 96, 1);
        int32_t sy0 = vy + 16;
        for (int col = 0; col < 168; col++) {{
            for (int b = 0; b < 48; b++) {{
                uint8_t v = g_pw_spec[col][b];
                if (v < 8u) continue;
                int32_t py = sy0 + (47 - b) + (47 - b) / 3;
                if (py >= vy + vh - 27) continue;
                uint8_t r = fb_clamp8((int32_t)v + 24);
                uint8_t g = fb_clamp8((int32_t)v - 18);
                uint8_t bl = fb_clamp8((int32_t)(v >> 2) + 26);
                fb_px(vx + 10 + col, py, r, g, bl);
            }}
        }}
        /* Zero-velocity baseline + yellow envelope peak trace */
        int32_t base_y = sy0 + 24 + 8;
        fb_hline(vx + 10, vx + 178, base_y, 76, 152, 186);
        for (int col = 1; col < 168; col++) {{
            int32_t e1 = sy0 + (47 - (int32_t)g_pw_env[col - 1]) + (47 - (int32_t)g_pw_env[col - 1]) / 3;
            int32_t e2 = sy0 + (47 - (int32_t)g_pw_env[col]) + (47 - (int32_t)g_pw_env[col]) / 3;
            if (e1 > vy + vh - 28) e1 = vy + vh - 28;
            if (e2 > vy + vh - 28) e2 = vy + vh - 28;
            fb_line(vx + 10 + col - 1, e1, vx + 10 + col, e2, 255, 232, 92, 0);
        }}
        /* Synced ECG trace cleanly above bottom status bar */
        int32_t ecg_y = vy + vh - 16;
        for (int col = 1; col < 168; col++) {{
            int32_t y1 = ecg_y - (int32_t)g_ecg_hist[col - 1] / 2;
            int32_t y2 = ecg_y - (int32_t)g_ecg_hist[col] / 2;
            fb_line(vx + 10 + col - 1, y1, vx + 10 + col, y2, 72, 248, 138, 0);
        }}
        fb_text(vx + 5, vy + vh - 8, "0 CM/S", 132, 192, 218, 1);
        fb_text(vx + 56, vy + vh - 8, "ENV:", 172, 206, 228, 1);
        fb_num(vx + 84, vy + vh - 8, (int32_t)env, 255, 218, 96, 1);
        fb_text(vx + 120, vy + vh - 8, "GAIN:", 172, 206, 228, 1);
        fb_num(vx + 154, vy + vh - 8, (int32_t)gain, 130, 245, 175, 1);
    }} else {{
        /* Mode 2: TMS320 Harvard MAC Pipeline (ACC, PREG, TREG, AR0..AR3 + Live 8-Tap FIR Taps) */
        hw_vgrad(vx, vy, vw, vh, 10, 16, 28, 14, 24, 38);
        fb_text(vx + 6, vy + 5, "TMS320 HARVARD MAC PIPE", 118, 236, 255, 1);
        fb_text(vx + 6, vy + 18, "ACC:$", 164, 198, 222, 1);
        hw_hex4(vx + 38, vy + 18, acc_h, 255, 224, 112);
        hw_hex4(vx + 66, vy + 18, acc_l, 124, 244, 255);
        fb_text(vx + 104, vy + 18, "T:$", 164, 198, 222, 1);
        hw_hex4(vx + 124, vy + 18, (uint32_t)(uint16_t)g_cpu.t, 130, 245, 175);
        fb_text(vx + 6, vy + 30, "PREG:$", 164, 198, 222, 1);
        hw_hex4(vx + 44, vy + 30, (uint32_t)g_cpu.p >> 16, 248, 188, 112);
        hw_hex4(vx + 72, vy + 30, (uint32_t)g_cpu.p & 0xFFFFu, 248, 188, 112);
        fb_text(vx + 114, vy + 30, "ARP:", 164, 198, 222, 1);
        fb_num(vx + 144, vy + 30, (int32_t)g_cpu.arp, 255, 224, 112, 1);
        for (int i = 0; i < 4; i++) {{
            fb_text(vx + 6 + i * 46, vy + 44, "AR", 156, 188, 214, 1);
            fb_num(vx + 18 + i * 46, vy + 44, i, 156, 188, 214, 1);
            hw_hex4(vx + 6 + i * 46, vy + 54, g_cpu.ar[i], 232, 242, 255);
        }}
        /* Live 8-Tap Hamming Q15 FIR Coefficients (w24..w31) & Echo Buffer (w16..w23) */
        fb_text(vx + 6, vy + 68, "8-TAP HAMMING FIR + ECHO", 130, 245, 175, 1);
        fb_rect(vx + 6, vy + 78, 176, 38, 7, 12, 20);
        fb_rect_outline(vx + 6, vy + 78, 176, 38, 52, 126, 158);
        for (int k = 0; k < 8; k++) {{
            uint32_t wv = tms_rdw(24u + (uint32_t)k) & 127u;
            uint32_t ev = tms_rdw(16u + (uint32_t)k) & 127u;
            int32_t bh = (int32_t)(wv * 30u / 68u); if (bh > 32) bh = 32;
            int32_t eh = (int32_t)(ev * 26u / 127u); if (eh > 30) eh = 30;
            int32_t bx = vx + 12 + k * 21;
            fb_rect(bx, vy + 114 - bh, 8, bh, 72, 224, 255);
            fb_rect(bx + 9, vy + 114 - eh, 7, eh, 255, 198, 86);
        }}
    }}

    /* Lower Clinical Ultrasound Panel: Probe Emblem + Anatomy / PW LEDs */
    fb_rect(10, 150, 192, 21, 32, 38, 48);
    fb_rect_outline(10, 150, 192, 21, 74, 128, 158);
    fb_circle(24, 160, 6, 62, 182, 224, 1);
    fb_rect(21, 162, 6, 6, 186, 214, 234);
    fb_text(38, 158, gate ? "C5X OB FETAL PROBE" : "P4X CARDIAC PROBE", 198, 234, 252, 1);
    p74_led(164, 160, 2, 74, 248, 152, 1);
    p74_led(182, 160, 2, 255, 206, 76, gate ? 1 : 0);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 14, 22, 34, 54, 168, 214);
    hw_text_sh(217, 22, "TI TMS320", 118, 236, 255, 1);
    fb_rect(216, 31, 96, 1, 54, 168, 214);
    fb_text(217, 35, "16/32B DSP", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "ENV:", 164, 192, 216, 1);   fb_num(247, 68, (int32_t)env, 255, 224, 112, 1);
    fb_text(217, 80, "STEER:", 164, 192, 216, 1); fb_num(259, 80, steer, 124, 242, 255, 1);
    fb_text(217, 92, "GAIN:", 164, 192, 216, 1);  fb_num(253, 92, (int32_t)gain, 130, 245, 175, 1);
    fb_text(217, 104, "SCAN:", 164, 192, 216, 1); fb_text(253, 104, gate ? "FETAL" : "HEART", 252, 206, 98, 1);
    fb_text(217, 116, "ACC:$", 164, 192, 216, 1); hw_hex4(251, 116, acc_l, 224, 236, 252);
    fb_text(217, 132, "ARROWS: BEAM", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: SCAN", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: DSP MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 OEM ROM", 128, 238, 184, 1);

    /* Rhythmic Doppler Harmonic Pulse Synth (moderate, musical, DC-blocked, smooth seam) */
    static const float ARP[8] = {{196.0f, 220.0f, 246.94f, 293.66f, 261.63f, 246.94f, 220.0f, 196.0f}};
    float f0 = ARP[ni] * (gate ? 1.18f : 1.0f);
    float f1 = f0 * 1.5f;
    float pulse_mod = 0.65f + 0.35f * fb_sinf((float)g_frame_num * 0.14f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 2.0f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * (0.068f * pulse_mod);
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * (0.052f * pulse_mod);
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.044f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.85f + ch, v0 * 0.85f + v1 + ch * 0.85f, 0.28f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        from .pass84_wave1_upstream import compile_wave1_with_upstream
        sz, gz_sz, sha = compile_wave1_with_upstream("tms320_ultrasound_doppler_dsp", full_c, Path(out_wasm), td, "p75_tms320")
        return {
            "key": "tms320_ultrasound_doppler_dsp",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room TI TMS320 COFF DSP binary ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "TI TMS320 Fixed-Point DSP (Medical Ultrasound Doppler Beamformer & Q15 FIR)",
            "desc": (
                f"Bare-metal clean-room TI TMS320C2x/C5x fixed-point DSP COFF binary ({res.insn_count} "
                f"TMS320 instructions executing single-cycle LT/MPY/APAC hardware multiply-accumulate "
                f"and zero-overhead BANZ loops, {res.block_count} basic blocks, 0 unsupported) lifted "
                f"strictly via lift_tms320_driver into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Texas Instruments in 1983, the TMS320 fixed-point DSP family pioneered "
                "single-cycle Harvard multiply-accumulate (MAC) silicon, powering hospital diagnostic "
                "ultrasound beamformers, cellular base stations, voice codecs, and industrial servo loops "
                "where deterministic real-time math is mandatory."
            ),
            "instructions": (
                "Use Left/Right arrows (or A/D) to steer the phased-array ultrasound beam, Up/Down (or "
                "W/S) to adjust receiver gain, press Space to switch between Apical 4-Chamber Heart and "
                "Obstetric Fetal Profile scans, or press keys 1-3 (or click below) to switch B-Mode + "
                "Color Doppler, PW Spectral Waterfall, and TMS320 MAC Pipeline."
            ),
            "runLabel": "Boot TI TMS320 Doppler DSP",
            "pulseLabel": "Switch Heart / Fetal Scan (Space)",
            "modelButtons": ["4-Ch Heart / Fetal B-Mode", "PW Spectral Waterfall", "TMS320 MAC Pipeline"],
            "modelTags": ["TI TMS320 (DOPPLER SECTOR)", "TI TMS320 (SPECTRAL FIR)", "TI TMS320 (MAC PIPELINE)"],
            "credit": "JANUS-AOT Clean-Room Implementation (TI TMS320 Ultrasound Doppler Beamformer)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "TI TMS320 (ULTRASOUND DSP)",
            "gpuTag": "LT/MPY/APAC 8-Tap FIR Beamformer",
            "audioTag": "Doppler Harmonic Audio 44.1 kHz",
            "defaultInput": "TMS320_DSP",
            "inputLabel": "Arrows steer beam/gain, Space toggles PW Doppler gate, keys 1-3 switch Sector / Waterfall / MAC",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 7. ESP32 XTENSA LX6/LX7 WI-FI/BLE SPECTRUM & RADIO FIREWALL (xtensa)
# =============================================================================

def _assemble_xtensa_esp32() -> bytes:
    """Assemble real 32-bit Tensilica Xtensa LX6/LX7 ESP32 RF & Firewall firmware.

    DRAM state @ a2 = 0x3FFB0000, input_mask in a3:
      [a2 + 0x00] frame       [a2 + 0x04] mode (0..2)
      [a2 + 0x08] wifi_ch (1..13)  [a2 + 0x0C] rf_gain (20..96)
      [a2 + 0x10] burst       [a2 + 0x14] prev_spc
      [a2 + 0x18] blocked_pkts (SweynTooth/KNOB exploit blocks!)
      [a2 + 0x1C] clean_pkts
      [a2 + 0x20] peak_rssi
      [a2 + 0x24] note_idx
      [a2 + 0x40..0x73] 13 Wi-Fi channel RSSI words (0..96)
    """
    x = XtensaAsm(origin=ESP32_IRAM_BASE)
    S = 2       # a2 = state base
    INP = 3     # a3 = input_mask
    T0, T1, T2, T3, T4, T5, T6 = 4, 5, 6, 7, 8, 9, 10

    x.label("entry")
    # frame++
    x.l32i(T0, S, 0x00).addi(T0, T0, 1).s32i(T0, S, 0x00)

    # mode = (input_mask >> 5) & 7; clamp < 3
    x.srli(T1, INP, 5)
    x.movi(T2, 7).and_(T1, T1, T2)
    x.movi(T2, 3)
    x.blt(T1, T2, "m_ok")
    x.addi(T1, T1, -3)
    x.label("m_ok")
    x.s32i(T1, S, 0x04)

    # Space edge -> inject simulated SweynTooth/KNOB attack frame -> increment blocked_pkts + burst=36!
    x.movi(T2, 16).and_(T2, INP, T2)
    x.l32i(T3, S, 0x14)
    x.s32i(T2, S, 0x14)
    x.beqz(T2, "no_spc")
    x.bnez(T3, "no_spc")
    x.l32i(T4, S, 0x18).addi(T4, T4, 1).s32i(T4, S, 0x18)
    x.movi(T4, 36).s32i(T4, S, 0x10)
    x.j("after_spc")

    x.label("no_spc")
    x.l32i(T4, S, 0x10)
    x.beqz(T4, "after_spc")
    x.addi(T4, T4, -1).s32i(T4, S, 0x10)

    x.label("after_spc")
    # Left/Right tune wifi_ch (1..13)
    x.l32i(T4, S, 0x08)
    x.movi(T5, 1).and_(T5, INP, T5)
    x.beqz(T5, "chk_r")
    x.movi(T6, 2)
    x.blt(T4, T6, "ch_done")
    x.addi(T4, T4, -1)
    x.j("ch_done")
    x.label("chk_r")
    x.movi(T5, 2).and_(T5, INP, T5)
    x.beqz(T5, "ch_done")
    x.movi(T6, 13)
    x.bge(T4, T6, "ch_done")
    x.addi(T4, T4, 1)
    x.label("ch_done")
    x.s32i(T4, S, 0x08)

    # Up/Down tune rf_gain (20..96)
    x.l32i(T5, S, 0x0C)
    x.movi(T6, 4).and_(T6, INP, T6)
    x.beqz(T6, "chk_dn")
    x.movi(T6, 94)
    x.bge(T5, T6, "g_done")
    x.addi(T5, T5, 2)
    x.j("g_done")
    x.label("chk_dn")
    x.movi(T6, 8).and_(T6, INP, T6)
    x.beqz(T6, "g_done")
    x.movi(T6, 22)
    x.blt(T5, T6, "g_done")
    x.addi(T5, T5, -2)
    x.label("g_done")
    x.s32i(T5, S, 0x0C)

    # Compute 13 Wi-Fi 2.4 GHz channel RSSI bars in DRAM[0x40..0x73]
    x.addi(T1, S, 0x40)       # ptr
    x.movi(T2, 1)             # ch = 1..13
    x.movi(T3, 0)             # peak_rssi
    x.label("ch_loop")
    # rssi = 18 + (((frame * 3 + ch * 17) ^ (ch * 7)) & 47) + (ch==wifi_ch ? 28 : 0)
    x.slli(T4, T2, 4).add(T4, T4, T2)     # ch * 17
    x.add(T4, T4, T0).add(T4, T4, T0)     # + frame * 2
    x.slli(T6, T2, 3).sub(T6, T6, T2)     # ch * 7
    x.xor(T4, T4, T6)
    x.movi(T6, 47).and_(T4, T4, T6)
    x.addi(T4, T4, 18)
    x.l32i(T6, S, 0x08)                   # selected wifi_ch
    x.bne(T2, T6, "not_sel")
    x.addi(T4, T4, 26)
    x.label("not_sel")
    x.s32i(T4, T1, 0)
    x.bge(T3, T4, "not_pk")
    x.mov_n(T3, T4)
    x.label("not_pk")
    x.addi(T1, T1, 4)
    x.addi(T2, T2, 1)
    x.movi(T6, 14)
    x.blt(T2, T6, "ch_loop")
    x.s32i(T3, S, 0x20)

    # Increment clean_pkts & compute note_idx
    x.l32i(T4, S, 0x1C).addi(T4, T4, 3).s32i(T4, S, 0x1C)
    x.srli(T4, T0, 5)
    x.movi(T5, 7).and_(T4, T4, T5)
    x.s32i(T4, S, 0x24)
    x.mov_n(2, T3)
    x.ret_n()
    raw, _ = x.finish()
    return package_esp32_bin([(ESP32_IRAM_BASE, raw)], entry_va=ESP32_IRAM_BASE)


def build_xtensa_esp32_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build ESP32 Tensilica Xtensa LX6/LX7 Wi-Fi/BLE Spectrum & Radio Firewall WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_xtensa_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        fw = _assemble_xtensa_esp32()
        obj_sha = hashlib.sha256(fw).hexdigest()
        drv = load_driver_bytes(fw, name="esp32_xtensa_rf.bin")
        res = lift_xtensa_driver(drv, prefix="xt75", strict=True)
        assert len(res.unsupported) == 0, f"Xtensa lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "xt75", "janus_xtensa_cpu_t", "c->pc", "uint32_t",
            "XTENSA_RET_SENTINEL", " && !c->halted",
            call_extra_init="    c->halted = 0;\n    c->a[0] = XTENSA_RET_SENTINEL;\n",
        )

        host_c = f'''
static uint8_t g_xt_dram[0x1000];
static janus_bus_t g_bus;
static janus_xtensa_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

static uint32_t xt_rd32(uint32_t off) {{
    return (uint32_t)g_xt_dram[off] | ((uint32_t)g_xt_dram[off + 1u] << 8)
         | ((uint32_t)g_xt_dram[off + 2u] << 16) | ((uint32_t)g_xt_dram[off + 3u] << 24);
}}
static void xt_wr32(uint32_t off, uint32_t v) {{
    g_xt_dram[off] = (uint8_t)v; g_xt_dram[off + 1u] = (uint8_t)(v >> 8);
    g_xt_dram[off + 2u] = (uint8_t)(v >> 16); g_xt_dram[off + 3u] = (uint8_t)(v >> 24);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_xt_dram, 0, sizeof(g_xt_dram));
    janus_bus_map(&g_bus, 0x3FFB0000u, sizeof(g_xt_dram), g_xt_dram, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    xt_wr32(0x08u, 6u);   /* Wi-Fi Ch 6 default */
    xt_wr32(0x0Cu, 64u);  /* RF gain */
    xt_wr32(0x18u, 2u);   /* baseline blocked probes */
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 277.18f; g_fcur[1] = 415.30f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.a[1] = 0x3FFB0E00u;
    g_cpu.a[2] = 0x3FFB0000u;
    g_cpu.a[3] = input_mask;
    xt75_call(&g_cpu, XT75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode   = xt_rd32(0x04u) % 3u;
    uint32_t wch    = xt_rd32(0x08u);
    uint32_t gain   = xt_rd32(0x0Cu);
    uint32_t burst  = xt_rd32(0x10u);
    uint32_t blk_p  = xt_rd32(0x18u);
    uint32_t cln_p  = xt_rd32(0x1Cu);
    uint32_t peak   = xt_rd32(0x20u);
    uint32_t ni     = xt_rd32(0x24u) & 7u;

    /* Iconic Matte-Black ESP32-WROOM-32 DevKit PCB with Silver RF Can & Gold Antenna */
    hw_vgrad(0, 0, 320, 180, 16, 20, 28, 8, 10, 16);
    fb_rect(0, 0, 320, 14, 14, 18, 28);
    fb_rect(0, 14, 320, 1, 56, 168, 255);
    hw_text_sh(8, 3, "ESP32-WROOM-32 DEVKIT (LX6/LX7 2.4 GHZ)", 196, 232, 255, 1);
    fb_text(274, 3, "XTENSA", 88, 198, 255, 1);

    /* Matte-black PCB frame with gold pin header rows */
    hw_rrect_shaded(6, 17, 200, 158, 4, 32, 36, 44, 18, 20, 26, 184, 152, 62);
    for (int p = 0; p < 18; p++) {{
        fb_circle(16 + p * 10, 19, 1, 224, 188, 78, 1);
        fb_circle(16 + p * 10, 173, 1, 224, 188, 78, 1);
    }}
    fb_rect(10, 22, 192, 124, 6, 10, 18);
    fb_rect_outline(10, 22, 192, 124, 52, 146, 228);

    int32_t vx = 12, vy = 24, vw = 188, vh = 120;
    if (mode == 0u) {{
        /* Mode 0: 2.4 GHz Wi-Fi (Ch 1-13) & BLE Spectrum Analyzer */
        hw_vgrad(vx, vy, vw, vh, 6, 12, 24, 10, 20, 38);
        fb_text(vx + 5, vy + 4, "2.4 GHZ WI-FI CH1-13", 124, 224, 255, 1);
        fb_text(vx + 132, vy + 4, "CH:", 184, 204, 228, 1);
        fb_num(vx + 152, vy + 4, (int32_t)wch, 255, 218, 96, 1);
        for (int ch = 1; ch <= 13; ch++) {{
            uint32_t rv = xt_rd32(0x40u + (uint32_t)(ch - 1) * 4u);
            int32_t bh = (int32_t)((rv * gain) / 74u);
            if (bh > 84) bh = 84;
            if (bh < 6) bh = 6;
            int32_t bx = vx + 6 + (ch - 1) * 14;
            int is_sel = ((uint32_t)ch == wch);
            uint8_t cr = is_sel ? 255u : (burst > 0u ? 242u : 56u);
            uint8_t cg = is_sel ? 206u : (burst > 0u ? 112u : 196u);
            uint8_t cb = is_sel ? 76u  : 255u;
            fb_rect(bx, vy + 104 - bh, 10, bh, cr, cg, cb);
            fb_rect(bx, vy + 104 - bh, 10, 2, 248, 252, 255);
            if ((ch & 1) == 1) fb_num(bx + 1, vy + 108, ch, is_sel ? 255 : 138, is_sel ? 224 : 168, is_sel ? 112 : 198, 1);
        }}
        if (burst > 0u) {{
            fb_rect(vx + 36, vy + 20, 118, 13, 148, 28, 42);
            fb_text(vx + 42, vy + 23, "EXPLOIT BLOCKED!", 255, 232, 132, 1);
        }}
    }} else if (mode == 1u) {{
        /* Mode 1: Wireless Radio Hardening Firewall (SweynTooth / KNOB / BadBLE) */
        fb_rect(vx, vy, vw, vh, 10, 14, 24);
        fb_text(vx + 6, vy + 5, "ESP32 RADIO FIREWALL", 124, 236, 255, 1);
        fb_rect(vx + 6, vy + 18, vw - 12, 22, 18, 44, 34);
        fb_rect_outline(vx + 6, vy + 18, vw - 12, 22, 74, 224, 146);
        fb_text(vx + 10, vy + 22, "CLEAN FRAMES:", 164, 242, 198, 1);
        fb_num(vx + 98, vy + 22, (int32_t)(cln_p & 0x7FFFFu), 130, 255, 178, 1);
        fb_rect(vx + 6, vy + 45, vw - 12, 22, 52, 18, 26);
        fb_rect_outline(vx + 6, vy + 45, vw - 12, 22, 242, 86, 102);
        fb_text(vx + 10, vy + 49, "BLOCKED ATTACKS:", 255, 196, 196, 1);
        fb_num(vx + 118, vy + 49, (int32_t)blk_p, 255, 224, 112, 1);
        fb_text(vx + 6, vy + 74, "SWEYNTOOTH LL0: GUARD", 124, 242, 186, 1);
        fb_text(vx + 6, vy + 86, "KNOB ENTROPY:   GUARD", 124, 242, 186, 1);
        fb_text(vx + 6, vy + 98, "BADBLE L2CAP:   GUARD", 124, 242, 186, 1);
        fb_text(vx + 6, vy + 110, "SPACE: INJECT TEST", 255, 214, 108, 1);
    }} else {{
        /* Mode 2: Xtensa LX6/LX7 32-Bit Register File (a0..a15) & 16/24-Bit Mixed Code */
        hw_vgrad(vx, vy, vw, vh, 8, 14, 26, 14, 22, 38);
        fb_text(vx + 6, vy + 5, "XTENSA LX6/LX7 REGS", 118, 224, 255, 1);
        for (int i = 0; i < 8; i++) {{
            int32_t ry = vy + 18 + i * 12;
            uint32_t rv = g_cpu.a[i];
            fb_text(vx + 6, ry, "A", 132, 206, 248, 1);
            fb_num(vx + 12, ry, i, 132, 206, 248, 1);
            hw_hex4(vx + 28, ry, rv >> 16, 236, 242, 252);
            hw_hex4(vx + 56, ry, rv & 0xFFFFu, 118, 244, 216);
            fb_rect(vx + 92, ry + 1, 4 + (int32_t)((rv ^ (rv >> 8)) & 79u), 5, 52, 158, 242);
        }}
    }}

    /* Lower ESP32-WROOM-32 Hardware Strip: Silver RF Shield Can + Gold Meander Antenna + Blue LED */
    fb_rect(10, 149, 192, 21, 24, 28, 36);
    fb_rect_outline(10, 149, 192, 21, 96, 106, 122);
    /* Brushed silver RF shield can */
    fb_rect(14, 152, 54, 15, 168, 174, 184);
    fb_rect_outline(14, 152, 54, 15, 112, 118, 128);
    fb_text(18, 156, "WROOM32", 32, 38, 48, 1);
    /* Gold PCB meander antenna traces */
    for (int a = 0; a < 5; a++) {{
        int32_t ax = 74 + a * 8;
        fb_rect(ax, 153, 2, 12, 228, 188, 72);
        fb_rect(ax, (a & 1) ? 163 : 153, 8, 2, 228, 188, 72);
    }}
    fb_text(120, 156, "EN", 192, 204, 218, 1);
    fb_rect(136, 156, 8, 7, 178, 182, 188);
    fb_text(148, 156, "BOOT", 192, 204, 218, 1);
    fb_rect(176, 156, 8, 7, 178, 182, 188);
    p74_led(194, 159, 2, 62, 174, 255, 1);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 14, 20, 32, 56, 158, 238);
    hw_text_sh(217, 22, "ESP32 XTENSA", 124, 224, 255, 1);
    fb_rect(216, 31, 96, 1, 56, 158, 238);
    fb_text(217, 35, "LX6/7 16/24B", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "WIFI CH:", 164, 192, 218, 1); fb_num(269, 68, (int32_t)wch, 255, 224, 112, 1);
    fb_text(217, 80, "PEAK:", 164, 192, 218, 1);    fb_num(253, 80, (int32_t)peak, 124, 242, 255, 1);
    fb_text(217, 92, "GAIN:", 164, 192, 218, 1);    fb_num(253, 92, (int32_t)gain, 130, 245, 175, 1);
    fb_text(217, 104, "BLOCK:", 164, 192, 218, 1);  fb_num(259, 104, (int32_t)blk_p, 255, 118, 118, 1);
    fb_text(217, 116, "CLEAN:", 164, 192, 218, 1);  fb_num(259, 116, (int32_t)(cln_p & 0xFFFFu), 130, 245, 175, 1);
    fb_text(217, 132, "ARROWS: CH", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: PROBE", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: RF MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 ESP-IDF BLOB", 128, 238, 184, 1);

    /* SDR Telemetry Carrier & Chirp Synth (DC-blocked, smooth seam) */
    static const float ARP[8] = {{277.18f, 329.63f, 369.99f, 415.30f, 493.88f, 415.30f, 369.99f, 329.63f}};
    float f0 = ARP[ni] * (0.90f + (float)wch * 0.02f);
    float f1 = f0 * 1.498f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.5f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.070f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.052f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.85f + ch, v0 * 0.85f + v1 + ch * 0.88f, 0.28f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("xtensa_esp32_wifi_ble_devkit", full_c, Path(out_wasm), td, "p75_xtensa")
        return {
            "key": "xtensa_esp32_wifi_ble_devkit",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room ESP32 Xtensa LX6/LX7 binary ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "ESP32-WROOM-32 DevKit (Tensilica Xtensa LX6/LX7 2.4 GHz Spectrum & Firewall)",
            "desc": (
                f"Bare-metal clean-room 32-bit Tensilica Xtensa LX6/LX7 firmware ({res.insn_count} mixed "
                f"16-bit/24-bit Xtensa instructions, {res.block_count} basic blocks, 0 unsupported, zero "
                f"proprietary Espressif ROM blobs) lifted strictly via lift_xtensa_driver into zero-import WebAssembly."
            ),
            "history": (
                "Launched by Espressif in 2016 around dual-core Tensilica Xtensa LX6/LX7 processors with "
                "integrated 2.4 GHz Wi-Fi and Bluetooth Low Energy radios, the ESP32 became the de facto "
                "wireless IoT microcontroller worldwide. Its mixed 16-bit and 24-bit instruction encoding "
                "packs dense radio and sensor logic into tiny IRAM budgets."
            ),
            "instructions": (
                "Use Left/Right arrows (or A/D) to tune Wi-Fi Channels 1 to 13, Up/Down (or W/S) to adjust "
                "receiver gain, press Space to inject a SweynTooth/KNOB exploit frame blocked by the radio "
                "firewall, or press keys 1-3 to switch Spectrum, Firewall, and Xtensa Register Lab."
            ),
            "runLabel": "Boot ESP32 Xtensa DevKit",
            "pulseLabel": "Inject Exploit Probe (Space)",
            "modelButtons": ["2.4 GHz RF Spectrum", "BLE/Wi-Fi Firewall", "Xtensa LX6/7 Regs"],
            "modelTags": ["ESP32 XTENSA (2.4 GHZ RF)", "ESP32 XTENSA (FIREWALL)", "XTENSA LX6/7 (REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (ESP32 Tensilica Xtensa LX6/LX7 DevKit)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "ESP32 (XTENSA LX6/LX7)",
            "gpuTag": "2.4 GHz Spectrum + Radio Guard",
            "audioTag": "SDR Chirp Synth 44.1 kHz",
            "defaultInput": "ESP32_XT",
            "inputLabel": "Arrows tune Wi-Fi Ch 1-13 & gain, Space injects firewall probe, keys 1-3 switch RF / Firewall / Regs",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 8. ATMEL / MICROCHIP AVR ATMEGA328P / ARDUINO UNO R3 (avr)
# =============================================================================

def _assemble_avr_arduino() -> bytes:
    """Assemble real 8-bit Harvard Atmel AVR ATmega328P OLED Arcade & PWM firmware.

    SRAM state @ 0x0100:
      0x0100: frame      0x0101: input_mask   0x0102: mode (0..2)
      0x0103: ship_x (12..108)                0x0104: ship_y (16..52)
      0x0105: laser_x    0x0106: laser_y      0x0107: laser_active
      0x0108: score      0x0109: prev_spc     0x010A: burst
      0x010B: pwm_duty (16..240)              0x010C: portb_leds
      0x010D: note_idx   0x010E: rng_state
      0x0110..0x0117: 4 asteroid (x, y) pairs updated live by lifted AVR CPU!
    """
    v = AvrAsm(origin=AVR_LOAD_VA)
    v.label("entry")
    # frame++
    v.lds(16, 0x0100).inc(16).sts(0x0100, 16)

    # mode = (input_mask >> 5) & 7; if >= 3 -> sub 3
    v.lds(17, 0x0101)
    v.lsr(17).lsr(17).lsr(17).lsr(17).lsr(17).andi(17, 7)
    v.cpi(17, 3).brlo("m_ok")
    v.subi(17, 3)
    v.label("m_ok")
    v.sts(0x0102, 17)

    # Space edge (bit 4) -> fire laser from (ship_x + 8, ship_y) & burst = 36
    v.lds(18, 0x0101).andi(18, 16)
    v.lds(19, 0x0109)
    v.sts(0x0109, 18)
    v.cpi(18, 0).breq("no_spc")
    v.cpi(19, 0).brne("no_spc")
    v.lds(20, 0x0103).subi(20, (-8) & 0xFF).sts(0x0105, 20)
    v.lds(20, 0x0104).sts(0x0106, 20)
    v.ldi(20, 1).sts(0x0107, 20)
    v.ldi(20, 36).sts(0x010A, 20)
    v.rjmp("after_spc")

    v.label("no_spc")
    v.lds(20, 0x010A).cpi(20, 0).breq("after_spc")
    v.dec(20).sts(0x010A, 20)

    v.label("after_spc")
    # Steer ship_x (Left/Right) and ship_y (Up/Down), or gentle autonomous dodge when idle
    v.lds(21, 0x0101).andi(21, 15)
    v.cpi(21, 0).brne("manual_steer")
    # Autonomous attract weave: ship_y oscillates smoothly, fires periodically
    v.lds(22, 0x0100).andi(22, 31)
    v.cpi(22, 16).brlo("ay_up")
    v.ldi(23, 31).sub(23, 22).mov(22, 23)
    v.label("ay_up")
    v.lsl(22).subi(22, (-18) & 0xFF).sts(0x0104, 22)
    v.lds(22, 0x0100).andi(22, 31).brne("steer_done")
    v.lds(20, 0x0103).subi(20, (-8) & 0xFF).sts(0x0105, 20)
    v.lds(20, 0x0104).sts(0x0106, 20)
    v.ldi(20, 1).sts(0x0107, 20)
    v.rjmp("steer_done")

    v.label("manual_steer")
    v.lds(22, 0x0103)
    v.lds(21, 0x0101).andi(21, 1).breq("chk_r")
    v.cpi(22, 14).brlo("chk_r").subi(22, 3)
    v.label("chk_r")
    v.lds(21, 0x0101).andi(21, 2).breq("st_x")
    v.cpi(22, 100).brsh("st_x").subi(22, (-3) & 0xFF)
    v.label("st_x")
    v.sts(0x0103, 22)

    v.lds(22, 0x0104)
    v.lds(21, 0x0101).andi(21, 4).breq("chk_dn")
    v.cpi(22, 18).brlo("chk_dn").subi(22, 2)
    v.label("chk_dn")
    v.lds(21, 0x0101).andi(21, 8).breq("st_y")
    v.cpi(22, 50).brsh("st_y").subi(22, (-2) & 0xFF)
    v.label("st_y")
    v.sts(0x0104, 22)

    v.label("steer_done")
    # Advance laser bolt
    v.lds(20, 0x0107).cpi(20, 0).breq("ast_step")
    v.lds(21, 0x0105).subi(21, (-6) & 0xFF)
    v.cpi(21, 124).brlo("las_ok")
    v.ldi(20, 0).sts(0x0107, 20)
    v.rjmp("ast_step")
    v.label("las_ok")
    v.sts(0x0105, 21)

    # Advance 4 asteroids in SRAM 0x0110..0x0117 & check laser hit -> score++!
    v.label("ast_step")
    v.lds(26, 0x010E)          # rng_state
    v.ldi(27, 37).add(26, 27).eor(26, 16).sts(0x010E, 26)
    for k in range(4):
        ax_addr = 0x0110 + k * 2
        ay_addr = ax_addr + 1
        v.lds(22, ax_addr)
        v.subi(22, 2 + (k & 1))
        v.cpi(22, 8).brsh(f"ak_ok_{k}")
        v.ldi(22, 122)
        v.mov(23, 26).subi(23, (-(k * 11)) & 0xFF).andi(23, 31).subi(23, (-18) & 0xFF)
        v.sts(ay_addr, 23)
        v.label(f"ak_ok_{k}")
        v.sts(ax_addr, 22)
        # Check laser hit (|ax - lx| < 10 and |ay - ly| < 10)
        v.lds(20, 0x0107).cpi(20, 0).breq(f"ak_end_{k}")
        v.lds(23, 0x0105).sub(23, 22).subi(23, (-8) & 0xFF).cpi(23, 16).brsh(f"ak_end_{k}")
        v.lds(23, 0x0106).lds(24, ay_addr).sub(23, 24).subi(23, (-8) & 0xFF).cpi(23, 16).brsh(f"ak_end_{k}")
        v.ldi(22, 124).sts(ax_addr, 22)
        v.ldi(20, 0).sts(0x0107, 20)
        v.lds(24, 0x0108).inc(24).sts(0x0108, 24)
        v.label(f"ak_end_{k}")

    # Update Timer1 PWM duty & PORTB LEDs & note_idx
    v.lds(22, 0x0104).lsl(22).lsl(22).sts(0x010B, 22)
    v.mov(23, 16).lsr(23).lsr(23).andi(23, 0x3F).sts(0x010C, 23)
    v.mov(24, 16).lsr(24).lsr(24).lsr(24).lsr(24).lsr(24).andi(24, 7).sts(0x010D, 24)
    v.lds(24, 0x0108)
    v.ret()
    raw, _ = v.finish()
    return package_avr_fw_bin(raw, entry_va=AVR_LOAD_VA)


def build_avr_arduino_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Atmel AVR ATmega328P / Arduino Uno R3 OLED Arcade & PWM Lab zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_avr_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        fw = _assemble_avr_arduino()
        obj_sha = hashlib.sha256(fw).hexdigest()
        drv = load_driver_bytes(fw, name="avr_atmega328p.bin")
        res = lift_avr_driver(drv, prefix="av75", strict=True)
        assert len(res.unsupported) == 0, f"AVR lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "av75", "janus_avr_cpu_t", "c->pc", "uint32_t",
            "AVR_RET_SENTINEL", " && !c->halted",
            call_extra_init="    c->halted = 0;\n    c->sp = 0x08FEu;\n    avr_push16(c, (uint16_t)(AVR_RET_SENTINEL & 0xFFFFu));\n",
        )

        host_c = f'''
static uint8_t g_avr_sram[0x0900];
static janus_bus_t g_bus;
static janus_avr_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_avr_sram, 0, sizeof(g_avr_sram));
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_avr_sram), g_avr_sram, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_avr_sram[0x0103] = 24u;  /* ship_x */
    g_avr_sram[0x0104] = 34u;  /* ship_y */
    g_avr_sram[0x010E] = 0x5Au;
    g_avr_sram[0x0110] = 96u;  g_avr_sram[0x0111] = 24u;
    g_avr_sram[0x0112] = 114u; g_avr_sram[0x0113] = 36u;
    g_avr_sram[0x0114] = 74u;  g_avr_sram[0x0115] = 44u;
    g_avr_sram[0x0116] = 108u; g_avr_sram[0x0117] = 20u;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 261.63f; g_fcur[1] = 392.00f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_avr_sram[0x0101] = (uint8_t)(input_mask & 0xFFu);
    av75_call(&g_cpu, AV75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode  = (uint32_t)g_avr_sram[0x0102] % 3u;
    int32_t  sx    = (int32_t)g_avr_sram[0x0103];
    int32_t  sy    = (int32_t)g_avr_sram[0x0104];
    int32_t  lx    = (int32_t)g_avr_sram[0x0105];
    int32_t  ly    = (int32_t)g_avr_sram[0x0106];
    uint32_t lact  = (uint32_t)g_avr_sram[0x0107];
    uint32_t score = (uint32_t)g_avr_sram[0x0108];
    uint32_t burst = (uint32_t)g_avr_sram[0x010A];
    uint32_t pwm   = (uint32_t)g_avr_sram[0x010B];
    uint32_t portb = (uint32_t)g_avr_sram[0x010C];
    uint32_t ni    = (uint32_t)g_avr_sram[0x010D] & 7u;

    /* Iconic Deep-Teal Arduino Uno R3 PCB + Silver USB-B + ATmega328P DIP-28 */
    hw_vgrad(0, 0, 320, 180, 10, 48, 56, 6, 26, 32);
    fb_rect(0, 0, 320, 14, 6, 46, 54);
    fb_rect(0, 14, 320, 1, 56, 212, 206);
    hw_text_sh(8, 3, "ARDUINO UNO R3 / ATMEGA328P (HARVARD)", 196, 250, 246, 1);
    fb_text(274, 3, "AVR 8B", 92, 238, 224, 1);

    /* Deep-teal Arduino Uno PCB frame with black header bars */
    hw_rrect_shaded(6, 17, 200, 158, 5, 16, 114, 122, 10, 82, 90, 86, 206, 200);
    fb_rect(36, 18, 152, 4, 24, 26, 30);    /* Digital D0..D13 header */
    fb_rect(36, 170, 152, 4, 24, 26, 30);   /* Analog A0..A5 / Power header */
    /* Silver USB-B port on top-left */
    fb_rect(6, 22, 12, 24, 182, 188, 196);
    fb_rect_outline(6, 22, 12, 24, 96, 102, 110);
    /* Mounted SSD1306 OLED glass display (x=22..198, y=24..144) */
    fb_rect(22, 24, 176, 120, 4, 6, 12);
    fb_rect_outline(22, 24, 176, 120, 148, 168, 182);

    int32_t vx = 24, vy = 26, vw = 172, vh = 116;
    if (mode == 0u) {{
        /* Mode 0: Playable SSD1306 Dual-Zone (Yellow Top + Cyan Main) OLED Starfield Dodger */
        fb_rect(vx, vy, vw, 18, 8, 8, 6);
        fb_rect(vx, vy + 18, vw, vh - 18, 4, 10, 18);
        fb_rect(vx, vy + 18, vw, 1, 24, 42, 54);
        fb_text(vx + 4, vy + 5, "OLED DODGER  SCR:", 255, 224, 72, 1);
        fb_num(vx + 114, vy + 5, (int32_t)score, 255, 238, 112, 1);
        /* Scrolling starfield */
        for (int s = 0; s < 14; s++) {{
            int32_t stx = vx + ((170 - (int32_t)((g_frame_num * (uint32_t)(1 + (s & 1)) + (uint32_t)s * 29u) % 168u)));
            int32_t sty = vy + 22 + ((s * 17) % 88);
            fb_px(stx, sty, 52, 138, 174);
        }}
        /* Ship drawn from lifted AVR SRAM (sx, sy) */
        int32_t px = vx + (sx * 160) / 128;
        int32_t py = vy + 14 + (sy * 92) / 64;
        fb_rect(px - 4, py - 3, 10, 7, 72, 242, 255);
        fb_rect(px + 6, py - 1, 5, 3, 212, 252, 255);
        fb_rect(px - 7, py - 1, 3, 3, 255, 192, 68);
        /* Laser bolt */
        if (lact) {{
            int32_t lpx = vx + (lx * 160) / 128;
            int32_t lpy = vy + 14 + (ly * 92) / 64;
            fb_rect(lpx, lpy - 1, 10, 2, 255, 244, 112);
        }}
        /* 4 Asteroids from lifted AVR SRAM 0x0110..0x0117 */
        for (int k = 0; k < 4; k++) {{
            int32_t ax = vx + ((int32_t)g_avr_sram[0x0110 + k * 2] * 160) / 128;
            int32_t ay = vy + 14 + ((int32_t)g_avr_sram[0x0111 + k * 2] * 92) / 64;
            fb_circle(ax, ay, 5, 68, 224, 242, 0);
            fb_circle(ax, ay, 3, 44, 178, 206, 1);
        }}
        if (burst > 0u) fb_rect_outline(vx + 1, vy + 19, vw - 2, vh - 20, 255, 232, 92);
    }} else if (mode == 1u) {{
        /* Mode 1: 8x8 NeoPixel RGB Matrix & Timer1 PWM Waveform Scope */
        fb_rect(vx, vy, vw, vh, 8, 12, 18);
        fb_text(vx + 5, vy + 4, "8X8 NEOPIXEL & PWM", 118, 244, 238, 1);
        for (int row = 0; row < 8; row++) {{
            for (int col = 0; col < 8; col++) {{
                uint32_t ph = ((uint32_t)(row * 16 + col * 16) + g_frame_num * 3u + pwm) & 255u;
                uint8_t cr = (uint8_t)(80u + ((ph < 128u ? ph : (255u - ph)) * 170u) / 128u);
                uint8_t cg = (uint8_t)(60u + ((((ph + 85u) & 255u) < 128u ? ((ph + 85u) & 255u) : (255u - ((ph + 85u) & 255u))) * 180u) / 128u);
                uint8_t cb = (uint8_t)(90u + ((((ph + 170u) & 255u) < 128u ? ((ph + 170u) & 255u) : (255u - ((ph + 170u) & 255u))) * 160u) / 128u);
                fb_rect(vx + 6 + col * 9, vy + 18 + row * 9, 7, 7, cr, cg, cb);
            }}
        }}
        fb_text(vx + 86, vy + 20, "TIMER1 PWM", 255, 224, 112, 1);
        int32_t hi_w = 4 + (int32_t)((pwm * 24u) / 255u);
        for (int cyc = 0; cyc < 3; cyc++) {{
            int32_t bx = vx + 86 + cyc * 26;
            fb_rect(bx, vy + 38, hi_w, 2, 112, 248, 178);
            fb_rect(bx + hi_w, vy + 38, 2, 20, 112, 248, 178);
            fb_rect(bx + hi_w, vy + 58, 26 - hi_w, 2, 54, 148, 118);
        }}
        fb_text(vx + 86, vy + 72, "DUTY:", 168, 208, 218, 1);
        fb_num(vx + 122, vy + 72, (int32_t)((pwm * 100u) / 255u), 255, 224, 112, 1);
        fb_text(vx + 86, vy + 86, "PORTB:", 168, 208, 218, 1);
        hw_hex2(vx + 128, vy + 86, portb, 124, 244, 255);
    }} else {{
        /* Mode 2: ATmega328P 8-Bit Harvard Core (r0..r31, SREG, SP, PORTB) */
        hw_vgrad(vx, vy, vw, vh, 8, 22, 26, 12, 30, 36);
        fb_text(vx + 5, vy + 4, "ATMEGA328P 8B CORE", 118, 244, 238, 1);
        fb_text(vx + 5, vy + 18, "SREG:$", 164, 212, 218, 1); hw_hex2(vx + 44, vy + 18, g_cpu.sreg, 255, 224, 112);
        fb_text(vx + 70, vy + 18, "SP:$", 164, 212, 218, 1);   hw_hex4(vx + 96, vy + 18, g_cpu.sp, 124, 244, 255);
        for (int i = 0; i < 12; i++) {{
            int32_t rx = vx + 5 + (i % 3) * 56, ry = vy + 34 + (i / 3) * 14;
            fb_text(rx, ry, "R", 142, 212, 218, 1);
            fb_num(rx + 6, ry, 16 + i, 142, 212, 218, 1);
            hw_hex2(rx + 24, ry, g_cpu.r[16 + i], 232, 248, 246);
        }}
        fb_text(vx + 5, vy + 94, "PORTB PINS D8..D13:", 132, 245, 192, 1);
        for (int b = 0; b < 6; b++) {{
            p74_led(vx + 14 + b * 24, vy + 108, 3, 255, 196, 62, (portb & (1u << b)) ? 1 : 0);
        }}
    }}

    /* Lower Arduino Uno PCB Strip: 28-pin DIP ATmega328P + TX/RX/L/ON LEDs */
    fb_rect(22, 148, 176, 18, 12, 86, 94);
    fb_rect(30, 151, 74, 12, 24, 26, 30);
    fb_rect_outline(30, 151, 74, 12, 148, 156, 164);
    fb_text(36, 154, "ATMEGA328P", 198, 206, 214, 1);
    fb_text(112, 154, "L", 224, 242, 244, 1);  p74_led(124, 157, 2, 255, 192, 52, (portb & 1u) ? 1 : 0);
    fb_text(134, 154, "TX", 224, 242, 244, 1); p74_led(152, 157, 2, 255, 192, 52, lact ? 1 : 0);
    fb_text(162, 154, "ON", 224, 242, 244, 1); p74_led(182, 157, 2, 74, 252, 132, 1);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 10, 30, 36, 56, 196, 192);
    hw_text_sh(217, 22, "AVR ATMEGA", 118, 246, 238, 1);
    fb_rect(216, 31, 96, 1, 56, 196, 192);
    fb_text(217, 35, "16 MHZ RISC", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "SCORE:", 164, 202, 208, 1); fb_num(259, 68, (int32_t)score, 255, 224, 112, 1);
    fb_text(217, 80, "SHIP:", 164, 202, 208, 1);  fb_num(253, 80, sx, 124, 244, 255, 1);
    fb_text(217, 92, "PWM:", 164, 202, 208, 1);   fb_num(247, 92, (int32_t)pwm, 130, 245, 175, 1);
    fb_text(217, 104, "SREG:$", 164, 202, 208, 1); hw_hex2(255, 104, g_cpu.sreg, 252, 206, 98);
    fb_text(217, 116, "PORTB:", 164, 202, 208, 1); hw_hex2(259, 116, portb, 224, 238, 248);
    fb_text(217, 132, "ARROWS: FLY", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: FIRE", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: UNO MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 BOOTLOADER", 128, 238, 184, 1);

    /* AVR Timer1 Chiptune Arpeggiator & Laser SFX (smoothly filtered, DC-blocked, clean seam) */
    static const float ARP[8] = {{261.63f, 329.63f, 392.00f, 523.25f, 392.00f, 329.63f, 293.66f, 329.63f}};
    float f0 = ARP[ni] * (mode == 2u ? 1.122f : 1.0f);
    float f1 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.003f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.003f;
        if (burst >= 24u) {{ g_chime += 0.009f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99980f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (587.33f + 260.0f * g_chime) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.65f + fb_sinf(g_ph[0] * 18.849556f) * 0.18f;
        float v0 = s0 * 0.072f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.056f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.85f + ch, v0 * 0.85f + v1 + ch * 0.85f, 0.25f, 0.28f, 0.40f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("avr_atmega328p_arduino_uno", full_c, Path(out_wasm), td, "p75_avr")
        return {
            "key": "avr_atmega328p_arduino_uno",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Atmel AVR ATmega328P firmware ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "Arduino Uno R3 / Atmel AVR ATmega328P (Playable SSD1306 OLED & Timer1 PWM)",
            "desc": (
                f"Bare-metal clean-room 8-bit Harvard Atmel AVR ATmega328P firmware ({res.insn_count} AVR "
                f"instructions driving live OLED arcade physics, asteroid collision, Timer1 PWM duty, and "
                f"PORTB LEDs in AVR SRAM, {res.block_count} basic blocks, 0 unsupported) lifted strictly "
                f"via lift_avr_driver into zero-import WebAssembly."
            ),
            "history": (
                "Created by Alf-Egil Bogen and Vegard Wollan at the Norwegian Institute of Technology "
                "for Atmel in 1996, the 8-bit Harvard AVR RISC architecture gained 32 general-purpose "
                "registers and single-cycle execution, igniting the global open-hardware maker movement "
                "through the Arduino Uno ATmega328P and Arduboy handhelds."
            ),
            "instructions": (
                "Use Arrow keys or WASD to pilot the OLED starfighter (or watch autonomous attract mode), "
                "press Space to fire the pulse laser at incoming asteroids, or press keys 1-3 (or click "
                "below) to switch SSD1306 OLED Dodger, 8x8 NeoPixel & PWM Scope, and ATmega328P Core."
            ),
            "runLabel": "Boot Arduino Uno AVR",
            "pulseLabel": "Fire Laser / Pulse (Space)",
            "modelButtons": ["SSD1306 OLED Arcade", "8x8 NeoPixel & PWM", "ATmega328P Core"],
            "modelTags": ["ARDUINO UNO (OLED ARCADE)", "ARDUINO UNO (NEOPIXEL PWM)", "AVR ATMEGA328P (CORE)"],
            "credit": "JANUS-AOT Clean-Room Implementation (Atmel AVR ATmega328P / Arduino Uno R3)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "ARDUINO UNO (AVR ATMEGA328P)",
            "gpuTag": "SSD1306 OLED + 8x8 NeoPixel",
            "audioTag": "AVR Timer1 Chiptune 44.1 kHz",
            "defaultInput": "AVR_UNO",
            "inputLabel": "Arrows/WASD fly OLED ship, Space fires laser, keys 1-3 switch OLED Arcade / NeoPixel PWM / AVR Core",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 9. MICROCHIP PIC18F4550 PICDEM 2 PLUS INDUSTRIAL BENCH (pic18)
# =============================================================================

def _assemble_pic18_picdem() -> bytes:
    """Assemble real 8-bit Microchip PIC18 PICDEM 2 Plus LCD, Stepper & ECCP PWM firmware.

    Access Bank RAM (0x10..0x2F):
      0x10: frame      0x11: input_mask   0x12: mode (0..2)
      0x13: duty (16..240)                0x14: adc_val (0..255)
      0x15: portb_leds (4-bit RB0..RB3)   0x16: prev_spc
      0x17: burst      0x18: step_phase   0x19: note_idx
      0x1A: dir_flag   0x1B: temp_reg
    """
    p = Pic18Asm(origin=PIC18_LOAD_VA)
    p.label("entry")
    # frame++
    p.incf(0x10, d=1, a=0)

    # mode = (input_mask >> 5) & 7 (using 3x rrncf + 2x rrncf)
    p.movf(0x11, d=0, a=0).movwf(0x1B, a=0)
    for _ in range(5):
        p.rrncf(0x1B, d=1, a=0)
    p.movf(0x1B, d=0, a=0).andlw(0x07).movwf(0x12, a=0)
    p.movlw(3).cpfslt(0x12, a=0)
    p.bra("m_sub")
    p.bra("m_ok")
    p.label("m_sub")
    p.movlw(3).subwf(0x12, d=1, a=0)
    p.label("m_ok")

    # Space edge (bit 4) -> toggle stepper direction & burst = 36
    p.movf(0x11, d=0, a=0).andlw(0x10).movwf(0x1B, a=0)
    p.movf(0x16, d=0, a=0).movwf(0x1C, a=0)
    p.movf(0x1B, d=0, a=0).movwf(0x16, a=0)
    p.movf(0x1B, d=0, a=0).bz("no_spc")
    p.movf(0x1C, d=0, a=0).bnz("no_spc")
    p.movlw(1).xorwf(0x1A, d=1, a=0)
    p.movlw(36).movwf(0x17, a=0)
    p.bra("after_spc")

    p.label("no_spc")
    p.movf(0x17, d=0, a=0).bz("after_spc")
    p.decf(0x17, d=1, a=0)

    p.label("after_spc")
    # Left/Right adjust ECCP PWM duty (0x13, 16..240)
    p.movf(0x11, d=0, a=0).andlw(0x01).bz("chk_r")
    p.movlw(20).cpfsgt(0x13, a=0)
    p.bra("chk_ud")
    p.movlw(4).subwf(0x13, d=1, a=0)
    p.bra("chk_ud")

    p.label("chk_r")
    p.movf(0x11, d=0, a=0).andlw(0x02).bz("chk_ud")
    p.movlw(236).cpfslt(0x13, a=0)
    p.bra("chk_ud")
    p.movlw(4).addwf(0x13, d=1, a=0)

    p.label("chk_ud")
    # Up/Down adjust ADC trimpot (0x14) or smooth auto-sweep when idle
    p.movf(0x11, d=0, a=0).andlw(0x0C).bz("adc_auto")
    p.movf(0x11, d=0, a=0).andlw(0x04).bz("chk_dn")
    p.movlw(5).addwf(0x14, d=1, a=0)
    p.bra("stepper")
    p.label("chk_dn")
    p.movlw(5).subwf(0x14, d=1, a=0)
    p.bra("stepper")

    p.label("adc_auto")
    p.movlw(2).addwf(0x14, d=1, a=0)

    # Update 4-LED RB0..RB3 stepper pattern & note_idx
    p.label("stepper")
    p.movf(0x1A, d=0, a=0).bnz("step_rev")
    p.incf(0x18, d=1, a=0)
    p.bra("step_led")
    p.label("step_rev")
    p.decf(0x18, d=1, a=0)

    p.label("step_led")
    p.movf(0x18, d=0, a=0).movwf(0x1B, a=0)
    p.rrncf(0x1B, d=1, a=0).rrncf(0x1B, d=1, a=0).rrncf(0x1B, d=1, a=0)
    p.movf(0x1B, d=0, a=0).andlw(0x03).movwf(0x1C, a=0)
    # Build 1-hot bit mask in 0x15
    p.movlw(1).movwf(0x15, a=0)
    p.movf(0x1C, d=0, a=0).bz("led_done")
    p.label("led_sh")
    p.rlncf(0x15, d=1, a=0)
    p.decf(0x1C, d=1, a=0).bnz("led_sh")
    p.label("led_done")

    # note_idx = (frame >> 5) & 7
    p.movf(0x10, d=0, a=0).movwf(0x1B, a=0)
    for _ in range(5):
        p.rrncf(0x1B, d=1, a=0)
    p.movf(0x1B, d=0, a=0).andlw(0x07).movwf(0x19, a=0)
    p.movf(0x13, d=0, a=0)
    p.return_()
    raw, _ = p.finish()
    return package_pic18_fw_bin(raw, entry_va=PIC18_LOAD_VA)


def build_pic18_picdem_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Microchip PIC18F4550 PICDEM 2 Plus Industrial Lab zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_pic18_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        fw = _assemble_pic18_picdem()
        obj_sha = hashlib.sha256(fw).hexdigest()
        drv = load_driver_bytes(fw, name="pic18_picdem.bin")
        res = lift_pic18_driver(drv, prefix="pi75", strict=True)
        assert len(res.unsupported) == 0, f"PIC18 lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "pi75", "janus_pic18_cpu_t", "c->pc", "uint32_t",
            "PIC18_RET_SENTINEL", " && !c->halted",
            call_extra_init="    c->halted = 0;\n    c->stkp = 1u;\n    c->hw_stack[0] = PIC18_RET_SENTINEL;\n",
        )

        host_c = f'''
static uint8_t g_pic_ram[0x1000];
static janus_bus_t g_bus;
static janus_pic18_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_pic_ram, 0, sizeof(g_pic_ram));
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_pic_ram), g_pic_ram, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_pic_ram[0x13] = 128u; /* initial 50% PWM duty */
    g_pic_ram[0x14] = 96u;  /* initial ADC trimpot */
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 293.66f; g_fcur[1] = 440.00f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_pic_ram[0x11] = (uint8_t)(input_mask & 0xFFu);
    pi75_call(&g_cpu, PI75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode  = (uint32_t)g_pic_ram[0x12] % 3u;
    uint32_t duty  = (uint32_t)g_pic_ram[0x13];
    uint32_t adc   = (uint32_t)g_pic_ram[0x14];
    uint32_t leds  = (uint32_t)g_pic_ram[0x15];
    uint32_t burst = (uint32_t)g_pic_ram[0x17];
    uint32_t sph   = (uint32_t)g_pic_ram[0x18];
    uint32_t ni    = (uint32_t)g_pic_ram[0x19] & 7u;
    uint32_t rev   = (uint32_t)g_pic_ram[0x1A] & 1u;

    /* Unmistakable Ruby-Red Microchip PICDEM 2 Plus Development Board */
    hw_vgrad(0, 0, 320, 180, 44, 14, 18, 22, 8, 12);
    fb_rect(0, 0, 320, 14, 42, 12, 18);
    fb_rect(0, 14, 320, 1, 224, 72, 82);
    hw_text_sh(8, 3, "MICROCHIP PICDEM 2 PLUS (PIC18F4550)", 255, 222, 226, 1);
    fb_text(274, 3, "PIC18", 255, 138, 146, 1);

    /* Ruby-red PCB frame */
    hw_rrect_shaded(6, 17, 200, 158, 5, 142, 24, 34, 96, 16, 24, 212, 88, 96);
    fb_rect(10, 21, 192, 126, 22, 10, 14);
    fb_rect_outline(10, 21, 192, 126, 192, 164, 96);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: Backlit Yellow-Green 16x2 HD44780 Character LCD + Servo Dial + RB0..3 LEDs */
        fb_rect(vx, vy, vw, vh, 54, 14, 20);
        /* HD44780 16x2 Yellow-Green Backlit LCD Module (brightens on Space direction-reverse burst) */
        fb_rect(vx + 6, vy + 6, vw - 12, 42, 28, 32, 26);
        fb_rect(vx + 10, vy + 10, vw - 20, 34, burst > 0u ? 196 : 158, burst > 0u ? 236 : 198, burst > 0u ? 84 : 54);
        fb_rect_outline(vx + 10, vy + 10, vw - 20, 34, 72, 98, 24);
        fb_text(vx + 15, vy + 15, rev ? "PIC18F4550 REV  " : "PIC18F4550 FWD  ", 24, 42, 14, 1);
        fb_text(vx + 15, vy + 29, "PWM:", 24, 42, 14, 1);
        fb_num(vx + 43, vy + 29, (int32_t)((duty * 100u) / 255u), 24, 42, 14, 1);
        fb_text(vx + 66, vy + 29, "% ADC:", 24, 42, 14, 1);
        fb_num(vx + 106, vy + 29, (int32_t)(adc * 4u), 24, 42, 14, 1);

        /* ECCP Stepper / Servo Rotor Dial */
        int32_t cx = vx + 54, cy = vy + 86;
        fb_circle(cx, cy, 26, 32, 24, 28, 1);
        fb_circle(cx, cy, 26, 212, 178, 86, 0);
        float ang = (float)sph * 0.049087f;
        int32_t nx = cx + (int32_t)(21.0f * fb_cosf(ang));
        int32_t ny = cy + (int32_t)(21.0f * fb_sinf(ang));
        fb_line(cx, cy, nx, ny, 255, 224, 92, 0);
        fb_circle(cx, cy, 4, 224, 186, 72, 1);
        fb_text(vx + 18, vy + 114, "ECCP SERVO", 246, 218, 142, 1);

        /* Brass Piezo Sounder Disc & 4 RB0..RB3 Bar LEDs */
        int32_t px = vx + 144, py = vy + 82;
        fb_circle(px, py, 18, 218, 182, 74, 1);
        fb_circle(px, py, 11 + (burst > 0u ? 2 : 0), 246, 232, 178, 1);
        fb_circle(px, py, 4, 168, 134, 48, 1);
        fb_text(vx + 124, vy + 104, "PIEZO", 246, 218, 142, 1);
        for (int b = 0; b < 4; b++) {{
            p74_led(vx + 112 + b * 18, vy + 58, 3, 255, 68, 68, (leds & (1u << b)) ? 1 : 0);
        }}
    }} else if (mode == 1u) {{
        /* Mode 1: 4-Channel Logic Analyzer & ECCP H-Bridge PWM Scope */
        fb_rect(vx, vy, vw, vh, 12, 14, 22);
        fb_text(vx + 6, vy + 5, "ECCP H-BRIDGE & LOGIC", 255, 198, 124, 1);
        static const char *CH[4] = {{"RB0 ","RB1 ","ECCP","ADC "}};
        for (int ch = 0; ch < 4; ch++) {{
            int32_t ly = vy + 22 + ch * 24;
            fb_text(vx + 6, ly + 4, CH[ch], 224, 196, 178, 1);
            for (int x = 0; x < 34; x++) {{
                int hi = 0;
                if (ch < 2) hi = (int)(((sph + (uint32_t)x * 2u + (uint32_t)ch * 8u) >> 3) & 1u);
                else if (ch == 2) hi = ((x % 10) < (int)(1 + (duty * 9u) / 255u));
                else hi = (((x * 5 + (int)adc) & 15) > 7);
                fb_rect(vx + 38 + x * 4, ly + (hi ? 0 : 10), 4, 2, hi ? 255 : 92, hi ? 132 + ch * 32 : 44, hi ? 112 + ch * 36 : 56);
            }}
        }}
    }} else {{
        /* Mode 2: PIC18 Core (WREG, BSR, STATUS, FSR0..2, 31-Level Hardware Stack) */
        hw_vgrad(vx, vy, vw, vh, 24, 10, 14, 34, 14, 20);
        fb_text(vx + 6, vy + 5, "PIC18 HARVARD CORE", 255, 192, 198, 1);
        fb_text(vx + 6, vy + 20, "WREG:$", 224, 182, 188, 1);   hw_hex2(vx + 46, vy + 20, g_cpu.wreg, 255, 224, 112);
        fb_text(vx + 74, vy + 20, "BSR:$", 224, 182, 188, 1);   hw_hex2(vx + 108, vy + 20, g_cpu.bsr, 124, 244, 255);
        fb_text(vx + 6, vy + 34, "STAT:$", 224, 182, 188, 1);   hw_hex2(vx + 46, vy + 34, g_cpu.status, 130, 245, 175);
        fb_text(vx + 74, vy + 34, "STKP:", 224, 182, 188, 1);   fb_num(vx + 108, vy + 34, (int32_t)g_cpu.stkp, 255, 224, 112, 1);
        fb_text(vx + 6, vy + 52, "ACCESS BANK [0x10..0x17]:", 255, 212, 132, 1);
        for (int i = 0; i < 8; i++) {{
            int32_t rx = vx + 6 + (i & 3) * 45, ry = vy + 66 + (i >> 2) * 16;
            hw_hex2(rx, ry, 0x10u + (uint32_t)i, 196, 152, 158);
            fb_text(rx + 12, ry, ":", 196, 152, 158, 1);
            hw_hex2(rx + 18, ry, g_pic_ram[0x10 + i], 244, 248, 252);
        }}
        fb_text(vx + 6, vy + 104, "31-LEVEL HW CALL STACK", 130, 245, 175, 1);
    }}

    /* Lower PICDEM PCB Strip: 40-pin DIP PIC18F4550 + Red Power LED */
    fb_rect(10, 150, 192, 21, 96, 16, 24);
    fb_rect_outline(10, 150, 192, 21, 198, 92, 98);
    fb_rect(18, 154, 86, 13, 24, 26, 30);
    fb_rect_outline(18, 154, 86, 13, 162, 166, 172);
    fb_text(26, 157, "PIC18F4550", 214, 218, 224, 1);
    fb_text(112, 157, "RB0-3", 246, 212, 216, 1);
    for (int b = 0; b < 4; b++) p74_led(152 + b * 11, 160, 2, 255, 76, 76, (leds & (1u << b)) ? 1 : 0);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 34, 12, 18, 212, 74, 86);
    hw_text_sh(217, 22, "PIC18F4550", 255, 186, 192, 1);
    fb_rect(216, 31, 96, 1, 212, 74, 86);
    fb_text(217, 35, "8B / 16B OP", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "PWM:", 208, 172, 178, 1);   fb_num(247, 68, (int32_t)((duty * 100u) / 255u), 255, 224, 112, 1);
    fb_text(217, 80, "ADC:", 208, 172, 178, 1);   fb_num(247, 80, (int32_t)(adc * 4u), 124, 244, 255, 1);
    fb_text(217, 92, "DIR:", 208, 172, 178, 1);   fb_text(247, 92, rev ? "REV" : "FWD", 130, 245, 175, 1);
    fb_text(217, 104, "WREG:$", 208, 172, 178, 1); hw_hex2(255, 104, g_cpu.wreg, 252, 206, 98);
    fb_text(217, 116, "LEDS:$", 208, 172, 178, 1); hw_hex2(255, 116, leds, 255, 112, 112);
    fb_text(217, 132, "ARROWS: PWM", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: DIR", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: PIC MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 OEM ROM", 128, 238, 184, 1);

    /* Warm Brass Piezo & Stepper Pulse Synth */
    static const float ARP[8] = {{293.66f, 329.63f, 392.00f, 440.00f, 392.00f, 349.23f, 329.63f, 293.66f}};
    float f0 = ARP[ni] * (rev ? 0.89f : 1.0f);
    float f1 = f0 * 1.334f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.5f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.070f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.054f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.86f + ch, v0 * 0.86f + v1 + ch * 0.86f, 0.28f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("pic18_picdem_industrial_lab", full_c, Path(out_wasm), td, "p75_pic18")
        return {
            "key": "pic18_picdem_industrial_lab",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Microchip PIC18 firmware ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "Microchip PICDEM 2 Plus / PIC18F4550 (8-Bit MCU, HD44780 LCD & ECCP PWM)",
            "desc": (
                f"Bare-metal clean-room Microchip PIC18 firmware ({res.insn_count} 16-bit PIC18 "
                f"instructions driving live Access Bank registers, 16x2 HD44780 LCD telemetry, RB0..RB3 "
                f"stepper LEDs, and ECCP PWM duty, {res.block_count} basic blocks, 0 unsupported) lifted "
                f"strictly via lift_pic18_driver into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Microchip Technology in 2000 as the high-performance 8-bit Harvard "
                "evolution of the PIC architecture, the PIC18 family added a 16-bit instruction word, "
                "31-level hardware call stack, Access Bank addressing, and ECCP motor-control peripherals "
                "deployed in billions of industrial sensors, HVAC controllers, and laboratory boards."
            ),
            "instructions": (
                "Use Left/Right arrows (or A/D) to adjust ECCP PWM duty cycle, Up/Down (or W/S) to sweep "
                "the 10-bit ADC trimpot, press Space to reverse stepper direction and ping the brass piezo, "
                "or press keys 1-3 to switch PICDEM Bench, ECCP Logic Scope, and PIC18 Core."
            ),
            "runLabel": "Boot Microchip PIC18 Lab",
            "pulseLabel": "Reverse Stepper / Piezo (Space)",
            "modelButtons": ["PICDEM LCD & Servo", "ECCP PWM Logic Scope", "PIC18 Harvard Core"],
            "modelTags": ["PIC18F4550 (PICDEM BENCH)", "PIC18F4550 (ECCP LOGIC)", "PIC18 (HARVARD CORE)"],
            "credit": "JANUS-AOT Clean-Room Implementation (Microchip PIC18F4550 PICDEM 2 Plus)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "PICDEM 2 PLUS (PIC18F4550)",
            "gpuTag": "HD44780 LCD + ECCP Servo PWM",
            "audioTag": "Brass Piezo Synth 44.1 kHz",
            "defaultInput": "PIC18_LAB",
            "inputLabel": "Arrows tune PWM/ADC, Space reverses stepper & pings piezo, keys 1-3 switch PICDEM / Logic / Core",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 10. INFINEON TRICORE AURIX AUTOMOTIVE ECU & RAIL ETCS (tricore ELF32)
# =============================================================================

def _assemble_tricore_aurix() -> bytes:
    """Assemble real 32-bit Infineon TriCore AURIX Automotive ECU & Rail ETCS firmware.

    Split Data (d0..d15) / Address (a0..a15) calling convention:
      a4 = DSPR state base (0xD0000000), d4 = input_mask:
      [a4 + 0x00] frame       [a4 + 0x04] mode (0=ECU, 1=Rail ETCS, 2=Lockstep Regs)
      [a4 + 0x08] rpm (900..8200)       [a4 + 0x0C] gear (1..6)
      [a4 + 0x10] boost_psi (0..28)     [a4 + 0x14] throttle (0..100)
      [a4 + 0x18] burst (launch/brake)  [a4 + 0x1C] prev_spc
      [a4 + 0x20] train_kph (40..300)   [a4 + 0x24] perm_kph (permitted ETCS ceiling)
      [a4 + 0x28] can_crc               [a4 + 0x2C] note_idx
      [a4 + 0x30] ebrake_active
    """
    tc = TriCoreAsm(origin=TRICORE_DEFAULT_BASE)
    S = 4       # a4 = state base
    INP = 4     # d4 = input_mask

    tc.label("entry")
    # frame++
    tc.ld_w(0, S, 0x00).addi(0, 0, 1).st_w(S, 0x00, 0)

    # mode = (d4 >> 5) & 7; clamp % 3
    tc.mov_i(5, -5).sh(1, INP, 5)          # logical right shift by 5
    tc.mov_i(5, 7).and_(1, 1, 5)
    tc.mov_i(5, 3).jlt(1, 5, "m_ok")
    tc.addi(1, 1, -3)
    tc.label("m_ok")
    tc.st_w(S, 0x04, 1)

    # Space edge (bit 4) -> Launch Control / ETCS Emergency Brake test (burst = 40)
    tc.mov_i(5, 16).and_(2, INP, 5)
    tc.ld_w(3, S, 0x1C)
    tc.st_w(S, 0x1C, 2)
    tc.mov_i(5, 0).jeq(2, 5, "no_spc")
    tc.jne(3, 5, "no_spc")
    tc.mov_i(6, 40).st_w(S, 0x18, 6)
    tc.j("after_spc")

    tc.label("no_spc")
    tc.ld_w(6, S, 0x18)
    tc.mov_i(5, 0).jeq(6, 5, "after_spc")
    tc.addi(6, 6, -1).st_w(S, 0x18, 6)

    tc.label("after_spc")
    # RPM & Throttle physics (d6 = burst, d7 = rpm, d8 = gear)
    tc.ld_w(7, S, 0x08)
    tc.ld_w(8, S, 0x0C)
    tc.ld_w(6, S, 0x18)

    # Left/Right shift gear (1..6)
    tc.mov_i(5, 1).and_(9, INP, 5)
    tc.mov_i(5, 0).jeq(9, 5, "chk_r")
    tc.mov_i(5, 2).jlt(8, 5, "gear_ok")
    tc.addi(8, 8, -1)
    tc.j("gear_ok")
    tc.label("chk_r")
    tc.mov_i(5, 2).and_(9, INP, 5)
    tc.mov_i(5, 0).jeq(9, 5, "gear_ok")
    tc.mov_i(5, 6).jge(8, 5, "gear_ok")
    tc.addi(8, 8, 1)
    tc.label("gear_ok")
    tc.st_w(S, 0x0C, 8)

    # Up/Down throttle/brake OR autonomous rev sweep + launch control burst
    tc.mov_i(5, 4).and_(9, INP, 5)
    tc.mov_i(5, 0).jeq(9, 5, "chk_brk")
    tc.addi(7, 7, 140)
    tc.j("rpm_clamp")
    tc.label("chk_brk")
    tc.mov_i(5, 8).and_(9, INP, 5)
    tc.mov_i(5, 0).jeq(9, 5, "rpm_auto")
    tc.addi(7, 7, -160)
    tc.j("rpm_clamp")

    tc.label("rpm_auto")
    tc.mov_i(5, 0).jeq(6, 5, "rpm_cruise")
    tc.addi(7, 7, 180)
    tc.j("rpm_clamp")
    tc.label("rpm_cruise")
    # Smooth sporty rev cycle 2200 -> 7400 then shift
    tc.addi(7, 7, 55)
    tc.mov_i(5, 7400).jlt(7, 5, "rpm_clamp")
    tc.mov_i(7, 2400)
    tc.addi(8, 8, 1)
    tc.mov_i(5, 7).jlt(8, 5, "g_wrap_ok")
    tc.mov_i(8, 1)
    tc.label("g_wrap_ok")
    tc.st_w(S, 0x0C, 8)

    tc.label("rpm_clamp")
    tc.mov_i(5, 900).jge(7, 5, "rpm_hi")
    tc.mov_i(7, 900)
    tc.label("rpm_hi")
    tc.mov_i(5, 8200).jlt(7, 5, "rpm_done")
    tc.mov_i(7, 8200)
    tc.label("rpm_done")
    tc.st_w(S, 0x08, 7)

    # boost_psi = ((rpm - 900) >> 8) + (burst ? 6 : 0)
    tc.addi(9, 7, -900)
    tc.mov_i(5, -8).sh(9, 9, 5)
    tc.mov_i(5, 0).jeq(6, 5, "no_bboost")
    tc.addi(9, 9, 6)
    tc.label("no_bboost")
    tc.st_w(S, 0x10, 9)

    # Rail ETCS Level 2 speed supervision: perm_kph = 240, train_kph tracks rpm/30
    tc.mov_i(10, 240).st_w(S, 0x24, 10)
    tc.mov_i(5, -5).sh(11, 7, 5)           # rpm / 32 (28..256 kph)
    tc.mov_i(12, 0)                        # ebrake = 0
    tc.mov_i(5, 0).jeq(6, 5, "etcs_chk")
    tc.mov_i(12, 1)                        # Space activates ETCS emergency brake test
    tc.label("etcs_chk")
    tc.jlt(11, 10, "etcs_ok")
    tc.mov_i(12, 1)
    tc.label("etcs_ok")
    tc.st_w(S, 0x20, 11)
    tc.st_w(S, 0x30, 12)

    # CAN-FD 32-bit telemetry CRC word via TriCore MUL + XOR
    tc.mul(13, 7, 8)
    tc.xor(13, 13, 0)
    tc.st_w(S, 0x28, 13)

    # note_idx = (frame >> 5) & 7
    tc.mov_i(5, -5).sh(14, 0, 5)
    tc.mov_i(5, 7).and_(14, 14, 5)
    tc.st_w(S, 0x2C, 14)

    tc.mov_r(2, 7)
    tc.ret()
    raw, _ = tc.build()
    return package_tricore_elf(raw, entry_va=TRICORE_DEFAULT_BASE)


def build_tricore_aurix_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Infineon TriCore AURIX Automotive ECU & Rail ETCS Console zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_tricore_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        elf = _assemble_tricore_aurix()
        obj_sha = hashlib.sha256(elf).hexdigest()
        drv = load_driver_bytes(elf, name="tricore_aurix_ecu.elf")
        res = lift_tricore_driver(drv, prefix="tc75", strict=True)
        assert len(res.unsupported) == 0, f"TriCore lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "tc75", "janus_tricore_cpu_t", "c->pc", "uint32_t",
            "TRICORE_RET_SENTINEL", " && !c->halted",
            call_extra_init="    c->halted = 0u;\n    c->a[11] = TRICORE_RET_SENTINEL;\n",
            bb_pat="bb",
        )

        host_c = f'''
static uint8_t g_tc_dspr[0x1000];
static janus_bus_t g_bus;
static janus_tricore_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

static uint32_t tc_rd32(uint32_t off) {{
    return (uint32_t)g_tc_dspr[off] | ((uint32_t)g_tc_dspr[off + 1u] << 8)
         | ((uint32_t)g_tc_dspr[off + 2u] << 16) | ((uint32_t)g_tc_dspr[off + 3u] << 24);
}}
static void tc_wr32(uint32_t off, uint32_t v) {{
    g_tc_dspr[off] = (uint8_t)v; g_tc_dspr[off + 1u] = (uint8_t)(v >> 8);
    g_tc_dspr[off + 2u] = (uint8_t)(v >> 16); g_tc_dspr[off + 3u] = (uint8_t)(v >> 24);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_tc_dspr, 0, sizeof(g_tc_dspr));
    janus_bus_map(&g_bus, 0xD0000000u, sizeof(g_tc_dspr), g_tc_dspr, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    tc_wr32(0x08u, 2600u); /* rpm */
    tc_wr32(0x0Cu, 2u);    /* gear */
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 146.83f; g_fcur[1] = 220.00f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.a[4] = 0xD0000000u;
    g_cpu.a[10] = 0xD0000E00u;
    g_cpu.d[4] = input_mask;
    tc75_call(&g_cpu, TC75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode   = tc_rd32(0x04u) % 3u;
    uint32_t rpm    = tc_rd32(0x08u);
    uint32_t gear   = tc_rd32(0x0Cu);
    uint32_t boost  = tc_rd32(0x10u);
    uint32_t burst  = tc_rd32(0x18u);
    uint32_t kph    = tc_rd32(0x20u);
    uint32_t perm   = tc_rd32(0x24u);
    uint32_t crc    = tc_rd32(0x28u);
    uint32_t ni     = tc_rd32(0x2Cu) & 7u;
    uint32_t ebrk   = tc_rd32(0x30u);

    /* Dark-Carbon Brushed Aluminum Infineon TriCore AURIX Cockpit Cluster */
    hw_vgrad(0, 0, 320, 180, 22, 24, 30, 10, 12, 16);
    fb_rect(0, 0, 320, 14, 18, 20, 26);
    fb_rect(0, 14, 320, 1, 242, 138, 46);
    hw_text_sh(8, 3, "TRICORE AURIX TC397 (ECU + RAIL ETCS)", 255, 224, 186, 1);
    fb_text(272, 3, "ASIL-D", 255, 162, 74, 1);

    hw_rrect_shaded(6, 17, 200, 158, 5, 48, 52, 60, 26, 28, 34, 96, 104, 118);
    fb_rect(10, 21, 192, 126, 8, 10, 14);
    fb_rect_outline(10, 21, 192, 126, 214, 124, 48);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: Automotive ECU Digital Tachometer, Turbo Boost & CAN-FD Cluster */
        hw_vgrad(vx, vy, vw, vh, 10, 12, 18, 18, 14, 14);
        int32_t cx = vx + 66, cy = vy + 66;
        fb_circle(cx, cy, 46, 20, 24, 32, 1);
        fb_circle(cx, cy, 46, 128, 138, 156, 0);
        /* Tachometer arc ticks 0..8k RPM (redline >= 6800) */
        for (int t = 0; t <= 16; t++) {{
            float a = 2.356f + (float)t * 0.2945f;
            int32_t x0 = cx + (int32_t)(38.0f * fb_cosf(a)), y0 = cy + (int32_t)(38.0f * fb_sinf(a));
            int32_t x1 = cx + (int32_t)(44.0f * fb_cosf(a)), y1 = cy + (int32_t)(44.0f * fb_sinf(a));
            fb_line(x0, y0, x1, y1, t >= 13 ? 255 : 214, t >= 13 ? 64 : 224, t >= 13 ? 64 : 238, 0);
        }}
        float na = 2.356f + ((float)rpm / 8200.0f) * 4.712f;
        fb_line(cx, cy, cx + (int32_t)(36.0f * fb_cosf(na)), cy + (int32_t)(36.0f * fb_sinf(na)), 255, 118, 52, 0);
        fb_circle(cx, cy, 6, 242, 152, 68, 1);
        fb_num(cx - 14, cy + 16, (int32_t)rpm, 255, 232, 142, 1);
        fb_text(cx - 10, cy + 26, "RPM", 168, 182, 204, 1);

        /* Right sub-display: Gear + Boost + Launch Pill */
        fb_rect(vx + 124, vy + 18, 58, 42, 16, 20, 28);
        fb_rect_outline(vx + 124, vy + 18, 58, 42, 232, 138, 54);
        fb_text(vx + 130, vy + 22, "GEAR", 174, 188, 208, 1);
        fb_num(vx + 146, vy + 36, (int32_t)gear, 255, 224, 96, 2);
        fb_text(vx + 124, vy + 68, "BOOST PSI:", 174, 188, 208, 1);
        fb_rect(vx + 124, vy + 80, 58, 10, 22, 28, 38);
        int32_t bw = (int32_t)((boost * 56u) / 34u); if (bw > 56) bw = 56;
        fb_rect(vx + 125, vy + 81, bw, 8, burst > 0u ? 255 : 64, burst > 0u ? 112 : 212, burst > 0u ? 68 : 255);
        if (burst > 0u) {{
            fb_rect(vx + 122, vy + 98, 62, 14, 198, 52, 34);
            fb_text(vx + 126, vy + 102, "LAUNCH!", 255, 242, 132, 1);
        }} else {{
            fb_text(vx + 124, vy + 100, "CAN-FD OK", 118, 244, 168, 1);
        }}
        fb_text(vx + 6, vy + 4, "AURIX ECU CLUSTER", 255, 208, 142, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: European Rail ETCS Level 2 DMI Cab Signalling */
        fb_rect(vx, vy, vw, vh, 8, 18, 36);
        fb_text(vx + 6, vy + 4, "ETCS L2 CAB SIGNALLING", 142, 224, 255, 1);
        int32_t cx = vx + 66, cy = vy + 66;
        fb_circle(cx, cy, 44, 16, 28, 50, 1);
        fb_circle(cx, cy, 44, 112, 148, 192, 0);
        /* Permitted speed arc in amber/red */
        float pa = 2.356f + ((float)perm / 300.0f) * 4.712f;
        fb_circle(cx + (int32_t)(42.0f * fb_cosf(pa)), cy + (int32_t)(42.0f * fb_sinf(pa)), 3, 255, 198, 52, 1);
        float sa = 2.356f + ((float)kph / 300.0f) * 4.712f;
        fb_line(cx, cy, cx + (int32_t)(34.0f * fb_cosf(sa)), cy + (int32_t)(34.0f * fb_sinf(sa)), ebrk ? 255 : 232, ebrk ? 64 : 244, ebrk ? 64 : 255, 0);
        fb_num(cx - 12, cy + 16, (int32_t)kph, ebrk ? 255 : 132, ebrk ? 92 : 248, ebrk ? 92 : 255, 1);
        fb_text(cx - 12, cy + 26, "KM/H", 164, 192, 224, 1);
        fb_text(vx + 120, vy + 24, "V-PERM:", 164, 196, 228, 1);
        fb_num(vx + 126, vy + 36, (int32_t)perm, 255, 214, 96, 2);
        fb_rect(vx + 120, vy + 62, 62, 22, ebrk ? 176 : 24, ebrk ? 28 : 88, ebrk ? 32 : 54);
        fb_text(vx + 124, vy + 69, ebrk ? "EBRAKE!" : "SIL-4 OK", 255, 248, 244, 1);
        fb_text(vx + 120, vy + 94, "MA: 4.8KM", 132, 244, 196, 1);
    }} else {{
        /* Mode 2: TriCore Split Data (d0..d15) & Address (a0..a15) Lockstep Lab */
        hw_vgrad(vx, vy, vw, vh, 14, 16, 24, 22, 18, 22);
        fb_text(vx + 6, vy + 5, "TRICORE SPLIT D/A REGS", 255, 202, 132, 1);
        for (int i = 0; i < 4; i++) {{
            int32_t ry = vy + 20 + i * 22;
            fb_text(vx + 6, ry, "D", 255, 192, 102, 1); fb_num(vx + 12, ry, i * 2, 255, 192, 102, 1);
            hw_hex4(vx + 24, ry, g_cpu.d[i * 2] >> 16, 236, 242, 252);
            hw_hex4(vx + 52, ry, g_cpu.d[i * 2] & 0xFFFFu, 124, 244, 216);
            fb_text(vx + 96, ry, "A", 124, 218, 255, 1); fb_num(vx + 102, ry, (i == 0 ? 4 : (i == 1 ? 10 : (i == 2 ? 11 : 0))), 124, 218, 255, 1);
            uint32_t av = g_cpu.a[i == 0 ? 4 : (i == 1 ? 10 : (i == 2 ? 11 : 0))];
            hw_hex4(vx + 118, ry, av >> 16, 236, 242, 252);
            hw_hex4(vx + 146, ry, av & 0xFFFFu, 255, 212, 112);
        }}
        fb_text(vx + 6, vy + 108, "LOCKSTEP CHECKER: 0 ERR", 130, 245, 175, 1);
    }}

    /* Lower AURIX Cluster Bezel Strip: ASIL-D Badge + CAN-FD LEDs */
    fb_rect(10, 150, 192, 21, 30, 34, 42);
    fb_rect_outline(10, 150, 192, 21, 148, 98, 52);
    fb_rect(15, 154, 44, 13, 186, 86, 28);
    fb_text(19, 157, "AURIX", 255, 248, 238, 1);
    fb_text(66, 157, "CAN-FD", 196, 206, 220, 1);
    p74_led(112, 160, 2, 74, 248, 146, (g_frame_num & 3u) < 2u ? 1 : 0);
    fb_text(124, 157, "LOCK", 196, 206, 220, 1);
    p74_led(156, 160, 2, 74, 248, 146, 1);
    p74_led(182, 160, 2, 255, 76, 68, ebrk ? 1 : 0);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 20, 22, 28, 214, 128, 52);
    hw_text_sh(217, 22, "TRICORE 32B", 255, 198, 124, 1);
    fb_rect(216, 31, 96, 1, 214, 128, 52);
    fb_text(217, 35, "EM_TRICORE44", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "RPM:", 188, 184, 196, 1);   fb_num(247, 68, (int32_t)rpm, 255, 224, 112, 1);
    fb_text(217, 80, "GEAR:", 188, 184, 196, 1);  fb_num(253, 80, (int32_t)gear, 124, 244, 255, 1);
    fb_text(217, 92, "KPH:", 188, 184, 196, 1);   fb_num(247, 92, (int32_t)kph, 130, 245, 175, 1);
    fb_text(217, 104, "CRC:$", 188, 184, 196, 1); hw_hex4(251, 104, crc & 0xFFFFu, 252, 206, 98);
    fb_text(217, 116, "SIL4:", 188, 184, 196, 1); fb_text(253, 116, ebrk ? "BRK" : "OK", ebrk ? 255 : 130, ebrk ? 96 : 245, ebrk ? 96 : 175, 1);
    fb_text(217, 132, "W/S: THROTTLE", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: LAUNCH", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: ECU MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 OEM ECU", 128, 238, 184, 1);

    /* Smooth Engine/Turbine Harmonic Purr Tied Live to RPM (DC-blocked, clean seam) */
    float f0 = 92.0f + ((float)rpm / 8200.0f) * 195.0f;
    float f1 = f0 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (523.25f + (float)ni * 22.0f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.072f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.052f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.044f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.85f + ch, v0 * 0.85f + v1 + ch * 0.85f, 0.28f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        from .pass84_wave1_upstream import compile_wave1_with_upstream
        sz, gz_sz, sha = compile_wave1_with_upstream("tricore_aurix_ecu_etcs", full_c, Path(out_wasm), td, "p75_tricore")
        return {
            "key": "tricore_aurix_ecu_etcs",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Infineon TriCore AURIX ELF32 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "Infineon TriCore AURIX TC397 (Automotive ECU Cluster & Rail ETCS L2 DMI)",
            "desc": (
                f"Bare-metal clean-room 32-bit Infineon TriCore AURIX ELF32 (EM_TRICORE=44, "
                f"{res.insn_count} TriCore instructions operating across split D0..D15 data and A0..A15 "
                f"address registers, {res.block_count} basic blocks, 0 unsupported) lifted strictly via "
                f"lift_tricore_driver into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Infineon in 1999 combining a RISC CPU, microcontroller, and DSP on one "
                "die with split data and address register files and dual-core lockstep safety checkers, "
                "the TriCore AURIX architecture governs automotive engine/EV powertrains (ISO 26262 "
                "ASIL-D) and European high-speed rail ETCS cab signalling (SIL-4)."
            ),
            "instructions": (
                "Use Up/Down (or W/S) for throttle and brake, Left/Right (or A/D) to shift gears 1 to 6, "
                "press Space for Launch Control / ETCS Emergency Brake test, or press keys 1-3 (or click "
                "below) to switch Automotive ECU, Rail ETCS L2 DMI, and TriCore Lockstep Registers."
            ),
            "runLabel": "Boot TriCore AURIX ECU",
            "pulseLabel": "Launch / ETCS Brake (Space)",
            "modelButtons": ["Automotive ECU Cluster", "Rail ETCS L2 DMI", "TriCore Split Regs"],
            "modelTags": ["TRICORE AURIX (ECU CLUSTER)", "TRICORE AURIX (RAIL ETCS)", "TRICORE (SPLIT D/A REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (Infineon TriCore AURIX ECU & Rail ETCS)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "TRICORE AURIX (ECU / ETCS)",
            "gpuTag": "ASIL-D Tachometer & Rail DMI",
            "audioTag": "ECU Engine Purr 44.1 kHz",
            "defaultInput": "AURIX_ECU",
            "inputLabel": "W/S throttle/brake, A/D shift gears, Space triggers Launch/ETCS brake, keys 1-3 switch modes",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 11. TI MSP430 ULTRA-LOW-POWER CLINICAL INFUSION PUMP & ECG MONITOR (msp430)
# =============================================================================

MSP430_PUMP_C = r'''
#include <stdint.h>

/* TI MSP430 Clinical Infusion Pump & Patient Monitor SRAM @ 0x0200 (16-bit ELF32) */
typedef struct {
    uint16_t frame;
    uint16_t mode;
    uint16_t target_ml_hr;     /* 5..120 mL/hr */
    uint16_t actual_ml_hr;     /* PID tracked flow */
    uint16_t ceiling_ml_hr;    /* Hard safety ceiling = 120 mL/hr */
    uint16_t syringe_vol;      /* Remaining 0..500 (0.1 mL units = 50.0 mL) */
    uint16_t clamp_events;     /* Count of blocked overdose bolus injections */
    uint16_t alarm_timer;      /* >0 when dose-ceiling interlock tripped */
    uint16_t prev_spc;
    uint16_t ecg_sample;       /* Live ECG Lead-II QRS sample (0..64) */
    uint16_t spo2_pct;         /* 97..99% */
    uint16_t bpm;              /* 64..78 bpm */
    uint16_t lpm_ua;           /* Ultra-low-power current in microamps */
    uint16_t note_idx;
} msp_pump_state_t;

static volatile msp_pump_state_t *const G_PM = (volatile msp_pump_state_t *)(uintptr_t)0x0200u;

/* 32-sample clinical Lead-II P-QRS-T cardiac waveform */
static const uint8_t ECG_LUT[32] = {
    24, 24, 25, 28, 30, 27, 24, 24,
    22, 18, 58, 62, 10, 18, 24, 24,
    24, 26, 30, 34, 36, 34, 29, 25,
    24, 24, 24, 24, 24, 24, 24, 24
};

__attribute__((noinline))
uint16_t msp_pump_init(void) {
    G_PM->frame = 0u;
    G_PM->mode = 0u;
    G_PM->target_ml_hr = 42u;
    G_PM->actual_ml_hr = 42u;
    G_PM->ceiling_ml_hr = 120u;
    G_PM->syringe_vol = 480u;
    G_PM->clamp_events = 0u;
    G_PM->alarm_timer = 0u;
    G_PM->prev_spc = 0u;
    G_PM->ecg_sample = 24u;
    G_PM->spo2_pct = 98u;
    G_PM->bpm = 72u;
    G_PM->lpm_ua = 18u;
    G_PM->note_idx = 0u;
    return 1u;
}

__attribute__((noinline))
uint16_t msp_pump_step(uint16_t input_mask) {
    uint16_t f = (uint16_t)(G_PM->frame + 1u);
    G_PM->frame = f;
    uint16_t m = (uint16_t)((input_mask >> 5) & 7u);
    if (m >= 3u) m = (uint16_t)(m - 3u);
    G_PM->mode = m;

    uint16_t req = G_PM->target_ml_hr;
    if (input_mask & 4u) req = (uint16_t)(req + 4u);
    if ((input_mask & 8u) && req > 8u) req = (uint16_t)(req - 4u);

    /* Space injects a hostile 250 mL/hr overdose bolus -> clamped fail-closed at 120 mL/hr! */
    uint16_t spc = (input_mask & 16u) ? 1u : 0u;
    uint16_t alarm = G_PM->alarm_timer;
    if (spc && !G_PM->prev_spc) {
        req = 250u;
    }
    G_PM->prev_spc = spc;

    if (req > G_PM->ceiling_ml_hr) {
        req = G_PM->ceiling_ml_hr;
        G_PM->clamp_events = (uint16_t)(G_PM->clamp_events + 1u);
        alarm = 48u;
    } else if (alarm > 0u) {
        alarm = (uint16_t)(alarm - 1u);
    }
    G_PM->target_ml_hr = req;
    G_PM->alarm_timer = alarm;

    /* Smooth PID tracking of actual flow */
    uint16_t act = G_PM->actual_ml_hr;
    if (act < req) act = (uint16_t)(act + 2u);
    else if (act > req) act = (uint16_t)(act - 2u);
    G_PM->actual_ml_hr = act;

    /* Syringe barrel continuous clinical refill loop (never stops!) */
    if ((f & 3u) == 0u) {
        uint16_t vol = G_PM->syringe_vol;
        if (vol > 40u) vol = (uint16_t)(vol - 1u);
        else vol = 480u;
        G_PM->syringe_vol = vol;
    }

    /* Live Lead-II ECG QRS & SpO2 & LPM microamp profiler */
    G_PM->ecg_sample = (uint16_t)ECG_LUT[(f >> 1) & 31u];
    G_PM->bpm = (uint16_t)(68u + ((f >> 5) & 7u));
    G_PM->spo2_pct = (uint16_t)(98u + ((f >> 6) & 1u));
    G_PM->lpm_ua = (uint16_t)(14u + (act >> 3) + (alarm ? 22u : 0u));
    G_PM->note_idx = (uint16_t)((f >> 5) & 7u);
    return act;
}
'''


def _compile_msp430_elf(td: Path) -> Tuple[Path, int, int]:
    clang, lld = _find_llvm_tools()
    c_path = td / "msp430_pump.c"
    o_path = td / "msp430_pump.o"
    elf_path = td / "msp430_pump.elf"
    c_path.write_text(MSP430_PUMP_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=msp430-none-elf", "-O2", "-ffreestanding",
            "-fno-jump-tables", "-fno-builtin",
            "-c", str(c_path), "-o", str(o_path),
        ],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [
            lld, "-n", "--image-base=0x8000", "-Ttext=0x8000",
            "-e", "msp_pump_step", "--export-dynamic",
            str(o_path), "-o", str(elf_path),
        ],
        check=True, capture_output=True, text=True,
    )
    nm = shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm"
    out = subprocess.run([nm, str(elf_path)], capture_output=True, text=True, check=True).stdout
    syms = {}
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return elf_path, syms["msp_pump_init"], syms["msp_pump_step"]


def build_msp430_infusion_pump_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build TI MSP430 Ultra-Low-Power Clinical Infusion Pump & ECG Monitor zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_msp430_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        elf_path, init_va, step_va = _compile_msp430_elf(td)
        obj_sha = hashlib.sha256(elf_path.read_bytes()).hexdigest()
        drv = load_driver(elf_path)
        assert drv.arch == "msp430", f"Expected msp430 ELF32, got {drv.arch}"
        res = lift_msp430_driver(drv, prefix="ms75", strict=True, extra_seeds=[init_va, step_va])
        assert len(res.unsupported) == 0, f"MSP430 lift unsupported: {res.unsupported}"
        lifted = _adapt_switch_trampoline(
            res.c_source, "ms75", "janus_msp430_cpu_t", "c->r[0]", "uint16_t",
            "MSP430_RET_SENTINEL", " && !c->halted",
            call_extra_init="    c->halted = 0u;\n    c->r[1] = 0x09FCu;\n    janus_bus_write16(c->bus, 0x09FCu, MSP430_RET_SENTINEL);\n",
            bb_pat="bb",
        )

        host_c = f'''
static uint8_t g_msp_img[MS75_IMAGE_SIZE];
static uint8_t g_msp_sram[0x0800];
static janus_bus_t g_bus;
static janus_msp430_cpu_t g_cpu;
static uint8_t g_ecg_hist[60];
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

static uint16_t msp_rd16(uint32_t off) {{
    return (uint16_t)g_msp_sram[off] | ((uint16_t)g_msp_sram[off + 1u] << 8);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_msp_sram, 0, sizeof(g_msp_sram));
    memcpy(g_msp_img, ms75_image_bytes, MS75_IMAGE_SIZE);
    janus_bus_map(&g_bus, 0x0200u, sizeof(g_msp_sram), g_msp_sram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, MS75_IMAGE_BASE, MS75_IMAGE_SIZE, g_msp_img, JANUS_MEM_RO);
    g_cpu.bus = &g_bus;
    ms75_call(&g_cpu, 0x{init_va:04x}u);
    for (int i = 0; i < 60; i++) g_ecg_hist[i] = 24u;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 329.63f; g_fcur[1] = 440.00f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.r[12] = (uint16_t)(input_mask & 0xFFFFu);
    ms75_call(&g_cpu, 0x{step_va:04x}u);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode   = (uint32_t)msp_rd16(0x02u) % 3u;
    uint32_t rate   = (uint32_t)msp_rd16(0x06u);
    uint32_t ceil_r = (uint32_t)msp_rd16(0x08u);
    uint32_t svol   = (uint32_t)msp_rd16(0x0Au);
    uint32_t clamps = (uint32_t)msp_rd16(0x0Cu);
    uint32_t alarm  = (uint32_t)msp_rd16(0x0Eu);
    uint32_t ecg    = (uint32_t)msp_rd16(0x12u);
    uint32_t spo2   = (uint32_t)msp_rd16(0x14u);
    uint32_t bpm    = (uint32_t)msp_rd16(0x16u);
    uint32_t lpm_ua = (uint32_t)msp_rd16(0x18u);
    uint32_t ni     = (uint32_t)msp_rd16(0x1Au) & 7u;

    for (int i = 0; i < 59; i++) g_ecg_hist[i] = g_ecg_hist[i + 1];
    g_ecg_hist[59] = (uint8_t)ecg;

    /* Brushed Clinical-White & Medical-Cobalt TI MSP430 Infusion Pump Bezel */
    hw_vgrad(0, 0, 320, 180, 28, 42, 62, 16, 26, 40);
    fb_rect(0, 0, 320, 14, 22, 54, 96);
    fb_rect(0, 14, 320, 1, 92, 224, 198);
    hw_text_sh(8, 3, "TI MSP430 INFUSION PUMP (16-BIT GUARD)", 228, 248, 255, 1);
    fb_text(274, 3, "MSP430", 112, 244, 206, 1);

    /* Brushed clinical-white housing */
    hw_rrect_shaded(6, 17, 200, 158, 5, 224, 232, 240, 186, 196, 208, 62, 118, 178);
    fb_rect(10, 21, 192, 126, 10, 18, 28);
    fb_rect_outline(10, 21, 192, 126, 56, 134, 198);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: Clinical Infusion Pump, Syringe Barrel & Live ECG Lead-II Monitor */
        fb_rect(vx, vy, vw, vh, 8, 16, 26);
        fb_rect(vx, vy, vw, 13, alarm ? 168 : 20, alarm ? 28 : 74, alarm ? 38 : 132);
        fb_text(vx + 5, vy + 3, alarm ? "DOSE CEILING CLAMPED!" : "INFUSION ACTIVE (GUARD)", 248, 252, 255, 1);
        /* Live Lead-II ECG Waveform */
        int32_t px_p = vx + 6, py_p = vy + 46;
        for (int i = 0; i < 60; i++) {{
            int32_t px = vx + 6 + i * 3;
            int32_t py = vy + 66 - (int32_t)((g_ecg_hist[i] * 44u) / 64u);
            if (i > 0) fb_line(px_p, py_p, px, py, 74, 252, 146, 0);
            px_p = px; py_p = py;
        }}
        fb_text(vx + 6, vy + 18, "HR:", 136, 248, 178, 1); fb_num(vx + 24, vy + 18, (int32_t)bpm, 136, 248, 178, 1);
        fb_text(vx + 56, vy + 18, "SPO2:", 112, 228, 255, 1); fb_num(vx + 88, vy + 18, (int32_t)spo2, 112, 228, 255, 1);
        fb_text(vx + 114, vy + 18, "ML/H:", 255, 224, 112, 1); fb_num(vx + 146, vy + 18, (int32_t)rate, alarm ? 255 : 255, alarm ? 104 : 224, alarm ? 104 : 112, 1);

        /* Animated Translucent Syringe Barrel + Plunger */
        fb_rect(vx + 10, vy + 76, 146, 24, 20, 34, 48);
        fb_rect_outline(vx + 10, vy + 76, 146, 24, 148, 188, 224);
        int32_t fill_w = (int32_t)((svol * 138u) / 500u);
        fb_rect(vx + 12, vy + 78, fill_w, 20, 56, 178, 232);
        fb_rect(vx + 12 + fill_w, vy + 77, 6, 22, 224, 232, 242); /* plunger seal */
        fb_rect(vx + 156, vy + 85, 22, 6, 168, 184, 204);         /* needle hub */
        for (int m = 1; m < 10; m++) fb_rect(vx + 10 + m * 14, vy + 76, 1, 6, 212, 232, 248);
        fb_text(vx + 8, vy + 106, "MAX CEIL: 120  CLAMPS:", 176, 204, 228, 1);
        fb_num(vx + 146, vy + 106, (int32_t)clamps, alarm ? 255 : 130, alarm ? 112 : 245, alarm ? 112 : 175, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Ultra-Low-Power LPM0..LPM4 Microamp Power Profiler & 32.768 kHz ACLK */
        fb_rect(vx, vy, vw, vh, 10, 18, 28);
        fb_text(vx + 6, vy + 5, "MSP430 LPM0-4 PROFILER", 124, 244, 212, 1);
        static const char *LP[5] = {{"ACT ","LPM0","LPM1","LPM3","LPM4"}};
        uint32_t cur_ua[5] = {{lpm_ua + 48u, lpm_ua + 18u, lpm_ua, 3u, 1u}};
        for (int i = 0; i < 5; i++) {{
            int32_t ry = vy + 22 + i * 16;
            fb_text(vx + 6, ry, LP[i], 184, 218, 238, 1);
            int32_t bw = 4 + (int32_t)cur_ua[i]; if (bw > 106) bw = 106;
            fb_rect(vx + 40, ry, bw, 9, i >= 3 ? 74 : 78, i >= 3 ? 242 : 196, i >= 3 ? 168 : 255);
            fb_num(vx + 150, ry, (int32_t)cur_ua[i], 255, 224, 112, 1);
            fb_text(vx + 170, ry, "UA", 164, 192, 218, 1);
        }}
        fb_text(vx + 6, vy + 106, "ACLK: 32.768 KHZ XTAL", 130, 245, 175, 1);
    }} else {{
        /* Mode 2: MSP430 16-Bit Orthogonal Register File (R0..R15) & HL7 Guard Audit */
        hw_vgrad(vx, vy, vw, vh, 10, 20, 34, 16, 28, 44);
        fb_text(vx + 6, vy + 5, "MSP430 16-BIT REGS", 132, 236, 255, 1);
        for (int i = 0; i < 12; i++) {{
            int32_t rx = vx + 6 + (i % 3) * 60, ry = vy + 20 + (i / 3) * 16;
            fb_text(rx, ry, "R", 142, 208, 238, 1);
            fb_num(rx + 6, ry, i, 142, 208, 238, 1);
            hw_hex4(rx + 22, ry, g_cpu.r[i], 232, 246, 255);
        }}
        fb_text(vx + 6, vy + 90, "HL7/DICOM DOSE GUARD:", 130, 245, 175, 1);
        fb_text(vx + 6, vy + 104, "HARD CEILING 120 ML/H", 255, 224, 112, 1);
    }}

    /* Lower Clinical Pump Strip: Medical Cross Badge + Alarm Beacon LEDs */
    fb_rect(10, 150, 192, 21, 204, 214, 224);
    fb_rect_outline(10, 150, 192, 21, 96, 128, 162);
    fb_rect(18, 154, 4, 12, 32, 118, 196);
    fb_rect(14, 158, 12, 4, 32, 118, 196);
    fb_text(34, 157, "MSP430 DOSE-GUARD", 26, 48, 76, 1);
    p74_led(164, 160, 3, 74, 242, 136, alarm ? 0 : 1);
    p74_led(184, 160, 3, 255, 64, 68, alarm ? 1 : 0);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 16, 28, 44, 68, 158, 224);
    hw_text_sh(217, 22, "TI MSP430", 132, 244, 238, 1);
    fb_rect(216, 31, 96, 1, 68, 158, 224);
    fb_text(217, 35, "16B LLVM ELF", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "RATE:", 164, 198, 222, 1);   fb_num(253, 68, (int32_t)rate, 255, 224, 112, 1);
    fb_text(217, 80, "CEIL:", 164, 198, 222, 1);   fb_num(253, 80, (int32_t)ceil_r, 124, 244, 255, 1);
    fb_text(217, 92, "CLAMP:", 164, 198, 222, 1);  fb_num(259, 92, (int32_t)clamps, alarm ? 255 : 130, alarm ? 104 : 245, alarm ? 104 : 175, 1);
    fb_text(217, 104, "PWR:", 164, 198, 222, 1);   fb_num(247, 104, (int32_t)lpm_ua, 130, 245, 175, 1);
    fb_text(217, 116, "SR:$", 164, 198, 222, 1);   hw_hex4(243, 116, g_cpu.r[2], 224, 236, 252);
    fb_text(217, 132, "UP/DN: RATE", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: BOLUS", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: PUMP MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 OEM FIRMWARE", 128, 238, 184, 1);

    /* Clinical Monitor Harmonic Pulse + Distinct Dose-Guard Alert Chime (DC-blocked, smooth seam) */
    static const float ARP[8] = {{329.63f, 349.23f, 392.00f, 440.00f, 392.00f, 349.23f, 329.63f, 293.66f}};
    float f0 = ARP[ni];
    float f1 = alarm ? 659.25f : (f0 * 1.5f);
    float qrs_boost = (ecg > 45u) ? 1.35f : 0.85f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (alarm >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (880.0f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * (0.068f * qrs_boost);
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.050f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.044f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.88f + ch, v0 * 0.88f + v1 + ch * 0.85f, 0.28f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("msp430_infusion_pump_medical", full_c, Path(out_wasm), td, "p75_msp430")
        return {
            "key": "msp430_infusion_pump_medical",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room TI MSP430 16-bit ELF32 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "TI MSP430 Clinical Infusion Pump (16-Bit Dose-Ceiling Guard & ECG Monitor)",
            "desc": (
                f"Bare-metal clean-room 16-bit TI MSP430 ELF32 compiled with LLVM clang "
                f"({res.insn_count} MSP430 instructions executing clinical PID flow control, hard "
                f"120 mL/hr dose-ceiling clamping, Lead-II ECG QRS synthesis, and LPM0-4 power profiling, "
                f"{res.block_count} basic blocks, 0 unsupported) lifted strictly via lift_msp430_driver."
            ),
            "history": (
                "Introduced by Texas Instruments in 1992 with an orthogonal 16-bit von Neumann core "
                "inspired by the DEC PDP-11 and sub-microamp LPM0-LPM4 sleep states, the MSP430 became "
                "a mainstay in clinical infusion pumps, cardiac telemetry monitors, smart utility meters, "
                "and battery-powered laboratory instrumentation."
            ),
            "instructions": (
                "Use Up/Down (or W/S) to adjust infusion rate (mL/hr), press Space to inject a simulated "
                "250 mL/hr overdose bolus clamped fail-closed at the 120 mL/hr safety ceiling, or press "
                "keys 1-3 (or click below) to switch Pump & ECG, LPM0-4 Power Profiler, and MSP430 Core."
            ),
            "runLabel": "Boot TI MSP430 Infusion Pump",
            "pulseLabel": "Test Overdose Clamp (Space)",
            "modelButtons": ["Infusion Pump & ECG", "LPM0-4 Power Profiler", "MSP430 16-Bit Regs"],
            "modelTags": ["TI MSP430 (INFUSION & ECG)", "TI MSP430 (LPM0-4 POWER)", "TI MSP430 (16-BIT REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (TI MSP430 Clinical Infusion Pump & ECG Monitor)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "TI MSP430 (MEDICAL PUMP)",
            "gpuTag": "Dose-Ceiling Guard + Lead-II ECG",
            "audioTag": "Clinical Monitor Audio 44.1 kHz",
            "defaultInput": "MSP430_PUMP",
            "inputLabel": "Up/Down adjust mL/hr, Space tests overdose clamp, keys 1-3 switch Pump / LPM Power / 16-Bit Regs",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


PASS75_EMBEDDED_BUILDERS = [
    ("mcs51_8051_gpib_instrument.wasm", build_mcs51_gpib_wasm),
    ("tms320_ultrasound_doppler_dsp.wasm", build_tms320_ultrasound_wasm),
    ("xtensa_esp32_wifi_ble_devkit.wasm", build_xtensa_esp32_wasm),
    ("avr_atmega328p_arduino_uno.wasm", build_avr_arduino_wasm),
    ("pic18_picdem_industrial_lab.wasm", build_pic18_picdem_wasm),
    ("tricore_aurix_ecu_etcs.wasm", build_tricore_aurix_wasm),
    ("msp430_infusion_pump_medical.wasm", build_msp430_infusion_pump_wasm),
]


def build_all_pass75_embedded(out_dir: str | Path) -> List[dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [builder(out / fname) for fname, builder in PASS75_EMBEDDED_BUILDERS]
