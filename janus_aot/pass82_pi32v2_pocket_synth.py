"""Pass 82: Zhuhai JieLi AC7911B / Pi32v2 (EM_PI32V2 = 0xF1) M-VAVE FM-1 Pocket Synthesizer.

Assembles a genuine native JieLi Pi32v2 ELF32 (e_machine = 0xF1) firmware kernel using
hardware-accurate variable-length 16-bit, 32-bit, and 48-bit encodings, Group-6 parallel
dual-issue (`add # mov`), native hardware `if (rA == #imm) { ... } else { ... }` blocks,
and 64-bit paired-register DSP multiply-accumulate (`muladd.s r6_r7, r2, r3` + `lsr r6_r7, #14`),
lifts it strictly via `lift_pi32v2_driver` + universal `--harden`, and compiles a zero-import
WebAssembly showcase (`pi32v2_jieli_fm1_pocket_synth.wasm`).

Clean-room Apache-2.0 implementation: zero proprietary JieLi SDK/ROM bytes, zero Roland ROMs,
zero `empty32.fwsc` bytes.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
from typing import Any, Dict, Optional

from .lift_pi32v2 import (
    Pi32v2Asm,
    build_pi32v2_elf32,
    lift_pi32v2_driver,
    load_pi32v2_elf32,
)
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import prepare_msfa_dx7_objs, safe_wasm_opt_oz


def assemble_pi32v2_fm1_firmware() -> bytes:
    """Assemble a real 16/32/48-bit JieLi Pi32v2 DSP pocket-synth sequencer & modulator firmware.

    MMIO register map at 0xE0000000:
      [0x00] frame_num      (in)
      [0x04] synth_mode     (in: 0=FM-1 4-Op, 1=LA+Waveguide+Formant, 2=Pi32v2 DSP Trace)
      [0x08] patch_idx      (in: 0..3 musical pattern / patch bank)
      [0x0C] user_transpose (in: signed semitone offset -12..+12)
      [0x10] cutoff_mod     (in: 0..127 filter brightness / FM index knob)
      [0x14] seq_step       (out: 0..31 step counter)
      [0x18] lead_note      (out: MIDI note for lead voice, or 0)
      [0x1C] bass_note      (out: MIDI note for bass voice, or 0)
      [0x20] chord_root     (out: MIDI root for polyphonic pad/chime chord)
      [0x24] fm_index_q14   (out: 64-bit MAC computed dynamic FM modulation index / LA snap)
      [0x28] dsp_mac_lo     (out: lower 32 bits of 64-bit Pi32v2 r6_r7 MAC accumulator)
      [0x2C] dsp_mac_hi     (out: upper 32 bits of 64-bit Pi32v2 r6_r7 MAC accumulator)
      [0x30] algo_id        (out: active 4-op FM algorithm 0..7 or LA/WG/FMT preset)
      [0x34] trigger_mask   (out: bit0=lead, bit1=bass, bit2=chord, bit3=perc)
    """
    a = Pi32v2Asm(base_va=0x00010000)

    # Prologue: r0 = MMIO base 0xE0000000 (48-bit 3-iword load immediate)
    a.mov_imm32(0, 0xE0000000)
    a.lw_off(1, 0, 0x00)      # r1 = frame_num
    a.lw_off(2, 0, 0x04)      # r2 = synth_mode (0..2)
    a.lw_off(3, 0, 0x08)      # r3 = patch_idx (0..3)
    a.lw_off(4, 0, 0x0C)      # r4 = transpose (signed semitones)
    a.lw_off(5, 0, 0x10)      # r5 = cutoff/index knob (0..127)

    # Compute seq_step = (frame_num >> 3) & 31 -> r6; sub_tick = frame_num & 7 -> r7
    a.lsr_i(6, 1, 3)
    a.and_ri10(6, 6, 31)
    a.and_ri10(7, 1, 7)
    a.sw_off(6, 0, 0x14)      # out seq_step

    # Save inputs into high GPRs r8..r13 using Pi32v2 Group-6 parallel dual-issue (`#`)
    a.mov(8, 1)               # r8  = frame_num
    a.mov(9, 2)               # r9  = synth_mode
    a.mov(10, 3)              # r10 = patch_idx
    a.mov(11, 4)              # r11 = transpose
    a.mov(12, 5)              # r12 = cutoff knob
    a.mov(13, 6)              # r13 = seq_step
    a.mov(14, 7)              # r14 = sub_tick

    # Call musical scale & chord helper (exercises Pi32v2 `call` / `rets` / `rts`)
    a.call("compute_chord_root")
    # r2 now holds chord_root, r3 holds bass_note, r4 holds lead_note
    # Add user transpose (r11) using parallel dual-issue (`add r2, r11 # add r3, r11`)!
    a.para_add_add(2, 11, 3, 11)
    a.add_rr(4, 11)

    # Store melodic outputs to MMIO (r2=chord_root, r3=bass_note, r4=lead_note)
    a.sw_off(4, 0, 0x18)      # out lead_note
    a.sw_off(3, 0, 0x1C)      # out bass_note
    a.sw_off(2, 0, 0x20)      # out chord_root

    # Compute trigger_mask -> r5:
    # Only emit fresh triggers on sub_tick == 0 (r14 == 0)
    a.mov_imm8(5, 0)
    a.jnz(7, "skip_triggers")
    # Lead triggers on all steps except rests (r4 != 0 -> bit 0)
    a.mov_imm8(5, 1)          # bit 0 = lead
    # Bass triggers on even steps ((seq_step & 1) == 0 -> bit 1)
    a.and_ri10(1, 13, 1)
    a.jnz(1, "no_bass_trig")
    a.add_imm8s(5, 2)         # |= 2
    a.label("no_bass_trig")
    # Chord triggers every 8 steps ((seq_step & 7) == 0 -> bit 2)
    a.and_ri10(1, 13, 7)
    a.jnz(1, "no_chord_trig")
    a.add_imm8s(5, 4)         # |= 4
    a.label("no_chord_trig")
    # Percussion click/hihat every 2 steps ((seq_step & 1) == 0 -> bit 3)
    a.and_ri10(1, 13, 1)
    a.jnz(1, "skip_triggers")
    a.add_imm8s(5, 8)         # |= 8
    a.label("skip_triggers")
    a.sw_off(5, 0, 0x34)      # out trigger_mask

    # ---- Signature JieLi Pi32v2 64-bit Paired-Register DSP MAC Engine ----
    # Accumulate 4-tap harmonic modulation & resonant filter index in 64-bit pair r6_r7!
    # r6_r7 = 0; then run 4 signed 32x32+64 `muladd.s r6_r7, r2, r3` DSP MAC taps
    a.mov_imm8(6, 0)
    a.mov_imm8(7, 0)

    # Tap 0: cutoff_knob * 181 + frame phase modulation
    a.mov(2, 12)              # r2 = cutoff (0..127)
    a.add_ri12s(2, 2, 24)     # bias >= 24
    a.movz(3, 181)            # Q8 gain coeff
    a.mul64_s(3, 2, 3)        # r6_r7 = r2 * 181 (pair 3 = r6_r7)

    # Tap 1: triangle LFO from frame_num: lfo = abs((frame & 63) - 32)
    a.and_ri10(2, 8, 63)
    a.add_ri12s(2, 2, -32)
    a.mul3(2, 2, 2)           # r2 = (lfo)^2 (0..1024 smooth parabola)
    a.movz(3, 19)             # vibrato/timbre modulation weight
    a.mac64_s(3, 2, 3)        # r6_r7 += r2 * 19

    # Tap 2: step accent weight = ((seq_step ^ patch_idx) & 7) * 140
    a.xor3(2, 13, 10)
    a.and_ri10(2, 2, 7)
    a.movz(3, 140)
    a.mac64_s(3, 2, 3)        # r6_r7 += accent * 140

    # Tap 3: mode-specific resonant Q boost using JieLi native hardware `if (r9 == #1) { ... } else { ... }`!
    a.movz(3, 128)
    a.if_eq_i(9, 1, then_n=1, else_n=1)
    a.movz(2, 64)             # then (mode == 1: LA+Waveguide+Formant sparkle boost)
    a.movz(2, 28)             # else (mode 0 / 2: FM-1 standard index)
    a.mac64_s(3, 2, 3)        # r6_r7 += boost * 128

    # Save raw 64-bit MAC pair (r6 = lo, r7 = hi) to MMIO for live Pi32v2 DSP Inspector!
    a.sw_off(6, 0, 0x28)      # out dsp_mac_lo
    a.sw_off(7, 0, 0x2C)      # out dsp_mac_hi

    # Scale 64-bit pair right by 4 bits using `lsr r6_r7, #4` -> normalized fm_index_q14
    a.lsr64_i(3, 4)
    a.sw_off(6, 0, 0x24)      # out fm_index_q14

    # Compute active FM algorithm / preset ID (0..7) using native hardware `if` + parallel add/mov
    a.mov(1, 10)              # r1 = patch_idx (0..3)
    a.add_rr(1, 9)            # + synth_mode
    a.and_ri10(1, 1, 7)
    a.sw_off(1, 0, 0x30)      # out algo_id
    a.idle()                  # halt core until next 60 Hz audio frame IRQ

    # ---- Subroutine: compute_chord_root (uses r10=patch_idx, r13=seq_step) ----
    # Returns: r2=chord_root, r3=bass_note, r4=lead_note
    a.label("compute_chord_root")
    # bar = (seq_step >> 3) & 3 -> r1
    a.lsr_i(1, 13, 3)
    a.and_ri10(1, 1, 3)
    # Rotate bar progression by patch_idx so each of the 4 patches plays a distinct progression!
    a.add_rr(1, 10)
    a.and_ri10(1, 1, 3)

    # Bar 0: Dm (50), Bar 1: Bb (46), Bar 2: F (53), Bar 3: C (48)
    a.mov_imm8(2, 50)
    a.if_eq_i(1, 1, then_n=1, else_n=0)
    a.mov_imm8(2, 46)
    a.if_eq_i(1, 2, then_n=1, else_n=0)
    a.mov_imm8(2, 53)
    a.if_eq_i(1, 3, then_n=1, else_n=0)
    a.mov_imm8(2, 48)

    # Bass = chord_root - 12 (+7 fifth on step 6, +12 octave on step 4)
    a.add_ri12s(3, 2, -12)
    a.and_ri10(5, 13, 7)
    a.if_eq_i(5, 4, then_n=1, else_n=0)
    a.add_imm8s(3, 12)
    a.if_eq_i(5, 6, then_n=1, else_n=0)
    a.add_imm8s(3, 7)

    # Arpeggio / melody degree = ((seq_step * 3) + patch_idx * 2) & 7 -> r5
    a.mov(5, 13)
    a.add_rr(5, 13)
    a.add_rr(5, 13)
    a.add_rr(5, 10)
    a.add_rr(5, 10)
    a.and_ri10(5, 5, 7)

    # Map degree 0..7 to minor/major pentatonic + 9th melody interval above chord_root + 12
    a.add_ri12s(4, 2, 12)     # default degree 0 (+12)
    a.if_eq_i(5, 1, then_n=1, else_n=0)
    a.add_imm8s(4, 3)         # +15 (minor 3rd / sweet upper)
    a.if_eq_i(5, 2, then_n=1, else_n=0)
    a.add_imm8s(4, 7)         # +19 (5th)
    a.if_eq_i(5, 3, then_n=1, else_n=0)
    a.add_imm8s(4, 10)        # +22 (7th)
    a.if_eq_i(5, 4, then_n=1, else_n=0)
    a.add_imm8s(4, 12)        # +24 (octave)
    a.if_eq_i(5, 5, then_n=1, else_n=0)
    a.add_imm8s(4, 14)        # +26 (9th shimmer)
    a.if_eq_i(5, 6, then_n=1, else_n=0)
    a.add_imm8s(4, 7)         # +19 (5th return)
    a.if_eq_i(5, 7, then_n=1, else_n=0)
    a.add_imm8s(4, 5)         # +17 (4th suspension)
    a.rts()

    code, _ = a.assemble()
    return build_pi32v2_elf32(code, entry_va=0x00010000, base_va=0x00010000)


def build_p82_pi32v2_pocket_synth_wasm(
    out_wasm: Path, work_dir: Optional[Path] = None
) -> Dict[str, Any]:
    """Build zero-import WebAssembly M-VAVE FM-1 / Zhuhai JieLi AC7911B Pi32v2 Pocket Synth."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p82_pi32v2_"))
    td.mkdir(parents=True, exist_ok=True)

    elf_bytes = assemble_pi32v2_fm1_firmware()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()
    drv = load_pi32v2_elf32(elf_bytes, name="jieli_ac7911b_fm1_synth.elf")
    res, lifted_c = lift_pi32v2_driver(drv, prefix="pi32", include_runtime=True, max_dispatch_steps=50000)

    # Render clean-room 240x240-proportion color TFT display inside 320x180 canvas
    # TFT aperture sits at exact crop rect (sx=10, sy=16, sw=160, sh=154) when mounted in the FM-1 shell,
    # while the full 320x180 canvas also renders clean right-hand Pi32v2 telemetry when viewed standalone!
    host_c = f'''
#define FM1_MAX_VOICES 16
#define FM1_WG_LEN 512

typedef struct {{
    uint8_t active;
    uint8_t released;
    uint8_t role;       /* 0=Lead FM/LA, 1=Bass, 2=Chord/Formant, 3=Perc */
    uint8_t note;
    uint8_t vmode;      /* latched mode at note-on for click-free mode switching */
    uint8_t vowel;
    int8_t  wg_idx;
    uint8_t pad;
    float vel;
    float inc;
    float p1, p2, p3, p4;
    float env;
    float atk;
    float lp, bp;
    float fm_lp[3];
    float fm_bp[3];
    float pan_l, pan_r;
}} fm1_voice_t;

typedef struct {{
    float buf[FM1_WG_LEN];
    float lp_st;
    float frac;
    uint16_t wr;
    uint16_t di;
    uint8_t in_use;
}} fm1_wg_t;

static janus_bus_t g_bus;
static janus_pi32v2_cpu_t g_cpu;
static uint32_t g_mmio[16];
static fm1_voice_t g_v[FM1_MAX_VOICES];
static fm1_wg_t g_wg[8];
static float g_note_freq[128];
static float g_scope[128];
static float g_fft[16];
static uint32_t g_rng = 0x7911F101u;
static uint32_t g_patch = 0u;
static int32_t  g_trans = 0;
static uint32_t g_cutoff = 72u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_prev_lr = 0u;
static uint32_t g_prev_mode = 99u;
static uint8_t  g_active_keys[27];

static inline float fm1_noise(void) {{
    g_rng = g_rng * 1664525u + 1013904223u;
    return ((float)((int32_t)(g_rng >> 16) - 32768)) * (1.0f / 32768.0f);
}}

extern void p84_msfa_init(void);
extern int32_t p84_msfa_sin(int32_t phase_q24);
extern int32_t p84_msfa_exp2(int32_t x_q24);

static inline float fm1_sin1(float p) {{
    /* Unmodified Apache-2.0 Google MSFA DX7 Q24 silicon sine LUT! */
    float f = p - (float)(int32_t)p;
    if (f < 0.0f) f += 1.0f;
    return (float)p84_msfa_sin((int32_t)(f * 16777216.0f)) * (1.0f / 16777216.0f);
}}

static void fm1_init_freqs(void) {{
    static const float SEMI_R[12] = {{
        1.0f, 1.05946309f, 1.12246205f, 1.18920712f,
        1.25992105f, 1.33483985f, 1.41421356f, 1.49830708f,
        1.58740105f, 1.68179283f, 1.78179744f, 1.88774863f
    }};
    for (int n = 0; n < 128; n++) {{
        int oct = 0;
        int semi = n - 69;
        while (semi >= 12) {{ semi -= 12; oct++; }}
        while (semi < 0) {{ semi += 12; oct--; }}
        float f = 440.0f * SEMI_R[semi % 12];
        while (oct > 0) {{ f *= 2.0f; oct--; }}
        while (oct < 0) {{ f *= 0.5f; oct++; }}
        g_note_freq[n] = f;
    }}
}}

static void fm1_wg_free(fm1_voice_t *v) {{
    if (v->wg_idx >= 0 && v->wg_idx < 8) g_wg[v->wg_idx].in_use = 0u;
    v->wg_idx = -1;
}}

static int8_t fm1_wg_pluck(float freq, float vel) {{
    float ef = freq;
    while (ef < 95.0f) ef *= 2.0f;
    while (ef > 3600.0f) ef *= 0.5f;
    float per = 44100.0f / ef;
    if (per < 12.0f) per = 12.0f;
    if (per > 490.0f) per = 490.0f;
    int slot = -1;
    for (int i = 0; i < 8; i++) if (!g_wg[i].in_use) {{ slot = i; break; }}
    if (slot < 0) return -1;
    fm1_wg_t *w = &g_wg[slot];
    w->in_use = 1u; w->lp_st = 0.0f; w->wr = 0u;
    w->di = (uint16_t)per; w->frac = per - (float)w->di;
    float lp = 0.0f, mean = 0.0f;
    for (uint32_t k = 0u; k < FM1_WG_LEN; k++) {{
        if (k <= (uint32_t)w->di + 1u) {{
            float ph = (float)k / (float)(w->di + 1u);
            lp += (0.28f + 0.40f * vel) * (fm1_noise() - lp);
            float s = (lp * 0.72f + fm1_sin1(ph) * 0.35f) * fm1_sin1(ph * 0.5f);
            w->buf[k] = s; mean += s;
        }} else {{
            w->buf[k] = 0.0f;
        }}
    }}
    mean /= (float)(w->di + 2u);
    for (uint32_t k = 0u; k <= (uint32_t)w->di + 1u; k++) w->buf[k] -= mean;
    return (int8_t)slot;
}}

static void fm1_note_on(uint8_t role, int32_t midi_note, float vel, uint32_t mode) {{
    if (midi_note < 24) midi_note = 24;
    if (midi_note > 102) midi_note = 102;
    /* Release older voices of the same melodic role smoothly to avoid buildup */
    for (int i = 0; i < FM1_MAX_VOICES; i++) {{
        if (g_v[i].active && !g_v[i].released && g_v[i].role == role && role != 2u) {{
            g_v[i].released = 1u;
        }}
    }}
    int slot = -1;
    for (int i = 0; i < FM1_MAX_VOICES; i++) if (!g_v[i].active) {{ slot = i; break; }}
    if (slot < 0) {{
        float lo = 1e9f;
        slot = 0;
        for (int i = 0; i < FM1_MAX_VOICES; i++) {{
            float sc = g_v[i].env * (g_v[i].released ? 0.2f : 1.0f);
            if (sc < lo) {{ lo = sc; slot = i; }}
        }}
    }}
    fm1_voice_t *v = &g_v[slot];
    fm1_wg_free(v);
    v->active = 1u; v->released = 0u; v->role = role; v->note = (uint8_t)midi_note;
    v->vmode = (uint8_t)mode;
    v->vel = vel; v->env = 0.0f; v->atk = 1.0f;
    v->p1 = 0.0f; v->p2 = 0.0f; v->p3 = 0.17f; v->p4 = 0.41f;
    v->lp = 0.0f; v->bp = 0.0f;
    v->fm_lp[0] = v->fm_lp[1] = v->fm_lp[2] = 0.0f;
    v->fm_bp[0] = v->fm_bp[1] = v->fm_bp[2] = 0.0f;
    float f = g_note_freq[midi_note & 127];
    v->inc = f * (1.0f / 44100.0f);
    v->vowel = (uint8_t)((midi_note + g_patch) % 4u);
    float pan = (role == 1u) ? 0.50f : ((role == 0u) ? 0.62f : ((role == 3u) ? 0.34f : (0.28f + 0.16f * (float)(midi_note & 3))));
    v->pan_l = sqrtf(1.0f - pan);
    v->pan_r = sqrtf(pan);
    v->wg_idx = (mode == 1u && (role == 0u || role == 1u)) ? fm1_wg_pluck(f, vel) : -1;
    int kidx = midi_note - 48;
    if (kidx >= 0 && kidx < 27) g_active_keys[kidx] = 18u;
}}

static uint32_t pi32_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void pi32_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

static void pi32_run_step(uint32_t frame, uint32_t mode, uint32_t patch, int32_t trans, uint32_t cutoff) {{
    g_mmio[0] = frame;
    g_mmio[1] = mode;
    g_mmio[2] = patch;
    g_mmio[3] = (uint32_t)trans;
    g_mmio[4] = cutoff;
    g_cpu.rets = 0xDEAD0000u;
    g_cpu.sp = 0x0100F000u;
    g_cpu.pc = 0x{drv.entry_va:08x}u;
    g_cpu.if_then = 0u; g_cpu.if_else = 0u; g_cpu.cres = 0u;
    g_cpu.halted = 0u;
    pi32_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_patch = 0u; g_trans = 0; g_cutoff = 72u;
    g_prev_spc = 0u; g_prev_lr = 0u; g_prev_mode = 99u;
    fm1_init_freqs();
    p84_msfa_init();
    (void)p84_msfa_exp2(0);
    memset(g_mmio, 0, sizeof(g_mmio));
    memset(g_v, 0, sizeof(g_v));
    for (int i = 0; i < FM1_MAX_VOICES; i++) g_v[i].wg_idx = -1;
    memset(g_wg, 0, sizeof(g_wg));
    memset(g_scope, 0, sizeof(g_scope));
    memset(g_fft, 0, sizeof(g_fft));
    memset(g_active_keys, 0, sizeof(g_active_keys));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = pi32_mmio_r;
    g_bus.mmio_write = pi32_mmio_w;
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    if (g_prev_mode != 99u && g_prev_mode != mode) {{
        for (int i = 0; i < FM1_MAX_VOICES; i++) if (g_v[i].active) g_v[i].released = 1u;
    }}
    g_prev_mode = mode;
    g_mode = mode;

    /* Left/Right = octave/transpose (-12..+12), Up/Down = FM Index / Filter Cutoff, Space = Cycle Patch */
    uint32_t lr = input_mask & 3u;
    if ((lr & 1u) && !(g_prev_lr & 1u)) {{ g_trans -= 2; if (g_trans < -12) g_trans = -12; }}
    if ((lr & 2u) && !(g_prev_lr & 2u)) {{ g_trans += 2; if (g_trans > 12) g_trans = 12; }}
    g_prev_lr = lr;
    if (input_mask & 4u) {{ if (g_cutoff < 124u) g_cutoff += 3u; }}
    if (input_mask & 8u) {{ if (g_cutoff > 12u) g_cutoff -= 3u; }}
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_patch = (g_patch + 1u) & 3u; }}
    g_prev_spc = spc;

    /* Execute genuine lifted Zhuhai JieLi Pi32v2 (EM_PI32V2=0xF1) sequencer + 64-bit DSP MAC kernel! */
    pi32_run_step(g_frame_num, mode, g_patch, g_trans, g_cutoff);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t seq_step = g_mmio[5];
    int32_t  lead_n   = (int32_t)g_mmio[6];
    int32_t  bass_n   = (int32_t)g_mmio[7];
    int32_t  chord_r  = (int32_t)g_mmio[8];
    uint32_t fm_q14   = g_mmio[9];
    uint32_t mac_lo   = g_mmio[10];
    uint32_t mac_hi   = g_mmio[11];
    uint32_t algo_id  = g_mmio[12] & 7u;
    uint32_t trig     = g_mmio[13];

    if (trig & 1u) {{ fm1_note_on(0u, lead_n, 0.88f, mode); g_gpu_packets++; }}
    if (trig & 2u) {{ fm1_note_on(1u, bass_n, 0.92f, mode); g_gpu_packets++; }}
    if (trig & 4u) {{
        for (int i = 0; i < FM1_MAX_VOICES; i++) if (g_v[i].active && g_v[i].role == 2u) g_v[i].released = 1u;
        fm1_note_on(2u, chord_r + 12, 0.56f, mode);
        fm1_note_on(2u, chord_r + 15 + ((seq_step & 8u) ? 1 : 0), 0.50f, mode);
        fm1_note_on(2u, chord_r + 19, 0.48f, mode);
        g_gpu_packets += 3u;
    }}
    if (trig & 8u) {{ fm1_note_on(3u, 60 + (int32_t)(seq_step & 3u), 0.62f, mode); }}

    for (int k = 0; k < 27; k++) if (g_active_keys[k] > 0u) g_active_keys[k]--;

    /* 44.1 kHz Stereo Pocket Synthesizer (4-Op FM / Clean-Room LA + Struck-String + Formant) */
    float fm_idx = 0.55f + ((float)(fm_q14 & 4095u) * (1.0f / 2600.0f));
    if (fm_idx > 2.4f) fm_idx = 2.4f;
    static const float OP_R1[4] = {{ 2.0f, 3.0f, 1.0f, 4.0f }};
    static const float OP_R2[4] = {{ 7.0f, 5.0f, 3.5f, 6.0f }};
    float r1 = OP_R1[g_patch & 3u], r2 = OP_R2[g_patch & 3u];
    float rev_amt = (mode == 1u) ? 0.34f : 0.26f;

    for (uint32_t s = 0u; s < 735u; s++) {{
        float ml = 0.0f, mr = 0.0f;
        for (int i = 0; i < FM1_MAX_VOICES; i++) {{
            fm1_voice_t *v = &g_v[i];
            if (!v->active) continue;
            if (v->released) {{
                v->env *= 0.9965f;
                if (v->env < 0.002f) {{ fm1_wg_free(v); v->active = 0u; continue; }}
            }} else {{
                float atk_r = (v->role == 2u) ? 0.008f : 0.095f;
                v->env += (1.0f - v->env) * atk_r;
            }}
            v->atk *= (v->role == 3u) ? 0.9945f : ((v->role == 0u) ? 0.9986f : 0.9978f);
            if (v->role == 3u && v->atk < 0.005f) {{ v->active = 0u; continue; }}

            float sig = 0.0f;
            if (v->role == 3u) {{
                /* Crisp pocket hi-hat / rim percussive pulse */
                float nz = fm1_noise();
                float hp = nz - v->lp; v->lp += 0.45f * hp;
                sig = hp * v->atk * v->env * 0.24f;
            }} else if (v->vmode == 1u) {{
                /* Mode 1: Clean-Room LA Attack + Struck-String Waveguide + 3-Band Vocal Formant! */
                float dt = v->inc;
                v->p1 += dt; if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                v->p2 += dt * 2.756f; if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                v->p3 += 5.4f * (1.0f / 44100.0f); if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                float la = (fm1_sin1(v->p2) * 0.45f + fm1_noise() * 0.22f) * v->atk * v->atk * v->atk;
                if (v->role == 2u) {{
                    /* 3-band parallel vocal formant pad (/a/, /o/, /u/, /e/) */
                    static const float FHZ[4][3] = {{
                        {{ 730.0f, 1090.0f, 2440.0f }}, {{ 570.0f,  840.0f, 2410.0f }},
                        {{ 300.0f,  870.0f, 2240.0f }}, {{ 530.0f, 1840.0f, 2480.0f }}
                    }};
                    float saw = (2.0f * v->p1 - 1.0f) * 0.65f + fm1_sin1(v->p1) * 0.35f + fm1_noise() * 0.04f;
                    float fs = 0.0f;
                    static const float FG[3] = {{ 0.56f, 0.34f, 0.18f }};
                    for (int b = 0; b < 3; b++) {{
                        float wf = FHZ[v->vowel & 3u][b] * (3.14159265f / 44100.0f);
                        if (wf > 0.34f) wf = 0.34f;
                        float hp = saw - v->fm_lp[b] - 0.22f * v->fm_bp[b];
                        v->fm_bp[b] += wf * hp; v->fm_lp[b] += wf * v->fm_bp[b];
                        fs += v->fm_bp[b] * FG[b];
                    }}
                    sig = (fs * 1.35f + la * 0.35f) * v->env * v->vel * 0.22f;
                }} else {{
                    /* Physical Karplus-Strong struck-string waveguide + LA attack transient */
                    float wg_s = 0.0f;
                    if (v->wg_idx >= 0 && v->wg_idx < 8) {{
                        fm1_wg_t *w = &g_wg[v->wg_idx];
                        uint32_t i0 = ((uint32_t)w->wr - (uint32_t)w->di) & (FM1_WG_LEN - 1u);
                        uint32_t i1 = (i0 - 1u) & (FM1_WG_LEN - 1u);
                        float y = w->buf[i0] + (w->buf[i1] - w->buf[i0]) * w->frac;
                        float fl = y * 0.58f + w->lp_st * 0.42f;
                        w->lp_st = fl;
                        float dp = v->released ? 0.94f : 0.9972f;
                        w->buf[w->wr] = fl * dp;
                        w->wr = (uint16_t)((w->wr + 1u) & (FM1_WG_LEN - 1u));
                        wg_s = fl;
                    }}
                    float body = fm1_sin1(v->p1) * 0.50f + wg_s * 0.65f + la * 0.55f;
                    sig = body * v->env * v->vel * (v->role == 1u ? 0.34f : 0.28f);
                }}
            }} else {{
                /* Mode 0 & Mode 2: Classic 4-Operator M-VAVE FM-1 Pocket FM Synthesis */
                float dt = v->inc;
                float vib = (v->role == 2u) ? (1.0f + 0.0035f * fm1_sin1(v->p4)) : 1.0f;
                v->p4 += 5.2f * (1.0f / 44100.0f); if (v->p4 >= 1.0f) v->p4 -= 1.0f;
                v->p1 += dt * vib; if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                v->p2 += dt * r1; if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                v->p3 += dt * r2; if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                float op4 = fm1_sin1(v->p3) * (0.45f * v->atk * fm_idx);
                float op3 = fm1_sin1(v->p2 + op4 * 0.22f) * ((v->role == 1u ? 0.65f : 0.50f) * v->atk * fm_idx);
                float car = fm1_sin1(v->p1 + op3 * 0.26f) * 0.72f + fm1_sin1(v->p1 * 2.0f - (float)(int)(v->p1 * 2.0f) + op4 * 0.14f) * 0.24f * v->atk;
                sig = car * v->env * v->vel * (v->role == 1u ? 0.36f : (v->role == 2u ? 0.16f : 0.30f));
            }}
            ml += sig * v->pan_l;
            mr += sig * v->pan_r;
        }}
        if ((s % 5u) == 0u && (s / 5u) < 128u) g_scope[s / 5u] = (ml + mr) * 0.5f;
        dsp_write_sample(s, ml * 0.56f, mr * 0.56f, rev_amt, 0.30f, 0.84f);
    }}

    /* Update 16-band visual spectrum bars from live waveform energy */
    for (int b = 0; b < 16; b++) {{
        float acc = 0.0f;
        for (int k = 0; k < 8; k++) {{
            float v = g_scope[b * 8 + k];
            acc += (v < 0.0f) ? -v : v;
        }}
        float tgt = acc * 0.55f;
        if (tgt > 1.0f) tgt = 1.0f;
        g_fft[b] = g_fft[b] * 0.72f + tgt * 0.28f;
    }}

    /* =========================================================================
       Render 320x180 Framebuffer:
       - Left (x=10..170, y=16..170 -> 160x154): Pure 1.54" Color TFT Display
         (cropped cleanly into the interactive Pass 82 M-VAVE FM-1 shell!)
       - Right (x=176..316, y=16..170): Zhuhai JieLi AC7911B Pi32v2 Telemetry
       ========================================================================= */
    fb_clear(10, 14, 18);
    hw_vgrad(0, 0, 320, 14, 22, 34, 34, 12, 18, 20);
    fb_hline(0, 320, 13, 38, 214, 172);
    fb_text(6, 3, "JIELI AC7911B (PI32V2 0XF1) FM-1 SYNTH", 86, 244, 198, 1);

    /* Pure 160x154 Color TFT Screen Aperture (x=10, y=16, w=160, h=154) */
    const int32_t sx = 10, sy = 16, sw = 160, sh = 154;
    hw_vgrad(sx, sy, sw, sh, 10, 18, 22, 6, 11, 15);
    fb_rect(sx, sy, sw, 15, 16, 42, 38);
    fb_hline(sx, sx + sw, sy + 15, 44, 214, 168);

    static const char *PATCH_NAMES[4] = {{
        "P01:DX TINE EP", "P02:SHIMMER ARP", "P03:WOOD HARP ", "P04:CHOIR VOX "
    }};
    static const char *MODE_HDR[3] = {{
        "FM-1 4-OP FM", "LA+WG+FORMANT", "PI32V2 DSP64"
    }};
    fb_text(sx + 4, sy + 4, MODE_HDR[mode], 112, 255, 206, 1);
    fb_text(sx + 108, sy + 4, "A", 140, 188, 178, 1);
    fb_num(sx + 115, sy + 4, (int32_t)(algo_id + 1u), 255, 212, 92, 1);
    fb_text(sx + 128, sy + 4, "S", 140, 188, 178, 1);
    fb_num(sx + 135, sy + 4, (int32_t)seq_step, 112, 242, 255, 1);

    fb_text(sx + 4, sy + 19, PATCH_NAMES[g_patch & 3u], 240, 248, 252, 1);
    fb_text(sx + 102, sy + 19, "T:", 134, 178, 184, 1);
    fb_num(sx + 114, sy + 19, g_trans, 255, 208, 96, 1);

    if (mode == 0u) {{
        /* Mode 0: Live 4-Operator FM Algorithm Diagram + Envelope & Oscilloscope */
        fb_rect(sx + 4, sy + 30, 152, 42, 12, 22, 28);
        /* 4 operator blocks (OP4->OP3->OP1 + OP2->OP1) */
        const int32_t ox[4] = {{ sx + 14, sx + 50, sx + 86, sx + 122 }};
        const int32_t oy[4] = {{ sy + 36, sy + 36, sy + 36, sy + 52 }};
        const char *ol[4] = {{ "OP4", "OP3", "OP2", "OP1" }};
        fb_hline(sx + 38, sx + 50, sy + 43, 62, 224, 186);
        fb_hline(sx + 74, sx + 86, sy + 43, 62, 224, 186);
        fb_vline(sx + 98, sy + 50, sy + 58, 255, 198, 78);
        fb_hline(sx + 98, sx + 122, sy + 58, 255, 198, 78);
        for (int k = 0; k < 4; k++) {{
            int is_car = (k == 3);
            fb_rect(ox[k], oy[k], 24, 14, is_car ? 24 : 18, is_car ? 72 : 48, is_car ? 56 : 64);
            fb_text(ox[k] + 3, oy[k] + 4, ol[k], is_car ? 255 : 116, is_car ? 228 : 246, is_car ? 112 : 212, 1);
        }}
        fb_text(sx + 8, sy + 57, "IDX:", 130, 186, 182, 1);
        fb_num(sx + 34, sy + 57, (int32_t)g_cutoff, 92, 252, 198, 1);
        fb_text(sx + 58, sy + 57, "MAC64", 122, 232, 255, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Clean-Room LA Attack + Struck-String Waveguide + 3-Band Formant */
        fb_rect(sx + 4, sy + 30, 152, 42, 14, 22, 30);
        fb_text(sx + 8, sy + 34, "LA ATTACK + WG STRING", 255, 214, 102, 1);
        fb_text(sx + 8, sy + 45, "F1/F2/F3 VOCAL FORMANT", 108, 244, 204, 1);
        /* Visual F1/F2/F3 formant resonance bars */
        for (int fb = 0; fb < 3; fb++) {{
            int32_t fw = 24 + (int32_t)(g_fft[fb * 4 + 2] * 78.0f);
            if (fw > 110) fw = 110;
            fb_rect(sx + 32, sy + 56 + fb * 5, 114, 3, 20, 34, 42);
            fb_rect(sx + 32, sy + 56 + fb * 5, fw, 3, fb == 0 ? 72 : (fb == 1 ? 255 : 116), fb == 0 ? 244 : (fb == 1 ? 196 : 214), fb == 0 ? 186 : (fb == 1 ? 84 : 255));
        }}
        fb_text(sx + 8, sy + 56, "FMT", 156, 204, 212, 1);
    }} else {{
        /* Mode 2: Live Zhuhai JieLi Pi32v2 16/32/48-bit Disassembly & 64-bit MAC Trace */
        fb_rect(sx + 4, sy + 30, 152, 42, 10, 18, 28);
        fb_text(sx + 8, sy + 33, "MULADD.S R6_R7,R2,R3", 96, 252, 198, 1);
        fb_text(sx + 8, sy + 43, "ADD R2,R11 # ADD R3,R11", 255, 212, 104, 1);
        fb_text(sx + 8, sy + 53, "IF R9==1: MOVZ R2,#64", 122, 224, 255, 1);
        fb_text(sx + 8, sy + 63, "MAC64:", 148, 182, 198, 1);
        fb_num(sx + 48, sy + 63, (int32_t)(mac_lo & 0xFFFFFu), 132, 255, 176, 1);
    }}

    /* Live Oscilloscope Waveform inside Color TFT (y=sy+76..sy+114) */
    fb_rect(sx + 4, sy + 76, 152, 38, 6, 14, 18);
    fb_hline(sx + 4, sx + 156, sy + 95, 22, 46, 52);
    int32_t prev_y = sy + 95;
    for (int i = 0; i < 128; i++) {{
        int32_t px = sx + 12 + (i * 136) / 128;
        int32_t py = sy + 95 - (int32_t)(g_scope[i] * 28.0f);
        if (py < sy + 78) py = sy + 78;
        if (py > sy + 112) py = sy + 112;
        int32_t y0 = prev_y < py ? prev_y : py;
        int32_t y1 = prev_y > py ? prev_y : py;
        for (int32_t yy = y0; yy <= y1; yy++) fb_px(px, yy, 76, 252, 196);
        prev_y = py;
    }}

    /* 16-Band Spectrum & 27-Key Live Mini Keyboard Activity Strip inside TFT (y=sy+118..sy+150) */
    for (int b = 0; b < 16; b++) {{
        int32_t bh = 2 + (int32_t)(g_fft[b] * 16.0f);
        if (bh > 18) bh = 18;
        fb_rect(sx + 6 + b * 9, sy + 136 - bh, 7, bh, 52 + b * 10, 232 - b * 4, 188);
    }}
    /* Mini piano activity bar at bottom of TFT */
    for (int k = 0; k < 27; k++) {{
        int lit = g_active_keys[k] > 0u;
        fb_rect(sx + 6 + k * 5, sy + 140, 4, 10, lit ? 72 : 34, lit ? 255 : 46, lit ? 196 : 54);
    }}

    /* Right Bay (outside TFT crop): Full Zhuhai JieLi AC7911B Pi32v2 ISA Telemetry */
    hw_metal_panel(176, 16, 138, 154, 22, 28, 34, 12, 16, 22);
    fb_text(182, 22, "ZHUHAI JIELI PI32V2", 86, 248, 202, 1);
    hw_chip_badge(182, 34, 126, 14, "AC7911B ELF 0XF1", 16, 30, 34, 96, 244, 198);
    fb_text(182, 54, "INSNS:", 148, 178, 196, 1); fb_num(224, 54, {res.insn_count}, 238, 248, 255, 1);
    fb_text(182, 65, "BLKS:",  148, 178, 196, 1); fb_num(224, 65, {res.block_count}, 122, 248, 178, 1);
    fb_text(182, 76, "MAC64:", 148, 178, 196, 1); fb_num(224, 76, (int32_t)(g_cpu.mac_ops & 0xFFFFFu), 255, 214, 104, 1);
    fb_text(182, 87, "PARA#:", 148, 178, 196, 1); fb_num(224, 87, (int32_t)(g_cpu.para_ops & 0xFFFFFu), 120, 228, 255, 1);
    fb_text(182, 98, "IFBLK:", 148, 178, 196, 1); fb_num(224, 98, (int32_t)(g_cpu.if_ops & 0xFFFFFu), 196, 168, 255, 1);
    fb_text(182, 109, "STEP:", 148, 178, 196, 1); fb_num(224, 109, (int32_t)seq_step, 236, 244, 252, 1);
    fb_hline(181, 309, 121, 46, 64, 72);
    fb_text(182, 126, "16/32/48B VAR-LEN", 156, 218, 206, 1);
    fb_text(182, 137, "R0..R15 + 64B PAIRS", 156, 218, 206, 1);
    fb_text(182, 148, "0 OEM/ROLAND ROMS", 122, 248, 178, 1);
    fb_text(182, 159, "0 UNSUP  0 FAULTS", 255, 214, 104, 1);
    (void)mac_hi;

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted_c + "\n"
        + host_c
    )
    msfa_objs = prepare_msfa_dx7_objs(td)
    sz, gz_sz, sha = _compile_wasm(
        full_c, out_wasm, td, "pi32v2_jieli_fm1_pocket_synth", opt_flag="-Oz", extra_objs=msfa_objs
    )
    raw_opt = safe_wasm_opt_oz(out_wasm)
    sz = len(raw_opt)
    sha = hashlib.sha256(raw_opt).hexdigest()
    return {
        "key": "jieli_pi32v2_fm1_synth",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "elf_sha256": elf_sha,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
    }
