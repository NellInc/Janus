"""Clean-room Lifters for Notoriously 'Unemulatable' & Exotic Architectures:
  1. Intel iAPX 432 (1981 Bit-Aligned Variable-Length 6..321-Bit Capability Object CPU)
  2. Symbolics 3600 / MIT CADR Lisp Machine (36-Bit Tagged Words + CDR-Coding + GC Barriers)
  3. Intel i860 (1989 Dual-Issue + Exposed 3-Stage FP Pipeline Latches + 3D Z-Buffer)
  4. SNES Super FX (Argonaut GSU-2 RISC Coprocessor + 8-Pixel Cache + Bus Contention)
  5. INMOS Transputer T800 (1985 Occam/CSP 4-Link Hardware Message-Passing Mesh)
  6. Connection Machine CM-2 (1987 65,536-PE 1-Bit Bit-Serial 12D Hypercube SIMD)
  7. Nintendo Virtual Boy (1995 NEC V810 32-bit RISC + Dual-Eye Stereoscopic VIP)
  8. Neuromorphic Spiking Neural Core (Loihi / SpiNNaker Event-Driven AER LIF+STDP)
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import List, Tuple


@dataclass
class ExoticLiftResult:
    c_source: str
    prefix: str
    isa_name: str
    insn_count: int
    block_count: int
    input_sha256: str


# ===========================================================================
# 1. INTEL iAPX 432 (1981 BIT-ALIGNED CAPABILITY-BASED OBJECT CPU)
# ===========================================================================

def lift_iapx432_bitstream_to_c(bitstream: str, prefix: str = "i432") -> ExoticLiftResult:
    """Decode non-byte-aligned variable-bit-length Intel iAPX 432 instructions (bit offsets 0, 11, 24, 37...)
    with hardware Access Descriptor (AD) capability type/bounds enforcement -> freestanding C."""
    bits = "".join(c for c in bitstream if c in "01")
    sha = hashlib.sha256(bits.encode("ascii")).hexdigest()
    pos = 0
    decoded: List[Tuple[int, int, int, int, int]] = []  # (bit_off, op4, cap_idx3, type2, imm4)
    while pos + 13 <= len(bits):
        op4 = int(bits[pos : pos + 4], 2)
        cap3 = int(bits[pos + 4 : pos + 7], 2)
        typ2 = int(bits[pos + 7 : pos + 9], 2)
        imm4 = int(bits[pos + 9 : pos + 13], 2)
        decoded.append((pos, op4, cap3, typ2, imm4))
        # Variable bit-length: ops >= 8 carry a 4-bit extension field (17 bits total instead of 13!)
        pos += 17 if op4 >= 8 else 13

    if not decoded:
        raise ValueError("Empty iAPX 432 bitstream")

    lines = [
        f"/* Lifted from Intel iAPX 432 Bit-Aligned Capability Stream ({len(decoded)} variable-bit insns, {len(bits)} bits) */",
        f"typedef struct {{ uint32_t val; uint32_t limit; uint8_t obj_type; uint8_t rights; uint8_t marked; }} {prefix}_cap_t;",
        f"typedef struct {{ {prefix}_cap_t caps[8]; uint32_t stack[16]; uint32_t sp; uint32_t cap_faults; uint32_t gc_sweeps; uint32_t insns; }} {prefix}_cpu_t;",
        f"static void {prefix}_exec({prefix}_cpu_t *c, uint32_t inject_type_fault) {{",
    ]
    for bit_off, op4, cap3, typ2, imm4 in decoded:
        lines.append(f"    /* bit_offset={bit_off} (non-byte-aligned!) op={op4} cap=AD{cap3} req_type={typ2} imm={imm4} */")
        lines.append(f"    c->insns++;")
        if op4 == 1:  # CAP_LOAD (checks capability type tag & read right bit 0)
            lines.append(
                f"    if (c->caps[{cap3}].obj_type != (inject_type_fault ? 3u : {typ2}u) || !(c->caps[{cap3}].rights & 1u)) {{ c->cap_faults++; }} "
                f"else {{ c->stack[c->sp & 15u] = c->caps[{cap3}].val + {imm4}u; c->sp++; }}"
            )
        elif op4 == 2:  # CAP_ADD_STORE (checks write right bit 1 & limit)
            lines.append(
                f"    if (!(c->caps[{cap3}].rights & 2u) || c->caps[{cap3}].val >= c->caps[{cap3}].limit) {{ c->cap_faults++; }} "
                f"else {{ c->caps[{cap3}].val += {imm4 + 1}u; }}"
            )
        elif op4 == 9:  # 17-bit CAP_RESTRICT (monotonically narrows capability rights)
            lines.append(f"    c->caps[{cap3}].rights &= (uint8_t){imm4 & 3}u; c->caps[{cap3}].marked = 1u;")
        elif op4 == 10:  # 17-bit HARDWARE_GC_MARK_SWEEP
            lines.append(f"    c->gc_sweeps++; for (uint32_t _g = 0u; _g < 8u; _g++) {{ if (!c->caps[_g].marked && c->caps[_g].rights == 0u) c->caps[_g].val = 0u; }}")
        else:
            lines.append(f"    c->caps[{cap3}].val ^= ({imm4}u << 2);")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Intel iAPX 432 (Bit-Aligned Capability)", len(decoded), len(decoded), sha)


# ===========================================================================
# 2. SYMBOLICS 3600 / MIT CADR LISP MACHINE (36-BIT TAGGED ARCHITECTURE)
# ===========================================================================

def lift_lisp_machine_36bit_to_c(words36: List[int], prefix: str = "lisp36") -> ExoticLiftResult:
    """Lift 36-bit Symbolics 3600 tagged macroinstructions ([35:34]=CDR-code, [33:28]=tag, [27:0]=payload)."""
    raw = b"".join((w & 0xFFFFFFFFF).to_bytes(5, "big") for w in words36)
    sha = hashlib.sha256(raw).hexdigest()
    lines = [
        f"/* Lifted from Symbolics 3600 36-Bit Tagged Lisp Machine ({len(words36)} 36-bit words) */",
        f"/* Word36 layout: bits[35:34]=CDR-code (0=NORMAL,1=ERROR,2=NIL,3=NEXT), bits[33:28]=6-bit TypeTag, bits[27:0]=Payload */",
        f"typedef struct {{ uint64_t heap[64]; uint64_t stack[32]; uint32_t sp; uint32_t hp; uint32_t gc_barriers; uint32_t cdr_hits; uint32_t tag_traps; uint32_t insns; }} {prefix}_cpu_t;",
        f"static uint64_t {prefix}_mk36(uint32_t cdr, uint32_t tag, uint32_t pay) {{ return (((uint64_t)(cdr & 3u)) << 34) | (((uint64_t)(tag & 63u)) << 28) | ((uint64_t)(pay & 0x0FFFFFFFu)); }}",
        f"static void {prefix}_run({prefix}_cpu_t *c, uint32_t cdr_compact) {{",
    ]
    for pc, w36 in enumerate(words36):
        op = (w36 >> 28) & 0xFF
        arg = w36 & 0x0FFFFFFF
        lines.append(f"    /* 36b_word=0x{w36 & 0xFFFFFFFFF:09X} op=0x{op:02X} arg=0x{arg:07X} */")
        lines.append("    c->insns++;")
        if op == 0x01:  # PUSH-FIXNUM (tag=1)
            lines.append(f"    c->stack[c->sp++ & 31u] = {prefix}_mk36(0u, 1u, {arg}u);")
        elif op == 0x02:  # CONS (hardware tagged allocation + CDR-coding!)
            lines.append(
                f"    {{ uint64_t _d = c->stack[--c->sp & 31u], _a = c->stack[--c->sp & 31u]; "
                f"uint32_t _idx = c->hp & 63u; "
                f"c->heap[_idx] = (_a & 0x3FFFFFFFFull) | ((uint64_t)(cdr_compact ? 3u : 0u) << 34); "
                f"c->heap[(_idx + 1u) & 63u] = _d; c->hp += 2u; if (cdr_compact) c->cdr_hits++; "
                f"c->stack[c->sp++ & 31u] = {prefix}_mk36(0u, 2u, _idx); }}"
            )
        elif op == 0x03:  # CAR (hardware tag check + GC read barrier)
            lines.append(
                f"    {{ uint64_t _p = c->stack[(c->sp - 1u) & 31u]; uint32_t _t = (uint32_t)((_p >> 28) & 63u); "
                f"if (_t != 2u) {{ c->tag_traps++; }} else {{ c->gc_barriers++; c->stack[(c->sp - 1u) & 31u] = c->heap[_p & 63u]; }} }}"
            )
        elif op == 0x04:  # TAGGED-ADD (hardware fixnum tag verification)
            lines.append(
                f"    {{ uint64_t _b = c->stack[--c->sp & 31u], _a = c->stack[--c->sp & 31u]; "
                f"if (((_a >> 28) & 63u) == 1u && ((_b >> 28) & 63u) == 1u) {{ "
                f"c->stack[c->sp++ & 31u] = {prefix}_mk36(0u, 1u, (uint32_t)((_a + _b) & 0x0FFFFFFFu)); }} else {{ c->tag_traps++; }} }}"
            )
        else:  # GC-BARRIER-SWEEP
            lines.append("    c->gc_barriers += 4u;")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Symbolics 3600 (36-Bit Tagged Lisp)", len(words36), len(words36), sha)


# ===========================================================================
# 3. INTEL i860 (1989 DUAL-ISSUE + EXPOSED 3-STAGE FP PIPELINE LATCHES)
# ===========================================================================

def lift_i860_pipeline_to_c(words32: List[int], prefix: str = "i860") -> ExoticLiftResult:
    """Lift Intel i860 32-bit words with D-bit dual-instruction mode and exposed 3-stage pfadd/pfmul pipeline latches!"""
    raw = b"".join((w & 0xFFFFFFFF).to_bytes(4, "little") for w in words32)
    sha = hashlib.sha256(raw).hexdigest()
    lines = [
        f"/* Lifted from Intel i860 1989 Dual-Issue + Exposed 3-Stage FP Pipeline ({len(words32)} 32-bit words) */",
        f"typedef struct {{ float f[32]; uint32_t r[32]; float add_pipe[3]; float mul_pipe[3]; uint32_t zbuf[16]; uint32_t dual_pairs; uint32_t pipe_advances; uint32_t insns; }} {prefix}_cpu_t;",
        f"static void {prefix}_exec({prefix}_cpu_t *c) {{",
    ]
    for pc, w in enumerate(words32):
        op6 = (w >> 26) & 0x3F
        src2 = (w >> 21) & 0x1F
        dest = (w >> 16) & 0x1F
        src1 = (w >> 11) & 0x1F
        d_bit = (w >> 9) & 1
        sub7 = w & 0x7F
        lines.append(f"    /* PC={pc*4:03x} w=0x{w:08X} op={op6} d_bit={d_bit} sub=0x{sub7:02x} */")
        lines.append("    c->insns++;")
        if d_bit:
            lines.append("    c->dual_pairs++;")
        if op6 == 0x12 and sub7 == 0x30:  # pfadd.ss (EXPOSED 3-STAGE ADDER PIPELINE!)
            lines.append(
                f"    {{ float _in = c->f[{src1}] + c->f[{src2}]; "
                f"if ({dest}) c->f[{dest}] = c->add_pipe[2]; "
                f"c->add_pipe[2] = c->add_pipe[1]; c->add_pipe[1] = c->add_pipe[0]; c->add_pipe[0] = _in; c->pipe_advances++; }}"
            )
        elif op6 == 0x12 and sub7 == 0x20:  # pfmul.ss (EXPOSED 3-STAGE MULTIPLIER PIPELINE!)
            lines.append(
                f"    {{ float _in = c->f[{src1}] * c->f[{src2}]; "
                f"if ({dest}) c->f[{dest}] = c->mul_pipe[2]; "
                f"c->mul_pipe[2] = c->mul_pipe[1]; c->mul_pipe[1] = c->mul_pipe[0]; c->mul_pipe[0] = _in; c->pipe_advances++; }}"
            )
        elif op6 == 0x12 and sub7 == 0x5E:  # faddz (3D graphics Z-buffer interpolator!)
            lines.append(
                f"    {{ uint32_t _z = (uint32_t)((c->f[{src1}] + c->f[{src2}]) * 256.0f); "
                f"c->zbuf[{dest} & 15u] = _z; if ({dest}) c->f[{dest}] = (float)_z / 256.0f; }}"
            )
        else:  # integer core instruction paired in dual-issue mode
            lines.append(f"    if ({dest}) c->r[{dest}] = c->r[{src1}] + c->r[{src2}] + {sub7}u;")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Intel i860 (Dual-Issue Exposed Pipeline)", len(words32), len(words32), sha)


# ===========================================================================
# 4. SNES SUPER FX (ARGONAUT GSU-2 RISC COPROCESSOR + PIXEL CACHE)
# ===========================================================================

def lift_superfx_gsu_to_c(rom_bytes: bytes, prefix: str = "gsu") -> ExoticLiftResult:
    """Lift authentic SNES Super FX (GSU-2) opcodes including PLOT, COLOR, ADD, MULT, LOOP, and 8-pixel cache flush."""
    sha = hashlib.sha256(rom_bytes).hexdigest()
    lines = [
        f"/* Lifted from SNES Super FX Argonaut GSU-2 ({len(rom_bytes)} bytes, 8-pixel primary/secondary cache) */",
        f"typedef struct {{ uint16_t r[16]; uint8_t color; uint8_t cmode; uint8_t fb[64*64]; uint32_t plots; uint32_t cache_flushes; uint32_t bus_stalls; uint32_t insns; }} {prefix}_cpu_t;",
        f"static void {prefix}_plot({prefix}_cpu_t *g) {{",
        f"    uint32_t x = g->r[1] & 63u, y = g->r[2] & 63u;",
        f"    g->fb[y * 64u + x] = (g->cmode & 1u) ? (uint8_t)(g->color ^ ((x ^ y) & 1u)) : g->color;",
        f"    g->r[1] = (uint16_t)(g->r[1] + 1u); g->plots++;",
        f"    if ((g->r[1] & 7u) == 0u) g->cache_flushes++;",
        f"}}",
        f"static void {prefix}_exec({prefix}_cpu_t *g) {{",
        f"    uint8_t sreg = 0u, dreg = 0u;",
    ]
    pc = 0
    cnt = 0
    while pc < len(rom_bytes):
        op = rom_bytes[pc]
        pc += 1
        cnt += 1
        lines.append("    g->insns++;")
        if op == 0x00:  # STOP
            lines.append("    return;")
        elif op == 0x01:  # NOP
            lines.append("    g->bus_stalls++;")
        elif op == 0x4C:  # PLOT
            lines.append(f"    {prefix}_plot(g);")
        elif op == 0x4E:  # COLOR
            lines.append("    g->color = (uint8_t)(g->r[sreg] & 0xFFu);")
        elif 0x10 <= op <= 0x1F:  # TO Rn
            lines.append(f"    dreg = {op & 15}u;")
        elif 0xB0 <= op <= 0xBF:  # FROM Rn
            lines.append(f"    sreg = {op & 15}u;")
        elif 0x50 <= op <= 0x5F:  # ADD Rn
            lines.append(f"    g->r[dreg] = (uint16_t)(g->r[sreg] + g->r[{op & 15}u]);")
        elif 0x60 <= op <= 0x6F:  # SUB Rn
            lines.append(f"    g->r[dreg] = (uint16_t)(g->r[sreg] - g->r[{op & 15}u]);")
        elif 0x80 <= op <= 0x8F:  # MULT Rn
            lines.append(f"    g->r[dreg] = (uint16_t)((int8_t)g->r[sreg] * (int8_t)g->r[{op & 15}u]);")
        elif 0xA0 <= op <= 0xAF and pc < len(rom_bytes):  # IBT Rn, #pp
            imm = rom_bytes[pc]
            pc += 1
            s_imm = imm - 256 if imm >= 128 else imm
            lines.append(f"    g->r[{op & 15}u] = (uint16_t)({s_imm});")
        elif op == 0x3C:  # LOOP (decrement R12)
            lines.append("    g->r[12] = (uint16_t)(g->r[12] - 1u);")
        else:
            lines.append("    g->bus_stalls++;")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "SNES Super FX (Argonaut GSU-2)", cnt, cnt, sha)


# ===========================================================================
# 5. INMOS TRANSPUTER T800 (1985 OCCAM/CSP 4-LINK MESSAGE PASSING)
# ===========================================================================

def lift_transputer_t800_to_c(bytecode: bytes, prefix: str = "t800") -> ExoticLiftResult:
    """Lift authentic INMOS Transputer T800 8-bit prefix/primary/secondary opcodes (ldc, adc, opr->add/mul/in/out)."""
    sha = hashlib.sha256(bytecode).hexdigest()
    lines = [
        f"/* Lifted from INMOS Transputer T800 Occam/CSP Bytecode ({len(bytecode)} bytes, 4-link torus mesh) */",
        f"typedef struct {{ int32_t a, b, c; int32_t wmem[32]; int32_t link_out[4]; int32_t link_in[4]; uint32_t csp_msgs; uint32_t insns; }} {prefix}_node_t;",
        f"static void {prefix}_run_node({prefix}_node_t *n) {{",
        f"    int32_t oreg = 0;",
    ]
    for b in bytecode:
        fn = (b >> 4) & 0xF
        arg = b & 0xF
        lines.append("    n->insns++;")
        if fn == 0x2:  # pfix
            lines.append(f"    oreg = (oreg | {arg}) << 4;")
        elif fn == 0x6:  # nfix
            lines.append(f"    oreg = (~(oreg | {arg})) << 4;")
        elif fn == 0x4:  # ldc
            lines.append(f"    n->c = n->b; n->b = n->a; n->a = oreg | {arg}; oreg = 0;")
        elif fn == 0x8:  # adc
            lines.append(f"    n->a += (oreg | {arg}); oreg = 0;")
        elif fn == 0x7:  # ldl
            lines.append(f"    n->c = n->b; n->b = n->a; n->a = n->wmem[(oreg | {arg}) & 31]; oreg = 0;")
        elif fn == 0xD:  # stl
            lines.append(f"    n->wmem[(oreg | {arg}) & 31] = n->a; n->a = n->b; n->b = n->c; oreg = 0;")
        elif fn == 0xF:  # opr (secondary opcodes)
            lines.append(
                f"    {{ int32_t _op = oreg | {arg}; oreg = 0; "
                f"if (_op == 0x05) {{ n->a = n->b + n->a; n->b = n->c; }} /* add */ "
                f"else if (_op == 0x0C) {{ n->a = n->b - n->a; n->b = n->c; }} /* sub */ "
                f"else if (_op == 0x53) {{ n->a = n->b * n->a; n->b = n->c; }} /* prod */ "
                f"else if (_op == 0x0B) {{ n->link_out[n->b & 3] = n->a; n->csp_msgs++; }} /* out (CSP send) */ "
                f"else if (_op == 0x07) {{ n->a = n->link_in[n->b & 3]; n->csp_msgs++; }} /* in (CSP recv) */ }}"
            )
        else:
            lines.append("    oreg = 0;")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "INMOS Transputer T800 (Occam/CSP)", len(bytecode), len(bytecode), sha)


# ===========================================================================
# 6. CONNECTION MACHINE CM-2 (1987 65,536-PE 1-BIT 12D HYPERCUBE SIMD)
# ===========================================================================

def lift_cm2_paris_to_c(paris_ops: List[str], prefix: str = "cm2") -> ExoticLiftResult:
    """Lift authentic Thinking Machines CM-2 Paris 1-bit bit-serial SIMD + 12D hypercube router ops."""
    raw = "\n".join(paris_ops)
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    lines = [
        f"/* Lifted from Thinking Machines CM-2 Paris 1-Bit Hypercube SIMD ({len(paris_ops)} Paris ops, 256 virtual PEs) */",
        f"typedef struct {{ uint8_t reg_a[256]; uint8_t reg_b[256]; uint8_t flag[256]; uint32_t router_hops; uint32_t bit_ops; }} {prefix}_mesh_t;",
        f"static void {prefix}_exec({prefix}_mesh_t *m) {{",
    ]
    for op_line in paris_ops:
        parts = op_line.strip().split()
        op = parts[0].upper()
        if op == "CM_HYPERCUBE_XOR":
            dim = int(parts[1]) & 7
            mask = 1 << dim
            lines.append(
                f"    {{ uint8_t _tmp[256]; for (uint32_t _p = 0u; _p < 256u; _p++) _tmp[_p] = (uint8_t)(m->reg_a[_p] ^ m->reg_a[_p ^ {mask}u]); "
                f"for (uint32_t _p = 0u; _p < 256u; _p++) m->reg_a[_p] = _tmp[_p]; m->router_hops += 256u; m->bit_ops += 256u; }}"
            )
        elif op == "CM_ADD_1BIT":
            lines.append(
                "    for (uint32_t _p = 0u; _p < 256u; _p++) { uint8_t _s = (uint8_t)(m->reg_a[_p] + m->reg_b[_p] + m->flag[_p]); "
                "m->flag[_p] = (_s >> 4) & 1u; m->reg_a[_p] = _s & 15u; } m->bit_ops += 256u;"
            )
        elif op == "CM_NEWS_SHIFT":
            delta = int(parts[1])
            lines.append(
                f"    {{ uint8_t _tmp[256]; for (uint32_t _p = 0u; _p < 256u; _p++) _tmp[_p] = m->reg_b[(_p + {delta & 255}u) & 255u]; "
                f"for (uint32_t _p = 0u; _p < 256u; _p++) m->reg_b[_p] = _tmp[_p]; m->router_hops += 256u; }}"
            )
        else:
            raise ValueError(f"Unsupported CM-2 Paris op: {op!r}")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Connection Machine CM-2 (1-Bit Hypercube)", len(paris_ops), len(paris_ops), sha)


# ===========================================================================
# 7. NINTENDO VIRTUAL BOY (1995 NEC V810 32-BIT RISC + DUAL-EYE VIP)
# ===========================================================================

def lift_v810_vb_to_c(words16: List[int], prefix: str = "v810") -> ExoticLiftResult:
    """Lift authentic 16-bit NEC V810 RISC machine words (MOV, ADD, SUB, CMP, SHL, SHR, MUL) for Virtual Boy."""
    raw = b"".join((w & 0xFFFF).to_bytes(2, "little") for w in words16)
    sha = hashlib.sha256(raw).hexdigest()
    lines = [
        f"/* Lifted from Nintendo Virtual Boy NEC V810 32-bit RISC ({len(words16)} 16-bit V810 words) */",
        f"typedef struct {{ int32_t r[32]; uint32_t psw; int32_t vip_eye_l[16]; int32_t vip_eye_r[16]; uint32_t insns; }} {prefix}_cpu_t;",
        f"static void {prefix}_exec({prefix}_cpu_t *c) {{",
        f"    c->r[0] = 0;",
    ]
    for pc, hw in enumerate(words16):
        op6 = (hw >> 10) & 0x3F
        reg2 = (hw >> 5) & 0x1F
        reg1 = hw & 0x1F
        imm5 = reg1 - 32 if reg1 >= 16 else reg1
        lines.append("    c->insns++;")
        if op6 == 0x00:  # MOV reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] = c->r[{reg1}];")
        elif op6 == 0x01:  # ADD reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] += c->r[{reg1}];")
        elif op6 == 0x02:  # SUB reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] -= c->r[{reg1}];")
        elif op6 == 0x04:  # SHL reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] = (int32_t)((uint32_t)c->r[{reg2}] << (c->r[{reg1}] & 31));")
        elif op6 == 0x05:  # SHR reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] = (int32_t)((uint32_t)c->r[{reg2}] >> (c->r[{reg1}] & 31));")
        elif op6 == 0x08:  # MUL reg1, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] *= c->r[{reg1}];")
        elif op6 == 0x10:  # MOV imm5, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] = {imm5};")
        elif op6 == 0x11:  # ADD imm5, reg2
            lines.append(f"    if ({reg2}) c->r[{reg2}] += {imm5};")
        elif op6 == 0x1E:  # VIP stereo write (clean-room MMIO trap)
            lines.append(f"    c->vip_eye_l[{reg1} & 15] = c->r[{reg2}] - 6; c->vip_eye_r[{reg1} & 15] = c->r[{reg2}] + 6;")
        else:
            lines.append(f"    c->psw ^= 1u;")
    lines.append("}")
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Nintendo Virtual Boy (NEC V810 RISC)", len(words16), len(words16), sha)


# ===========================================================================
# 8. NEUROMORPHIC SPIKING CORE (LOIHI / SPINNAKER EVENT-DRIVEN AER LIF+STDP)
# ===========================================================================

def lift_neuromorphic_aer_to_c(synapse_netlist: str, prefix: str = "snn") -> ExoticLiftResult:
    """Lift a clockless event-driven AER Spiking Neural Network (LIF + STDP) descriptor -> freestanding C."""
    sha = hashlib.sha256(synapse_netlist.encode("utf-8")).hexdigest()
    edges: List[Tuple[int, int, float]] = []
    n_neurons = 16
    for raw_line in synapse_netlist.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        toks = line.split()
        if toks[0] == "NEURONS":
            n_neurons = int(toks[1])
        elif toks[0] == "SYN":
            edges.append((int(toks[1]), int(toks[2]), float(toks[3])))
    if not edges:
        raise ValueError("Neuromorphic AER netlist must declare at least one SYN edge")

    lines = [
        f"/* Lifted Clockless Neuromorphic AER Spiking Core ({n_neurons} LIF neurons, {len(edges)} STDP synapses) */",
        f"typedef struct {{ float v[{n_neurons}]; float trace[{n_neurons}]; uint8_t spiked[{n_neurons}]; float w[{len(edges)}]; uint32_t total_spikes; uint32_t aer_packets; }} {prefix}_core_t;",
        f"static void {prefix}_init_weights({prefix}_core_t *c) {{",
        *[f"    c->w[{i}] = {w:.4f}f;" for i, (_, _, w) in enumerate(edges)],
        f"}}",
        f"static void {prefix}_tick_aer({prefix}_core_t *c, float ext_drive, float stdp_lr) {{",
        f"    uint8_t prev[{n_neurons}];",
        f"    for (uint32_t i = 0u; i < {n_neurons}u; i++) {{ prev[i] = c->spiked[i]; c->spiked[i] = 0u; c->v[i] = c->v[i] * 0.88f + ext_drive * (0.04f + 0.015f * (float)(i & 3u)); c->trace[i] *= 0.85f; }}",
    ]
    for i, (src, dst, _) in enumerate(edges):
        lines.append(
            f"    if (prev[{src}]) {{ c->v[{dst}] += c->w[{i}]; c->aer_packets++; "
            f"if (stdp_lr > 0.0f) {{ c->w[{i}] += stdp_lr * (c->trace[{src}] - 0.15f); if (c->w[{i}] > 1.2f) c->w[{i}] = 1.2f; if (c->w[{i}] < 0.12f) c->w[{i}] = 0.12f; }} }}"
        )
    lines.extend([
        f"    for (uint32_t i = 0u; i < {n_neurons}u; i++) {{",
        f"        if (c->v[i] >= 1.0f) {{ c->v[i] = 0.0f; c->spiked[i] = 1u; c->trace[i] = 1.0f; c->total_spikes++; }}",
        f"    }}",
        f"}}",
    ])
    return ExoticLiftResult("\n".join(lines) + "\n", prefix, "Neuromorphic AER Spiking Core (LIF+STDP)", len(edges), n_neurons, sha)
