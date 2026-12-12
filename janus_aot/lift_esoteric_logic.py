"""Clean-room Esoteric Logic Lifters:
  1. Soviet Setun (1958 Balanced Ternary -1/0/+1 18-trit computer)
  2. MIT Pendulum Reversible CPU (Bijective Fredkin/Toffoli ISA, runs forward & backwards in time)
  3. Apollo Guidance Computer (1966 AGC Block II 15-bit ones'-complement + odd-parity + DSKY)
  4. Babbage Analytical Engine (1837 Mechanical Operation/Variable/Number Cards, 18-digit decimal)
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import List, Tuple


@dataclass
class EsotericLiftResult:
    c_source: str
    prefix: str
    isa_name: str
    insn_count: int
    block_count: int
    input_sha256: str


# ===========================================================================
# 1. SOVIET SETUN (1958 BALANCED TERNARY -1, 0, +1)
# ===========================================================================

def int_to_trits(val: int, width: int = 9) -> str:
    """Encode signed integer to balanced ternary string using T (-1), 0, 1 (+1), MSB first."""
    trits = []
    n = val
    for _ in range(width):
        r = n % 3
        n //= 3
        if r == 2:
            r = -1
            n += 1
        trits.append("T" if r == -1 else ("1" if r == 1 else "0"))
    return "".join(reversed(trits))


def trits_to_int(s: str) -> int:
    acc = 0
    for ch in s:
        acc = acc * 3 + (-1 if ch == "T" else (1 if ch == "1" else 0))
    return acc


def lift_setun_ternary_to_c(trit_words: List[str], prefix: str = "setun") -> EsotericLiftResult:
    """Lift authentic 9-trit balanced-ternary Setun instruction words into freestanding C.

    Word format (9 trits, MSB first): [op: 3 trits (-13..+13)] [addr: 6 trits (-364..+364)].
    """
    raw = "\n".join(trit_words)
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    for w in trit_words:
        if len(w) != 9 or any(c not in "T01" for c in w):
            raise ValueError(f"Invalid 9-trit balanced ternary word: {w!r}")

    lines = [
        f"/* Lifted from Soviet Setun 1958 Balanced Ternary ({len(trit_words)} 9-trit words) */",
        f"typedef struct {{ int32_t acc; int32_t r; int32_t mem[81]; int32_t pc; uint32_t steps; uint32_t carry_free_ops; int8_t trits_acc[18]; }} {prefix}_cpu_t;",
        f"static void {prefix}_unpack_trits(int32_t v, int8_t out[18]) {{",
        f"    int32_t n = v;",
        f"    for (int i = 0; i < 18; i++) {{",
        f"        int32_t r = n % 3; n /= 3;",
        f"        if (r == 2) {{ r = -1; n += 1; }} else if (r == -2) {{ r = 1; n -= 1; }}",
        f"        out[i] = (int8_t)r;",
        f"    }}",
        f"}}",
        f"static int32_t {prefix}_pack_trits(const int8_t in[18]) {{",
        f"    int32_t acc = 0, p3 = 1;",
        f"    for (int i = 0; i < 18; i++) {{ acc += (int32_t)in[i] * p3; p3 *= 3; }}",
        f"    return acc;",
        f"}}",
        f"static int32_t {prefix}_trit_gate(int32_t a, int32_t b, int mode) {{",
        f"    int8_t ta[18], tb[18], tc[18]; {prefix}_unpack_trits(a, ta); {prefix}_unpack_trits(b, tb);",
        f"    for (int i = 0; i < 18; i++) {{",
        f"        if (mode == 0) tc[i] = (ta[i] < tb[i]) ? ta[i] : tb[i]; /* TERNARY MIN */",
        f"        else if (mode == 1) tc[i] = (ta[i] > tb[i]) ? ta[i] : tb[i]; /* TERNARY MAX */",
        f"        else tc[i] = (ta[i] == tb[i]) ? ta[i] : 0; /* CONSENSUS */",
        f"    }}",
        f"    return {prefix}_pack_trits(tc);",
        f"}}",
        f"static void {prefix}_run({prefix}_cpu_t *c, uint32_t max_steps) {{",
        f"    for (uint32_t _st = 0u; _st < max_steps; _st++) {{",
        f"        c->steps++;",
        f"        switch (c->pc) {{",
    ]

    for pc, word in enumerate(trit_words):
        op = trits_to_int(word[:3])
        addr = trits_to_int(word[3:])
        idx = abs(addr) % 81
        lines.append(f"        case {pc}: /* {word} op={op} addr={addr} */")
        if op == 1:  # LOAD mem[idx]
            lines.append(f"            c->acc = c->mem[{idx}]; c->pc = {pc + 1}; break;")
        elif op == 2:  # LOAD IMM addr
            lines.append(f"            c->acc = {addr}; c->pc = {pc + 1}; break;")
        elif op == 3:  # ADD mem[idx] (balanced ternary)
            lines.append(f"            c->acc += c->mem[{idx}]; c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == -3:  # SUB mem[idx]
            lines.append(f"            c->acc -= c->mem[{idx}]; c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == 4:  # MUL mem[idx]
            lines.append(f"            c->acc = (c->acc * c->mem[{idx}]) % 19683; c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == 5:  # TERNARY MIN
            lines.append(f"            c->acc = {prefix}_trit_gate(c->acc, c->mem[{idx}], 0); c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == 6:  # TERNARY MAX
            lines.append(f"            c->acc = {prefix}_trit_gate(c->acc, c->mem[{idx}], 1); c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == 7:  # TERNARY CONSENSUS
            lines.append(f"            c->acc = {prefix}_trit_gate(c->acc, c->mem[{idx}], 2); c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == -1:  # NEG (trit inversion -1<->+1)
            lines.append(f"            c->acc = -c->acc; c->carry_free_ops++; c->pc = {pc + 1}; break;")
        elif op == 8:  # STORE mem[idx]
            lines.append(f"            c->mem[{idx}] = c->acc; c->pc = {pc + 1}; break;")
        elif op == 9:  # 3-WAY TERNARY BRANCH (acc < 0 -> addr, == 0 -> pc+1, > 0 -> pc+2)
            lines.append(f"            c->pc = (c->acc < 0) ? {idx} : ((c->acc == 0) ? {pc + 1} : {pc + 2}); break;")
        elif op == 0:  # HALT
            lines.append(f"            {prefix}_unpack_trits(c->acc, c->trits_acc); return;")
        else:
            lines.append(f"            c->pc = {pc + 1}; break;")

    lines.extend([
        f"        default: {prefix}_unpack_trits(c->acc, c->trits_acc); return;",
        f"        }}",
        f"    }}",
        f"    {prefix}_unpack_trits(c->acc, c->trits_acc);",
        f"}}",
    ])
    return EsotericLiftResult("\n".join(lines) + "\n", prefix, "Soviet Setun Balanced Ternary", len(trit_words), len(trit_words), sha)


# ===========================================================================
# 2. MIT PENDULUM REVERSIBLE CPU (FREDKIN / TOFFOLI BIJECTIVE ISA)
# ===========================================================================

def lift_pendulum_reversible_to_c(insns: List[str], prefix: str = "pend") -> EsotericLiftResult:
    """Lift a physically bijective Pendulum reversible program into C with BOTH forward (+1) and exact inverse (-1) execution!"""
    raw = "\n".join(insns)
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    fwd_cases: List[str] = []
    rev_cases: List[str] = []

    for pc, raw_i in enumerate(insns):
        parts = raw_i.strip().replace(",", " ").split()
        op = parts[0].upper()
        if op == "ADD":
            rd, rs = int(parts[1][1:]), int(parts[2][1:])
            if rd == rs:
                raise ValueError(f"Non-bijective ADD R{rd}, R{rs} violates Pendulum reversibility!")
            fwd_cases.append(f"        case {pc}: c->r[{rd}] += c->r[{rs}]; break;")
            rev_cases.append(f"        case {pc}: c->r[{rd}] -= c->r[{rs}]; break;")
        elif op == "SUB":
            rd, rs = int(parts[1][1:]), int(parts[2][1:])
            if rd == rs:
                raise ValueError(f"Non-bijective SUB R{rd}, R{rs} violates Pendulum reversibility!")
            fwd_cases.append(f"        case {pc}: c->r[{rd}] -= c->r[{rs}]; break;")
            rev_cases.append(f"        case {pc}: c->r[{rd}] += c->r[{rs}]; break;")
        elif op == "XOR":
            rd, rs = int(parts[1][1:]), int(parts[2][1:])
            if rd == rs:
                raise ValueError(f"Non-bijective XOR R{rd}, R{rs} violates Pendulum reversibility!")
            fwd_cases.append(f"        case {pc}: c->r[{rd}] ^= c->r[{rs}]; break;")
            rev_cases.append(f"        case {pc}: c->r[{rd}] ^= c->r[{rs}]; break;")
        elif op == "ADDI":
            rd, imm = int(parts[1][1:]), int(parts[2], 0)
            fwd_cases.append(f"        case {pc}: c->r[{rd}] += (uint32_t)({imm}); break;")
            rev_cases.append(f"        case {pc}: c->r[{rd}] -= (uint32_t)({imm}); break;")
        elif op == "ROTL":
            rd, sh = int(parts[1][1:]), int(parts[2], 0) & 31
            fwd_cases.append(f"        case {pc}: c->r[{rd}] = (c->r[{rd}] << {sh}) | (c->r[{rd}] >> {32 - sh}); break;")
            rev_cases.append(f"        case {pc}: c->r[{rd}] = (c->r[{rd}] >> {sh}) | (c->r[{rd}] << {32 - sh}); break;")
        elif op == "EXCH":
            ra, rb = int(parts[1][1:]), int(parts[2][1:])
            body = f"{{ uint32_t _t = c->r[{ra}]; c->r[{ra}] = c->r[{rb}]; c->r[{rb}] = _t; }}"
            fwd_cases.append(f"        case {pc}: {body} break;")
            rev_cases.append(f"        case {pc}: {body} break;")
        elif op == "TOFFOLI":
            rd, ra, rb = int(parts[1][1:]), int(parts[2][1:]), int(parts[3][1:])
            if rd in (ra, rb):
                raise ValueError("Toffoli target must be distinct from control registers")
            body = f"c->r[{rd}] ^= (c->r[{ra}] & c->r[{rb}]);"
            fwd_cases.append(f"        case {pc}: {body} break;")
            rev_cases.append(f"        case {pc}: {body} break;")
        elif op == "FREDKIN":
            rc, ra, rb = int(parts[1][1:]), int(parts[2][1:]), int(parts[3][1:])
            if rc in (ra, rb):
                raise ValueError("Fredkin control must be distinct from swap targets")
            body = f"{{ uint32_t _m = c->r[{rc}], _d = (c->r[{ra}] ^ c->r[{rb}]) & _m; c->r[{ra}] ^= _d; c->r[{rb}] ^= _d; }}"
            fwd_cases.append(f"        case {pc}: {body} break;")
            rev_cases.append(f"        case {pc}: {body} break;")
        else:
            raise ValueError(f"Unsupported Pendulum reversible op: {op!r}")

    n = len(insns)
    lines = [
        f"/* Lifted MIT Pendulum Bijective Reversible CPU ({n} reversible ops, 0 bits erased / Landauer limit) */",
        f"typedef struct {{ uint32_t r[8]; int32_t pc; int32_t dir; uint32_t fwd_steps; uint32_t rev_steps; uint32_t bits_erased; }} {prefix}_cpu_t;",
        f"static void {prefix}_step({prefix}_cpu_t *c, int32_t dir) {{",
        f"    c->dir = (dir >= 0) ? 1 : -1;",
        f"    if (c->dir > 0) {{",
        f"        int32_t idx = ((c->pc % {n}) + {n}) % {n};",
        f"        switch (idx) {{",
        *fwd_cases,
        f"        }}",
        f"        c->pc++; c->fwd_steps++;",
        f"    }} else {{",
        f"        c->pc--;",
        f"        int32_t idx = ((c->pc % {n}) + {n}) % {n};",
        f"        switch (idx) {{",
        *rev_cases,
        f"        }}",
        f"        c->rev_steps++;",
        f"    }}",
        f"    /* Every instruction is mathematically bijective: zero bits erased! */",
        f"    c->bits_erased = 0u;",
        f"}}",
    ]
    return EsotericLiftResult("\n".join(lines) + "\n", prefix, "MIT Pendulum Reversible ISA", n, n, sha)


# ===========================================================================
# 3. APOLLO GUIDANCE COMPUTER (1966 AGC BLOCK II, 15-BIT + ODD PARITY)
# ===========================================================================

def encode_agc_word_with_odd_parity(word15: int) -> int:
    """Attach AGC Block II bit-15 odd parity so total 1-bits across 16 bits is odd."""
    w = word15 & 0x7FFF
    ones = bin(w).count("1")
    parity = 0 if (ones & 1) else 1
    return w | (parity << 15)


def lift_agc_block2_to_c(words16: List[int], prefix: str = "agc") -> EsotericLiftResult:
    """Verify odd parity on every 16-bit AGC Block II rope-core word and lift 15-bit ones'-complement ops to C."""
    raw = b"".join(w.to_bytes(2, "big") for w in words16)
    sha = hashlib.sha256(raw).hexdigest()
    for pc, w16 in enumerate(words16):
        if (bin(w16 & 0xFFFF).count("1") & 1) == 0:
            raise ValueError(f"AGC Rope-Core Parity Alarm at octal {pc:04o}: word 0x{w16:04X} has even parity!")

    lines = [
        f"/* Lifted from 1966 Apollo Guidance Computer Block II ({len(words16)} odd-parity 15-bit rope-core words) */",
        f"typedef struct {{ int32_t a; int32_t l; int32_t q; int32_t z; uint32_t extend; int32_t erasable[256]; uint32_t dsky_prog; uint32_t dsky_verb; uint32_t dsky_noun; uint32_t alarm_code; uint32_t exec_load; uint32_t insns; }} {prefix}_cpu_t;",
        f"static int32_t {prefix}_ones_add(int32_t x, int32_t y) {{",
        f"    int32_t s = x + y;",
        f"    if (s > 16383) s = (s - 16384) + 1; /* end-around carry */",
        f"    if (s < -16383) s = (s + 16384) - 1;",
        f"    return s;",
        f"}}",
        f"static void {prefix}_run({prefix}_cpu_t *c, uint32_t max_steps) {{",
        f"    for (uint32_t _s = 0u; _s < max_steps; _s++) {{",
        f"        c->insns++;",
        f"        switch (c->z) {{",
    ]

    for pc, w16 in enumerate(words16):
        w15 = w16 & 0x7FFF
        op = (w15 >> 12) & 7
        addr = w15 & 0x0FFF
        eidx = addr & 0xFF
        lines.append(f"        case {pc}: /* octal {w15:05o} op={op} addr={addr:04o} */")
        if w15 == 0o00006:  # EXTEND
            lines.append(f"            c->extend = 1u; c->z = {pc + 1}; break;")
        elif op == 0:  # TC (Transfer Control)
            lines.append(f"            if (c->extend) {{ c->extend = 0u; c->dsky_prog = (uint32_t){addr & 0x7F}; c->z = {pc + 1}; }} else {{ c->q = {pc + 1}; c->z = {addr}; }} break;")
        elif op == 1:  # CCS (Count, Compare, Skip)
            lines.append(f"            {{ int32_t _v = c->erasable[{eidx}]; c->a = (_v > 0) ? (_v - 1) : ((_v < 0) ? (-_v - 1) : 0); c->z = (_v > 0) ? {pc + 1} : ((_v == 0) ? {pc + 2} : {pc + 3}); }} break;")
        elif op == 3:  # CA (Clear and Add)
            lines.append(f"            c->a = c->erasable[{eidx}]; c->z = {pc + 1}; break;")
        elif op == 4:  # CS (Clear and Subtract / Ones'-complement)
            lines.append(f"            c->a = -c->erasable[{eidx}]; c->z = {pc + 1}; break;")
        elif op == 5:  # TS (Transfer to Storage) / XCH
            lines.append(f"            c->erasable[{eidx}] = c->a; c->z = {pc + 1}; break;")
        elif op == 6:  # AD (Add ones'-complement)
            lines.append(f"            c->a = {prefix}_ones_add(c->a, c->erasable[{eidx}]); c->z = {pc + 1}; break;")
        elif op == 7:  # MASK / MP (when extended)
            lines.append(f"            if (c->extend) {{ c->extend = 0u; c->a = (c->a * c->erasable[{eidx}]) >> 8; }} else {{ c->a &= c->erasable[{eidx}]; }} c->z = {pc + 1}; break;")
        else:  # op == 2: DSKY / Executive Channel I/O
            lines.append(f"            c->dsky_verb = (uint32_t)(({addr} >> 6) & 63); c->dsky_noun = (uint32_t)({addr} & 63); c->z = {pc + 1}; break;")

    lines.extend([
        f"        default: return;",
        f"        }}",
        f"    }}",
        f"}}",
    ])
    return EsotericLiftResult("\n".join(lines) + "\n", prefix, "Apollo AGC Block II (15-bit + Parity)", len(words16), len(words16), sha)


# ===========================================================================
# 4. BABBAGE ANALYTICAL ENGINE (1837 MECHANICAL DECIMAL CARDS)
# ===========================================================================

def lift_babbage_cards_to_c(deck_text: str, prefix: str = "bab") -> EsotericLiftResult:
    """Lift 1837 Babbage Analytical Engine Operation/Variable/Number cards into exact fixed-decimal C."""
    sha = hashlib.sha256(deck_text.encode("utf-8")).hexdigest()
    cards = [ln.split("#", 1)[0].strip() for ln in deck_text.splitlines() if ln.split("#", 1)[0].strip()]
    if not cards:
        raise ValueError("Empty Babbage card deck")

    lines = [
        f"/* Lifted from 1837 Babbage Analytical Engine Card Deck ({len(cards)} cards, signed fixed-decimal Mill & Store) */",
        f"typedef struct {{ int64_t store[32]; int64_t ingress0; int64_t ingress1; int64_t egress; int32_t pc; uint32_t crank_turns; uint32_t carries; }} {prefix}_engine_t;",
        f"static void {prefix}_run({prefix}_engine_t *e, uint32_t max_cards) {{",
        f"    for (uint32_t _k = 0u; _k < max_cards; _k++) {{",
        f"        e->crank_turns++;",
        f"        switch (e->pc) {{",
    ]
    for pc, card in enumerate(cards):
        toks = card.split()
        head = toks[0].upper()
        lines.append(f"        case {pc}: /* {card} */")
        if head.startswith("N"):
            col = int(head[1:]) & 31
            val = int(toks[1])
            lines.append(f"            e->store[{col}] = {val}ll; e->pc = {pc + 1}; break;")
        elif head == "L":
            c0, c1 = int(toks[1]) & 31, int(toks[2]) & 31
            lines.append(f"            e->ingress0 = e->store[{c0}]; e->ingress1 = e->store[{c1}]; e->pc = {pc + 1}; break;")
        elif head == "+":
            lines.append(f"            e->egress = e->ingress0 + e->ingress1; e->carries += 3u; e->pc = {pc + 1}; break;")
        elif head == "-":
            lines.append(f"            e->egress = e->ingress0 - e->ingress1; e->carries += 2u; e->pc = {pc + 1}; break;")
        elif head == "*":
            lines.append(f"            e->egress = (e->ingress0 * e->ingress1) / 1000ll; e->carries += 7u; e->pc = {pc + 1}; break;")
        elif head == "/":
            lines.append(f"            e->egress = (e->ingress1 != 0ll) ? ((e->ingress0 * 1000ll) / e->ingress1) : 0ll; e->carries += 9u; e->pc = {pc + 1}; break;")
        elif head == "S":
            col = int(toks[1]) & 31
            lines.append(f"            e->store[{col}] = e->egress; e->pc = {pc + 1}; break;")
        elif head == "CB":
            step = int(toks[1])
            lines.append(f"            e->pc = (e->egress > 0ll) ? {max(0, pc - step)} : {pc + 1}; break;")
        elif head == "H":
            lines.append(f"            return;")
        else:
            raise ValueError(f"Unsupported Babbage card: {card!r}")

    lines.extend([
        f"        default: return;",
        f"        }}",
        f"    }}",
        f"}}",
    ])
    return EsotericLiftResult("\n".join(lines) + "\n", prefix, "Babbage Analytical Engine (1837)", len(cards), len(cards), sha)


# ===========================================================================
# 5. ALAN TURING & GORDON WELCHMAN'S 1940 BLETCHLEY PARK BOMBE
# ===========================================================================

def lift_turing_bombe_to_c(menu_text: str, prefix: str = "bombe") -> EsotericLiftResult:
    """Parse a Bletchley Park Bombe Crib Menu (plaintext<->ciphertext edge offsets) and lift the
    3-rotor Enigma I scrambler bank + Gordon Welchman 26x26 Diagonal Board electrical propagation to C."""
    sha = hashlib.sha256(menu_text.encode("utf-8")).hexdigest()
    edges: List[Tuple[int, int, int]] = []  # (letter_u 0..25, letter_v 0..25, step_offset)
    test_reg = 0
    for raw_line in menu_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        toks = line.split()
        if toks[0].upper() == "TEST_REG":
            test_reg = ord(toks[1].upper()[0]) - ord("A")
        elif toks[0].upper() == "MENU":
            u = ord(toks[1].upper()[0]) - ord("A")
            v = ord(toks[2].upper()[0]) - ord("A")
            off = int(toks[3])
            edges.append((u, v, off))
    if not edges:
        raise ValueError("Bombe menu must declare at least one MENU u v offset edge")

    lines = [
        f"/* Lifted from 1940 Turing-Welchman Bletchley Park Bombe Menu ({len(edges)} scrambler drums + 26x26 Diagonal Board) */",
        f"static const uint8_t {prefix}_r1[26] = {{4,10,12,5,11,6,3,16,21,25,13,19,14,22,24,7,23,20,18,15,0,8,1,17,2,9}};",
        f"static const uint8_t {prefix}_r2[26] = {{0,9,3,10,18,8,17,20,23,1,11,7,22,19,12,2,16,6,25,13,15,24,5,21,14,4}};",
        f"static const uint8_t {prefix}_r3[26] = {{1,3,5,7,9,11,2,15,17,19,23,21,25,13,24,4,8,22,6,0,10,12,20,18,16,14}};",
        f"static const uint8_t {prefix}_ukwb[26] = {{24,17,20,7,16,18,11,3,15,23,13,6,14,10,12,8,4,1,5,25,2,22,21,9,0,19}};",
        f"static uint8_t {prefix}_inv(const uint8_t tab[26], uint8_t y) {{ for (uint8_t i = 0u; i < 26u; i++) if (tab[i] == y) return i; return 0u; }}",
        f"static uint8_t {prefix}_scrambler(uint8_t ch, uint32_t pos) {{",
        f"    uint8_t p3 = (uint8_t)(pos % 26u), p2 = (uint8_t)((pos / 26u) % 26u), p1 = (uint8_t)((pos / 676u) % 26u);",
        f"    uint8_t x = (uint8_t)((ch + p3) % 26u); x = (uint8_t)(({prefix}_r3[x] + 26u - p3) % 26u);",
        f"    x = (uint8_t)((x + p2) % 26u); x = (uint8_t)(({prefix}_r2[x] + 26u - p2) % 26u);",
        f"    x = (uint8_t)((x + p1) % 26u); x = (uint8_t)(({prefix}_r1[x] + 26u - p1) % 26u);",
        f"    x = {prefix}_ukwb[x];",
        f"    x = (uint8_t)((x + p1) % 26u); x = (uint8_t)(({prefix}_inv({prefix}_r1, x) + 26u - p1) % 26u);",
        f"    x = (uint8_t)((x + p2) % 26u); x = (uint8_t)(({prefix}_inv({prefix}_r2, x) + 26u - p2) % 26u);",
        f"    x = (uint8_t)((x + p3) % 26u); x = (uint8_t)(({prefix}_inv({prefix}_r3, x) + 26u - p3) % 26u);",
        f"    return x;",
        f"}}",
        f"typedef struct {{ uint32_t drum_pos; uint32_t diag_live[26]; uint32_t stops; uint32_t sweeps; uint32_t active_wires; uint32_t last_stop_pos; }} {prefix}_machine_t;",
        f"static uint32_t {prefix}_sweep_position({prefix}_machine_t *m, uint32_t base_pos, uint32_t use_diag_board) {{",
        f"    m->drum_pos = base_pos % 17576u;",
        f"    for (uint32_t i = 0u; i < 26u; i++) m->diag_live[i] = 0u;",
        f"    /* Energize test register {chr(ord('A')+test_reg)} assuming stecker hypothesis 'A' */",
        f"    m->diag_live[{test_reg}u] |= 1u;",
        f"    for (uint32_t iter = 0u; iter < 6u; iter++) {{",
        f"        uint32_t changed = 0u;",
    ]
    for u, v, off in edges:
        lines.append(
            f"        for (uint32_t b = 0u; b < 26u; b++) {{ "
            f"if ((m->diag_live[{u}u] >> b) & 1u) {{ uint8_t y = {prefix}_scrambler((uint8_t)b, m->drum_pos + {off}u); "
            f"if (!((m->diag_live[{v}u] >> y) & 1u)) {{ m->diag_live[{v}u] |= (1u << y); changed = 1u; }} }} "
            f"if ((m->diag_live[{v}u] >> b) & 1u) {{ uint8_t y = {prefix}_scrambler((uint8_t)b, m->drum_pos + {off}u); "
            f"if (!((m->diag_live[{u}u] >> y) & 1u)) {{ m->diag_live[{u}u] |= (1u << y); changed = 1u; }} }} }}"
        )
    lines.extend([
        f"        /* Gordon Welchman Diagonal Board symmetry: wire(r, c) <=> wire(c, r) */",
        f"        if (use_diag_board) {{",
        f"            for (uint32_t r = 0u; r < 26u; r++) {{",
        f"                uint32_t mask = m->diag_live[r];",
        f"                for (uint32_t col = 0u; col < 26u; col++) {{",
        f"                    if (((mask >> col) & 1u) && !((m->diag_live[col] >> r) & 1u)) {{ m->diag_live[col] |= (1u << r); changed = 1u; }}",
        f"                }}",
        f"            }}",
        f"        }}",
        f"        if (!changed) break;",
        f"    }}",
        f"    uint32_t tr_bits = 0u, tot_wires = 0u;",
        f"    for (uint32_t b = 0u; b < 26u; b++) {{",
        f"        if ((m->diag_live[{test_reg}u] >> b) & 1u) tr_bits++;",
        f"        uint32_t w = m->diag_live[b]; while (w) {{ tot_wires += (w & 1u); w >>= 1; }}",
        f"    }}",
        f"    m->active_wires = tot_wires; m->sweeps++;",
        f"    /* Authentic Bombe STOP condition: test register has 1 live wire (consistent) or 25 live wires (unique complement)! */",
        f"    uint32_t is_stop = (tr_bits == 1u || tr_bits == 25u) ? 1u : 0u;",
        f"    if (is_stop) {{ m->stops++; m->last_stop_pos = m->drum_pos; }}",
        f"    return is_stop;",
        f"}}",
    ])
    return EsotericLiftResult("\n".join(lines) + "\n", prefix, "Turing-Welchman 1940 Bletchley Park Bombe", len(edges), 26, sha)

