#!/usr/bin/env python3
"""JANUS-AOT v2.0.0 Track F.4: Unmodified libsodium (ISC) + xxHash (BSD-2) Crypto & Hash Showcase WASM.

Compiles unmodified vendored upstream C sources:
  - jedisct1/libsodium `chacha20_ref.c` (ISC License, `fixtures_p84_wave1/libsodium/chacha20_ref.c`)
  - Cyan4973/xxHash `xxhash.h` (BSD-2-Clause, `fixtures_p84_wave1/xxhash/xxhash.h`)
into a freestanding x86-64 ELF64 binary, lifts every x86-64 instruction strictly via
`lift_x64_driver(..., strict=True)` with universal `--harden` guards, and builds a compact
zero-import WebAssembly binary (`docs/assets/wasm/x64_libsodium_xxhash_upstream.wasm`).

Verifies RFC 8439 Section 2.4.2 ChaCha20-IETF test vector, interactive user-text encryption +
decryption roundtrip, XXH32 + XXH64 bit-exact parity against native host C, and all 5
`--harden` traps (`-11..-15`) in Node.js.

License: Apache-2.0 (builder); embedded lifted code carries ISC (libsodium) + BSD-2-Clause (xxHash).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PA_NTMINI = Path("/Users/nellwatson/.gemini/antigravity/worktrees/PA/janus_binary_rewriting/research/win98-dvd-fix/ntmini")
for p in (_REPO_ROOT, _PA_NTMINI):
    if p.is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from janus_aot.formats import load_driver_bytes
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, find_wasm_opt
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c

_W1_DIR = _PA_NTMINI / "janus_aot" / "fixtures_p84_wave1"
_OUT_WASM = _REPO_ROOT / "docs" / "assets" / "wasm" / "x64_libsodium_xxhash_upstream.wasm"


def _find_lld() -> str:
    for cand in ("/opt/homebrew/opt/lld/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", "ld.lld"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    raise FileNotFoundError("ld.lld required")


def _stage_freestanding_headers(inc_dir: Path) -> None:
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "private").mkdir(exist_ok=True)
    (inc_dir / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void *memcpy(void *d, const void *s, size_t n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;for(size_t i=0;i<n;++i)a[i]=b[i];return d;}\n"
        "static inline void *memset(void *d, int c, size_t n){unsigned char *a=(unsigned char*)d;for(size_t i=0;i<n;++i)a[i]=(unsigned char)c;return d;}\n"
        "static inline int memcmp(const void *p, const void *q, size_t n){const unsigned char *a=(const unsigned char*)p,*b=(const unsigned char*)q;for(size_t i=0;i<n;++i){if(a[i]!=b[i])return a[i]-b[i];}return 0;}\n",
        encoding="utf-8",
    )
    (inc_dir / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (inc_dir / "limits.h").write_text("#pragma once\n#define CHAR_BIT 8\n#define UINT_MAX 0xFFFFFFFFu\n", encoding="utf-8")
    (inc_dir / "core.h").write_text("#pragma once\n", encoding="utf-8")
    (inc_dir / "crypto_stream_chacha20.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "#define crypto_stream_chacha20_KEYBYTES 32U\n"
        "#define crypto_stream_chacha20_NONCEBYTES 8U\n"
        "#define crypto_stream_chacha20_ietf_NONCEBYTES 12U\n",
        encoding="utf-8",
    )
    (inc_dir / "utils.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void sodium_memzero(void *const pnt, const size_t len) {\n"
        "    volatile unsigned char *p = (volatile unsigned char *)pnt;\n"
        "    for (size_t i = 0; i < len; ++i) p[i] = 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (inc_dir / "private" / "common.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#define COMPILER_ASSERT(X) (void)sizeof(char[(X) ? 1 : -1])\n"
        "#define SODIUM_C99(X) X\n"
        "static inline uint32_t rotl32(const uint32_t x, const int b) { return (x << b) | (x >> (32 - b)); }\n"
        "#define ROTL32(x, b) rotl32((x), (b))\n"
        "static inline uint32_t load32_le(const uint8_t src[4]) {\n"
        "    return ((uint32_t)src[0]) | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);\n"
        "}\n"
        "static inline void store32_le(uint8_t dst[4], uint32_t w) {\n"
        "    dst[0]=(uint8_t)w; dst[1]=(uint8_t)(w>>8); dst[2]=(uint8_t)(w>>16); dst[3]=(uint8_t)(w>>24);\n"
        "}\n"
        "#define LOAD32_LE(SRC) load32_le(SRC)\n"
        "#define STORE32_LE(DST, W) store32_le((DST), (W))\n",
        encoding="utf-8",
    )
    (inc_dir / "stream_chacha20.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "typedef struct crypto_stream_chacha20_implementation {\n"
        "    int (*stream)(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);\n"
        "    int (*stream_ietf_ext)(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);\n"
        "    int (*stream_xor_ic)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, uint64_t, const unsigned char *);\n"
        "    int (*stream_ietf_ext_xor_ic)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, uint32_t, const unsigned char *);\n"
        "} crypto_stream_chacha20_implementation;\n",
        encoding="utf-8",
    )
    (inc_dir / "chacha20_ref.h").write_text("#pragma once\n", encoding="utf-8")
    # Also place chacha20_ref.c inside a subdir so `#include "../stream_chacha20.h"` resolves cleanly!
    sub = inc_dir / "ref"
    sub.mkdir(exist_ok=True)
    shutil.copyfile(_W1_DIR / "libsodium" / "chacha20_ref.c", sub / "chacha20_ref.c")
    shutil.copyfile(_W1_DIR / "xxhash" / "xxhash.h", inc_dir / "xxhash.h")


GUEST_X64_SRC = r"""
#include <stdint.h>
#include <stddef.h>
#define XXH_INLINE_ALL
#define XXH_NO_STDLIB
#include "xxhash.h"
#include "ref/chacha20_ref.c"

typedef struct {
    uint32_t in_len;
    uint32_t ic;
    uint32_t xxh32;
    uint32_t rfc_ok;
    uint64_t xxh64;
    uint64_t xxh64_ct;
    uint8_t  key[32];
    uint8_t  nonce[12];
} CryptoJob;

/* Entry function invoked by WASM harness:
 * RDI = CryptoJob*, RSI = plaintext*, RDX = ciphertext*, RCX = decrypted*
 * Returns 0 on success (RFC 8439 ChaCha20-IETF + roundtrip + XXH32 + XXH64).
 */
uint64_t _start(CryptoJob *job, const uint8_t *pt, uint8_t *ct, uint8_t *dec) {
    /* 1. Compute unmodified upstream xxHash32 + xxHash64 on plaintext */
    job->xxh32 = XXH32(pt, job->in_len, 0x20260001u);
    job->xxh64 = XXH64(pt, job->in_len, 0x20260002ULL);

    /* 2. Encrypt plaintext with unmodified upstream libsodium ChaCha20-IETF (RFC 8439) */
    stream_ietf_ext_ref_xor_ic(ct, pt, (unsigned long long)job->in_len, job->nonce, job->ic, job->key);
    job->xxh64_ct = XXH64(ct, job->in_len, 0x20260002ULL);

    /* 3. Decrypt ciphertext back into dec[] to prove invertibility */
    stream_ietf_ext_ref_xor_ic(dec, ct, (unsigned long long)job->in_len, job->nonce, job->ic, job->key);

    /* 4. Self-verify RFC 8439 Section 2.4.2 canonical test vector (counter=1, 114 bytes) */
    uint8_t rk[32];
    for (int i = 0; i < 32; ++i) rk[i] = (uint8_t)i;
    const uint8_t rn[12] = { 0,0,0,0, 0,0,0,0x4a, 0,0,0,0 };
    const char *rp = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t rct[114];
    stream_ietf_ext_ref_xor_ic(rct, (const uint8_t *)rp, 114ULL, rn, 1u, rk);
    /* First 8 bytes of RFC 8439 Section 2.4.2 ciphertext: 6e 2e 35 9a 25 68 f9 80 */
    job->rfc_ok = (rct[0] == 0x6eu && rct[1] == 0x2eu && rct[2] == 0x35u && rct[3] == 0x9au &&
                   rct[4] == 0x25u && rct[5] == 0x68u && rct[6] == 0xf9u && rct[7] == 0x80u) ? 1u : 0u;
    return job->rfc_ok ? 0ULL : 1ULL;
}
"""


def build_showcase_wasm(out_wasm: Path = _OUT_WASM) -> Dict[str, Any]:
    clang = find_wasm_clang()
    wasm_ld = find_wasm_ld()
    wasm_opt = find_wasm_opt()
    lld = _find_lld()
    node = shutil.which("node")
    assert clang and wasm_ld and node, "clang, wasm-ld, node required"

    with tempfile.TemporaryDirectory(prefix="janus_sodium_xxh_") as td:
        tdp = Path(td)
        inc_dir = tdp / "inc"
        _stage_freestanding_headers(inc_dir)

        guest_c = tdp / "guest_crypto.c"
        guest_o = tdp / "guest_crypto.o"
        guest_elf = tdp / "guest_crypto.elf"
        guest_c.write_text(GUEST_X64_SRC, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=x86_64-unknown-linux-gnu", "-O2",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-pic", "-fno-pie", "-mno-sse", "-mno-sse2", "-mno-mmx", "-mno-red-zone",
                "-I", str(inc_dir), "-I", str(inc_dir / "ref"),
                "-c", str(guest_c), "-o", str(guest_o),
            ],
            check=True,
        )
        subprocess.run(
            [lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", str(guest_o), "-o", str(guest_elf)],
            check=True,
        )
        elf_bytes = guest_elf.read_bytes()
        elf_sha = hashlib.sha256(elf_bytes).hexdigest()

        drv = load_driver_bytes(elf_bytes, name="libsodium_xxhash_x64.elf")
        lift = lift_x64_driver(drv, prefix="sx", strict=True)
        assert not lift.unsupported, f"Unsupported insns: {lift.unsupported}"
        hres = harden_lifted_c(lift)
        lifted_c = hres.lift.c_source

        # Strip stdlib includes that clash with freestanding wasm32-unknown-unknown
        lifted_c = lifted_c.replace("#include <stdio.h>", "/* freestanding */")
        lifted_c = lifted_c.replace("#include <stdlib.h>", "/* freestanding */")
        lifted_c = lifted_c.replace("#include <string.h>", "/* freestanding */")

        harness = f"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define WASM_EXPORT __attribute__((visibility("default")))
static void *memset(void *d, int c, size_t n) {{ unsigned char *p=(unsigned char*)d; for(size_t i=0;i<n;++i) p[i]=(unsigned char)c; return d; }}
static void *memcpy(void *d, const void *s, size_t n) {{ unsigned char *a=(unsigned char*)d; const unsigned char *b=(const unsigned char*)s; for(size_t i=0;i<n;++i) a[i]=b[i]; return d; }}
static int memcmp(const void *p, const void *q, size_t n) {{ const unsigned char *a=(const unsigned char*)p,*b=(const unsigned char*)q; for(size_t i=0;i<n;++i) if(a[i]!=b[i]) return (int)a[i]-(int)b[i]; return 0; }}
__int128 __multi3(__int128 a, __int128 b) {{
    uint64_t al = (uint64_t)a, ah = (uint64_t)((unsigned __int128)a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = (uint32_t)al, a1 = al >> 32, b0 = (uint32_t)bl, b1 = bl >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    uint64_t lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((unsigned __int128)hi << 64) | lo);
}}

{lifted_c}

typedef struct {{
    uint32_t in_len;
    uint32_t ic;
    uint32_t xxh32;
    uint32_t rfc_ok;
    uint64_t xxh64;
    uint64_t xxh64_ct;
    uint8_t  key[32];
    uint8_t  nonce[12];
}} CryptoJob;

static uint8_t g_img_ram[SX_IMAGE_SIZE];
static uint8_t g_stack_ram[65536];
static uint8_t g_in_buf[65536];
static uint8_t g_ct_buf[65536];
static uint8_t g_dec_buf[65536];
static CryptoJob g_job;
static uint32_t g_blocks = 0, g_faults = 0;

WASM_EXPORT uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_input_cap(void) {{ return (uint32_t)sizeof(g_in_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_ct_ptr(void) {{ return (uint32_t)(uintptr_t)g_ct_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_dec_ptr(void) {{ return (uint32_t)(uintptr_t)g_dec_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_xxh32(void) {{ return g_job.xxh32; }}
WASM_EXPORT uint32_t janus_wasm_get_xxh64_lo(void) {{ return (uint32_t)(g_job.xxh64 & 0xFFFFFFFFu); }}
WASM_EXPORT uint32_t janus_wasm_get_xxh64_hi(void) {{ return (uint32_t)(g_job.xxh64 >> 32); }}
WASM_EXPORT uint32_t janus_wasm_get_xxh64_ct_lo(void) {{ return (uint32_t)(g_job.xxh64_ct & 0xFFFFFFFFu); }}
WASM_EXPORT uint32_t janus_wasm_get_xxh64_ct_hi(void) {{ return (uint32_t)(g_job.xxh64_ct >> 32); }}
WASM_EXPORT uint32_t janus_wasm_get_rfc_ok(void) {{ return g_job.rfc_ok; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_crypto(uint32_t in_len, uint32_t counter) {{
    if (in_len > sizeof(g_in_buf)) in_len = (uint32_t)sizeof(g_in_buf);
    memcpy(g_img_ram, sx_image_bytes, SX_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_ct_buf, 0, in_len);
    memset(g_dec_buf, 0, in_len);
    memset(&g_job, 0, sizeof(g_job));
    g_job.in_len = in_len;
    g_job.ic = counter;
    for (int i = 0; i < 32; ++i) g_job.key[i] = (uint8_t)i;
    g_job.nonce[7] = 0x4au;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, SX_IMAGE_BASE, SX_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x40000000ULL, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x50000000ULL, sizeof(g_job), (uint8_t *)&g_job, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x51000000ULL, sizeof(g_in_buf), g_in_buf, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x52000000ULL, sizeof(g_ct_buf), g_ct_buf, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x53000000ULL, sizeof(g_dec_buf), g_dec_buf, JANUS_MEM_RAM);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X64_RSP] = 0x4000F000ULL;
    cpu.r[X64_RDI] = 0x50000000ULL;
    cpu.r[X64_RSI] = 0x51000000ULL;
    cpu.r[X64_RDX] = 0x52000000ULL;
    cpu.r[X64_RCX] = 0x53000000ULL;

    janus_harden_reset();
    janus_harden_set_max_blocks(50000000ULL);
    sx_call(&cpu, SX_ENTRY_VA);

    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    int rt_ok = (memcmp(g_in_buf, g_dec_buf, in_len) == 0);
    if (g_faults || g_janus_harden.last_error) return -99;
    return (cpu.r[X64_RAX] == 0ULL && g_job.rfc_ok && rt_ok) ? 0 : 1;
}}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
"""
        w_c = tdp / "wasm_main.c"
        w_o = tdp / "wasm_main.o"
        w_raw = tdp / "raw.wasm"
        w_opt = tdp / "opt.wasm"
        w_c.write_text(harness, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding", "-fno-builtin",
                "-mbulk-memory", "-msign-ext", "-mmutable-globals", "-mnontrapping-fptoint", "-mtail-call",
                "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
                "-c", str(w_c), "-o", str(w_o),
            ],
            check=True,
        )
        subprocess.run(
            [
                wasm_ld, "--no-entry", "--export-dynamic", "--gc-sections", "--strip-all",
                "--initial-memory=2097152", "--max-memory=4194304",
                str(w_o), "-o", str(w_raw),
            ],
            check=True,
        )
        if wasm_opt:
            subprocess.run(
                [wasm_opt, "-Oz", "--converge", "--enable-bulk-memory", "--enable-sign-ext", "--enable-nontrapping-float-to-int", "--enable-tail-call", str(w_raw), "-o", str(w_opt)],
                check=True,
            )
        else:
            shutil.copyfile(w_raw, w_opt)

        # Verify bit-exact parity + RFC 8439 + roundtrip + 5 --harden traps in Node.js!
        nat_c = tdp / "nat_xxh.c"
        nat_bin = tdp / "nat_xxh"
        test_msg = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        nat_c.write_text(
            '#include <stdio.h>\n#include <stdint.h>\n#define XXH_INLINE_ALL\n#include "xxhash.h"\n'
            f'int main(void){{ const char *s="{test_msg}"; '
            f'printf("%08x %016llx\\n", XXH32(s,{len(test_msg)},0x20260001u), (unsigned long long)XXH64(s,{len(test_msg)},0x20260002ULL)); return 0; }}\n',
            encoding="utf-8",
        )
        sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else clang
        subprocess.run([sys_cc, "-O2", "-I", str(_W1_DIR / "xxhash"), str(nat_c), "-o", str(nat_bin)], check=True)
        exp_h32, exp_h64 = subprocess.run([str(nat_bin)], capture_output=True, text=True, check=True).stdout.strip().split()

        verify_js = r"""
const fs = require("fs"), assert = require("assert");
(async () => {
  const m = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const { exports: ex } = await WebAssembly.instantiate(m, {});
  const msg = process.argv[2];
  const b = Buffer.from(msg, "utf8");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr() >>> 0, b.length).set(b);
  assert.strictEqual(ex.janus_wasm_run_crypto(b.length, 1) | 0, 0);
  assert.strictEqual(ex.janus_wasm_get_rfc_ok() >>> 0, 1);
  assert.strictEqual(ex.janus_wasm_get_fault_count() >>> 0, 0);
  assert.strictEqual(ex.janus_wasm_get_last_harden_err() | 0, 0);
  const h32 = (ex.janus_wasm_get_xxh32() >>> 0).toString(16).padStart(8, "0");
  const h64 = ((BigInt(ex.janus_wasm_get_xxh64_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_xxh64_lo() >>> 0)).toString(16).padStart(16, "0");
  assert.strictEqual(h32, process.argv[3], "XXH32 mismatch");
  assert.strictEqual(h64, process.argv[4], "XXH64 mismatch");
  const ct = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_ct_ptr() >>> 0, b.length);
  assert.strictEqual(ct.slice(0, 4).toString("hex"), "6e2e359a", "RFC 8439 ChaCha20 prefix mismatch");
  const dec = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_dec_ptr() >>> 0, b.length).toString("utf8");
  assert.strictEqual(dec, msg, "Decrypt roundtrip mismatch");
  assert.deepStrictEqual([1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i) | 0), [-11,-12,-13,-14,-15]);
  console.log(JSON.stringify({ ok: true, h32, h64, ct_hex: ct.slice(0, 8).toString("hex"), blocks: ex.janus_wasm_get_block_count() >>> 0 }));
})();
"""
        vr = subprocess.run([node, "-e", verify_js, "--", str(w_opt), test_msg, exp_h32, exp_h64], capture_output=True, text=True)
        if vr.returncode != 0:
            raise RuntimeError(f"Node verify failed (rc={vr.returncode}):\nSTDOUT:\n{vr.stdout}\nSTDERR:\n{vr.stderr}")
        out_wasm.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(w_opt, out_wasm)
        wb = out_wasm.read_bytes()
        return {
            "wasm": str(out_wasm),
            "bytes": len(wb),
            "sha256": hashlib.sha256(wb).hexdigest(),
            "elf_bytes": len(elf_bytes),
            "elf_sha256": elf_sha,
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "verify": json.loads(vr.stdout.strip()),
        }


if __name__ == "__main__":
    print(json.dumps(build_showcase_wasm(), indent=2))
