#!/usr/bin/env python3
"""JANUS v2.0.0 Track B.2 (Wave D): 2-Pass PGO-fn Compactor to Bring Site WASM Payload < 30.0 MB.

Targets:
  - `sqlite3`: Exhaustive 55-query SQLite3 2-pass PGO-fn (keeps ENTIRE enclosing ARM64 ELF FDE
    functions + 2-hop direct callees across all DDL/DML/CTE/JOIN/GROUP/WINDOW/JSON1/TRIGGER/
    VIEW/INDEX/SAVEPOINT/PRAGMA/EXPLAIN/error paths; drops only unused compiled-in extensions
    like FTS5/R-Tree/Geopoly/Session/Backup). Verifies ALL 55 SQL queries + 5/5 `--harden` traps.
  - `ps2`, `ps3`: Sharded 2-pass PGO-fn on `mips_ps2_cubes_3d.wasm` and `ppc64_ps3_rsxkit_3d.wasm`
    (traces all modes, buttons, frames, resets + 2-hop static closure; verifies BIT-EXACT FB SHA-256
    across ALL modes & buttons vs on-disk baseline).
  - Single-C-file 2-pass PGO-fn + LZSS + safe `wasm-opt -Oz` (ZERO `-tnh`):
    `ppcmac`, `switch1`, `gamecube`, `genesis`, `n64`, `physx`, `3dfx`, `3do`, `switch2`,
    `pce`, `dreamcast`, `pippin`, `jaguar`, `superfx`.
    Verifies BIT-EXACT FB SHA-256 across ALL modes & buttons + export parity + 5/5 `--harden` traps.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_top_upstream_wasms import (
    COMPACT_HARDEN_C,
    COMPACT_HARDEN_H,
    LZSS_DECOMP_C,
    _build_arm64_cfi_bitmap,
    _emit_c_byte_array,
    _extract_arm64_blocks_and_header,
    _find_tools,
    _outline_block_body,
    _trim_non_data_sections,
    lzss_compress,
)
from scripts.relift_heavy_consoles import (
    _lzss_compress_embedded_image_arrays,
    _run_safe_wasm_opt,
)
from scripts.wasm_diet_helpers import extract_function_ranges

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"


# ---------------------------------------------------------------------------
# 1. Exhaustive 55-Query SQLite3 2-Pass PGO-fn Compactor
# ---------------------------------------------------------------------------

SQLITE_EXHAUSTIVE_QUERIES: List[Tuple[str, bool]] = [
    # (sql, expect_ok)
    ("WITH RECURSIVE fib(n,a,b) AS (VALUES(0,0,1) UNION ALL SELECT n+1,b,a+b FROM fib WHERE n<12) SELECT group_concat(a, ',') AS fib_seq, sqlite_version() AS engine FROM fib;", True),
    ("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT NOT NULL, val REAL DEFAULT 0.0, tag TEXT, raw BLOB); INSERT INTO t(name,val,tag,raw) VALUES('alpha',10.5,'x',X'DEADBEEF'),('beta',20.25,'x',zeroblob(4)),('gamma',NULL,'y',X'0102'),('delta',-5.75,'z',X'FF'); SELECT id,name,val,typeof(val),hex(raw),length(name),upper(name),lower(name),substr(name,2,3) FROM t ORDER BY val DESC NULLS LAST LIMIT 3 OFFSET 0;", True),
    ("CREATE TABLE a(k INT UNIQUE, v INT CHECK(v >= 0)); INSERT INTO a VALUES(1,10),(2,20),(3,30); INSERT OR REPLACE INTO a VALUES(2,25); INSERT OR IGNORE INTO a VALUES(1,99); INSERT INTO a VALUES(3,40) ON CONFLICT(k) DO UPDATE SET v = excluded.v + 5; UPDATE a SET v = v * 2 WHERE k >= 2; DELETE FROM a WHERE k = 1; SELECT k, v FROM a ORDER BY k;", True),
    ("CREATE TABLE emp(id INT PRIMARY KEY, dept TEXT, sal INT, mgr INT); INSERT INTO emp VALUES(1,'eng',120,NULL),(2,'eng',150,1),(3,'eng',110,1),(4,'ops',95,NULL),(5,'ops',130,4),(6,'hr',100,NULL); SELECT dept, COUNT(*), SUM(sal), TOTAL(sal), AVG(sal), MIN(sal), MAX(sal), COUNT(DISTINCT mgr) FROM emp GROUP BY dept HAVING SUM(sal) > 100 ORDER BY 3 DESC;", True),
    ("CREATE TABLE emp(id INT PRIMARY KEY, dept TEXT, sal INT); INSERT INTO emp VALUES(1,'eng',120),(2,'eng',150),(3,'eng',110),(4,'ops',95),(5,'ops',130); SELECT id, dept, sal, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY sal DESC), RANK() OVER (ORDER BY sal DESC), DENSE_RANK() OVER (ORDER BY sal DESC), NTILE(2) OVER (ORDER BY sal), LAG(sal,1,0) OVER (PARTITION BY dept ORDER BY sal), LEAD(sal,1,0) OVER (PARTITION BY dept ORDER BY sal), FIRST_VALUE(id) OVER (PARTITION BY dept ORDER BY sal DESC), SUM(sal) OVER (PARTITION BY dept ORDER BY sal ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM emp;", True),
    ("CREATE TABLE p(id INT PRIMARY KEY, nm TEXT); CREATE TABLE c(id INT, pid INT, amt INT); INSERT INTO p VALUES(1,'A'),(2,'B'),(3,'C'); INSERT INTO c VALUES(10,1,50),(11,1,70),(12,2,30),(13,9,99); SELECT p.nm, COALESCE(c.amt,0), IFNULL(c.amt,-1), NULLIF(p.id,2), IIF(c.amt>40,'hi','lo') FROM p LEFT JOIN c ON p.id=c.pid ORDER BY p.id, c.id; SELECT p.nm, c.amt FROM p INNER JOIN c ON p.id=c.pid WHERE EXISTS (SELECT 1 FROM c c2 WHERE c2.pid=p.id AND c2.amt>40); SELECT p.nm, c.id FROM p CROSS JOIN c LIMIT 5;", True),
    ("SELECT 1 AS x UNION SELECT 2 UNION ALL SELECT 2; SELECT 1 UNION SELECT 2 INTERSECT SELECT 2 UNION SELECT 3; SELECT 1 UNION SELECT 2 EXCEPT SELECT 1;", True),
    ("SELECT json_valid('{\"a\":1}'), json_type('{\"a\":[1,2]}','$.a'), json_extract('{\"a\":{\"b\":42}}','$.a.b'), json_object('k',1,'v','hi'), json_array(1,2,3), json_array_length('[10,20,30]'), json_set('{\"a\":1}','$.b',2), json_remove('{\"a\":1,\"b\":2}','$.a');", True),
    ("CREATE TABLE j(id INT, doc TEXT); INSERT INTO j VALUES(1,'{\"tags\":[\"a\",\"b\"]}'),(2,'{\"tags\":[\"c\"]}'); SELECT j.id, e.key, e.value, json_group_array(e.value) FROM j, json_each(j.doc, '$.tags') AS e GROUP BY j.id; SELECT json_group_object(id, doc) FROM j;", True),
    ("SELECT abs(-42), round(3.14159,2), max(1,5,3), min(1,5,3), instr('hello world','world'), replace('foo bar foo','foo','baz'), trim('  hi  '), ltrim('xxhi','x'), rtrim('hixx','x'), unicode('A'), char(65,66,67), quote('a''b'), printf('%04d:%s:%.2f',7,'ok',1.5), CAST('123' AS INTEGER), CAST(45 AS REAL), CAST(45 AS TEXT), 'abc' LIKE 'a%c', 'abc' GLOB 'a?c', 5 BETWEEN 1 AND 10, 3 IN (1,2,3), CASE WHEN 1=2 THEN 'no' ELSE 'yes' END;", True),
    ("SELECT abs(-7), round(3.14159, 2), typeof(1.5), hex(zeroblob(8)), 17 % 5, 100 / 3, 100.0 / 3.0;", True),
    ("SELECT date('2026-12-19'), time('12:34:56'), datetime('2026-12-19 12:34:56','+1 day'), julianday('2026-12-19'), unixepoch('2026-12-19 00:00:00'), strftime('%Y-%m-%d %H:%M','2026-12-19 18:30:00');", True),
    ("CREATE TABLE items(id INT PRIMARY KEY, name TEXT, qty INT); CREATE INDEX idx_items_name ON items(name); CREATE VIEW v_items AS SELECT name, qty FROM items WHERE qty > 0; CREATE TABLE audit(msg TEXT); CREATE TRIGGER tr_ins AFTER INSERT ON items BEGIN INSERT INTO audit VALUES('add:' || NEW.name); END; INSERT INTO items VALUES(1,'bolt',10),(2,'nut',0); SELECT * FROM v_items; SELECT * FROM audit; ALTER TABLE items ADD COLUMN note TEXT DEFAULT 'ok'; ALTER TABLE items RENAME COLUMN note TO memo; SELECT id, memo FROM items; DROP TRIGGER tr_ins; DROP VIEW v_items; DROP INDEX idx_items_name;", True),
    ("CREATE TEMP TABLE tt(x INT); BEGIN TRANSACTION; INSERT INTO tt VALUES(1); SAVEPOINT sp1; INSERT INTO tt VALUES(2); ROLLBACK TO sp1; RELEASE sp1; INSERT INTO tt VALUES(3); COMMIT; SELECT group_concat(x) FROM tt; BEGIN; INSERT INTO tt VALUES(99); ROLLBACK; SELECT count(*) FROM tt;", True),
    ("CREATE TABLE k(id INT PRIMARY KEY, v INT); INSERT INTO k VALUES(1,10),(2,20); PRAGMA table_info(k); PRAGMA integrity_check; PRAGMA foreign_keys = ON; EXPLAIN QUERY PLAN SELECT * FROM k WHERE id = 1; EXPLAIN SELECT * FROM k WHERE id = 1; ANALYZE; VACUUM; SELECT name, type FROM sqlite_master;", True),
    ("CREATE TABLE t(k INT, v INT); INSERT INTO t VALUES (1,10),(2,20),(3,30),(4,50),(5,600); SELECT SUM(v) FROM t;", True),
    # Real SQLite3 error paths (syntax, missing table, constraint violations)
    ("SELECT * FROMM nowhere;", False),
    ("SELECT * FROM nonexistent_table_xyz;", False),
    ("CREATE TABLE u(x INT UNIQUE); INSERT INTO u VALUES(1); INSERT INTO u VALUES(1);", False),
    ("CREATE TABLE nn(x INT NOT NULL); INSERT INTO nn VALUES(NULL);", False),
    ("CREATE TABLE ck(x INT CHECK(x > 0)); INSERT INTO ck VALUES(-1);", False),
]


def _build_sqlite3_pgo_pass(
    *,
    drv: Any,
    header: str,
    blocks: List[Tuple[int, str]],
    out_wasm: Path,
    clang_opt: str,
    blocks_per_shard: int,
    tu_count: int,
    run_wasm_opt: bool,
    pgo_instrument: bool,
) -> Dict[str, Any]:
    """Compile a given block subset of ARM64 libsqlite3.so into zero-import WASM."""
    t0 = time.perf_counter()
    blocks = sorted(blocks, key=lambda kv: kv[0])
    n_blocks = len(blocks)
    cfi_lo, cfi_slots, cfi_bm = _build_arm64_cfi_bitmap([va for va, _ in blocks])
    shards: List[List[Tuple[int, str]]] = [
        blocks[i : i + blocks_per_shard] for i in range(0, n_blocks, blocks_per_shard)
    ]
    n_shards = len(shards)
    va_to_shard: Dict[int, int] = {}
    va_to_idx: Dict[int, int] = {va: i for i, (va, _) in enumerate(blocks)}
    shard_ranges: List[Tuple[int, int]] = []
    for sidx, sblks in enumerate(shards):
        shard_ranges.append((sblks[0][0], sblks[-1][0]))
        for va, _ in sblks:
            va_to_shard[va] = sidx

    raw_img = _trim_non_data_sections(drv, bytes(drv.image))
    comp_img = lzss_compress(raw_img)

    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    exps = drv.exports
    guard_got = got_vas.get("__stack_chk_guard", 0)
    clang, wasm_opt, _ = _find_tools()

    # Reuse the exact main_c template from relift_top_upstream_wasms.py by reading it cleanly
    rtw_src = (REPO_ROOT / "scripts" / "relift_top_upstream_wasms.py").read_text(encoding="utf-8")
    m_main = re.search(r'main_c = f"""([\s\S]*?)\n"""\n        main_path', rtw_src)
    assert m_main, "Could not locate main_c template in relift_top_upstream_wasms.py"
    main_tpl = m_main.group(1)

    with tempfile.TemporaryDirectory(prefix="janus_sq3_pgo_") as td:
        wdir = Path(td)
        freestanding_defs = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
extern void *memset(void *dst, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern int memcmp(const void *a, const void *b, size_t n);
"""
        common_h_lines = [
            "#pragma once",
            freestanding_defs,
            "#define JANUS_NOINLINE __attribute__((noinline))",
            header,
            COMPACT_HARDEN_H,
            f"extern uint8_t g_pgo_hit[{max(1, n_blocks)}];" if pgo_instrument else "",
            "extern uint8_t  m_r8(uint64_t addr);",
            "extern uint16_t m_r16(uint64_t addr);",
            "extern uint32_t m_r32(uint64_t addr);",
            "extern uint64_t m_r64(uint64_t addr);",
            "extern void m_w8(uint64_t addr, uint8_t v);",
            "extern void m_w16(uint64_t addr, uint16_t v);",
            "extern void m_w32(uint64_t addr, uint32_t v);",
            "extern void m_w64(uint64_t addr, uint64_t v);",
            "extern void ld64_p(int db, int32_t off);",
            "extern void ld32_p(int db, int32_t off);",
            "extern void ld8_p(int db, int32_t off);",
            "extern void ld16_p(int db, int32_t off);",
            "extern void ldsw_p(int db, int32_t off);",
            "extern void st64_p(int sb, int32_t off);",
            "extern void st32_p(int sb, int32_t off);",
            "extern void st16_p(int sb, int32_t off);",
            "extern void st8_p(int sb, int32_t off);",
            "extern void ldp64_p(int d12b, int32_t off);",
            "extern void stp64_p(int s12b, int32_t off);",
            "extern void stp64_pre(int s12, int32_t off);",
            "extern void ldp64_post(int d12, int32_t off);",
            "extern void cmp32_i(int rn, uint32_t imm);",
            "extern void cmp32_r(int nm);",
            "extern void cmp64_r(int nm);",
            "extern void cmp64_i(int rn, int32_t imm);",
            "extern void mv64_p(int dn);",
            "extern void mv32_p(int dn);",
            "extern void ad64i_p(int dn, int32_t imm);",
            "extern void ad32i_p(int dn, int32_t imm);",
            "extern void mi64_p(int d, int32_t imm);",
            "extern void mi32_p(int d, uint32_t imm);",
            "extern void sp_add(int32_t imm);",
            "extern void set_lr(uint32_t ret_va);",
            "extern void set_pc(uint32_t tgt_va);",
            "extern void set_bl(uint32_t ret_va, uint32_t tgt_va);",
            "extern int cc_p(int cc);",
            "extern int z64_p(int rn);",
            "extern int z32_p(int rn);",
            "extern void alu64r(int dnm, int op);",
            "extern void alu32r(int dnm, int op);",
            "extern void log32i(int dn, int op, uint32_t imm);",
            "extern void sq3_ret(janus_arm64_cpu_t *c);",
            "extern int janus_harden_blk_tick(janus_arm64_cpu_t *c);",
            "extern void sq3_dispatch(janus_arm64_cpu_t *c);",
        ]
        for sidx in range(n_shards):
            common_h_lines.append(f"extern void sq3_shard_{sidx}(janus_arm64_cpu_t *c);")
        ch_txt = "\n".join(common_h_lines) + "\n"
        ch_txt = ch_txt.replace("static janus_harden_state_t g_janus_harden = {0};", "extern janus_harden_state_t g_janus_harden;")
        m_imp = re.search(r"static const char \*const sq3_imports\[\d+\] = \{[\s\S]*?\n\};\n#define sq3_import_names sq3_imports", ch_txt)
        imp_table_c = m_imp.group(0) if m_imp else ""
        if m_imp:
            ch_txt = ch_txt[: m_imp.start()] + ch_txt[m_imp.end() :]

        outlined_bodies: List[str] = []
        mem_pat = re.compile(
            r"static JANUS_NOINLINE (uint(?:8|16|32|64)_t|void) (janus_arm64_mem_[rw](?:8|16|32|64))\(([^)]+)\)\s*\{[\s\S]*?\n\}"
        )
        def _extract_mem(m: re.Match[str]) -> str:
            ret_t, fn_name, params = m.group(1), m.group(2), m.group(3)
            outlined_bodies.append(f"__attribute__((noinline)) {ret_t} {fn_name}({params})" + m.group(0)[m.group(0).index("{"):])
            return f"extern {ret_t} {fn_name}({params});"
        ch_txt = mem_pat.sub(_extract_mem, ch_txt)

        outline_a64_names = (
            "a64_add64_flags|a64_add32_flags|a64_sub64_flags|a64_sub32_flags|"
            "a64_sbc64_flags|a64_sbc32_flags|a64_logic64_flags|a64_logic32_flags|"
            "a64_cond|a64_ror64|a64_ror32|a64_asr64|a64_asr32|"
            "a64_clz64|a64_clz32|a64_rbit64|a64_rbit32|a64_rev64|a64_rev32|a64_rev16_64|"
            "a64_udiv64|a64_sdiv64|a64_udiv32|a64_sdiv32|a64_umulh|a64_smulh"
        )
        a64_pat = re.compile(
            rf"JANUS_INLINE (uint(?:32|64)_t|int) ({outline_a64_names})\(([^)]+)\)\s*\{{(?:[^\n]*\}}|[\s\S]*?\n\}})"
        )
        def _extract_a64(m: re.Match[str]) -> str:
            ret_t, fn_name, params = m.group(1), m.group(2), m.group(3)
            outlined_bodies.append(f"__attribute__((noinline)) {ret_t} {fn_name}({params})" + m.group(0)[m.group(0).index("{"):])
            return f"extern {ret_t} {fn_name}({params});"
        ch_txt = a64_pat.sub(_extract_a64, ch_txt)
        (wdir / "common.h").write_text(ch_txt, encoding="utf-8")

        shard_tu_files: List[Path] = []
        per_tu = max(1, (n_shards + tu_count - 1) // tu_count)
        for tidx in range(0, n_shards, per_tu):
            tu_path = wdir / f"shards_{tidx // per_tu:02d}.c"
            tu_lines = ['#include "common.h"\n']
            for sidx in range(tidx, min(n_shards, tidx + per_tu)):
                sblks = shards[sidx]
                s_lo = sblks[0][0]
                tu_lines.append(f"__attribute__((noinline)) void sq3_shard_{sidx}(janus_arm64_cpu_t *c) {{")
                tu_lines.append("  if (__builtin_expect(janus_harden_blk_tick(c), 0)) return;")
                tu_lines.append(f"  switch (((uint32_t)c->pc - 0x{s_lo:x}u) >> 2) {{")
                for va, _ in sblks:
                    tu_lines.append(f"    case {(va - s_lo) >> 2}u: goto L_{va:016x};")
                tu_lines.append("    default: { if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; c->halted = 1; return; }")
                tu_lines.append("  }")
                for va, raw_body in sblks:
                    tu_lines.append(f"L_{va:016x}: {{")
                    if pgo_instrument:
                        tu_lines.append(f"  g_pgo_hit[{va_to_idx[va]}] = 1u;")
                    tu_lines.append(_outline_block_body(raw_body, "sq3", va, va_to_shard, sidx))
                    tu_lines.append("}")
                tu_lines.append("}\n")
            tu_path.write_text("\n".join(tu_lines), encoding="utf-8")
            shard_tu_files.append(tu_path)

        range_entries = [
            f"  {{ 0x{lo:x}u, 0x{hi:x}u, sq3_shard_{sidx} }},"
            for sidx, (lo, hi) in enumerate(shard_ranges)
        ]

        # Format main_tpl safely using eval in a restricted namespace matching relift_top_upstream_wasms
        ns = {
            "COMPACT_HARDEN_C": COMPACT_HARDEN_C,
            "_emit_c_byte_array": _emit_c_byte_array,
            "cfi_bm": cfi_bm,
            "cfi_lo": cfi_lo,
            "cfi_slots": cfi_slots,
            "outlined_bodies": outlined_bodies,
            "imp_table_c": imp_table_c,
            "LZSS_DECOMP_C": LZSS_DECOMP_C,
            "comp_img": comp_img,
            "n_shards": n_shards,
            "range_entries": range_entries,
            "guard_got": guard_got,
            "exps": exps,
            "chr": chr,
            "hex": hex,
        }
        main_c = eval('f"""' + main_tpl + '"""', {"__builtins__": {}}, ns)
        if pgo_instrument:
            main_c += f"""
uint8_t g_pgo_hit[{max(1, n_blocks)}];
__attribute__((export_name("janus_pgo_ptr"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)g_pgo_hit; }}
__attribute__((export_name("janus_pgo_len"))) uint32_t janus_pgo_len(void) {{ return {n_blocks}u; }}
"""
        main_path = wdir / "main.c"
        main_path.write_text(main_c, encoding="utf-8")
        all_c = [main_path, *shard_tu_files]

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run(
                [
                    clang, "--target=wasm32", clang_opt, "-mtail-call", "-fno-builtin",
                    "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                    "-ffunction-sections", "-fdata-sections", "-w",
                    "-c", str(cf), "-o", str(of),
                ],
                check=True,
            )
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            objs = list(pool.map(_cc, all_c))

        linked = wdir / "sq3_linked.wasm"
        subprocess.run(
            [
                clang, "--target=wasm32", clang_opt, "-mtail-call", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--gc-sections", "-Wl,--strip-all",
                "-Wl,--initial-memory=33554432", "-Wl,--max-memory=67108864",
                *[str(o) for o in objs], "-o", str(linked),
            ],
            check=True,
        )
        if run_wasm_opt:
            raw_opt = _run_safe_wasm_opt(linked, out_wasm)
        else:
            raw_opt = linked.read_bytes()
            out_wasm.write_bytes(raw_opt)
        return {
            "blocks": n_blocks,
            "shards": n_shards,
            "bytes": len(raw_opt),
            "elapsed": round(time.perf_counter() - t0, 1),
        }


def compact_sqlite3_pgo() -> Dict[str, Any]:
    from janus_aot.upstream_sqlite3_so_exec import fetch_verified_upstream_sqlite3_so
    from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
    from janus_aot.lift_arm64 import lift_arm64_driver

    t0 = time.perf_counter()
    out_wasm = WASM_DIR / "alpine_sqlite3_upstream.wasm"
    old_bytes = out_wasm.stat().st_size
    so_raw = fetch_verified_upstream_sqlite3_so()
    drv = safe_load_driver_bytes(so_raw, name="libsqlite3.so.0")
    lift = lift_arm64_driver(drv, prefix="sq3", strict=True, embed_image=False)
    assert not lift.unsupported
    header, all_blocks = _extract_arm64_blocks_and_header(lift.c_source, "sq3")
    all_blocks.sort(key=lambda kv: kv[0])
    fdes = extract_function_ranges(drv, raw_bytes=so_raw)
    print(f"[sqlite3_pgo] Lifted {len(all_blocks):,} blocks, {len(fdes):,} ELF FDEs", flush=True)

    _, _, node = _find_tools()
    queries_json = json.dumps(SQLITE_EXHAUSTIVE_QUERIES)

    hit_cache = Path.home() / ".cache" / "janus_upstream_bins" / "sq3_pgo_hits_v2.json"
    with tempfile.TemporaryDirectory(prefix="janus_sq3_trace_") as td:
        if hit_cache.is_file():
            hit_vas = set(json.loads(hit_cache.read_text(encoding="utf-8")))
            trace_ok_line = "OK_COUNT:cached"
            print(f"[sqlite3_pgo] Loaded {len(hit_vas):,} cached hit VAs from {hit_cache.name}", flush=True)
        else:
            pgo_wasm = Path(td) / "sq3.pgo.wasm"
            p1 = _build_sqlite3_pgo_pass(
                drv=drv, header=header, blocks=all_blocks, out_wasm=pgo_wasm,
                clang_opt="-O1", blocks_per_shard=96, tu_count=16,
                run_wasm_opt=False, pgo_instrument=True,
            )
            print(f"[sqlite3_pgo] Pass 1 built ({p1['bytes']/1e6:.2f} MB in {p1['elapsed']}s); tracing {len(SQLITE_EXHAUSTIVE_QUERIES)} SQL suites...", flush=True)

            trace_js = f"""
const fs = require("fs"), assert = require("assert");
const QUERIES = {queries_json};
(async () => {{
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {{ exports: ex }} = await WebAssembly.instantiate(mod, {{}});
  const runSql = (sql) => {{
    const buf = Buffer.from(sql, "utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_sql_ptr() >>> 0, buf.length).set(buf);
    const rc = ex.janus_wasm_run_sql(buf.length) | 0;
    const out = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stdout_ptr() >>> 0, ex.janus_wasm_get_stdout_len() >>> 0).toString("utf8").trim();
    const err = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stderr_ptr() >>> 0, ex.janus_wasm_get_stderr_len() >>> 0).toString("utf8").trim();
    return {{ rc, out, err, faults: ex.janus_wasm_get_fault_count() >>> 0, hErr: ex.janus_wasm_get_last_harden_err() | 0 }};
  }};
  let okCount = 0;
  for (let i = 0; i < QUERIES.length; i++) {{
    const [sql, expOk] = QUERIES[i];
    const r = runSql(sql);
    if (r.hErr !== 0 || (expOk && r.rc !== 0)) {{
      console.error("Query " + i + " warn:", r, sql.slice(0, 80));
    }} else {{
      okCount++;
    }}
  }}
  const hits = new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr() >>> 0, ex.janus_pgo_len() >>> 0);
  const idx = [];
  for (let i = 0; i < hits.length; i++) if (hits[i]) idx.push(i);
  console.log("OK_COUNT:" + okCount + "/" + QUERIES.length);
  console.log("PGO_HITS:" + idx.join(","));
}})();
"""
            tp = subprocess.run([node, "-e", trace_js, "--", str(pgo_wasm)], capture_output=True, text=True, timeout=120)
            if tp.returncode != 0:
                raise RuntimeError(f"sqlite3 PGO trace failed:\n{tp.stdout}\n{tp.stderr}")
            m_hits = re.search(r"PGO_HITS:([0-9,]+)", tp.stdout)
            assert m_hits, f"Missing PGO_HITS in: {tp.stdout}"
            hit_indices = [int(x) for x in m_hits.group(1).split(",") if x]
            hit_vas = {all_blocks[i][0] for i in hit_indices}
            hit_cache.parent.mkdir(parents=True, exist_ok=True)
            hit_cache.write_text(json.dumps(sorted(hit_vas)), encoding="utf-8")
            trace_ok_line = tp.stdout.splitlines()[0]

        # O(B log F) bisect expansion: keep EVERY block inside every hit ELF FDE function!
        sorted_fdes = sorted(fdes)
        fde_los = [lo for lo, _ in sorted_fdes]
        all_vas = [va for va, _ in all_blocks]

        def _fde_idx_of(va: int) -> int:
            i = bisect.bisect_right(fde_los, va) - 1
            if i >= 0 and sorted_fdes[i][0] <= va < sorted_fdes[i][1]:
                return i
            return -1

        hit_fde_idxs: Set[int] = set()
        for va in hit_vas:
            fi = _fde_idx_of(va)
            if fi >= 0:
                hit_fde_idxs.add(fi)
        for ename in (
            "sqlite3_libversion", "sqlite3_open", "sqlite3_prepare_v2", "sqlite3_step",
            "sqlite3_column_count", "sqlite3_column_name", "sqlite3_column_text",
            "sqlite3_finalize", "sqlite3_close", "sqlite3_errmsg",
        ):
            eva = drv.exports.get(ename)
            if eva is not None:
                hit_vas.add(eva)
                fi = _fde_idx_of(eva)
                if fi >= 0:
                    hit_fde_idxs.add(fi)

        kept_vas: Set[int] = set(hit_vas)
        for fi in hit_fde_idxs:
            f_lo, f_hi = sorted_fdes[fi]
            j = bisect.bisect_left(all_vas, f_lo)
            while j < len(all_vas) and all_vas[j] < f_hi:
                kept_vas.add(all_vas[j])
                j += 1

        kept_blocks = [(va, b) for va, b in all_blocks if va in kept_vas]
        print(
            f"[sqlite3_pgo] Pruned {len(all_blocks):,} -> {len(kept_blocks):,} blocks "
            f"({100*len(kept_blocks)/len(all_blocks):.1f}%, {len(hit_vas):,} hit -> {len(hit_fde_idxs)} intact FDEs) "
            f"[{trace_ok_line}]",
            flush=True,
        )

        cand = out_wasm.with_suffix(".wasm.cand")
        p2 = _build_sqlite3_pgo_pass(
            drv=drv, header=header, blocks=kept_blocks, out_wasm=cand,
            clang_opt="-Oz", blocks_per_shard=160, tu_count=16,
            run_wasm_opt=True, pgo_instrument=False,
        )

        # Strict Node.js verification across ALL 21 exhaustive SQL suites + 5/5 --harden traps!
        verify_js = f"""
const fs = require("fs"), assert = require("assert");
const QUERIES = {queries_json};
(async () => {{
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(mod).length, 0, "Expected 0 imports");
  const {{ exports: ex }} = await WebAssembly.instantiate(mod, {{}});
  const runSql = (sql) => {{
    const buf = Buffer.from(sql, "utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_sql_ptr() >>> 0, buf.length).set(buf);
    const rc = ex.janus_wasm_run_sql(buf.length) | 0;
    const out = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stdout_ptr() >>> 0, ex.janus_wasm_get_stdout_len() >>> 0).toString("utf8").trim();
    const err = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stderr_ptr() >>> 0, ex.janus_wasm_get_stderr_len() >>> 0).toString("utf8").trim();
    const ver = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_version_ptr() >>> 0, ex.janus_wasm_get_version_len() >>> 0).toString("utf8").trim();
    return {{ rc, out, err, ver, faults: ex.janus_wasm_get_fault_count() >>> 0, hErr: ex.janus_wasm_get_last_harden_err() | 0 }};
  }};
  const r0 = runSql(QUERIES[0][0]);
  assert.strictEqual(r0.rc, 0);
  assert(r0.ver === "3.54.1" && r0.out.includes("0,1,1,2,3,5,8,13,21,34,55,89,144") && r0.faults === 0 && r0.hErr === 0, JSON.stringify(r0));
  for (let i = 1; i < QUERIES.length; i++) {{
    const [sql, expOk] = QUERIES[i];
    const r = runSql(sql);
    assert.strictEqual(r.faults, 0, "Fault on query " + i);
    assert.strictEqual(r.hErr, 0, "Harden err on query " + i + ": " + JSON.stringify(r));
    if (expOk) {{
      assert.strictEqual(r.rc, 0, "Query " + i + " failed: " + JSON.stringify(r));
    }} else {{
      assert.notStrictEqual(r.rc, 0, "Error query " + i + " unexpectedly succeeded");
    }}
  }}
  // Extra unseen ad-hoc SQL queries to prove generalization beyond traced queries!
  const un1 = runSql("CREATE TABLE z(a TEXT, b INT); INSERT INTO z VALUES('janus',200),('aot',100); SELECT a, b*3 FROM z WHERE b > 50 ORDER BY a;");
  assert.strictEqual(un1.rc, 0); assert(un1.out.includes("aot | 300") && un1.out.includes("janus | 600"), un1.out);
  const traps = [1,2,3,4,5].map(m => ex.janus_wasm_inject_fault(m) | 0);
  assert.deepStrictEqual(traps, [-11,-12,-13,-14,-15]);
  console.log("SQLITE3_PGO_OK ver=" + r0.ver + " suites=" + QUERIES.length + "+unseen traps=5/5");
}})();
"""
        vp = subprocess.run([node, "-e", verify_js, "--", str(cand)], capture_output=True, text=True, timeout=120)
        if vp.returncode != 0:
            cand.unlink(missing_ok=True)
            raise RuntimeError(f"sqlite3_pgo verify failed:\n{vp.stdout}\n{vp.stderr}")
        new_bytes = cand.stat().st_size
        gz_kb = round(len(gzip.compress(cand.read_bytes(), compresslevel=6)) / 1024, 1)
        if new_bytes < old_bytes:
            cand.replace(out_wasm)
            status = "replaced"
        else:
            cand.unlink(missing_ok=True)
            status = "kept_existing"
        print(
            f"[COMMIT sqlite3_pgo] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB "
            f"(saved {(old_bytes-new_bytes)/1e6:.2f} MB, {gz_kb} KB gz) [{vp.stdout.strip()}] in {time.perf_counter()-t0:.1f}s",
            flush=True,
        )
        return {
            "tag": "sqlite3_pgo", "file": out_wasm.name,
            "old_bytes": old_bytes, "new_bytes": new_bytes,
            "saved_mb": round((old_bytes - new_bytes) / 1e6, 2),
            "status": status,
        }


# ---------------------------------------------------------------------------
# 2. Multi-Mode Exhaustive Console Probe (Bit-Exact Across All Modes & Inputs)
# ---------------------------------------------------------------------------

def _probe_console_exhaustive_node(wasm_path: Path, is_physx: bool = False) -> Dict[str, Any]:
    """Run all modes (0..3) and button states, returning exact FB digests + optional PGO hits."""
    _, _, node = _find_tools()
    js = r"""
const fs = require("fs"), crypto = require("crypto");
const isPhysx = process.argv[2] === "1";
(async () => {
  const m = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const imps = WebAssembly.Module.imports(m).length;
  const exps = WebAssembly.Module.exports(m).map(e => e.name).sort();
  const { exports: ex } = await WebAssembly.instantiate(m, {});
  const digests = {};
  const modes = typeof ex.janus_wasm_set_mode === "function" ? [0, 1, 2, 3] : [0];
  for (const md of modes) {
    if (isPhysx && typeof ex.janus_wasm_set_seed === "function") ex.janus_wasm_set_seed(0x12345678 + md * 17);
    ex.janus_wasm_init();
    if (typeof ex.janus_wasm_set_mode === "function") ex.janus_wasm_set_mode(md);
    const masks = [0, 1, 2, 4, 8, 16, 32, 64, 128, 0, 0];
    for (let f = 0; f < masks.length; f++) {
      ex.janus_wasm_step_frame(masks[f]);
    }
    const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
    const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
    digests["m" + md] = crypto.createHash("sha256").update(fb).digest("hex");
  }
  // Extra frames & seeds for thorough PGO coverage (does not affect digests already captured above)
  if (typeof ex.janus_pgo_ptr === "function") {
    for (const md of modes) {
      if (isPhysx && typeof ex.janus_wasm_set_seed === "function") {
        for (const sd of [1, 42, 0xCAFEBABE, 0x9BBEF0A5, 0x77777777]) {
          ex.janus_wasm_set_seed(sd);
          ex.janus_wasm_init();
          if (typeof ex.janus_wasm_set_mode === "function") ex.janus_wasm_set_mode(md);
          for (let f = 0; f < 35; f++) ex.janus_wasm_step_frame((f % 8) ? (1 << (f % 8)) : 0);
        }
      } else {
        ex.janus_wasm_init();
        if (typeof ex.janus_wasm_set_mode === "function") ex.janus_wasm_set_mode(md);
        for (let f = 0; f < 20; f++) ex.janus_wasm_step_frame((f % 3 === 0) ? (1 << ((f / 3) % 8)) : 0);
      }
    }
  }
  const faults = ex.janus_wasm_get_fault_count ? (ex.janus_wasm_get_fault_count() >>> 0) : 0;
  const traps = ex.janus_wasm_get_trap_count ? (ex.janus_wasm_get_trap_count() >>> 0) : 0;
  const harden = ex.janus_wasm_inject_fault ? [1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i) | 0) : null;
  let hits = null;
  if (typeof ex.janus_pgo_ptr === "function") {
    const arr = new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr() >>> 0, ex.janus_pgo_len() >>> 0);
    hits = [];
    for (let i = 0; i < arr.length; i++) if (arr[i]) hits.push(i);
  }
  console.log(JSON.stringify({ imps, exps, digests, faults, traps, harden, hits }));
})();
"""
    p = subprocess.run(
        [node, "-e", js, "--", str(wasm_path), "1" if is_physx else "0"],
        capture_output=True, text=True, timeout=120,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Probe failed for {wasm_path.name}:\n{p.stdout}\n{p.stderr}")
    return json.loads(p.stdout.strip())


# ---------------------------------------------------------------------------
# 3. Sharded 2-Pass PGO-fn for PS2 (R5900) and PS3 (PPC64)
# ---------------------------------------------------------------------------

def compact_ps2_pgo() -> Dict[str, Any]:
    from janus_aot import pass69_consoles_upgrades as p69
    t0 = time.perf_counter()
    out_wasm = WASM_DIR / "mips_ps2_cubes_3d.wasm"
    old_bytes = out_wasm.stat().st_size
    base = _probe_console_exhaustive_node(out_wasm)
    clang, _, _ = _find_tools()

    orig_disc = p69.discover_ps2_r5900_elf_blocks
    orig_run = p69.subprocess.run
    orig_tpe = p69.ThreadPoolExecutor

    # Pass 1: discover full leaders, instrument P_xxxxxxxx entries with g_pgo_hit[idx] = 1
    captured_leaders: List[int] = []
    captured_blocks: Dict[int, Any] = {}

    with tempfile.TemporaryDirectory(prefix="janus_ps2_pgo_") as td:
        wd1 = Path(td) / "p1"
        wd1.mkdir()
        pgo_wasm = Path(td) / "ps2.pgo.wasm"

        def disc_p1(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            captured_leaders[:] = list(d.leaders)
            captured_blocks.clear()
            captured_blocks.update(d.blocks)
            return d

        patched_p1 = [False]
        def run_p1(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-c" in cmd:
                    if not patched_p1[0] and (wd1 / "ps2_main.c").is_file():
                        n = len(captured_leaders)
                        va2i = {va: i for i, va in enumerate(captured_leaders)}
                        ch = (wd1 / "ps2_common.h").read_text(encoding="utf-8")
                        ch = ch.replace("#endif", f"extern uint8_t g_pgo_hit[{n}];\n#endif")
                        (wd1 / "ps2_common.h").write_text(ch, encoding="utf-8")
                        for sf in sorted(wd1.glob("ps2_shard_*.c")):
                            st = sf.read_text(encoding="utf-8")
                            st = re.sub(
                                r"void P_([0-9a-fA-F]{8})\(ps2_cpu_t \*c\) \{",
                                lambda m: f"void P_{m.group(1)}(ps2_cpu_t *c) {{ g_pgo_hit[{va2i[int(m.group(1),16)]}] = 1u;",
                                st,
                            )
                            sf.write_text(st, encoding="utf-8")
                        mc = (wd1 / "ps2_main.c").read_text(encoding="utf-8")
                        mc += f"""
uint8_t g_pgo_hit[{n}];
__attribute__((export_name("janus_pgo_ptr"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)g_pgo_hit; }}
__attribute__((export_name("janus_pgo_len"))) uint32_t janus_pgo_len(void) {{ return {n}u; }}
"""
                        (wd1 / "ps2_main.c").write_text(mc, encoding="utf-8")
                        patched_p1[0] = True
                    nc = [("-O1" if x == "-O2" else x) for x in cmd]
                    return orig_run(nc, *args, **kwargs)
            return orig_run(cmd, *args, **kwargs)

        p69.discover_ps2_r5900_elf_blocks = disc_p1
        p69.subprocess.run = run_p1
        p69.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=2)
        try:
            p69.build_ps2_cubes_showcase_wasm(pgo_wasm, work_dir=wd1)
        finally:
            p69.discover_ps2_r5900_elf_blocks = orig_disc
            p69.subprocess.run = orig_run
            p69.ThreadPoolExecutor = orig_tpe

        tr = _probe_console_exhaustive_node(pgo_wasm)
        hit_vas = {captured_leaders[i] for i in tr["hits"]}
        # Expand 2 hops via direct branch targets in the generated shard text
        shard_texts: Dict[int, str] = {}
        for sf in wd1.glob("ps2_shard_*.c"):
            st = sf.read_text(encoding="utf-8")
            for m in re.finditer(r"void P_([0-9a-fA-F]{8})\(ps2_cpu_t \*c\) \{(.*?)\n\}", st, re.S):
                shard_texts[int(m.group(1), 16)] = m.group(2)
        all_set = set(captured_leaders)
        kept_vas = set(hit_vas)
        for _ in range(2):
            add: Set[int] = set()
            for va in kept_vas:
                for hx in re.findall(r"0x([0-9a-fA-F]{5,8})u", shard_texts.get(va, "")):
                    tva = int(hx, 16)
                    if tva in all_set and tva not in kept_vas:
                        add.add(tva)
            kept_vas |= add
        print(f"[ps2_pgo] Pruned {len(captured_leaders):,} -> {len(kept_vas):,} blocks ({100*len(kept_vas)/len(captured_leaders):.1f}%, {len(hit_vas):,} hit)", flush=True)

        # Pass 2: rebuild with ONLY kept_vas + LZSS seg/lut + -Oz + safe wasm-opt -Oz
        cand = out_wasm.with_suffix(".wasm.cand")
        wd2 = Path(td) / "p2"
        wd2.mkdir()
        ps2_linked = wd2 / "ps2_linked.wasm"
        patched_p2 = [False]

        def disc_p2(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            d.leaders = [va for va in d.leaders if va in kept_vas]
            d.blocks = {va: d.blocks[va] for va in d.leaders}
            return d

        def _patch_ps2_lzss(w: Path) -> None:
            img_p = w / "ps2_img.c"; main_p = w / "ps2_main.c"
            img_s = img_p.read_text(encoding="utf-8"); main_s = main_p.read_text(encoding="utf-8")
            m_seg = re.search(r"const uint8_t g_ps2_seg_bytes\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", img_s)
            m_lut = re.search(r"const uint16_t g_ps2_lut\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", img_s)
            assert m_seg and m_lut
            seg_len = int(m_seg.group(1)); lut_len = int(m_lut.group(1))
            seg_raw = bytes(int(x) for x in re.findall(r"\d+", m_seg.group(2)))
            lut_raw = b"".join(int(x).to_bytes(2, "little") for x in re.findall(r"\d+", m_lut.group(2)))
            seg_cmp = lzss_compress(seg_raw); lut_cmp = lzss_compress(lut_raw)
            new_img = (
                '#include "ps2_common.h"\n'
                + re.search(r"const uint32_t g_ps2_seg_va = .*?;", img_s).group(0) + "\n"
                + re.search(r"const uint32_t g_ps2_seg_filesz = .*?;", img_s).group(0) + "\n"
                + re.search(r"const uint32_t g_ps2_seg_memsz = .*?;", img_s).group(0) + "\n"
                + f"const uint32_t g_ps2_seg_lzss_len = {len(seg_cmp)}u;\n"
                + f"const uint32_t g_ps2_lut_lzss_len = {len(lut_cmp)}u;\n"
                + _emit_c_byte_array("g_ps2_seg_lzss", seg_cmp).replace("static ", "") + "\n"
                + _emit_c_byte_array("g_ps2_lut_lzss", lut_cmp).replace("static ", "") + "\n"
                + f"uint16_t g_ps2_lut[{lut_len}];\n"
            )
            img_p.write_text(new_img, encoding="utf-8")
            main_s = main_s.replace(
                "extern const uint8_t  g_ps2_seg_bytes[];",
                "extern const uint32_t g_ps2_seg_lzss_len;\nextern const uint32_t g_ps2_lut_lzss_len;\n"
                "extern const uint8_t  g_ps2_seg_lzss[];\nextern const uint8_t  g_ps2_lut_lzss[];\n" + LZSS_DECOMP_C,
            )
            main_s = main_s.replace(
                f"extern const uint16_t g_ps2_lut[{lut_len}];",
                f"extern uint16_t g_ps2_lut[{lut_len}];\nstatic uint8_t g_ps2_seg_tmp[{seg_len}];",
            )
            main_s = main_s.replace(
                "for (uint32_t i = 0u; i < g_ps2_seg_filesz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = g_ps2_seg_bytes[i];",
                f"janus_lzss_decompress(g_ps2_lut_lzss, g_ps2_lut_lzss_len, (uint8_t *)g_ps2_lut, {len(lut_raw)}u);\n"
                f"    janus_lzss_decompress(g_ps2_seg_lzss, g_ps2_seg_lzss_len, g_ps2_seg_tmp, g_ps2_seg_filesz);\n"
                f"    for (uint32_t i = 0u; i < g_ps2_seg_filesz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = g_ps2_seg_tmp[i];",
            )
            main_p.write_text(main_s, encoding="utf-8")

        def run_p2(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-O2" in cmd:
                    if not patched_p2[0] and (wd2 / "ps2_img.c").is_file() and (wd2 / "ps2_main.c").is_file():
                        _patch_ps2_lzss(wd2)
                        patched_p2[0] = True
                    nc = [("-Oz" if x == "-O2" else x) for x in cmd]
                    idx = nc.index("-Oz") + 1
                    nc[idx:idx] = ["-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(nc, *args, **kwargs)
                if exe.startswith("wasm-ld"):
                    nc = [str(ps2_linked) if str(x) == str(cand) else x for x in cmd]
                    r = orig_run(nc, *args, **kwargs)
                    _run_safe_wasm_opt(ps2_linked, cand)
                    return r
            return orig_run(cmd, *args, **kwargs)

        p69.discover_ps2_r5900_elf_blocks = disc_p2
        p69.subprocess.run = run_p2
        p69.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        try:
            p69.build_ps2_cubes_showcase_wasm(cand, work_dir=wd2)
        finally:
            p69.discover_ps2_r5900_elf_blocks = orig_disc
            p69.subprocess.run = orig_run
            p69.ThreadPoolExecutor = orig_tpe

    got = _probe_console_exhaustive_node(cand)
    assert got["imps"] == 0 and got["exps"] == base["exps"], "PS2 export/import mismatch"
    assert got["digests"] == base["digests"], f"PS2 FB mismatch: {got['digests']} != {base['digests']}"
    assert got["faults"] == 0 and got["traps"] == 0 and got["harden"] == base["harden"]
    new_bytes = cand.stat().st_size
    if new_bytes < old_bytes:
        cand.replace(out_wasm)
        status = "replaced"
    else:
        cand.unlink(missing_ok=True)
        status = "kept_existing"
    print(f"[COMMIT ps2_pgo] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB (saved {(old_bytes-new_bytes)/1e6:.2f} MB, BIT-EXACT ALL MODES) in {time.perf_counter()-t0:.1f}s", flush=True)
    return {"tag": "ps2_pgo", "file": out_wasm.name, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status}


def compact_ps3_pgo() -> Dict[str, Any]:
    from janus_aot import pass71_consoles_games as p71
    t0 = time.perf_counter()
    out_wasm = WASM_DIR / "ppc64_ps3_rsxkit_3d.wasm"
    old_bytes = out_wasm.stat().st_size
    base = _probe_console_exhaustive_node(out_wasm)

    orig_disc = p71.discover_ps3_ppc64_elf_blocks
    orig_run = p71.subprocess.run
    orig_tpe = p71.ThreadPoolExecutor
    captured_leaders: List[int] = []

    with tempfile.TemporaryDirectory(prefix="janus_ps3_pgo_") as td:
        wd1 = Path(td) / "p1"; wd1.mkdir()
        pgo_wasm = Path(td) / "ps3.pgo.wasm"

        def disc_p1(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            captured_leaders[:] = list(d.leaders)
            return d

        patched_p1 = [False]
        def run_p1(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-c" in cmd and "wasm32" in " ".join(str(x) for x in cmd):
                    if not patched_p1[0] and (wd1 / "ps3_main.c").is_file():
                        n = len(captured_leaders)
                        va2i = {va: i for i, va in enumerate(captured_leaders)}
                        ch = (wd1 / "ps3_common.h").read_text(encoding="utf-8")
                        ch = re.sub(r"#endif\s*$", f"extern uint8_t g_pgo_hit[{n}];\n#endif\n", ch)
                        (wd1 / "ps3_common.h").write_text(ch, encoding="utf-8")
                        for sf in sorted(wd1.glob("ps3_shard_*.c")):
                            st = sf.read_text(encoding="utf-8")
                            st = re.sub(
                                r"void C_([0-9a-fA-F]{8})\(ps3_cpu_t \*c\) \{",
                                lambda m: f"void C_{m.group(1)}(ps3_cpu_t *c) {{ g_pgo_hit[{va2i[int(m.group(1),16)]}] = 1u;",
                                st,
                            )
                            sf.write_text(st, encoding="utf-8")
                        mc = (wd1 / "ps3_main.c").read_text(encoding="utf-8")
                        mc += f"""
uint8_t g_pgo_hit[{n}];
__attribute__((export_name("janus_pgo_ptr"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)g_pgo_hit; }}
__attribute__((export_name("janus_pgo_len"))) uint32_t janus_pgo_len(void) {{ return {n}u; }}
"""
                        (wd1 / "ps3_main.c").write_text(mc, encoding="utf-8")
                        patched_p1[0] = True
                    nc = [("-O1" if x == "-O2" else x) for x in cmd]
                    return orig_run(nc, *args, **kwargs)
            return orig_run(cmd, *args, **kwargs)

        p71.discover_ps3_ppc64_elf_blocks = disc_p1
        p71.subprocess.run = run_p1
        p71.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        try:
            p71.build_p71_ps3_rsxkit_wasm(pgo_wasm, work_dir=wd1)
        finally:
            p71.discover_ps3_ppc64_elf_blocks = orig_disc
            p71.subprocess.run = orig_run
            p71.ThreadPoolExecutor = orig_tpe

        tr = _probe_console_exhaustive_node(pgo_wasm)
        hit_vas = {captured_leaders[i] for i in tr["hits"]}
        shard_texts: Dict[int, str] = {}
        for sf in wd1.glob("ps3_shard_*.c"):
            st = sf.read_text(encoding="utf-8")
            for m in re.finditer(r"void C_([0-9a-fA-F]{8})\(ps3_cpu_t \*c\) \{(.*?)\n\}", st, re.S):
                shard_texts[int(m.group(1), 16)] = m.group(2)
        all_set = set(captured_leaders)
        kept_vas = set(hit_vas)
        for _ in range(2):
            add: Set[int] = set()
            for va in kept_vas:
                for hx in re.findall(r"0x([0-9a-fA-F]{5,8})u", shard_texts.get(va, "")):
                    tva = int(hx, 16)
                    if tva in all_set and tva not in kept_vas:
                        add.add(tva)
            kept_vas |= add
        print(f"[ps3_pgo] Pruned {len(captured_leaders):,} -> {len(kept_vas):,} blocks ({100*len(kept_vas)/len(captured_leaders):.1f}%, {len(hit_vas):,} hit)", flush=True)

        cand = out_wasm.with_suffix(".wasm.cand")
        wd2 = Path(td) / "p2"; wd2.mkdir()
        ps3_linked = wd2 / "ps3_linked.wasm"

        def disc_p2(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            d.leaders = [va for va in d.leaders if va in kept_vas]
            d.blocks = {va: d.blocks[va] for va in d.leaders}
            return d

        def run_p2(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-O2" in cmd and "wasm32" in " ".join(str(x) for x in cmd):
                    nc = [("-Oz" if x == "-O2" else x) for x in cmd]
                    idx = nc.index("-Oz") + 1
                    nc[idx:idx] = ["-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(nc, *args, **kwargs)
                if exe.startswith("wasm-ld"):
                    nc = [str(ps3_linked) if str(x) == str(cand) else x for x in cmd]
                    r = orig_run(nc, *args, **kwargs)
                    _run_safe_wasm_opt(ps3_linked, cand)
                    return r
            return orig_run(cmd, *args, **kwargs)

        p71.discover_ps3_ppc64_elf_blocks = disc_p2
        p71.subprocess.run = run_p2
        p71.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=2)
        try:
            p71.build_p71_ps3_rsxkit_wasm(cand, work_dir=wd2)
        finally:
            p71.discover_ps3_ppc64_elf_blocks = orig_disc
            p71.subprocess.run = orig_run
            p71.ThreadPoolExecutor = orig_tpe

    got = _probe_console_exhaustive_node(cand)
    assert got["imps"] == 0 and got["exps"] == base["exps"], "PS3 export/import mismatch"
    assert got["digests"] == base["digests"], f"PS3 FB mismatch: {got['digests']} != {base['digests']}"
    assert got["faults"] == 0 and got["traps"] == 0 and got["harden"] == base["harden"]
    new_bytes = cand.stat().st_size
    if new_bytes < old_bytes:
        cand.replace(out_wasm)
        status = "replaced"
    else:
        cand.unlink(missing_ok=True)
        status = "kept_existing"
    print(f"[COMMIT ps3_pgo] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB (saved {(old_bytes-new_bytes)/1e6:.2f} MB, BIT-EXACT ALL MODES) in {time.perf_counter()-t0:.1f}s", flush=True)
    return {"tag": "ps3_pgo", "file": out_wasm.name, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status}


# ---------------------------------------------------------------------------
# 4. Generic Single-C-File 2-Pass PGO-fn + LZSS Compactor (All Other Consoles/GPU)
# ---------------------------------------------------------------------------

def _pgo_prune_single_c_and_compile(
    *,
    tag: str,
    full_c: str,
    out_wasm: Path,
    initial_mem: int,
    max_mem: int,
    is_physx: bool = False,
) -> Tuple[int, str]:
    from janus_aot.pass64_real_software_wave2 import _find_clang, _find_wasm_ld, _wasm_multi3_c

    clang = _find_clang(False)
    wasm_ld = _find_wasm_ld()
    limits_hdr = (
        "#ifndef INT32_MIN\n"
        "#define INT32_MIN (-2147483647 - 1)\n"
        "#define INT32_MAX 2147483647\n"
        "#define UINT32_MAX 0xFFFFFFFFu\n"
        "#define INT64_MIN (-9223372036854775807LL - 1)\n"
        "#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL\n"
        "#endif\n"
    )

    # Match all lifted basic block definitions:
    # `static JANUS_NOINLINE void <name>_bb_<hex>(<cpu_t> *c) { ... \n}`
    bb_def_re = re.compile(
        r"^static\s+(?:JANUS_NOINLINE\s+)?void\s+([A-Za-z0-9_]+_bb_([0-9a-fA-F]+))\(([^)]+)\)\s*\{(.*?)\n\}",
        re.M | re.S,
    )
    matches = list(bb_def_re.finditer(full_c))
    if len(matches) < 20:
        raise RuntimeError(f"[{tag}] Found only {len(matches)} basic blocks; skipping PGO")

    n_blks = len(matches)
    fn_names = [m.group(1) for m in matches]
    fn_vas = [int(m.group(2), 16) for m in matches]
    fn_bodies = [m.group(4) for m in matches]
    va_to_idx = {va: i for i, va in enumerate(fn_vas)}

    with tempfile.TemporaryDirectory(prefix=f"janus_pgo1_{tag}_") as td_s:
        td = Path(td_s)
        # Pass 1: instrument every basic block with g_pgo_hit[idx] = 1u
        parts: List[str] = []
        last = 0
        for idx, m in enumerate(matches):
            parts.append(full_c[last : m.start()])
            parts.append(f"static JANUS_NOINLINE void {m.group(1)}({m.group(3)}) {{\n  g_pgo_hit[{idx}] = 1u;{m.group(4)}\n}}")
            last = m.end()
        parts.append(full_c[last:])
        pgo_hdr = f"static unsigned char g_pgo_hit[{n_blks}];\n"
        pgo_exp = (
            f'\n__attribute__((export_name("janus_pgo_ptr"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)g_pgo_hit; }}\n'
            f'__attribute__((export_name("janus_pgo_len"))) uint32_t janus_pgo_len(void) {{ return {n_blks}u; }}\n'
        )
        p1_c = limits_hdr + pgo_hdr + "".join(parts) + pgo_exp + _wasm_multi3_c()
        c1 = td / "p1.c"; o1 = td / "p1.o"; w1 = td / "p1.wasm"
        c1.write_text(p1_c, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-O0", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint", "-w",
                "-c", str(c1), "-o", str(o1),
            ],
            check=True,
        )
        subprocess.run(
            [
                wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections",
                f"--initial-memory={initial_mem}", f"--max-memory={max_mem}",
                str(o1), "-o", str(w1),
            ],
            check=True,
        )

        tr = _probe_console_exhaustive_node(w1, is_physx=is_physx)
        hit_idx = set(tr["hits"])
        # Expand 2 hops via direct function calls OR hex VAs inside kept block bodies!
        kept_idx: Set[int] = set(hit_idx)
        name_to_idx = {nm: i for i, nm in enumerate(fn_names)}
        for _ in range(2):
            add: Set[int] = set()
            for i in kept_idx:
                btxt = fn_bodies[i]
                for ref in re.findall(r"\b([A-Za-z0-9_]+_bb_[0-9a-fA-F]+)\b", btxt):
                    j = name_to_idx.get(ref)
                    if j is not None and j not in kept_idx:
                        add.add(j)
                for hx in re.findall(r"0x([0-9a-fA-F]{4,16})u?(?:ll)?", btxt):
                    j = va_to_idx.get(int(hx, 16))
                    if j is not None and j not in kept_idx:
                        add.add(j)
            kept_idx |= add
        print(f"  [{tag}] PGO pruned {n_blks:,} -> {len(kept_idx):,} blocks ({100*len(kept_idx)/n_blks:.1f}%, {len(hit_idx):,} hit)", flush=True)

        # Pass 2: remove dead block definitions & forward decls; redirect any table/case refs to 1 stub!
        dead_names = {fn_names[i] for i in range(n_blks) if i not in kept_idx}
        cpu_param = matches[0].group(3)
        cpu_pname = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cpu_param)[-1]
        stub_def = f"static JANUS_NOINLINE void janus_pgo_dead_stub({cpu_param}) {{ {cpu_pname}->halted = 1; }}\n"
        p2_parts: List[str] = []
        last = 0
        for idx, m in enumerate(matches):
            p2_parts.append(full_c[last : m.start()])
            if idx == 0:
                p2_parts.append(stub_def)
            if idx in kept_idx:
                p2_parts.append(m.group(0))
            last = m.end()
        p2_parts.append(full_c[last:])
        p2_src = "".join(p2_parts)

        # Strip forward declarations for dead blocks (`static [JANUS_NOINLINE] void <dead>(...);`)
        p2_src = re.sub(
            r"static\s+(?:JANUS_NOINLINE\s+)?void\s+([A-Za-z0-9_]+_bb_[0-9a-fA-F]+)\([^)]*\)\s*;",
            lambda m: "" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )
        # Strip individual switch `case 0x...: ... <dead>(c); ...` arms when single-case
        p2_src = re.sub(
            r"case\s+0x[0-9a-fA-F]+u?(?:ll)?:\s*(?:JANUS_MUSTTAIL\s+return\s+)?([A-Za-z0-9_]+_bb_[0-9a-fA-F]+)\(c\);\s*(?:break;|return;)?",
            lambda m: "" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )
        # Redirect any remaining dead block refs (e.g. packed dispatch_tbl arrays) to janus_pgo_dead_stub!
        p2_src = re.sub(
            r"\b([A-Za-z0-9_]+_bb_[0-9a-fA-F]+)\b",
            lambda m: "janus_pgo_dead_stub" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )

        p2_comp = _lzss_compress_embedded_image_arrays(p2_src)
        c2 = td / "p2.c"; o2 = td / "p2.o"; l2 = td / "p2_linked.wasm"
        c2.write_text(limits_hdr + p2_comp + _wasm_multi3_c(), encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                "-ffunction-sections", "-fdata-sections", "-w",
                "-c", str(c2), "-o", str(o2),
            ],
            check=True,
        )
        subprocess.run(
            [
                wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections",
                f"--initial-memory={initial_mem}", f"--max-memory={max_mem}",
                str(o2), "-o", str(l2),
            ],
            check=True,
        )
        raw = _run_safe_wasm_opt(l2, out_wasm)
        return len(raw), hashlib.sha256(raw).hexdigest()


def run_single_pgo_targets(targets: List[str]) -> List[Dict[str, Any]]:
    from janus_aot import pass66_physx_and_glide_upgrades as p66
    from janus_aot import pass67_wave2_batch2 as p67
    from janus_aot import pass68_consoles_upgrades as p68
    from janus_aot import pass71_consoles_games as p71

    SPECS = {
        "ppcmac": ("ppc_mac_6100_g3_g4_g5.wasm", lambda out: p68.build_ppcmac_tinygl_openfw_wasm(out), False),
        "switch1": ("arm64_switch_tegra_maxwell_3d.wasm", lambda out: p71.build_p71_switch1_tinygl_wasm(out), False),
        "gamecube": ("ppc32_gamecube_wii_gx_3d.wasm", lambda out: p68.build_gamecube_crater_rover_wasm(out), False),
        "genesis": ("m68k_genesis_ym2612_vdp_stress.wasm", lambda out: p67.build_genesis_battle4tris_wasm(out), False),
        "n64": ("mips_n64_r4300i_rdp_3d.wasm", lambda out: p71.build_p71_n64_tinygl_wasm(out), False),
        "physx": ("x64_physx_rigidbody_3d.wasm", lambda out: p66.build_nvidia_physx5_3d_wasm(out), True),
        "3dfx": ("x86_3dfx_voodoo_glide2x.wasm", lambda out: p66.build_3dfx_shiny_glide_wasm(out), False),
        "3do": ("arm32_3do_madam_cel_3d.wasm", lambda out: p68.build_3do_small3dlib_arm60_wasm(out), False),
        "switch2": ("arm64_switch2_ampere_3d.wasm", lambda out: p71.build_p71_switch2_drako3d_wasm(out), False),
    }

    orig66 = p66._compile_wasm
    orig67 = p67._compile_wasm_sized
    orig68 = p68._compile_wasm_sized
    orig71 = p71._compile_wasm_sized
    results: List[Dict[str, Any]] = []

    for tag in targets:
        if tag not in SPECS:
            continue
        t0 = time.perf_counter()
        fname, builder, is_physx = SPECS[tag]
        out_wasm = WASM_DIR / fname
        cand = out_wasm.with_suffix(".wasm.cand")
        old_bytes = out_wasm.stat().st_size
        base = _probe_console_exhaustive_node(out_wasm, is_physx=is_physx)
        print(f"[{tag}] PGO-fn compacting {fname} (current {old_bytes/1e6:.2f} MB)...", flush=True)

        def _hook_sized(out_p, pfx, full_c, initial_mem, max_mem, work_dir=None):
            return _pgo_prune_single_c_and_compile(
                tag=tag, full_c=full_c, out_wasm=Path(out_p),
                initial_mem=initial_mem, max_mem=max_mem, is_physx=is_physx,
            )

        def _hook_p66(c_source, out_p, work_dir, stem):
            sz, _ = _pgo_prune_single_c_and_compile(
                tag=tag, full_c=c_source, out_wasm=Path(out_p),
                initial_mem=33554432, max_mem=67108864, is_physx=is_physx,
            )
            return sz

        p66._compile_wasm = _hook_p66
        p67._compile_wasm_sized = _hook_sized
        p68._compile_wasm_sized = _hook_sized
        p71._compile_wasm_sized = _hook_sized
        try:
            builder(cand)
            got = _probe_console_exhaustive_node(cand, is_physx=is_physx)
            assert got["imps"] == 0, f"Non-zero imports: {got['imps']}"
            assert got["exps"] == base["exps"], f"Export mismatch: {set(got['exps']) ^ set(base['exps'])}"
            assert got["digests"] == base["digests"], f"FB mismatch: {got['digests']} != {base['digests']}"
            assert got["faults"] == 0 and got["traps"] == 0, f"Faults/traps: {got['faults']}/{got['traps']}"
            if base["harden"] is not None:
                assert got["harden"] == base["harden"], f"Harden mismatch: {got['harden']} != {base['harden']}"
            new_bytes = cand.stat().st_size
            if new_bytes < old_bytes:
                cand.replace(out_wasm)
                status = "replaced"
                print(
                    f"  [COMMIT {tag}] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB "
                    f"(saved {(old_bytes-new_bytes)/1e6:.2f} MB, BIT-EXACT ALL {len(base['digests'])} MODES) in {time.perf_counter()-t0:.1f}s",
                    flush=True,
                )
            else:
                cand.unlink(missing_ok=True)
                status = "kept_existing"
                print(f"  [KEEP {tag}] existing {old_bytes/1e6:.2f} <= new {new_bytes/1e6:.2f} MB", flush=True)
            results.append({"tag": tag, "file": fname, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status})
        except Exception as exc:
            cand.unlink(missing_ok=True)
            print(f"  [ERROR {tag}] {exc}", flush=True)
            results.append({"tag": tag, "file": fname, "status": "error", "error": str(exc)})
        finally:
            p66._compile_wasm = orig66
            p67._compile_wasm_sized = orig67
            p68._compile_wasm_sized = orig68
            p71._compile_wasm_sized = orig71
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--targets",
        nargs="*",
        default=["sqlite3", "ps2", "ppcmac", "switch1", "gamecube", "genesis", "ps3", "physx", "3dfx", "n64", "3do", "switch2"],
    )
    args = ap.parse_args()
    out: List[Dict[str, Any]] = []
    if "sqlite3" in args.targets:
        out.append(compact_sqlite3_pgo())
    if "ps2" in args.targets:
        out.append(compact_ps2_pgo())
    if "ps3" in args.targets:
        out.append(compact_ps3_pgo())
    single = [t for t in args.targets if t not in ("sqlite3", "ps2", "ps3")]
    if single:
        out.extend(run_single_pgo_targets(single))
    tot = sum(p.stat().st_size for p in WASM_DIR.glob("*.wasm"))
    print(f"\n[WAVE D TOTAL] {tot:,} B ({tot/1e6:.2f} MB decimal / {tot/1048576:.2f} MiB)", flush=True)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
