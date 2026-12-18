# JANUS v1.0.0 Go-Live Cold-Cache Checklist (PRE-LAUNCH GATE)

Complete every check below BEFORE Nell authorizes public Go-Live (Sprint 100 / `T172` to `T177`):

1. **Zero Proprietary / Forbidden Blobs:**
   - [ ] `python3 scripts/audit_legal_clearance.py --root . --emit-sbom-dir /tmp/janus_sbom` exits 0 with 0 forbidden matches.
2. **Symmetrical Site & Manifest Parity:**
   - [ ] `python3 scripts/build_catalog_manifest.py && python3 scripts/check_parity.py` exits 0 (`passed: true`).
   - [ ] `node scripts/qa_a11y_lighthouse.mjs docs` exits 0 across `index.html`, `paper.html`, `explainer.html`.
   - [ ] `node scripts/qa_memory_leaks.mjs docs` confirms `< 50 MB` heap delta and zero WebGL2/AudioContext leaks.
3. **33-ISA Core, Security & Bloat Tests:**
   - [ ] Full pytest matrix green (`test_pi32v2`, `test_jumptables`, `test_dynamic_closure`, `test_cpp_eh`, `test_threads_llsc`, `test_bloat_opt`, `test_simd_strictfp`, `test_cache_sourcemap`, `test_converter_security`, `test_lifted_ub_matrix`, `test_legal_clearance`, `test_fast_smoke`).
   - [ ] Zero occurrences of Binaryen `--traps-never-happen` or `-tnh` outside assertion guard tests.
4. **Docs Snippets & Cold-Cache Browser Smoke:**
   - [ ] `python3 scripts/test_docs_snippets.py` exits 0 across all 4 guides in `docs/guides/`.
   - [ ] Cold incognito browser visit to `https://janusrecomp.org`, `/paper.html`, `/explainer.html`, `/.well-known/security.txt`, `/THIRD_PARTY_NOTICES.md`, `/data/catalog_manifest.json` returns HTTP 200 and matches local SHA-256 byte-for-byte.
5. **Explicit Human Release Sign-Off (REQUIRED BEFORE SPRINT 100):**
   - [ ] Nell explicitly approves publishing `v1.0.0` to production PyPI, GitHub Release, Zenodo DOI, arXiv submission, and public launch channels.
