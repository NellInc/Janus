# `janus-aot-rs` (JANUS-AOT v2.1.0 Rust Host SDK)

Zero-dependency Rust library crate for embedding and auditing JANUS-AOT artifacts:
- Pure-Rust FIPS 180-4 SHA-256 (`sha256`, `sha256_hex`, `verify_sha256`)
- Fail-closed `JNST v2` cross-runtime checkpoint capsule encoder, parser, and SHA-256 seal verifier (`encode_capsule_v2_raw`, `parse_and_verify_capsule_v2`)
- Fail-closed WebAssembly 1.0 header, section, import, and export auditor (`audit_wasm_zero_imports`)

## Local Verification
```bash
cargo test --offline
```
