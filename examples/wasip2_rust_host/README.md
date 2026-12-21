# JANUS-AOT WASI Preview 2 Rust (`wasmtime`) Host Example

Embeds and executes any JANUS-AOT lifted `wasi:cli/command@0.2.0` `.component.wasm` artifact inside a native Rust host via the `wasmtime` and `wasmtime-wasi` crates.

## Build and Run

```bash
# 1. Lift any binary (or built-in showcase) to a validated WASI Preview 2 component
janus-aot recomp-wasm unix_v7_pdp11_aout --target wasip2 --harden --out ./pdp11_p2.wasm

# 2. Build and execute the Rust Component Model host
cargo run --release -- ./pdp11_p2.component.wasm
```

Pass an optional second argument (`[preopen_dir]`) to mount a read-only host directory at `/` inside the sandboxed WASI Preview 2 guest.
