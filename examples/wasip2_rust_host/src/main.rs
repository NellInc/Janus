//! JANUS-AOT v2.0.0 Rust Wasmtime Component Model Host Example.
//!
//! Embeds and executes any JANUS-AOT lifted `wasi:cli/command@0.2.0` `.component.wasm`
//! artifact with an isolated memory stdout pipe and optional read-only preopened directory.
//!
//! Usage:
//!   cargo run --release -- <path/to/guest.component.wasm> [preopen_dir]

use anyhow::{bail, Context, Result};
use std::env;
use std::path::PathBuf;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::bindings::sync::Command;
use wasmtime_wasi::pipe::MemoryOutputPipe;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxBuilder, WasiView};

struct HostState {
    wasi: WasiCtx,
    table: ResourceTable,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> &mut WasiCtx {
        &mut self.wasi
    }
    fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        bail!("Usage: {} <guest.component.wasm> [preopen_dir]", args[0]);
    }
    let component_path = PathBuf::from(&args[1]);
    let preopen_dir = args.get(2).map(PathBuf::from);

    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    let engine = Engine::new(&cfg)?;
    let component = Component::from_file(&engine, &component_path)
        .with_context(|| format!("failed to load component {}", component_path.display()))?;

    let mut linker: Linker<HostState> = Linker::new(&engine);
    wasmtime_wasi::add_to_linker_sync(&mut linker)?;

    let stdout_pipe = MemoryOutputPipe::new(65536);
    let stderr_pipe = MemoryOutputPipe::new(65536);

    let mut wasi_builder = WasiCtxBuilder::new();
    wasi_builder
        .stdout(stdout_pipe.clone())
        .stderr(stderr_pipe.clone())
        .args(&[component_path.to_string_lossy().as_ref()]);

    if let Some(dir) = preopen_dir {
        wasi_builder.preopened_dir(dir, "/", DirPerms::all(), FilePerms::all())?;
    }

    let state = HostState {
        wasi: wasi_builder.build(),
        table: ResourceTable::new(),
    };
    let mut store = Store::new(&engine, state);

    let command = Command::instantiate(&mut store, &component, &linker)?;
    let call_res = command.wasi_cli_run().call_run(&mut store);

    let out_bytes = stdout_pipe.contents();
    let err_bytes = stderr_pipe.contents();
    if !out_bytes.is_empty() {
        print!("{}", String::from_utf8_lossy(&out_bytes));
    }
    if !err_bytes.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&err_bytes));
    }

    match call_res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(())) => bail!("lifted WASI Preview 2 component exited with non-zero status"),
        Err(e) => {
            if let Some(exit) = e.downcast_ref::<wasmtime_wasi::I32Exit>() {
                if exit.0 == 0 {
                    return Ok(());
                }
                bail!("lifted WASI Preview 2 component exited with status {}", exit.0);
            }
            Err(e)
        }
    }
}
