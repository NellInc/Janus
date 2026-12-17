// Restricted WASI host for the mGBA compatibility core. No host files,
// environment, real-time clock, random input or networking.
export function boot(module, rom, size) {
  const badFD = () => 8;
  let core;
  const data = () => new DataView(core.memory.buffer);
  const wasi = {
    environ_get: () => 0,
    environ_sizes_get(a,b) {data().setUint32(a,0,true);data().setUint32(b,0,true);return 0;},
    clock_time_get(id,precision,p) {data().setBigUint64(p,946684800000000000n,true);return 0;},
    fd_close:badFD,fd_fdstat_get:badFD,fd_prestat_get:badFD,fd_prestat_dir_name:badFD,
    fd_seek:badFD,fd_write:badFD,poll_oneoff:()=>52,
    proc_exit(code) {throw Error('mGBA stopped ('+code+')');}
  };
  core = new WebAssembly.Instance(module,{wasi_snapshot_preview1:wasi}).exports;
  core._initialize();
  const ptr=core.reserve(rom.length);
  if(!ptr) throw Error('Choose a GBA cartridge up to 32 MiB.');
  new Uint8Array(core.memory.buffer,ptr,rom.length).set(rom);
  if(core.bind_cartridge && !core.bind_cartridge(ptr,rom.length))
    throw Error('Could not bind the GBA cartridge.');
  const status=core.boot(ptr,rom.length,size);
  if(status!==size)throw Error('Could not start the GBA cartridge ('+status+').');
  return core;
}
