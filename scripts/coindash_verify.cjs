const assert=require('assert/strict'), m=new WebAssembly.Module(require('fs').readFileSync('docs/assets/wasm/snes_65c816_mode7_spc700.wasm'));
for(let scenario of ['idle','play','legacy']){
let e=new WebAssembly.Instance(m).exports;e.janus_wasm_init();let r=new Uint8Array(e.memory.buffer,e.wram(),8192),last=-1;
for(let t=1;t<=310;t++){
 e.janus_wasm_step_frame(scenario==='legacy'?0:256|(scenario==='play'?((t<=64||t>104)?2:0)|(t===4?16:0):0));
 let coins=r[36]+2*r[37]+4*r[38];if(coins!==last||t===190||t===310) console.log(scenario,t,coins,r[22],r[33]);last=coins;
 assert.equal(e.janus_wasm_get_fault_count()|e.janus_wasm_get_trap_count(),0);
 if(scenario==='idle')assert.equal(r[22],16);
 if(scenario==='play'&&t>=190)assert(r[33]);
}}
