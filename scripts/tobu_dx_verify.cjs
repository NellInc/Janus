"use strict";
const fs=require("node:fs"),assert=require("node:assert/strict");
const sha=b=>require("node:crypto").createHash("sha256").update(b).digest("hex");
const raw=fs.readFileSync("docs/assets/wasm/sm83_tobudx.wasm");
const cart=fs.readFileSync("artifacts/freeware-20261216/inputs/tobudx.gb");
assert.equal(sha(cart),"0a0e8018dbbc8d7f8cd99f05e7cdc7b4cc9e358ecfe9377ebfb2291a84c6e310");
assert(raw.includes(cart));
const mod=new WebAssembly.Module(raw);
assert.deepEqual(WebAssembly.Module.imports(mod),[]);
function run(steer){
  const x=new WebAssembly.Instance(mod).exports;
  assert.equal(x.janus_wasm_tobu_start(0),1);
  const fb=new Uint8Array(x.memory.buffer,x.janus_wasm_get_fb_ptr(),160*144*4);
  const pcm=new Int16Array(x.memory.buffer,x.janus_wasm_get_audio_ptr(),x.janus_wasm_get_audio_len());
  const frames=[];
  let sound=0;
  for(let i=0;i<6000;i++){
    const buttons=i%120<5?128:i%80<30?16:0;
    x.janus_wasm_tobu_set_input(buttons | (steer&&i>=1200&&i<1250?1:0));
    assert.equal(x.janus_wasm_tobu_step(),1,"step "+i+" pc "+x.janus_wasm_get_last_trap().toString(16));
    if(pcm.some(x=>x))sound++;
    if(i%10===0)frames.push(sha(fb));
  }
  assert.equal(x.janus_wasm_get_fault_count(),0);
  assert(sound>100);
  console.log({sound,images:new Set(frames).size});
  return frames;
}
const a=run(false),b=run(true);
assert.deepEqual(a.slice(0,120),b.slice(0,120));
assert.notDeepEqual(a.slice(120,130),b.slice(120,130));
console.log("First diverging sample",10*a.findIndex((v,i)=>v!==b[i]));
