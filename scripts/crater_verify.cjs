// From the checkout root: node scripts/crater_verify.cjs [path to candidate wasm]
// Expected tick numbers and coordinates from BEANZ's upstream src/game.c at
// f789451 (SHA256 d9e49d7007056caa058cbf69e8d860992e92d3c17cb339f320d6df74ad9479cc).
// Native oracle: game_init(&g,1), then game_tick with GameInput {0,1,1,1}
// or {0,0,1,0}. First presentation precedes the first full simulation tick.
'use strict';
const fs = require('node:fs'), assert = require('node:assert/strict');
const sha = data => require('node:crypto').createHash('sha256').update(data).digest('hex');
const bytes = fs.readFileSync(process.argv[2] || 'docs/assets/crater/game.wasm');
const dol = fs.readFileSync('janus_aot/fixtures_p67_w2/gc/crater_crackdown.dol');
assert.equal(sha(dol),'fd8a3bff60d74bdec3ca5b2c3f8072c76fc749da12055653896e4dbae1703367');
const mod = new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.imports(mod),[]);
const e = new WebAssembly.Instance(mod).exports;
const mem = e.memory.buffer, game = new DataView(mem,e.janus_wasm_get_gc_state());
const pixels = new Uint8Array(mem,e.janus_wasm_raw(),640*480*4);
const pcm = new Int16Array(mem,e.janus_wasm_get_audio_ptr(),1470);
const score = () => game.getInt32(36), lives = () => game.getInt32(40);
function step(mask) {
  const count = e.janus_wasm_step_frame(mask);
  assert(count>0, 'guest stopped at '+(e.janus_wasm_get_gc_pc()>>>0).toString(16));
  assert.equal(e.janus_wasm_get_gpu_packets(),count*16);
  assert.equal(e.janus_wasm_get_fault_count() | e.janus_wasm_get_trap_count(),0);
}
function reset(){
  assert.equal(e.janus_wasm_init(),1);
  step(0);
  assert.deepEqual([game.getFloat32(0),game.getFloat32(4),lives(),game.getUint32(56)],[320,240,3,307599695]);
  return sha(pixels);
}
const start = reset(), points = [];
const pixel = (x,y)=>Array.from(pixels.slice(4*(640*y+x),4*(640*y+x+1)));
for(const [x,y] of [[32,24],[607,455],[32,240],[320,455]])
  assert.deepEqual(pixel(x,y),[255,255,255,255]);
for(let y=0;y<480;y++)for(let x=0;x<640;x++){
  if(x>=32&&x<608&&y>=24&&y<456)continue;
  const i=4*(640*y+x);
  assert.equal(pixels[i]|pixels[i+1]|pixels[i+2],0);
}
// Thrust alone, before the first heartbeat. Compare every stereo pair to
// the DOL clip at VA 0x80028700, ASND volume 110, 32 kHz to 44.1 kHz.
step(4);
for(let i=0;i<735;i++){
  const sample=dol.readInt16BE(0x25720+2*Math.floor(i*32000/44100));
  const expected=(sample*110/255)|0;
  assert.equal(pcm[i*2],expected);assert.equal(pcm[i*2+1],expected);
}
assert(pcm.some(x=>x!==0));
assert.equal(reset(),start);
for(let i=1;i<=1205;i++){
  const old=score(); step(22);
  if(i===1)assert(pcm.some(x=>x!==0));
  if(score()!==old)points.push([i,score()]);
  if(i===124){
    assert(Math.abs(game.getFloat32(0)-406.26443)<0.001);
    assert(Math.abs(game.getFloat32(4)-236.78384)<0.001);
  }
}
assert.deepEqual(points,[[124,20],[176,70],[283,120],[321,220],[421,320],[799,420],[1149,520]]);
assert.deepEqual([lives(),game.getInt32(44)],[2,2]);
assert.equal(reset(),start);
const deaths=[];
for(let i=1;i<=4060;i++){
  const before=lives(); step(4);
  if(before!==lives())deaths.push(i);
  assert.equal(game.getUint8(53),Number(i===4060));
}
assert.deepEqual(deaths,[1259,1533,4060]);
const end=sha(pixels);
step(0);assert.equal(game.getUint8(53),1);
step(8);assert.deepEqual([lives(),score(),game.getInt32(44),game.getUint8(53)],[3,0,1,0]);
assert.notEqual(sha(pixels),end);
step(1);step(1);assert.notEqual(game.getFloat32(16),0);
assert.equal(reset(),start);
console.log(JSON.stringify({sha:sha(bytes),input:sha(dol),start,points,deaths,end,restarted:true}));
