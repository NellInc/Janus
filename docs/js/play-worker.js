// SPDX-License-Identifier: Apache-2.0
// Drive the same no-import module verified by the selected-build viewer.
// A request advances a bounded number of frames. No DOM, timers or CPU interpreter.
"use strict";
let moduleRef, id, guest, frame, variant, seed;
const checks = [
  [0, "37ebf2332c5f6b8f73e8a4c7ccb2b9b965ee1a73f09d864bbb29b014cd2ab1a0"],
  [4, "5a88160e788a9fd832a59dbfc6672935f4012cb3cbde741aba96c8e832854cff"]
];
function need(value) { if (!value) throw Error("Unexpected guest output"); }
function instantiate() {
  const exports = new WebAssembly.Instance(moduleRef,{}).exports;
  const a = Object.fromEntries(Object.entries(exports).map(([key,v]) => [key.replace(/^janus_wasm_/,""),v]));
  if (a.init) need(a.init()===1);
  return a;
}
function healthy(a) {
  for (const key of ["get_fault_count","get_trap_count","get_last_harden_err"]) {
    if (a[key]) need(a[key]()===0);
  }
}
function flight(a, mask) {
  need(a.step_frame(mask)===1 && a.get_audio_frames()===735 && a.get_audio_rate()===44100);
  healthy(a);
  return new Int16Array(a.memory.buffer,a.get_audio_ptr(),1470);
}
async function audioChecks() {
  need(id===142);
  const digests=[];
  for (const [mask,pin] of checks) {
    const a=instantiate(), samples=new Int16Array(191*1470);
    for (let i=0;i<191;i++) {
      samples.set(flight(a,mask),i*1470);
      if (!(i%8)) postMessage({progress:digests.length*191+i+1});
    }
    const bytes=await crypto.subtle.digest("SHA-256",samples.buffer);
    const digest=Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,"0")).join("");
    need(digest===pin);
    digests.push(digest);
  }
  postMessage({digests});
}
function render({reset,control=0,steps=1,option=0,texture=41}) {
  if (reset || !guest || ((id===88 || id===89) && (variant!==option || seed!==texture))) {
    guest=instantiate();frame=0;variant=option;seed=texture;
    if(id===88) need(guest.sr_start(variant,180)===1);
  }
  need(steps>=1 && steps<=4);
  const a=guest;
  const pcm = id===142 ? new Int16Array(1470*steps) : null;
  let label="";
  for (let i=0;i<steps;i++) {
    if(id===142) pcm.set(flight(a,control),1470*i);
    else if (id===88) {
      if(frame===180){need(a.sr_start(variant,180)===1);frame=0;}
      need(a.sr_step()===1);
    } else if (id===89) {
      need(a.render_fr_visual(variant,frame,seed)===1);
    } else {
      need(id===50 || id===54);
      need(a.step_frame(option*32+(i===0?control:0))>0);
    }
    frame++;
    healthy(a);
    if (a.get_frame_num) need(a.get_frame_num()===frame);
  }
  if (id===50) label="Lever "+(a.get_selected()+1)+" · Position "+a.get_position()+" · Laps "+a.get_laps();
  if (id===54) {
    const x=a.get_dsky_x(), y=a.get_dsky_y();
    need(x+y===a.get_dsky_sum());
    label=x+" + ("+y+") = "+a.get_dsky_sum();
  }
  if (id===88) label="Variation "+variant;
  if (id===89) label="Material "+variant+" · Seed "+seed;
  const w=(a.get_fb_w||a.get_w)(), h=(a.get_fb_h||a.get_h)();
  need(w>0 && h>0 && w*h<=64000);
  const pixels=new Uint8ClampedArray(a.memory.buffer,a.get_fb_ptr(),4*w*h).slice();
  postMessage({w,h,frame,label,pixels,pcm,control},pcm?[pixels.buffer,pcm.buffer]:[pixels.buffer]);
}
onmessage=async ({data})=>{
  try {
    if(data.module){
      moduleRef=data.module;
      id=data.id;
      need(WebAssembly.Module.imports(moduleRef).length===0);
    }
    if(data.check) await audioChecks();
    else render(data);
  } catch(error) {postMessage({error:error.message});}
};
