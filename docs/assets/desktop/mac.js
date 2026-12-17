// Macintosh virtual keycodes, delivered to Executor as physical transitions.
const codes={KeyA:0,KeyS:1,KeyQ:12,KeyE:14,KeyP:35,KeyN:45,Enter:36,
  Space:49,Escape:53,MetaLeft:55,MetaRight:55,ShiftLeft:56,ShiftRight:56,
  ArrowLeft:123,ArrowRight:124,ArrowDown:125,ArrowUp:126};
const keys=new Set();
const display=document.createElement("canvas");
const ctx=display.getContext("2d",{alpha:false});
let pixels;
var Module={
  noInitialRun:true,
  executorSetMode(w,h){
    display.width=w;display.height=h;
    pixels=ctx.createImageData(w,h);
  },
  executorBlit(ptr,w,h){
    if(!pixels||pixels.width!==w||pixels.height!==h)Module.executorSetMode(w,h);
    pixels.data.set(Module.HEAPU8.subarray(ptr,ptr+4*w*h));
    ctx.putImageData(pixels,0,0);
    if(!display.isConnected){document.body.replaceChildren(display);parent.postMessage("ready","*");}
  },
  executorExited(){parent.postMessage("closed","*");},
  onRuntimeInitialized(){
    Module.callMain(["--bpp","8","--size","640x480","/games/Glypha III"]);
  }
};
function key(k,down){
  if(!Module._executor_key||keys.has(k)===down)return;
  if(down)keys.add(k);else keys.delete(k);
  Module._executor_key(+down,k);
}
for(const event of ["keydown","keyup"])addEventListener(event,e=>{
  const k=codes[e.code];
  if(k===undefined||e.repeat)return;
  e.preventDefault();
  const down=event==="keydown";
  // N also sends the Mac's Command modifier, so the browser never
  // needs to surrender its New Window shortcut.
  if(k===45&&down)key(55,true);
  key(k,down);
  if(k===45&&!down&&!e.metaKey)key(55,false);
});
addEventListener("blur",()=>{for(const k of keys)key(k,false);});
for(const type of ["pointerdown","pointermove","pointerup","pointercancel"]){
  display.addEventListener(type,e=>{
    const r=display.getBoundingClientRect();
    const pos=[Math.floor((e.clientX-r.left)*display.width/r.width),Math.floor((e.clientY-r.top)*display.height/r.height)];
    if(type==="pointerdown")display.setPointerCapture(e.pointerId);
    Module._executor_mouse_moved(...pos);
    if(type!=="pointermove")Module._executor_mouse_button(+(type==="pointerdown"),...pos);
  });
}
(async()=>{
  const base="https://raw.githubusercontent.com/statico/classic-mac/bd620fd59c50b59f5cc3df5d6ae1110b225692d1/web/executor/";
  const [js,wasm,app]=await Promise.all([
    checked(base+"executor.js","a3d0006818847cdb02402031de327fed2439257c27b6bad51a81698dc85f78d9"),
    checked(base+"executor.wasm","285365a0e8db46071b2432a71516aa7d532fdb8c1d53b30433e2b4fed9fd668b"),
    checked("glypha.bin","7e9cdc241745b317a79d1182fc1b48e9dcce29f9f86d0febf0d8f4c5626a6816")
  ]);
  Module.instantiateWasm=(imports,done)=>{WebAssembly.instantiate(wasm,imports).then(r=>done(r.instance)).catch(failure);return {};};
  Module.preRun=[()=>{
    const f=Module.FS;
    f.mkdir("/games");
    f.writeFile("/games/Glypha III",new Uint8Array());
    f.writeFile("/games/._Glypha III",new Uint8Array(app));
  }];
  const s=document.createElement("script");
  s.src=URL.createObjectURL(new Blob([js],{type:"application/javascript"}));
  s.onload=()=>URL.revokeObjectURL(s.src);
  s.onerror=failure;
  document.body.appendChild(s);
})().catch(failure);
