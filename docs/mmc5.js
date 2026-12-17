// Both boards use the same JANUS controller, audio and video interface.
export async function play({rom,canvas,signal,keys,paused,onPCM,onStatus,onError,engine}) {
  const nrom=rom.length===24592;
  const board=nrom?"NROM":"MMC5";
  const res=await fetch(nrom?"./nrom.wasm":"./mmc5.wasm",{signal});
  if(!res.ok) throw Error(board+" board unavailable.");
  const {instance}=await WebAssembly.instantiate(await res.arrayBuffer(),{});
  if(signal.aborted)return;
  const x=instance.exports;
  x._initialize();
  const mem=x.memory.buffer;
  new Uint8Array(mem,x.rom(),rom.length).set(rom);
  if(!x.boot())throw Error("Unsupported "+board+" cartridge.");
  const rgb=new Uint8Array(mem,x.screen(),256*240*3);
  const audio=new Int16Array(mem,x.audio(),735);
  const ctx=canvas.getContext("2d",{alpha:false});
  const video=ctx.createImageData(256,240);
  video.data.fill(255);
  engine.textContent="JANUS · Ricoh 2A03 · "+board;
  onStatus(nrom?"Thwaite · Damian Yerrick":"Breathing Earth · BX Foundry");
  let due=performance.now(),request;
  function paint(now) {
    if(signal.aborted)return;
    try {
      if(!paused()&&now>=due){
        due=Math.max(due+1000/60,now-16);
        const pad=keys();
        // The shared control surface uses GBA button order.
        const input=(pad&15)|((pad&16)<<3)|((pad&32)<<1)|((pad&192)>>2);
        if(x.tick(input)<0)throw Error("JANUS stopped at $"+x.stat(0).toString(16));
        for(let a=0,b=0;a<rgb.length;b+=4){
          video.data[b]=rgb[a++];video.data[b+1]=rgb[a++];video.data[b+2]=rgb[a++];
        }
        ctx.putImageData(video,0,0);
        onPCM(audio);
      }
      request=requestAnimationFrame(paint);
    }catch(e){onError(e.message);}
  }
  signal.addEventListener("abort",()=>cancelAnimationFrame(request),{once:true});
  request=requestAnimationFrame(paint);
}
