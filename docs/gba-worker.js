import {boot} from "./gba-core.mjs";

let core, ws, seat=0, size=1, due, timer, pending=0, polling=false, ended=false;
let together=0, gb=false;
const interval=1000*280896/16777216;
function fail(error) {
  if (ended) return;
  ended=true;
  clearTimeout(timer);
  ws?.close();
  postMessage({error:error.message || String(error)});
}
// Sample changed battery RAM only. Wait for writes to settle before committing
// the complete slot set, so sector erases are not mistaken for finished saves.
let images=[],dirty=false,quiet=0,frames=0;
function observe(group,initial=false) {
  let changed=false;
  for(let i=0;i<size;i++) {
    const length=group.saveSize(i);
    if(!length)continue;
    const bytes=new Uint8Array(group.memory.buffer,group.sram(i),length);
    const last=images[i];
    let j=0;
    if(last?.length===length){
      while(j<length && last[j]===bytes[j])j++;
      if(j===length)continue;
    }
    images[i]=bytes.slice();
    changed=true;
    if(i===seat && last?.length!==length)
      postMessage({battery:length,color:gb && group.color()});
  }
  if(initial)return;
  if(changed){
    if(!dirty)postMessage({saving:true});
    dirty=true;quiet=0;
  }else if(dirty && ++quiet>=4){
    dirty=false;
    postMessage({checkpoint:images});
  }
}
function render(masks) {
  if(together) {
    // One released frame followed by a short simultaneous A press.
    for (let i=0;i<masks.length;i++) masks[i]=(masks[i]&~1)|(together<5?1:0);
    together--;
  }
  let count;
  try {count=core.frame(seat,...masks);}
  catch(e) {
    if(core.guest_pc)throw Error("JANUS stopped at 0x"+(core.guest_pc()>>>0).toString(16)+".");
    throw e;
  }
  if(count<0) throw Error("Link stalled ("+count+").");
  if(++frames%6===0)observe(core);
  const ram=core.memory.buffer;
  const video=new Uint8ClampedArray(ram,core.screen(seat),(gb?160*144:240*160)*4).slice();
  for(let i=3;i<video.length;i+=4) video[i]=255;
  const audio=new Int16Array(ram,core.sound(),count*2).slice();
  postMessage({video,audio},[video.buffer,audio.buffer]);
}
// Keep at most eight input frames in flight. No prediction, dropped guest
// frames or clock-dependent input reordering when the slower peer catches up.
function schedule() {
  if(ended||polling||pending>=8||timer)return;
  timer=setTimeout(()=>{
    timer=0; polling=true; postMessage({poll:true});
  },Math.max(0,due-performance.now()));
}
async function start({rom,create,join,relay,janus,classic,saves}) {
  gb=classic;
  if (gb && create===4) throw Error("Game Boy link play needs two players.");
  function startGroup(n){
    if(gb && n>2)throw Error("Game Boy link play needs two players.");
    let group;
    try {group=boot(module,rom,n);}
    catch(error){if(gb)throw Error("Could not start this Game Boy cartridge.");throw error;}
    if(saves.slice(n).some(Boolean))throw Error("More saves selected than players.");
    for(let i=0;i<n;i++)if(saves[i]){
      const bytes=new Uint8Array(saves[i]);
      const length=gb ? group.saveSize(i) : group.prepareSave(i,bytes.length);
      if(!length || bytes.length!==length)
        throw Error(length ? "Player "+(i+1)+" needs a "+length+" byte raw save." : "Unsupported save for player "+(i+1)+".");
      new Uint8Array(group.memory.buffer,group.sram(i),length).set(bytes);
    }
    observe(group,true);
    postMessage({started:true,seat,images:saves.some(Boolean)?images:null});
    return group;
  }
  const digest=async b=>new Uint8Array(await crypto.subtle.digest("SHA-256",b));
  const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,"0")).join("");
  const cart=crypto.subtle?await digest(rom):null;
  const lifted=!gb && janus && cart && hex(cart)==="4691845d1b45608f162479b5e7d1eed56088dc7720d2591d74b274d5c103f83b";
  const response=await fetch(gb?"./assets/gba/gb.wasm?v=95":lifted?(janus==="catalogue"?"./assets/gba/janus.wasm?v=96":"/local/guest.wasm"):"./assets/gba/mgba.wasm?v=96");
  if(!response.ok)throw Error("GBA core unavailable.");
  const bytes=await response.arrayBuffer();
  const module=await WebAssembly.compile(bytes);
  const exports=new Set(WebAssembly.Module.exports(module).map(e=>e.name));
  if(lifted && !exports.has("lifted_count"))throw Error("JANUS cartridge build unavailable.");
  if(lifted && janus==="catalogue" && !exports.has("bind_cartridge"))throw Error("Missing cartridge binder.");
  postMessage({engine:lifted?"janus":"compatibility"});
  if(!create&&!join) {
    core=startGroup(1);
    postMessage({status:"Solo"});
    due=performance.now();
    schedule();
    return;
  }
  if(!crypto.subtle)throw Error("Link play needs HTTPS or localhost.");
  // Both browsers supply the same ordered starting state. Only the
  // aggregate fingerprint goes to the relay, never any battery contents.
  const pair=new Uint8Array(gb?128:192);
  for(let i=0;i<(gb?2:4);i++)if(saves[i])pair.set(await digest(saves[i]),64+32*i);
  pair.set(await digest(bytes));pair.set(cart,32);
  const hash=hex(await digest(pair));
  const url=new URL(relay,location.href);
  if(url.protocol==="https:")url.protocol="wss:";
  if(url.protocol==="http:"&&url.hostname==="127.0.0.1")url.protocol="ws:";
  if(url.protocol!=="wss:"&&!(url.protocol==="ws:"&&url.hostname==="127.0.0.1"&&location.hostname==="127.0.0.1"))
    throw Error("Link play requires a secure relay.");
  ws=new WebSocket(url);
  ws.binaryType="arraybuffer";
  ws.onopen=()=>ws.send(JSON.stringify(create?{create,hash}:{join,hash}));
  ws.onclose=()=>fail(core?"Link disconnected.":"Room closed or unavailable.");
  ws.onerror=()=>fail("Link server unavailable.");
  ws.onmessage=({data})=>{
    if(ended)return;
    try {
      if(typeof data==="string") {
        const msg=JSON.parse(data);
        if(msg.error)return fail(msg.error);
        if (core && Array.isArray(msg.votes)) {
          if (msg.votes.length===size) together=5;
          postMessage({votes:msg.votes.length===size?[]:msg.votes,seat,size});
          return;
        }
        if(core||![2,4].includes(msg.size)||!Number.isInteger(msg.seat)||msg.seat<0||msg.seat>=msg.size)
          return fail("Invalid link room.");
        ({seat,size}=msg);
        postMessage({status:"Room "+msg.code+" · Player "+(seat+1)+" · "+msg.joined+"/"+size});
        if(msg.joined===size){
          core=startGroup(size);
          postMessage({votes:[],seat,size});
          due=performance.now();schedule();
        }
      } else {
        if(!core||!pending||data.byteLength!==2*size)return fail("Link out of sync.");
        const view=new DataView(data);
        render(Array.from({length:size},(_,i)=>view.getUint16(i*2,true)));
        pending--;schedule();
      }
    } catch(e){fail(e);}
  };
}
onmessage=({data})=>{
  if(data.exportSave && core && core.saveSize(seat)) {
    const bytes=new Uint8Array(core.memory.buffer,core.sram(seat),core.saveSize(seat)).slice();
    postMessage({save:bytes},[bytes.buffer]);return;
  }
  if(ended)return;
  if(data.rom)return start(data).catch(fail);
  if(data.vote && core && ws?.readyState===1) return ws.send(data.vote);
  if(!polling)return;
  polling=false;
  const mask=data.mask&1023;
  try {
    due=Math.max(due+interval,performance.now()-interval);
    if(ws){pending++;ws.send(Uint8Array.of(mask&255,mask>>8));}
    else render([mask]);
    schedule();
  }catch(e){fail(e);}
};
