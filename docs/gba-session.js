import {downloadSave} from "./battery.js?v=96";
// A session owns its whole cable. Only the worker opens a room, never the
// file picker. Battery downloads are explicit.
export async function play({independent,rom, classic, battery, download, create, join, relay, janus, engine, canvas, paused, keys, onStatus, onPCM, onError, ready, signal}) {
  if (signal.aborted) return;
  let player=0;
  const {saves}=battery;
  const ctx = canvas.getContext("2d",{alpha:false});
  const worker = new Worker(new URL("./gba-worker.js?v=97",import.meta.url),{type:"module"});
  const stop = () => {if(download){download.hidden=true;download.onclick=null;}ready.hidden=true;ready.onclick=null;worker.terminate();};
  signal.addEventListener("abort",stop,{once:true});
  worker.onerror = event => onError(event.message || "GBA worker unavailable.");
  worker.onmessage = ({data}) => {
    if (signal.aborted) return;
    if(data.started){
      player=data.seat;
      battery.player=player;battery.started(data.images);
      return;
    }
    if(data.saving){battery.saving();return;}
    if(data.checkpoint){battery.commit(data.checkpoint);return;}
    if (data.battery!==undefined) {
      if(classic)engine.textContent="mGBA · "+(data.color?"Game Boy Color":"Game Boy");
      download.hidden=!data.battery;
      download.onclick=()=>worker.postMessage({exportSave:true});
      return;
    }
    if(data.save) {
      downloadSave(data.save,"janus-player-"+(player+1));
      return;
    }
    if (data.engine) {
      engine.textContent=data.engine==="janus"?"JANUS AOT · hardware by mGBA":"mGBA";
      return;
    }
    if (data.votes) {
      player=data.seat;
      const voted=data.votes.includes(data.seat);
      ready.hidden=false;
      ready.textContent=(voted?"Cancel":"Press A together")+" ("+data.votes.length+"/"+data.size+")";
      ready.onclick=()=>{worker.postMessage({vote:voted?"cancel":"ready"});canvas.focus({preventScroll:true});};
      return;
    }
    if (data.error) {
      // Keep an already running battery-backed core available for export
      // even when a peer leaves the room.
      const recoverable=!download.hidden;
      ready.hidden=true;
      return onError(data.error,recoverable);
    }
    if (data.status) return onStatus(data.status);
    if (data.poll) {
      function send(){
        if(signal.aborted)return;
        if(paused())requestAnimationFrame(send);
        else worker.postMessage({mask:keys()});
      }
      send();return;
    }
    // Centre the original 160 × 144 screen in the wider Advance LCD.
    ctx.putImageData(new ImageData(data.video,classic?160:240,classic?144:160),
      classic?(canvas.width-160)/2:0,classic?(canvas.height-144)/2:0);
    onPCM(data.audio);
  };
  worker.postMessage({independent,rom,classic,saves,create,join,relay,janus});
}
