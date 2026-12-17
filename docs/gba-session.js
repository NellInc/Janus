// A session owns its whole cable. Only the worker opens a room, never the
// file picker. Termination also discards SRAM and any queued inputs.
export async function play({rom, create, join, relay, janus, engine, canvas, paused, keys, onStatus, onPCM, onError, ready, signal}) {
  if (signal.aborted) return;
  const ctx = canvas.getContext("2d",{alpha:false});
  const worker = new Worker(new URL("./gba-worker.js",import.meta.url),{type:"module"});
  const stop = () => {ready.hidden=true;ready.onclick=null;worker.terminate();};
  signal.addEventListener("abort",stop,{once:true});
  worker.onerror = event => onError(event.message || "GBA worker unavailable.");
  worker.onmessage = ({data}) => {
    if (signal.aborted) return;
    if (data.engine) {
      engine.textContent=data.engine==="janus"?"JANUS AOT · hardware by mGBA":"mGBA";
      return;
    }
    if (data.votes) {
      const voted=data.votes.includes(data.seat);
      ready.hidden=false;
      ready.textContent=(voted?"Cancel":"Press A together")+" ("+data.votes.length+"/"+data.size+")";
      ready.onclick=()=>{worker.postMessage({vote:voted?"cancel":"ready"});canvas.focus({preventScroll:true});};
      return;
    }
    if (data.error) return onError(data.error);
    if (data.status) return onStatus(data.status);
    if (data.poll) {
      function send(){
        if(signal.aborted)return;
        if(paused())requestAnimationFrame(send);
        else worker.postMessage({mask:keys()});
      }
      send();return;
    }
    ctx.putImageData(new ImageData(data.video,240,160),0,0);
    onPCM(data.audio);
  };
  worker.postMessage({rom,create,join,relay,janus});
}
