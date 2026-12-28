// SPDX-License-Identifier: Apache-2.0
// Compute one move at a time from a fresh instance of the verified guest.
// The reference hash and tie rule are shared with the state explorer.
(() => {
  "use strict";
  const digest = async bytes => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    b => b.toString(16).padStart(2,"0")).join("");
  const need = ok => { if (!ok) throw Error("Reference mismatch"); };
  const yieldUI = () => new Promise(resolve => setTimeout(resolve,0));

  async function solve(p, card, signal) {
    const bytes = Uint8Array.from(atob(card.wasm), c => c.charCodeAt(0));
    need(await digest(bytes) === p.sha256 && p.number === card.id);
    const {instance} = await WebAssembly.instantiate(bytes,{});
    const step = instance.exports.step, n = p.states, keys = card.controls.length;
    need(n > 0 && n <= 600000 && keys >= 3 && keys <= 6);
    const start = step(0,0,0,0) >>> 0;
    const states = [start], indices = new Map([[start,0]]);
    const heads = new Int32Array(n).fill(-1), links = new Int32Array(n*keys);
    const cost = new Uint16Array(n).fill(65535), moves = new Uint8Array(n), queue = [];
    for(let i=0; i<states.length; i++) {
      if (!(i%4096)) { await yieldUI(); signal.throwIfAborted(); }
      const value = states[i];
      if ((value>>>30)===1) { cost[i]=0; queue.push(i); }
      if (value>>>30) continue;
      for(let k=0;k<keys;k++){
        const next = step(value,k+1,0,1)>>>0;
        if(next === value) continue;
        if(!indices.has(next)){
          need(states.length < n);
          indices.set(next,states.length);
          states.push(next);
        }
        const j=indices.get(next), edge=i*keys+k;
        links[edge]=heads[j];
        heads[j]=edge;
      }
    }
    need(states.length===n);
    for(let i=0;i<queue.length;i++){
      const j=queue[i], distance=cost[j]+1;
      for(let e=heads[j];e>=0;e=links[e]){
        const prev=Math.floor(e/keys), key=e%keys+1;
        if(cost[prev]===65535){
          cost[prev]=distance;
          moves[prev]=key;
          queue.push(prev);
        } else if(cost[prev]===distance && key<moves[prev]) moves[prev]=key;
      }
    }
    const record = new DataView(new ArrayBuffer(3*n));
    for(let i=0;i<n;i++) {
      record.setUint16(3*i,cost[i],true);
      record.setUint8(3*i+2,moves[i]);
    }
    need(await digest(record.buffer)===p.guide);
    return value => {
      const i=indices.get(value);
      need(i!==undefined);
      return {left:cost[i],key:moves[i]};
    };
  }

  window.JANUS_HINTS = (doc,p,card,signal) => {
    const box=doc.createElement("details"), summary=doc.createElement("summary"), text=doc.createElement("p");
    const screen=doc.getElementById("screen");
    box.id="move-guide";
    summary.textContent="Get a hint";
    text.setAttribute("role","status");
    text.style.margin="4px 0 8px";
    box.append(summary,text);
    doc.getElementById("route").after(box);
    let lookup, busy=false;
    async function refresh(){
      if(!box.open || busy || signal.aborted) return;
      try {
        if(!lookup){
          busy=true;
          text.textContent="Checking paths from every position…";
          lookup=await solve(p,card,signal);
          if(signal.aborted || !box.open) return;
        }
        const {left,key}=lookup(Number(screen.dataset.state));
        text.textContent=left===0 ? "Solved. Undo a move to try another route." :
          left===65535 ? "No path to a win from here. Undo a move or restart." :
          "Try "+card.controls[key-1]+" ("+key+"). You can win in "+left+(left===1?" move.":" moves.");
        box.dataset.checked=p.id;
      } catch {
        text.textContent="Couldn’t verify this hint. You can still use Play solution.";
        delete box.dataset.checked;
      } finally {busy=false;}
    }
    box.addEventListener("toggle",refresh,{signal});
    const observe=new MutationObserver(refresh);
    observe.observe(screen,{attributes:true,attributeFilter:["data-state"]});
    signal.addEventListener("abort",()=>{observe.disconnect();box.remove();},{once:true});
  };
})();
