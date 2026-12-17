// Each endpoint runs exactly one cartridge. Speculate at most three frames
// to find the next clock. Never display, play or persist speculative state.
export function gbCable(core,seat){
  if(!core.cableAttach())throw Error("Game Boy serial port unavailable.");
  const snapshot=new Uint8Array(core.memory.buffer.byteLength);
  let partial=false;
  function run(keys,until){
    const frames=[];
    for(let i=0;i<keys.length;i++){
      if(i||!partial)core.cableBegin(keys[i]);
      const edge=core.cableRun(until);
      if(edge<0)throw Error("Game Boy cable timing error.");
      if(edge)return {edge,frames};
      const length=core.cableAudio(),ram=core.memory.buffer;
      frames.push({video:new Uint8ClampedArray(ram,core.screen(0),160*144*4).slice(),
        audio:new Int16Array(ram,core.sound(),length*2).slice()});
    }
    return {edge:0,frames};
  }
  return async function step(keys,exchange){
    if(!partial)core.cableWindow();
    snapshot.set(new Uint8Array(core.memory.buffer));
    let {edge,frames}=run(keys,0);
    const peer=(await exchange(edge,2))[1-seat];
    if(peer && (peer<4 || peer>843000))throw Error("Invalid cable clock.");
    if(!peer&&!edge){partial=false;return frames;}
    const clock=peer&&edge?Math.min(edge,peer):peer||edge;
    if(!edge || clock<edge){
      new Uint8Array(core.memory.buffer).set(snapshot);
      const replay=run(keys,clock);
      if(!replay.edge)throw Error("Inconsistent cable checkpoint.");
      frames=replay.frames;
    }
    const data=(await exchange(core.cableByte(),1))[1-seat];
    if(data>767||core.cableExchange(clock,data)<0)throw Error("Invalid serial exchange.");
    partial=true;
    return frames;
  };
}
