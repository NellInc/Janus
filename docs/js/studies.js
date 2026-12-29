// SPDX-License-Identifier: Apache-2.0
// A second, independently compiled program for each source-edition slot.
// The puzzle and its shell retain ownership of all their original inputs.
(() => {
  "use strict";
  const pin="debc6cb313cc31ecaf597e040ca16f78a19dca4f42f116909b45c077e8232fd5";
  const sha=async b=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",b)),v=>v.toString(16).padStart(2,"0")).join("");
  const binary=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const check=ok=>{if(!ok)throw Error("Study did not match its release record")};
  const starts={
    0:[49,11,15],1:[70,11,22],3:[110,9,15],4:[15,12,14],5:[3,10,27],6:[85,13,10],
    7:[20,15,10],8:[128,10,23],10:[142,6,26],11:[47,5,20],13:[104,19,13],14:[75,12,20],
    15:[37,16,19],19:[41,24,25],20:[91,17,8],21:[58,14,13],25:[39,27,12],28:[20,9,27],
    34:[34,16,6],35:[32,13,1],36:[12,17,12],37:[28,1,9],40:[19,19,19],41:[60,16,25],
    42:[17,16,25],46:[63,16,24],48:[48,14,27],49:[19,4,21],51:[15,2,1],55:[7,7,1],
    57:[30,1,9],59:[22,5,6],60:[10,4,5],62:[12,4,6],64:[8,4,10],65:[31,9,16],66:[11,3,9],
    69:[55,23,15],70:[6,11,8],72:[11,18,10],73:[34,7,18],78:[10,11,25],80:[3,26,7],81:[19,25,9],
    82:[3,1,4],83:[42,13,18],84:[31,11,19],85:[1,17,18],86:[17,9,22],87:[2,25,30],
    91:[7,17,26],93:[0,18,29],100:[9,8,22],101:[11,15,25],105:[4,4,17],108:[15,5,7],
    109:[32,22,6],115:[25,8,11],116:[18,7,21],118:[90,24,22],119:[25,21,6],123:[22,4,7],
    128:[4,23,14],137:[35,5,15],138:[12,7,13],141:[14,11,13],143:[8,5,6],144:[65,17,27]
  };
  const initial=n=>starts[n]||[67,11,19];
  async function replay(step,item){
    const result=new DataView(new ArrayBuffer(32768));
    for(let v=0;v<32;v++)for(let i=0;i<256;i++)
      result.setUint32(4*(256*v+i),step((109*v+9)&1023,i,(7*v+10)&31,(13*v+18)&31),true);
    check(await sha(result.buffer)===item.sha256["native.bin"]);
  }
  function sample(fn,arrays,t,x,y){
    for(let i=0;i<256;i++){
      const v=fn(t,i,x,y);
      for(let j=0;j<4;j++)arrays[j][i]=v>>>(8*j);
    }
  }
  let source;
  async function catalog(){
    const response=await fetch("data/systems.json");
    check(response.ok);
    const data=await response.arrayBuffer();check(await sha(data)===pin);
    return JSON.parse(new TextDecoder().decode(data));
  }
  async function moduleFor(program){
    source??=catalog().catch(error=>{source=null;throw error});
    const item=(await source)[program.number];
    check(item?.id===program.number&&item.sha256["game.wasm"]===program.studyDigest&&item.guest===program.isa&&item.imports===0&&item.unsupported===0);
    const assemble=async record=>{
      const code=binary(record.wasm),rom=binary(record.rom);
      check(await sha(code)===record.sha256["game.wasm"]&&await sha(rom)===record.sha256["guest.rom"]);
      const mod=await WebAssembly.compile(code);
      check(!WebAssembly.Module.imports(mod).length);
      return {code,rom,step:new WebAssembly.Instance(mod).exports.step};
    };
    const first=await assemble(item);
    check(Boolean(item.second)===Boolean(program.secondCPU));
    if(!item.second)return {item,...first};
    check(item.second.sha256["game.wasm"]===program.secondDigest);
    const other=await assemble(item.second);
    function step(t,i,x,y){
      const a=first.step(t,i,x,y),b=other.step(t,i,x,y);
      check(a===b);return b;
    }
    return {item,...first,other,primary:first.step,step};
  }
  window.JANUS_STUDY_RENDER={sample,initial,moduleFor};
  const css=[
    "#study-task{border-block:1px solid var(--line);padding:12px 0;margin:10px 0}#study-task strong{display:block;margin-bottom:5px}#study-task[data-done=yes] strong{color:#046246}",
    "#study-task p{margin:0 0 8px}#study-task span{display:block;font-family:var(--mono);font-size:.92rem;font-weight:600}",
    "#study-task .study-tools{gap:6px}#study-task button{font-size:.9rem;min-height:40px}#study-check{width:100%}",
    "#study-bar,#study-extras,.study-tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}",
    "#study-bar{gap:0}#study-bar button{font-size:.93rem;padding:5px 12px;min-height:40px}",
    "#study-bar button:first-child{border-radius:5px 0 0 5px}#study-bar button+button{border-radius:0 5px 5px 0}",
    "#study-bar [aria-pressed=true],#study-play{background:var(--navy);color:white;border-color:var(--navy)}",
    "#study-play:hover,#study-bar [aria-pressed=true]:hover{color:var(--peach)}",
    "#study-heading{margin:12px 0 0;font-size:clamp(1.7rem,3.8vw,2.45rem)}#study-note{margin:7px 0 0;max-width:76ch}",
    "#study-body{margin:0 0 14px}#study-body p{margin:6px 0 10px;font-size:.94rem;color:var(--muted)}",
    "#study-screen{display:block;aspect-ratio:8/5;width:100%;touch-action:pan-y;cursor:crosshair}",
    "#study-meters{display:grid;grid-template-columns:repeat(4,1fr);margin:0;border-top:1px solid #34506a}",
    "#study-meters div{min-width:0;padding:9px clamp(5px,1.4vw,16px)}#study-meters div+div{border-left:1px solid #34506a}",
    "#study-meters dt{font-size:.86rem;color:#cbdaec}#study-meters dd{font:600 1.2rem/1.38 var(--mono);color:var(--peach);margin:2px 0 0}",
    "#study-body label{display:grid;grid-template-columns:1fr auto;align-items:baseline;font-weight:600;color:var(--navy);margin-top:10px}",
    "#study-body output{font:600 .92rem var(--mono);color:var(--copper);font-variant-numeric:tabular-nums}",
    "#study-body input{grid-column:1/-1;margin:0;width:100%;min-width:0;min-height:36px;accent-color:var(--copper);cursor:pointer;padding:0}",
    ".study-tools button{flex:auto;padding:6px 10px}.study-tools{margin-top:6px}#study-body details{margin:8px 0}",
    "#study-extras{margin:14px 0}#study-extras a{margin-right:12px}#study-extras span{flex-basis:100%}",
    "#study-scope{margin:12px 0 0;font-size:.94rem}#study-scope[open]{border-bottom:1px solid var(--line);padding-bottom:14px}",
    "#study-scope[open] summary{padding-bottom:4px}#study-scope button{min-height:44px;font-size:.92rem}",
    "#study-scope :focus-visible,#study-traces:has(:focus-visible){outline:3px solid #137680;outline-offset:2px}",
    "#study-storage,#study-held{margin:8px 0;color:var(--muted)}#study-changes,#study-probe{font:600 .88rem/1.55 var(--mono)}",
    "#study-traces{position:relative;display:grid;grid-template-columns:clamp(94px,20%,145px) minmax(0,1fr);background:var(--navy);border-radius:5px;overflow:hidden;margin-top:10px}",
    "#study-chart{display:block;grid-area:1/2;height:100%;min-height:0;width:100%}",
    "#study-tracks{display:grid;grid-template-rows:repeat(4,1fr);font:.85rem/1.2 var(--mono);border-right:1px solid #38526e}",
    "#study-tracks div{display:flex;flex-wrap:wrap;align-content:center;align-items:center;justify-content:space-between;gap:2px 7px;min-height:46px;padding:4px 8px;overflow-wrap:anywhere}",
    "#study-tracks div+div{border-top:1px solid #29425b}#study-tracks span{color:white;font:500 .875rem/1.15 system-ui}",
    "#study-cursor{cursor:crosshair;touch-action:pan-y;opacity:0;grid-area:1/2;width:100%;height:100%;min-width:0;padding:0;margin:0;position:relative}",
    "#study-cursor::-webkit-slider-thumb{width:3px}#study-cursor::-moz-range-thumb{width:3px}",
    "#study-word{padding:12px 16px;font:500 .94rem/1.5 var(--mono);border-left:3px solid var(--copper);background:var(--navy);color:white}",
    "#study-tech{margin-top:14px;min-width:0;overflow-wrap:anywhere}#study-tech pre{max-height:24rem;overflow:auto;white-space:pre-wrap}",
    ".in-study #title,.in-study #goal,.in-study #trace,.in-study #meters,.in-study #picture{display:none}",
    "body:not(.in-study) :is(#study-body,#study-heading,#study-note,#study-tech,#study-scope,#study-meters,#study-screen,#study-caption,#study-puzzle-name){display:none}",
    "#study-caption{font:500 .84rem/1.4 var(--mono);color:var(--muted)}#study-puzzle-name{margin:12px 0 0;border-top:1px solid var(--line);padding-top:14px;font-size:1.1rem}",
    "#study-screen[hidden]{display:none}#study-body :focus-visible,#study-screen:focus-visible{outline:3px solid #147984;outline-offset:2px}",
    "@media(max-width:1020px){#study-body{display:grid;grid-template-columns:1fr 1fr;gap:2px 15px}#study-body>:not(.study-axis){grid-column:1/-1}#study-body>.study-axis{min-width:0}}",
    "@media(max-width:500px){#study-meters dt{font-size:.76rem}#study-meters dd{font-size:1rem}#study-body label{font-size:.92rem}#study-bar{margin-top:4px}}"
  ].join("\n");
  function attach(frame,doc,p,signal,{item,step,code,rom,other,primary}){
    const $=id=>doc.getElementById(id),screen=$("screen"),stage=$("wasm-sdl-stage"),n=item.id;
    const clean=[],tags=[],urls=[],on=(el,key,cb,opts={})=>el.addEventListener(key,cb,{...opts,signal});
    const make=(tag,id,label)=>{
      const e=doc.createElement(tag);
      if(id)e.id=id;if(label)e.textContent=label;return e;
    };
    const root=(tag,id,label)=>{const e=make(tag,id,label);clean.push(e);return e};
    const btn=(id,label,fn)=>{const e=make("button",id,label);e.type="button";on(e,"click",fn);return e};
    const arr=Array.from({length:4},()=>new Uint8Array(256)),start=initial(n);
    const viewer=doc.defaultView,reduce=viewer.matchMedia("(prefers-reduced-motion: reduce)");
    let [t,x,y]=start,failed=false,active=false,running=!reduce.matches,visible=false,raf=0,next=0,index=0,sound;
    if([16,21,30,33,35,37,38,43,77,119,121,137,139,143].includes(n))running=false;
    const style=root("style","study-css",css);doc.head.append(style);
    const bar=root("div","study-bar"),study=btn("study-show","Live study",()=>mode(true)),puzzle=btn("study-puzzle","Puzzle",()=>mode(false));
    bar.append(study,puzzle);$("slot").after(bar);
    const title=root("h2","study-heading",item.system+" · "+item.topic),note=root("p","study-note",item.note);
    $("title").before(title,note);
    const canvas=root("canvas","study-screen");canvas.width=640;canvas.height=400;
    canvas.setAttribute("aria-label",item.topic+". Use the controls below to adjust the guest inputs.");
    $("picture").before(canvas);
    const meters=root("dl","study-meters");
    const values=item.labels.map(name=>{
      const part=make("div"),value=make("dd");
      part.append(make("dt",null,name),value);meters.append(part);return value;
    });
    screen.append(meters);
    const headerButton=$("all"),origText=headerButton.textContent;
    headerButton.textContent="Verify puzzles";
    const caption=root("span","study-caption");$("trace").before(caption);
    const body=root("div","study-body"),info=root("div","study-tech");
    $("message").before(body,root("h3","study-puzzle-name","Puzzle · "+p.title));
    const tools=make("div");tools.className="study-tools";
    const play=btn("study-play","Play",()=>{running=!running;clock()});
    tools.append(play,btn("study-step","Step",()=>{running=false;t=(t+1)&1023;clock();paint()}),
      btn("study-reset","Reset",()=>{[t,x,y]=start;index=0;revealed=false;sync();paint()}));
    body.append(tools);
    function dial(label,key,max,fn,value){
      const e=make("label"),range=make("input","study-"+key),v=make("output");
      e.htmlFor=range.id;e.append(doc.createTextNode(label),v,range);
      if(key==="x"||key==="y")e.className="study-axis";
      range.type="range";range.min=0;range.max=max;range.step=1;
      range.setAttribute("aria-label",label);v.setAttribute("aria-hidden","true");
      on(range,"input",()=>{fn(+range.value);update();paint()});
      body.append(e);
      function update(){range.value=value();v.textContent=value()}
      return update;
    }
    const syncX=dial(item.x,"x",31,v=>x=v,()=>x);
    const syncY=dial(item.y,"y",31,v=>y=v,()=>y);
    const syncT=dial("Frame","frame",1023,v=>{t=v;running=false;clock()},()=>t);
    const syncI=dial("Probe sample","sample",255,v=>index=v,()=>index);
    const sync=()=>{syncX();syncY();syncT();syncI()};
    // Each track is one byte of the guest return value, plotted at all 256
    // sample positions. A pin holds a copy of those results, never a screen grab.
    const scope=root("details","study-scope"),rows=make("div","study-tracks");
    const storage=make("p","study-storage"),probe=make("strong","study-probe");
    const heldNote=make("p","study-held"),comparison=make("div"),delta=make("span","study-changes");
    const big=["ppc_be","mips_be","s390x"].includes(item.guest);
    const hex=v=>v.toString(16).padStart(2,"0").toUpperCase();
    const numbers=[],colors=["#74e6ec","#ffbe75","#c5b1ff","#b6e89e"];
    scope.open=viewer.matchMedia("(min-width:1021px)").matches;
    scope.append(make("summary",null,"Trace "+p.chip+" output · 256 samples"),probe);
    const trace=make("div","study-traces"),chart=make("canvas","study-chart");
    chart.width=768;chart.height=256;chart.setAttribute("aria-hidden","true");
    const ctx=chart.getContext("2d",{alpha:false});
    const cursor=make("input","study-cursor");cursor.type="range";cursor.min=0;cursor.max=255;
    cursor.setAttribute("aria-label","Inspect sample on byte traces");
    for(let j=0;j<4;j++){
      const label=make("div"),value=make("b");
      label.append(make("span",null,item.labels[j]),value);label.style.color=colors[j];rows.append(label);
      numbers.push(value);
    }
    trace.append(rows,chart,cursor);
    on(cursor,"input",()=>{index=+cursor.value;syncI();paint()});
    let held=null;
    const pauseForStudy=()=>{running=false;clock()};
    const pinFrame=btn("study-pin","Pin frame",()=>{
      pauseForStudy();
      held={t,x,y,data:arr.map(bytes=>bytes.slice())};
      heldNote.textContent="Pinned at frame "+t+" · "+item.x+" "+x+" · "+item.y+" "+y+". Change an input or step forward. Dashed lines show the pinned values.";
      updateScope();
    });
    const clearPin=btn("study-unpin","Unpin",()=>{
      held=null;updateScope();pinFrame.focus({preventScroll:true});
    });
    const differs=i=>held.data.some((c,k)=>c[i]!==arr[k][i]);
    const jump=btn("study-find","Next change",()=>{
      pauseForStudy();
      for(let k=1;k<=256;k++){
        const i=(index+k)&255;
        if(differs(i)){index=i;syncI();paint();break}
      }
    });
    comparison.className="study-tools";comparison.append(pinFrame,jump,clearPin);
    scope.append(trace,storage,comparison,heldNote,delta);
    caption.parentElement.after(scope);
    function drawTrace(bytes,j,dim){
      ctx.strokeStyle=dim?"#e5edf6":colors[j];ctx.lineWidth=dim?2:2.6;
      ctx.setLineDash(dim?[8,7]:[]);ctx.beginPath();
      for(let i=0;i<256;i++)ctx.lineTo(i*3+1.5,j*64+55-46*bytes[i]/255);
      ctx.stroke();
    }
    function updateScope(){
      if(!scope.open||!active)return;
      cursor.value=index;
      const current=arr.map(c=>c[index]),bytes=current.map(hex),msb=bytes.slice().reverse();
      const label="Sample "+index+" · 0x"+msb.join("");
      const before=held?held.data.map(c=>hex(c[index])).reverse().join(""):"";
      probe.textContent=label+(held?" · pinned 0x"+before:"");
      cursor.setAttribute("aria-valuetext",probe.textContent);
      storage.textContent=p.chip+" · "+(big?"big":"little")+"-endian. A 32-bit store would place "+(big?msb:bytes).join(" ")+" at successive byte addresses.";
      ctx.fillStyle="#0b1726";ctx.fillRect(0,0,768,256);
      ctx.fillStyle="#29425b";
      for(let k=1;k<16;k++)ctx.fillRect(k*48,0,1,256);
      for(let j=0;j<4;j++){
        ctx.fillRect(0,j*64,768,1);
        if(held)drawTrace(held.data[j],j,true);
        drawTrace(arr[j],j,false);
        numbers[j].textContent="0x"+bytes[j];
      }
      ctx.fillStyle="#fff";ctx.fillRect(index*3,0,3,256);
      for(let j=0;j<4;j++){
        ctx.fillStyle=colors[j];ctx.beginPath();ctx.arc(index*3+1.5,j*64+55-46*current[j]/255,6,0,Math.PI*2);ctx.fill();
      }
      let changed=0;
      if(held)for(let i=0;i<256;i++)if(differs(i))changed++;
      delta.textContent=held?changed+" of 256 samples differ from the pinned frame.":"";
      heldNote.hidden=delta.hidden=clearPin.hidden=jump.hidden=!held;
      jump.disabled=!changed;
      pinFrame.textContent=held?"Pin current frame":"Pin frame";
    }
    on(scope,"toggle",updateScope);
    const [description,,measure]=window.JANUS_GOALS[n];
    const [goal,solveX,solveY]=window.JANUS_SOLUTIONS[n];
    const task=make("div","study-task"),score=make("span","study-score"),summary=make("strong"),action=make("div");
    action.className="study-tools";summary.setAttribute("role","status");
    let challenge=false,revealed=false;
    const attempt=btn("study-attempt","Try challenge",()=>{
      if(challenge)finish();
      else{
        challenge=true;revealed=false;running=false;t=start[0];x=start[1];y=start[2];
        attempt.textContent="Exit challenge";solve.hidden=false;frameControl.disabled=true;nextControl.disabled=true;play.disabled=true;
        sync();clock();paint();
      }
    });
    const frameControl=$("study-frame"),nextControl=$("study-step");
    const solve=btn("study-solve","Show solution",()=>{revealed=true;x=solveX;y=solveY;sync();paint()});
    solve.hidden=true;
    function finish(){
      challenge=false;attempt.textContent="Try challenge";solve.hidden=true;
      frameControl.disabled=false;nextControl.disabled=false;play.disabled=false;
      paint();
    }
    function updateTask(){
      const current=measure(...arr),win=challenge&&current===goal;
      const headline=challenge?(win?(revealed?"Solution shown":"Target reached"):"Adjust the two inputs"):"Frame "+start[0]+" challenge";
      if(summary.textContent!==headline)summary.textContent=headline;
      score.textContent=challenge?"Now "+current+"   /   Target "+goal:"Target "+goal;
      task.dataset.done=win?"yes":"no";
    }
    action.append(attempt,solve);task.append(summary,make("p",null,description),score,action);
    body.append(task);
    if([83,84,86,87].includes(n)){
      const listen=btn("study-listen","Hear one burst",async()=>{
        if(sound)return;
        let audio;
        try{
          sound=audio=new AudioContext();
          listen.disabled=true;listen.textContent="Playing…";
          const wave=arr[3].slice(),len=Math.round(audio.sampleRate*.68);
          const buffer=audio.createBuffer(1,len,audio.sampleRate),samples=buffer.getChannelData(0);
          for(let j=0;j<len;j++){
            const u=j*16384/audio.sampleRate;
            const amp=n===87?(wave[Math.floor(j*128/len)]/255)*Math.sin(2*Math.PI*330*j/audio.sampleRate):
              (wave[Math.floor(u)&255]-128)/128;
            samples[j]=amp*.12*Math.min(1,j/512,(len-1-j)/512);
          }
          const src=audio.createBufferSource();src.buffer=buffer;src.connect(audio.destination);
          src.onended=()=>{if(sound===audio){audio.close();sound=null;listen.disabled=false;listen.textContent="Hear one burst"}};
          await audio.resume();
          if(!signal.aborted&&sound===audio){src.start();listen.dataset.sampled=p.id}
        }catch{
          if(sound===audio){sound=null;audio?.close()}
          listen.textContent="Audio unavailable";listen.disabled=true;
        }
      });
      body.append(listen);
    }
    const sub=make("p",null,other?
      p.chip+" and "+p.secondCPU+" compute the same frame independently. The browser checks all 256 outputs before drawing.":
      p.chip+" guest · "+item.instructions+" lifted instructions. The guest computes 256 samples per frame. The browser draws them.");
    body.append(sub);
    const compare=btn("study-check","Compare with native Clang",async()=>{
      compare.disabled=true;
      try{await replay(step,item);status.textContent="Matched all 8,192 words in the recorded native output.";status.dataset.checked=p.id}
      catch{status.textContent="Native comparison failed.";delete status.dataset.checked}
      finally{compare.disabled=false}
    });
    const status=make("p","study-status");status.setAttribute("role","status");body.append(compare,status);
    const download=(data,ext)=>{
      const a=make("a",null,ext==="rom"?"Guest ROM":"Recompiled Wasm");
      a.download=p.id+"-study."+ext;
      a.href=URL.createObjectURL(new Blob([data],{type:ext==="wasm"?"application/wasm":"application/octet-stream"}));
      urls.push(a.href);return a;
    };
    const kit=make("a",null,"Offline guide and rebuild kit");kit.href="../collection/JANUS-Studies.zip";kit.download="JANUS-Studies.zip";
    const extras=make("div","study-extras");
    const frameFile=btn("study-save","Save frame data",()=>{
      const word=(i)=>arr.reduce((v,bytes,k)=>(v|(bytes[i]<<(8*k)))>>>0,0);
      const snapshot={version:1,id:p.id,guest:item.guest,module:item.sha256["game.wasm"],
        frame:t,x,y,probe:index,labels:item.labels,words:Array.from({length:256},(_,i)=>word(i))};
      if(other)snapshot.comparison={guest:item.second.cpu,module:item.second.sha256["game.wasm"]};
      const url=URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,1)],{type:"application/json"}));
      const link=make("a");link.href=url;link.download=p.id+"-frame-"+t+".json";link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
    });
    extras.append(frameFile,download(rom,"rom"),download(code,"wasm"),kit);
    if(other){
      const romFile=download(other.rom,"rom"),wasmFile=download(other.code,"wasm");
      romFile.download=p.id+"-"+item.second.cpu+".rom";
      wasmFile.download=p.id+"-"+item.second.cpu+".wasm";
      romFile.textContent=p.secondCPU+" ROM";wasmFile.textContent=p.secondCPU+" Wasm";
      extras.append(romFile,wasmFile);
    }
    const allResult=make("span","study-batch");allResult.setAttribute("role","status");
    const batch=btn("study-all","Verify all 137 studies",async()=>{
      batch.disabled=true;
      try{
        let total=0;
        for(const other of window.JANUS_PROGRAMS){
          if(other.source==="Retained")continue;
          if(signal.aborted)return;
          const test=await moduleFor(other);await replay(test.step,test.item);total++;
          if(total%10===0){allResult.textContent=total+" checked";await new Promise(r=>setTimeout(r,0))}
        }
        check(total===137);allResult.textContent="All 137 studies matched 1,122,304 native words.";
      }catch{allResult.textContent="Verification stopped on a difference or unavailable file."}
      finally{batch.disabled=false}
    });
    extras.append(batch,allResult);
    const detail=make("details","study-proof");
    detail.append(make("summary",null,"Inspect the study source, instructions and digests"),
      make("p",null,"An original experiment in "+item.topic.toLowerCase()+". The historical system supplies the reference technique. JANUS translates a compact "+p.chip+" workload. The study makes no claim of full system compatibility."),
      extras,make("p",null,"Save frame data captures both input settings and all 256 guest words. Check that frame against native C with frame.py in the study kit."),
      make("h3",null,"Guest C"),make("pre",null,"typedef unsigned int u;\nu step(u a,u b,u c,u d) {\n  "+item.body.replaceAll("\n","\n  ")+"\n}"),
      make("h3",null,p.chip+" machine code"),make("pre",null,item.asm),
      make("h3",null,"Recompilation record"),make("pre",null,[item.lifter+" · "+item.instructions+" instructions · "+item.blocks+(item.blocks===1?" block":" blocks"),
        "Guest compiler flags  "+item.flags.join(" "), "Untranslated instructions  "+item.unsupported,"Wasm imports  "+item.imports,
        ...Object.entries(item.sha256).map(([key,value])=>key+" SHA-256  "+value)].join("\n")));
    if(other){
      const row=item.second,box=make("details","study-compare");
      box.append(make("summary",null,"Compare "+p.chip+" and "+p.secondCPU+" code"),
        make("p",null,"The same task has two implementations. One starts from C and the other from assembly. JANUS recompiles each guest image separately. A difference in any output stops the display."),
        make("h3",null,p.secondCPU+" assembly"),
        make("pre",null,row.asm),make("h3",null,p.chip+" instructions"),make("pre",null,item.asm),
        make("h3",null,p.secondCPU+" record"),make("pre",null,[row.instructions+" lifted instructions · "+row.blocks+" basic "+(row.blocks===1?"block":"blocks"),
        ...Object.entries(row.sha256).map(([key,value])=>key+" SHA-256  "+value)].join("\n")));
      info.append(make("pre","study-word"),box);
    }
    info.append(detail);
    $("verify").parentElement.before(info);
    const shells=[...stage.querySelectorAll("canvas[data-hh-screen]")];
    const spec=k=>!shells.length?null:stage.querySelector('[data-hh-spec="'+k+'"]');
    for(const [key,value] of [["model",item.system+" · "+item.topic],["lifted",item.instructions+" instructions · "+item.blocks+(item.blocks===1?" block":" blocks")]]){
      const element=spec(key);if(element)tags.push([element,element.textContent,value]);
    }
    if(spec("hint"))tags.push([spec("hint"),spec("hint").textContent,"Puzzle controls · "+spec("hint").textContent]);
    for(const c of shells)tags.push([c,c.getAttribute("aria-label"),item.topic+" · "+c.dataset.hhScreen,"aria-label"]);
    if(other&&spec("isa"))tags.push([spec("isa"),spec("isa").textContent,p.chip+" + "+p.secondCPU]);
    const live=spec("live");
    const previous=$("verify").textContent;
    const slot=$("slot"),oldSlot=slot.textContent;
    const details=[...doc.querySelectorAll("main > details")].filter(box=>box.querySelector("#proof,#source"));
    const titles=details.map(box=>box.querySelector("summary").textContent);
    function transfer(){
      canvas.hidden=!stage.hidden;
      if(stage.hidden)return;
      for(const c of shells){
        const side=c.dataset.hhScreen,ctx=c.getContext("2d");ctx.imageSmoothingEnabled=true;
        ctx.drawImage(canvas,0,side==="bottom"?200:0,640,side==="top"||side==="bottom"?200:400,0,0,c.width,c.height);
      }
      if(live)live.textContent="Frame "+t;
    }
    function paint(){
      if(!active||signal.aborted)return;
      try{sample(step,arr,t,x,y)}
      catch{
        if(failed)return;
        failed=true;running=false;mode(false);study.disabled=true;
        const warning=root("p","study-error","Study stopped. Guest execution or the output comparison failed.");
        warning.setAttribute("role","alert");bar.after(warning);return;
      }
      window.JANUS_PAINT(canvas,n,arr,t,x,y,item.labels);
      transfer();syncT();updateTask();updateScope();
      for(let k=0;k<4;k++)values[k].textContent=arr[k][index];
      caption.textContent="Sample "+index+" / 255"+(other?" · "+p.chip+" and "+p.secondCPU+" match":"");
      if(other){
        const input="Frame "+t+" · sample "+index+" · x "+x+" · y "+y;
        const word=fn=>"0x"+(fn(t,index,x,y)>>>0).toString(16).padStart(8,"0");
        $("study-word").textContent=[input,p.chip.padEnd(12)+" "+word(primary),p.secondCPU.padEnd(12)+" "+word(other.step),"256 of 256 words agree across the two CPUs"].join("\n");
      }
    }
    function tick(now){
      raf=0;
      if(!active||!running||failed||!visible||doc.hidden||signal.aborted)return;
      if(now>=next){
        t=(t+1)&1023;paint();
        next=now+([16,21,30,33,35,37,38,43,74,77,93,94,95,102,105,111,114,115,119,121,135,137,139,143].includes(n)?192:48);
      }
      raf=viewer.requestAnimationFrame(tick);
    }
    function clock(){
      if(raf)viewer.cancelAnimationFrame(raf);
      raf=0;play.textContent=running?"Pause":"Play";
      if(!signal.aborted&&active&&running&&visible&&!doc.hidden)raf=viewer.requestAnimationFrame(tick);
    }
    function mode(show){
      if(show&&failed)return;
      if(show&&$("watch").textContent==="Stop")$("watch").click();
      // A synchronous undo can enqueue a puzzle redraw just before switching.
      // Only mutations made after this mode change can request a return to play.
      observe.takeRecords();
      active=show;doc.body.classList.toggle("in-study",show);
      study.setAttribute("aria-pressed",show);puzzle.setAttribute("aria-pressed",!show);
      // The handheld viewer reuses its spec strip across games. A cached load
      // may have mounted the next card before this session gets its abort.
      if(!signal.aborted&&screen.dataset.ready===String(n)){
        for(const [tag,old,val,attr] of tags){
          if(attr)tag.setAttribute(attr,show?val:old);else tag.textContent=show?val:old;
        }
      }
      if(screen.dataset.ready===String(n)){
        slot.textContent=show?p.id+" / "+p.chip+(other?" + "+p.secondCPU:" guest"):oldSlot;
        details.forEach((el,i)=>el.querySelector("summary").textContent=show?["How the puzzle runs","Puzzle C source"][i]:titles[i]);
      }else if(signal.aborted)details.forEach((el,i)=>el.querySelector("summary").textContent=titles[i]);
      $("verify").textContent=show?"Check companion puzzle":previous;
      if(show)paint();else{
        if(!stage.hidden&&screen.dataset.ready===String(n))viewer.editionShell.draw($("picture"),Number(screen.dataset.state));
        if(sound){
          sound.close();sound=null;
          const listen=$("study-listen");listen.disabled=false;listen.textContent="Hear one burst";
        }
      }
      clock();
    }
    function move(){
      if(active)mode(false);
    }
    const observe=new MutationObserver(records=>{
      if(!active||signal.aborted||screen.dataset.ready!==String(n))return;
      if(records.some(r=>r.oldValue!==screen.dataset.state))move();
      else transfer();
    });
    observe.observe(screen,{attributes:true,attributeFilter:["data-state"],attributeOldValue:true});
    for(const id of ["keys","watch","undo","reset","move-guide"])if($(id))on($(id),"click",move,{capture:true});
    on(stage,"pointerdown",e=>{if(e.target.closest("[data-hh-ctrl]"))move()},{capture:true});
    on(stage,"keydown",e=>{if(["ArrowLeft","ArrowRight","ArrowUp","ArrowDown"," ","Enter"].includes(e.key))move()},{capture:true});
    on($("switch"),"click",()=>{if(active)transfer()});
    on(canvas,"pointerdown",e=>{
      const r=canvas.getBoundingClientRect();
      index=Math.max(0,Math.min(255,Math.floor((e.clientX-r.left)*256/r.width)));syncI();paint();
    });
    const visibility=new IntersectionObserver(items=>{visible=items.at(-1).isIntersecting;clock()});
    visibility.observe(screen);
    on(doc,"visibilitychange",clock);
    on(reduce,"change",()=>{if(reduce.matches){running=false;clock()}});
    signal.addEventListener("abort",()=>{
      visibility.disconnect();observe.disconnect();
      mode(false);headerButton.textContent=origText;for(const el of clean)el.remove();
      urls.forEach(url=>URL.revokeObjectURL(url));
    },{once:true});
    sync();mode(true);body.dataset.ready=p.id;
  }
  window.JANUS_STUDY=(frame,doc,p,signal)=>{
    const screen=doc.getElementById("screen");
    let moved=false;
    const record=e=>{if(e.target.closest?.("#keys,#watch,#move-guide,[data-hh-ctrl]"))moved=true};
    doc.addEventListener("click",record,{signal,capture:true});
    const ready=new MutationObserver(go);
    function go(){
      if(screen.dataset.ready!==String(p.number))return;
      ready.disconnect();
      const trace=screen.dataset.state;
      moduleFor(p).then(r=>{
        if(signal.aborted||p.number!==Number(screen.dataset.ready))return;
        attach(frame,doc,p,signal,r);
        if(moved||trace!==screen.dataset.state)doc.getElementById("study-puzzle").click();
      }).catch(()=>{
        if(signal.aborted)return;
        const message=doc.createElement("p");message.id="study-error";message.setAttribute("role","alert");
        message.textContent="Couldn’t verify the study. The companion puzzle is still available.";
        doc.getElementById("title").before(message);
        signal.addEventListener("abort",()=>message.remove(),{once:true});
      });
    }
    ready.observe(screen,{attributes:true,attributeFilter:["data-ready"]});
    signal.addEventListener("abort",()=>ready.disconnect(),{once:true});
    go();
  };
})();
