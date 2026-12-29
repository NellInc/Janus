// SPDX-License-Identifier: Apache-2.0
// Hosted controls for the signed-off offline viewers. Never change the viewer
// files, their input fixtures or their independently checked instances.
(() => {
  "use strict";
  const choices={
    50:["Westmere Junction","Choose a lever and switch the train between the two tracks.",["Local","Express","Stop"]],
    54:["DSKY arithmetic","Change the two registers and check the sum on the third line.",["Clock","Registers","Lamps"]],
    88:["Projected rings","Change the camera variation or pause on a single frame."],
    89:["Noise2 surfaces","Try the same material with two seeds and watch the surface change."],
    142:["Bat Cave","Hold Flap to climb and release to fall. With the screen focused, use the arrow keys to steer and Space to restart."]
  };
  const skin = [
    "#bench:has(.playing-view) #state::before{content:'Reference · '}#live-screen{min-height:0}",
    "#live-output{margin:0} #live-output canvas{margin:0 auto;max-width:100%;height:auto}",
    "#display.playing-view>:not(#live-output){display:none}",
    "#live-output[hidden],#play-tools [hidden]{display:none}",
    "#live-output figcaption{color:#ffba8a;display:flex;flex-wrap:wrap;gap:4px 16px;justify-content:space-between;margin-top:10px;font:600 .91rem/1.5 system-ui;font-variant-numeric:tabular-nums}",
    "#live-output .wave{width:100%;background:#132941;height:50px;margin:10px auto 0;image-rendering:auto}",
    "#play-tools{margin-bottom:20px}#play-tools button{min-height:44px}",
    ".play-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:0 0 10px}",
    "#play-start{background:#ad401b;color:white;border-color:#ad401b;min-width:94px}",
    "#play-start:hover{background:#843216}",
    ".play-row .pad{flex:1;min-width:64px;user-select:none;-webkit-user-select:none;touch-action:none;background:#102236;color:white;border:1px solid #314a64}",
    ".play-row .pad[data-on=true]{background:#ffc192;color:#101c2b}",
    "#play-status,#audio-result{font-size:.92rem;margin:8px 0} #play-tools p:empty{display:none}",
    "#play-tools details{margin-top:12px} #play-tools details summary{padding:8px 0}",
    "#stereo-offline{margin:14px 0 8px;padding-top:6px;border-top:1px solid #bdccdb}#stereo-offline a{display:inline-flex;align-items:center;min-height:44px;color:#933411;margin-right:18px;text-underline-offset:.22em;font-weight:600}",
    "#play-tools details code{display:block;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5}",
    "#stereo-offline kbd{display:block;font:500 .92rem/1.5 ui-monospace,monospace;user-select:all;overflow-wrap:anywhere}#live-output:focus-visible{outline-color:#ffba8a}",
    "#move-guide{margin:.65rem 0;line-height:1.5}#move-guide summary{min-height:44px;padding:.6rem 0}",
    "#move-guide p{color:#193853}#move-guide[open]{padding-bottom:.5rem}",
    "@media(max-width:520px){body>main:has(#bench){padding:12px 0}#display{padding:8px}#play-tools{margin-bottom:14px}.play-row{gap:6px}.play-row button{padding:8px 10px}.play-row .pad{flex:1 1 38%}#live-output figcaption{font-size:.84rem}}"
  ].join("\n");

  function mount(frame,doc,id,signal) {
    const byId = key=>doc.getElementById(key);
    const on=(node,type,fn)=>node.addEventListener(type,fn,{signal});
    const add=(parent,tag,text="",name="")=>{
      const node=doc.createElement(tag);node.textContent=text;
      if(name)node.id=name;
      parent.append(node);return node;
    };
    const row=parent=>{const r=add(parent,"div");r.className="play-row";return r;};
    const button=(target,label,fn,name)=>{
      const b=add(target,"button",label,name);
      b.type="button";on(b,"click",fn);return b;
    };
    const display=byId("display"),tools=doc.createElement("div");
    tools.id="play-tools";
    byId("controlTitle").before(tools);
    const flight=id===142, rail=id===50, dsky=id===54;
    const [title,guide,options]=choices[id];
    byId("heading").textContent=title;
    byId("question").textContent=guide;
    byId("controlTitle").textContent="Recorded checks";
    const figure=add(display,"figure","","live-output");
    figure.tabIndex=0;
    figure.setAttribute("aria-label",title+" live display. "+guide);
    const canvas=add(figure,"canvas","","live-screen"), ctx=canvas.getContext("2d");
    const caption=add(figure,"figcaption");
    const counter=add(caption,"span","Preparing display…");
    const readout=add(caption,"span");
    let wave;
    const peaks=new Float32Array(1200);
    if(flight){
      wave=add(figure,"canvas","","live-wave");wave.width=640;wave.height=90;wave.className="wave";
      wave.setAttribute("aria-label","Stereo peak levels for the last second of guest output");
    }
    const transport=row(tools);
    const play=button(transport,"Play",()=>running?pause():start(),"play-start");
    const step=button(transport,"Step",()=>{pause();step.dataset.request="1";send();},"play-step");
    const restart=button(transport,"Restart",()=>reset(true),"play-reset");
    const inputs=row(tools);
    const status=add(tools,"p","","play-status");
    status.setAttribute("role","status");
    const held=new Map(),pads=new Map();
    let worker, clock, gain, nextSample=0, running=false, inFlight=false, checking=false;
    let request=0, nextTick=0, warm=0, option=dsky?1:0, seed=41, queued=0, resetNext=false;
    let audioButton,verifyAudio,proof,details,disposed=false;
    const hz=flight||dsky?60:rail?24:20;
    const show=on=>{
      figure.hidden=!on;
      display.classList.toggle("playing-view",on);
    };
    show(false);
    function silence(){
      if(gain){gain.disconnect();gain=null;}
      nextSample=0;
    }
    function pause(){
      running=false;cancelAnimationFrame(request);silence();
      held.clear();highlight();
      play.textContent=figure.hidden?"Play":"Resume";
      step.disabled=checking||!worker;
    }
    function start(){
      if (!worker||running||checking||disposed) return;
      running=true;nextTick=performance.now();
      step.disabled=true;play.textContent="Pause";
      tick(nextTick);
    }
    function reset(andPlay){
      step.dataset.request="1";
      pause();queued=0;resetNext=true;warm=0;peaks.fill(0);
      if(andPlay)start();else send();
    }
    function tick(now){
      if(!running)return;
      if(!inFlight && now>=nextTick-0.6){
        // Catch up small browser scheduling gaps without skipping guest steps.
        const frames=Math.min(3,1+Math.floor(Math.max(0,now-nextTick)*hz/1000));
        nextTick=Math.max(now,nextTick+frames*1000/hz);
        send(frames);
      }
      request=requestAnimationFrame(tick);
    }
    function highlight(){
      for(const [mask,b] of pads)b.dataset.on=String([...held.values()].includes(mask));
    }
    function send(steps=1){
      if(!worker || inFlight || checking || disposed)return;
      inFlight=true;
      const control=[...held.values()].reduce((a,b)=>a|b,queued);
      queued=0;
      worker.postMessage({control,steps,option,texture:seed,reset:resetNext});
      resetNext=false;
    }
    function reference(){
      pause();warm=0;queued=0;show(false);play.textContent="Play";
    }
    function updatePCM(samples){
      const count=samples.length/2;
      // Ten peak bins per 735-sample block, covering the last 60 frames.
      const bins=count/735*10;
      peaks.copyWithin(0,bins*2);
      peaks.fill(0,peaks.length-bins*2);
      for(let i=0;i<count;i++){
        const dst=peaks.length-2*bins+2*Math.floor(i*10/735);
        for(let c=0;c<2;c++)peaks[dst+c]=Math.max(peaks[dst+c],Math.abs(samples[2*i+c]));
      }
      const g=wave.getContext("2d");
      g.clearRect(0,0,wave.width,wave.height);
      g.font="bold 18px system-ui";
      for(let c=0;c<2;c++){
        const y=c?67:22;
        g.fillStyle=c?"#ffba8a":"#92e8f2";
        g.fillText(c?"R":"L",10,y+6);
        for(let i=0;i<600;i++){
          const h=Math.min(20,Math.sqrt(peaks[i*2+c]/18));
          g.fillRect(32+i,y-h,1,Math.max(1,2*h));
        }
      }
      if(!running || !clock || clock.state!=="running" || audioButton.getAttribute("aria-pressed")!=="true")return;
      if(!gain){gain=clock.createGain();gain.gain.value=.8;gain.connect(clock.destination);}
      const buffer=clock.createBuffer(2,count,44100);
      for(let c=0;c<2;c++){
        const data=buffer.getChannelData(c);
        for(let i=0;i<count;i++)data[i]=samples[2*i+c]/32768;
      }
      const source=clock.createBufferSource();source.buffer=buffer;source.connect(gain);
      if(nextSample<clock.currentTime)nextSample=clock.currentTime+.04;
      source.start(nextSample);nextSample+=count/44100;
    }
    function fail(){
      if(disposed)return;
      reference();worker?.terminate();worker=null;checking=false;
      for(const b of tools.querySelectorAll("button,select"))b.disabled=true;
      status.textContent="Live output unavailable. Use the recorded checks below.";
      if(proof)proof.textContent="Stereo check incomplete.";
    }
    function render({data}){
      if (disposed)return;
      if(data.error){fail();return;}
      if(data.progress){proof.textContent="Checking stereo block "+data.progress+" of 382…";return;}
      if(data.digests){
        checking=false;
        for(const b of tools.querySelectorAll("button,select"))b.disabled=false;
        proof.textContent="Both stereo traces matched. 382 blocks checked.";
        details.textContent="Idle\n"+data.digests[0]+"\nUp\n"+data.digests[1];
        return;
      }
      inFlight=false;
      if(figure.hidden && !running && !warm && !resetNext && !queued && !step.dataset.request){
        if(!checking){
          play.disabled=step.disabled=restart.disabled=false;
          if(verifyAudio)verifyAudio.disabled=false;
          status.textContent="";
        }
        return;
      }
      delete step.dataset.request;
      if(!checking)show(true);
      if(canvas.width!==data.w||canvas.height!==data.h){canvas.width=data.w;canvas.height=data.h;}
      ctx.putImageData(new ImageData(data.pixels,data.w,data.h),0,0);
      canvas.dataset.tick=data.frame;
      canvas.dataset.input=data.control;
      counter.textContent="Frame "+data.frame;
      readout.textContent=data.label||"44,100 Hz · stereo";
      if(data.pcm)updatePCM(data.pcm);
      if(warm>data.frame && !running && !checking && !resetNext) {
        send(Math.min(4,warm-data.frame));return;
      }
      warm=0;
      if(!checking){
        play.disabled=false;step.disabled=running;restart.disabled=false;
        if(verifyAudio)verifyAudio.disabled=false;
        if(status.textContent.startsWith("Loading"))status.textContent="";
      }
      if(resetNext || queued)send(rail?2:1);
    }

    if(options){
      const select=add(inputs,"select");
      select.setAttribute("aria-label",rail?"Train service":"Panel display");
      options.forEach((name,i)=>select.add(new Option(name,i)));
      select.value=String(option);
      on(select,"change",()=>{option=Number(select.value);step.dataset.request="1";send();});
      const actions=rail?[["Previous lever",1],["Next lever",2],["Switch",16]]:[["X −30",1],["X +30",2],["Y −30",8],["Y +30",4]];
      for(const [label,value] of actions)button(inputs,label,()=>{
        if(dsky){option=1;select.value="1";}
        queued=value;
        step.dataset.request="1";
        send(rail?2:1);
      });
    }
    if(id===88||id===89){
      on(byId("options"),"change",e=>{
        if(e.target.id==="variant"){option=Number(e.target.value);reset(false);}
      });
      if(id===89)button(inputs,"Change seed",()=>{seed=seed===41?73:41;reset(false);});
    }
    if(flight){
      const keys={ArrowUp:4,ArrowDown:8,ArrowLeft:1,ArrowRight:2};
      for (const [label,mask] of [["Flap",4],["Dive",8],["Left",1],["Right",2]]){
        const b=button(inputs,label,e=>{
          if(e.detail===0){queued=mask;start();send();}
        });
        b.className="pad";pads.set(mask,b);
        on(b,"pointerdown",e=>{
          if(e.button!==0||!worker||checking)return;
          b.setPointerCapture(e.pointerId);held.set(e.pointerId,mask);queued|=mask;
          start();highlight();
        });
        for(const event of ["pointerup","pointercancel","lostpointercapture"])on(b,event,e=>{
          held.delete(e.pointerId);highlight();
        });
      }
      on(doc,"keydown",e=>{
        if(e.altKey||e.metaKey||e.ctrlKey||checking||e.target.closest("select,input,textarea,summary,a"))return;
        if(!figure.contains(e.target) && !tools.contains(e.target))return;
        if(e.code==="Space" && !e.target.closest("button")){
          e.preventDefault();if(!e.repeat)reset(true);return;
        }
        if(!keys[e.key])return;
        e.preventDefault();
        if(!e.repeat){held.set(e.key,keys[e.key]);queued|=keys[e.key];start();highlight();}
      });
      on(doc,"keyup",e=>{held.delete(e.key);highlight();});
      on(figure,"pointerdown",()=>figure.focus({preventScroll:true}));
      audioButton=button(transport,"Sound off",async()=>{
        if(audioButton.getAttribute("aria-pressed")==="true"){
          audioButton.textContent="Sound off";audioButton.setAttribute("aria-pressed","false");silence();return;
        }
        try{
          clock??=new AudioContext();
          await clock.resume();
          if(disposed)return;
          audioButton.setAttribute("aria-pressed","true");audioButton.textContent="Sound on";
          if(!running)start();
        }catch{status.textContent="Audio unavailable. The visual and stereo checks still work.";}
      },"play-sound");
      audioButton.setAttribute("aria-pressed","false");
      const verify=add(tools,"details");add(verify,"summary","Verify the sound effects");
      add(verify,"p","Compare 191 frames at rest and 191 holding Up with the independently recorded stereo hashes. The check runs silently.");
      verifyAudio=button(verify,"Check stereo",()=>{
        pause();checking=true;warm=0;
        for(const b of tools.querySelectorAll("button,select"))b.disabled=true;
        proof.textContent="Starting checks…";details.textContent="";
        worker.postMessage({check:true});
      },"check-stereo");
      verifyAudio.disabled=true;
      proof=add(verify,"p","","audio-result");proof.setAttribute("role","status");
      details=add(verify,"code");
      const offline=add(verify,"div","","stereo-offline");
      const link=add(offline,"a","Download the stereo check (ZIP)");
      link.href=new URL("verify-stereo.zip",document.baseURI).href;
      link.download="verify-stereo.zip";
      add(offline,"p","Unzip the two files together. In that folder, run the command below with Node.js. No packages are needed.");
      add(offline,"kbd","node verify-stereo.cjs");
      const footer=doc.querySelector("footer");
      const copy=footer.firstChild;
      if(copy?.nodeType===3) {
        const original=copy.data;
        copy.data=original.replace("No network access or audio output.","Flight sound is optional. Recorded checks are silent.");
        signal.addEventListener("abort",()=>{copy.data=original;},{once:true});
      }
    }
    if(rail||dsky){
      const codes=rail ? {ArrowLeft:1,ArrowRight:2,ArrowUp:4,ArrowDown:8," ":16} :
        {ArrowLeft:1,ArrowRight:2,ArrowUp:4,ArrowDown:8};
      on(figure,"pointerdown",()=>figure.focus({preventScroll:true}));
      on(doc,"keydown",e=>{
        if(e.altKey||e.metaKey||e.ctrlKey||!codes[e.key]||e.target.closest("select,input,summary,a"))return;
        if(!figure.contains(e.target)&&!tools.contains(e.target))return;
        if(e.key===" "&&e.target.closest("button"))return;
        e.preventDefault();
        if(e.repeat)return;
        queued=codes[e.key];step.dataset.request="1";send(rail?2:1);
      });
    }
    on(byId("steps"),"click",reference);
    const describeEffects=()=>{if(flight)byId("scope").textContent+=" The wingbeats and impacts are original JANUS effects.";};
    on(byId("options"),"click",e=>{
      if(e.target.id!=="reset")return;
      reference();option=dsky?1:0;seed=41;
      if(options)inputs.querySelector("select").value=String(option);
      byId("heading").textContent=title;byId("question").textContent=guide;
      byId("controlTitle").textContent="Recorded checks";
      describeEffects();
    });
    on(byId("all"),"click",pause);
    describeEffects();
    on(window,"pagehide",pause);
    on(doc.defaultView,"blur",pause);
    on(window,"blur",()=>{if(!doc.hasFocus())pause();});
    on(document,"visibilitychange",()=>{if(document.hidden)pause();});
    on(figure,"keydown",e=>{if(e.key==="Escape")pause();});
    const visible=new IntersectionObserver(entries=>{
      if(!entries[0].isIntersecting&&running)pause();
    });
    visible.observe(display);
    signal.addEventListener("abort",()=>{
      disposed=true;pause();visible.disconnect();worker?.terminate();
      if(clock)clock.close().catch(()=>{});
      tools.remove();figure.remove();display.classList.remove("playing-view");
    },{once:true});
    step.disabled=play.disabled=restart.disabled=true;
    status.textContent="Loading verified module…";
    // Keep the embedded viewer responsible for its own module and notice pins.
    doc.defaultView.load(id).then(mod=>{
      if(signal.aborted)return;
      worker=new Worker("js/play-worker.js");
      worker.onmessage=render;worker.onerror=fail;
      warm=flight?61:1;inFlight=true;
      worker.postMessage({module:mod,id,steps:flight?4:1,option,texture:seed});
    }).catch(fail);
  }

  window.JANUS_TOOLS = (frame,programs,cards) => {
    const doc=frame.contentDocument;
    const style=doc.createElement("style");style.textContent=skin;doc.head.append(style);
    let session;
    const select=()=>{
      session?.abort();
      session=new AbortController();
      const id=Number(doc.location.hash.slice(1)), p=programs[id];
      if(!p)return;
      if(cards){
        window.JANUS_HINTS(doc,p,cards.find(c=>c.id===id),session.signal);
        window.JANUS_STUDY?.(frame,doc,p,session.signal);
        window.JANUS_ARCADE?.(frame,doc,p,session.signal);
        window.JANUS_GAME?.(frame,doc,p,session.signal);
      }
      else if([90,127,140].includes(id))window.JANUS_INSPECT(doc,id,session.signal);
      else if(choices[id]){
        const {signal}=session;
        const setup=()=>{
          if(!doc.getElementById("reset"))return;
          ready.disconnect();
          if(!signal.aborted)mount(frame,doc,id,signal);
        };
        const ready=new MutationObserver(setup);
        ready.observe(doc.getElementById("options"),{childList:true});
        signal.addEventListener("abort",()=>ready.disconnect(),{once:true});
        setup();
      }
    };
    doc.defaultView.addEventListener("hashchange",select);
    doc.defaultView.addEventListener("pagehide",()=>session?.abort(),{once:true});
    select();
    return ()=>session?.abort();
  };
})();
