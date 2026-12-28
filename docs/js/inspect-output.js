// SPDX-License-Identifier: Apache-2.0
// Read the output of the selected-build viewer only after its checks finish.
window.JANUS_INSPECT = (doc,id,signal) => {
  "use strict";
  const $=key=>doc.getElementById(key);
  const add=(parent,tag,text="")=>{
    const el=doc.createElement(tag);el.textContent=text;parent.append(el);return el;
  };
  const panel=add($("display"),"div");
  panel.id="inspect-output";
  panel.hidden=true;
  const style=add(panel,"style");
  style.textContent=[
    "#inspect-output{margin-top:14px;border-top:1px solid #38526e;padding-top:12px}",
    "#inspect-output output{display:block;color:#e2effd;margin:8px 0;font-variant-numeric:tabular-nums}",
    "#inspect-output label{display:block}#inspect-output input{display:block;width:100%;accent-color:#ffb380;border:none;background:transparent;padding:0}",
    "#inspect-output .bytes{display:grid;grid-template-columns:repeat(10,minmax(0,1fr));gap:2px}",
    "#inspect-output .bits{display:grid;grid-template-columns:repeat(8,minmax(0,1fr));gap:3px}",
    "#inspect-output code{background:#1e3652;color:#e4efff;text-align:center;padding:5px 0;font-size:.9rem}",
    "#inspect-output code.lit{background:#ffba8a;color:#071524;font-weight:700}",
    "#inspect-output button{min-height:44px;margin:10px 0 0;color:#101f31}",
    "#inspect-output button:focus-visible{outline-color:#ffba8a}",
    "#display:has(#inspect-output:not([hidden]) .bytes) #trace{display:none}",
    "#inspect-output details{margin-top:.5rem;border-color:#38526e;color:#e2effd}",
    "#inspect-output summary{color:inherit;min-height:44px;padding:.65rem 0}",
    "#inspect-output #trace{font-size:.85rem;color:#e2effd}",
    "#display:has(#inspect-output .sample) #screen{margin:0}",
    "#sample-cursor{position:relative;height:4px;background:#234263;margin-bottom:13px}",
    "#sample-cursor span{display:block;height:100%;width:3.125%;background:#ffba8a}"
  ].join("\n");
  const output=add(panel,"output");
  let render;
  if(id===90) {
    const marker=doc.createElement("div");
    marker.id="sample-cursor";marker.setAttribute("aria-hidden","true");
    const tick=add(marker,"span");
    $("screen").after(marker);
    const label=add(panel,"label","Inspect a stereo sample");
    label.className="sample";
    const cursor=add(label,"input");
    cursor.type="range";cursor.min=1;cursor.max=32;cursor.value=16;
    cursor.id="sample-index";
    const list=add(panel,"details"), trace=$("trace");
    add(list,"summary","All 32 sample values");
    list.append(trace);
    signal.addEventListener("abort",()=>{
      marker.remove();
      panel.before(trace);
    },{once:true});
    render=()=>{
      const values=$("trace").textContent.split("\n")[1]?.trim().split(/\s+/);
      if(values?.length!==32)return;
      const i=Number(cursor.value)-1;
      tick.style.marginLeft=(i*100/32)+"%";
      output.textContent="Sample "+(i+1)+" · "+(i/22.05).toFixed(3)+" ms · L = R = "+values[i];
      cursor.setAttribute("aria-valuetext",output.textContent);
    };
    cursor.addEventListener("input",render,{signal});
  } else if(id===127) {
    const bits=add(panel,"div");bits.className="bits";bits.setAttribute("aria-hidden","true");
    const pin=add(panel,"button","Use current result as baseline");
    let baseline;
    render=()=>{
      const hex=$("trace").textContent.match(/0x([0-9a-f]{8})$/i)?.[1];
      if(!hex)return;
      baseline??=hex;
      const toBits=value=>parseInt(value,16).toString(2).padStart(32,"0");
      const a=toBits(hex),b=toBits(baseline);
      bits.replaceChildren();let changed=0;
      [...a].forEach((bit,i)=>{
        const cell=add(bits,"code",bit);
        if(bit!==b[i]){cell.className="lit";changed++;}
      });
      output.textContent=changed+" of 32 bits differ from 0x"+baseline+".";
      pin.disabled=baseline===hex;
    };
    pin.addEventListener("click",()=>{baseline=undefined;render();},{signal});
  } else {
    const bytes=add(panel,"div");bytes.className="bytes";
    render=()=>{
      const values=$("trace").textContent.split("\n").flatMap(line=>line.trim().split(/\s+/).slice(1));
      const range=$("summary").textContent.match(/bytes (\d+) to (\d+)/);
      if(values.length!==60||!range)return;
      const [,start,end]=range.map(Number);
      bytes.replaceChildren();
      values.forEach((hex,i)=>{
        const cell=add(bytes,"code",hex);cell.title="Byte "+i;
        if(i>=start&&i<=end)cell.className="lit";
      });
      output.textContent=($("summary").textContent.split(" · ")[0])+" · "+(end-start+1)+" of 60 bytes selected";
    };
  }
  const update=()=>{
    const ready=/^(Recorded output matched|New input)/.test($("state").textContent);
    panel.hidden=!ready;
    if(ready)render();
  };
  const observe=new MutationObserver(update);
  observe.observe($("state"),{childList:true});
  signal.addEventListener("abort",()=>{observe.disconnect();panel.remove();},{once:true});
  update();
};
