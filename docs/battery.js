// Raw battery images, never ROMs. A cable group is one atomic checkpoint:
// loading a mixture of frames would give the peers different starting states.
let pending=Promise.resolve();
function access(key, change) {
  return new Promise((resolve,reject)=>{
    let blocked=false;
    const request=indexedDB.open("janus-batteries",1);
    request.onupgradeneeded=()=>request.result.createObjectStore("saves");
    request.onerror=()=>reject(request.error);
    request.onblocked=()=>{blocked=true;reject(Error("Storage busy"));};
    request.onsuccess=()=>{
      const db=request.result;
      if(blocked){db.close();return;}
      try {
        const tx=db.transaction("saves",change?"readwrite":"readonly");
        const store=tx.objectStore("saves");
        const get=store.get(key);
        let result,problem;
        get.onsuccess=()=>{
          try {
            result=change ? change(get.result) : get.result;
            if(change)store.put(result,key);
          } catch(e){problem=e;tx.abort();}
        };
        tx.oncomplete=()=>resolve(result);
        tx.onabort=()=>reject(problem||tx.error);
      }catch(e){reject(e);}
      finally{db.close();}
    };
  });
}

export async function battery({hash,linked,imports,resume,signal,report,recovery,accepted}){
  const key=(linked?"link:":"solo:")+hash;
  const warn="Autosave unavailable. Download your .sav before leaving.";
  let record,disabled=false;
  await pending;
  try{
    if(!hash)throw Error();
    record=await access(key);
  }catch{disabled=true;report(warn);}
  signal.throwIfAborted();
  const manual=imports.some(Boolean);
  if(linked&&resume&&manual)throw Error("Clear the selected files before resuming a link.");
  if(linked&&resume&&!record)throw Error("No saved link for this cartridge in this browser.");
  const restore=!manual && (!linked||resume) && !!record;
  const saves=restore?record.images:imports;
  if(manual&&record&&!confirm("Replace this cartridge’s local "+(linked?"link":"solo")+" save with the selected files? The previous save will be kept for recovery."))throw Error("Import cancelled. Local save unchanged.");
  signal.throwIfAborted();
  recovery(!!record?.previous);
  let version=record?.version||0;
  let checkpoint=true;
  return {saves, started(images){
      accepted?.();
      if(manual && images)this.commit(images);
      else if(restore)report("Local save loaded");
    },
    saving(){if(!disabled)report("Saving…");},
    commit(images){
      if(disabled)return;
      report("Saving…");
      pending=pending.then(async()=>{
        if(disabled)return;
        try {
          const next=await access(key,old=>{
            if((old?.version||0)!==version)throw Error("conflict");
            return {images,version:version+1,
              previous:checkpoint && old?old.images:old?.previous};
          });
          checkpoint=false;
          version=next.version;recovery(!!next.previous);
          report("Saved locally");
        }catch(e){
          disabled=true;
          report(e?.message==="conflict"?"Another tab saved first. Download your .sav.":warn);
        }
      });
    }
  };
}

export function downloadSave(bytes,name){
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([bytes]));
  a.download=name+".sav";
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}

export async function previousSave(hash,linked,player){
  await pending;
  const stored=await access((linked?"link:":"solo:")+hash);
  const save=stored?.previous?.[player];
  if(!save)throw Error("No previous save for this player.");
  downloadSave(save,"janus-previous-player-"+(player+1));
}
