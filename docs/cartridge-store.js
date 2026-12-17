// User opt-in only. Use a distinct key for each exact, supported release.
export async function cartridge(hash, action, bytes) {
  const db=await new Promise((resolve,reject)=>{
    const r=indexedDB.open("janus-cartridges",1);
    r.onupgradeneeded=()=>r.result.createObjectStore("rom");
    r.onerror=()=>reject(r.error);
    r.onsuccess=()=>resolve(r.result);
  });
  try {
    return await new Promise((resolve,reject)=>{
      const t=db.transaction("rom",action==="get"?"readonly":"readwrite");
      const store=t.objectStore("rom");
      const req=action==="put"?store.put(bytes,hash):action==="delete"?store.delete(hash):store.get(hash);
      t.oncomplete=()=>resolve(req.result);
      t.onabort=()=>reject(t.error);
    });
  }finally{db.close();}
}
