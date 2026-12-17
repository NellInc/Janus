// Single-cartridge ZIPs only. Never extract to disk or trust a member path.
// Stream decompression into a bounded destination, including on malformed input.
export async function unpackCartridge(file,signal,accept) {
  const bad=()=>{throw Error("Choose a ZIP containing one compatible cartridge, or open the cartridge directly.")};
  const limit=32*1024*1024;
  if(file.size<100 || file.size>limit+1024*1024)bad();
  const bytes=new Uint8Array(await file.arrayBuffer()), view=new DataView(bytes.buffer);
  const u16=i=>view.getUint16(i,true),u32=i=>view.getUint32(i,true);
  let end=bytes.length-22;
  const first=Math.max(0,end-65535);
  while(end>=first && (u32(end)!==0x06054b50 || end+22+u16(end+20)!==bytes.length))end--;
  if(end<first||u32(end+4)||u16(end+8)!==1||u16(end+10)!==1)bad();
  const c=u32(end+16);
  if(c+46>end || c+u32(end+12)!==end || u32(c)!==0x02014b50 || u16(c+8)&1)bad();
  const method=u16(c+10),size=u32(c+24),length=u32(c+20),offset=u32(c+42);
  const n=u16(c+28);
  if(c+46+n+u16(c+30)+u16(c+32)!==end || size<192 || size>limit ||
     offset+30>c || u32(offset)!==0x04034b50 || u16(offset+8)!==method ||
     u16(offset+6)!==u16(c+8) || u16(offset+26)!==n)bad();
  const start=offset+30+n+u16(offset+28);
  const name=bytes.subarray(c+46,c+46+n);
  if(start+length>c || !name.every((v,i)=>bytes[offset+30+i]===v) ||
     !(accept||/\.gba$/i).test(new TextDecoder().decode(name)))bad();
  let stream=file.slice(start,start+length).stream();
  if(method===8)stream=stream.pipeThrough(new DecompressionStream("deflate-raw"));
  else if(method!==0)bad();
  const reader=stream.getReader(),rom=new Uint8Array(size);
  let pos=0;
  try {
    while(true){
      signal.throwIfAborted();
      const {done,value}=await reader.read();
      if(done)break;
      if(pos+value.length>size)bad();
      rom.set(value,pos);pos+=value.length;
    }
  }finally{await reader.cancel();}
  if(pos!==size)bad();
  const table=new Uint32Array(256);
  for(let i=0;i<256;i++){
    let c=i;
    for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0);
    table[i]=c;
  }
  let crc=0xffffffff;
  for(const byte of rom)crc=(crc>>>8)^table[(crc^byte)&255];
  if((~crc>>>0)!==u32(c+16))throw Error("Cartridge ZIP checksum failed.");
  return accept ? {bytes:rom.buffer,name:new TextDecoder().decode(name)} : rom.buffer;
}
