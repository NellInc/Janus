/* SMS Mode 4 subset for Balloon Master. Mapper slots read the original
   256 KiB image. No writes to game variables outside guest instructions. */
#include "emu76489.h"
extern void p77_heap_reset(void);
static SNG *chip;
static int16_t pcm[735];
static janus_bus_t bus;
static janus_z80_cpu_t cpu;
static uint8_t mem[8192], video[16384], colors[32], regs[16], map[3]={0,1,2};
static uint8_t scroll[192],psgdata[1024];
static uint32_t scan,npsg;
static uint32_t cmd,latched,addr,joy,writes,status,sounds,seen;
static uint32_t read8(janus_bus_t *b,uint32_t a,int width){
 a&=65535;
 if(a>=49152)return mem[a&8191];
 uint32_t bank=a<1024?0:map[a>>14];
 seen|=1u<<bank;
 return rom[(bank<<14)+(a&16383)];
}
static void write8(janus_bus_t *b,uint32_t a,uint32_t v,int width){
 if(a>=65533)map[a-65533]=v&15;
 if(a>=49152)mem[a&8191]=v;
}
static uint32_t in8(janus_bus_t *b,uint16_t port,int w){
 switch(port&255){
 case 0x7e:return scan>218?scan-6:scan;
 case 0xdc:return 255^joy;
 case 0xbf:latched=0;{uint32_t v=status;status=0;return v;}
 case 0xbe:latched=0;return video[(addr++)&16383];
 default:return 255;
 }
}
static void out8(janus_bus_t *b,uint16_t port,uint32_t v,int w){
 switch(port&255){
 case 0xbf:
 if(!latched){cmd=v;latched=1;}
 else{latched=0;cmd|=v<<8;addr=cmd&16383;if((cmd>>14)==2)regs[v&15]=cmd;}
 break;
 case 0xbe:latched=0;writes++;
 if((cmd>>14)==3)colors[addr&31]=v&63;else video[addr&16383]=v;
 addr++;break;
 case 0x7f:
   if(npsg<1024)psgdata[npsg++]=v;
   SNG_writeIO(chip,v);
   sounds++;break;
 }
}
#define EX(name,val) __attribute__((export_name(#name))) uint32_t name(void){return (uint32_t)(val);}
EX(samples,pcm) EX(blocks,cpu.block_count) EX(lines,scroll) EX(audio,psgdata) EX(size,npsg)
EX(pc,cpu.pc) EX(sp,cpu.sp) EX(ram,mem) EX(vram,video) EX(cram,colors) EX(reg,regs)
EX(count,writes) EX(psg,sounds) EX(traps,bus.trap_count) EX(mask,seen)
__attribute__((export_name("tick"))) uint32_t tick(uint32_t pad){
 if(pad>63 || cpu.halted)return 0;
 joy=pad;
 if(!cpu.bus){
 p77_heap_reset();
 chip=SNG_new(3579545u,44100u);
 if(!chip)return 0;
 SNG_reset(chip);
 bus.mmio_read=read8;bus.mmio_write=write8;bus.port_in=in8;bus.port_out=out8;
 janus_bus_map(&bus,0,65536,NULL,JANUS_MEM_MMIO);cpu.bus=&bus;
 }
 npsg=0;
 // Start in VBlank. A fixed translated-block budget per line approximates
 // the scan clock. The game programs the split points through register 10.
 uint32_t counter=regs[10],sample=0;
 for(uint32_t i=0;i<262;i++){
   scan=(i+192)%262;
   uint32_t irq=0;
   if(scan==192){status=128;irq=regs[1]&32;}
   if(scan>=192)counter=regs[10];
   else {
     scroll[scan]=regs[8];
     if(counter==0){counter=regs[10];irq=regs[0]&16;}
     else counter--;
   }
   if(cpu.iff1 && irq){
     cpu.iff1=cpu.iff2=0;z80_push16(&cpu,cpu.pc);cpu.pc=56;
   }
   sms_dispatch_pc(&cpu);
   if(cpu.halted)return 0;
   while(sample<(i+1)*735/262)pcm[sample++]=SNG_calc(chip);
 }
 return 1;
}
