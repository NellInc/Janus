#include "snes.h"
static uint8_t heap[2304u*1024u] __attribute__((aligned(16)));
static unsigned top;
void *bat_alloc(unsigned n) {
    if (n > sizeof(heap)-top) __builtin_trap();
    void *p=heap+top;
    top+=(n+15u)&~15u;
    return p;
}
static Snes *machine;
extern unsigned lorom_steps;
__attribute__((export_name("janus_wasm_init"))) int boot(void) {
    if (machine) return 0;
    machine=snes_init();
    return snes_loadRom(machine,rom,sizeof rom);
}
__attribute__((export_name("raw"))) unsigned raw(void) {
    return (unsigned)machine->ppu->pixelBuffer;
}
__attribute__((export_name("pc"))) unsigned pc(void) {
    return machine->cpu->pc | machine->cpu->k<<16;
}
__attribute__((export_name("janus_wasm_step_frame"))) int step(unsigned mask) {
    unsigned pad=(mask&1?64:0)|(mask&2?128:0)|(mask&4?1:0)|(mask&8?2:0)|(mask&16?8:0);
    for(int i=0;i<12;i++) snes_setButtonState(machine,1,i,(pad>>i)&1);
    lorom_steps=0;
    snes_runFrame(machine);
    g_frame_num++;
    snes_setSamples(machine,g_audio_pcm,735);
    Ppu *ppu=machine->ppu;
    fb_clear(22,20,32);
    hw_vgrad(0,0,320,15,74,62,134,42,34,84);
    fb_hline(0,320,15,168,152,232);
    hw_text_sh(8,3,"SUPER NINTENDO: BAT CAVE (65C816 ROM)",246,244,255,1);
    fb_text(274,3,"MIT ROM",156,248,178,1);
    hw_brushed_panel(4,18,214,158,36,32,52,148,132,212);
    for(int y=0;y<150;y++) for(int x=0;x<206;x++){
        int row=y*224/150+(ppu->evenFrame?0:239);
        uint8_t *p=ppu->pixelBuffer+row*2048+(x*256/206)*8+5;
        fb_px(8+x,22+y,p[2],p[1],p[0]);
    }
    hw_brushed_panel(222,18,94,158,26,24,40,148,132,212);
    fb_text(227,23,"SNES 5A22",222,206,255,1);
    fb_text(227,33,"WDC 65C816",132,246,184,1);
    fb_text(227,44,"INSNS / FRAME",132,246,184,1);
    fb_num(227,54,lorom_steps,132,246,184,1);
    fb_hline(226,312,64,84,72,132);
    fb_text(227,69,"PC:",184,178,222,1);fb_num(257,69,machine->cpu->pc,255,226,96,1);
    fb_text(227,80,"MODE:",184,178,222,1);fb_num(266,80,ppu->mode,124,244,255,1);
    fb_text(227,91,"OAM X:",184,178,222,1);fb_num(266,91,ppu->oam[0]&255,238,242,255,1);
    fb_text(227,102,"OAM Y:",184,178,222,1);fb_num(266,102,ppu->oam[0]>>8,238,242,255,1);
    fb_text(227,113,"PAD:",184,178,222,1);fb_num(266,113,pad,132,246,184,1);
    fb_hline(226,312,123,84,72,132);
    fb_text(227,128,"BAT CAVE 1.02",255,226,112,1);
    fb_text(227,138,"MIT + LAKESNES",132,246,184,1);
    fb_text(227,150,"UP:FLAP DN:DIVE",188,198,232,1);
    fb_text(227,161,"SPACE:RESTART",188,198,232,1);
    g_gpu_packets=machine->frames;
    fb_hash_frame();
    return 1;
}
