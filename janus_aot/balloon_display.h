// Render the Mode 4 name table and first eight objects on each line.
static unsigned dot(unsigned tile,unsigned row,unsigned col) {
    unsigned p=tile*32+row*4,k=7-col;
    return ((video[p]>>k)&1)|(((video[p+1]>>k)&1)<<1)|
           (((video[p+2]>>k)&1)<<2)|(((video[p+3]>>k)&1)<<3);
}
static void flight_screen(void) {
    unsigned table=(regs[2]&14)<<10,sat=(regs[5]&126)<<7,height=(regs[1]&2)?16:8;
    for(unsigned dy=0;dy<148;dy++){
        unsigned y=dy*192/148, count=0;
        uint8_t sprites[256]={0};
        for(unsigned s=0;s<64 && video[sat+s]!=208;s++){
            unsigned ry=(y-video[sat+s]-1)&255;
            if(ry>=height)continue;
            if(++count>8)break;
            int x=video[sat+128+2*s]-((regs[0]&8)?8:0);
            unsigned tile=video[sat+129+2*s]+((regs[6]&4)<<6);
            if(height==16)tile=(tile&510)+(ry>>3);
            for(int i=0;i<8;i++)if((unsigned)(x+i)<256&&!sprites[x+i])
                sprites[x+i]=dot(tile,ry&7,i);
        }
        for(unsigned dx=0;dx<204;dx++){
            unsigned x=dx*256/204,sx=(x-((regs[0]&64)&&y<16?0:scroll[y]))&255;
            unsigned sy=(y+((regs[0]&128)&&x>=192?0:regs[9]))%224;
            unsigned p=table+(sy>>3)*64+(sx>>3)*2,f=video[p+1];
            unsigned ink=dot(video[p]+256*(f&1),(sy&7)^((f&4)?7:0),(sx&7)^((f&2)?7:0));
            unsigned index=ink+((f&8)?16:0);
            if(sprites[x]&&(!(f&16)||!ink))index=16+sprites[x];
            if(!(regs[1]&64)||((regs[0]&32)&&x<8))index=16+(regs[7]&15);
            unsigned c=colors[index];
            fb_px(10+dx,22+dy,(c&3)*85,((c>>2)&3)*85,((c>>4)&3)*85);
        }
    }
}
__attribute__((export_name("janus_wasm_init"))) int janus_wasm_init(void) {
    // Each cartridge boot uses a fresh instance.
    if(cpu.bus)return 0;
    for(unsigned i=0;i<180;i++)if(!tick(0)||traps())return 0;
    g_frame_num=180;
    g_audio_frames=735;
    return 1;
}
__attribute__((export_name("janus_wasm_step_frame"))) int janus_wasm_step_frame(unsigned keys) {
    if(!tick(((keys&20)?16:0)|((keys&8)?32:0))||traps()){g_faults++;return 0;}
    g_frame_num++;
    g_gpu_packets=writes;
    for(unsigned i=0;i<735;i++)g_audio_pcm[i*2]=g_audio_pcm[i*2+1]=pcm[i];
    int jy=(mem[410]+256*mem[411])/32,fuel=mem[244]+256*mem[245];
    fb_clear(14, 14, 18);
    hw_vgrad(0, 0, 320, 14, 34, 34, 42, 16, 16, 22);
    fb_hline(0, 320, 14, 218, 42, 48);
    hw_text_sh(8, 3, "SEGA MASTER SYSTEM / GAME GEAR", 242, 244, 250, 1);
    fb_text(264, 3, "PSG", 255, 108, 98, 1);

    {
        hw_brushed_panel(6, 18, 212, 156, 20, 20, 26, 210, 46, 52);
        flight_screen();
    }
    hw_brushed_panel(222, 18, 92, 156, 18, 16, 24, 198, 46, 54);
    fb_text(227, 23, "SEGA SMS/GG", 255, 112, 104, 1);
    fb_text(227, 33, "ZILOG Z80 3.5M", 255, 220, 102, 1);
    fb_text(227, 44, "10943 INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "1650 BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 128, 38, 44);
    fb_text(227, 69, "ALT Y:", 164, 178, 204, 1); fb_num(266, 69, jy, 255, 224, 102, 1);
    fb_text(227, 80, "FUEL: ", 164, 178, 204, 1); fb_num(266, 80, fuel, 132, 246, 168, 1);
    fb_text(227, 91, "PSG W:", 164, 178, 204, 1); fb_num(266, 91, (int32_t)(sounds % 100000u), 118, 238, 255, 1);
    fb_text(227, 102, "VDP W:", 164, 178, 204, 1); fb_num(262, 102, (int32_t)(writes % 100000u), 255, 182, 86, 1);
    fb_hline(226, 310, 113, 128, 38, 44);
    fb_text(227, 118, "UPSTREAM:", 164, 178, 204, 1);
    fb_text(227, 128, "RCD BALLOON", 255, 214, 98, 1);
    fb_text(227, 138, "MIT EMU76489", 132, 242, 176, 1);
    fb_text(227, 150, "DOWN: HOOK", 174, 194, 222, 1);
    fb_text(227, 160, "SPACE: BURN", 174, 194, 222, 1);

    fb_hash_frame();
    return 1;
}
