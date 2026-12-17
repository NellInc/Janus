// GB/GBC browser compatibility player, linked against unmodified mGBA.
// One disposable, deterministic pair per worker. No filesystem or wall clock.
#include <mgba/core/core.h>
#include <mgba/gb/core.h>
#include <mgba/internal/gb/gb.h>
#include <mgba/internal/gb/io.h>
#include <mgba-util/audio-buffer.h>
#include <mgba-util/vfs.h>
#define API(n) __attribute__((export_name(#n)))
static struct mCore *cores[2];
static struct GB *gb[2];
static mColor pixels[2][160*144];
static int16_t samples[8192*2];
static int count;
static unsigned transfers;
API(unsigned_transfers) unsigned transfersDone(void) { return transfers; }
API(reserve) void *reserve(size_t n) { return !count && n>=0x150 && n<=0x800000 ? malloc(n) : NULL; }
API(screen) void *screen(int i) { return i>=0 && i<count ? pixels[i] : NULL; }
API(sound) void *sound(void) { return samples; }
API(sram) void *sram(int i) { return i>=0 && i<count ? gb[i]->memory.sram : NULL; }
API(saveSize) unsigned saveSize(int i) { return sram(i) ? gb[i]->sramSize : 0; }
API(color) int color(void) { return gb[0]->model >= GB_MODEL_CGB; }

// The internally clocked console owns the edge. Shift both registers before
// either CPU sees a serial interrupt. An unplugged line reads high.
static void shift(struct GBSIO *s, unsigned bit) {
    struct GB *g=s->p;
    g->memory.io[GB_REG_SB]=(g->memory.io[GB_REG_SB]<<1)|bit;
    if (!--s->remainingBits) {
        g->memory.io[GB_REG_SC]&=0x7f;
        g->memory.io[GB_REG_IF]|=1<<GB_IRQ_SIO;
        GBUpdateIRQs(g);
    }
}
static void edge(struct mTiming *t, void *ctx, uint32_t late) {
    struct GBSIO *s=ctx;
    struct GB *p=gb[s->p==gb[0]];
    if (!s->remainingBits || (s->p->memory.io[GB_REG_SC]&0x81)!=0x81) return;
    unsigned bit=1;
    if ((p->memory.io[GB_REG_SC]&0x81)==0x80) {
        bit=p->memory.io[GB_REG_SB]>>7;
        if (!p->sio.remainingBits) p->sio.remainingBits=8;
        shift(&p->sio,s->p->memory.io[GB_REG_SB]>>7);
        if (!p->sio.remainingBits) transfers++;
    } else if (!(p->memory.io[GB_REG_SC]&0x80)) p->sio.remainingBits=0;
    shift(s,bit);
    if (s->remainingBits) {
        unsigned cycles=s->period*(2-s->p->doubleSpeed);
        mTimingSchedule(t,&s->event,late<cycles ? cycles-late : 1);
    }
}
API(boot) int boot(void *rom, size_t len, int n) {
    if (count || !rom || (n!=1 && n!=2)) return -1;
    count=n;
    for (int i=0;i<n;i++) {
        struct mCore *c=cores[i]=GBCoreCreate();
        if (!c || !c->init(c)) return -2;
        gb[i]=c->board;
        mCoreInitConfig(c,NULL);
        c->rtc.override=RTC_FAKE_EPOCH;
        c->rtc.value=946684800000LL;
        c->setVideoBuffer(c,pixels[i],160);
        c->setAudioBufferSize(c,8192);
        struct VFile *cart=VFileFromConstMemory(rom,len);
        if (!cart || !c->isROM(cart) || !c->loadROM(c,cart)) return -3;
        gb[i]->model=((uint8_t*)rom)[0x143]&0x80 ? GB_MODEL_CGB : GB_MODEL_DMG;
        gb[i]->video.sgbBorders=false;
        c->reset(c);
        if (n==2) gb[i]->sio.event.callback=edge;
    }
    return n;
}
API(frame) int frame(int view,int a,int b) {
    if (view<0 || view>=count) return -1;
    for (int i=0;i<count;i++) cores[i]->setKeys(cores[i],(i?b:a)&255);
    // One display period, including while the LCD is disabled. Run whichever
    // CPU is behind, on mGBA's common double-frequency time base.
    static uint32_t end;
    end+=140448;
    for (int k=0;;k++) {
        if (k>300000) return -2;
        int32_t aLeft=end-(uint32_t)mTimingCurrentTime(&gb[0]->timing);
        int32_t bLeft=count==2 ? end-(uint32_t)mTimingCurrentTime(&gb[1]->timing) : 0;
        int i=bLeft>aLeft;
        if (aLeft<=0 && bLeft<=0) break;
        cores[i]->runLoop(cores[i]);
    }
    if(count==2) mAudioBufferClear(cores[1-view]->getAudioBuffer(cores[1-view]));
    unsigned frames=mAudioBufferRead(cores[view]->getAudioBuffer(cores[view]),samples,8192)/4;
    for(unsigned i=0;i<frames;i++) {
        samples[2*i]=samples[8*i];
        samples[2*i+1]=samples[8*i+1];
    }
    return frames;
}
