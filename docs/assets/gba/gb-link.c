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

// One console per remote player. The clock owner stops at the first edge.
// Its peer can be speculatively ahead, but must replay to that guest time
// before sampling SB. Only committed display frames leave the worker.
static unsigned waiting, period, incoming;
static uint32_t deadline, origin, edgeTime;
static struct mTimingEvent fence;
static uint32_t now(void) {return (uint32_t)mTimingCurrentTime(&gb[0]->timing);}
static void fenceHit(struct mTiming *t, void *ctx, uint32_t late) {gb[0]->earlyExit=true;}
static void cableEdge(struct mTiming *t, void *ctx, uint32_t late) {
    struct GBSIO *s=ctx;
    if (!s->remainingBits || !(s->p->memory.io[GB_REG_SC]&128)) return;
    if (s->remainingBits==8) {
        // The native mGBA event handles SC start, restart and cancellation.
        waiting=1;gb[0]->earlyExit=true;
        edgeTime=now()-late;
        period=s->period*(2-s->p->doubleSpeed);
        return;
    }
    shift(s,(incoming>>(s->remainingBits-1))&1);
    if (s->remainingBits) mTimingSchedule(t,&s->event,period>late?period-late:1);
    else transfers++;
}
API(cableAttach) int cableAttach(void) {
    if(count!=1)return 0;
    gb[0]->sio.event.callback=cableEdge;
    fence.name="cable boundary";
    fence.callback=fenceHit;
    fence.priority=0xf0;
    origin=deadline=now();
    return 1;
}
API(cableWindow) void cableWindow(void) {origin=deadline;}
API(cableBegin) void cableBegin(int keys) {
    cores[0]->setKeys(cores[0],keys&255);
    deadline+=140448;
}
// Packet zero is idle. Otherwise 18 bits of time in two-cycle units
// followed by a two-bit clock selector. Max window: three display frames.
API(cableRun) int cableRun(unsigned stop) {
    uint32_t target=stop ? origin+2*((stop>>2)-1):deadline;
    if ((int32_t)(target-deadline)>0)target=deadline;
    struct mTiming *t=&gb[0]->timing;
    if ((int32_t)(target-now())>0) {
        mTimingSchedule(t,&fence,target-now());
        int n=0;
        while (!waiting && (int32_t)(target-now())>0) {
            if (++n>300000)return -1;
            cores[0]->runLoop(cores[0]);
        }
        mTimingDeschedule(t,&fence);
    }
    if(waiting) {
        uint32_t offset=edgeTime-origin;
        if (offset>421344)return -2;
        return ((offset/2+1)<<2)|(period==16?0:period==32?1:period==512?2:3);
    }
    return stop && (int32_t)(deadline-(origin+2*((stop>>2)-1)))>=0 ? 1 : 0;
}
API(cableByte) unsigned cableByte(void) {
    unsigned sc=gb[0]->memory.io[GB_REG_SC];
    if (!(sc&128))return 0;
    return ((sc&1)?512:256)|gb[0]->memory.io[GB_REG_SB];
}
API(cableExchange) int cableExchange(unsigned clock,unsigned other) {
    struct GBSIO *s=&gb[0]->sio;
    int master=waiting!=0;
    waiting=0;origin+=2*((clock>>2)-1);
    if(!master && (gb[0]->memory.io[GB_REG_SC]&0x81)!=0x80)return 0;
    if(!master && (other>>8)!=2)return -1;
    if(master && (other>>8)!=1)other=255;
    static const unsigned rates[]={16,32,512,1024};
    period=rates[clock&3];
    incoming=other&255;
    mTimingDeschedule(&gb[0]->timing,&s->event);
    s->remainingBits=8;
    shift(s,incoming>>7);
    mTimingSchedule(&gb[0]->timing,&s->event,period);
    return 0;
}
API(cableAudio) unsigned cableAudio(void) {
    unsigned n=mAudioBufferRead(cores[0]->getAudioBuffer(cores[0]),samples,8192)/4;
    for(unsigned i=0;i<n;i++) {
        samples[2*i]=samples[8*i];
        samples[2*i+1]=samples[8*i+1];
    }
    return n;
}
