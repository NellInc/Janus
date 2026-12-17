/* Device services for BEANZ's pinned GameCube DOL. The PPC main loop owns
 * game state, text, geometry and sound selection. No host game simulation. */
static uint8_t gx_screen[640*480*4];
static uint8_t mem1[0x1800000];
static janus_bus_t bus;
static janus_ppc_be_cpu_t cpu;
static uint32_t held, pressed, presented, vertices;
static void fail_gc(void) {
    cpu.halted = 1;
    bus.fault_count++;
}

/* GX_VTXFMT0: XYZ float then four unsigned colour bytes. The guest sets
 * an orthographic 640 by 480 projection. Clip at the logical viewport. */
typedef struct {
    float x, y;
} point;
static struct {
    point p[4];
    uint32_t kind, left, n, bytes;
    uint8_t data[16];
} gx;
static float edge(point a, point b, float x, float y) {
    return (b.x - a.x) * (y - a.y) - (b.y - a.y) * (x - a.x);
}
static void triangle(point a, point b, point c) {
    float area = edge(a, b, c.x, c.y);
    if (!area)
        return;
    int x0 = a.x, x1 = x0, y0 = a.y, y1 = y0;
    if (b.x < x0)
        x0 = b.x;
    if (c.x < x0)
        x0 = c.x;
    if (b.x > x1)
        x1 = b.x;
    if (c.x > x1)
        x1 = c.x;
    if (b.y < y0)
        y0 = b.y;
    if (c.y < y0)
        y0 = c.y;
    if (b.y > y1)
        y1 = b.y;
    if (c.y > y1)
        y1 = c.y;
    if (x0 < 32)
        x0 = 32;
    if (y0 < 24)
        y0 = 24;
    if (x1 >= 608)
        x1 = 607;
    if (y1 >= 456)
        y1 = 455;
    for (int y = y0; y <= y1; y++)
        for (int x = x0; x <= x1; x++) {
            float u = edge(a, b, x + .5f, y + .5f), v = edge(b, c, x + .5f, y + .5f),
                  w = edge(c, a, x + .5f, y + .5f);
            if ((u >= 0 && v >= 0 && w >= 0) || (u <= 0 && v <= 0 && w <= 0))
                memcpy(gx_screen + 4 * (y * 640 + x), gx.data + 12, 4);
        }
}
static uint32_t beword(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | p[2] << 8 | p[3];
}
static void fifo(janus_bus_t *b, uint32_t addr, uint32_t val, int width) {
    /* The BE bus splits a float store into four consecutive byte lanes. */
    if ((addr & ~3u) != 0xcc008000 || !gx.left || width < 1 || width > 4) {
        fail_gc();
        return;
    }
    g_gpu_packets++;
    while (width) {
        gx.data[gx.bytes++] = (uint8_t)(val >> (8 * --width));
        if (gx.bytes != 16)
            continue;
        gx.bytes = 0;
        vertices++;
        gx.left--;
        point p = {janus_ppc_u32_to_f32(beword(gx.data)), janus_ppc_u32_to_f32(beword(gx.data + 4))};
        if (!(p.x > -4096 && p.x < 4096 && p.y > -4096 && p.y < 4096)) {
            fail_gc();
            return;
        }
        /* video_gc_init sets a 5% TV overscan margin and matching scissor. */
        p.x = 32 + .9f * p.x;
        p.y = 24 + .9f * p.y;
        gx.p[gx.n++] = p;
        if (gx.n == 3) {
            triangle(gx.p[0], gx.p[1], p);
            if (gx.kind == 0xa0) {
                gx.p[1] = p;
                gx.n = 2;
            }
            if (gx.kind == 0x90)
                gx.n = 0;
        } else if (gx.n == 4) {
            triangle(gx.p[0], gx.p[2], p);
            gx.n = 0;
        }
    }
}

/* ASND's mono signed 16-bit voices, reading big-endian samples directly
 * from the guest's embedded clips. Phase is in units of 1/44100 sample. */
static struct {
    uint32_t base, len, pos, phase, rate, vol;
} voices[16];
static void mix(void) {
    for (int i = 0; i < 735; i++) {
        int sum = 0;
        for (int j = 0; j < 16; j++) {
            if (voices[j].pos >= voices[j].len)
                continue;
            int16_t s = janus_be_r16(&bus, voices[j].base + voices[j].pos);
            sum += s * (int)voices[j].vol / 255;
            voices[j].phase += voices[j].rate;
            if (voices[j].phase >= 44100) {
                voices[j].phase -= 44100;
                voices[j].pos += 2;
            }
        }
        g_audio_pcm[2 * i] = g_audio_pcm[2 * i + 1] = sum > 32767 ? 32767 : sum < -32768 ? -32768 : sum;
    }
}
/* Only the integer formats used by this binary's snprintf calls. */
static void format_ints(uint32_t *r) {
    uint32_t dst = r[3], cap = r[4], fmt = r[5], arg = 6, n = 0;
    while (n + 1 < cap) {
        uint8_t ch = janus_mem_r8(&bus, fmt++);
        if (!ch)
            break;
        if (ch != '%') {
            janus_mem_w8(&bus, dst + n++, ch);
            continue;
        }
        int width = 0;
        ch = janus_mem_r8(&bus, fmt++);
        if (ch == '0') {
            width = janus_mem_r8(&bus, fmt++) - '0';
            ch = janus_mem_r8(&bus, fmt++);
        }
        if (ch != 'd' || arg > 10 || width > 9) {
            fail_gc();
            return;
        }
        int32_t v = r[arg++];
        uint32_t u = v < 0 ? 0u - (uint32_t)v : (uint32_t)v;
        if (v < 0)
            janus_mem_w8(&bus, dst + n++, '-');
        char digits[10];
        int k = 0;
        do {
            digits[k++] = '0' + u % 10;
            u /= 10;
        } while (u || k < width);
        while (k && n + 1 < cap)
            janus_mem_w8(&bus, dst + n++, digits[--k]);
    }
    if (cap)
        janus_mem_w8(&bus, dst + n, 0);
    r[3] = n;
}
static int service(uint32_t pc) {
    uint32_t *r = cpu.gpr, id = r[3];
    switch (pc) {
    case 0x80007084: /* __main: CRT registration */
    case 0x8000597c: /* video_gc_init: fixed view described above */
    case 0x8000931c: /* PAD_Init */
    case 0x80009414: /* PAD_ScanPads */
    case 0x80006aa4: /* ASND_Init */
        r[3] = 0;
        break;
    case 0x80009e00: /* SYS_MainLoop */
        ticks += 675000;
        r[3] = 1;
        break;
    case 0x80009550:
        r[3] = pressed;
        break;
    case 0x8000958c:
        r[3] = held;
        break;
    case 0x800095c8:
        r[3] = 0;
        break;       /* neutral stick */
    case 0x8000d02c: /* GX_Begin */
        if (gx.left || gx.bytes || r[4] || (id != 0x80 && id != 0x90 && id != 0xa0))
            fail_gc();
        gx.kind = id;
        gx.n = 0;
        gx.left = r[5];
        break;
    case 0x80005d00: /* video_gc_present */
        if (gx.left || gx.bytes || !vertices)
            fail_gc();
        presented = 1;
        break;
    case 0x8001d190:
        format_ints(r);
        break;
    case 0x80006fa0:
    case 0x80007000:
    case 0x80006d84:
        if (id >= 16) {
            fail_gc();
            break;
        }
        if (pc == 0x80006fa0)
            voices[id].len = 0;
        if (pc == 0x80006d84) {
            if (r[4] != 1 || r[5] != 32000 || r[6] || r[9] != r[10] || r[9] > 255 ||
                r[7] < 0x80000000u || r[8] > sizeof(mem1) || r[7] - 0x80000000u > sizeof(mem1) - r[8] ||
                (r[8] & 1)) {
                fail_gc();
                break;
            }
            voices[id] = (typeof(voices[0])){r[7], r[8], 0, 0, r[5], r[9]};
        }
        r[3] = pc == 0x80007000 && voices[id].pos < voices[id].len;
        break;
    default:
        return 0;
    }
    cpu.pc = cpu.lr;
    return 1;
}
static void run_guest(void) {
    for (uint32_t i = 0; i < 150000 && !cpu.halted && !presented; i++) {
        uint32_t pc = cpu.pc;
        if (service(pc))
            continue;
        uint32_t slot = (pc - 0x80003100u) >> 2;
        if ((pc & 3) || slot >= sizeof(g_gcdol_lut) / sizeof(*g_gcdol_lut) || !g_gcdol_lut[slot]) {
            fail_gc();
            break;
        }
        g_gcdol_lut[slot](&cpu);
        if (bus.fault_count) {
            cpu.pc = pc;
            cpu.halted = 1;
            break;
        }
    }
    if (!presented && !cpu.halted)
        fail_gc();
}
#define GC_EXPORT(name) __attribute__((export_name("janus_wasm_" #name))) uint32_t name
GC_EXPORT(raw)(void) { return (uint32_t)(uintptr_t)gx_screen; }
GC_EXPORT(get_gc_addr)(void) { return bus.last_fault_addr; }
GC_EXPORT(get_gc_pc)(void) { return cpu.pc; }
GC_EXPORT(get_gc_state)(void) { return (uint32_t)(uintptr_t)&mem1[0x61a4c]; }
GC_EXPORT(get_gc_vertices)(void) { return vertices; }
GC_EXPORT(init)(void) {
    memset(mem1, 0, sizeof(mem1));
    memset(&cpu, 0, sizeof(cpu));
    memset(&bus, 0, sizeof(bus));
    memset(voices, 0, sizeof(voices));
    memset(&gx, 0, sizeof(gx));
    memset(gcdol_fpr, 0, sizeof(gcdol_fpr));
    g_faults = g_traps = g_gpu_packets = g_frame_num = held = pressed = vertices = presented = 0;
    for (int i = 0; i < 18; i++) {
        uint32_t off = beword(g_dol_raw + i * 4), va = beword(g_dol_raw + 72 + i * 4),
                 len = beword(g_dol_raw + 144 + i * 4);
        if (len)
            memcpy(mem1 + (va - 0x80000000u), g_dol_raw + off, len);
    }
    janus_bus_map(&bus, 0x80000000u, sizeof(mem1), mem1, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xcc008000u, 32, 0, JANUS_MEM_MMIO);
    bus.mmio_write = fifo;
    /* Enter main with crt0's SDA registers. No IPL, OS or ASND DSP firmware. */
    cpu.bus = &bus;
    cpu.gpr[1] = 0x817ff000;
    cpu.gpr[2] = 0x80061c30;
    cpu.gpr[13] = 0x800697d0;
    cpu.pc = 0x8000322c;
    ticks = 1;
    return 1;
}
GC_EXPORT(step_frame)(uint32_t mask) {
    if (cpu.halted)
        return 0;
    uint32_t pad =
        (mask & 3) | ((mask & 4) ? 512 : 0) | ((mask & 8) ? 1024 : 0) | ((mask & 16) ? 256 : 0);
    pressed = pad & ~held;
    held = pad;
    vertices = g_gpu_packets = presented = 0;
    memset(gx_screen, 0, sizeof(gx_screen));
    run_guest();
    mix();
    g_faults = bus.fault_count;
    g_traps = bus.trap_count;
    if (cpu.halted && !g_faults && !g_traps)
        g_faults = 1;
    if (cpu.halted || g_faults || g_traps)
        return 0;
    g_frame_num++;
    fb_clear(10,10,22);
    fb_rect(0,0,320,14,24,18,44);
    fb_rect(0,14,320,1,144,118,252);
    fb_text(6,4,"GAMECUBE GEKKO (CRATER CRACKDOWN): GX",236,238,252,1);
    fb_rect_outline(5,17,210,158,122,102,224);
    /* Preserve thin GX lines when fitting the original gallery monitor. */
    for (int y=0; y<156; y++) for (int x=0; x<208; x++) {
        uint8_t *dst = g_fb + 4*((18+y)*FB_W + 6+x);
        dst[0] = dst[1] = dst[2] = 0;
        for (int sy=y*480/156; sy<(y+1)*480/156; sy++)
            for (int sx=x*640/208; sx<(x+1)*640/208; sx++) {
                uint8_t *src = gx_screen + 4*(sy*640+sx);
                for (int c=0;c<3;c++) if (src[c]>dst[c]) dst[c]=src[c];
            }
    }
    fb_rect(220, 18, 96, 156, 14, 14, 28);
    fb_rect_outline(220, 18, 96, 156, 86, 74, 152);
    fb_text(224, 23, "GEKKO DOL MAIN", 168, 146, 255, 1);
    fb_text(224, 34, "CRATER.DOL", 224, 236, 248, 1);
    fb_text(224, 44, "BEANZ / MIT", 155, 192, 220, 1);
    fb_text(224, 56, "SCORE", 140, 168, 195, 1);
    fb_num(224, 66, beword(mem1+0x61a4c+36), 130, 245, 175, 1);
    fb_text(224, 88, "GX FIFO BYTES", 140, 168, 195, 1);
    fb_num(224, 98, g_gpu_packets, 255, 224, 110, 1);
    fb_text(224, 110, "GX VERTICES", 140, 168, 195, 1);
    fb_num(224, 120, vertices, 115, 225, 255, 1);
    fb_text(224, 134, "LIVES", 140, 168, 195, 1);
    fb_num(224, 144, beword(mem1+0x61a4c+40), 255, 224, 110, 1);
    fb_text(224, 158, "ZERO GC IPL", 135, 228, 175, 1);
    fb_hash_frame();
    return vertices;
}
