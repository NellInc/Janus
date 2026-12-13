// =============================================================================
// ProsperoCore Interactive 3D PS5 Homebrew Demo (PS5-Payload-SDK / OpenOrbis ELF64)
// Compiled with: zig c++ -target x86_64-freestanding-none -O2 -fPIC -mno-red-zone -nostdlib
//
// Features exercised natively on the host CPU + Vulkan 1.3 + XInput/KB + 48kHz Audio:
//  - Indexed 3D Geometry via AGC PM4 `IT_DRAW_INDEX_2` (depth-buffered + alpha-blended)
//  - Expanded RDNA 2 (GFX10.3) ALU ops: v_mad_f32, v_max_f32, v_min_f32, v_sin_f32, v_cos_f32
//  - Real-time `libScePad` interactive camera (Gamepad Sticks OR WASD + Arrow Keys)
//  - Real-time 48kHz stereo `libSceAudioOut` synthesizer (ambient harmonic + button chimes)
// =============================================================================

#include <stdint.h>
#include <stddef.h>

extern "C" __attribute__((section(".sce_nids"), used, retain))
const char kHomebrewNids[] =
    "SCE_NID:rTXw65xmLIA#libkernel#libkernel\0"
    "SCE_NID:L-Q3LEjIbgA#libkernel#libkernel\0"
    "SCE_NID:CLf9PHp6qvI#libSceAgc#libSceAgc\0"
    "SCE_NID:JfEPXVxhFqA#libSceAudioOut#libSceAudioOut\0"
    "SCE_NID:QOQtbeDqsT4#libSceAudioOut#libSceAudioOut\0"
    "SCE_NID:hv1luiJrqQM#libScePad#libScePad\0"
    "SCE_NID:YndgXqQVV7c#libScePad#libScePad\0";

namespace {

constexpr uint64_t SYS_write             = 4;
constexpr uint64_t SYS_clock_gettime     = 232;
constexpr uint64_t SYS_agc_submit        = 681;
constexpr uint64_t SYS_pad_open          = 682;
constexpr uint64_t SYS_pad_read_state    = 683;
constexpr uint64_t SYS_pad_set_vibration = 684;
constexpr uint64_t SYS_audio_open        = 685;
constexpr uint64_t SYS_audio_output      = 686;

constexpr uint32_t BTN_TRIANGLE = 0x1000;
constexpr uint32_t BTN_CIRCLE   = 0x2000;
constexpr uint32_t BTN_CROSS    = 0x4000;
constexpr uint32_t BTN_SQUARE   = 0x8000;

static inline int64_t ProsperoSyscall(uint64_t num, uint64_t a1 = 0, uint64_t a2 = 0,
                                      uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0, uint64_t a6 = 0) {
    int64_t ret = 0;
    register uint64_t r8_arg asm("r8") = a5;
    register uint64_t r9_arg asm("r9") = a6;
    asm volatile(
        "movq %4, %%rcx\n\t"
        "movq %%rcx, %%r10\n\t"   // 49 89 CA
        "syscall\n\t"             // 0F 05
        : "=a"(ret)
        : "a"(num), "D"(a1), "S"(a2), "r"(a4), "d"(a3), "r"(r8_arg), "r"(r9_arg)
        : "rcx", "r10", "r11", "memory"
    );
    return ret;
}

constexpr uint32_t MakePm4(uint8_t op, uint16_t dw) {
    return (3U << 30) | (static_cast<uint32_t>(dw - 1) << 16) | (static_cast<uint32_t>(op) << 8);
}

// RDNA 2 (GFX10.3) Instruction Encoders
constexpr uint32_t S_ENDPGM() { return 0xBF810000U; }
constexpr uint32_t S_WAITCNT() { return 0xBF8C0000U; }
constexpr uint32_t S_LOAD_DWORDX16_DW0(uint8_t sdata, uint8_t sbase) {
    return 0xF4000000U | (0x04U << 18) | (static_cast<uint32_t>(sdata) << 6) | sbase;
}
constexpr uint32_t MUBUF_LOAD_DW0(uint16_t attr) { return 0xE0000000U | (0x03U << 18) | attr; }
constexpr uint32_t MUBUF_DW1(uint8_t vdata) { return static_cast<uint32_t>(vdata) << 24; }
constexpr uint32_t VOP1(uint8_t op, uint8_t vd, uint16_t s0) {
    return 0x7E000000U | (static_cast<uint32_t>(vd) << 17) | (static_cast<uint32_t>(op) << 9) | (s0 & 0x1FFU);
}
constexpr uint32_t V_SIN_F32(uint8_t vd, uint16_t s0) { return VOP1(0x35, vd, s0); }
constexpr uint32_t V_COS_F32(uint8_t vd, uint16_t s0) { return VOP1(0x36, vd, s0); }
constexpr uint32_t VOP2(uint8_t op, uint8_t vd, uint16_t s0, uint8_t v1) {
    return (static_cast<uint32_t>(op) << 25) | (static_cast<uint32_t>(vd) << 17) | (static_cast<uint32_t>(v1) << 9) | (s0 & 0x1FFU);
}
constexpr uint32_t V_MUL_F32(uint8_t vd, uint16_t s0, uint8_t v1)  { return VOP2(0x08, vd, s0, v1); }
constexpr uint32_t V_MIN_F32(uint8_t vd, uint16_t s0, uint8_t v1)  { return VOP2(0x0F, vd, s0, v1); }
constexpr uint32_t V_MAX_F32(uint8_t vd, uint16_t s0, uint8_t v1)  { return VOP2(0x10, vd, s0, v1); }
constexpr uint32_t V_FMAC_F32(uint8_t vd, uint16_t s0, uint8_t v1) { return VOP2(0x2B, vd, s0, v1); }
constexpr uint32_t V_MAD_F32_DW0(uint8_t vd) { return 0xD5000000U | (0x41U << 16) | vd; }
constexpr uint32_t VOP3_DW1(uint16_t s0, uint16_t s1, uint16_t s2) {
    return (s0 & 0x1FFU) | ((s1 & 0x1FFU) << 9) | ((s2 & 0x1FFU) << 18);
}
constexpr uint32_t V_INTERP_P2(uint8_t vd, uint8_t attr, uint8_t ch) {
    return 0xC8000000U | (static_cast<uint32_t>(vd) << 18) | (1U << 16) |
           (static_cast<uint32_t>(attr) << 10) | (static_cast<uint32_t>(ch) << 8);
}
constexpr uint32_t MIMG_SAMPLE_DW0() { return 0xF0000000U | (0x20U << 18) | (0xFU << 8); }
constexpr uint32_t MIMG_DW1(uint8_t vd, uint8_t va, uint8_t t_idx) {
    return (static_cast<uint32_t>(vd) << 24) | (static_cast<uint32_t>(va) << 16) | (static_cast<uint32_t>(t_idx) << 8);
}
constexpr uint32_t EXP_DW0(uint8_t target, bool done) {
    return 0xF8000000U | (done ? (1U << 11) : 0U) | (static_cast<uint32_t>(target) << 4) | 0xFU;
}
constexpr uint32_t EXP_DW1(uint8_t v0, uint8_t v1, uint8_t v2, uint8_t v3) {
    return v0 | (static_cast<uint32_t>(v1) << 8) | (static_cast<uint32_t>(v2) << 16) | (static_cast<uint32_t>(v3) << 24);
}

// Vertex Shader: 4x4 MVP transform using V_MUL_F32 + V_FMAC_F32
static const uint32_t kHomebrewVS[] = {
    S_LOAD_DWORDX16_DW0(0, 0), 0x00000000U,
    MUBUF_LOAD_DW0(0), MUBUF_DW1(0),
    MUBUF_LOAD_DW0(1), MUBUF_DW1(4),
    MUBUF_LOAD_DW0(2), MUBUF_DW1(8),
    S_WAITCNT(),

    V_MUL_F32(12, 0,  0), V_FMAC_F32(12, 4, 1), V_FMAC_F32(12, 8,  2), V_FMAC_F32(12, 12, 3),
    V_MUL_F32(13, 1,  0), V_FMAC_F32(13, 5, 1), V_FMAC_F32(13, 9,  2), V_FMAC_F32(13, 13, 3),
    V_MUL_F32(14, 2,  0), V_FMAC_F32(14, 6, 1), V_FMAC_F32(14, 10, 2), V_FMAC_F32(14, 14, 3),
    V_MUL_F32(15, 3,  0), V_FMAC_F32(15, 7, 1), V_FMAC_F32(15, 11, 2), V_FMAC_F32(15, 15, 3),

    EXP_DW0(12, false), EXP_DW1(12, 13, 14, 15),
    EXP_DW0(32, false), EXP_DW1(4,  5,  6,  7),
    EXP_DW0(33, true),  EXP_DW1(8,  9,  8,  9),
    S_ENDPGM()
};

// Pixel Shader: exercises Phase 3 GFX10.3 ALU ops (v_sin_f32, v_cos_f32, v_mad_f32, v_max_f32, v_min_f32)
// Computes dynamic specular shimmer over bindless T#0 texture + vertex lighting!
static const uint32_t kHomebrewPS[] = {
    V_INTERP_P2(0, 0, 0), V_INTERP_P2(1, 0, 1), V_INTERP_P2(2, 0, 2), V_INTERP_P2(3, 0, 3),
    V_INTERP_P2(4, 1, 0), V_INTERP_P2(5, 1, 1),
    MIMG_SAMPLE_DW0(), MIMG_DW1(8, 4, 0),
    S_WAITCNT(),

    // Shimmer highlight from UV using v_sin_f32, v_cos_f32, v_mad_f32, clamped with v_max_f32 / v_min_f32
    V_SIN_F32(16, 256 + 4),                         // v16 = sin(u)
    V_COS_F32(17, 256 + 5),                         // v17 = cos(v)
    V_MAD_F32_DW0(18), VOP3_DW1(256 + 16, 256 + 17, 240), // v18 = sin(u)*cos(v) + 0.5
    V_MAX_F32(18, 240, 18),                         // v18 = max(0.5, v18)
    V_MIN_F32(18, 242, 18),                         // v18 = min(1.0, v18)

    // Final RGB = color * texel * v18 (preserve alpha in v3 for alpha blending!)
    V_MUL_F32(12, 256 + 0, 8),  V_MUL_F32(12, 256 + 12, 18),
    V_MUL_F32(13, 256 + 1, 9),  V_MUL_F32(13, 256 + 13, 18),
    V_MUL_F32(14, 256 + 2, 10), V_MUL_F32(14, 256 + 14, 18),
    EXP_DW0(0, true), EXP_DW1(12, 13, 14, 3),
    S_ENDPGM()
};

struct Vertex { float pos[4]; float col[4]; float uv[2]; };
struct VDesc { uint64_t base_address : 48; uint64_t stride : 14; uint64_t a : 1; uint64_t b : 1; uint32_t num_records; uint32_t flags; };
struct TDesc {
    uint64_t base_address_256b : 40; uint64_t min_lod : 12; uint64_t df : 6; uint64_t nf : 4; uint64_t mt : 2;
    uint32_t width : 16; uint32_t height : 16;
    uint32_t base_level : 4; uint32_t last_level : 4; uint32_t swz : 5; uint32_t bc : 3; uint32_t rt : 4; uint32_t dep : 12;
    uint32_t raw[4];
};
struct BsdTimespec { int64_t tv_sec; int64_t tv_nsec; };

#pragma pack(push, 1)
struct PadData {
    uint32_t buttons;
    uint8_t lx, ly;
    uint8_t rx, ry;
    uint8_t l2, r2, pad[2];
    uint8_t connected, rsv[3];
    uint64_t timestamp;
};
struct PadVib { uint8_t largeMotor; uint8_t smallMotor; };
#pragma pack(pop)

struct PersistentState {
    uint32_t initialized;
    int32_t  pad_handle;
    int32_t  audio_handle;
    int64_t  t0_ns;
    float    cam_x, cam_y, cam_z;
    float    yaw, pitch;
    float    audio_phase;
};

static float FastSin(float x) {
    constexpr float kPi = 3.1415926535f;
    constexpr float kTwoPi = 6.2831853071f;
    while (x > kPi)  x -= kTwoPi;
    while (x < -kPi) x += kTwoPi;
    float x2 = x * x;
    return x * (1.0f - x2 / 6.0f + (x2 * x2) / 120.0f - (x2 * x2 * x2) / 5040.0f);
}
static float FastCos(float x) { return FastSin(x + 1.5707963267f); }

static void MulMat4(float out[16], const float a[16], const float b[16]) {
    for (int c = 0; c < 4; ++c) {
        for (int r = 0; r < 4; ++r) {
            out[c * 4 + r] = a[0 * 4 + r] * b[c * 4 + 0] + a[1 * 4 + r] * b[c * 4 + 1] +
                             a[2 * 4 + r] * b[c * 4 + 2] + a[3 * 4 + r] * b[c * 4 + 3];
        }
    }
}

static void GuestMemcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

// Builds an indexed 3D Cube (24 vertices, 36 indices) + translucent inner glowing core (24 vertices, 36 indices)
static void BuildIndexedScene(Vertex* v, uint32_t* idx) {
    uint32_t vi = 0, ii = 0;
    auto EmitQuad = [&](float x0, float y0, float z0, float x1, float y1, float z1,
                        float x2, float y2, float z2, float x3, float y3, float z3,
                        float r, float g, float b, float a) {
        uint32_t base = vi;
        v[vi++] = { {x0, y0, z0, 1.0f}, {r, g, b, a}, {0.0f, 0.0f} };
        v[vi++] = { {x1, y1, z1, 1.0f}, {r, g, b, a}, {1.0f, 0.0f} };
        v[vi++] = { {x2, y2, z2, 1.0f}, {r, g, b, a}, {1.0f, 1.0f} };
        v[vi++] = { {x3, y3, z3, 1.0f}, {r, g, b, a}, {0.0f, 1.0f} };
        idx[ii++] = base + 0; idx[ii++] = base + 1; idx[ii++] = base + 2;
        idx[ii++] = base + 0; idx[ii++] = base + 2; idx[ii++] = base + 3;
    };

    const float s = 0.85f;
    EmitQuad(-s,-s, s,  s,-s, s,  s, s, s, -s, s, s,  0.15f, 0.80f, 1.00f, 1.0f);
    EmitQuad( s,-s,-s, -s,-s,-s, -s, s,-s,  s, s,-s,  1.00f, 0.25f, 0.70f, 1.0f);
    EmitQuad(-s,-s,-s, -s,-s, s, -s, s, s, -s, s,-s,  0.20f, 1.00f, 0.60f, 1.0f);
    EmitQuad( s,-s, s,  s,-s,-s,  s, s,-s,  s, s, s,  1.00f, 0.75f, 0.15f, 1.0f);
    EmitQuad(-s, s, s,  s, s, s,  s, s,-s, -s, s,-s,  0.45f, 0.55f, 1.00f, 1.0f);
    EmitQuad(-s,-s,-s,  s,-s,-s,  s,-s, s, -s,-s, s,  1.00f, 0.35f, 0.30f, 1.0f);

    // Translucent outer energy halo frame (exercises Alpha Blending!)
    const float h = 1.15f;
    EmitQuad(-h,-h, h,  h,-h, h,  h, h, h, -h, h, h,  0.20f, 0.90f, 1.00f, 0.22f);
    EmitQuad( h,-h,-h, -h,-h,-h, -h, h,-h,  h, h,-h,  1.00f, 0.30f, 0.80f, 0.22f);
    EmitQuad(-h,-h,-h, -h,-h, h, -h, h, h, -h, h,-h,  0.30f, 1.00f, 0.65f, 0.22f);
    EmitQuad( h,-h, h,  h,-h,-h,  h, h,-h,  h, h, h,  1.00f, 0.80f, 0.25f, 0.22f);
    EmitQuad(-h, h, h,  h, h, h,  h, h,-h, -h, h,-h,  0.50f, 0.65f, 1.00f, 0.22f);
    EmitQuad(-h,-h,-h,  h,-h,-h,  h,-h, h, -h,-h, h,  1.00f, 0.40f, 0.35f, 0.22f);
}

} // namespace

extern "C" int64_t _start(uint64_t arena_base, uint64_t garlic_va, uint64_t onion_va, uint64_t num_frames) {
    auto HostPtr = [arena_base](uint64_t va) -> uint8_t* { return reinterpret_cast<uint8_t*>(arena_base + va); };

    uint64_t vs_va    = garlic_va + 0x010000ULL;
    uint64_t ps_va    = garlic_va + 0x020000ULL;
    uint64_t vb_va    = garlic_va + 0x030000ULL;
    uint64_t ib_va    = garlic_va + 0x040000ULL;
    uint64_t tex_va   = garlic_va + 0x100000ULL;

    uint64_t vdesc_va = onion_va  + 0x000100ULL;
    uint64_t tdesc_va = onion_va  + 0x000200ULL;
    uint64_t eop_va   = onion_va  + 0x000300ULL;
    uint64_t ts_va    = onion_va  + 0x000400ULL;
    uint64_t state_va = onion_va  + 0x000500ULL;
    uint64_t msg_va   = onion_va  + 0x000600ULL;
    uint64_t pad_va   = onion_va  + 0x000800ULL;
    uint64_t vib_va   = onion_va  + 0x000880ULL;
    uint64_t dcb_va   = onion_va  + 0x001000ULL;
    uint64_t pcm_va   = onion_va  + 0x004000ULL;

    auto* st = reinterpret_cast<PersistentState*>(HostPtr(state_va));
    auto* ts = reinterpret_cast<BsdTimespec*>(HostPtr(ts_va));

    if (!st->initialized) {
        const char banner[] = "      [HOMEBREW ELF64] Interactive PS5 3D Demo Online! Use Gamepad Sticks or WASD/Arrows + Space/E/Q/F for 48kHz Audio!\n";
        GuestMemcpy(HostPtr(msg_va), banner, sizeof(banner) - 1);
        ProsperoSyscall(SYS_write, 1, msg_va, sizeof(banner) - 1);

        st->pad_handle   = static_cast<int32_t>(ProsperoSyscall(SYS_pad_open, 0, 0, 0));
        st->audio_handle = static_cast<int32_t>(ProsperoSyscall(SYS_audio_open, 0, 0, 0, 800, 48000, 1));
        st->cam_x = 0.0f; st->cam_y = 0.0f; st->cam_z = -4.2f;
        st->yaw = 0.4f; st->pitch = 0.35f; st->audio_phase = 0.0f;

        GuestMemcpy(HostPtr(vs_va), kHomebrewVS, sizeof(kHomebrewVS));
        GuestMemcpy(HostPtr(ps_va), kHomebrewPS, sizeof(kHomebrewPS));
        BuildIndexedScene(reinterpret_cast<Vertex*>(HostPtr(vb_va)),
                          reinterpret_cast<uint32_t*>(HostPtr(ib_va)));

        auto* vdesc = reinterpret_cast<VDesc*>(HostPtr(vdesc_va));
        vdesc->base_address = vb_va;
        vdesc->stride = sizeof(Vertex);
        vdesc->num_records = 48 * sizeof(Vertex);

        constexpr uint32_t kDim = 512;
        uint8_t* tex = HostPtr(tex_va);
        for (uint32_t y = 0; y < kDim; ++y) {
            for (uint32_t x = 0; x < kDim; ++x) {
                bool grid = ((x % 64) < 6 || (y % 64) < 6);
                uint8_t* p = tex + (y * kDim + x) * 4;
                p[0] = grid ? 255 : 170;
                p[1] = grid ? 255 : 195;
                p[2] = grid ? 255 : 235;
                p[3] = 255;
            }
        }
        auto* tdesc = reinterpret_cast<TDesc*>(HostPtr(tdesc_va));
        tdesc->base_address_256b = (tex_va >> 8);
        tdesc->width = kDim; tdesc->height = kDim;
        tdesc->base_level = 0; tdesc->last_level = 9;

        ProsperoSyscall(SYS_clock_gettime, 4, ts_va);
        st->t0_ns = ts->tv_sec * 1000000000LL + ts->tv_nsec;
        st->initialized = 1;
    }

    auto* pad = reinterpret_cast<PadData*>(HostPtr(pad_va));
    auto* vib = reinterpret_cast<PadVib*>(HostPtr(vib_va));
    auto* pcm = reinterpret_cast<int16_t*>(HostPtr(pcm_va));

    for (uint64_t frame = 0; frame < num_frames; ++frame) {
        // 1. Poll real-time libScePad input (XInput Gamepad OR WASD/Arrows)
        ProsperoSyscall(SYS_pad_read_state, static_cast<uint64_t>(st->pad_handle), pad_va);

        float lx = (static_cast<float>(pad->lx) - 128.0f) / 128.0f;
        float ly = (static_cast<float>(pad->ly) - 128.0f) / 128.0f;
        float rx = (static_cast<float>(pad->rx) - 128.0f) / 128.0f;
        float ry = (static_cast<float>(pad->ry) - 128.0f) / 128.0f;

        st->cam_x += lx * 0.05f;
        st->cam_z -= ly * 0.05f;
        st->yaw   += rx * 0.06f + 0.022f; // Gentle auto-orbit + full interactive override
        st->pitch += ry * 0.04f;

        // 2. Synthesize 800 stereo PCM samples (16.6ms @ 48kHz) — gentle harmonic + button chimes
        float freq_hz = 220.0f; // Warm A3 ambient drone
        float amp = 1400.0f;
        if (pad->buttons & BTN_CROSS)    { freq_hz = 523.25f; amp = 6000.0f; } // C5
        if (pad->buttons & BTN_CIRCLE)   { freq_hz = 659.25f; amp = 6000.0f; } // E5
        if (pad->buttons & BTN_SQUARE)   { freq_hz = 783.99f; amp = 6000.0f; } // G5
        if (pad->buttons & BTN_TRIANGLE) { freq_hz = 1046.5f; amp = 6000.0f; } // C6

        if (pad->buttons & (BTN_CROSS | BTN_CIRCLE | BTN_SQUARE | BTN_TRIANGLE)) {
            vib->largeMotor = 180; vib->smallMotor = 90;
            ProsperoSyscall(SYS_pad_set_vibration, static_cast<uint64_t>(st->pad_handle), vib_va);
        }

        const float dphase = (6.2831853071f * freq_hz) / 48000.0f;
        for (uint32_t s = 0; s < 800; ++s) {
            float wave = FastSin(st->audio_phase) * amp;
            int16_t sample = static_cast<int16_t>(wave);
            pcm[s * 2 + 0] = sample;
            pcm[s * 2 + 1] = sample;
            st->audio_phase += dphase;
            if (st->audio_phase > 6.2831853071f) st->audio_phase -= 6.2831853071f;
        }
        ProsperoSyscall(SYS_audio_output, static_cast<uint64_t>(st->audio_handle), pcm_va);

        // 3. Build Camera MVP Matrix
        float cy = FastCos(st->yaw),   sy = FastSin(st->yaw);
        float cx = FastCos(st->pitch), sx = FastSin(st->pitch);

        float rot_y[16] = { cy, 0, -sy, 0,  0, 1, 0, 0,  sy, 0, cy, 0,  0, 0, 0, 1 };
        float rot_x[16] = { 1, 0, 0, 0,  0, cx, sx, 0,  0, -sx, cx, 0,  0, 0, 0, 1 };
        float view[16]  = { 1, 0, 0, 0,  0, 1, 0, 0,  0, 0, 1, 0,  -st->cam_x, -st->cam_y, st->cam_z, 1 };
        float f = 1.73205f, aspect = 1024.0f / 720.0f, zn = 0.1f, zf = 50.0f;
        float proj[16]  = { f/aspect, 0, 0, 0,  0, -f, 0, 0,  0, 0, zf/(zn-zf), -1.0f,  0, 0, (zf*zn)/(zn-zf), 0 };

        float model[16], mv[16], mvp[16];
        MulMat4(model, rot_y, rot_x);
        MulMat4(mv, view, model);
        MulMat4(mvp, proj, mv);

        // 4. Emit PM4 Type-3 DrawCommandBuffer using Indexed Draw (`IT_DRAW_INDEX_2` = 0x27)
        auto* dcb = reinterpret_cast<uint32_t*>(HostPtr(dcb_va));
        uint32_t dw = 0;

        dcb[dw++] = MakePm4(0x58, 2); dcb[dw++] = 1; dcb[dw++] = 0; // IT_ACQUIRE_MEM
        dcb[dw++] = MakePm4(0x76, 3); dcb[dw++] = 0x0048; dcb[dw++] = static_cast<uint32_t>(vs_va >> 8); dcb[dw++] = static_cast<uint32_t>(vs_va >> 40);
        dcb[dw++] = MakePm4(0x76, 3); dcb[dw++] = 0x0008; dcb[dw++] = static_cast<uint32_t>(ps_va >> 8); dcb[dw++] = static_cast<uint32_t>(ps_va >> 40);

        dcb[dw++] = MakePm4(0x76, 19);
        dcb[dw++] = 0x004C;
        for (int k = 0; k < 16; ++k) {
            uint32_t bits = 0;
            GuestMemcpy(&bits, &mvp[k], 4);
            dcb[dw++] = bits;
        }
        dcb[dw++] = static_cast<uint32_t>(vdesc_va & 0xFFFFFFFFULL);
        dcb[dw++] = static_cast<uint32_t>(vdesc_va >> 32);

        dcb[dw++] = MakePm4(0x76, 3);
        dcb[dw++] = 0x000C;
        dcb[dw++] = static_cast<uint32_t>(tdesc_va & 0xFFFFFFFFULL);
        dcb[dw++] = static_cast<uint32_t>(tdesc_va >> 32);

        // IT_DRAW_INDEX_2 (0x27): max_size, index_base_lo, index_base_hi, index_count, draw_initiator
        dcb[dw++] = MakePm4(0x27, 5);
        dcb[dw++] = 72;
        dcb[dw++] = static_cast<uint32_t>(ib_va & 0xFFFFFFFFULL);
        dcb[dw++] = static_cast<uint32_t>(ib_va >> 32);
        dcb[dw++] = 72; // 72 indices = 24 triangles (solid cube + translucent outer energy halo!)
        dcb[dw++] = 0x00000000U;

        // IT_RELEASE_MEM (0x49)
        dcb[dw++] = MakePm4(0x49, 6);
        dcb[dw++] = 0x14; dcb[dw++] = 0x02000000U;
        dcb[dw++] = static_cast<uint32_t>(eop_va & 0xFFFFFFFFULL);
        dcb[dw++] = static_cast<uint32_t>(eop_va >> 32);
        dcb[dw++] = static_cast<uint32_t>(0xBEEF0000U + frame + 1);
        dcb[dw++] = 0;

        if (ProsperoSyscall(SYS_agc_submit, dcb_va, dw) != 0) break;
    }

    return static_cast<int64_t>(num_frames);
}
