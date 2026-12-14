"""Pass 79 shared photorealistic freestanding C handheld hardware primitives.

Renders tactile, sculpted 3D handheld controls & chassis details at 320x180:
- Molded rounded chassis shells with top-left specular bevel, bottom drop-shadow, & inner rim
- Glossy recessed LCD screen lenses with subtle diagonal corner reflection
- Sculpted beveled cross D-pads (Nintendo/Game Gear/Virtual Boy) & split 4-way PlayStation D-pads
- Raised 3D glossy circular face buttons with drop-shadow, radial shading, specular dot, & glyph/PS symbol
- Textured concave analog sticks/nubs with collar shadow & live deflection
- Sculpted rubber Start/Select pills, shoulder L/R bumpers, dot-matrix speaker grilles,
  clamshell barrel hinges with mic slots, radial-glow status LEDs, and stylus/cartridge bays.
"""
from __future__ import annotations

HANDHELD_HW_C = r'''
/* === Pass 79 Photorealistic Handheld Hardware Primitives (320x180 RGBA) === */

static inline uint8_t hh_cl(int32_t v) { return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v)); }
static inline void hh_hline(int32_t x0, int32_t x1, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x1 > x0) fb_rect(x0, y, x1 - x0, 1, r, g, b);
}
static inline void hh_vline(int32_t x, int32_t y0, int32_t y1, uint8_t r, uint8_t g, uint8_t b) {
    if (y1 > y0) fb_rect(x, y0, 1, y1 - y0, r, g, b);
}

static void hh_blend_px(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if ((uint32_t)x >= 320u || (uint32_t)y >= 180u) return;
    uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 4u;
    uint32_t ia = 255u - (uint32_t)a;
    g_fb[o]      = (uint8_t)(((uint32_t)g_fb[o] * ia + (uint32_t)r * a) >> 8);
    g_fb[o + 1u] = (uint8_t)(((uint32_t)g_fb[o + 1u] * ia + (uint32_t)g * a) >> 8);
    g_fb[o + 2u] = (uint8_t)(((uint32_t)g_fb[o + 2u] * ia + (uint32_t)b * a) >> 8);
    g_fb[o + 3u] = 255u;
}

/* Sculpted 3D molded rounded plastic/metallic handheld shell with top-left rim light & drop shadow */
static void hh_shell(int32_t x, int32_t y, int32_t w, int32_t h, int32_t rad,
                     uint8_t r0, uint8_t g0, uint8_t b0,
                     uint8_t r1, uint8_t g1, uint8_t b1) {
    int32_t r2 = rad * rad;
    /* Soft drop shadow beneath shell */
    for (int32_t dy = 0; dy < h; dy++) {
        int32_t wy = y + dy + 2;
        if ((uint32_t)wy >= 180u) continue;
        int32_t iy = (dy < rad) ? (rad - dy) : ((dy >= h - rad) ? (dy - (h - rad) + 1) : 0);
        for (int32_t dx = 0; dx < w; dx++) {
            int32_t wx = x + dx + 2;
            if ((uint32_t)wx >= 320u) continue;
            int32_t ix = (dx < rad) ? (rad - dx) : ((dx >= w - rad) ? (dx - (w - rad) + 1) : 0);
            if (ix > 0 && iy > 0 && ix * ix + iy * iy > r2) continue;
            hh_blend_px(wx, wy, 4, 6, 10, 128);
        }
    }
    for (int32_t dy = 0; dy < h; dy++) {
        int32_t wy = y + dy;
        if ((uint32_t)wy >= 180u) continue;
        int32_t iy = (dy < rad) ? (rad - dy) : ((dy >= h - rad) ? (dy - (h - rad) + 1) : 0);
        int32_t t = (h > 1) ? ((dy * 255) / (h - 1)) : 0;
        int32_t br = r0 + (((int32_t)r1 - (int32_t)r0) * t) / 255;
        int32_t bg = g0 + (((int32_t)g1 - (int32_t)g0) * t) / 255;
        int32_t bb = b0 + (((int32_t)b1 - (int32_t)b0) * t) / 255;
        /* Subtle curved molded sheen near top third */
        int32_t sheen = (dy >= 2 && dy <= 10) ? ((10 - dy) * 3) : 0;
        for (int32_t dx = 0; dx < w; dx++) {
            int32_t wx = x + dx;
            if ((uint32_t)wx >= 320u) continue;
            int32_t ix = (dx < rad) ? (rad - dx) : ((dx >= w - rad) ? (dx - (w - rad) + 1) : 0);
            int32_t d2 = ix * ix + iy * iy;
            if (ix > 0 && iy > 0 && d2 > r2) continue;
            int32_t is_edge = (dy == 0 || dy == h - 1 || dx == 0 || dx == w - 1 ||
                               (ix > 0 && iy > 0 && d2 > (rad - 1) * (rad - 1)));
            int32_t is_inner = (dy == 1 || dy == h - 2 || dx == 1 || dx == w - 2 ||
                                (ix > 0 && iy > 0 && d2 > (rad - 2) * (rad - 2)));
            int32_t cr = br + sheen, cg = bg + sheen, cb = bb + sheen;
            if (is_edge) {
                int32_t lit = (dy < h / 2 && dx < w - 4) ? 28 : -36;
                cr += lit; cg += lit; cb += lit;
            } else if (is_inner) {
                int32_t lit = (dy < 4 || dx < 4) ? 38 : -22;
                cr += lit; cg += lit; cb += lit;
            }
            fb_px(wx, wy, hh_cl(cr), hh_cl(cg), hh_cl(cb));
        }
    }
}

/* Recessed glossy acrylic/glass screen lens surround + subtle diagonal corner glare */
static void hh_screen_bezel(int32_t x, int32_t y, int32_t w, int32_t h,
                            uint8_t br, uint8_t bg, uint8_t bb) {
    /* Outer recessed plastic bevel */
    fb_rect(x - 3, y - 3, w + 6, h + 6, hh_cl((int32_t)br - 18), hh_cl((int32_t)bg - 18), hh_cl((int32_t)bb - 18));
    hh_hline(x - 3, x + w + 3, y - 3, hh_cl((int32_t)br - 32), hh_cl((int32_t)bg - 32), hh_cl((int32_t)bb - 32));
    hh_vline(x - 3, y - 3, y + h + 3, hh_cl((int32_t)br - 28), hh_cl((int32_t)bg - 28), hh_cl((int32_t)bb - 28));
    hh_hline(x - 3, x + w + 3, y + h + 2, hh_cl((int32_t)br + 34), hh_cl((int32_t)bg + 34), hh_cl((int32_t)bb + 34));
    hh_vline(x + w + 2, y - 3, y + h + 3, hh_cl((int32_t)br + 26), hh_cl((int32_t)bg + 26), hh_cl((int32_t)bb + 26));
    /* Inner dark lens gasket */
    fb_rect_outline(x - 1, y - 1, w + 2, h + 2, 10, 12, 16);
}

/* Apply ultra-subtle diagonal glass reflection sheen AFTER rendering screen pixels */
static void hh_glass_glare(int32_t x, int32_t y, int32_t w, int32_t h) {
    for (int32_t dy = 0; dy < 16 && dy < h; dy++) {
        for (int32_t dx = 0; dx < 22 && dx < w; dx++) {
            int32_t s = dx + dy * 2;
            if (s >= 6 && s <= 15) hh_blend_px(x + dx, y + dy, 255, 255, 255, 22);
            else if (s >= 19 && s <= 23) hh_blend_px(x + dx, y + dy, 255, 255, 255, 13);
        }
    }
    /* Hairline top-edge glass catchlight */
    for (int32_t dx = 2; dx < w - 2; dx++) hh_blend_px(x + dx, y, 255, 255, 255, 18);
}

/* Sculpted Nintendo/Sega beveled cross D-pad with recessed well, directional grooves, & center pivot dimple */
static void hh_dpad_cross(int32_t cx, int32_t cy, int32_t arm, int32_t thick,
                          uint8_t r, uint8_t g, uint8_t b, uint32_t dir_mask) {
    int32_t ht = thick / 2;
    /* Circular recessed thumb well around cross */
    fb_circle(cx, cy, arm + 2, hh_cl((int32_t)r - 22), hh_cl((int32_t)g - 22), hh_cl((int32_t)b - 22), 1);
    fb_circle(cx, cy, arm + 2, hh_cl((int32_t)r + 22), hh_cl((int32_t)g + 22), hh_cl((int32_t)b + 22), 0);
    /* Drop shadow beneath cross */
    fb_rect(cx - arm + 1, cy - ht + 1, arm * 2 + 1, thick, 8, 10, 14);
    fb_rect(cx - ht + 1, cy - arm + 1, thick, arm * 2 + 1, 8, 10, 14);
    /* Main molded cross body */
    fb_rect(cx - arm, cy - ht, arm * 2 + 1, thick, r, g, b);
    fb_rect(cx - ht, cy - arm, thick, arm * 2 + 1, r, g, b);
    /* Top-left specular bevel edges */
    uint8_t hr = hh_cl((int32_t)r + 48), hg = hh_cl((int32_t)g + 48), hb = hh_cl((int32_t)b + 48);
    uint8_t sr = hh_cl((int32_t)r - 24), sg = hh_cl((int32_t)g - 24), sb = hh_cl((int32_t)b - 24);
    hh_hline(cx - arm, cx - ht + 1, cy - ht, hr, hg, hb);
    hh_hline(cx + ht, cx + arm + 1, cy - ht, hr, hg, hb);
    hh_hline(cx - ht, cx + ht + 1, cy - arm, hr, hg, hb);
    hh_vline(cx - arm, cy - ht, cy + ht, hr, hg, hb);
    hh_vline(cx - ht, cy - arm, cy - ht, hr, hg, hb);
    /* Bottom-right shadow edges */
    hh_hline(cx - arm, cx + arm + 1, cy + ht - 1, sr, sg, sb);
    hh_hline(cx - ht, cx + ht + 1, cy + arm, sr, sg, sb);
    hh_vline(cx + arm, cy - ht, cy + ht, sr, sg, sb);
    hh_vline(cx + ht - 1, cy + ht, cy + arm + 1, sr, sg, sb);
    /* Tactile molded directional grooves + active press highlight (L=1,R=2,U=4,D=8) */
    uint8_t ul = (dir_mask & 4u) ? 255 : hh_cl((int32_t)r + 30);
    uint8_t dl = (dir_mask & 8u) ? 255 : hh_cl((int32_t)r + 30);
    uint8_t ll = (dir_mask & 1u) ? 255 : hh_cl((int32_t)r + 30);
    uint8_t rl = (dir_mask & 2u) ? 255 : hh_cl((int32_t)r + 30);
    hh_vline(cx, cy - arm + 2, cy - ht - 1, ul, (dir_mask & 4u) ? 220 : hh_cl((int32_t)g + 30), (dir_mask & 4u) ? 88 : hh_cl((int32_t)b + 30));
    hh_vline(cx, cy + ht + 1, cy + arm - 1, dl, (dir_mask & 8u) ? 220 : hh_cl((int32_t)g + 30), (dir_mask & 8u) ? 88 : hh_cl((int32_t)b + 30));
    hh_hline(cx - arm + 2, cx - ht, cy, ll, (dir_mask & 1u) ? 220 : hh_cl((int32_t)g + 30), (dir_mask & 1u) ? 88 : hh_cl((int32_t)b + 30));
    hh_hline(cx + ht + 1, cx + arm - 1, cy, rl, (dir_mask & 2u) ? 220 : hh_cl((int32_t)g + 30), (dir_mask & 2u) ? 88 : hh_cl((int32_t)b + 30));
    /* Concave center thumb pivot dimple */
    fb_circle(cx, cy, 2, sr, sg, sb, 1);
    fb_px(cx + 1, cy + 1, hr, hg, hb);
}

/* Iconic Sony PlayStation / PSP split 4-arrow translucent acrylic D-pad */
static void hh_dpad_ps(int32_t cx, int32_t cy, uint8_t r, uint8_t g, uint8_t b, uint32_t dir_mask) {
    fb_circle(cx, cy, 11, 12, 14, 18, 1);
    fb_circle(cx, cy, 11, 64, 70, 84, 0);
    int32_t ox[4] = { -6, 6, 0, 0 };
    int32_t oy[4] = { 0, 0, -6, 6 };
    for (int d = 0; d < 4; d++) {
        int lit = (dir_mask & (1u << d)) != 0u;
        uint8_t cr = lit ? 110 : r, cg = lit ? 215 : g, cb = lit ? 255 : b;
        int32_t bx = cx + ox[d], by = cy + oy[d];
        fb_rect(bx - 3, by - 3, 7, 7, cr, cg, cb);
        hh_hline(bx - 3, bx + 4, by - 3, hh_cl((int32_t)cr + 52), hh_cl((int32_t)cg + 52), hh_cl((int32_t)cb + 52));
        hh_hline(bx - 3, bx + 4, by + 3, hh_cl((int32_t)cr - 28), hh_cl((int32_t)cg - 28), hh_cl((int32_t)cb - 28));
        fb_px(bx, by, hh_cl((int32_t)cr + 80), hh_cl((int32_t)cg + 80), hh_cl((int32_t)cb + 80));
    }
    fb_circle(cx, cy, 2, 16, 18, 24, 1);
}

/* Raised glossy 3D circular handheld face button with radial shading, bevel ring, & specular highlight */
static void hh_button(int32_t cx, int32_t cy, int32_t rad,
                      uint8_t r, uint8_t g, uint8_t b, int pressed) {
    int32_t r2 = rad * rad;
    /* Recessed housing collar + drop shadow */
    fb_circle(cx + 1, cy + 1, rad + 1, 10, 12, 16, 1);
    fb_circle(cx, cy, rad + 1, hh_cl((int32_t)r - 40), hh_cl((int32_t)g - 40), hh_cl((int32_t)b - 40), 0);
    int32_t off = pressed ? 1 : 0;
    for (int32_t dy = -rad; dy <= rad; dy++) {
        for (int32_t dx = -rad; dx <= rad; dx++) {
            int32_t d2 = dx * dx + dy * dy;
            if (d2 > r2) continue;
            /* Spherical dome normal lighting (top-left light source) */
            int32_t lit = (-dx * 14 - dy * 18) / (rad + 1) + (pressed ? -16 : 12);
            if (d2 >= (rad - 1) * (rad - 1)) lit -= 22;
            fb_px(cx + dx + off, cy + dy + off, hh_cl((int32_t)r + lit), hh_cl((int32_t)g + lit), hh_cl((int32_t)b + lit));
        }
    }
    /* Crisp glossy top-left specular catchlight */
    if (rad >= 3) {
        int32_t sx = cx - (rad / 2) + off, sy = cy - (rad / 2) + off;
        hh_blend_px(sx, sy, 255, 255, 255, 195);
        hh_blend_px(sx + 1, sy, 255, 255, 255, 110);
        hh_blend_px(sx, sy + 1, 255, 255, 255, 110);
    }
}

/* PlayStation translucent acrylic glossy face button with crisp Tri/O/X/Sq icon */
static void hh_ps_button(int32_t cx, int32_t cy, int sym, int pressed) {
    /* sym: 0=Triangle(green), 1=Circle(red), 2=Cross(blue), 3=Square(pink) */
    hh_button(cx, cy, 5, 38, 42, 52, pressed);
    int32_t o = pressed ? 1 : 0;
    if (sym == 0) {
        uint8_t r = 64, g = 236, b = 164;
        fb_px(cx + o, cy - 2 + o, r, g, b);
        fb_px(cx - 1 + o, cy - 1 + o, r, g, b); fb_px(cx + 1 + o, cy - 1 + o, r, g, b);
        fb_px(cx - 2 + o, cy + 1 + o, r, g, b); fb_px(cx - 1 + o, cy + 1 + o, r, g, b);
        fb_px(cx + o, cy + 1 + o, r, g, b); fb_px(cx + 1 + o, cy + 1 + o, r, g, b); fb_px(cx + 2 + o, cy + 1 + o, r, g, b);
    } else if (sym == 1) {
        fb_circle(cx + o, cy + o, 2, 255, 96, 98, 0);
    } else if (sym == 2) {
        uint8_t r = 104, g = 166, b = 255;
        for (int k = -2; k <= 2; k++) {
            fb_px(cx + k + o, cy + k + o, r, g, b);
            fb_px(cx + k + o, cy - k + o, r, g, b);
        }
    } else {
        fb_rect_outline(cx - 2 + o, cy - 2 + o, 5, 5, 248, 134, 218);
    }
}

/* Concave textured analog thumbstick / nub with deep socket collar & live stick deflection */
static void hh_analog_stick(int32_t cx, int32_t cy, int32_t rad, int32_t dx_in, int32_t dy_in,
                            uint8_t ring_r, uint8_t ring_g, uint8_t ring_b) {
    /* Recessed socket + optional accent under-ring (e.g. Switch 2 Cyan/Coral) */
    fb_circle(cx, cy, rad + 2, 12, 14, 18, 1);
    fb_circle(cx, cy, rad + 2, ring_r, ring_g, ring_b, 0);
    int32_t sx = cx + dx_in, sy = cy + dy_in;
    /* Shadow inside well */
    fb_circle(sx + 1, sy + 1, rad, 8, 10, 14, 1);
    /* Raised rubberized rim */
    fb_circle(sx, sy, rad, 56, 62, 74, 1);
    fb_circle(sx, sy, rad, 92, 100, 116, 0);
    /* Concave inner dish + grip micro-dots */
    fb_circle(sx, sy, rad - 2, 32, 36, 44, 1);
    for (int32_t gy = -(rad - 3); gy <= (rad - 3); gy += 2) {
        for (int32_t gx = -(rad - 3); gx <= (rad - 3); gx += 2) {
            if (gx * gx + gy * gy <= (rad - 2) * (rad - 2)) {
                fb_px(sx + gx, sy + gy, 62, 68, 82);
            }
        }
    }
    /* Top-left rim catchlight */
    hh_blend_px(sx - rad / 2, sy - rad / 2, 235, 242, 255, 160);
    hh_blend_px(sx - rad / 2 + 1, sy - rad / 2, 235, 242, 255, 100);
}

/* Sculpted rubber Start/Select pill button */
static void hh_pill(int32_t x, int32_t y, int32_t w, int32_t h,
                    uint8_t r, uint8_t g, uint8_t b) {
    fb_rect(x + 1, y + 1, w, h, 10, 12, 16);
    fb_rect(x, y, w, h, r, g, b);
    hh_hline(x, x + w, y, hh_cl((int32_t)r + 44), hh_cl((int32_t)g + 44), hh_cl((int32_t)b + 44));
    hh_hline(x, x + w, y + h - 1, hh_cl((int32_t)r - 28), hh_cl((int32_t)g - 28), hh_cl((int32_t)b - 28));
}

/* Recessed precision dot-matrix speaker grille (rows x cols) */
static void hh_speaker_dots(int32_t x, int32_t y, int cols, int rows, int step,
                            uint8_t hi_r, uint8_t hi_g, uint8_t hi_b) {
    for (int ry = 0; ry < rows; ry++) {
        for (int cx = 0; cx < cols; cx++) {
            int32_t px = x + cx * step, py = y + ry * step;
            fb_px(px, py, 14, 16, 20);
            fb_px(px + 1, py + 1, hi_r, hi_g, hi_b);
        }
    }
}

/* Glowing radial-halo hardware Power / Battery / Wi-Fi / IrDA LED */
static void hh_led_glow(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, int on) {
    if (!on) {
        fb_circle(cx, cy, rad, r >> 3, g >> 3, b >> 3, 1);
        fb_circle(cx, cy, rad, 40, 44, 52, 0);
        return;
    }
    /* Soft additive radial halo */
    for (int32_t dy = -rad * 2 - 1; dy <= rad * 2 + 1; dy++) {
        for (int32_t dx = -rad * 2 - 1; dx <= rad * 2 + 1; dx++) {
            int32_t d2 = dx * dx + dy * dy;
            int32_t max2 = (rad * 2 + 1) * (rad * 2 + 1);
            if (d2 <= max2 && d2 > rad * rad) {
                uint8_t a = (uint8_t)(((max2 - d2) * 86) / max2);
                hh_blend_px(cx + dx, cy + dy, r, g, b, a);
            }
        }
    }
    fb_circle(cx, cy, rad, r, g, b, 1);
    fb_px(cx - 1, cy - 1, 255, 255, 255);
}

/* Clamshell cylindrical barrel hinge with metallic cylindrical gradient + seam notches */
static void hh_hinge_barrel(int32_t x, int32_t y, int32_t w, int32_t h,
                            uint8_t r, uint8_t g, uint8_t b) {
    for (int32_t dy = 0; dy < h; dy++) {
        /* Cylindrical highlight profile: bright band near top third, darker at top/bottom */
        int32_t dist = dy - (h / 3);
        if (dist < 0) dist = -dist;
        int32_t boost = 42 - dist * 16;
        hh_hline(x, x + w, y + dy, hh_cl((int32_t)r + boost), hh_cl((int32_t)g + boost), hh_cl((int32_t)b + boost));
    }
    /* Left/right knuckle seam grooves */
    hh_vline(x + 18, y, y + h, 14, 16, 20);
    hh_vline(x + 19, y, y + h, hh_cl((int32_t)r + 36), hh_cl((int32_t)g + 36), hh_cl((int32_t)b + 36));
    hh_vline(x + w - 19, y, y + h, 14, 16, 20);
    hh_vline(x + w - 18, y, y + h, hh_cl((int32_t)r + 36), hh_cl((int32_t)g + 36), hh_cl((int32_t)b + 36));
    /* Center pinhole microphone slot */
    fb_rect(x + w / 2 - 3, y + h / 2, 6, 1, 12, 14, 18);
}
'''
