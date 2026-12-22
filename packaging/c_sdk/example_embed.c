/* Verification example for JANUS-AOT v2.1.0 Header-Only C/C++ Embeddable SDK (`janus_embed.h`). */
#include <assert.h>
#include <stdio.h>
#include "janus_embed.h"

int main(void) {
    uint8_t ram[4096];
    const uint64_t cfi_table[3] = { 0x1000ULL, 0x1010ULL, 0x1028ULL };
    JanusEmbedSandbox sb;
    janus_embed_init(&sb, ram, 0x20000000ULL, sizeof(ram), 4ULL, cfi_table, 3u);
    sb.arena.mmio_min_va = 0xE0000000ULL;
    sb.arena.mmio_max_va = 0xE0000FFFULL;

    /* Positive path: RAM read/write, CFI valid, MMIO valid, fuel within budget */
    const uint64_t magic = 0xCAFEBABE12345678ULL;
    uint64_t readback = 0ULL;
    assert(janus_embed_mem_write(&sb, 0x20000100ULL, &magic, sizeof(magic)) == JANUS_EMBED_OK);
    assert(janus_embed_mem_read(&sb, 0x20000100ULL, &readback, sizeof(readback)) == JANUS_EMBED_OK);
    assert(readback == magic);
    assert(janus_embed_check_cfi(&sb, 0x1010ULL) == JANUS_EMBED_OK);
    assert(janus_embed_check_mmio(&sb, 0xE0000010ULL, 4u) == JANUS_EMBED_OK);

    /* Negative traps: -12 OOB, -13 CFI, -14 MMIO wraparound, -15 fuel, -11 canary */
    assert(janus_embed_mem_write(&sb, 0x20000FFCULL, &magic, 8u) == JANUS_EMBED_ERR_OOB);
    assert(janus_embed_check_cfi(&sb, 0x1014ULL) == JANUS_EMBED_ERR_CFI);
    assert(janus_embed_check_mmio(&sb, 0xFFFFFFFFFFFFFFFCULL, 8u) == JANUS_EMBED_ERR_MMIO);
    for (int i = 0; i < 4; ++i) assert(janus_embed_step(&sb) == JANUS_EMBED_OK);
    assert(janus_embed_step(&sb) == JANUS_EMBED_ERR_FUEL);
    sb.canary_tail ^= 1ULL;
    assert(janus_embed_check_canary(&sb) == JANUS_EMBED_ERR_CANARY);

    /* Capsule v2 structural reject on bad magic */
    uint8_t bad_cap[128] = {0};
    assert(janus_embed_validate_capsule_header(bad_cap, sizeof(bad_cap), NULL) == JANUS_EMBED_ERR_CAPSULE);

    printf("JANUS_C_SDK_OK api=0x%08x\n", JANUS_EMBED_API_VERSION);
    return 0;
}
