"""Cross-unit guard identity and invalidation of the per-run ELF build cache."""
import pytest

from janus_aot import upstream_thirdparty_exec as u


pytestmark = pytest.mark.fast
SOURCE = r"""
#include <stdint.h>
#include <stdio.h>
#define JANUS_NOINLINE
typedef struct { unsigned steps; int error; } janus_harden_state_t;
typedef struct { int dummy; } janus_arm64_cpu_t;
static janus_harden_state_t g_janus_harden = {
    0, 0
};
static const uint8_t tiny_image_bytes[1] = {
    9
};
static JANUS_NOINLINE void tiny_dispatch(janus_arm64_cpu_t *c);
static JANUS_NOINLINE void tiny_bb_0000000000000000(janus_arm64_cpu_t *c);
static JANUS_NOINLINE void tiny_bb_0000000000000001(janus_arm64_cpu_t *c);
static JANUS_NOINLINE void tiny_bb_0000000000000000(janus_arm64_cpu_t *c) {
    g_janus_harden.steps++;
    tiny_bb_0000000000000001(c);
}
static JANUS_NOINLINE void tiny_bb_0000000000000001(janus_arm64_cpu_t *c) {
    if (++g_janus_harden.steps > 1) g_janus_harden.error = -15;
}
static JANUS_NOINLINE void tiny_dispatch(janus_arm64_cpu_t *c) {
    tiny_bb_0000000000000000(c);
}
static void tiny_call(janus_arm64_cpu_t *c) { tiny_dispatch(c); }
int main(void) {
    janus_arm64_cpu_t c = {0};
    tiny_call(&c);
    fprintf(stderr, "META 0 %d 0 0 0 0 0 0 0 0 0 0 0 0\n", g_janus_harden.error);
    printf("%u:%u", g_janus_harden.steps, (unsigned)tiny_image_bytes[0]);
    return 0;
}
"""


def test_cross_unit_guard_and_cache(tmp_path, monkeypatch):
    compiler = u._find_host_clang()
    cache = {}
    partition = u._alpine_units
    monkeypatch.setattr(u, "_alpine_units", lambda s: partition(s, group_size=1))

    def run(text, name, objects):
        return u._compile_and_exec(compiler, text, tmp_path, name, objects=objects)

    reference = run(SOURCE, "whole", None)
    assert reference[0]["harden_error"] == -15 and reference[1] == b"2:9"
    assert run(SOURCE, "split", cache) == reference and len(cache) == 4
    changed = SOURCE.replace("    9\n", "    7\n")
    assert run(changed, "image", cache)[1] == b"2:7" and len(cache) == 5
    instruction = changed.replace("steps > 1", "steps > 2")
    assert run(instruction, "code", cache)[0]["harden_error"] == 0 and len(cache) == 6


@pytest.mark.parametrize("extra", ["static int another_guard;", "static _Thread_local int local;"])
def test_decline_unknown_shared_storage(extra):
    with pytest.raises(ValueError, match="mutable"):
        list(u._alpine_units(extra + "\n" + SOURCE))
