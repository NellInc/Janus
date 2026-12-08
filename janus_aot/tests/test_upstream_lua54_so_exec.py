"""Fast verification test for unmodified upstream Alpine Linux v3.25 shared
library `liblua-5.4.so.0.0.0` (Lua 5.4.9 compiler, bytecode VM, and GC).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_lua54_so_exec import EXPECTED_LUA_RESULT, verify_upstream_lua54_so


@pytest.mark.fast
def test_upstream_alpine_lua54_shared_library_vm_end_to_end() -> None:
    res = verify_upstream_lua54_so()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["export_count"] >= 150
    assert res["insn_count"] >= 35000
    assert res["script_output"] == EXPECTED_LUA_RESULT
    assert res["controls"]["syntax_error_rejected"]
    assert res["controls"]["runtime_longjmp_caught"]
    assert res["controls"]["mutation_caught"]
