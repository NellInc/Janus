"""Fast verification test for unmodified upstream Alpine Linux v3.25 shared
library `libsqlite3.so.3.54.1` (SQLite 3.54.1 SQL engine, aarch64).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_sqlite3_so_exec import EXPECTED_SQLITE_RESULT, verify_upstream_sqlite3_so


@pytest.mark.fast
def test_upstream_alpine_sqlite3_shared_library_sql_end_to_end() -> None:
    res = verify_upstream_sqlite3_so()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["export_count"] >= 350
    assert res["insn_count"] >= 300000
    assert res["sql_output"] == EXPECTED_SQLITE_RESULT
    assert res["controls"]["bad_sql_rejected"]
    assert res["controls"]["mutation_caught"]
