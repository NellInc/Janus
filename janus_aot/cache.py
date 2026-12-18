"""JANUS-AOT Sprint 89: Content-Addressed Incremental Per-Function Lift Cache (T052).

Caches lifted per-function C, metadata (call edges, flag summary, `#line` count),
and optional compiled `.o` artifacts under `.janus-cache/v1/<key[:2]>/<key>.*`.

Key specification:
    SHA256(janus_version | isa_id | lifter_file_sha256 | harden_flags | opt_flags |
           fn_va | reloc_fingerprint | raw_fn_bytes)
    (+ `clang_version | target_triple` for cached `.o` objects)

Supports `--no-cache` clean reproducibility bypass and atomic write-then-rename.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    bypasses: int = 0
    writes: int = 0

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return (self.hits / total) if total else 0.0


@dataclass(frozen=True)
class CachedFunctionEntry:
    cache_key: str
    c_source: str
    meta: Dict[str, Any]
    from_cache: bool


def compute_function_cache_key(
    *,
    isa_id: str,
    lifter_file_sha256: str,
    harden_flags: str,
    opt_flags: str,
    fn_va: int,
    reloc_fingerprint: str,
    raw_fn_bytes: bytes,
    janus_version: str = __version__,
) -> str:
    """Compute the deterministic content-addressed SHA-256 key for one lifted function."""
    h = hashlib.sha256()
    parts = (
        janus_version.encode("utf-8"),
        isa_id.encode("utf-8"),
        lifter_file_sha256.encode("utf-8"),
        harden_flags.encode("utf-8"),
        opt_flags.encode("utf-8"),
        f"0x{fn_va:016x}".encode("ascii"),
        reloc_fingerprint.encode("utf-8"),
        raw_fn_bytes,
    )
    for p in parts:
        h.update(len(p).to_bytes(8, "little"))
        h.update(p)
    return h.hexdigest()


def compute_object_cache_key(
    fn_cache_key: str,
    *,
    clang_version: str,
    target_triple: str,
) -> str:
    """Extend a function lift key with compiler version and target triple for `.o` caching."""
    h = hashlib.sha256()
    for s in (fn_cache_key, clang_version, target_triple):
        b = s.encode("utf-8")
        h.update(len(b).to_bytes(8, "little"))
        h.update(b)
    return h.hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_write_bytes(dst: Path, payload: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".janus_tmp_", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
        os.replace(tmp_name, dst)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class FunctionLiftCache:
    """Disk-backed content-addressed cache rooted at `<root>/.janus-cache/v1/`."""

    def __init__(self, cache_root: Path | str = Path(".janus-cache"), enabled: bool = True) -> None:
        self.root = Path(cache_root) / "v1"
        self.enabled = bool(enabled)
        self.stats = CacheStats()

    def _entry_paths(self, key: str) -> Tuple[Path, Path]:
        shard = self.root / key[:2]
        return shard / f"{key}.c", shard / f"{key}.meta.json"

    def _obj_path(self, obj_key: str) -> Path:
        return self.root / obj_key[:2] / f"{obj_key}.o"

    def get(self, key: str) -> Optional[CachedFunctionEntry]:
        if not self.enabled:
            self.stats.bypasses += 1
            return None
        c_path, m_path = self._entry_paths(key)
        if not (c_path.is_file() and m_path.is_file()):
            self.stats.misses += 1
            return None
        try:
            meta = json.loads(m_path.read_text(encoding="utf-8"))
            c_src = c_path.read_text(encoding="utf-8")
            if meta.get("cache_key") != key:
                self.stats.misses += 1
                return None
            self.stats.hits += 1
            return CachedFunctionEntry(cache_key=key, c_source=c_src, meta=meta, from_cache=True)
        except (OSError, json.JSONDecodeError):
            self.stats.misses += 1
            return None

    def put(self, key: str, c_source: str, meta: Optional[Dict[str, Any]] = None) -> CachedFunctionEntry:
        payload_meta = dict(meta or {})
        payload_meta["cache_key"] = key
        payload_meta.setdefault("janus_version", __version__)
        if self.enabled:
            c_path, m_path = self._entry_paths(key)
            _atomic_write_bytes(c_path, c_source.encode("utf-8"))
            _atomic_write_bytes(m_path, json.dumps(payload_meta, sort_keys=True, indent=2).encode("utf-8"))
            self.stats.writes += 1
        return CachedFunctionEntry(cache_key=key, c_source=c_source, meta=payload_meta, from_cache=False)

    def get_or_lift(
        self,
        *,
        isa_id: str,
        lifter_file_sha256: str,
        harden_flags: str,
        opt_flags: str,
        fn_va: int,
        reloc_fingerprint: str,
        raw_fn_bytes: bytes,
        lift_fn: Callable[[], Tuple[str, Dict[str, Any]]],
    ) -> CachedFunctionEntry:
        key = compute_function_cache_key(
            isa_id=isa_id,
            lifter_file_sha256=lifter_file_sha256,
            harden_flags=harden_flags,
            opt_flags=opt_flags,
            fn_va=fn_va,
            reloc_fingerprint=reloc_fingerprint,
            raw_fn_bytes=raw_fn_bytes,
        )
        hit = self.get(key)
        if hit is not None:
            return hit
        c_src, meta = lift_fn()
        return self.put(key, c_src, meta)

    def get_object(self, obj_key: str) -> Optional[bytes]:
        if not self.enabled:
            return None
        p = self._obj_path(obj_key)
        return p.read_bytes() if p.is_file() else None

    def put_object(self, obj_key: str, obj_bytes: bytes) -> Path:
        p = self._obj_path(obj_key)
        if self.enabled:
            _atomic_write_bytes(p, obj_bytes)
        return p


__all__ = [
    "CacheStats",
    "CachedFunctionEntry",
    "FunctionLiftCache",
    "compute_function_cache_key",
    "compute_object_cache_key",
    "file_sha256",
]
