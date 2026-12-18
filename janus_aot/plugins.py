"""JANUS-AOT Sprint 90: Plugin Entry-Point Discovery (`janus_aot.lifters` and `janus_aot.shims`) (T059).

Uses Python stdlib `importlib.metadata.entry_points` to discover external third-party
ISA lifters and OS/driver ABI shims implementing the versioned `PLUGIN_ABI_VERSION = 1`
protocol, with fault-isolated loading so broken third-party plugins emit warnings
without disrupting built-in JANUS-AOT lifters.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
from importlib.metadata import EntryPoint, entry_points
import logging
from typing import Any, Dict, Iterable, List, Optional, Protocol, runtime_checkable

PLUGIN_ABI_VERSION = 1
LIFTER_ENTRY_POINT_GROUP = "janus_aot.lifters"
SHIM_ENTRY_POINT_GROUP = "janus_aot.shims"

logger = logging.getLogger("janus_aot.plugins")


@runtime_checkable
class LifterPlugin(Protocol):
    """Versioned protocol for third-party ISA lifter plugins."""

    plugin_abi_version: int
    isa_key: str

    def lift(self, driver: Any, *, prefix: Optional[str] = None, strict: bool = True) -> Any: ...


@runtime_checkable
class ShimPlugin(Protocol):
    """Versioned protocol for third-party target OS / ABI shim plugins."""

    plugin_abi_version: int
    shim_key: str

    def emit_shim(self, context: Dict[str, Any]) -> str: ...


@dataclass(frozen=True)
class LoadedPluginRecord:
    group: str
    name: str
    key: str
    abi_version: int
    plugin: Any


@dataclass(frozen=True)
class PluginDiscoveryReport:
    lifters: Dict[str, LoadedPluginRecord]
    shims: Dict[str, LoadedPluginRecord]
    warnings: List[str]


def _iter_group_eps(group: str, override_eps: Optional[Iterable[EntryPoint]] = None) -> Iterable[EntryPoint]:
    if override_eps is not None:
        return override_eps
    eps = entry_points()
    if hasattr(eps, "select"):
        return eps.select(group=group)
    return eps.get(group, ())  # type: ignore[return-value]


def _validate_and_instantiate(
    ep: EntryPoint,
    group: str,
    expected_protocol: type,
    key_attr: str,
    warnings: List[str],
) -> Optional[LoadedPluginRecord]:
    try:
        loaded = ep.load()
        instance = loaded() if isinstance(loaded, type) else loaded
    except Exception as exc:
        msg = f"Failed to load plugin {group}:{ep.name}: {type(exc).__name__}: {exc}"
        logger.warning(msg)
        warnings.append(msg)
        return None

    abi = getattr(instance, "plugin_abi_version", None)
    if abi != PLUGIN_ABI_VERSION:
        msg = (
            f"Rejected plugin {group}:{ep.name}: plugin_abi_version={abi!r} "
            f"(expected {PLUGIN_ABI_VERSION})"
        )
        logger.warning(msg)
        warnings.append(msg)
        return None

    if not isinstance(instance, expected_protocol):
        msg = f"Rejected plugin {group}:{ep.name}: does not satisfy {expected_protocol.__name__}"
        logger.warning(msg)
        warnings.append(msg)
        return None

    key = str(getattr(instance, key_attr, "")).strip()
    if not key:
        msg = f"Rejected plugin {group}:{ep.name}: empty {key_attr}"
        logger.warning(msg)
        warnings.append(msg)
        return None

    return LoadedPluginRecord(
        group=group,
        name=ep.name,
        key=key,
        abi_version=int(abi),
        plugin=instance,
    )


def discover_plugins(
    *,
    lifter_entry_points: Optional[Iterable[EntryPoint]] = None,
    shim_entry_points: Optional[Iterable[EntryPoint]] = None,
) -> PluginDiscoveryReport:
    """Discover and validate all installed lifter and shim plugins with fault isolation."""
    lifters: Dict[str, LoadedPluginRecord] = {}
    shims: Dict[str, LoadedPluginRecord] = {}
    warnings: List[str] = []

    for ep in _iter_group_eps(LIFTER_ENTRY_POINT_GROUP, lifter_entry_points):
        rec = _validate_and_instantiate(ep, LIFTER_ENTRY_POINT_GROUP, LifterPlugin, "isa_key", warnings)
        if rec is not None:
            lifters[rec.key] = rec

    for ep in _iter_group_eps(SHIM_ENTRY_POINT_GROUP, shim_entry_points):
        rec = _validate_and_instantiate(ep, SHIM_ENTRY_POINT_GROUP, ShimPlugin, "shim_key", warnings)
        if rec is not None:
            shims[rec.key] = rec

    return PluginDiscoveryReport(lifters=lifters, shims=shims, warnings=warnings)


class Pi32v2LifterPlugin:
    """Built-in reference LifterPlugin for Zhuhai JieLi Pi32v2 (EM_PI32V2 = 0xF1)."""

    plugin_abi_version: int = PLUGIN_ABI_VERSION
    isa_key: str = "pi32v2"

    def lift(self, driver: Any, *, prefix: Optional[str] = None, strict: bool = True) -> Any:
        from .lift_pi32v2 import lift_pi32v2_driver

        res, _ = lift_pi32v2_driver(driver, prefix=prefix or "pi32", strict=strict)
        return res


__all__ = [
    "LIFTER_ENTRY_POINT_GROUP",
    "LifterPlugin",
    "LoadedPluginRecord",
    "PLUGIN_ABI_VERSION",
    "Pi32v2LifterPlugin",
    "PluginDiscoveryReport",
    "SHIM_ENTRY_POINT_GROUP",
    "ShimPlugin",
    "discover_plugins",
]
