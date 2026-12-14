"""SENTINEL-X Research v2 Dataset foundation."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

from .constants import (
    DATASET_NAME,
    DATASET_PROTOCOL_VERSION,
    OPPORTUNITY_CONTRACT_VERSION,
    PRIMARY_ATTACK_CONDITIONS,
    PRIMARY_TELEMETRY_SOURCES,
    REPRESENTATION_VERSION,
    SCHEMA_BUNDLE_VERSION,
)

if TYPE_CHECKING:
    from .telemetry import CanonicalTelemetryEvent, read_canonical_event, read_canonical_events


def __getattr__(name: str) -> Any:
    # Canonical serialization is also imported by spawn workers. Loading a
    # telemetry reader/JSON Schema stack is parent-only work, not child startup.
    if name not in {"CanonicalTelemetryEvent", "read_canonical_event", "read_canonical_events"}:
        raise AttributeError(name)
    value = getattr(import_module(".telemetry", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))

__all__ = [
    "DATASET_NAME",
    "DATASET_PROTOCOL_VERSION",
    "OPPORTUNITY_CONTRACT_VERSION",
    "PRIMARY_ATTACK_CONDITIONS",
    "PRIMARY_TELEMETRY_SOURCES",
    "REPRESENTATION_VERSION",
    "SCHEMA_BUNDLE_VERSION",
    "CanonicalTelemetryEvent",
    "read_canonical_event",
    "read_canonical_events",
]
