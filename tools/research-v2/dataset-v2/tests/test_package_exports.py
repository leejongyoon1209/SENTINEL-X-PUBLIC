"""Lazy public reader exports preserve the original API and exact class identity."""
from __future__ import annotations

import pytest

import sentinel_dataset_v2 as package
from sentinel_dataset_v2 import telemetry


def test_public_reader_exports_are_the_same_objects() -> None:
    for name in ("CanonicalTelemetryEvent", "read_canonical_event", "read_canonical_events"):
        assert getattr(package, name) is getattr(telemetry, name)
        assert name in package.__all__ and name in dir(package)
    with pytest.raises(AttributeError):
        _ = package.unknown_export
