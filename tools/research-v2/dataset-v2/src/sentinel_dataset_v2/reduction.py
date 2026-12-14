"""Scoped reducer interface; coverage is supplied by a trusted reconciler, not inferred.

No authoritative runtime coverage adapter is shipped. Synthetic providers test
this boundary only. A digest or an OBSERVED flag does not authenticate a witness.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime

from .canonical import canonical_sha256, format_utc
from .constants import Availability, ViewType
from .sealed import require
from .telemetry import CanonicalTelemetryEvent


@dataclass(frozen=True)
class FeatureValue:
    value: float | int | None
    state: Availability
    reason: str
    evidence_sha256: str | None = None

    def validate(self) -> None:
        if self.state == Availability.OBSERVED_EMPTY:
            require(type(self.value) in {int, float} and self.value == 0, "EMPTY_VALUE_NOT_ZERO")
        elif self.state == Availability.OBSERVED:
            require(
                self.value is not None
                and type(self.value) in {int, float}
                and math.isfinite(self.value),
                "INVALID_OBSERVED_VALUE",
            )
        else:
            require(self.value is None, "MISSING_VALUE_NOT_NULL")


@dataclass(frozen=True)
class ReductionSlot:
    source: str
    events: tuple[CanonicalTelemetryEvent, ...]
    start: datetime
    end: datetime
    cutoff: datetime
    scope: str
    tenant: str | None
    view: ViewType
    account_epoch: tuple[str, str]
    applicability: str
    view_entity_key: str | None = None

    def identities(self) -> tuple[tuple[str, str, str], ...]:
        return tuple(
            sorted((e.telemetry_source, e.event_id, e.source_payload_sha256) for e in self.events)
        )

    def binding(self) -> str:
        return canonical_sha256(
            {
                "source": self.source,
                "start": format_utc(self.start),
                "end": format_utc(self.end),
                "cutoff": format_utc(self.cutoff),
                "scope": self.scope,
                "tenant": self.tenant,
                "view": self.view.value,
                "account_epoch": self.account_epoch,
                "applicability": self.applicability,
                "view_entity_key": self.view_entity_key,
            }
        )


@dataclass(frozen=True)
class ReconciledCoverage:
    """Result of external as-of reconciliation, NOT a standalone proof format.

    The injecting application must establish authority/custody and required-field
    accounting. Matching these local bindings alone cannot establish authenticity.
    """

    binding: str
    identities: tuple[tuple[str, str, str], ...]
    state: Availability
    evidence_sha256: str
    sampler_support_complete: bool = False
