from dataclasses import dataclass
from datetime import datetime, timedelta

from .canonical import normalize_utc
from .constants import (
    ALLOWED_TARGET_LATENESS_SECONDS,
    BUCKET_SECONDS,
    CONTEXT_BUCKETS,
    CONTEXT_SECONDS,
    TARGET_SECONDS,
)


@dataclass(frozen=True)
class OpportunityTimes:
    context_start: datetime
    context_end: datetime
    decision_time: datetime
    target_start: datetime
    target_end: datetime
    forecast_fixed_time: datetime
    score_available_time: datetime

    @classmethod
    def from_decision_time(cls, decision_time: datetime) -> "OpportunityTimes":
        decision = normalize_utc(decision_time)
        if decision.second or decision.microsecond or decision.timestamp() % BUCKET_SECONDS:
            raise ValueError("decision_time must align to a 60-second UTC bucket boundary")
        target_end = decision + timedelta(seconds=TARGET_SECONDS)
        return cls(
            context_start=decision - timedelta(seconds=CONTEXT_SECONDS),
            context_end=decision,
            decision_time=decision,
            target_start=decision,
            target_end=target_end,
            forecast_fixed_time=decision,
            score_available_time=target_end + timedelta(seconds=ALLOWED_TARGET_LATENESS_SECONDS),
        )

    def context_bucket_starts(self) -> tuple[datetime, ...]:
        return tuple(
            self.context_start + timedelta(seconds=BUCKET_SECONDS * index)
            for index in range(CONTEXT_BUCKETS)
        )

    def validate(self) -> None:
        expected = OpportunityTimes.from_decision_time(self.decision_time)
        if self != expected:
            raise ValueError("opportunity timestamps violate the frozen causal time contract")
        if self.context_end > self.target_start:
            raise ValueError("model-visible context overlaps the target")

    def context_event_available(self, event_time: datetime, ingest_time: datetime) -> bool:
        event = normalize_utc(event_time)
        ingest = normalize_utc(ingest_time)
        return self.context_start <= event < self.context_end and ingest <= self.decision_time

    def target_event_available(self, event_time: datetime, ingest_time: datetime) -> bool:
        event = normalize_utc(event_time)
        ingest = normalize_utc(ingest_time)
        return self.target_start <= event < self.target_end and ingest <= self.score_available_time


def half_open_overlap_seconds(
    left_start: datetime,
    left_end: datetime,
    right_start: datetime,
    right_end: datetime,
) -> float:
    left_start_utc = normalize_utc(left_start)
    left_end_utc = normalize_utc(left_end)
    right_start_utc = normalize_utc(right_start)
    right_end_utc = normalize_utc(right_end)
    if left_start_utc >= left_end_utc or right_start_utc >= right_end_utc:
        raise ValueError("interval start must be before interval end")
    start = max(left_start_utc, right_start_utc)
    end = min(left_end_utc, right_end_utc)
    return max(0.0, (end - start).total_seconds())
