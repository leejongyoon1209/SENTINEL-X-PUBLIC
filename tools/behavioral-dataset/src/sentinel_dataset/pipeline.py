from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from feature_service.config import Settings
from feature_service.models import FeatureSnapshot
from feature_service.processor import AuthenticationFeatureProcessor
from feature_service.state import OfflineAuthenticationStateStore


@dataclass(frozen=True)
class PipelineResult:
    snapshots: list[FeatureSnapshot]
    invalid_events: int
    skipped_events: int


def canonical_settings() -> Settings:
    return Settings(
        KAFKA_BOOTSTRAP_SERVERS="offline:9092",
        KAFKA_CLIENT_ID="behavioral-dataset",
        KAFKA_CONSUMER_GROUP="behavioral-dataset",
        REDIS_HOST="offline",
        REDIS_PORT=6379,
        REDIS_PASSWORD="offline-not-used",
        REDIS_DATABASE=0,
        SENTINEL_FEATURE_CONSUMER_ENABLED=False,
    )


def process_events(events: Iterable[dict[str, object]]) -> PipelineResult:
    settings = canonical_settings()
    processor = AuthenticationFeatureProcessor(
        settings, OfflineAuthenticationStateStore(settings.feature_window_seconds)
    )
    snapshots: list[FeatureSnapshot] = []
    invalid = 0
    skipped = 0
    for raw in events:
        occurred = datetime.fromisoformat(str(raw["occurred_at"]))
        if occurred.tzinfo is None:
            invalid += 1
            continue
        outcome = processor.process(raw, processing_time=occurred.astimezone(UTC))
        if outcome.snapshot is None:
            skipped += 1
        else:
            snapshots.append(outcome.snapshot)
    processor.close()
    return PipelineResult(snapshots, invalid, skipped)
