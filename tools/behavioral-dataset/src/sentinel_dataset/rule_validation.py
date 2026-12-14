from collections.abc import Iterable
from datetime import timedelta
from functools import lru_cache
from hashlib import sha256

from detection_service.config import Settings as DetectionSettings
from detection_service.detector import CredentialStuffingDetector
from detection_service.models import FeatureSnapshot as DetectionFeatureSnapshot
from feature_service.models import FeatureSnapshot

from .benchmark_models import AttackEpisode, BenchmarkClass, RuleValidation
from .builder import stable_json
from .pipeline import process_events


@lru_cache(maxsize=1)
def canonical_detector_settings() -> DetectionSettings:
    return DetectionSettings(
        KAFKA_BOOTSTRAP_SERVERS="offline:9092",
        KAFKA_CLIENT_ID="behavioral-dataset-rule-validation",
        SENTINEL_DETECTION_CONSUMER_ENABLED=False,
    )


@lru_cache(maxsize=1)
def canonical_detector() -> CredentialStuffingDetector:
    return CredentialStuffingDetector(canonical_detector_settings())


def rule_configuration_hash() -> str:
    settings = canonical_detector_settings()
    rule_values = {
        key: value
        for key, value in settings.model_dump().items()
        if key.startswith(("concentrated_", "distributed_", "success_"))
    }
    return sha256(stable_json(rule_values)).hexdigest()


def matched_rules(snapshot: FeatureSnapshot) -> tuple[str, ...]:
    detector = canonical_detector()
    detection_snapshot = DetectionFeatureSnapshot.model_validate(snapshot.model_dump(mode="json"))
    return tuple(
        evaluation.rule_id.value
        for evaluation in detector.evaluate(detection_snapshot)
        if evaluation.matched
    )


def validate_episode(
    episode: AttackEpisode,
    background_events: Iterable[dict[str, object]],
) -> RuleValidation:
    context_start = episode.attack_start - timedelta(minutes=5)
    context_end = episode.attack_end + timedelta(minutes=5)
    merged = [
        event
        for event in background_events
        if context_start.isoformat() <= str(event["occurred_at"]).replace("Z", "+00:00")
        <= context_end.isoformat()
    ]
    merged.extend(event.event for event in episode.events)
    merged.sort(key=lambda event: (str(event["occurred_at"]), str(event["event_id"])))
    pipeline = process_events(merged)
    if pipeline.invalid_events or pipeline.skipped_events:
        return RuleValidation(
            episode_id=episode.episode_id,
            accepted=False,
            actual_rule_detection_count=0,
            actual_rule_ids=(),
            rule_evasion_validated=False,
            rejection_reason="GENERATION_INVARIANT_FAILURE",
        )
    return validate_episode_snapshots(episode, pipeline.snapshots)


def validate_episode_snapshots(
    episode: AttackEpisode, snapshots: Iterable[FeatureSnapshot]
) -> RuleValidation:
    context_end = episode.attack_end + timedelta(minutes=5)
    detected: list[tuple[str, ...]] = []
    for snapshot in snapshots:
        if (
            snapshot.tenant_id == episode.tenant_id
            and episode.attack_start <= snapshot.occurred_at <= context_end
        ):
            rules = matched_rules(snapshot)
            if rules:
                detected.append(rules)
    actual = tuple(sorted({rule for group in detected for rule in group}))
    if episode.condition.benchmark_class == BenchmarkClass.KNOWN:
        expected = episode.condition.expected_rule_id
        accepted = expected is not None and expected in actual
        rejection = None if accepted else "EXPECTED_RULE_DID_NOT_FIRE"
        evasion = False
    else:
        accepted = not actual
        rejection = None if accepted else "UNEXPECTED_RULE_FIRED"
        evasion = accepted
    return RuleValidation(
        episode_id=episode.episode_id,
        accepted=accepted,
        actual_rule_detection_count=len(detected),
        actual_rule_ids=actual,
        rule_evasion_validated=evasion,
        rejection_reason=rejection,
    )
