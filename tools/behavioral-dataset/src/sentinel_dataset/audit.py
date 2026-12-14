from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from statistics import fmean, pstdev

from feature_service.models import FeatureSnapshot

FEATURES = (
    "auth_attempt_count_5m",
    "failed_login_count_5m",
    "successful_login_count_5m",
    "unique_accounts_attempted_5m",
    "unique_accounts_failed_5m",
    "failure_rate_5m",
    "attempt_velocity_5m",
    "tenant_auth_attempt_count_5m",
    "tenant_failed_login_count_5m",
    "tenant_successful_login_count_5m",
    "tenant_unique_failed_accounts_5m",
    "tenant_unique_failure_sources_5m",
    "tenant_failure_rate_5m",
)


@dataclass(frozen=True)
class QualityResult:
    status: str
    integrity: dict[str, int]
    distributions: dict[str, dict[str, float]]
    warnings: list[str]


def _value(snapshot: FeatureSnapshot, name: str) -> float:
    source = snapshot.source_features.model_dump()
    tenant = snapshot.tenant_features.model_dump()
    return float(source[name] if name in source else tenant[name])


def validate(snapshots: Iterable[FeatureSnapshot], expected_events: int) -> QualityResult:
    rows = list(snapshots)
    ids = [snapshot.event_id for snapshot in rows]
    source_ids = [snapshot.source_event_id for snapshot in rows]
    invalid = 0
    for snapshot in rows:
        source = snapshot.source_features
        tenant = snapshot.tenant_features
        invalid += int(source.failed_login_count_5m > source.auth_attempt_count_5m)
        invalid += int(source.successful_login_count_5m > source.auth_attempt_count_5m)
        invalid += int(source.unique_accounts_failed_5m > source.unique_accounts_attempted_5m)
        invalid += int(tenant.tenant_failed_login_count_5m > tenant.tenant_auth_attempt_count_5m)
        invalid += int(
            tenant.tenant_successful_login_count_5m > tenant.tenant_auth_attempt_count_5m
        )
    integrity = {
        "events_expected": expected_events,
        "feature_snapshots": len(rows),
        "missing_pipeline_outputs": expected_events - len(rows),
        "duplicate_feature_ids": len(ids) - len(set(ids)),
        "duplicate_source_event_ids": len(source_ids) - len(set(source_ids)),
        "logical_invariant_violations": invalid,
    }
    distributions: dict[str, dict[str, float]] = {}
    for feature in FEATURES:
        values = [_value(snapshot, feature) for snapshot in rows]
        ordered = sorted(values)
        if not values:
            continue
        distributions[feature] = {
            "min": min(values),
            "max": max(values),
            "mean": fmean(values),
            "std": pstdev(values),
            "p50": ordered[len(ordered) // 2],
            "p95": ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))],
            "zero_fraction": sum(value == 0 for value in values) / len(values),
            "missing_fraction": 0.0,
        }
    warnings: list[str] = []
    if (
        rows
        and Counter(str(snapshot.tenant_id) for snapshot in rows).most_common(1)[0][1]
        > len(rows) * 0.35
    ):
        warnings.append("one tenant contributes more than 35% of feature snapshots")
    critical = (
        sum(integrity.values()) - integrity["events_expected"] - integrity["feature_snapshots"]
    )
    return QualityResult(
        "FAIL" if critical else ("PASS_WITH_WARNINGS" if warnings else "PASS"),
        integrity,
        distributions,
        warnings,
    )
