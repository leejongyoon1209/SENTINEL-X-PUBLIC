from collections import Counter
from collections.abc import Iterable
from statistics import fmean, pstdev

from feature_service.models import FeatureSnapshot

from .audit import FEATURES


def _value(snapshot: FeatureSnapshot, feature: str) -> float:
    source = snapshot.source_features.model_dump()
    tenant = snapshot.tenant_features.model_dump()
    return float(source[feature] if feature in source else tenant[feature])


def _summary(values: list[float]) -> dict[str, float]:
    if not values:
        return {
            "count": 0,
            "mean": 0,
            "std": 0,
            "p05": 0,
            "p50": 0,
            "p95": 0,
            "zero_fraction": 0,
            "missing_fraction": 0,
        }
    ordered = sorted(values)
    return {
        "count": float(len(values)),
        "mean": fmean(values),
        "std": pstdev(values),
        "p05": ordered[int((len(ordered) - 1) * 0.05)],
        "p50": ordered[int((len(ordered) - 1) * 0.50)],
        "p95": ordered[int((len(ordered) - 1) * 0.95)],
        "zero_fraction": sum(value == 0 for value in values) / len(values),
        "missing_fraction": 0,
    }


def distribution_audit(
    snapshots: Iterable[FeatureSnapshot], groups_by_event: dict[str, str]
) -> dict[str, dict[str, dict[str, float]]]:
    grouped: dict[str, dict[str, list[float]]] = {}
    for snapshot in snapshots:
        group = groups_by_event.get(str(snapshot.source_event_id), "TRAIN_BENIGN")
        for feature in FEATURES:
            grouped.setdefault(group, {}).setdefault(feature, []).append(_value(snapshot, feature))
    return {
        group: {feature: _summary(values) for feature, values in sorted(features.items())}
        for group, features in sorted(grouped.items())
    }


def _best_stump(positive: list[float], negative: list[float]) -> dict[str, float | str]:
    values = sorted(set(positive + negative))
    if not values or not positive or not negative:
        return {"balanced_accuracy": 0.5, "threshold": 0.0, "direction": "NONE"}
    candidates = [values[0] - 1, *values, values[-1] + 1]
    best = (0.5, candidates[0], "GE")
    for threshold in candidates:
        for direction in ("GE", "LE"):
            positive_hits = sum(
                value >= threshold if direction == "GE" else value <= threshold
                for value in positive
            )
            negative_hits = sum(
                value < threshold if direction == "GE" else value > threshold
                for value in negative
            )
            score = 0.5 * (
                positive_hits / len(positive) + negative_hits / len(negative)
            )
            if score > best[0]:
                best = (score, threshold, direction)
    return {"balanced_accuracy": best[0], "threshold": best[1], "direction": best[2]}


def shortcut_audit(
    snapshots: Iterable[FeatureSnapshot], groups_by_event: dict[str, str]
) -> dict[str, object]:
    rows = list(snapshots)
    evasion = [
        snapshot
        for snapshot in rows
        if groups_by_event.get(str(snapshot.source_event_id)) == "TEST_EVASION"
    ]
    comparison = [
        snapshot
        for snapshot in rows
        if groups_by_event.get(str(snapshot.source_event_id), "TRAIN_BENIGN")
        in {"TRAIN_BENIGN", "TEST_HARD_NEGATIVE"}
    ]
    stumps = {
        feature: _best_stump(
            [_value(snapshot, feature) for snapshot in evasion],
            [_value(snapshot, feature) for snapshot in comparison],
        )
        for feature in FEATURES
    }
    maximum = max(
        (float(result["balanced_accuracy"]) for result in stumps.values()), default=0.5
    )
    group_counts = Counter(groups_by_event.get(str(row.source_event_id), "TRAIN_BENIGN") for row in rows)
    return {
        "diagnostic_only": True,
        "method": "exhaustive single-feature decision stump balanced accuracy",
        "groups": dict(sorted(group_counts.items())),
        "features": stumps,
        "maximum_balanced_accuracy": maximum,
        "critical_review_required": maximum >= 0.98,
        "ml_performance_claim": False,
    }
