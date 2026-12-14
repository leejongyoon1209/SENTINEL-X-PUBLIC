from collections import defaultdict
from collections.abc import Iterable

import numpy as np

from .data import AttackEpisodeRecord, FloatArray, IntArray, SequenceDataset
from .metrics import EpisodeMetrics, sequence_metrics

TEST_SPLITS = {
    "TEST_A_FUTURE_BENIGN": ("TEST_FUTURE_BENIGN",),
    "TEST_B_UNSEEN_TENANT_BENIGN": ("TEST_HOLDOUT_BENIGN",),
    "TEST_C_HARD_NEGATIVE_BENIGN": ("TEST_HARD_NEGATIVE",),
    "TEST_D_KNOWN_CREDENTIAL_STUFFING": ("TEST_KNOWN",),
    "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING": (
        "TEST_EVASION_SEEN_TENANT",
        "TEST_EVASION_HOLDOUT_TENANT",
    ),
}


def indexes_for(dataset: SequenceDataset, splits: Iterable[str]) -> IntArray:
    choices = tuple(splits)
    return np.flatnonzero(np.isin(dataset.evaluation_splits, choices)).astype(np.int64)


def evaluate_sequence_sets(
    dataset: SequenceDataset, scores: FloatArray, threshold: float
) -> dict[str, object]:
    if len(scores) != len(dataset.sequence_ids):
        raise ValueError("evaluation scores must cover every frozen sequence")
    result: dict[str, object] = {}
    selected: dict[str, IntArray] = {}
    for name, splits in TEST_SPLITS.items():
        indexes = indexes_for(dataset, splits)
        selected[name] = indexes
        labels = np.asarray(
            [0 if "BENIGN" in name else 1] * len(indexes), dtype=np.int64
        )
        result[name] = sequence_metrics(labels, scores[indexes], threshold).payload()
    benign = np.concatenate(
        [
            selected["TEST_A_FUTURE_BENIGN"],
            selected["TEST_B_UNSEEN_TENANT_BENIGN"],
            selected["TEST_C_HARD_NEGATIVE_BENIGN"],
        ]
    )
    known = selected["TEST_D_KNOWN_CREDENTIAL_STUFFING"]
    evasion = selected["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"]
    result["KNOWN_VS_ALL_BENIGN"] = _paired_metrics(benign, known, scores, threshold)
    result["EVASION_VS_ALL_BENIGN"] = _paired_metrics(benign, evasion, scores, threshold)
    result["OVERALL"] = _paired_metrics(
        benign, np.concatenate((known, evasion)), scores, threshold
    )
    result["CONDITION_BREAKDOWN"] = condition_breakdown(dataset, scores, threshold)
    return result


def _paired_metrics(
    benign: IntArray,
    attack: IntArray,
    scores: FloatArray,
    threshold: float,
) -> dict[str, object]:
    indexes = np.concatenate((benign, attack))
    labels = np.concatenate(
        (np.zeros(len(benign), dtype=np.int64), np.ones(len(attack), dtype=np.int64))
    )
    return sequence_metrics(labels, scores[indexes], threshold).payload()


def condition_breakdown(
    dataset: SequenceDataset, scores: FloatArray, threshold: float
) -> dict[str, object]:
    result: dict[str, object] = {}
    conditions = sorted(
        {str(value) for value in dataset.condition_ids if value is not None}
    )
    for condition in conditions:
        indexes = np.flatnonzero(
            np.asarray([str(value) == condition for value in dataset.condition_ids])
        )
        if len(indexes) == 0:
            continue
        alerts = int(np.sum(scores[indexes] >= threshold))
        result[condition] = {
            "sequence_count": len(indexes),
            "alerts": alerts,
            "alert_rate": alerts / len(indexes),
        }
    return result


def evaluate_episode_sets(
    dataset: SequenceDataset,
    scores: FloatArray,
    threshold: float,
    episodes: tuple[AttackEpisodeRecord, ...],
) -> dict[str, object]:
    result: dict[str, object] = {}
    groups = {
        "TEST_D_KNOWN_CREDENTIAL_STUFFING": "KNOWN",
        "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING": "RULE_EVASION",
    }
    by_tenant: dict[str, IntArray] = {
        tenant: np.flatnonzero(dataset.tenant_ids == tenant).astype(np.int64)
        for tenant in np.unique(dataset.tenant_ids)
    }
    for name, benchmark_class in groups.items():
        selected = [episode for episode in episodes if episode.benchmark_class == benchmark_class]
        delays: list[float] = []
        detected = 0
        for episode in selected:
            tenant_indexes = by_tenant.get(episode.tenant_id, np.empty(0, dtype=np.int64))
            candidate_mask = (
                (dataset.window_ends[tenant_indexes] > episode.attack_start)
                & (dataset.window_ends[tenant_indexes] <= episode.attribution_end)
            )
            candidates = tenant_indexes[candidate_mask]
            alerts = candidates[scores[candidates] >= threshold]
            if len(alerts):
                detected += 1
                earliest = np.min(dataset.window_ends[alerts])
                delay = (earliest - episode.attack_start) / np.timedelta64(1, "s")
                delays.append(max(0.0, float(delay)))
        total = len(selected)
        result[name] = EpisodeMetrics(
            episode_count=total,
            detected_episodes=detected,
            episode_detection_rate=detected / total if total else 0.0,
            missed_episode_rate=(total - detected) / total if total else 0.0,
            mean_detection_delay_seconds=float(np.mean(delays)) if delays else None,
            median_detection_delay_seconds=float(np.median(delays)) if delays else None,
        ).payload()
    return result


def explanation_summary(
    dataset: SequenceDataset,
    scores: FloatArray,
    feature_contributions: FloatArray,
    temporal_contributions: FloatArray,
    threshold: float,
    model_name: str,
) -> dict[str, object]:
    attack_indexes = indexes_for(
        dataset,
        ("TEST_KNOWN", "TEST_EVASION_SEEN_TENANT", "TEST_EVASION_HOLDOUT_TENANT"),
    )
    alerted = attack_indexes[scores[attack_indexes] >= threshold]
    if len(alerted) == 0:
        return {
            "kind": "no_detected_attack_sequence",
            "attention_is_explanation": False,
            "temporal_profile_scope": "not_available_without_alerts",
            "temporal_error_profile": [],
            "top_features": [],
        }
    averages = np.mean(feature_contributions[alerted], axis=0)
    temporal_averages = np.mean(temporal_contributions[alerted], axis=0)
    order = np.argsort(averages)[::-1]
    kind = (
        "standardized_behavioral_deviation_not_model_attribution"
        if model_name == "isolation_forest"
        else "per_feature_reconstruction_error"
    )
    return {
        "kind": kind,
        "attention_is_explanation": False,
        "temporal_profile_scope": (
            "final_window_only" if temporal_contributions.shape[1] == 1 else "full_sequence"
        ),
        "temporal_error_profile": [float(value) for value in temporal_averages],
        "top_features": [
            {"feature": dataset.feature_names[index], "mean_contribution": float(averages[index])}
            for index in order[: min(5, len(order))]
        ],
    }


def aggregate_episode_metrics(values: list[EpisodeMetrics]) -> dict[str, float | None]:
    if not values:
        return {}
    grouped: dict[str, list[float]] = defaultdict(list)
    for value in values:
        grouped["episode_detection_rate"].append(value.episode_detection_rate)
        if value.mean_detection_delay_seconds is not None:
            grouped["mean_detection_delay_seconds"].append(
                value.mean_detection_delay_seconds
            )
    return {
        f"{name}_{stat}": float(function(items))
        for name, items in grouped.items()
        for stat, function in (("mean", np.mean), ("std", np.std))
    }
