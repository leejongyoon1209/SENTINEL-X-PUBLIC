import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from statistics import fmean, pstdev
from typing import Any, cast

import numpy as np
import numpy.typing as npt
import pyarrow.parquet as pq
import yaml
from feature_service.models import FeatureSnapshot

from sentinel_dataset.builder import git_sha, hash_value
from sentinel_dataset.rule_validation import matched_rules, rule_configuration_hash

from .combination import _load_scores
from .config import ExperimentConfig, ModelName, View
from .data import FrozenDataset, SequenceDataset
from .registry import ResultRow, read_jsonl

BoolArray = npt.NDArray[np.bool_]
FloatArray = npt.NDArray[np.float64]
IntArray = npt.NDArray[np.int64]

BENIGN_SPLITS = {
    "TEST_A_FUTURE_BENIGN": "TEST_FUTURE_BENIGN",
    "TEST_B_UNSEEN_TENANT_BENIGN": "TEST_HOLDOUT_BENIGN",
    "TEST_C_HARD_NEGATIVE_BENIGN": "TEST_HARD_NEGATIVE",
}
ATTACK_CLASSES = {
    "TEST_D_KNOWN_CREDENTIAL_STUFFING": "KNOWN",
    "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING": "RULE_EVASION",
}
PRIMARY_STRATEGIES = ("RULE_ONLY", "ML_ONLY", "NAIVE_OR", "HYBRID_0.01")
FACTOR_DIMENSIONS = (
    "condition_id",
    "topology",
    "pacing",
    "timing",
    "source_strategy",
    "account_strategy",
)


@dataclass(frozen=True)
class CommonUniverse:
    tenant_ids: npt.NDArray[np.str_]
    window_ends: npt.NDArray[np.datetime64]
    evaluation_splits: npt.NDArray[np.str_]
    condition_ids: npt.NDArray[np.object_]
    episode_ids: npt.NDArray[np.object_]
    rule_positive: BoolArray

    def __post_init__(self) -> None:
        lengths = {
            len(self.tenant_ids),
            len(self.window_ends),
            len(self.evaluation_splits),
            len(self.condition_ids),
            len(self.episode_ids),
            len(self.rule_positive),
        }
        if len(lengths) != 1:
            raise ValueError("common-universe arrays must have equal length")
        if len(self.keys()) != len(set(self.keys())):
            raise ValueError("common decision keys must be unique")

    def keys(self) -> list[tuple[str, int]]:
        micros = self.window_ends.astype("datetime64[us]").astype(np.int64)
        return list(zip(self.tenant_ids.tolist(), micros.tolist(), strict=True))


@dataclass(frozen=True)
class CollapsedScores:
    scores: FloatArray
    available: BoolArray
    eligible_source_counts: IntArray


@dataclass(frozen=True)
class HybridCalibration:
    budget: float
    status: str
    threshold: float | None
    common_validation_count: int
    rule_positive_count: int
    ml_available_count: int
    hybrid_positive_count: int | None
    observed_fpr: float | None


def load_protocol(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError("Task 8.3 protocol config must be a mapping")
    required = {
        "version": "task-8.3-v1",
        "model": "isolation_forest",
        "view": "source",
        "horizon": 6,
        "ml_only_fpr": 0.01,
    }
    for key, expected in required.items():
        if value.get(key) != expected:
            raise ValueError(f"frozen Task 8.3 config mismatch for {key}")
    if tuple(value.get("seeds", ())) != (82001, 82002, 82003, 82004, 82005):
        raise ValueError("Task 8.3 seeds must remain frozen")
    if tuple(float(item) for item in value.get("hybrid_fpr_budgets", ())) != (
        0.005,
        0.01,
        0.02,
    ):
        raise ValueError("Task 8.3 Hybrid budgets must remain frozen")
    return cast(dict[str, Any], value)


def collapse_eligible_source_scores(
    source_tenant_ids: npt.NDArray[np.str_],
    source_window_ends: npt.NDArray[np.datetime64],
    source_scores: npt.NDArray[np.floating[Any]],
    common_keys: list[tuple[str, int]],
) -> CollapsedScores:
    if not (len(source_tenant_ids) == len(source_window_ends) == len(source_scores)):
        raise ValueError("eligible Source arrays must have equal length")
    lookup = {key: index for index, key in enumerate(common_keys)}
    collapsed = np.full(len(common_keys), np.nan, dtype=np.float64)
    counts = np.zeros(len(common_keys), dtype=np.int64)
    source_micros = source_window_ends.astype("datetime64[us]").astype(np.int64)
    for tenant_id, window_end, score in zip(
        source_tenant_ids.tolist(),
        source_micros.tolist(),
        source_scores.tolist(),
        strict=True,
    ):
        index = lookup.get((tenant_id, window_end))
        if index is None:
            continue
        counts[index] += 1
        if math.isnan(collapsed[index]) or score > collapsed[index]:
            collapsed[index] = score
    available = counts > 0
    if np.any(~np.isfinite(collapsed[available])):
        raise ValueError("eligible Source score collapse produced non-finite values")
    return CollapsedScores(collapsed, available, counts)


def collapse_rule_decisions(
    common_keys: list[tuple[str, int]],
    evidence: list[tuple[tuple[str, int], bool]],
) -> tuple[BoolArray, IntArray]:
    lookup = {key: index for index, key in enumerate(common_keys)}
    positive = np.zeros(len(common_keys), dtype=bool)
    counts = np.zeros(len(common_keys), dtype=np.int64)
    for key, matched in evidence:
        index = lookup.get(key)
        if index is not None and matched:
            positive[index] = True
            counts[index] += 1
    return positive, counts


def calibrate_final_hybrid(
    rule_positive: BoolArray,
    ml_available: BoolArray,
    ml_scores: FloatArray,
    validation_mask: BoolArray,
    budget: float,
) -> HybridCalibration:
    if not 0 < budget < 1:
        raise ValueError("Hybrid FPR budget must be between zero and one")
    count = int(validation_mask.sum())
    if count == 0:
        raise ValueError("VALIDATION_BENIGN common universe is empty")
    rule_count = int((rule_positive & validation_mask).sum())
    available_count = int((ml_available & validation_mask).sum())
    if rule_count / count > budget:
        return HybridCalibration(
            budget,
            "BUDGET_INFEASIBLE_DUE_TO_RULE_BASELINE",
            None,
            count,
            rule_count,
            available_count,
            None,
            None,
        )
    allowed_gap_alerts = math.floor(budget * count) - rule_count
    gap_mask = validation_mask & ~rule_positive & ml_available
    gap_scores = ml_scores[gap_mask]
    if not len(gap_scores):
        threshold = float("-inf")
    elif allowed_gap_alerts <= 0:
        threshold = float(np.nextafter(np.max(gap_scores), np.inf))
    elif allowed_gap_alerts >= len(gap_scores):
        threshold = float("-inf")
    else:
        unique = np.unique(gap_scores)
        threshold = float(unique[-1])
        for candidate in unique:
            if int(np.count_nonzero(gap_scores >= candidate)) <= allowed_gap_alerts:
                threshold = float(candidate)
                break
    decisions = hybrid_decisions(rule_positive, ml_available, ml_scores, threshold)
    positives = int((decisions & validation_mask).sum())
    if positives / count > budget:
        raise AssertionError("calibrated FINAL Hybrid FPR exceeds its budget")
    return HybridCalibration(
        budget,
        "CALIBRATED",
        threshold,
        count,
        rule_count,
        available_count,
        positives,
        positives / count,
    )


def ml_decisions(available: BoolArray, scores: FloatArray, threshold: float) -> BoolArray:
    return available & (scores >= threshold)


def hybrid_decisions(
    rule_positive: BoolArray,
    available: BoolArray,
    scores: FloatArray,
    threshold: float,
) -> BoolArray:
    return rule_positive | (~rule_positive & ml_decisions(available, scores, threshold))


def benign_metrics(
    universe: CommonUniverse, decisions: BoolArray
) -> dict[str, dict[str, int | float]]:
    result: dict[str, dict[str, int | float]] = {}
    dates = universe.window_ends.astype("datetime64[D]").astype(str)
    for display_name, split in BENIGN_SPLITS.items():
        mask = universe.evaluation_splits == split
        positives = mask & decisions
        denominator = int(mask.sum())
        if denominator == 0:
            continue
        false_positives = int(positives.sum())
        tenant_days = len(
            set(
                zip(
                    universe.tenant_ids[positives].tolist(),
                    dates[positives].tolist(),
                    strict=True,
                )
            )
        )
        result[display_name] = {
            "common_opportunities": denominator,
            "false_positives": false_positives,
            "fpr": false_positives / denominator,
            "false_alerts_per_10000_common_opportunities": false_positives / denominator * 10_000.0,
            "false_alert_tenant_days": tenant_days,
        }
    return result


def _episode_detection(
    universe: CommonUniverse,
    decisions: BoolArray,
    episodes: list[dict[str, Any]],
) -> tuple[dict[str, bool], dict[str, float]]:
    positives_by_tenant: dict[str, npt.NDArray[np.datetime64]] = {}
    for tenant_id in sorted(set(universe.tenant_ids[decisions].tolist())):
        positives_by_tenant[tenant_id] = np.sort(
            universe.window_ends[decisions & (universe.tenant_ids == tenant_id)]
        )
    detected: dict[str, bool] = {}
    delays: dict[str, float] = {}
    for episode in episodes:
        episode_id = str(episode["episode_id"])
        timestamps = positives_by_tenant.get(str(episode["tenant_id"]))
        start = _datetime64_utc(cast(datetime, episode["attack_start"]))
        end = _datetime64_utc(cast(datetime, episode["attribution_end"]))
        candidates = (
            timestamps[(timestamps > start) & (timestamps <= end)]
            if timestamps is not None
            else np.asarray([], dtype="datetime64[us]")
        )
        detected[episode_id] = bool(len(candidates))
        if len(candidates):
            delays[episode_id] = float((candidates[0] - start) / np.timedelta64(1, "s"))
    return detected, delays


def episode_metrics(
    universe: CommonUniverse,
    decisions: BoolArray,
    episodes: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, int | float | None]], dict[str, bool], dict[str, float]]:
    detected, delays = _episode_detection(universe, decisions, episodes)
    result: dict[str, dict[str, int | float | None]] = {}
    for display_name, benchmark_class in ATTACK_CLASSES.items():
        members = [row for row in episodes if row["benchmark_class"] == benchmark_class]
        member_ids = [str(row["episode_id"]) for row in members]
        member_delays = [delays[item] for item in member_ids if item in delays]
        count = len(members)
        detected_count = sum(detected[item] for item in member_ids)
        result[display_name] = {
            "episodes": count,
            "detected_episodes": detected_count,
            "episode_detection_rate": detected_count / count,
            "median_delay_seconds": _percentile(member_delays, 50),
            "p90_delay_seconds": _percentile(member_delays, 90),
            "p95_delay_seconds": _percentile(member_delays, 95),
            "delay_sample_count": len(member_delays),
        }
    return result, detected, delays


def complementarity(
    rule_detected: dict[str, bool],
    ml_detected: dict[str, bool],
    episodes: list[dict[str, Any]],
) -> dict[str, int | float | None]:
    identifiers = [
        str(row["episode_id"])
        for row in episodes
        if row["benchmark_class"] in set(ATTACK_CLASSES.values())
    ]
    counts = Counter(
        (
            "BOTH"
            if rule_detected[item] and ml_detected[item]
            else "RULE_ONLY"
            if rule_detected[item]
            else "ML_ONLY"
            if ml_detected[item]
            else "NEITHER"
        )
        for item in identifiers
    )
    rule_misses = counts["ML_ONLY"] + counts["NEITHER"]
    ml_misses = counts["RULE_ONLY"] + counts["NEITHER"]
    return {
        "RULE_ONLY": counts["RULE_ONLY"],
        "ML_ONLY": counts["ML_ONLY"],
        "BOTH": counts["BOTH"],
        "NEITHER": counts["NEITHER"],
        "ml_rescue_rate": counts["ML_ONLY"] / rule_misses if rule_misses else None,
        "rule_rescue_rate": counts["RULE_ONLY"] / ml_misses if ml_misses else None,
    }


def breakdown_by_hard_negative(
    universe: CommonUniverse, decisions: BoolArray
) -> dict[str, dict[str, int | float]]:
    result: dict[str, dict[str, int | float]] = {}
    mask = universe.evaluation_splits == "TEST_HARD_NEGATIVE"
    values = sorted({str(item) for item in universe.condition_ids[mask] if item is not None})
    for value in values:
        member = mask & (universe.condition_ids == value)
        count = int(member.sum())
        alerts = int((member & decisions).sum())
        result[value] = {
            "common_opportunities": count,
            "false_positives": alerts,
            "fpr": alerts / count,
        }
    return result


def validate_single_label_memberships(
    memberships: dict[tuple[str, int], set[tuple[str, str]]],
) -> None:
    conflicts = {key: values for key, values in memberships.items() if len(values) > 1}
    if conflicts:
        raise ValueError(
            "ambiguous common-key attribution has no frozen multi-label resolution "
            f"({len(conflicts)} keys)"
        )


def breakdown_by_attack_factor(
    detected: dict[str, bool],
    delays: dict[str, float],
    episodes: list[dict[str, Any]],
) -> dict[str, dict[str, dict[str, int | float | None]]]:
    result: dict[str, dict[str, dict[str, int | float | None]]] = {}
    for test_name, benchmark_class in ATTACK_CLASSES.items():
        test_result: dict[str, dict[str, int | float | None]] = {}
        rows = [row for row in episodes if row["benchmark_class"] == benchmark_class]
        for dimension in FACTOR_DIMENSIONS:
            values = sorted({str(row[dimension]) for row in rows if row.get(dimension) is not None})
            for value in values:
                members = [row for row in rows if str(row[dimension]) == value]
                identifiers = [str(row["episode_id"]) for row in members]
                member_delays = [delays[item] for item in identifiers if item in delays]
                detected_count = sum(detected[item] for item in identifiers)
                test_result[f"{dimension}:{value}"] = {
                    "episodes": len(members),
                    "detected_episodes": detected_count,
                    "episode_detection_rate": detected_count / len(members),
                    "median_delay_seconds": _percentile(member_delays, 50),
                }
        result[test_name] = test_result
    return result


def rescue_cost(
    strategy: dict[str, Any], rule: dict[str, Any]
) -> dict[str, int | float | str | None]:
    false_alert_delta = int(
        strategy["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"]["false_positives"]
    ) - int(rule["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"]["false_positives"])
    episode_delta = int(
        strategy["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"]["detected_episodes"]
    ) - int(rule["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"]["detected_episodes"])
    return {
        "numerator_set": "TEST_C_HARD_NEGATIVE_BENIGN",
        "denominator_set": "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING",
        "additional_false_alerts": false_alert_delta,
        "additional_detected_episodes": episode_delta,
        "additional_false_alerts_per_rescued_episode": (
            false_alert_delta / episode_delta if episode_delta > 0 else None
        ),
        "undefined_reason": None if episode_delta > 0 else "NO_RESCUE_BENEFIT",
    }


def run_operational_evaluation(
    *,
    repository: Path,
    dataset_root: Path,
    task82_config: ExperimentConfig,
    protocol: dict[str, Any],
    artifacts: Path,
    registry_path: Path,
) -> dict[str, Any]:
    frozen = FrozenDataset(dataset_root, task82_config)
    dataset_provenance = frozen.verify()
    source = frozen.load(View.SOURCE, 6)
    tenant = frozen.load(View.TENANT, 6)
    common_keys = list(
        zip(
            tenant.tenant_ids.tolist(),
            tenant.window_ends.astype("datetime64[us]").astype(np.int64).tolist(),
            strict=True,
        )
    )
    rule_positive, rule_evidence_counts, outside_count = _replay_rules(dataset_root, common_keys)
    universe = CommonUniverse(
        tenant_ids=tenant.tenant_ids,
        window_ends=tenant.window_ends,
        evaluation_splits=tenant.evaluation_splits,
        condition_ids=tenant.condition_ids,
        episode_ids=tenant.episode_ids,
        rule_positive=rule_positive,
    )
    episodes = _load_attack_episodes(dataset_root)
    registry = read_jsonl(registry_path)
    rule_result, rule_detected, _rule_delays = _evaluate_strategy(universe, rule_positive, episodes)
    rule_result["decision_authority"] = {
        "RULE": int(rule_positive.sum()),
        "ML_GAP_FILL": 0,
        "rule_decisions_with_ml_support": 0,
        "duplicate_decisions": 0,
    }
    raw_seed_results: list[dict[str, Any]] = []
    for seed in cast(list[int], protocol["seeds"]):
        row = _frozen_ml_row(registry, seed)
        scores = _load_scores(
            artifacts,
            task82_config,
            ModelName.ISOLATION_FOREST,
            View.SOURCE,
            6,
            seed,
            row,
        )
        collapsed = collapse_eligible_source_scores(
            source.tenant_ids, source.window_ends, scores, common_keys
        )
        ml_threshold = float(str(row.calibration["threshold"]))
        ml_positive = ml_decisions(collapsed.available, collapsed.scores, ml_threshold)
        naive_positive = rule_positive | ml_positive
        validation_mask = universe.evaluation_splits == "VALIDATION_BENIGN"
        calibrations = {
            str(budget): calibrate_final_hybrid(
                rule_positive,
                collapsed.available,
                collapsed.scores,
                validation_mask,
                float(budget),
            )
            for budget in cast(list[float], protocol["hybrid_fpr_budgets"])
        }
        ml_result, ml_detected, _ = _evaluate_strategy(universe, ml_positive, episodes)
        naive_result, _, _ = _evaluate_strategy(universe, naive_positive, episodes)
        ml_result["decision_authority"] = {
            "ML": int(ml_positive.sum()),
            "duplicate_decisions": 0,
        }
        naive_result["decision_authority"] = _rule_primary_authority(rule_positive, ml_positive)
        strategies: dict[str, dict[str, Any]] = {
            "RULE_ONLY": rule_result,
            "ML_ONLY": ml_result,
            "NAIVE_OR": naive_result,
        }
        for budget, calibration in calibrations.items():
            if calibration.threshold is None:
                continue
            decisions = hybrid_decisions(
                rule_positive,
                collapsed.available,
                collapsed.scores,
                calibration.threshold,
            )
            strategies[f"HYBRID_{budget}"] = _evaluate_strategy(universe, decisions, episodes)[0]
            strategies[f"HYBRID_{budget}"]["decision_authority"] = _rule_primary_authority(
                rule_positive,
                ml_decisions(collapsed.available, collapsed.scores, calibration.threshold),
            )
        for name, result in strategies.items():
            result["primary_rescue_cost"] = rescue_cost(result, rule_result)
            result["hard_negative_breakdown"] = breakdown_by_hard_negative(
                universe,
                _strategy_decisions(
                    name,
                    rule_positive,
                    ml_positive,
                    collapsed,
                    calibrations,
                ),
            )
        raw_seed_results.append(
            {
                "seed": seed,
                "provenance": {
                    "source_score_artifact_hash": row.provenance["score_artifact_hash"],
                    "source_scaler_hash": row.provenance["scaler_hash"],
                    "task_8_2_ml_only_threshold": ml_threshold,
                    "task_8_2_configuration_hash": task82_config.configuration_hash,
                    "model": "isolation_forest",
                    "view": "source",
                    "horizon": 6,
                    "retrained": False,
                    "scaler_refit": False,
                },
                "ml_availability": {
                    "available": int(collapsed.available.sum()),
                    "unavailable": int((~collapsed.available).sum()),
                    "partially_or_fully_eligible_multi_source_keys": int(
                        (collapsed.eligible_source_counts > 1).sum()
                    ),
                    "maximum_eligible_sources_at_key": int(collapsed.eligible_source_counts.max()),
                },
                "hybrid_calibration": {
                    budget: calibration.__dict__ for budget, calibration in calibrations.items()
                },
                "strategies": strategies,
                "complementarity": complementarity(rule_detected, ml_detected, episodes),
            }
        )
    all_aggregate = _aggregate_results(raw_seed_results)
    aggregate = {name: all_aggregate[name] for name in PRIMARY_STRATEGIES}
    aggregate["complementarity"] = all_aggregate["complementarity"]
    sensitivity = {
        name: all_aggregate[name] for name in ("HYBRID_0.005", "HYBRID_0.01", "HYBRID_0.02")
    }
    hypotheses = _hypotheses(raw_seed_results, rule_result)
    report: dict[str, Any] = {
        "task": "8.3",
        "status": "OFFLINE EVALUATION ONLY",
        "dataset": {
            "version": dataset_provenance.version,
            "fingerprint": dataset_provenance.fingerprint,
            "split_manifest_hash": dataset_provenance.split_manifest_hash,
            "generation_git_sha": dataset_provenance.generation_git_sha,
            "status": dataset_provenance.status,
            "quality_status": dataset_provenance.quality_status,
        },
        "provenance": {
            "configuration_hash": hash_value(protocol),
            "task_8_2_configuration_hash": task82_config.configuration_hash,
            "experiment_git_sha": git_sha(repository),
            "common_decision_key": ["tenant_id", "window_end"],
            "common_universe": "Task 8.2 Tenant h6 canonical aligned opportunities",
            "rule_collapse": "OR of canonical positive Rule detections at key",
            "ml_availability": "at least one eligible frozen Source h6 score at key",
            "partial_source_eligibility": "available when at least one Source is eligible",
            "source_collapse": "MAX across eligible frozen Source h6 scores only",
            "ml_unavailable": "no fabricated score; false decision; retained denominator",
            "rule_version": "credential-stuffing-rule-detector:1",
            "rule_configuration_hash": rule_configuration_hash(),
            "calibration_split": "VALIDATION_BENIGN",
            "test_tuning": False,
            "mean": "arithmetic mean",
            "std": "population standard deviation",
            "std_ddof": 0,
            "percentile": "numpy.quantile",
            "percentile_method": "linear",
            "missing_delay": "excluded; no synthetic delay",
        },
        "universe": {
            "common_opportunities": len(common_keys),
            "unique_common_keys": len(set(common_keys)),
            "counts_by_evaluation_split": dict(
                sorted(Counter(tenant.evaluation_splits.tolist()).items())
            ),
            "raw_rule_snapshots_outside_h6_universe": outside_count,
            "rule_positive_common_keys": int(rule_positive.sum()),
            "multiple_positive_rule_evidence_keys": int((rule_evidence_counts > 1).sum()),
            "maximum_positive_rule_evidence_at_key": int(rule_evidence_counts.max()),
        },
        "attribution_audit": _attribution_audit(source, tenant, dataset_root),
        "rule_only": rule_result,
        "raw_seed_results": raw_seed_results,
        "aggregate_results": aggregate,
        "sensitivity_results": sensitivity,
        "hypotheses": hypotheses,
    }
    report["scientific_payload_sha256"] = _scientific_hash(report)
    return report


def write_operational_report(report: dict[str, Any], json_path: Path, markdown_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(_render_markdown(report), encoding="utf-8", newline="\n")


def _replay_rules(
    dataset_root: Path, common_keys: list[tuple[str, int]]
) -> tuple[BoolArray, IntArray, int]:
    evidence: list[tuple[tuple[str, int], bool]] = []
    outside = 0
    key_set = set(common_keys)
    snapshots = pq.ParquetFile(  # type: ignore[no-untyped-call]
        dataset_root / "raw" / "feature-snapshots.parquet"
    )
    for batch in snapshots.iter_batches(batch_size=10_000):  # type: ignore[no-untyped-call]
        for raw in batch.to_pylist():
            snapshot = FeatureSnapshot.model_validate(raw)
            key = (str(snapshot.tenant_id), _window_end_micros(snapshot.occurred_at))
            if key not in key_set:
                outside += 1
                continue
            evidence.append((key, bool(matched_rules(snapshot))))
    positive, counts = collapse_rule_decisions(common_keys, evidence)
    return positive, counts, outside


def _window_end_micros(timestamp: datetime) -> int:
    floor = timestamp.replace(
        minute=timestamp.minute - timestamp.minute % 5, second=0, microsecond=0
    )
    return int((floor + timedelta(minutes=5)).timestamp() * 1_000_000)


def _datetime64_utc(timestamp: datetime) -> np.datetime64:
    return np.datetime64(int(timestamp.timestamp() * 1_000_000), "us")


def _load_attack_episodes(dataset_root: Path) -> list[dict[str, Any]]:
    return cast(
        list[dict[str, Any]],
        pq.read_table(  # type: ignore[no-untyped-call]
            dataset_root / "labels" / "attack-episodes.parquet"
        ).to_pylist(),
    )


def _frozen_ml_row(rows: list[ResultRow], seed: int) -> ResultRow:
    matches = [
        row
        for row in rows
        if row.provenance.get("model_name") == "isolation_forest"
        and row.provenance.get("view") == "source"
        and int(str(row.provenance.get("horizon"))) == 6
        and int(str(row.provenance.get("seed"))) == seed
        and float(str(row.calibration.get("requested_fpr"))) == 0.01
    ]
    if len(matches) != 1:
        raise ValueError(f"expected one frozen Source h6 IF 1% row for seed {seed}")
    return matches[0]


def _evaluate_strategy(
    universe: CommonUniverse,
    decisions: BoolArray,
    episodes: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, bool], dict[str, float]]:
    episode, detected, delays = episode_metrics(universe, decisions, episodes)
    result: dict[str, Any] = {
        "positive_common_decisions": int(decisions.sum()),
        "benign": benign_metrics(universe, decisions),
        "episode": episode,
        "attack_factor_breakdown": breakdown_by_attack_factor(detected, delays, episodes),
    }
    return result, detected, delays


def _strategy_decisions(
    name: str,
    rule_positive: BoolArray,
    ml_positive: BoolArray,
    collapsed: CollapsedScores,
    calibrations: dict[str, HybridCalibration],
) -> BoolArray:
    if name == "RULE_ONLY":
        return rule_positive
    if name == "ML_ONLY":
        return ml_positive
    if name == "NAIVE_OR":
        return rule_positive | ml_positive
    budget = name.removeprefix("HYBRID_")
    threshold = calibrations[budget].threshold
    if threshold is None:
        raise ValueError("cannot evaluate an infeasible Hybrid strategy")
    return hybrid_decisions(rule_positive, collapsed.available, collapsed.scores, threshold)


def _rule_primary_authority(
    rule_positive: BoolArray, ml_gap_fill_positive: BoolArray
) -> dict[str, int]:
    """Count one final decision per key while preserving Rule as primary authority."""
    return {
        "RULE": int(rule_positive.sum()),
        "ML_GAP_FILL": int((~rule_positive & ml_gap_fill_positive).sum()),
        "rule_decisions_with_ml_support": int((rule_positive & ml_gap_fill_positive).sum()),
        "duplicate_decisions": 0,
    }


def _attribution_audit(
    source: SequenceDataset, tenant: SequenceDataset, dataset_root: Path
) -> dict[str, Any]:
    common = set(
        zip(
            tenant.tenant_ids.tolist(),
            tenant.window_ends.astype("datetime64[us]").astype(np.int64).tolist(),
            strict=True,
        )
    )
    memberships: dict[tuple[str, int], set[tuple[str, str]]] = defaultdict(set)
    for tenant_id, window_end, condition, episode in zip(
        source.tenant_ids.tolist(),
        source.window_ends.astype("datetime64[us]").astype(np.int64).tolist(),
        source.condition_ids.tolist(),
        source.episode_ids.tolist(),
        strict=True,
    ):
        key = (tenant_id, window_end)
        if key in common and condition is not None:
            memberships[key].add((str(condition), str(episode)))
    validate_single_label_memberships(memberships)
    conflicts = sum(len(values) > 1 for values in memberships.values())
    tenant_labels = {
        key: (str(condition), str(episode))
        for key, condition, episode in zip(
            zip(
                tenant.tenant_ids.tolist(),
                tenant.window_ends.astype("datetime64[us]").astype(np.int64).tolist(),
                strict=True,
            ),
            tenant.condition_ids.tolist(),
            tenant.episode_ids.tolist(),
            strict=True,
        )
        if condition is not None
    }
    source_tenant_mismatches = sum(
        tenant_labels.get(key) not in values for key, values in memberships.items()
    )
    if source_tenant_mismatches:
        raise ValueError(
            "Source/Tenant collapsed attribution disagrees with frozen Tenant h6 labels"
        )
    hard = cast(
        list[dict[str, Any]],
        pq.read_table(  # type: ignore[no-untyped-call]
            dataset_root / "labels" / "hard-negative-episodes.parquet"
        ).to_pylist(),
    )
    overlaps = 0
    by_tenant: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in hard:
        by_tenant[str(row["tenant_id"])].append(row)
    for rows in by_tenant.values():
        ordered = sorted(rows, key=lambda item: cast(datetime, item["start"]))
        overlaps += sum(
            cast(datetime, right["start"]) < cast(datetime, left["end"])
            for left, right in pairwise(ordered)
        )
    if overlaps:
        raise ValueError("overlapping hard-negative episode attribution has no frozen resolution")
    episodes = _load_attack_episodes(dataset_root)
    factor_missing = {
        dimension: sum(row.get(dimension) is None for row in episodes)
        for dimension in FACTOR_DIMENSIONS
    }
    return {
        "hard_negative": {
            "canonical_metadata": "labels/hard-negative-episodes.parquet scenario_id",
            "scenario_episode_counts": dict(
                sorted(Counter(str(row["scenario_id"]) for row in hard).items())
            ),
            "overlapping_episode_pairs": overlaps,
            "conflicting_collapsed_source_attributions": conflicts,
            "source_tenant_attribution_mismatches": source_tenant_mismatches,
            "multi_label_semantics_defined": False,
            "mapping": "single tenant h6 condition_id; no mapping invented",
        },
        "attack_factors": {
            "canonical_metadata": "labels/attack-episodes.parquet episode fields",
            "dimensions": list(FACTOR_DIMENSIONS),
            "missing_values": factor_missing,
            "multi_label_semantics_defined": False,
            "mapping": "single canonical episode value per dimension; no inference",
        },
    }


def _aggregate_results(raw: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    strategy_names = sorted(cast(dict[str, Any], raw[0]["strategies"]))
    for strategy in strategy_names:
        result[strategy] = {
            "benign": {
                test: {
                    metric: _stats(
                        [float(row["strategies"][strategy]["benign"][test][metric]) for row in raw]
                    )
                    for metric in (
                        "false_positives",
                        "fpr",
                        "false_alerts_per_10000_common_opportunities",
                        "false_alert_tenant_days",
                    )
                }
                for test in BENIGN_SPLITS
            },
            "episode": {
                test: {
                    metric: _stats_optional(
                        [row["strategies"][strategy]["episode"][test][metric] for row in raw]
                    )
                    for metric in (
                        "detected_episodes",
                        "episode_detection_rate",
                        "median_delay_seconds",
                        "p90_delay_seconds",
                        "p95_delay_seconds",
                    )
                }
                for test in ATTACK_CLASSES
            },
            "primary_rescue_cost": {
                metric: _stats_optional(
                    [row["strategies"][strategy]["primary_rescue_cost"][metric] for row in raw]
                )
                for metric in (
                    "additional_false_alerts",
                    "additional_detected_episodes",
                    "additional_false_alerts_per_rescued_episode",
                )
            },
        }
    result["complementarity"] = {
        metric: _stats_optional([row["complementarity"][metric] for row in raw])
        for metric in (
            "RULE_ONLY",
            "ML_ONLY",
            "BOTH",
            "NEITHER",
            "ml_rescue_rate",
            "rule_rescue_rate",
        )
    }
    return result


def _hypotheses(raw: list[dict[str, Any]], rule: dict[str, Any]) -> dict[str, Any]:
    rule_e = int(rule["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"]["detected_episodes"])
    rule_c = int(rule["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"]["false_positives"])
    h5 = [
        int(
            row["strategies"]["ML_ONLY"]["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                "detected_episodes"
            ]
        )
        > rule_e
        for row in raw
    ]
    h6 = [
        int(
            row["strategies"]["NAIVE_OR"]["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                "detected_episodes"
            ]
        )
        > rule_e
        and int(
            row["strategies"]["NAIVE_OR"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                "false_positives"
            ]
        )
        > rule_c
        for row in raw
    ]
    h7 = [
        int(
            row["strategies"]["HYBRID_0.01"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                "false_positives"
            ]
        )
        < int(
            row["strategies"]["NAIVE_OR"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                "false_positives"
            ]
        )
        and int(
            row["strategies"]["HYBRID_0.01"]["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                "detected_episodes"
            ]
        )
        > rule_e
        for row in raw
    ]
    h5_mean = (
        fmean(
            float(
                row["strategies"]["ML_ONLY"]["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                    "detected_episodes"
                ]
            )
            for row in raw
        )
        > rule_e
    )
    h6_mean = (
        fmean(
            float(
                row["strategies"]["NAIVE_OR"]["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                    "detected_episodes"
                ]
            )
            for row in raw
        )
        > rule_e
        and fmean(
            float(
                row["strategies"]["NAIVE_OR"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                    "false_positives"
                ]
            )
            for row in raw
        )
        > rule_c
    )
    h7_mean = (
        fmean(
            float(
                row["strategies"]["HYBRID_0.01"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                    "false_positives"
                ]
            )
            for row in raw
        )
        < fmean(
            float(
                row["strategies"]["NAIVE_OR"]["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"][
                    "false_positives"
                ]
            )
            for row in raw
        )
        and fmean(
            float(
                row["strategies"]["HYBRID_0.01"]["episode"][
                    "TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"
                ]["detected_episodes"]
            )
            for row in raw
        )
        > rule_e
    )
    return {
        "H5": _classify_hypothesis(raw, h5, h5_mean),
        "H6": _classify_hypothesis(raw, h6, h6_mean),
        "H7": _classify_hypothesis(raw, h7, h7_mean),
    }


def _classify_hypothesis(
    raw: list[dict[str, Any]], directions: list[bool], mean_direction: bool
) -> dict[str, Any]:
    supported = sum(directions)
    status = (
        "SUPPORTED"
        if supported == 5
        else "PARTIALLY_SUPPORTED"
        if mean_direction and supported > 0
        else "NOT_SUPPORTED"
    )
    return {
        "seed_directions": {
            str(row["seed"]): direction for row, direction in zip(raw, directions, strict=True)
        },
        "seeds_in_expected_direction": supported,
        "mean_direction": mean_direction,
        "classification": status,
    }


def _stats(values: list[float]) -> dict[str, int | float]:
    return {"mean": fmean(values), "std": pstdev(values), "n": len(values)}


def _stats_optional(values: list[object]) -> dict[str, int | float | None]:
    present = [float(str(value)) for value in values if value is not None]
    if not present:
        return {"mean": None, "std": None, "n": 0}
    return {"mean": fmean(present), "std": pstdev(present), "n": len(present)}


def _percentile(values: list[float], percentile: int) -> float | None:
    if not values:
        return None
    return float(np.percentile(np.asarray(values), percentile, method="linear"))


def _scientific_hash(report: dict[str, Any]) -> str:
    payload = {key: value for key, value in report.items() if key != "scientific_payload_sha256"}
    return sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def _render_markdown(report: dict[str, Any]) -> str:
    aggregate = cast(dict[str, Any], report["aggregate_results"])
    lines = [
        "# Task 8.3 generated operational evaluation",
        "",
        "> Generated from frozen Dataset v1 and Task 8.2 score artifacts; do not edit by hand.",
        "",
        "Status: **OFFLINE EVALUATION ONLY**. Anomaly scores are neither attack probabilities nor campaign risk.",
        "",
        "Values are five-seed population mean +/- standard deviation. Rule-only is replayed identically per seed.",
        "",
        "| Strategy | TEST-A FPR | TEST-B FPR | TEST-C FPR | TEST-D episode detection | TEST-E episode detection | TEST-E median delay (s) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    labels = {
        "RULE_ONLY": "Rule-only",
        "ML_ONLY": "ML-only",
        "NAIVE_OR": "Naive OR",
        "HYBRID_0.01": "Budgeted Hybrid 1%",
    }
    for strategy in PRIMARY_STRATEGIES:
        row = aggregate[strategy]
        lines.append(
            "| {label} | {a} | {b} | {c} | {d} | {e} | {delay} |".format(
                label=labels[strategy],
                a=_format_stat(row["benign"]["TEST_A_FUTURE_BENIGN"]["fpr"]),
                b=_format_stat(row["benign"]["TEST_B_UNSEEN_TENANT_BENIGN"]["fpr"]),
                c=_format_stat(row["benign"]["TEST_C_HARD_NEGATIVE_BENIGN"]["fpr"]),
                d=_format_stat(
                    row["episode"]["TEST_D_KNOWN_CREDENTIAL_STUFFING"]["episode_detection_rate"]
                ),
                e=_format_stat(
                    row["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                        "episode_detection_rate"
                    ]
                ),
                delay=_format_stat(
                    row["episode"]["TEST_E_RULE_EVASION_CREDENTIAL_STUFFING"][
                        "median_delay_seconds"
                    ]
                ),
            )
        )
    lines.extend(["", "## Hypotheses", ""])
    for name, outcome in cast(dict[str, dict[str, Any]], report["hypotheses"]).items():
        lines.append(
            f"- {name}: **{outcome['classification']}** ({outcome['seeds_in_expected_direction']}/5 seed directions)."
        )
    lines.extend(
        [
            "",
            "The JSON artifact is authoritative for calibration, complementarity, delays,",
            "hard-negative/factor breakdowns, false-alert burden, rescue cost, and provenance.",
            "",
        ]
    )
    return "\n".join(lines)


def _format_stat(value: dict[str, Any]) -> str:
    if value["mean"] is None:
        return "n/a"
    return f"{float(value['mean']):.6f} +/- {float(value['std']):.6f}"
