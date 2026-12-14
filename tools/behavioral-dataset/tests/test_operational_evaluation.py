import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pytest

from sentinel_dataset.ml.config import View, load_experiment_config
from sentinel_dataset.ml.data import FrozenDataset
from sentinel_dataset.ml.operational import (
    CommonUniverse,
    _percentile,
    _rule_primary_authority,
    _stats,
    benign_metrics,
    calibrate_final_hybrid,
    collapse_eligible_source_scores,
    collapse_rule_decisions,
    complementarity,
    episode_metrics,
    hybrid_decisions,
    load_protocol,
    ml_decisions,
    rescue_cost,
    validate_single_label_memberships,
)


def _universe(
    splits: list[str],
    *,
    tenants: list[str] | None = None,
    minutes: list[int] | None = None,
    rules: list[bool] | None = None,
) -> CommonUniverse:
    count = len(splits)
    actual_tenants = tenants or ["a"] * count
    actual_minutes = minutes or list(range(5, 5 * count + 1, 5))
    starts = np.asarray(
        [np.datetime64("2026-01-01T00:00") + np.timedelta64(value, "m") for value in actual_minutes]
    )
    return CommonUniverse(
        tenant_ids=np.asarray(actual_tenants),
        window_ends=np.asarray(starts, dtype="datetime64[us]"),
        evaluation_splits=np.asarray(splits),
        condition_ids=np.asarray([None] * count, dtype=object),
        episode_ids=np.asarray([None] * count, dtype=object),
        rule_positive=np.asarray(rules or [False] * count),
    )


def test_source_collapse_is_exact_key_eligible_only_max_and_partial_eligibility() -> None:
    common = [("a", 5), ("a", 10), ("b", 5)]
    result = collapse_eligible_source_scores(
        np.asarray(["a", "a", "a", "outside"]),
        np.asarray([5, 5, 10, 5], dtype="datetime64[us]"),
        np.asarray([0.2, 0.9, 0.4, 100.0]),
        common,
    )
    assert result.available.tolist() == [True, True, False]
    assert result.eligible_source_counts.tolist() == [2, 1, 0]
    assert result.scores[:2].tolist() == pytest.approx([0.9, 0.4])
    assert np.isnan(result.scores[2])


def test_rule_collapse_is_one_positive_decision_for_multiple_evidence_rows() -> None:
    positive, counts = collapse_rule_decisions(
        [("a", 1), ("a", 2)],
        [(("a", 1), True), (("a", 1), True), (("a", 2), False)],
    )
    assert positive.tolist() == [True, False]
    assert counts.tolist() == [2, 0]


def test_rule_primary_authority_counts_ml_only_as_gap_fill() -> None:
    authority = _rule_primary_authority(
        np.asarray([True, False, True, False], dtype=bool),
        np.asarray([True, True, False, False], dtype=bool),
    )
    assert authority == {
        "RULE": 2,
        "ML_GAP_FILL": 1,
        "rule_decisions_with_ml_support": 1,
        "duplicate_decisions": 0,
    }


def test_ml_unavailable_is_false_and_stays_in_shared_denominator() -> None:
    universe = _universe(["TEST_HARD_NEGATIVE"] * 3)
    available = np.asarray([True, False, True], dtype=bool)
    scores = np.asarray([0.9, np.nan, 0.1])
    decisions = ml_decisions(available, scores, 0.5)
    assert decisions.tolist() == [True, False, False]
    metrics = benign_metrics(universe, decisions)["TEST_C_HARD_NEGATIVE_BENIGN"]
    assert metrics["common_opportunities"] == 3
    assert metrics["false_positives"] == 1
    assert metrics["fpr"] == pytest.approx(1 / 3)


def test_false_alert_tenant_day_is_deduplicated() -> None:
    universe = _universe(["TEST_HARD_NEGATIVE"] * 3, tenants=["a", "a", "b"])
    result = benign_metrics(universe, np.asarray([True, True, False], dtype=bool))[
        "TEST_C_HARD_NEGATIVE_BENIGN"
    ]
    assert result["false_positives"] == 2
    assert result["false_alert_tenant_days"] == 1


def test_final_hybrid_calibration_uses_rule_cost_and_tie_safe_least_threshold() -> None:
    rule = np.asarray([True, False, False, False, False], dtype=bool)
    available = np.ones(5, dtype=bool)
    scores = np.asarray([0.1, 0.9, 0.8, 0.8, 0.1])
    validation = np.ones(5, dtype=bool)
    result = calibrate_final_hybrid(rule, available, scores, validation, 0.4)
    assert result.status == "CALIBRATED"
    assert result.threshold == pytest.approx(0.9)
    assert result.hybrid_positive_count == 2
    decisions = hybrid_decisions(rule, available, scores, result.threshold or 0.0)
    assert decisions.tolist() == [True, True, False, False, False]


def test_hybrid_budget_infeasible_when_rule_baseline_exceeds_budget() -> None:
    result = calibrate_final_hybrid(
        np.asarray([True, False], dtype=bool),
        np.asarray([False, False], dtype=bool),
        np.asarray([np.nan, np.nan]),
        np.asarray([True, True], dtype=bool),
        0.1,
    )
    assert result.status == "BUDGET_INFEASIBLE_DUE_TO_RULE_BASELINE"
    assert result.threshold is None


def test_calibration_ignores_scores_outside_validation_mask() -> None:
    rule = np.zeros(4, dtype=bool)
    available = np.ones(4, dtype=bool)
    validation = np.asarray([True, True, False, False], dtype=bool)
    first = calibrate_final_hybrid(
        rule, available, np.asarray([0.1, 0.9, 100.0, 200.0]), validation, 0.5
    )
    second = calibrate_final_hybrid(
        rule, available, np.asarray([0.1, 0.9, -100.0, -200.0]), validation, 0.5
    )
    assert first == second


def test_episode_boundaries_keep_warmup_and_use_detected_delays_only() -> None:
    universe = _universe(
        ["TEST_KNOWN"] * 3,
        minutes=[5, 10, 15],
    )
    episodes = [
        {
            "episode_id": "e1",
            "tenant_id": "a",
            "benchmark_class": "KNOWN",
            "condition_id": "K1",
            "topology": "CONCENTRATED",
            "pacing": "BURST_REST",
            "timing": "JITTERED",
            "source_strategy": "STABLE",
            "account_strategy": "BROAD_ROTATION",
            "attack_start": datetime(2026, 1, 1, 0, 5, tzinfo=UTC),
            "attribution_end": datetime(2026, 1, 1, 0, 15, tzinfo=UTC),
        },
        {
            "episode_id": "e2",
            "tenant_id": "b",
            "benchmark_class": "RULE_EVASION",
            "condition_id": "E1",
            "topology": "CONCENTRATED",
            "pacing": "CONTINUOUS_LOW_RATE",
            "timing": "REGULAR",
            "source_strategy": "STABLE",
            "account_strategy": "BROAD_ROTATION",
            "attack_start": datetime(2026, 1, 1, 0, 5, tzinfo=UTC),
            "attribution_end": datetime(2026, 1, 1, 0, 15, tzinfo=UTC),
        },
    ]
    result, detected, delays = episode_metrics(
        universe, np.asarray([True, True, False], dtype=bool), episodes
    )
    known = result["TEST_D_KNOWN_CREDENTIAL_STUFFING"]
    assert detected == {"e1": True, "e2": False}
    assert delays == {"e1": 300.0}
    assert known["median_delay_seconds"] == 300.0
    assert known["p90_delay_seconds"] == 300.0


def test_complementarity_has_four_disjoint_episode_states() -> None:
    rows = [
        {"episode_id": value, "benchmark_class": "KNOWN"}
        for value in ("rule", "ml", "both", "neither")
    ]
    result = complementarity(
        {"rule": True, "ml": False, "both": True, "neither": False},
        {"rule": False, "ml": True, "both": True, "neither": False},
        rows,
    )
    assert [result[key] for key in ("RULE_ONLY", "ML_ONLY", "BOTH", "NEITHER")] == [
        1,
        1,
        1,
        1,
    ]
    assert result["ml_rescue_rate"] == 0.5
    assert result["rule_rescue_rate"] == 0.5


def test_primary_rescue_cost_uses_exact_test_c_and_test_e_and_handles_no_rescue() -> None:
    def strategy(false_alerts: int, detected: int) -> dict[str, object]:
        return {
            "benign": {"TEST_C_HARD_NEGATIVE_BENIGN": {"false_positives": false_alerts}},
            "episode": {"TEST_E_RULE_EVASION_CREDENTIAL_STUFFING": {"detected_episodes": detected}},
        }

    assert (
        rescue_cost(strategy(12, 4), strategy(2, 2))["additional_false_alerts_per_rescued_episode"]
        == 5.0
    )
    undefined = rescue_cost(strategy(12, 2), strategy(2, 2))
    assert undefined["additional_false_alerts_per_rescued_episode"] is None
    assert undefined["undefined_reason"] == "NO_RESCUE_BENEFIT"


def test_ambiguous_common_key_attribution_is_rejected_not_invented() -> None:
    with pytest.raises(ValueError, match="ambiguous common-key attribution"):
        validate_single_label_memberships(
            {("tenant", 1): {("HN1", "episode-1"), ("HN2", "episode-2")}}
        )


def test_statistics_use_population_std_and_numpy_linear_percentile() -> None:
    assert _stats([1.0, 3.0]) == {"mean": 2.0, "std": 1.0, "n": 2}
    assert _percentile([0.0, 10.0], 90) == 9.0


def test_frozen_protocol_and_five_task82_thresholds() -> None:
    repository = Path(__file__).resolve().parents[3]
    protocol = load_protocol(
        repository / "tools" / "behavioral-dataset" / "configs" / "operational-evaluation-v1.yaml"
    )
    assert protocol["seeds"] == [82001, 82002, 82003, 82004, 82005]
    scorecard = json.loads(
        (
            repository / "tools" / "behavioral-dataset" / "results" / "task-8.2-scorecard.json"
        ).read_text(encoding="utf-8")
    )
    rows = [
        item
        for item in scorecard["selected_result_provenance"]
        if item["provenance"]["model_name"] == "isolation_forest"
        and item["provenance"]["view"] == "source"
        and item["provenance"]["horizon"] == 6
        and item["calibration"]["requested_fpr"] == 0.01
    ]
    assert sorted(item["provenance"]["seed"] for item in rows) == protocol["seeds"]
    assert all(item["calibration"]["calibration_split"] == "VALIDATION_BENIGN" for item in rows)
    task83 = json.loads(
        (
            repository
            / "tools"
            / "behavioral-dataset"
            / "results"
            / "task-8.3-operational-evaluation.json"
        ).read_text(encoding="utf-8")
    )
    assert len(task83["raw_seed_results"]) == 5
    assert all(
        row["provenance"]["task_8_2_ml_only_threshold"]
        != row["hybrid_calibration"]["0.01"]["threshold"]
        for row in task83["raw_seed_results"]
    )


def test_actual_task82_alignment_and_universe_parity_when_dataset_is_present() -> None:
    repository = Path(__file__).resolve().parents[3]
    root = repository / "datasets" / "behavioral-auth-v1"
    if not root.exists():
        pytest.skip("ignored frozen research dataset is not present")
    config = load_experiment_config(
        repository / "tools" / "behavioral-dataset" / "configs" / "ml-baseline-v1.yaml"
    )
    frozen = FrozenDataset(root, config)
    assert frozen.verify().fingerprint == config.dataset_fingerprint
    tenant = frozen.load(View.TENANT, 6)
    keys = set(
        zip(
            tenant.tenant_ids.tolist(),
            tenant.window_ends.astype("datetime64[us]").astype(np.int64).tolist(),
            strict=True,
        )
    )
    assert len(tenant.tenant_ids) == len(keys) == 604020
