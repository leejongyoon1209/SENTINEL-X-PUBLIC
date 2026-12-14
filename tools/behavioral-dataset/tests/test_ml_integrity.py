import json
from pathlib import Path

import numpy as np
import pytest

from sentinel_dataset.ml.combination import _load_scores, _source_to_tenant_alignment
from sentinel_dataset.ml.config import ExperimentConfig, ModelName, View, load_experiment_config
from sentinel_dataset.ml.data import (
    AttackEpisodeRecord,
    FrozenDataset,
    SequenceDataset,
    stable_array_hash,
)
from sentinel_dataset.ml.evaluation import evaluate_episode_sets, explanation_summary
from sentinel_dataset.ml.registry import ResultRow, read_jsonl, upsert_jsonl


def _config() -> ExperimentConfig:
    return ExperimentConfig(dataset_fingerprint="a" * 64, split_manifest_hash="b" * 64)


def _sequence_dataset(view: View, tenants: list[str], minutes: list[int]) -> SequenceDataset:
    count = len(tenants)
    starts = np.asarray(
        [np.datetime64("2026-01-01T00:00") + np.timedelta64(value, "m") for value in minutes]
    )
    return SequenceDataset(
        view=view,
        horizon=1,
        feature_names=("auth_attempt_count_5m",),
        feature_rows=np.zeros((count, 1), dtype=np.float32),
        data_states=np.asarray(["OBSERVED"] * count),
        first_rows=np.arange(count, dtype=np.int64),
        last_rows=np.arange(count, dtype=np.int64),
        sequence_ids=np.asarray([f"s-{index}" for index in range(count)]),
        tenant_ids=np.asarray(tenants),
        window_starts=starts,
        window_ends=np.asarray(starts + np.timedelta64(5, "m"), dtype="datetime64[us]"),
        base_splits=np.asarray(["TEST_FUTURE_BENIGN"] * count),
        evaluation_splits=np.asarray(["TEST_FUTURE_BENIGN"] * count),
        benchmark_classes=np.asarray(["BENIGN"] * count),
        episode_ids=np.asarray([None] * count, dtype=object),
        condition_ids=np.asarray([None] * count, dtype=object),
        time_since_episode_start_seconds=np.full(count, np.nan),
    )


def test_source_tenant_alignment_uses_tenant_and_exact_canonical_window() -> None:
    source = _sequence_dataset(View.SOURCE, ["a", "a", "b", "a"], [0, 0, 0, 5])
    tenant = _sequence_dataset(View.TENANT, ["a", "b", "a"], [0, 0, 5])
    assert _source_to_tenant_alignment(source, tenant).tolist() == [0, 0, 1, 2]


def test_explanation_uses_error_profiles_and_never_claims_attention() -> None:
    dataset = _sequence_dataset(View.SOURCE, ["a", "a"], [0, 5])
    dataset.evaluation_splits[:] = "TEST_KNOWN"
    explanation = explanation_summary(
        dataset,
        np.asarray([0.9, 0.1], dtype=np.float32),
        np.asarray([[0.8], [0.1]], dtype=np.float32),
        np.asarray([[0.2, 0.8], [0.1, 0.1]], dtype=np.float32),
        0.5,
        "lstm_autoencoder",
    )
    assert explanation["kind"] == "per_feature_reconstruction_error"
    assert explanation["attention_is_explanation"] is False
    assert explanation["temporal_profile_scope"] == "full_sequence"
    assert explanation["temporal_error_profile"] == pytest.approx([0.2, 0.8])


def test_episode_evaluation_uses_frozen_attribution_end_and_real_delay() -> None:
    dataset = _sequence_dataset(View.TENANT, ["a", "a", "a"], [0, 5, 10])
    episode = AttackEpisodeRecord(
        episode_id="episode-1",
        tenant_id="a",
        benchmark_class="KNOWN",
        condition_id="known",
        attack_start=np.datetime64("2026-01-01T00:01"),
        attribution_end=np.datetime64("2026-01-01T00:10"),
    )
    result = evaluate_episode_sets(
        dataset,
        np.asarray([0.1, 0.9, 0.9], dtype=np.float32),
        0.5,
        (episode,),
    )["TEST_D_KNOWN_CREDENTIAL_STUFFING"]
    assert isinstance(result, dict)
    assert result["detected_episodes"] == 1
    assert result["mean_detection_delay_seconds"] == 540.0


def test_score_artifact_requires_matching_hash_and_provenance(tmp_path: Path) -> None:
    config = _config()
    directory = (
        tmp_path
        / config.configuration_hash
        / "isolation_forest"
        / "source"
        / "horizon-6"
        / "seed-82001"
    )
    directory.mkdir(parents=True)
    scores = np.asarray([0.1, 0.2], dtype=np.float32)
    np.save(directory / "scores.npy", scores, allow_pickle=False)
    provenance = {
        "configuration_hash": config.configuration_hash,
        "dataset_fingerprint": config.dataset_fingerprint,
        "model_name": "isolation_forest",
        "view": "source",
        "horizon": 6,
        "seed": 82001,
        "scaler_hash": "scaler",
    }
    (directory / "metadata.json").write_text(json.dumps(provenance), encoding="utf-8")
    row = ResultRow(
        provenance={**provenance, "score_artifact_hash": stable_array_hash(scores)},
        calibration={"requested_fpr": 0.01},
        metrics={},
        performance={},
        explanation={},
    )
    loaded = _load_scores(
        tmp_path, config, ModelName.ISOLATION_FOREST, View.SOURCE, 6, 82001, row
    )
    assert np.array_equal(loaded, scores)
    row.provenance["score_artifact_hash"] = "0" * 64
    with pytest.raises(ValueError, match="hash mismatch"):
        _load_scores(
            tmp_path, config, ModelName.ISOLATION_FOREST, View.SOURCE, 6, 82001, row
        )


def test_registry_upsert_is_idempotent_and_does_not_duplicate_keys(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    row = ResultRow(
        provenance={
            "model_name": "tranad",
            "view": "tenant",
            "horizon": 12,
            "seed": 82001,
        },
        calibration={"requested_fpr": 0.01},
        metrics={},
        performance={},
        explanation={},
    )
    upsert_jsonl(path, [row])
    upsert_jsonl(path, [row])
    assert read_jsonl(path) == [row]


def test_actual_frozen_dataset_fingerprint_and_sequence_isolation() -> None:
    repository = Path(__file__).resolve().parents[3]
    dataset_root = repository / "datasets" / "behavioral-auth-v1"
    if not dataset_root.exists():
        pytest.skip("ignored frozen research dataset is not present")
    config = load_experiment_config(
        repository / "tools" / "behavioral-dataset" / "configs" / "ml-baseline-v1.yaml"
    )
    frozen = FrozenDataset(dataset_root, config)
    provenance = frozen.verify()
    assert provenance.status == "FROZEN"
    assert provenance.quality_status == "PASS"
    for view in View:
        for horizon in config.horizons:
            loaded = frozen.load(view, horizon)
            assert loaded.horizon == horizon
            assert not np.any(loaded.base_splits == "VALIDATION_ATTACK")
