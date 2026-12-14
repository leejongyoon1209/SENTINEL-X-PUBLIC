from pathlib import Path

import numpy as np
import pytest

from sentinel_dataset.ml.config import ExperimentConfig, View, load_experiment_config
from sentinel_dataset.ml.features import assert_leakage_safe, feature_names
from sentinel_dataset.ml.preprocessing import StandardScalerArtifact
from sentinel_dataset.ml.thresholds import calibrate_benign_quantiles


def config() -> ExperimentConfig:
    return ExperimentConfig(
        dataset_fingerprint="a" * 64,
        split_manifest_hash="b" * 64,
    )


def test_experiment_configuration_hash_is_stable(tmp_path: Path) -> None:
    subject = config()
    path = tmp_path / "config.yaml"
    path.write_text(
        "dataset_fingerprint: " + "a" * 64 + "\nsplit_manifest_hash: " + "b" * 64,
        encoding="utf-8",
    )
    loaded = load_experiment_config(path)
    assert subject.configuration_hash == loaded.configuration_hash
    assert subject.canonical_json() == loaded.canonical_json()


def test_feature_allowlists_exclude_identity_and_labels() -> None:
    for view in View:
        names = feature_names(view)
        assert_leakage_safe(names)
        assert "tenant_id" not in names
        assert "source_ip" not in names
        assert "is_attack" not in names
    with pytest.raises(ValueError, match="forbidden predictive columns"):
        assert_leakage_safe(("auth_attempt_count_5m", "is_attack"))


def test_scaler_fits_train_only_and_is_deterministic() -> None:
    values = np.asarray(
        [
            [[0.0, 1.0], [2.0, 3.0]],
            [[4.0, 5.0], [6.0, 7.0]],
        ],
        dtype=np.float32,
    )
    scaler = StandardScalerArtifact.fit(
        values, ("attempts", "failures"), fit_split="TRAIN_BENIGN"
    )
    first = scaler.transform(values)
    second = scaler.transform(values)
    assert np.array_equal(first, second)
    assert np.allclose(first.mean(axis=(0, 1)), 0.0)
    assert scaler.artifact_hash == StandardScalerArtifact.from_payload(
        scaler.payload()
    ).artifact_hash
    with pytest.raises(ValueError, match="TRAIN_BENIGN"):
        StandardScalerArtifact.fit(
            values, ("attempts", "failures"), fit_split="VALIDATION_BENIGN"
        )


def test_threshold_calibration_uses_only_benign_validation_quantiles() -> None:
    scores = np.arange(1000, dtype=np.float32)
    thresholds = calibrate_benign_quantiles(scores, (0.005, 0.01, 0.02))
    assert [item.requested_fpr for item in thresholds] == [0.005, 0.01, 0.02]
    assert all(item.calibration_split == "VALIDATION_BENIGN" for item in thresholds)
    assert all(item.observed_validation_fpr <= item.requested_fpr + 0.001 for item in thresholds)
    with pytest.raises(ValueError, match="benign validation"):
        calibrate_benign_quantiles(scores, (0.01,), split="TEST_KNOWN")
