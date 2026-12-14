import json
import platform
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path

import joblib  # type: ignore[import-untyped]
import numpy as np

from sentinel_dataset.builder import git_sha

from .config import ExperimentConfig, ModelName, View
from .data import FloatArray, FrozenDataset, SequenceDataset, stable_array_hash
from .evaluation import (
    evaluate_episode_sets,
    evaluate_sequence_sets,
    explanation_summary,
)
from .models import (
    AnomalyModel,
    DeepAnomalyModel,
    IsolationForestModel,
    default_device,
    model_artifact_size,
)
from .preprocessing import StandardScalerArtifact
from .registry import ResultRow, upsert_jsonl
from .thresholds import calibrate_benign_quantiles

MODEL_VERSIONS = {
    ModelName.ISOLATION_FOREST: "sklearn-isolation-forest-v1",
    ModelName.LSTM_AUTOENCODER: "sentinel-lstm-autoencoder-v1",
    ModelName.TRANAD: "sentinel-tranad-compatible-v1",
}


def run_experiment(
    *,
    repository: Path,
    dataset_root: Path,
    config: ExperimentConfig,
    model_name: ModelName,
    view: View,
    horizon: int,
    seed: int,
    artifacts: Path,
    registry: Path,
    device: str | None = None,
) -> list[ResultRow]:
    frozen = FrozenDataset(dataset_root, config)
    dataset_provenance = frozen.verify()
    dataset = frozen.load(view, horizon)
    train_indexes = dataset.deterministic_sample(
        "TRAIN_BENIGN", config.deep.max_train_sequences, seed
    )
    validation_train_indexes = dataset.deterministic_sample(
        "VALIDATION_BENIGN", config.deep.max_validation_sequences, seed
    )
    raw_train = dataset.raw_batch(train_indexes)
    scaler = StandardScalerArtifact.fit(
        raw_train, dataset.feature_names, fit_split="TRAIN_BENIGN"
    )
    train = scaler.transform(raw_train)
    validation_train = scaler.transform(dataset.raw_batch(validation_train_indexes))
    selected_device = device or default_device()
    model = _build_model(model_name, dataset, config, seed, selected_device)
    training = model.fit(train, validation_train)

    artifact_directory = (
        artifacts
        / config.configuration_hash
        / model_name.value
        / view.value
        / f"horizon-{horizon}"
        / f"seed-{seed}"
    )
    artifact_directory.mkdir(parents=True, exist_ok=True)
    scaler_path = artifact_directory / "scaler.json"
    scaler_path.write_text(scaler.canonical_json() + "\n", encoding="utf-8", newline="\n")
    metadata: dict[str, object] = {
        "dataset_fingerprint": dataset_provenance.fingerprint,
        "configuration_hash": config.configuration_hash,
        "model_name": model_name.value,
        "model_version": MODEL_VERSIONS[model_name],
        "view": view.value,
        "horizon": horizon,
        "seed": seed,
        "feature_list": list(dataset.feature_names),
        "scaler_hash": scaler.artifact_hash,
        "training": asdict(training),
    }
    artifact_size = _save_model(model, model_name, artifact_directory, metadata)
    scores, feature_contributions, temporal_contributions, inference_seconds = _score_all(
        dataset, scaler, model, config.inference_batch_size
    )
    if not np.isfinite(scores).all():
        raise ValueError("model produced non-finite anomaly scores")
    score_path = artifact_directory / "scores.npy"
    np.save(score_path, scores, allow_pickle=False)
    score_hash = stable_array_hash(scores)
    validation_indexes = dataset.indices("VALIDATION_BENIGN")
    calibrations = calibrate_benign_quantiles(
        scores[validation_indexes], config.operating_fprs
    )
    rows: list[ResultRow] = []
    for calibration in calibrations:
        sequence_results = evaluate_sequence_sets(dataset, scores, calibration.threshold)
        episode_results = evaluate_episode_sets(
            dataset,
            scores,
            calibration.threshold,
            frozen.attack_episodes(),
        )
        rows.append(
            ResultRow(
                provenance={
                    "dataset_version": dataset_provenance.version,
                    "dataset_fingerprint": dataset_provenance.fingerprint,
                    "split_manifest_hash": dataset_provenance.split_manifest_hash,
                    "dataset_generation_git_sha": dataset_provenance.generation_git_sha,
                    "experiment_git_sha": git_sha(repository),
                    "configuration_hash": config.configuration_hash,
                    "model_name": model_name.value,
                    "model_version": MODEL_VERSIONS[model_name],
                    "view": view.value,
                    "horizon": horizon,
                    "feature_list": list(dataset.feature_names),
                    "seed": seed,
                    "scaler_hash": scaler.artifact_hash,
                    "score_artifact_hash": score_hash,
                    "train_split": "TRAIN_BENIGN",
                    "validation_split": "VALIDATION_BENIGN",
                    "test_splits": sorted(
                        set(dataset.evaluation_splits.tolist())
                        - {"TRAIN_BENIGN", "VALIDATION_BENIGN"}
                    ),
                    "software_versions": _software_versions(),
                    "training_device": training.device,
                },
                calibration=asdict(calibration),
                metrics={"sequence": sequence_results, "episode": episode_results},
                performance={
                    "training_duration_seconds": training.duration_seconds,
                    "selected_epoch": training.selected_epoch,
                    "train_losses": list(training.train_losses),
                    "validation_losses": list(training.validation_losses),
                    "parameter_count": training.parameter_count,
                    "train_sequence_count": len(train_indexes),
                    "validation_training_sequence_count": len(validation_train_indexes),
                    "scored_sequence_count": len(scores),
                    "inference_duration_seconds": inference_seconds,
                    "inference_latency_ms_per_sequence": inference_seconds
                    * 1000.0
                    / len(scores),
                    "prediction_throughput_sequences_per_second": len(scores)
                    / inference_seconds,
                    "model_artifact_size_bytes": artifact_size,
                },
                explanation=explanation_summary(
                    dataset,
                    scores,
                    feature_contributions,
                    temporal_contributions,
                    calibration.threshold,
                    model_name.value,
                ),
            )
        )
    upsert_jsonl(registry, rows)
    return rows


def _build_model(
    model_name: ModelName,
    dataset: SequenceDataset,
    config: ExperimentConfig,
    seed: int,
    device: str,
) -> AnomalyModel:
    if model_name is ModelName.ISOLATION_FOREST:
        return IsolationForestModel(config.isolation_forest, seed)
    return DeepAnomalyModel(
        model_name,
        len(dataset.feature_names),
        dataset.horizon,
        config.deep,
        seed,
        device,
    )


def _score_all(
    dataset: SequenceDataset,
    scaler: StandardScalerArtifact,
    model: AnomalyModel,
    batch_size: int,
) -> tuple[FloatArray, FloatArray, FloatArray, float]:
    indexes = np.arange(len(dataset.sequence_ids), dtype=np.int64)
    scores = np.empty(len(indexes), dtype=np.float32)
    feature_contributions = np.empty(
        (len(indexes), len(dataset.feature_names)), dtype=np.float32
    )
    temporal_parts: list[FloatArray] = []
    duration = 0.0
    for selection, raw in dataset.batches(indexes, batch_size):
        output = model.score(scaler.transform(raw), batch_size)
        scores[selection] = output.scores
        feature_contributions[selection] = output.feature_contributions
        temporal_parts.append(output.temporal_contributions)
        duration += output.duration_seconds
    temporal_contributions = np.concatenate(temporal_parts)
    return (
        scores,
        feature_contributions,
        temporal_contributions,
        max(duration, 1e-12),
    )


def _save_model(
    model: AnomalyModel,
    model_name: ModelName,
    directory: Path,
    metadata: dict[str, object],
) -> int:
    metadata_path = directory / "metadata.json"
    metadata_path.write_text(
        json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if model_name is ModelName.ISOLATION_FOREST:
        assert isinstance(model, IsolationForestModel)
        path = directory / "model.joblib"
        joblib.dump(model.estimator, path)
    else:
        assert isinstance(model, DeepAnomalyModel)
        path = directory / "model.pt"
        model.save(path, metadata)
    return model_artifact_size(path)


def _software_versions() -> dict[str, str]:
    return {
        "python": platform.python_version(),
        "numpy": version("numpy"),
        "scikit-learn": version("scikit-learn"),
        "torch": version("torch"),
        "pyarrow": version("pyarrow"),
    }
