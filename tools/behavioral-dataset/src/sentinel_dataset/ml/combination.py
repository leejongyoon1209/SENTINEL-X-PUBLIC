import json
from hashlib import sha256
from pathlib import Path
from typing import cast

import numpy as np

from .config import ExperimentConfig, ModelName, View
from .data import FloatArray, FrozenDataset, IntArray, SequenceDataset, stable_array_hash
from .evaluation import evaluate_episode_sets, evaluate_sequence_sets
from .registry import ResultRow, read_jsonl, upsert_jsonl


def combine_source_tenant_results(
    *,
    dataset_root: Path,
    config: ExperimentConfig,
    selection_path: Path,
    artifacts: Path,
    registry: Path,
) -> list[ResultRow]:
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    frozen = FrozenDataset(dataset_root, config)
    provenance = frozen.verify()
    existing = read_jsonl(registry)
    lookup = {
        _row_key(row): row
        for row in existing
        if row.provenance.get("view") in {View.SOURCE.value, View.TENANT.value}
    }
    combined: list[ResultRow] = []
    for model_name in ModelName:
        model_selection = selection["models"][model_name.value]
        source_horizon = int(model_selection["source_horizon"])
        tenant_horizon = int(model_selection["tenant_horizon"])
        source_dataset = frozen.load(View.SOURCE, source_horizon)
        tenant_dataset = frozen.load(View.TENANT, tenant_horizon)
        source_to_tenant = _source_to_tenant_alignment(source_dataset, tenant_dataset)
        for seed in config.final_seeds:
            source_scores = _load_scores(
                artifacts,
                config,
                model_name,
                View.SOURCE,
                source_horizon,
                seed,
                lookup[
                    (
                        model_name.value,
                        View.SOURCE.value,
                        source_horizon,
                        seed,
                        config.operating_fprs[0],
                    )
                ],
            )
            tenant_scores = _load_scores(
                artifacts,
                config,
                model_name,
                View.TENANT,
                tenant_horizon,
                seed,
                lookup[
                    (
                        model_name.value,
                        View.TENANT.value,
                        tenant_horizon,
                        seed,
                        config.operating_fprs[0],
                    )
                ],
            )
            source_aggregate = np.full(len(tenant_scores), -np.inf, dtype=np.float32)
            valid = source_to_tenant >= 0
            np.maximum.at(
                source_aggregate,
                source_to_tenant[valid],
                source_scores[valid],
            )
            for requested_fpr in config.operating_fprs:
                source_row = lookup[
                    (model_name.value, View.SOURCE.value, source_horizon, seed, requested_fpr)
                ]
                tenant_row = lookup[
                    (model_name.value, View.TENANT.value, tenant_horizon, seed, requested_fpr)
                ]
                source_threshold = float(str(source_row.calibration["threshold"]))
                tenant_threshold = float(str(tenant_row.calibration["threshold"]))
                normalized_source = source_aggregate / source_threshold
                normalized_tenant = tenant_scores / tenant_threshold
                combined_scores = np.maximum(normalized_source, normalized_tenant).astype(
                    np.float32
                )
                combined.append(
                    ResultRow(
                        provenance={
                            "dataset_version": provenance.version,
                            "dataset_fingerprint": provenance.fingerprint,
                            "split_manifest_hash": provenance.split_manifest_hash,
                            "experiment_git_sha": source_row.provenance["experiment_git_sha"],
                            "configuration_hash": config.configuration_hash,
                            "model_name": model_name.value,
                            "model_version": source_row.provenance["model_version"],
                            "view": "source_tenant_or",
                            "source_feature_list": source_row.provenance["feature_list"],
                            "tenant_feature_list": tenant_row.provenance["feature_list"],
                            "source_horizon": source_horizon,
                            "tenant_horizon": tenant_horizon,
                            "seed": seed,
                            "source_scaler_hash": source_row.provenance["scaler_hash"],
                            "tenant_scaler_hash": tenant_row.provenance["scaler_hash"],
                            "combined_score_hash": stable_array_hash(combined_scores),
                            "software_versions": source_row.provenance["software_versions"],
                            "training_device": {
                                "source": source_row.provenance["training_device"],
                                "tenant": tenant_row.provenance["training_device"],
                            },
                            "combination": "max(source_score/source_threshold, tenant_score/tenant_threshold)",
                        },
                        calibration={
                            "requested_fpr": requested_fpr,
                            "source_threshold": source_threshold,
                            "tenant_threshold": tenant_threshold,
                            "decision_threshold": 1.0,
                            "calibration_split": "VALIDATION_BENIGN",
                            "method": "separate_benign_quantiles_then_or",
                            "test_labels_used": False,
                        },
                        metrics={
                            "sequence": evaluate_sequence_sets(
                                tenant_dataset, combined_scores, 1.0
                            ),
                            "episode": evaluate_episode_sets(
                                tenant_dataset,
                                combined_scores,
                                1.0,
                                frozen.attack_episodes(),
                            ),
                        },
                        performance={
                            "inference_latency_ms_per_sequence": float(str(
                                source_row.performance["inference_latency_ms_per_sequence"]
                            ))
                            + float(str(
                                tenant_row.performance["inference_latency_ms_per_sequence"]
                            )),
                            "model_artifact_size_bytes": int(str(
                                source_row.performance["model_artifact_size_bytes"]
                            ))
                            + int(str(tenant_row.performance["model_artifact_size_bytes"])),
                            "operational_complexity": "two separately scaled models plus OR decision",
                        },
                        explanation={
                            "kind": "view_level_or",
                            "attention_is_explanation": False,
                            "statement": "alert when either independently calibrated source or tenant behavior is anomalous",
                        },
                    )
                )
    upsert_jsonl(registry, combined)
    return combined


def _row_key(row: ResultRow) -> tuple[str, str, int, int, float]:
    return (
        str(row.provenance["model_name"]),
        str(row.provenance["view"]),
        int(str(row.provenance["horizon"])),
        int(str(row.provenance["seed"])),
        float(str(row.calibration["requested_fpr"])),
    )


def _artifact_directory(
    artifacts: Path,
    config: ExperimentConfig,
    model_name: ModelName,
    view: View,
    horizon: int,
    seed: int,
) -> Path:
    return (
        artifacts
        / config.configuration_hash
        / model_name.value
        / view.value
        / f"horizon-{horizon}"
        / f"seed-{seed}"
    )


def _load_scores(
    artifacts: Path,
    config: ExperimentConfig,
    model_name: ModelName,
    view: View,
    horizon: int,
    seed: int,
    expected: ResultRow,
) -> FloatArray:
    directory = _artifact_directory(artifacts, config, model_name, view, horizon, seed)
    path = directory / "scores.npy"
    if not path.exists():
        raise FileNotFoundError(f"missing ignored score artifact: {path}")
    metadata_path = directory / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    required = {
        "configuration_hash": config.configuration_hash,
        "dataset_fingerprint": expected.provenance["dataset_fingerprint"],
        "model_name": model_name.value,
        "view": view.value,
        "horizon": horizon,
        "seed": seed,
        "scaler_hash": expected.provenance["scaler_hash"],
    }
    mismatches = {
        key: (metadata.get(key), value)
        for key, value in required.items()
        if metadata.get(key) != value
    }
    if mismatches:
        raise ValueError(f"score artifact provenance mismatch: {mismatches}")
    scores = np.load(path, allow_pickle=False).astype(np.float32)
    actual_hash = sha256(np.ascontiguousarray(scores).tobytes()).hexdigest()
    if actual_hash != expected.provenance.get("score_artifact_hash"):
        raise ValueError(f"score artifact hash mismatch: {path}")
    return cast(FloatArray, scores)


def _source_to_tenant_alignment(
    source: SequenceDataset, tenant: SequenceDataset
) -> IntArray:
    tenant_lookup = {
        (tenant_id, int(window_end.astype("datetime64[us]").astype(np.int64))): index
        for index, (tenant_id, window_end) in enumerate(
            zip(tenant.tenant_ids, tenant.window_ends, strict=True)
        )
    }
    return np.asarray(
        [
            tenant_lookup.get(
                (tenant_id, int(window_end.astype("datetime64[us]").astype(np.int64))),
                -1,
            )
            for tenant_id, window_end in zip(
                source.tenant_ids, source.window_ends, strict=True
            )
        ],
        dtype=np.int64,
    )
