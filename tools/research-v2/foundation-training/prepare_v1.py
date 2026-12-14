"""Export existing synthetic v1 only; no model execution or remote transfer."""
from __future__ import annotations

import argparse
from importlib import import_module
from itertools import pairwise
from pathlib import Path
from typing import Any

import numpy as np
from experiment import (
    COHORTS,
    FEATURES,
    POLICY,
    channels,
    exclude_used,
    nonoverlapping,
    sha,
    write_arrays,
    write_json,
)


def prepare(repository: Path, output: Path) -> None:
    # Existing v1 package is untyped/3.13-only; it is used only in the local exporter.
    config_api = import_module("sentinel_dataset.ml.config")
    data_api = import_module("sentinel_dataset.ml.data")

    if output.exists():
        raise ValueError("FRESH_OUTPUT_REQUIRED")
    config = config_api.load_experiment_config(repository / "tools/behavioral-dataset/configs/ml-baseline-v1.yaml")
    frozen = data_api.FrozenDataset(repository / "datasets/behavioral-auth-v1", config)
    provenance = frozen.verify()
    data = frozen.load(config_api.View.SOURCE, 24)
    if data.feature_names != FEATURES:
        raise ValueError("FEATURE_ALLOWLIST")
    selected: dict[str, Any] = {}
    occupied: list[tuple[int, int]] = []
    for split, limit in [("TRAIN_BENIGN", POLICY["train_limit"]),
                         ("VALIDATION_BENIGN", POLICY["validation_limit"]),
                         *((name, POLICY["test_per_cohort"]) for name in COHORTS)]:
        candidates = exclude_used(data.first_rows, data.last_rows, data.indices(split), occupied)
        selected[split] = nonoverlapping(data.first_rows, data.last_rows, candidates, limit)
        occupied.extend((int(data.first_rows[i]), int(data.last_rows[i])) for i in selected[split])
    validation = selected.pop("VALIDATION_BENIGN")
    selected["validation_fit"], selected["calibration"] = validation[::2], validation[1::2]
    selected["train"] = selected.pop("TRAIN_BENIGN")
    raw = {name: channels(data.raw_batch(indexes)) for name, indexes in selected.items()}
    mean = raw["train"].mean(axis=(0, 2), keepdims=True, dtype=np.float64)
    scale = raw["train"].std(axis=(0, 2), keepdims=True, dtype=np.float64)
    scale[scale < 1e-12] = 1
    arrays = {name: ((value - mean) / scale).astype(np.float32) for name, value in raw.items()}
    # All selected intervals are disjoint, including validation fit/calibration halves.
    intervals = sorted((int(data.first_rows[i]), int(data.last_rows[i]))
                       for indexes in selected.values() for i in indexes)
    if any(right[0] <= left[1] for left, right in pairwise(intervals)):
        raise ValueError("CROSS_SPLIT_FEATURE_OVERLAP")
    output.mkdir(parents=True)
    write_arrays(output / "values.npz", arrays)
    write_json(output / "selection.json", {
        "sequence_ids": {name: data.sequence_ids[indexes].tolist() for name, indexes in selected.items()},
        "intervals": intervals, "mean": mean.reshape(-1).tolist(), "scale": scale.reshape(-1).tolist(),
        "scaler_fit": "train_only", "source": "FrozenDataset SOURCE horizon24",
    })
    write_json(output / "labels.json", {name: {
        "binary": [0 if "BENIGN" in name or name == "TEST_HARD_NEGATIVE" else 1] * len(selected[name]),
        "conditions": [str(value) if value is not None else None for value in data.condition_ids[selected[name]]],
    } for name in COHORTS})
    write_json(output / "manifest.json", {
        "policy": POLICY, "dataset_fingerprint": provenance.fingerprint,
        "split_manifest_sha256": provenance.split_manifest_hash, "features": FEATURES,
        "origin": "SYNTHETIC_DATASET_V1_PRELIMINARY_NOT_V2", "license": "repository research data",
        "dataset_generation_sha": provenance.generation_git_sha,
        "files": {name: sha(output / name) for name in ("values.npz", "labels.json", "selection.json")},
        "counts": {name: len(value) for name, value in arrays.items()},
        "context_minutes": 115, "target_minutes": 5,
        "label_limitation": "Frozen v1 label means episode overlap anywhere in original120min sequence, not target-only causality; spent historical TEST, no new blind claim.",
        "source_sha256": {p.name: sha(p) for p in Path(__file__).parent.glob("*.py")},
    })
    print(sha(output / "manifest.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.repository, args.output)
