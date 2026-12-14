"""Read-only recomputation after returning the concrete experiment artifacts."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from experiment import CHECKPOINT_REV, COHORTS, NORMAL_V2_POLICY, POLICY, SOURCE_REV, load_bundle, metrics, residuals, sha


def verify(data_root: Path, result_root: Path, manifest_sha: str) -> None:
    if sha(data_root / "manifest.json") != manifest_sha:
        raise ValueError("INPUT_MANIFEST_PIN")
    _, data = load_bundle(data_root)
    hashes = json.loads((result_root / "hashes.json").read_text(encoding="utf-8"))
    for relative, expected in hashes.items():
        target = (result_root / relative).resolve()
        if not target.is_relative_to(result_root.resolve()) or sha(target) != expected:
            raise ValueError("RESULT_INTEGRITY")
    result = json.loads((result_root / "result.json").read_text(encoding="utf-8"))
    if (result["steps"] != 100 or result["policy"] != POLICY
            or not result["reload"] or not result["confirmed_parameter_change"]):
        raise ValueError("RUN_INCOMPLETE")
    labels = json.loads((data_root / "labels.json").read_text(encoding="utf-8"))
    for arm, filename in (("pretrained", "pretrained-forecasts.npz"),
                          ("adapted", "adapted-forecasts.npz")):
        with np.load(result_root / filename, allow_pickle=False) as forecasts:
            cal = residuals(forecasts["calibration"], data["calibration"])
            threshold = float(np.quantile(cal, 0.99, method="higher"))
            if threshold != result["arms"][arm]["threshold"]:
                raise ValueError("CALIBRATION_RECOMPUTATION")
            for cohort in COHORTS:
                actual = metrics(residuals(forecasts[cohort], data[cohort]),
                                 np.asarray(labels[cohort]["binary"]), threshold)
                recorded = result["arms"][arm]["cohorts"][cohort]
                if any(recorded[key] != value for key, value in actual.items()):
                    raise ValueError("METRIC_RECOMPUTATION")
    print("PRELIMINARY_METRICS_AND_BYTES_RECOMPUTED_NOT_RUNTIME_QUALIFICATION")


def verify_normal_v2(data_root: Path, result_root: Path, manifest_sha: str,
                     target_index: Path, target_sha: str) -> None:
    from normal_fit import validation_metrics
    from normal_inputs import read_normal_fit_inputs

    hashes = json.loads((result_root / "hashes.json").read_text(encoding="utf-8"))
    paths = {file.relative_to(result_root).as_posix(): file for file in result_root.rglob("*") if file.is_file()}
    paths.pop("hashes.json")
    if (hashes.keys() != paths.keys()
            or any(file.resolve() != file or sha(file) != hashes[name] for name, file in paths.items())):
        raise ValueError("NORMAL_V2_RESULT_INTEGRITY")
    result = json.loads(paths["result.json"].read_text(encoding="utf-8"))
    checkpoint = {name.removeprefix("v2/"): pin for name, pin in hashes.items()
                  if name.startswith("v2/fit/finetuned-ckpt/")}
    if (result["classification"] != "DATASET_V2_NORMAL_FIT_RELOAD_VALIDATION_COMPLETED"
            or result["policy"] != NORMAL_V2_POLICY or result["steps"] != NORMAL_V2_POLICY["steps"]
            or result["source_rev"] != SOURCE_REV or result["checkpoint_rev"] != CHECKPOINT_REV
            or result["train_runs"] != 3 or result["validation_runs"] != 1
            or result["confirmed_parameter_change"] is not True or result["trainable_parameters"] <= 0
            or not result["losses"] or not np.isfinite(result["losses"]).all()
            or result["selection_sha256"] != manifest_sha or result["target_index_sha256"] != target_sha
            or checkpoint != result["checkpoint_files"]
            or not any(name.endswith("/adapter_model.safetensors") for name in checkpoint)):
        raise ValueError("NORMAL_V2_RUN_INCOMPLETE")
    fit, _ = read_normal_fit_inputs(data_root, data_root / "manifest.json", manifest_sha, target_index, target_sha)
    observed = np.asarray(fit["VALIDATION_NORMAL"], dtype=np.float32)[:, :, -1:]
    with np.load(paths["v2/validation-forecasts.npz"], allow_pickle=False) as predictions:
        fields = ("pretrained", "adapted", "reloaded")
        if set(predictions.files) != set(fields):
            raise ValueError("NORMAL_V2_FORECAST_EVIDENCE")
        recomputed = validation_metrics(observed, *(predictions[field] for field in fields))
    if any(result[field] != value for field, value in recomputed.items()):
        raise ValueError("NORMAL_V2_METRIC_RECOMPUTATION")
    print("DATASET_V2_NORMAL_VALIDATION_AND_CHECKPOINT_BYTES_VERIFIED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--data-manifest-sha256", required=True)
    parser.add_argument("--v2-target-index", type=Path)
    parser.add_argument("--v2-target-index-sha256")
    args = parser.parse_args()
    if (args.v2_target_index is None) != (args.v2_target_index_sha256 is None):
        parser.error("Dataset v2 requires both the target index and its SHA-256")
    if args.v2_target_index is not None:
        verify_normal_v2(args.data, args.result.absolute(), args.data_manifest_sha256,
                         args.v2_target_index, args.v2_target_index_sha256)
    else:
        verify(args.data, args.result, args.data_manifest_sha256)
