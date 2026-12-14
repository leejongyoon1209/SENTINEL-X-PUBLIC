"""One fixed CUDA/SLURM Chronos-2 LoRA experiment. Imports models only in run()."""
from __future__ import annotations

import argparse
import gc
import importlib.metadata
import json
import os
import platform
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from experiment import (
    CHECKPOINT_REV,
    COHORTS,
    NORMAL_V2_POLICY,
    POLICY,
    SOURCE_REV,
    contexts,
    load_bundle,
    metrics,
    residuals,
    sha,
    verify_set,
    write_arrays,
    write_json,
)


def verify_lora(names: list[str], count: int) -> None:
    if count <= 0 or not names or any("lora_" not in name for name in names):
        raise ValueError("NOT_LORA_ONLY_REFUSE_FULL_FINETUNE")


def verify_gpu(torch: Any) -> str:
    if not torch.cuda.is_available() or torch.cuda.device_count() != 1:
        raise ValueError("ONE_CUDA_DEVICE_REQUIRED")
    name = str(torch.cuda.get_device_name(0))
    if name not in {"NVIDIA GeForce RTX 3090", "NVIDIA RTX 3090", "GeForce RTX 3090", "RTX 3090"}:
        raise ValueError("APPROVED_RTX3090_REQUIRED")
    return name


def fit_pipeline(pipeline: Any, inputs: list[dict[str, Any]],
                 validation: list[dict[str, Any]], output: Path, callback: Any, *,
                 context_length: int = 23) -> Any:
    return pipeline.fit(
        inputs=inputs, validation_inputs=validation, finetune_mode="lora",
        lora_config=POLICY["lora"], context_length=context_length, min_past=context_length,
        prediction_length=1, num_steps=POLICY["steps"], batch_size=7,
        learning_rate=POLICY["learning_rate"], output_dir=output,
        callbacks=[callback], seed=POLICY["seed"], data_seed=POLICY["seed"],
        logging_steps=1, eval_steps=25, save_steps=25,
        report_to="none", dataloader_num_workers=0,
    )


def reload_adapter(pipeline_type: Any, peft_type: Any, checkpoint: Path,
                   adapter: Path, torch: Any, dtype: Any) -> Any:
    # Match fit's base-weight construction: BF16 load, then copy into the
    # training model dtype. Do not compare an unmerged adapter to a BF16 merge.
    pipeline = pipeline_type.from_pretrained(
        str(checkpoint), device_map="cuda", torch_dtype=torch.bfloat16,
        local_files_only=True,
    )
    pipeline.model.to(dtype=dtype)
    pipeline.model = peft_type.from_pretrained(
        pipeline.model, str(adapter), is_trainable=False, local_files_only=True,
    )
    pipeline.model.eval()
    return pipeline


def reload_comparison(reference: np.ndarray[Any, Any], replay: np.ndarray[Any, Any]) -> dict[str, Any]:
    report: dict[str, Any] = {"reference_shape": list(reference.shape),
                              "replay_shape": list(replay.shape),
                              "rtol": 1e-4, "atol": 1e-5, "match": False}
    if reference.shape != replay.shape or not np.isfinite(reference).all() or not np.isfinite(replay).all():
        return report
    difference = np.abs(replay.astype(np.float64) - reference.astype(np.float64))
    bound = 1e-5 + 1e-4 * np.abs(reference.astype(np.float64))
    report.update(match=bool(np.allclose(replay, reference, rtol=1e-4, atol=1e-5)),
                  max_abs_difference=float(difference.max()),
                  outside_tolerance=int(np.count_nonzero(difference > bound)))
    return report


def admitted_runtime(args: argparse.Namespace) -> tuple[Any, Any, Any, Any]:
    if not os.environ.get("SLURM_JOB_ID") or "master" in platform.node().lower():
        raise ValueError("ALLOCATED_COMPUTE_NODE_REQUIRED")
    for name in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"):
        if os.environ.get(name) != "1":
            raise ValueError("OFFLINE_MODEL_LOADING_REQUIRED")
    import torch

    gpu_name = verify_gpu(torch)
    print(json.dumps({"gpu_admission": "RTX3090_VERIFIED", "gpu": gpu_name,
                      "slurm_job": os.environ["SLURM_JOB_ID"]}), flush=True)
    verify_set(args.checkpoint, args.checkpoint_set_sha256, complete=True)
    verify_set(args.environment, args.environment_set_sha256)
    revision = (args.environment / "source-revision.txt").read_text().strip()
    if revision != SOURCE_REV:
        raise ValueError("UPSTREAM_SOURCE_PIN")
    # Check the exact installed distribution tree against the audited source clone.
    source = args.source / "src/chronos"
    rev = subprocess.check_output(["git", "-C", str(args.source), "rev-parse", "HEAD"], text=True).strip()
    if rev != SOURCE_REV:
        raise ValueError("SOURCE_CLONE_PIN")
    subprocess.run(["git", "-C", str(args.source), "diff", "--quiet", "HEAD", "--", "src/chronos"],
                   check=True)
    frozen_packages = sorted((args.environment / "pip-freeze.txt").read_text().splitlines())
    current_packages = sorted(subprocess.check_output(
        [sys.executable, "-m", "pip", "freeze", "--all"], text=True).splitlines())
    if current_packages != frozen_packages:
        raise ValueError("ENVIRONMENT_CHANGED_NO_INSTALL_ALLOWED")
    import chronos
    import peft
    from chronos import Chronos2Pipeline
    from transformers import TrainerCallback

    if not hasattr(peft, "LoraConfig"):
        raise ValueError("PEFT_LORA_REQUIRED_NO_FULL_FALLBACK")
    installed = Path(chronos.__file__).parent
    if ({p.relative_to(source).as_posix() for p in source.rglob("*.py")}
            != {p.relative_to(installed).as_posix() for p in installed.rglob("*.py")}):
        raise ValueError("INSTALLED_SOURCE_FILESET")
    for original in source.rglob("*.py"):
        if sha(original) != sha(installed / original.relative_to(source)):
            raise ValueError("INSTALLED_SOURCE_DIFFERS_FROM_PIN")
    random.seed(POLICY["seed"])
    torch.manual_seed(POLICY["seed"])
    torch.cuda.manual_seed_all(POLICY["seed"])
    np.random.seed(POLICY["seed"])
    torch.use_deterministic_algorithms(True, warn_only=True)
    torch.cuda.reset_peak_memory_stats()
    return torch, Chronos2Pipeline, peft.PeftModel, TrainerCallback


def evidence_callback(TrainerCallback: Any, torch: Any, output: Path) -> Any:
    class EvidenceCallback(TrainerCallback):  # type: ignore[misc]
        def __init__(self) -> None:
            self.steps = 0
            self.trainable = 0
            self.changed = False
            self.initial: dict[str, Any] = {}

        def on_train_begin(self, _args: Any, state: Any, control: Any, **kwargs: Any) -> None:
            model = kwargs["model"]
            params = [(n, p) for n, p in model.named_parameters() if p.requires_grad]
            self.trainable = sum(p.numel() for _, p in params)
            verify_lora([n for n, _ in params], self.trainable)
            self.initial = {n: p.detach().cpu().clone() for n, p in params}

        def on_log(self, _args: Any, state: Any, control: Any,
                   logs: dict[str, Any] | None = None, **kwargs: Any) -> None:
            if logs:
                record = {"step": int(state.global_step), **logs}
                with (output / "trainer-log.jsonl").open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(record, allow_nan=False) + "\n")

        def on_train_end(self, _args: Any, state: Any, control: Any, **kwargs: Any) -> None:
            self.steps = int(state.global_step)
            self.changed = any(not torch.equal(self.initial[n], p.detach().cpu())
                               for n, p in kwargs["model"].named_parameters()
                               if n in self.initial)

    return EvidenceCallback()


def run(args: argparse.Namespace) -> dict[str, Any]:
    torch, Chronos2Pipeline, peft_type, TrainerCallback = admitted_runtime(args)
    if sha(args.data / "manifest.json") != args.data_manifest_sha256:
        raise ValueError("DATA_MANIFEST_PIN")
    manifest, data = load_bundle(args.data)
    output = args.output
    start = time.monotonic()
    logs: list[dict[str, Any]] = []
    callback = evidence_callback(TrainerCallback, torch, output)
    pipeline = Chronos2Pipeline.from_pretrained(
        str(args.checkpoint), device_map="cuda", torch_dtype=torch.bfloat16,
        local_files_only=True,
    )
    if 0.5 not in pipeline.quantiles:
        raise ValueError("MEDIAN_QUANTILE_UNAVAILABLE")

    def forecast(model: Any, name: str) -> np.ndarray[Any, Any]:
        # No observed target or label is ever passed to predict(). Groups remain independent.
        model.model.eval()
        inputs = [{"target": item} for item in contexts(data[name])]
        predicted = model.predict(inputs, prediction_length=1, context_length=23,
                                  batch_size=7, cross_learning=False)
        q = model.quantiles.index(0.5)
        values = np.stack([item[:, q, :1].float().cpu().numpy() for item in predicted])
        if values.shape != (len(inputs), 7, 1) or not np.isfinite(values).all():
            raise ValueError("FORECAST_SHAPE_OR_VALUES")
        return values.astype(np.float32)

    before = {name: forecast(pipeline, name) for name in ("calibration", *COHORTS)}
    write_arrays(output / "pretrained-forecasts.npz", before)
    # Only normal train/validation arrays go into the native forecasting objective.
    adapted = fit_pipeline(pipeline, [{"target": x} for x in data["train"]],
                           [{"target": x} for x in data["validation_fit"]],
                           output / "fit", callback)
    if callback.steps != POLICY["steps"] or not callback.changed:
        raise ValueError("NO_CONFIRMED_PARAMETER_UPDATE_OR_STEP_COUNT")
    params = [(n, p) for n, p in adapted.model.named_parameters() if p.requires_grad]
    verify_lora([n for n, _ in params], sum(p.numel() for _, p in params))
    training_log = [json.loads(line) for line in (output / "trainer-log.jsonl").read_text().splitlines()]
    logs.extend(training_log)
    losses = [float(row["loss"]) for row in logs if "loss" in row]
    if not losses or not np.isfinite(losses).all():
        raise ValueError("NO_FINITE_TRAINING_LOSS")
    reload_dtype = adapted.model.dtype
    parameter_dtypes = {name: str(value.dtype) for name, value in adapted.model.named_parameters()}
    after = {name: forecast(adapted, name) for name in ("calibration", *COHORTS)}
    del adapted, pipeline
    gc.collect()
    torch.cuda.empty_cache()
    reloaded = reload_adapter(Chronos2Pipeline, peft_type, args.checkpoint,
                              output / "fit/finetuned-ckpt", torch, reload_dtype)
    if {name: str(value.dtype) for name, value in reloaded.model.named_parameters()} != parameter_dtypes:
        raise ValueError("ADAPTED_RELOAD_PARAMETER_LAYOUT_OR_DTYPE")
    replay = forecast(reloaded, "calibration")
    comparison = reload_comparison(after["calibration"], replay)
    write_json(output / "reload-check.json", comparison)
    if not comparison["match"]:
        raise ValueError("ADAPTED_RELOAD_MISMATCH")
    write_arrays(output / "adapted-forecasts.npz", after)
    # Restricted truth is first opened after training, forecast sealing and reload.
    labels = json.loads((args.data / "labels.json").read_text(encoding="utf-8"))
    result: dict[str, Any] = {
        "classification": "PRELIMINARY_GPU_ADAPTATION_COMPLETED_NOT_DATASET_V2",
        "policy": POLICY, "input_manifest_sha256": sha(args.data / "manifest.json"),
        "source_rev": SOURCE_REV, "checkpoint_rev": CHECKPOINT_REV, "license": "Apache-2.0",
        "checkpoint_set_sha256": args.checkpoint_set_sha256,
        "environment_set_sha256": args.environment_set_sha256,
        "steps": callback.steps, "trainable_parameters": callback.trainable,
        "confirmed_parameter_change": callback.changed, "reload": True,
        "losses": losses, "elapsed_seconds": time.monotonic() - start,
        "gpu": torch.cuda.get_device_name(0), "cuda": torch.version.cuda,
        "pytorch": torch.__version__, "python": platform.python_version(),
        "driver": subprocess.check_output(["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"], text=True).strip(),
        "packages": {p: importlib.metadata.version(p) for p in ("numpy", "torch", "transformers", "peft")},
        "peak_allocated_bytes": torch.cuda.max_memory_allocated(),
        "peak_reserved_bytes": torch.cuda.max_memory_reserved(),
        "slurm_job": os.environ["SLURM_JOB_ID"], "arms": {},
        "limitations": manifest["label_limitation"],
    }
    for arm, predictions in (("pretrained", before), ("adapted", after)):
        calibration = residuals(predictions["calibration"], data["calibration"])
        threshold = float(np.quantile(calibration, 1 - POLICY["fpr"], method="higher"))
        cohorts: dict[str, Any] = {}
        all_scores, all_labels = [], []
        for name in COHORTS:
            scores = residuals(predictions[name], data[name])
            truth = np.asarray(labels[name]["binary"])
            cohorts[name] = metrics(scores, truth, threshold)
            # V1 synthetic condition IDs, not formal F1–F6 attack families.
            conditions = labels[name]["conditions"]
            cohorts[name]["v1_conditions"] = {
                condition: metrics(scores[np.asarray(conditions) == condition],
                                   truth[np.asarray(conditions) == condition], threshold)
                for condition in sorted({c for c in conditions if c is not None})
            }
            all_scores.append(scores)
            all_labels.append(truth)
        result["arms"][arm] = {"threshold": threshold, "calibration_split": "calibration",
                               "cohorts": cohorts,
                               "overall": metrics(np.concatenate(all_scores), np.concatenate(all_labels), threshold)}
    return result


def run_dataset_v2(args: argparse.Namespace) -> dict[str, Any]:
    from normal_fit import fit_and_reload_normal

    torch, pipeline_type, peft_type, trainer_callback = admitted_runtime(args)
    selection = args.data / "manifest.json"
    if sha(selection) != args.data_manifest_sha256 or sha(args.v2_target_index) != args.v2_target_index_sha256:
        raise ValueError("DATASET_V2_INPUT_PIN")
    output = args.output / "v2"
    start = time.monotonic()
    pipeline = pipeline_type.from_pretrained(
        str(args.checkpoint), device_map="cuda", torch_dtype=torch.bfloat16, local_files_only=True,
    )
    callback = evidence_callback(trainer_callback, torch, output)
    result = fit_and_reload_normal(
        dataset_root=args.data, selection=selection, selection_sha256=args.data_manifest_sha256,
        target_index=args.v2_target_index, target_index_sha256=args.v2_target_index_sha256,
        output=output, checkpoint=args.checkpoint, pipeline=pipeline, pipeline_type=pipeline_type,
        peft_type=peft_type, torch=torch, callback=callback,
    )
    checkpoint = output / "fit/finetuned-ckpt"
    weights = {path.relative_to(output).as_posix(): sha(path)
               for path in sorted(checkpoint.rglob("*")) if path.is_file()}
    if not weights or not any(path.endswith("adapter_model.safetensors") for path in weights):
        raise ValueError("NORMAL_FIT_ADAPTER_NOT_SAVED")
    return {
        **result, "classification": "DATASET_V2_NORMAL_FIT_RELOAD_VALIDATION_COMPLETED",
        "policy": NORMAL_V2_POLICY,
        "trainable_parameters": callback.trainable, "confirmed_parameter_change": callback.changed,
        "checkpoint_files": weights, "source_rev": SOURCE_REV, "checkpoint_rev": CHECKPOINT_REV,
        "checkpoint_set_sha256": args.checkpoint_set_sha256, "environment_set_sha256": args.environment_set_sha256,
        "slurm_job": os.environ["SLURM_JOB_ID"],
        "gpu": torch.cuda.get_device_name(0), "elapsed_seconds": time.monotonic() - start,
        "peak_allocated_bytes": torch.cuda.max_memory_allocated(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    for name in ("data", "checkpoint", "environment", "source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("data-manifest-sha256", "checkpoint-set-sha256", "environment-set-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--v2-target-index", type=Path)
    parser.add_argument("--v2-target-index-sha256")
    args = parser.parse_args()
    if (args.v2_target_index is None) != (args.v2_target_index_sha256 is None):
        parser.error("Dataset v2 requires both the target index and its SHA-256")
    args.output.mkdir(parents=False, exist_ok=False)
    write_json(args.output / "policy.json", NORMAL_V2_POLICY if args.v2_target_index is not None else POLICY)
    write_json(args.output / "caller-source.json", {p.name: sha(p) for p in Path(__file__).parent.glob("*.py")})
    try:
        result = run_dataset_v2(args) if args.v2_target_index is not None else run(args)
    except Exception as error:  # Persist genuine failures; exit nonzero, never report success.
        write_json(args.output / "status.json", {"classification": "FAILED_NO_RETRY",
                   "error_type": type(error).__name__, "message": str(error)[:500]})
        raise
    write_json(args.output / "result.json", result)
    files = sorted(p for p in args.output.rglob("*") if p.is_file())
    write_json(args.output / "hashes.json", {p.relative_to(args.output).as_posix(): sha(p) for p in files})
    print(result["classification"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
