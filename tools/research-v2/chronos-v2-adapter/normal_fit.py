"""Fit and check an unmerged Chronos-2 adapter on admitted Dataset v2 NORMAL."""

import json
from hashlib import sha256

import numpy as np

from experiment import NORMAL_V2_POLICY, write_arrays
from normal_inputs import read_normal_fit_inputs
from train_chronos import fit_pipeline, reload_adapter, reload_comparison, verify_gpu, verify_lora


def validation_metrics(observed, baseline, adapted, replay):
    mask = np.isfinite(observed)
    if (observed.ndim != 3 or observed.shape[1:] != (NORMAL_V2_POLICY["channels"], 1)
            or not mask.any() or any(values.shape != observed.shape or not np.isfinite(values[mask]).all()
                                    for values in (baseline, adapted, replay))):
        raise ValueError("NORMAL_VALIDATION_FORECAST")
    check = reload_comparison(adapted[mask], replay[mask])
    if not check["match"]:
        raise ValueError("NORMAL_FIT_RELOAD_MISMATCH")
    per_feature = []
    for index in range(observed.shape[1]):
        valid = mask[:, index, :]
        actual = observed[:, index, :][valid]
        count = int(valid.sum())
        per_feature.append({
            "position": index + 1, "valid_target_count": count,
            "pretrained_mae": float(np.abs(baseline[:, index, :][valid] - actual).mean()) if count else None,
            "adapted_mae": float(np.abs(replay[:, index, :][valid] - actual).mean()) if count else None,
        })
    return {
        "reload": check, "observed_validation_cells": int(mask.sum()),
        "pretrained_validation_mae": float(np.abs(baseline[mask] - observed[mask]).mean()),
        "adapted_validation_mae": float(np.abs(replay[mask] - observed[mask]).mean()),
        "per_feature": per_feature,
    }


def fit_and_reload_normal(*, dataset_root, selection, selection_sha256, target_index,
                          target_index_sha256, output, checkpoint, pipeline, pipeline_type,
                          peft_type, torch, callback):
    """Called inside the existing pinned single-GPU environment admission.

    The pinned runner must supply its parameter-update callback and verifies
    the exact input, installed upstream, environment and checkpoint inventories.
    Keep this output under the restricted TRAIN/VALIDATION run directory.
    """
    verify_gpu(torch)
    fit, forecast = read_normal_fit_inputs(
        dataset_root, selection, selection_sha256, target_index, target_index_sha256,
    )
    output.mkdir()
    precision = {"device_type":"cuda", "autocast_dtype":"bfloat16",
                 "all_forecast_arms_use_same_precision":True,
                 "reload_rtol":1e-4, "reload_atol":1e-5}
    with (output / "prediction-precision.json").open("x", encoding="utf-8") as stream:
        json.dump(precision, stream, sort_keys=True); stream.write("\n")
    train, val = "TRAIN_NORMAL", "VALIDATION_NORMAL"
    inputs = {split: [{"target": np.asarray(row, dtype=np.float32)} for row in fit[split]]
              for split in (train, val)}
    context = [{"target": np.asarray(row, dtype=np.float32)} for row in forecast[val]]
    observed = np.asarray(fit[val], dtype=np.float32)[:, :, -1:]
    mask = np.isfinite(observed)
    context_length = NORMAL_V2_POLICY["context"]

    def predict(model):
        model.model.eval()
        if 0.5 not in model.quantiles:
            raise ValueError("NORMAL_FIT_MEDIAN_UNAVAILABLE")
        q = model.quantiles.index(0.5)
        # Upstream Trainer leaves a BF16 autocast forward wrapper on its fitted
        # model. eval() and matching parameter dtypes do not remove that wrapper.
        # Make the same inference precision explicit for baseline, fit and reload.
        with torch.inference_mode(), torch.autocast(device_type="cuda", dtype=torch.bfloat16):
            pred = np.stack([row[:, q, :1].float().cpu().numpy() for row in model.predict(
                context, prediction_length=1, context_length=context_length, batch_size=24, cross_learning=False)])
        if pred.shape != observed.shape or not np.isfinite(pred[mask]).all():
            raise ValueError("NORMAL_VALIDATION_FORECAST")
        return pred

    baseline = predict(pipeline)
    adapted = fit_pipeline(pipeline, inputs[train], inputs[val], output / "fit", callback,
                           context_length=context_length)
    if callback.steps != NORMAL_V2_POLICY["steps"] or not callback.changed:
        raise ValueError("NORMAL_FIT_PARAMETER_UPDATE")
    losses = [float(row["loss"]) for line in (output / "trainer-log.jsonl").read_text().splitlines()
              if "loss" in (row := json.loads(line))]
    if not losses or not np.isfinite(losses).all():
        raise ValueError("NORMAL_FIT_FINITE_LOSS")
    params = [(name, value) for name, value in adapted.model.named_parameters() if value.requires_grad]
    verify_lora([name for name, _ in params], sum(value.numel() for _, value in params))
    after = predict(adapted)
    with (output / "parameter-update-evidence.json").open("x", encoding="utf-8") as stream:
        json.dump({"steps":callback.steps, "confirmed_parameter_change":callback.changed,
                   "trainable_parameters":callback.trainable,
                   "trainer_forward_wrapper_present":hasattr(adapted.model,"_original_forward"),
                   "saved_adapter_sha256":sha256((output / "fit/finetuned-ckpt/adapter_model.safetensors").read_bytes()).hexdigest()},
                  stream, sort_keys=True); stream.write("\n")
    dtype = adapted.model.dtype
    layout = {name: str(value.dtype) for name, value in adapted.model.named_parameters()}
    del params, adapted, pipeline
    torch.cuda.empty_cache()
    reloaded = reload_adapter(pipeline_type, peft_type, checkpoint, output / "fit/finetuned-ckpt", torch, dtype)
    if {name: str(value.dtype) for name, value in reloaded.model.named_parameters()} != layout:
        raise ValueError("NORMAL_FIT_RELOAD_LAYOUT")
    replay = predict(reloaded)
    # Preserve diagnostic forecasts before a strict comparison can fail.
    write_arrays(output / "validation-forecasts.npz", {"pretrained": baseline, "adapted": after, "reloaded": replay})
    metrics = {
        "selection_sha256": selection_sha256, "target_index_sha256": target_index_sha256,
        "train_runs": len(inputs[train]), "validation_runs": len(inputs[val]),
        "steps": callback.steps, "losses": losses,
        "prediction_precision":precision,
        **validation_metrics(observed, baseline, after, replay),
    }
    with (output / "normal-fit-result.json").open("x", encoding="utf-8") as stream:
        json.dump(metrics, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
    return metrics
