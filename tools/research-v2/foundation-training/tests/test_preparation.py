"""Synthetic-only contract tests; no training, checkpoint load, network or CUDA."""
from __future__ import annotations

import ast
import json
import os
from argparse import Namespace
from itertools import pairwise
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from experiment import (
    COHORTS,
    FEATURES,
    FINGERPRINT,
    POLICY,
    SPLIT_HASH,
    channels,
    contexts,
    exclude_used,
    load_bundle,
    metrics,
    nonoverlapping,
    residuals,
    sha,
    verify_set,
    write_arrays,
    write_json,
)
from train_chronos import fit_pipeline, run, verify_lora
from verify_result import verify


def test_channel_transpose_no_padding() -> None:
    raw = np.arange(2 * 24 * 7, dtype=np.float32).reshape(2, 24, 7)
    output = channels(raw)
    assert output.shape == (2, 7, 24)
    np.testing.assert_array_equal(output[1, 3], raw[1, :, 3])


def test_target_never_reaches_context() -> None:
    raw = np.zeros((2, 7, 24), np.float32)
    raw[:, :, 23] = 999
    assert contexts(raw).shape == (2, 7, 23)
    assert not contexts(raw).any()
    np.testing.assert_array_equal(residuals(np.zeros((2, 7, 1), np.float32), raw), [998001, 998001])


@pytest.mark.parametrize("shape", [(2, 6, 24), (2, 24, 7), (2, 7, 23)])
def test_invalid_model_shapes(shape: tuple[int, ...]) -> None:
    with pytest.raises(ValueError, match="MODEL_SHAPE"):
        contexts(np.zeros(shape, np.float32))


def test_disjoint_deterministic_selection() -> None:
    first = np.arange(100)
    last = first + 3
    selected = nonoverlapping(first, last, np.arange(100), 10)
    np.testing.assert_array_equal(selected, nonoverlapping(first, last, np.arange(100), 10))
    ordered = sorted(first[selected])
    assert all(b > a + 3 for a, b in pairwise(ordered))


def test_no_downsampling_around_insufficient_data() -> None:
    with pytest.raises(ValueError, match="INSUFFICIENT_DISJOINT_SAMPLES"):
        nonoverlapping(np.arange(5), np.arange(5) + 23, np.arange(5), 3)


def test_global_cohort_overlap_rejected_before_sampling() -> None:
    first = np.arange(10)
    candidates = exclude_used(first, first + 3, np.arange(10), [(2, 5)])
    np.testing.assert_array_equal(candidates, [6, 7, 8, 9])


@pytest.mark.parametrize("names,count", [([], 0), (["backbone.weight"], 10), (["head.bias"], 2)])
def test_full_finetune_fallback_rejected(names: list[str], count: int) -> None:
    with pytest.raises(ValueError, match="NOT_LORA_ONLY"):
        verify_lora(names, count)


def test_lora_parameters_accepted() -> None:
    verify_lora(["base_model.self_attention.q.lora_A.default.weight"], 8)


def test_fit_call_only_receives_supplied_normal_arrays(tmp_path: Path) -> None:
    class Pipeline:
        def fit(self, **kwargs: Any) -> object:
            assert kwargs["inputs"] is train
            assert kwargs["validation_inputs"] is validation
            assert kwargs["min_past"] == kwargs["context_length"] == 23
            assert kwargs["finetune_mode"] == "lora"
            assert kwargs["num_steps"] == 100
            assert kwargs["lora_config"] == POLICY["lora"]
            return self

    train = [{"target": np.zeros((7, 24), np.float32)}]
    validation = [{"target": np.ones((7, 24), np.float32)}]
    pipeline = Pipeline()
    assert fit_pipeline(pipeline, train, validation, tmp_path, object()) is pipeline


def test_exact_confusion_counts() -> None:
    result = metrics(np.array([0, 2, 3, 0], np.float32), np.array([0, 0, 1, 1]), 1)
    assert [result[key] for key in ("TP", "FP", "TN", "FN")] == [1, 1, 1, 1]
    assert result["precision"] == result["recall"] == result["fpr"] == 0.5


def test_pure_class_undefined_recall() -> None:
    assert metrics(np.zeros(3, np.float32), np.zeros(3), 1)["recall"] is None


def test_manifest_tampering(tmp_path: Path) -> None:
    counts = {"train": 512, "validation_fit": 128, "calibration": 128,
              **dict.fromkeys(COHORTS, 64)}
    arrays = {name: np.zeros((count, 7, 24), np.float32) for name, count in counts.items()}
    write_arrays(tmp_path / "values.npz", arrays)
    write_json(tmp_path / "labels.json", {})
    write_json(tmp_path / "selection.json", {})
    write_json(tmp_path / "manifest.json", {
        "policy": POLICY, "features": FEATURES, "dataset_fingerprint": FINGERPRINT,
        "split_manifest_sha256": SPLIT_HASH,
        "files": {name: sha(tmp_path / name) for name in ("values.npz", "labels.json", "selection.json")},
    })
    assert len(load_bundle(tmp_path)[1]) == 9
    (tmp_path / "labels.json").write_text("tampered", encoding="utf-8")
    with pytest.raises(ValueError, match="INPUT_DIGEST"):
        load_bundle(tmp_path)


def test_checksum_identity_content_and_traversal(tmp_path: Path) -> None:
    (tmp_path / "payload").write_bytes(b"synthetic")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(tmp_path / "payload") + "  payload\n", encoding="utf-8")
    assert "payload" in verify_set(tmp_path, sha(listing))
    with pytest.raises(ValueError, match="CHECKSUM_SET_IDENTITY"):
        verify_set(tmp_path, "0" * 64)
    (tmp_path / "payload").write_bytes(b"bad")
    with pytest.raises(ValueError, match="CHECKSUM_CONTENT"):
        verify_set(tmp_path, sha(listing))
    listing.write_text("0" * 64 + "  ../payload\n", encoding="utf-8")
    with pytest.raises(ValueError, match="UNSAFE_CHECKSUM_ENTRY"):
        verify_set(tmp_path, sha(listing))


def test_python311_and_submission_log_parent() -> None:
    directory = Path(__file__).parents[1]
    for path in directory.glob("*.py"):
        ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 11))
    shell = (directory / "submit.sh").read_text(encoding="utf-8")
    assert shell.index('mkdir "$RUN"') < shell.index("sbatch --parsable")
    assert "pip install" not in shell and "ssh " not in shell
    assert '"$RUN/SHA256SUMS.txt"' in (directory / "collect.sh").read_text(encoding="utf-8")


def test_submission_resources_and_gpu_admission_remain_fixed() -> None:
    directory = Path(__file__).parents[1]
    shell = (directory / "submit.sh").read_text(encoding="utf-8")
    for option in ("--partition=debug_ce_ugrad", '--gres="$GPU_GRES"', "--cpus-per-task=4",
                   "--mem=32G", "--time=01:00:00"):
        assert option in shell
    assert shell.count("sbatch --parsable") == 1
    assert "--requeue" not in shell
    assert "--no-requeue" in shell
    assert '--nodelist="$GPU_NODE"' in shell
    assert shell.index("OWNER_JOB_APPROVAL_REQUIRED") < shell.index("--select")
    assert shell.index("--select") < shell.index('mkdir "$RUN"')
    trainer = (directory / "train_chronos.py").read_text(encoding="utf-8")
    assert trainer.index('raise ValueError("APPROVED_RTX3090_REQUIRED")') < trainer.index(
        "adapted = fit_pipeline")
    assert 'torch.cuda.device_count() != 1' in trainer
    assert trainer.index("gpu_name = verify_gpu(torch)") < trainer.index("verify_set(args.checkpoint")
    assert trainer.index("gpu_name = verify_gpu(torch)") < trainer.index("    import chronos")


def test_labels_not_available_to_fit() -> None:
    directory = Path(__file__).parents[1]
    source = (directory / "train_chronos.py").read_text(encoding="utf-8")
    assert source.index("adapted = fit_pipeline") < source.index("labels = json.loads")
    assert 'cross_learning=False' in source
    assert 'local_files_only=True' in source
    assert '"INPUT_BINDING"' in (directory / "experiment.py").read_text(encoding="utf-8")
    assert json.loads(json.dumps(POLICY))["steps"] > 1


def test_unlisted_checkpoint_rejected(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(tmp_path / "config.json") + "  config.json\n", encoding="utf-8")
    verify_set(tmp_path, sha(listing), complete=True)
    (tmp_path / "model.safetensors").write_bytes(b"unlisted synthetic")
    with pytest.raises(ValueError, match="UNLISTED_CHECKPOINT_CONTENT"):
        verify_set(tmp_path, sha(listing), complete=True)


@pytest.mark.parametrize("relative", [
    ".cache/huggingface/download/config.json.metadata",
    ".cache/huggingface/download/config.json.lock",
    "nested/SHA256SUMS.txt",
])
def test_pinned_metadata_is_hashed_and_included(tmp_path: Path, relative: str) -> None:
    payload = tmp_path / relative
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_bytes(b"explicitly pinned synthetic metadata")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(payload) + "  ./" + relative + "\n", encoding="utf-8")
    pin = sha(listing)
    assert "./" + relative in verify_set(tmp_path, pin, complete=True)
    payload.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="CHECKSUM_CONTENT"):
        verify_set(tmp_path, pin, complete=True)


@pytest.mark.parametrize("relative", [
    "evil.safetensors", "unexpected.lock", "nested-SHA256SUMS.txt",
    "extra.safetensors", "extra-config.json",
])
def test_unpinned_metadata_is_not_a_filename_exemption(tmp_path: Path, relative: str) -> None:
    config = tmp_path / "config.json"
    config.write_bytes(b"{}")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(config) + "  config.json\n", encoding="utf-8")
    extra = tmp_path / relative
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_bytes(b"unapproved synthetic content")
    with pytest.raises(ValueError, match="UNLISTED_CHECKPOINT_CONTENT") as error:
        verify_set(tmp_path, sha(listing), complete=True)
    assert json.loads(str(error.value).split(" ", 1)[1])["unlisted"] == [relative]


def make_hf_checkpoint(root: Path) -> tuple[Path, str]:
    """Synthetic seven pinned metadata files and four observed lock positions."""
    payloads = (".gitattributes", "README.md", "config.json", "model.safetensors")
    names = [*payloads, *[
        ".cache/huggingface/download/" + name + ".metadata" for name in payloads
    ], *[".cache/huggingface/download/synthetic-" + str(i) + ".metadata" for i in range(3)]]
    lines = []
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"synthetic pinned content")
        lines.append(sha(path) + "  ./" + name + "\n")
    listing = root / "SHA256SUMS.txt"
    listing.write_text("".join(lines), encoding="utf-8")
    for name in payloads:
        (root / (".cache/huggingface/download/" + name + ".lock")).write_bytes(b"")
    return listing, sha(listing)


def test_seven_pinned_metadata_and_four_empty_locks(tmp_path: Path) -> None:
    listing, pin = make_hf_checkpoint(tmp_path)
    assert len(verify_set(tmp_path, pin, complete=True)) == 11
    assert sha(listing) == pin


@pytest.mark.parametrize("name", [".gitattributes", "README.md", "config.json", "model.safetensors"])
def test_exact_lock_substituted_content_rejected(tmp_path: Path, name: str) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    (tmp_path / (".cache/huggingface/download/" + name + ".lock")).write_bytes(b"not a lock")
    with pytest.raises(ValueError, match="UNSAFE_CHECKPOINT_DOWNLOAD_LOCK"):
        verify_set(tmp_path, pin, complete=True)


@pytest.mark.parametrize("name", ["extra.lock", "tokenizer.json", "model.safetensors.index.json",
                                "extra.safetensors", "README.md", "config.json"])
def test_extra_substantive_or_unknown_lock_rejected(tmp_path: Path, name: str) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    (tmp_path / ".cache/huggingface/download" / name).write_bytes(b"")
    with pytest.raises(ValueError, match="UNLISTED_CHECKPOINT_CONTENT"):
        verify_set(tmp_path, pin, complete=True)


def test_unexpected_empty_directory_rejected(tmp_path: Path) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    (tmp_path / "unexpected").mkdir()
    with pytest.raises(ValueError, match="UNEXPECTED_CHECKPOINT_DIRECTORY"):
        verify_set(tmp_path, pin, complete=True)


def test_pinned_metadata_still_required_and_hashed(tmp_path: Path) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    metadata = tmp_path / ".cache/huggingface/download/config.json.metadata"
    metadata.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="CHECKSUM_CONTENT"):
        verify_set(tmp_path, pin, complete=True)
    metadata.unlink()
    with pytest.raises(FileNotFoundError):
        verify_set(tmp_path, pin, complete=True)


def test_lock_without_pinned_payload_rejected(tmp_path: Path) -> None:
    listing, _ = make_hf_checkpoint(tmp_path)
    listing.write_text("".join(line for line in listing.read_text().splitlines(keepends=True)
                               if not line.endswith("  ./README.md\n")), encoding="utf-8")
    (tmp_path / "README.md").unlink()
    with pytest.raises(ValueError, match="UNSAFE_CHECKPOINT_DOWNLOAD_LOCK"):
        verify_set(tmp_path, sha(listing), complete=True)


def test_lock_cannot_be_directory(tmp_path: Path) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    lock = tmp_path / ".cache/huggingface/download/config.json.lock"
    lock.unlink()
    lock.mkdir()
    with pytest.raises(ValueError, match="UNEXPECTED_CHECKPOINT_DIRECTORY"):
        verify_set(tmp_path, pin, complete=True)


def test_lock_cannot_be_hardlink(tmp_path: Path) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    lock = tmp_path / ".cache/huggingface/download/config.json.lock"
    other = tmp_path / ".cache/huggingface/download/README.md.lock"
    lock.unlink()
    try:
        os.link(other, lock)
    except PermissionError:
        pytest.skip("OS denies synthetic hardlink creation; nlink guard tested separately")
    with pytest.raises(ValueError, match="UNSAFE_CHECKPOINT_DOWNLOAD_LOCK"):
        verify_set(tmp_path, pin, complete=True)


def test_multiple_link_count_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    lock = tmp_path / ".cache/huggingface/download/config.json.lock"
    original = Path.lstat

    def substituted(path: Path) -> os.stat_result:
        result = original(path)
        if path == lock:
            fields = list(result)
            fields[3] = 2  # st_nlink; no actual hardlink permission needed.
            return os.stat_result(fields)
        return result

    monkeypatch.setattr(Path, "lstat", substituted)
    with pytest.raises(ValueError, match="UNSAFE_CHECKPOINT_DOWNLOAD_LOCK"):
        verify_set(tmp_path, pin, complete=True)


@pytest.mark.parametrize("name", [".gitattributes", "README.md", "config.json", "model.safetensors"])
def test_payload_tampering_not_hidden_by_lock(tmp_path: Path, name: str) -> None:
    _, pin = make_hf_checkpoint(tmp_path)
    (tmp_path / name).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="CHECKSUM_CONTENT"):
        verify_set(tmp_path, pin, complete=True)


def test_missing_and_modified_model_files_rejected(tmp_path: Path) -> None:
    model = tmp_path / "model.safetensors"
    model.write_bytes(b"synthetic model")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(model) + "  model.safetensors\n", encoding="utf-8")
    pin = sha(listing)
    model.write_bytes(b"modified model")
    with pytest.raises(ValueError, match="CHECKSUM_CONTENT"):
        verify_set(tmp_path, pin, complete=True)
    model.unlink()
    with pytest.raises(FileNotFoundError):
        verify_set(tmp_path, pin, complete=True)


def test_unlisted_symlink_rejected(tmp_path: Path) -> None:
    model = tmp_path / "config.json"
    model.write_bytes(b"{}")
    listing = tmp_path / "SHA256SUMS.txt"
    listing.write_text(sha(model) + "  config.json\n", encoding="utf-8")
    link = tmp_path / ".cache"
    try:
        link.symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit creation of synthetic symlink")
    with pytest.raises(ValueError, match="UNSAFE_CHECKPOINT_SYMLINK"):
        verify_set(tmp_path, sha(listing), complete=True)


def test_numeric_npz_determinism_and_no_overwrite(tmp_path: Path) -> None:
    values = {"train": np.zeros((2, 7, 24), np.float32)}
    write_arrays(tmp_path / "first.npz", values)
    write_arrays(tmp_path / "second.npz", values)
    assert sha(tmp_path / "first.npz") == sha(tmp_path / "second.npz")
    with np.load(tmp_path / "first.npz", allow_pickle=False) as archive:
        np.testing.assert_array_equal(archive["train"], values["train"])
    with pytest.raises(FileExistsError):
        write_arrays(tmp_path / "first.npz", values)


def test_independent_saved_forecast_recomputation(tmp_path: Path) -> None:
    data_root, result_root = tmp_path / "data", tmp_path / "result"
    data_root.mkdir()
    result_root.mkdir()
    counts = {"train": 512, "validation_fit": 128, "calibration": 128,
              **dict.fromkeys(COHORTS, 64)}
    arrays = {name: np.zeros((count, 7, 24), np.float32) for name, count in counts.items()}
    write_arrays(data_root / "values.npz", arrays)
    labels = {name: {"binary": [0, 1] * 32} for name in COHORTS}
    write_json(data_root / "labels.json", labels)
    write_json(data_root / "selection.json", {})
    write_json(data_root / "manifest.json", {
        "policy": POLICY, "features": FEATURES, "dataset_fingerprint": FINGERPRINT,
        "split_manifest_sha256": SPLIT_HASH,
        "files": {name: sha(data_root / name) for name in ("values.npz", "labels.json", "selection.json")},
    })
    forecasts = {name: np.zeros((count, 7, 1), np.float32)
                for name, count in counts.items() if name in ("calibration", *COHORTS)}
    arms = {}
    for arm in ("pretrained", "adapted"):
        write_arrays(result_root / f"{arm}-forecasts.npz", forecasts)
        arms[arm] = {"threshold": 0.0, "cohorts": {
            name: metrics(np.zeros(64, np.float32), np.array(labels[name]["binary"]), 0)
            for name in COHORTS}}
    write_json(result_root / "result.json", {"steps": 100, "policy": POLICY,
               "reload": True, "confirmed_parameter_change": True, "arms": arms})
    write_json(result_root / "hashes.json", {p.name: sha(p) for p in result_root.iterdir()})
    verify(data_root, result_root, sha(data_root / "manifest.json"))
    with (result_root / "adapted-forecasts.npz").open("ab") as stream:
        stream.write(b"synthetic tamper")
    with pytest.raises(ValueError, match="RESULT_INTEGRITY"):
        verify(data_root, result_root, sha(data_root / "manifest.json"))


def test_login_node_execution_rejected_without_model_import(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    with pytest.raises(ValueError, match="ALLOCATED_COMPUTE_NODE_REQUIRED"):
        run(Namespace())


def test_online_mode_rejected_without_model_import(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SLURM_JOB_ID", "synthetic-not-a-job")
    monkeypatch.delenv("HF_HUB_OFFLINE", raising=False)
    with pytest.raises(ValueError, match="OFFLINE_MODEL_LOADING_REQUIRED"):
        run(Namespace())
