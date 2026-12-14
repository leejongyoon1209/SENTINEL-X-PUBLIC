"""Fixed preliminary Chronos-2 experiment; no model imports or execution here."""
from __future__ import annotations

import hashlib
import io
import json
import stat
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
from numpy.typing import NDArray

Array = NDArray[np.float32]
SOURCE_REV = "10afa9ebe016e514f9d7dc1aa873f66af57e116b"
CHECKPOINT_REV = "29ec3766d36d6f73f0696f85560a422f50e8498c"
# Only these observed HF download locks may be non-manifest artifacts. They
# contain no model data and are never opened for loading or locking here.
CHECKPOINT_DOWNLOAD_LOCKS = frozenset(
    ".cache/huggingface/download/" + name + ".lock"
    for name in (".gitattributes", "README.md", "config.json", "model.safetensors")
)
FINGERPRINT = "08f6eb5fcb461e05899c39873df91e2767273d45d8a3e012e3d4e87fb09fddee"
SPLIT_HASH = "7ef1625db03e129b805c134befe0b24f4efb04aae6c573b22f541dc5b87a8d5b"
FEATURES = (
    "auth_attempt_count_5m", "failed_login_count_5m", "successful_login_count_5m",
    "unique_accounts_attempted_5m", "unique_accounts_failed_5m", "failure_rate_5m",
    "attempt_velocity_5m",
)
POLICY: dict[str, Any] = {
    "version": "chronos2-v1-preliminary-1", "seed": 82301, "steps": 100,
    "context": 23, "prediction_length": 1, "channels": 7, "batch_size": 7,
    "learning_rate": 1e-5, "train_limit": 512, "validation_limit": 256,
    "test_per_cohort": 64, "fpr": 0.01, "method": "official_lora",
    "lora": {"r": 8, "lora_alpha": 16, "lora_dropout": 0.0,
             "target_modules": ["self_attention.q", "self_attention.v",
                                "self_attention.k", "self_attention.o",
                                "output_patch_embedding.output_layer"]},
}
NORMAL_V2_POLICY: dict[str, Any] = {
    "version": "chronos2-v2-normal-one-fit-v1",
    **{name: POLICY[name] for name in ("seed", "steps", "prediction_length", "batch_size",
                                      "learning_rate", "method", "lora")},
    "context": 60, "channels": 24, "always_missing_feature_indexes": [15, 23],
    "train_runs": 3, "validation_runs": 1,
}
COHORTS = ("TEST_FUTURE_BENIGN", "TEST_HOLDOUT_BENIGN", "TEST_HARD_NEGATIVE",
           "TEST_KNOWN", "TEST_EVASION_SEEN_TENANT", "TEST_EVASION_HOLDOUT_TENANT")


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def write_arrays(path: Path, arrays: dict[str, NDArray[Any]]) -> None:
    """Deterministic numeric-only NPZ shared by NumPy1.26 and2.x, no pickle."""
    with path.open("xb") as output, zipfile.ZipFile(output, "w") as archive:
        for name, array in sorted(arrays.items()):
            if not name.replace("_", "").isalnum() or array.dtype != np.float32:
                raise ValueError("UNSAFE_ARRAY")
            buffer = io.BytesIO()
            np.save(buffer, array, allow_pickle=False)
            entry = zipfile.ZipInfo(name + ".npy", date_time=(1980, 1, 1, 0, 0, 0))
            archive.writestr(entry, buffer.getvalue())


def verify_set(root: Path, expected: str, *, complete: bool = False) -> dict[str, str]:
    """Reopen a pinned existing sha256sum set; never regenerate its identity."""
    if complete and root.is_symlink():
        raise ValueError("UNSAFE_CHECKPOINT_SYMLINK")
    listing = root / "SHA256SUMS.txt"
    if sha(listing) != expected:
        raise ValueError("CHECKSUM_SET_IDENTITY")
    found: dict[str, str] = {}
    for line in listing.read_text(encoding="utf-8").splitlines():
        digest, relative = line[:64], line[66:]
        target = root / relative
        if (len(line) < 67 or line[64:66] not in ("  ", " *")
                or Path(relative).is_absolute() or ".." in Path(relative).parts
                or "\\" in relative or relative in found or target.is_symlink()
                or not target.resolve().is_relative_to(root.resolve())):
            raise ValueError("UNSAFE_CHECKSUM_ENTRY")
        if sha(target) != digest:
            raise ValueError("CHECKSUM_CONTENT")
        found[relative] = digest
    if not found:
        raise ValueError("EMPTY_CHECKSUM_SET")
    if complete:
        listed = {str(Path(name).as_posix()).removeprefix("./") for name in found}
        directories = {parent.as_posix() for name in listed
                       for parent in Path(name).parents if parent != Path(".")}
        actual: set[str] = set()
        for path in root.rglob("*"):
            info = path.lstat()
            relative = path.relative_to(root).as_posix()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("UNSAFE_CHECKPOINT_SYMLINK")
            if stat.S_ISDIR(info.st_mode):
                if relative not in directories:
                    raise ValueError("UNEXPECTED_CHECKPOINT_DIRECTORY")
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("UNSAFE_CHECKPOINT_FILE_TYPE")
            if path == listing:
                continue
            if relative in CHECKPOINT_DOWNLOAD_LOCKS and relative not in listed:
                payload = relative.removeprefix(".cache/huggingface/download/").removesuffix(".lock")
                if info.st_size != 0 or info.st_nlink != 1 or payload not in listed:
                    raise ValueError("UNSAFE_CHECKPOINT_DOWNLOAD_LOCK")
                continue
            actual.add(relative)
        if actual != listed:
            # Paths only; never disclose file contents, tokens or absolute paths.
            raise ValueError(
                "UNLISTED_CHECKPOINT_CONTENT " + json.dumps({
                    "unlisted": sorted(actual - listed),
                    "listed_not_in_inventory": sorted(listed - actual),
                }, sort_keys=True)
            )
    return found


def nonoverlapping(first: NDArray[Any], last: NDArray[Any], candidates: NDArray[Any],
                   limit: int) -> NDArray[np.int64]:
    """No shared physical feature rows; deterministic sampling, no score/label choice."""
    chosen: list[int] = []
    end = -1
    for index in sorted(candidates.tolist(), key=lambda i: int(first[i])):
        if int(first[index]) > end:
            chosen.append(index)
            end = int(last[index])
    if len(chosen) < limit:
        raise ValueError("INSUFFICIENT_DISJOINT_SAMPLES")
    selected = np.random.default_rng(POLICY["seed"]).choice(chosen, limit, replace=False)
    return np.sort(selected).astype(np.int64)


def channels(raw: Array) -> Array:
    if raw.ndim != 3 or raw.shape[1:] != (24, 7) or not np.isfinite(raw).all():
        raise ValueError("SOURCE_SHAPE_OR_VALUES")
    return np.ascontiguousarray(raw.transpose(0, 2, 1), dtype=np.float32)


def exclude_used(first: NDArray[Any], last: NDArray[Any], candidates: NDArray[Any],
                 occupied: list[tuple[int, int]]) -> NDArray[np.int64]:
    if not occupied:
        return candidates.astype(np.int64)
    ordered = sorted(occupied)
    starts, ends = np.asarray(ordered).T
    positions = np.searchsorted(ends, first[candidates], side="left")
    possible = positions < len(ordered)
    overlap = np.zeros(len(candidates), dtype=bool)
    overlap[possible] = starts[positions[possible]] <= last[candidates[possible]]
    return candidates[~overlap].astype(np.int64)


def contexts(values: Array) -> Array:
    if values.ndim != 3 or values.shape[1:] != (7, 24):
        raise ValueError("MODEL_SHAPE")
    return values[:, :, :23].copy()


def residuals(predictions: Array, values: Array) -> Array:
    if predictions.shape != (len(values), 7, 1) or not np.isfinite(predictions).all():
        raise ValueError("PREDICTION_SHAPE_OR_VALUES")
    return np.mean((predictions[:, :, 0] - values[:, :, 23]) ** 2, axis=1).astype(np.float32)


def metrics(scores: Array, labels: NDArray[Any], threshold: float) -> dict[str, Any]:
    if scores.shape != labels.shape or not np.isfinite(scores).all():
        raise ValueError("SCORE_LABEL_ALIGNMENT")
    if not np.isin(labels, [0, 1]).all() or not len(scores):
        raise ValueError("LABEL_DOMAIN")
    alerts = scores >= threshold
    positive = labels == 1
    tp, fp = int((alerts & positive).sum()), int((alerts & ~positive).sum())
    tn, fn = int((~alerts & ~positive).sum()), int((~alerts & positive).sum())
    return {"count": len(scores), "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None}


def load_bundle(root: Path) -> tuple[dict[str, Any], dict[str, Array]]:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if (manifest["policy"] != POLICY or manifest["dataset_fingerprint"] != FINGERPRINT
            or manifest["split_manifest_sha256"] != SPLIT_HASH
            or tuple(manifest["features"]) != FEATURES):
        raise ValueError("INPUT_BINDING")
    for relative, expected in manifest["files"].items():
        if relative not in {"values.npz", "labels.json", "selection.json"}:
            raise ValueError("INPUT_PATH")
        if sha(root / relative) != expected:
            raise ValueError("INPUT_DIGEST")
    if set(manifest["files"]) != {"values.npz", "labels.json", "selection.json"}:
        raise ValueError("INPUT_OMISSION")
    with np.load(root / "values.npz", allow_pickle=False) as archive:
        values = {name: archive[name] for name in archive.files}
    if set(values) != {"train", "validation_fit", "calibration", *COHORTS}:
        raise ValueError("INPUT_COHORTS")
    for array in values.values():
        if (array.dtype != np.float32 or array.ndim != 3 or array.shape[1:] != (7, 24)
                or not len(array) or not np.isfinite(array).all()):
            raise ValueError("INPUT_VALUES")
    counts = {"train": 512, "validation_fit": 128, "calibration": 128,
              **dict.fromkeys(COHORTS, 64)}
    if any(len(values[name]) != count for name, count in counts.items()):
        raise ValueError("INPUT_COUNTS")
    return manifest, values
