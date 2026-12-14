"""Controlled, in-memory model input checks. Never fits, loads weights or submits.

Uses only Python stdlib plus the existing NumPy/jsonschema dependencies. The
source bundle is read-only. Every context/target below is fictitious RAM-only
material; it is never an official cohort or evidence of model training.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
import hashlib
import io
import json
from math import isnan
from pathlib import Path
import platform
import stat
import sys
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID


def canonical_vectors(module: dict) -> list[dict]:
    values = [None, True, False, 0, -1, 9007199254740991, -9007199254740991,
              "", "a\n\"\\\t", "한글", "😀", [], (), {},
              {"z": [None, True, 7], "a": {"b": "é"}},
              {"\ue000": 1, "😀": 2, "a": 3},
              1.0, float("nan"), float("inf"), 9007199254740992,
              -9007199254740992, {1: "bad"}, b"bytes", bytearray(b"bytes"),
              {"set"}, "\ud800"]
    results = []
    for value in values:
        try:
            raw = module["canonical_bytes"](value)
            assert module["canonical_text"](value).encode() == raw
            assert module["canonical_hash"](value) == hashlib.sha256(raw).hexdigest()
            assert module["canonical_sha256"](value) == module["canonical_hash"](value)
            results.append({"hex": raw.hex(), "sha256": hashlib.sha256(raw).hexdigest()})
        except (ValueError, TypeError) as error:
            results.append({"error": type(error).__name__, "message": str(error)})
    for value in [datetime(2026, 1, 2, 3, 4, 5, 123, UTC),
                  datetime(2026, 1, 2, 12, 4, 5, 123, timezone(timedelta(hours=9))),
                  "2026-01-02T03:04:05.000123Z", "2026-01-02T03:04:05+00:00",
                  datetime(2026, 1, 2)]:
        try:
            normalized = module["parse_utc"](value)
            results.append({"utc": module["format_utc"](normalized)})
        except ValueError as error:
            results.append({"error": type(error).__name__, "message": str(error)})
    return results


def check(bundle: Path) -> dict:
    for name in ("chronos-v2-adapter", "dataset-v2/src"):
        sys.path.insert(0, str(bundle / name))
    forbidden_imports = {"torch", "chronos", "peft", "transformers"}
    assert not (forbidden_imports & sys.modules.keys())
    import builtins
    original_import = builtins.__import__

    def cpu_import(name, *args, **kwargs):
        if name.split(".")[0] in forbidden_imports:
            raise AssertionError("MODEL_OR_CUDA_IMPORT_FORBIDDEN_IN_CPU_CHECK")
        return original_import(name, *args, **kwargs)

    with patch("builtins.__import__", cpu_import):
        import adapter
        import normal_inputs as reader
        import normal_fit
        import train_chronos as train
        import numpy as np
        from sentinel_dataset_v2 import canonical
        from sentinel_dataset_v2.constants import TenantPartition
        from sentinel_dataset_v2.splits import tenant_partition

    proof = json.loads((bundle / "COMPATIBILITY.json").read_bytes())
    assert canonical_vectors(vars(canonical)) == proof["canonical_vectors"]
    vendor = (bundle / "dataset-v2/src/sentinel_dataset_v2").resolve()
    for name, module in list(sys.modules.items()):
        if name == "sentinel_dataset_v2" or name.startswith("sentinel_dataset_v2."):
            assert Path(module.__file__).resolve().is_relative_to(vendor)

    # All simulated paths resolve in RAM. Unexpected reads fail immediately.
    root = Path("/controlled-chronos-cpu-only").absolute()
    files: dict[Path, bytes] = {}
    opened: list[Path] = []
    tenant = next(str(UUID(int=i)) for i in range(1, 100)
                  if tenant_partition(str(UUID(int=i))) == TenantPartition.DEVELOPMENT)
    rows = []
    for i in range(4):
        split = "TRAIN_NORMAL" if i < 3 else "VALIDATION_NORMAL"
        folder = reader.DIRECTORIES[split]
        frame = adapter.ContextFrame(
            ((i + 1, *(None,) * 23),) + ((None,) * 24,) * 59,
            (("OBSERVED", *("UNKNOWN",) * 23),) + (("UNKNOWN",) * 24,) * 59,
            ((True, *(False,) * 23),) + ((False,) * 24,) * 59,
            tuple(range(-3600, 0, 60)))
        raw = canonical.canonical_bytes(adapter.context_document(frame))
        relative = f"model-inputs/{folder}/controlled-{i}.json"
        files[root / relative] = raw
        rows.append({"split": split, "run_id": f"controlled-run-{i}",
                     "opportunity_id": f"controlled-opportunity-{i}",
                     "eligibility": "ELIGIBLE", "ineligibility_reason": None,
                     "tenant_scope": tenant, "tenant_partition": "DEVELOPMENT",
                     "episode_kind": "NORMAL", "context": relative,
                     "context_sha256": hashlib.sha256(raw).hexdigest(),
                     **{key: f"controlled-{key}-{i}" for key in reader.GROUPS}})
    selection, index_path = root / "manifest.json", root / "target-index.json"
    targets = {}
    for i, row in enumerate(rows):
        relative = f"restricted-targets/{reader.DIRECTORIES[row['split']]}/controlled-{i}.json"
        raw = canonical.canonical_bytes({"context_sha256": row["context_sha256"],
            "values": [[99, *(None,) * 23]],
            "availability": [["OBSERVED", *("UNKNOWN",) * 23]],
            "mask": [[True, *(False,) * 23]]})
        files[root / relative] = raw
        targets[row["context_sha256"]] = {"path": relative, "sha256": hashlib.sha256(raw).hexdigest()}

    def pin(raw):
        return hashlib.sha256(raw).hexdigest()

    def stage(members, target_rows):
        files[selection] = canonical.canonical_bytes({"version": reader.VERSION, "memberships": members})
        selection_pin = pin(files[selection])
        files[index_path] = canonical.canonical_bytes({"version": "chronos-v2-normal-target-index-v1",
                           "selection_sha256": selection_pin, "targets": target_rows})
        return root, selection, selection_pin, index_path, pin(files[index_path])

    def open_ram(path, mode="r", *args, **kwargs):
        assert mode == "rb", "NO_WRITES_OR_TEXT_READS_ALLOWED"
        opened.append(path)
        assert path in files, "UNEXPECTED_PATH_READ: " + str(path)
        return io.BytesIO(files[path])

    def metadata(path, *args, **kwargs):
        if path not in files and path != root and not path.is_relative_to(root):
            raise FileNotFoundError(str(path))
        return SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_nlink=1,
                               st_size=len(files.get(path, b"")), st_file_attributes=0)

    passed = []
    with patch.object(Path, "resolve", lambda path, **kw: path.absolute()), \
         patch.object(Path, "open", open_ram), patch.object(Path, "stat", metadata), \
         patch.object(Path, "lstat", metadata):
        args = stage(rows, targets)
        fit, forecast = reader.read_normal_fit_inputs(*args)
        assert [len(fit[key]) for key in reader.DIRECTORIES] == [3, 1]
        for split in fit:
            assert all(len(matrix) == 24 and all(len(v) == 61 for v in matrix) for matrix in fit[split])
            assert all(len(matrix) == 24 and all(len(v) == 60 for v in matrix) for matrix in forecast[split])
            assert all(matrix[0][-1] == 99 and isnan(matrix[15][-1]) and isnan(matrix[23][-1])
                       for matrix in fit[split])
            assert all(all(value != 99 for value in matrix[0]) for matrix in forecast[split])
        passed.append("3TRAIN_1VALIDATION_24x61_fit_24x60_forecast_masked_targets")
        cases = [
            ("TEST_membership", "NORMAL_SPLIT_ACCESS", lambda r, t: r[3].update(split="TEST_BENIGN")),
            ("TEST_context_path", "NORMAL_CONTEXT_PATH", lambda r, t: r[3].update(context="model-inputs/test-benign/x.json")),
            ("ineligible", "NORMAL_ELIGIBILITY_REQUIRED", lambda r, t: r[0].update(eligibility="INELIGIBLE")),
            ("cross_split_run", "NORMAL_RUN_CROSSES_SPLITS", lambda r, t: r[3].update(run_id=r[0]["run_id"])),
            ("duplicate_context", "NORMAL_DUPLICATE_CONTEXT", lambda r, t: r[1].update(context_sha256=r[0]["context_sha256"])),
            ("cross_split_group", "NORMAL_SPLIT_POLICY", lambda r, t: r[3].update(near_duplicate_group_id=r[0]["near_duplicate_group_id"])),
            ("TEST_target_path", "NORMAL_FIT_TARGET_PATH", lambda r, t: t[r[0]["context_sha256"]].update(path="restricted-targets/test-benign/x.json")),
            ("target_digest", "NORMAL_FIT_TARGET_PIN", lambda r, t: t[r[0]["context_sha256"]].update(sha256="0" * 64)),
            ("context_digest", "MODEL_DOCUMENT_SHA256", lambda r, t: r[0].update(context_sha256="0" * 64)),
        ]
        for label, code, mutate in cases:
            changed_rows, changed_targets = deepcopy(rows), deepcopy(targets)
            mutate(changed_rows, changed_targets)
            changed_args = stage(changed_rows, changed_targets)
            try:
                reader.read_normal_fit_inputs(*changed_args)
            except adapter.AdapterError as error:
                assert str(error) == code, (label, str(error), code)
            else:
                raise AssertionError("GUARD_NOT_ENFORCED: " + label)
            passed.append(label)
        short = stage(rows[:2] + rows[3:], targets)
        try:
            reader.read_normal_fit_inputs(*short)
        except adapter.AdapterError as error:
            assert str(error) == "NORMAL_FIT_FOUR_DISTINCT_RUNS"
        else:
            raise AssertionError("COHORT_COUNT_GUARD_NOT_ENFORCED")
        passed.append("four_distinct_run_count")
    assert all("test-" not in str(path).lower() for path in opened)
    passed.append("TEST_never_opened")

    # Worse validation MAE is permitted: successful fit/reload has no
    # performance-improvement condition. A mismatch must still fail.
    observed = np.ones((1, 24, 1), dtype=np.float32)
    observed[:, [15, 23], :] = np.nan
    baseline = np.nan_to_num(observed)
    adapted = np.nan_to_num(observed) + 1
    result = normal_fit.validation_metrics(observed, baseline, adapted, adapted.copy())
    assert result["adapted_validation_mae"] > result["pretrained_validation_mae"]
    try:
        normal_fit.validation_metrics(observed, baseline, adapted, adapted + 1)
    except ValueError as error:
        assert str(error) == "NORMAL_FIT_RELOAD_MISMATCH"
    else:
        raise AssertionError("RELOAD_MISMATCH_ACCEPTED")
    passed.extend(["no_performance_improvement_condition", "reload_mismatch_rejected"])
    pipeline = SimpleNamespace(fit=lambda **kwargs: kwargs)
    config = train.fit_pipeline(pipeline, [], [], Path("unused-not-created"), object(), context_length=60)
    assert config["finetune_mode"] == "lora" and config["num_steps"] == 100
    assert config["context_length"] == config["min_past"] == 60
    assert config["prediction_length"] == 1 and config["dataloader_num_workers"] == 0
    passed.append("existing_fit_call_100_steps_LoRA_60_context")
    try:
        train.verify_lora(["base.weight"], 1)
    except ValueError as error:
        assert str(error) == "NOT_LORA_ONLY_REFUSE_FULL_FINETUNE"
    else:
        raise AssertionError("FULL_FINETUNE_ALLOWED")
    passed.append("full_finetune_rejected")
    try:
        train.admitted_runtime(SimpleNamespace())
    except ValueError as error:
        assert str(error) == "ALLOCATED_COMPUTE_NODE_REQUIRED"
    else:
        raise AssertionError("LOGIN_NODE_ADMISSION_ALLOWED")
    passed.append("non_Slurm_runtime_rejected_before_model_import")
    assert not (forbidden_imports & sys.modules.keys())
    return {"classification": "CPU_ONLY_CONTROLLED_BOUNDARY_PASS_NOT_TRAINING",
            "python": platform.python_version(), "numpy": np.__version__,
            "canonical_vectors": len(proof["canonical_vectors"]), "checks": passed,
            "training_calls": 0, "slurm_submissions": 0, "model_imports": [],
            "test_reads": 0, "controlled_files_written": 0}


if __name__ == "__main__":
    print(json.dumps(check(Path(__file__).resolve().parents[1]), sort_keys=True))
