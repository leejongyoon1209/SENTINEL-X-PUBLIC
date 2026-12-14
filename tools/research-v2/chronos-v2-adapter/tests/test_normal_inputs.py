from math import isnan
import json
from pathlib import Path
from uuid import UUID

import pytest

from adapter import AdapterError, ContextFrame, context_document
from normal_inputs import GROUPS, VERSION, read_normal_chronos_inputs, read_normal_contexts, read_normal_fit_inputs
from sentinel_dataset_v2.canonical import canonical_bytes
from sentinel_dataset_v2.constants import TenantPartition
from sentinel_dataset_v2.sealed import digest
from sentinel_dataset_v2.splits import tenant_partition


def fixture(root: Path, case: str = ""):
    rows = []
    tenant = next(value for value in map(str, (UUID(int=i) for i in range(1, 17)))
                  if tenant_partition(value) == TenantPartition.DEVELOPMENT)
    for i, (role, folder) in enumerate((("TRAIN_NORMAL", "train-normal"),
                                        ("VALIDATION_NORMAL", "validation-normal"))):
        relative = f"model-inputs/{folder}/sample.json"
        frame = ContextFrame(
            ((i + 1, *(None,) * 23),) + ((None,) * 24,) * 59,
            (("OBSERVED", *("UNKNOWN",) * 23),) + (("UNKNOWN",) * 24,) * 59,
            ((True, *(False,) * 23),) + ((False,) * 24,) * 59,
            tuple(range(-3600, 0, 60)),
        )
        if i == 1 and case == "unknown":
            frame = ContextFrame(((None,) * 24,) * 60, (("UNKNOWN",) * 24,) * 60,
                                 ((False,) * 24,) * 60, frame.relative_seconds)
        if i == 0 and case == "chronos-layout":
            frame = ContextFrame(frame.values[:-1] + ((None,) * 23 + (0,),),
                                 frame.availability[:-1] + (("UNKNOWN",) * 23 + ("OBSERVED_EMPTY",),),
                                 frame.mask[:-1] + ((False,) * 23 + (True,),), frame.relative_seconds)
        blob = canonical_bytes(context_document(frame))
        path = root / relative
        if not case or case in {"unknown", "tamper", "chronos-layout"}:
            path.parent.mkdir(parents=True)
            path.write_bytes(blob if case != "tamper" else blob + b"\n")
        rows.append({**{group: f"{group}-{i}" for group in GROUPS}, "split": role,
                     "run_id": f"run-{i}", "opportunity_id": f"opportunity-{i}",
                     "eligibility": "ELIGIBLE", "ineligibility_reason": None,
                     "tenant_scope": tenant, "tenant_partition": "DEVELOPMENT",
                     "episode_kind": "NORMAL", "context": relative, "context_sha256": digest(blob)})
    if case == "near-duplicate":
        rows[1]["near_duplicate_group_id"] = rows[0]["near_duplicate_group_id"]
    elif case == "test":
        rows[1]["split"] = "TEST_NORMAL"
    elif case == "wrong-path":
        rows[1]["context"] = "model-inputs/test-normal/sample.json"
    elif case == "same-run":
        rows[1]["run_id"] = rows[0]["run_id"]
    elif case == "ineligible":
        rows[1]["eligibility"] = "INELIGIBLE"
    elif case == "same-context":
        rows[1]["context_sha256"] = rows[0]["context_sha256"]
    blob = canonical_bytes({"version": VERSION, "memberships": rows})
    selection = root / "selection.json"
    selection.write_bytes(blob)
    return selection, digest(blob)


def test_pinned_independent_splits_are_separate_and_unknown_is_preserved(tmp_path):
    selection, pin = fixture(tmp_path)
    result = read_normal_contexts(tmp_path, selection, expected_selection_sha256=pin)
    assert len(result.train) == len(result.validation) == 1
    assert result.train[0].values[0][:2] == (1, None)
    assert result.validation[0].values[0][:2] == (2, None)
    assert result.validation[0].mask[0][:2] == (True, False)


def test_chronos_inputs_preserve_variate_axis_and_real_zero(tmp_path):
    selection, pin = fixture(tmp_path, "chronos-layout")
    result = read_normal_chronos_inputs(tmp_path, selection, expected_selection_sha256=pin)
    train, validation = result.train[0], result.validation[0]
    assert len(train.values) == 24 and all(len(row) == 60 for row in train.values)
    assert train.values[0][0] == 1.0 and validation.values[0][0] == 2.0
    assert train.values[23][59] == 0.0 and train.usable[23][59]
    assert isnan(validation.values[23][59]) and not validation.usable[23][59]
    assert isnan(train.values[0][1]) and not train.usable[0][1]
    assert train.relative_seconds == tuple(range(-3600, 0, 60))


@pytest.mark.parametrize(("case", "code"), [
    ("near-duplicate", "NORMAL_SPLIT_POLICY"), ("test", "NORMAL_SPLIT_ACCESS"),
    ("wrong-path", "NORMAL_CONTEXT_PATH"), ("same-run", "NORMAL_RUN_CROSSES_SPLITS"),
    ("ineligible", "NORMAL_ELIGIBILITY_REQUIRED"), ("same-context", "NORMAL_DUPLICATE_CONTEXT"),
    ("unknown", "ALL_CONTEXT_VALUES_UNAVAILABLE"), ("tamper", "MODEL_DOCUMENT_SHA256"),
])
def test_refuses_leakage_unqualified_or_tampered_inputs(tmp_path, case, code):
    selection, pin = fixture(tmp_path, case)
    with pytest.raises(AdapterError, match=code):
        read_normal_contexts(tmp_path, selection, expected_selection_sha256=pin)


@pytest.mark.parametrize("inject_test_path", [False, True])
def test_v2_fit_and_forecast_use_separate_shapes_and_no_test_path(tmp_path, inject_test_path):
    selection, _ = fixture(tmp_path)
    d = json.loads(selection.read_bytes())
    template = d["memberships"][0]
    for i in (2, 3):
        member = {**template, **{group: f"{group}-{i}" for group in GROUPS},
                  "run_id": f"run-{i}", "opportunity_id": f"opportunity-{i}",
                  "context": f"model-inputs/train-normal/sample-{i}.json"}
        data = json.loads((tmp_path / template["context"]).read_bytes())
        data["values"][0][0] = 10 + i
        raw = canonical_bytes(data)
        (tmp_path / member["context"]).write_bytes(raw)
        member["context_sha256"] = digest(raw)
        d["memberships"].append(member)
    selection.write_bytes(canonical_bytes(d))
    selection_pin = digest(selection.read_bytes())
    targets = {}
    for i, member in enumerate(d["memberships"]):
        folder = "validation-normal" if member["split"] == "VALIDATION_NORMAL" else "train-normal"
        path = tmp_path / f"restricted-targets/{folder}/sample-{i}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        pin = member["context_sha256"]
        raw = canonical_bytes({"context_sha256": pin, "values": [[99, *([None] * 23)]],
                               "availability": [["OBSERVED", *(["UNKNOWN"] * 23)]],
                               "mask": [[True, *([False] * 23)]]})
        path.write_bytes(raw)
        targets[pin] = {"path": path.relative_to(tmp_path).as_posix(), "sha256": digest(raw)}
    if inject_test_path:
        targets[template["context_sha256"]]["path"] = "restricted-targets/test-benign/sample-0.json"
    index = tmp_path / "target-index.json"
    index.write_bytes(canonical_bytes({"version": "chronos-v2-normal-target-index-v1",
                                       "selection_sha256": selection_pin, "targets": targets}))
    args = tmp_path, selection, selection_pin, index, digest(index.read_bytes())
    if inject_test_path:
        with pytest.raises(AdapterError, match="NORMAL_FIT_TARGET_PATH"):
            read_normal_fit_inputs(*args)
        return
    fit, forecast = read_normal_fit_inputs(*args)
    assert len(fit["TRAIN_NORMAL"]) == 3 and len(fit["VALIDATION_NORMAL"]) == 1
    for split in fit:
        assert all(len(matrix) == 24 and len(matrix[0]) == 61 for matrix in fit[split])
        assert all(len(matrix) == 24 and len(matrix[0]) == 60 for matrix in forecast[split])
        assert all(matrix[0][-1] == 99 and isnan(matrix[15][-1]) and isnan(matrix[23][-1]) for matrix in fit[split])
