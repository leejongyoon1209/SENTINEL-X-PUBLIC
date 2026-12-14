"""Restricted CPU input preparation for independently qualified NORMAL data."""

from __future__ import annotations

from dataclasses import dataclass
from math import nan
from pathlib import Path, PurePosixPath
import re

from adapter import (
    AdapterError, ContextFrame, FEATURES, TargetFrame, read_context_only, require,
    require_numeric_context, validate_target,
)
from sentinel_dataset_v2.journal_segments import no_links
from sentinel_dataset_v2.sealed import digest, object_json
from sentinel_dataset_v2.splits import (
    validate_group_disjointness, validate_tenant_partition_map, validate_tenant_split_policy,
)


VERSION = "chronos-v2-normal-context-selection-v1"
DIRECTORIES = {"TRAIN_NORMAL": "train-normal", "VALIDATION_NORMAL": "validation-normal"}
GROUPS = ("actor_group_id", "episode_id", "session_operation_id", "generator_group_id",
          "seed_group_id", "near_duplicate_group_id")
MAX_MANIFEST_BYTES = 512 * 1024
MAX_INPUTS = 256


@dataclass(frozen=True)
class NormalContexts:
    train: tuple[ContextFrame, ...]
    validation: tuple[ContextFrame, ...]


@dataclass(frozen=True)
class ChronosContext:
    """In-memory variate-major input. NaN encodes an unavailable slot."""

    values: tuple[tuple[float, ...], ...]
    usable: tuple[tuple[bool, ...], ...]
    relative_seconds: tuple[int, ...]


@dataclass(frozen=True)
class NormalChronosInputs:
    train: tuple[ChronosContext, ...]
    validation: tuple[ChronosContext, ...]


def _read_normal_contexts(dataset_root: Path, selection: Path, *, expected_selection_sha256: str):
    """Open a context-only selection pinned by the independent qualification caller.

    The selection is restricted metadata, not a model argument or a substitute
    for eligibility. Every membership is checked before opening any model input.
    No path for TEST, outcomes, or targets is read by this API.
    """
    no_links(selection)
    with selection.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    require(len(raw) <= MAX_MANIFEST_BYTES and digest(raw) == expected_selection_sha256,
            "NORMAL_SELECTION_PIN")
    selection_doc = object_json(raw)
    require(set(selection_doc) == {"version", "memberships"} and selection_doc["version"] == VERSION,
            "NORMAL_SELECTION_SCHEMA")
    rows = selection_doc["memberships"]
    require(type(rows) is list and 2 <= len(rows) <= MAX_INPUTS, "NORMAL_SELECTION_SIZE")
    fields = {"split", "run_id", "opportunity_id", "eligibility", "ineligibility_reason", "tenant_scope",
              "tenant_partition", "episode_kind", "context", "context_sha256", *GROUPS}
    seen_ids, seen_pins = set(), set()
    roles_by_run: dict[str, str] = {}
    for row in rows:
        require(type(row) is dict and set(row) == fields, "NORMAL_SELECTION_MEMBER")
        split = row["split"]
        require(type(split) is str and split in DIRECTORIES and row["episode_kind"] == "NORMAL"
                and row["tenant_partition"] == "DEVELOPMENT", "NORMAL_SPLIT_ACCESS")
        require(row["eligibility"] == "ELIGIBLE" and row["ineligibility_reason"] is None,
                "NORMAL_ELIGIBILITY_REQUIRED")
        require(all(type(row[key]) is str and row[key] for key in
                    ("run_id", "opportunity_id", "tenant_scope", "context", "context_sha256",
                     "actor_group_id", "episode_id", "near_duplicate_group_id"))
                and all(row[key] is None or type(row[key]) is str and bool(row[key]) for key in GROUPS),
                "NORMAL_MEMBERSHIP_BINDING")
        run, member, pin = row["run_id"], row["opportunity_id"], row["context_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", pin) is not None and member not in seen_ids
                and pin not in seen_pins, "NORMAL_DUPLICATE_CONTEXT")
        seen_ids.add(member)
        seen_pins.add(pin)
        require(roles_by_run.setdefault(run, split) == split, "NORMAL_RUN_CROSSES_SPLITS")
        path = PurePosixPath(row["context"])
        require(len(path.parts) == 3 and path.parts[:2] == ("model-inputs", DIRECTORIES[split])
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", path.name) is not None
                and row["context"] == path.as_posix(), "NORMAL_CONTEXT_PATH")
    require({row["split"] for row in rows} == DIRECTORIES.keys(), "NORMAL_BOTH_SPLITS_REQUIRED")
    try:
        validate_group_disjointness(rows)
        validate_tenant_split_policy(rows)
        validate_tenant_partition_map({row["tenant_scope"]: "DEVELOPMENT" for row in rows}, rows)
    except ValueError:
        raise AdapterError("NORMAL_SPLIT_POLICY") from None

    contexts: dict[str, list[ContextFrame]] = {split: [] for split in DIRECTORIES}
    for row in rows:
        relative = row["context"]
        path = dataset_root / relative
        no_links(path)
        require(path.stat().st_nlink == 1, "NORMAL_CONTEXT_HARDLINK")
        frame = read_context_only(dataset_root, relative, expected_sha256=row["context_sha256"])
        require_numeric_context(frame)
        contexts[row["split"]].append(frame)
    return rows, NormalContexts(tuple(contexts["TRAIN_NORMAL"]), tuple(contexts["VALIDATION_NORMAL"]))


def read_normal_contexts(dataset_root: Path, selection: Path, *,
                         expected_selection_sha256: str) -> NormalContexts:
    _, contexts = _read_normal_contexts(dataset_root, selection, expected_selection_sha256=expected_selection_sha256)
    return contexts


def _variate_major(frame: ContextFrame) -> ChronosContext:
    usable = tuple(tuple(row[column] for row in frame.mask) for column in range(len(FEATURES)))
    values = tuple(tuple(float(row[column]) if mask else nan
                         for row, mask in zip(frame.values, usable[column], strict=True))
                   for column in range(len(FEATURES)))
    return ChronosContext(values, usable, frame.relative_seconds)


def read_normal_chronos_inputs(dataset_root: Path, selection: Path, *,
                               expected_selection_sha256: str) -> NormalChronosInputs:
    """Prepare context for the CPU layout, keeping split membership separate.

    The existing independent qualification gate runs first. The production
    model handoff and any training or prediction remain outside this reader.
    """
    admitted = read_normal_contexts(dataset_root, selection,
                                    expected_selection_sha256=expected_selection_sha256)
    return NormalChronosInputs(tuple(map(_variate_major, admitted.train)),
                               tuple(map(_variate_major, admitted.validation)))


def read_normal_fit_inputs(dataset_root: Path, selection: Path, expected_selection_sha256: str,
                           target_index: Path, expected_target_index_sha256: str):
    """Restricted trainer input at the fit boundary. Inference uses context-only rows."""
    rows, contexts = _read_normal_contexts(dataset_root, selection, expected_selection_sha256=expected_selection_sha256)
    counts = {"TRAIN_NORMAL": 3, "VALIDATION_NORMAL": 1}
    split_by_pin = {row["context_sha256"]: row["split"] for row in rows}
    require(len(rows) == 4 and len({row["run_id"] for row in rows}) == 4
            and all(sum(row["split"] == split for row in rows) == count for split, count in counts.items()),
            "NORMAL_FIT_FOUR_DISTINCT_RUNS")
    no_links(target_index)
    with target_index.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    require(len(raw) <= MAX_MANIFEST_BYTES and digest(raw) == expected_target_index_sha256,
            "NORMAL_FIT_TARGET_INDEX_PIN")
    index = object_json(raw)
    require(set(index) == {"version", "selection_sha256", "targets"}
            and index["version"] == "chronos-v2-normal-target-index-v1"
            and index["selection_sha256"] == expected_selection_sha256
            and type(index["targets"]) is dict and set(index["targets"]) == set(split_by_pin),
            "NORMAL_FIT_TARGET_INDEX_BINDING")
    by_split = {"TRAIN_NORMAL": iter(contexts.train), "VALIDATION_NORMAL": iter(contexts.validation)}
    fit = {split: [] for split in counts}
    forecast = {split: [] for split in counts}
    for member in rows:
        context_pin = member["context_sha256"]
        split = split_by_pin[context_pin]
        entry = index["targets"][context_pin]
        require(type(entry) is dict and set(entry) == {"path", "sha256"}
                and type(entry["path"]) is str and type(entry["sha256"]) is str, "NORMAL_FIT_TARGET_ENTRY")
        relative = PurePosixPath(entry["path"])
        require(len(relative.parts) == 3
                and relative.parts[:2] == ("restricted-targets", DIRECTORIES[split])
                and relative.as_posix() == entry["path"]
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", relative.name) is not None,
                "NORMAL_FIT_TARGET_PATH")
        path = dataset_root / relative
        no_links(path)
        require(path.stat().st_nlink == 1, "NORMAL_FIT_TARGET_HARDLINK")
        with path.open("rb") as stream:
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
        require(len(raw) <= MAX_MANIFEST_BYTES and digest(raw) == entry["sha256"], "NORMAL_FIT_TARGET_PIN")
        doc = object_json(raw)
        require(set(doc) == {"context_sha256", "values", "availability", "mask"}
                and doc["context_sha256"] == context_pin, "NORMAL_FIT_TARGET_CONTEXT")
        target = TargetFrame(*(tuple(tuple(row) for row in doc[key]) for key in ("values", "availability", "mask")))
        validate_target(target)
        context = _variate_major(next(by_split[split]))
        masks = target.mask[0]
        require(any(masks) and not any(masks[p] or any(context.usable[p]) for p in (15, 23)),
                "NORMAL_FIT_TARGET_MASK")
        require(all(not used or any(observed) for used, observed in zip(masks, context.usable, strict=True)),
                "NORMAL_FIT_NO_CONTEXT_FOR_TARGET")
        values = tuple(variate + (float(value) if used else nan,)
                       for variate, value, used in zip(context.values, target.values[0], masks, strict=True))
        fit[split].append(values)
        forecast[split].append(context.values)
    return fit, forecast
