"""Fail-closed model-visible versus restricted artifact access boundary."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

MODEL_INPUT_FIELDS = frozenset(
    {
        "model_input_id",
        "opportunity_id",
        "representation_version",
        "feature_schema_version",
        "view_type",
        "context_start",
        "context_end",
        "target_start",
        "target_end",
        "forecast_fixed_time",
        "score_available_time",
        "values",
        "availability_masks",
        "time_offsets",
    }
)
APPROVED_OPPORTUNITY_FIELDS = frozenset(
    {
        "opportunity_id",
        "view_type",
        "context_start",
        "decision_time",
        "context_end",
        "target_start",
        "target_end",
        "forecast_fixed_time",
        "score_available_time",
        "eligibility",
        "ineligibility_reason",
    }
)
FORBIDDEN_MODEL_FIELDS = frozenset(
    {
        "tenant_id",
        "tenant_scope",
        "actor_id",
        "source_id",
        "request_id",
        "event_id",
        "anchor_key",
        "key_epoch",
        "split",
        "truth_class",
        "evaluation_cohort",
        "condition_id",
        "attack_family",
        "episode_id",
        "scenario_id",
        "template_id",
        "execution_mode",
        "assigned_intent",
        "generator_seed",
        "reviewer",
        "censor_time",
    }
)


def validate_model_facing_record(record: dict[str, Any]) -> None:
    extra = set(record) - MODEL_INPUT_FIELDS
    forbidden = set(record) & FORBIDDEN_MODEL_FIELDS
    if extra or forbidden:
        raise ValueError(
            f"model-facing record contains forbidden/unknown fields: {sorted(extra | forbidden)}"
        )
    missing = MODEL_INPUT_FIELDS - set(record)
    if missing:
        raise ValueError(f"model-facing record missing fields: {sorted(missing)}")
    for key in ("values", "availability_masks", "time_offsets"):
        if len(record[key]) != 60:
            raise ValueError(f"{key} must contain exactly 60 context buckets")


class ModelInputReader:
    """API boundary for model inputs; not an operating-system sandbox."""

    def __init__(self, dataset_root: Path) -> None:
        self.root = dataset_root.resolve()

    def resolve(self, relative_path: str) -> Path:
        return _resolve_in_area(self.root, "model-inputs", relative_path)

    def project_opportunity_metadata(self, record: dict[str, Any]) -> dict[str, Any]:
        """Expose only the frozen non-truth allowlist, never the index file itself."""
        missing = APPROVED_OPPORTUNITY_FIELDS - set(record)
        if missing:
            raise ValueError(f"opportunity metadata missing approved fields: {sorted(missing)}")
        return {field: record[field] for field in sorted(APPROVED_OPPORTUNITY_FIELDS)}


@dataclass(frozen=True)
class ForecastReceipt:
    model_input_id: str
    opportunity_id: str
    forecast_fixed_time: str
    artifact_path: Path
    sha256: str

    def verify(self) -> None:
        if not self.artifact_path.is_file():
            raise FileNotFoundError("forecast/reference artifact does not exist")
        if len(self.sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.sha256
        ):
            raise ValueError(
                "forecast/reference SHA-256 must be 64 lowercase hexadecimal characters"
            )
        digest = hashlib.sha256(self.artifact_path.read_bytes()).hexdigest()
        if digest != self.sha256:
            raise ValueError("forecast/reference artifact hash mismatch")


class RestrictedTargetReader:
    def __init__(self, dataset_root: Path) -> None:
        self.root = dataset_root.resolve()

    def resolve_after_forecast(
        self,
        relative_path: str,
        receipt: ForecastReceipt,
        *,
        expected_model_input_id: str,
        expected_opportunity_id: str,
        expected_forecast_fixed_time: str,
    ) -> Path:
        if receipt.model_input_id != expected_model_input_id:
            raise ValueError("forecast receipt model_input_id mismatch")
        if receipt.opportunity_id != expected_opportunity_id:
            raise ValueError("forecast receipt opportunity_id mismatch")
        if receipt.forecast_fixed_time != expected_forecast_fixed_time:
            raise ValueError("forecast receipt fixed-time mismatch")
        receipt.verify()
        return _resolve_in_area(self.root, "evaluation-targets", relative_path)

    @staticmethod
    def validate_target_record(record: dict[str, Any], receipt: ForecastReceipt) -> None:
        if record.get("model_input_id") != receipt.model_input_id:
            raise ValueError("target row model_input_id does not match forecast receipt")
        if record.get("opportunity_id") != receipt.opportunity_id:
            raise ValueError("target row opportunity_id does not match forecast receipt")
        if set(record) & FORBIDDEN_MODEL_FIELDS:
            raise ValueError("evaluator target row contains truth/provenance fields")


def _resolve_in_area(root: Path, area: str, relative_path: str) -> Path:
    normalized = relative_path.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    if candidate.is_absolute() or candidate.parts[:1] != (area,):
        raise PermissionError(f"path is outside approved {area}/ area: {relative_path}")
    if any(part in {"", ".", ".."} for part in candidate.parts):
        raise PermissionError("ambiguous or traversing path is forbidden")
    unresolved_area_root = root / area
    if unresolved_area_root.is_symlink():
        raise PermissionError("approved dataset area cannot be a symbolic link")
    area_root = unresolved_area_root.resolve()
    resolved = (root / Path(*candidate.parts)).resolve()
    try:
        resolved.relative_to(area_root)
    except ValueError as error:
        raise PermissionError("path escapes approved dataset area") from error
    return resolved
