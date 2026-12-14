from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid5

from .canonical import canonical_bytes, format_utc, normalize_utc
from .constants import (
    CONTEXT_SPECIFICATION,
    DATASET_PROTOCOL_VERSION,
    MODEL_INPUT_CONTRACT_VERSION,
    MODEL_INPUT_NAMESPACE,
    OPPORTUNITY_CONTRACT_VERSION,
    OPPORTUNITY_NAMESPACE,
    REPRESENTATION_VERSION,
    TARGET_SPECIFICATION,
    AnchorKind,
    ViewType,
)
from .time_contract import OpportunityTimes


@dataclass(frozen=True)
class OpportunityIdentity:
    tenant_scope: UUID | None
    view_type: ViewType
    view_entity_key: str | None
    context_start: datetime
    decision_time: datetime
    anchor_kind: AnchorKind | None = None
    anchor_key: str | None = None

    def _validate(self) -> None:
        times = OpportunityTimes.from_decision_time(self.decision_time)
        if normalize_utc(self.context_start) != times.context_start:
            raise ValueError("context_start must be exactly decision_time minus 3600 seconds")
        if self.view_type is ViewType.TENANT:
            if self.tenant_scope is None or self.view_entity_key is not None:
                raise ValueError("TENANT view requires tenant scope and no entity key")
        elif self.view_type is ViewType.ACTOR:
            if self.tenant_scope is None or not self.view_entity_key:
                raise ValueError("ACTOR view requires tenant scope and entity key")
        elif not self.view_entity_key:
            raise ValueError(f"{self.view_type.value} view requires an entity key")
        if (self.anchor_kind is None) != (self.anchor_key is None):
            raise ValueError("anchor kind and key must both be null or both be present")
        if self.anchor_kind is AnchorKind.TIME:
            raise ValueError("time-window opportunities use null anchor kind and key")

    def material(self) -> dict[str, object]:
        self._validate()
        return {
            "anchor_key": self.anchor_key,
            "anchor_kind": self.anchor_kind.value if self.anchor_kind else None,
            "context_start": format_utc(self.context_start),
            "dataset_protocol_version": DATASET_PROTOCOL_VERSION,
            "decision_time": format_utc(self.decision_time),
            "opportunity_contract_version": OPPORTUNITY_CONTRACT_VERSION,
            "tenant_scope": str(self.tenant_scope) if self.tenant_scope else None,
            "view_entity_key": self.view_entity_key,
            "view_type": self.view_type.value,
        }

    def identifier(self) -> UUID:
        return uuid5(OPPORTUNITY_NAMESPACE, canonical_bytes(self.material()).decode("utf-8"))


def model_input_id(opportunity_id: UUID, feature_schema_version: str) -> UUID:
    if not feature_schema_version:
        raise ValueError("feature_schema_version is required")
    material = {
        "context_specification": CONTEXT_SPECIFICATION,
        "feature_schema_version": feature_schema_version,
        "model_input_contract_version": MODEL_INPUT_CONTRACT_VERSION,
        "opportunity_id": str(opportunity_id),
        "representation_version": REPRESENTATION_VERSION,
        "target_specification": TARGET_SPECIFICATION,
    }
    return uuid5(MODEL_INPUT_NAMESPACE, canonical_bytes(material).decode("utf-8"))
