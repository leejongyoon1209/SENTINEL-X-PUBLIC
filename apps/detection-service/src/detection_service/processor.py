import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid5

from pydantic import ValidationError

from .detector import CredentialStuffingDetector
from .models import DetectionEvent, DetectionVariant, FeatureSnapshot, ReasonCode

logger = logging.getLogger(__name__)

DETECTION_EVENT_NAMESPACE = UUID("e492a05f-b68d-5cfe-a2df-7604e0c6ba43")
SUPPORTED_SCHEMA = "sentinel.authentication-behavior.feature-snapshot"
SUPPORTED_EVENT = "AUTHENTICATION_BEHAVIOR_FEATURE_SNAPSHOT"
REASON_ORDER = tuple(ReasonCode)
VARIANT_PRECEDENCE = {
    DetectionVariant.CONCENTRATED: 1,
    DetectionVariant.DISTRIBUTED: 2,
    DetectionVariant.SUCCESS_TRANSITION: 3,
}


@dataclass(frozen=True)
class ProcessingOutcome:
    status: Literal["DETECTED", "NEGATIVE", "SKIPPED"]
    detection: DetectionEvent | None
    reason: str | None = None


class DetectionProcessor:
    def __init__(self, detector: CredentialStuffingDetector) -> None:
        self._detector = detector

    @staticmethod
    def detection_id(feature_snapshot_id: UUID) -> UUID:
        return uuid5(
            DETECTION_EVENT_NAMESPACE,
            f"{feature_snapshot_id}:credential-stuffing-rule-detector:v1",
        )

    def process(
        self, raw_snapshot: object, detected_at: datetime | None = None
    ) -> ProcessingOutcome:
        now = detected_at or datetime.now(UTC)
        if now.tzinfo is None:
            raise ValueError("detected_at must be timezone-aware")
        if not isinstance(raw_snapshot, dict):
            return self._skip({}, "invalid_json_shape")

        metadata = raw_snapshot
        if metadata.get("schema_name") != SUPPORTED_SCHEMA:
            return self._skip(metadata, "unsupported_schema")
        if metadata.get("schema_version") != 1:
            return self._skip(metadata, "unsupported_schema_version")
        if metadata.get("event_type") != SUPPORTED_EVENT:
            return self._skip(metadata, "unsupported_event_type")

        try:
            snapshot = FeatureSnapshot.model_validate(raw_snapshot)
        except ValidationError:
            return self._skip(metadata, "invalid_feature_snapshot")

        matched = [evaluation for evaluation in self._detector.evaluate(snapshot) if evaluation.matched]
        if not matched:
            return ProcessingOutcome(status="NEGATIVE", detection=None)

        primary = max(matched, key=lambda evaluation: VARIANT_PRECEDENCE[evaluation.variant])
        available_reasons = {
            reason for evaluation in matched for reason in evaluation.reason_codes
        }
        detection = DetectionEvent(
            event_id=self.detection_id(snapshot.event_id),
            schema_name="sentinel.credential-stuffing.rule-detection",
            schema_version=2,
            event_type="CREDENTIAL_STUFFING_RULE_DETECTION",
            occurred_at=snapshot.occurred_at,
            detected_at=now,
            feature_snapshot_id=snapshot.event_id,
            source_event_id=snapshot.source_event_id,
            request_id=snapshot.request_id,
            trace_id=snapshot.trace_id,
            tenant_id=snapshot.tenant_id,
            source_ip=snapshot.source_ip,
            detection_type="CREDENTIAL_STUFFING",
            detection_variant=primary.variant,
            detector_id=self._detector.name,
            detector_version=self._detector.version,
            matched_rules=[evaluation.rule_id for evaluation in matched],
            reason_codes=[reason for reason in REASON_ORDER if reason in available_reasons],
            evidence=[item for evaluation in matched for item in evaluation.evidence],
            source_service="detection-service",
            environment=snapshot.environment,
        )
        return ProcessingOutcome(status="DETECTED", detection=detection)

    @staticmethod
    def _skip(metadata: dict[str, Any], reason: str) -> ProcessingOutcome:
        logger.info(
            "Feature snapshot skipped",
            extra={
                "feature_snapshot_id": metadata.get("event_id"),
                "schema_name": metadata.get("schema_name"),
                "schema_version": metadata.get("schema_version"),
                "event_type": metadata.get("event_type"),
                "skip_reason": reason,
            },
        )
        return ProcessingOutcome(status="SKIPPED", detection=None, reason=reason)
