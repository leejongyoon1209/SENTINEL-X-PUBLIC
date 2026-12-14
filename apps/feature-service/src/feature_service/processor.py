import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid5

from pydantic import ValidationError

from .config import Settings
from .models import (
    AccountTransitionFeatures,
    AuthenticationEvent,
    FeatureSnapshot,
    SourceFeatures,
    TenantFeatures,
)
from .state import AuthenticationStateStore

logger = logging.getLogger(__name__)

FEATURE_SNAPSHOT_NAMESPACE = UUID("138bb72d-3b22-5c8e-9a44-95cf5d06d334")
SUPPORTED_SCHEMA = "nexus.authentication.application-event"
SUPPORTED_EVENTS = {"AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE"}


@dataclass(frozen=True)
class ProcessingOutcome:
    status: Literal["PROCESSED", "SKIPPED"]
    snapshot: FeatureSnapshot | None
    reason: str | None = None


class AuthenticationFeatureProcessor:
    def __init__(self, settings: Settings, state_store: AuthenticationStateStore) -> None:
        self._settings = settings
        self._state_store = state_store

    @staticmethod
    def snapshot_id(source_event_id: UUID) -> UUID:
        return uuid5(
            FEATURE_SNAPSHOT_NAMESPACE,
            f"{source_event_id}:authentication-behavior:v1",
        )

    def process(
        self, raw_event: object, processing_time: datetime | None = None
    ) -> ProcessingOutcome:
        now = processing_time or datetime.now(UTC)
        if now.tzinfo is None:
            raise ValueError("processing_time must be timezone-aware")
        if not isinstance(raw_event, dict):
            return self._skip({}, "invalid_json_shape")

        metadata = raw_event
        if metadata.get("schema_name") != SUPPORTED_SCHEMA:
            return self._skip(metadata, "unsupported_schema")
        if metadata.get("schema_version") != 2:
            return self._skip(metadata, "unsupported_schema_version")
        if metadata.get("event_type") not in SUPPORTED_EVENTS:
            return self._skip(metadata, "non_terminal_event")

        try:
            event = AuthenticationEvent.model_validate(raw_event)
        except ValidationError:
            return self._skip(metadata, "invalid_terminal_event")

        # Automated-defense rejections are observable telemetry, but they are not
        # credential checks and must not feed the Credential Stuffing detector.
        if event.payload.failure_category is not None and event.payload.failure_category.value == "REQUEST_REJECTED":
            return self._skip(metadata, "security_policy_rejection")

        stale_before = now - timedelta(
            seconds=(
                self._settings.feature_window_seconds
                + self._settings.feature_allowed_lateness_seconds
            )
        )
        if event.occurred_at < stale_before:
            return self._skip(metadata, "stale_event", occurred_at=event.occurred_at)
        if event.occurred_at > now + timedelta(
            seconds=self._settings.feature_future_skew_seconds
        ):
            return self._skip(metadata, "future_event", occurred_at=event.occurred_at)

        metrics = self._state_store.aggregate(event, now.timestamp())
        source_failure_rate = (
            metrics.source_failures / metrics.source_attempts
            if metrics.source_attempts
            else 0.0
        )
        tenant_failure_rate = (
            metrics.tenant_failures / metrics.tenant_attempts
            if metrics.tenant_attempts
            else 0.0
        )
        snapshot = FeatureSnapshot(
            event_id=self.snapshot_id(event.event_id),
            event_type="AUTHENTICATION_BEHAVIOR_FEATURE_SNAPSHOT",
            schema_name="sentinel.authentication-behavior.feature-snapshot",
            schema_version=1,
            occurred_at=event.occurred_at,
            computed_at=now,
            source_event_id=event.event_id,
            request_id=event.request_id,
            trace_id=event.trace_id,
            tenant_id=event.tenant_id,
            source_ip=event.payload.source_ip,
            account_correlation_key_version=event.payload.account_correlation_key_version,
            account_correlation_key=event.payload.account_correlation_key,
            authentication_result=event.payload.authentication_result,
            failure_category=event.payload.failure_category,
            window_seconds=self._settings.feature_window_seconds,
            source_service="feature-service",
            environment=event.environment,
            source_features=SourceFeatures(
                auth_attempt_count_5m=metrics.source_attempts,
                failed_login_count_5m=metrics.source_failures,
                successful_login_count_5m=metrics.source_successes,
                unique_accounts_attempted_5m=metrics.source_unique_accounts,
                unique_accounts_failed_5m=metrics.source_unique_failed_accounts,
                failure_rate_5m=source_failure_rate,
                attempt_velocity_5m=metrics.source_attempts / 5.0,
            ),
            tenant_features=TenantFeatures(
                tenant_auth_attempt_count_5m=metrics.tenant_attempts,
                tenant_failed_login_count_5m=metrics.tenant_failures,
                tenant_successful_login_count_5m=metrics.tenant_successes,
                tenant_unique_failed_accounts_5m=metrics.tenant_unique_failed_accounts,
                tenant_unique_failure_sources_5m=metrics.tenant_unique_failure_sources,
                tenant_failure_rate_5m=tenant_failure_rate,
            ),
            account_transition_features=AccountTransitionFeatures(
                recent_failure_count_before_success=metrics.recent_account_failures,
                success_after_failure=metrics.recent_account_failures > 0,
            ),
        )
        return ProcessingOutcome(status="PROCESSED", snapshot=snapshot)

    @staticmethod
    def _skip(
        metadata: dict[str, Any], reason: str, occurred_at: datetime | None = None
    ) -> ProcessingOutcome:
        logger.info(
            "Authentication event skipped",
            extra={
                "event_id": metadata.get("event_id"),
                "schema_name": metadata.get("schema_name"),
                "schema_version": metadata.get("schema_version"),
                "event_type": metadata.get("event_type"),
                "occurred_at": occurred_at.isoformat() if occurred_at else None,
                "skip_reason": reason,
            },
        )
        return ProcessingOutcome(status="SKIPPED", snapshot=None, reason=reason)

    def close(self) -> None:
        self._state_store.close()
