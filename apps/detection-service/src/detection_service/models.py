from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AuthenticationResult(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"


class FailureCategory(StrEnum):
    BAD_CREDENTIALS = "BAD_CREDENTIALS"
    ACCOUNT_NOT_ELIGIBLE = "ACCOUNT_NOT_ELIGIBLE"
    TENANT_NOT_ELIGIBLE = "TENANT_NOT_ELIGIBLE"
    REQUEST_REJECTED = "REQUEST_REJECTED"
    UNKNOWN = "UNKNOWN"


class SourceFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_attempt_count_5m: int = Field(ge=0)
    failed_login_count_5m: int = Field(ge=0)
    successful_login_count_5m: int = Field(ge=0)
    unique_accounts_attempted_5m: int = Field(ge=0)
    unique_accounts_failed_5m: int = Field(ge=0)
    failure_rate_5m: float = Field(ge=0, le=1)
    attempt_velocity_5m: float = Field(ge=0)


class TenantFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_auth_attempt_count_5m: int = Field(ge=0)
    tenant_failed_login_count_5m: int = Field(ge=0)
    tenant_successful_login_count_5m: int = Field(ge=0)
    tenant_unique_failed_accounts_5m: int = Field(ge=0)
    tenant_unique_failure_sources_5m: int = Field(ge=0)
    tenant_failure_rate_5m: float = Field(ge=0, le=1)


class AccountTransitionFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recent_failure_count_before_success: int = Field(ge=0)
    success_after_failure: bool


class FeatureSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    event_type: Literal["AUTHENTICATION_BEHAVIOR_FEATURE_SNAPSHOT"]
    schema_name: Literal["sentinel.authentication-behavior.feature-snapshot"]
    schema_version: Literal[1]
    occurred_at: datetime
    computed_at: datetime
    source_event_id: UUID
    request_id: str = Field(min_length=1)
    trace_id: str | None
    tenant_id: UUID
    source_ip: IPv4Address | IPv6Address
    account_correlation_key_version: Literal["v1"]
    account_correlation_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    authentication_result: AuthenticationResult
    failure_category: FailureCategory | None
    window_seconds: int = Field(gt=0)
    source_service: Literal["feature-service"]
    environment: Literal["local", "test", "lab", "staging", "production"]
    source_features: SourceFeatures
    tenant_features: TenantFeatures
    account_transition_features: AccountTransitionFeatures

    @model_validator(mode="after")
    def validate_result_semantics(self) -> "FeatureSnapshot":
        if self.authentication_result == AuthenticationResult.SUCCESS:
            if self.failure_category is not None:
                raise ValueError("successful snapshot must not have a failure category")
        elif self.failure_category is None:
            raise ValueError("failed snapshot must have a failure category")
        return self


class RuleId(StrEnum):
    CONCENTRATED = "CREDENTIAL_STUFFING_CONCENTRATED_V1"
    DISTRIBUTED = "CREDENTIAL_STUFFING_DISTRIBUTED_V1"
    SUCCESS_TRANSITION = "CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1"


class DetectionVariant(StrEnum):
    CONCENTRATED = "CONCENTRATED"
    DISTRIBUTED = "DISTRIBUTED"
    SUCCESS_TRANSITION = "SUCCESS_TRANSITION"


class ReasonCode(StrEnum):
    HIGH_ACCOUNT_SPREAD = "HIGH_ACCOUNT_SPREAD"
    HIGH_FAILURE_RATIO = "HIGH_FAILURE_RATIO"
    HIGH_ATTEMPT_VELOCITY = "HIGH_ATTEMPT_VELOCITY"
    HIGH_FAILURE_VOLUME = "HIGH_FAILURE_VOLUME"
    DISTRIBUTED_FAILURE_SOURCES = "DISTRIBUTED_FAILURE_SOURCES"
    SUCCESS_AFTER_BROAD_FAILURE = "SUCCESS_AFTER_BROAD_FAILURE"


class EvidenceMetric(StrEnum):
    AUTH_ATTEMPT_COUNT = "auth_attempt_count_5m"
    FAILED_LOGIN_COUNT = "failed_login_count_5m"
    UNIQUE_ACCOUNTS_FAILED = "unique_accounts_failed_5m"
    FAILURE_RATE = "failure_rate_5m"
    ATTEMPT_VELOCITY = "attempt_velocity_5m"
    TENANT_AUTH_ATTEMPT_COUNT = "tenant_auth_attempt_count_5m"
    TENANT_FAILED_LOGIN_COUNT = "tenant_failed_login_count_5m"
    TENANT_UNIQUE_FAILED_ACCOUNTS = "tenant_unique_failed_accounts_5m"
    TENANT_UNIQUE_FAILURE_SOURCES = "tenant_unique_failure_sources_5m"
    TENANT_FAILURE_RATE = "tenant_failure_rate_5m"
    RECENT_FAILURE_COUNT_BEFORE_SUCCESS = "recent_failure_count_before_success"
    SUCCESS_AFTER_FAILURE = "success_after_failure"


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: RuleId
    metric: EvidenceMetric
    observed: bool | int | float
    operator: Literal[">=", "=="]
    threshold: bool | int | float


class DetectionEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    schema_name: Literal["sentinel.credential-stuffing.rule-detection"]
    schema_version: Literal[2]
    event_type: Literal["CREDENTIAL_STUFFING_RULE_DETECTION"]
    occurred_at: datetime
    detected_at: datetime
    feature_snapshot_id: UUID
    source_event_id: UUID
    request_id: str = Field(min_length=1)
    trace_id: str | None
    tenant_id: UUID
    source_ip: IPv4Address | IPv6Address
    detection_type: Literal["CREDENTIAL_STUFFING"]
    detection_variant: DetectionVariant
    detector_id: Literal["credential-stuffing-rule-detector"]
    detector_version: Literal["1"]
    matched_rules: list[RuleId] = Field(min_length=1)
    reason_codes: list[ReasonCode] = Field(min_length=1)
    evidence: list[EvidenceItem] = Field(min_length=1)
    source_service: Literal["detection-service"]
    environment: Literal["local", "test", "lab", "staging", "production"]

    @model_validator(mode="after")
    def validate_unique_explanations(self) -> "DetectionEvent":
        if len(self.matched_rules) != len(set(self.matched_rules)):
            raise ValueError("matched rules must be unique")
        if len(self.reason_codes) != len(set(self.reason_codes)):
            raise ValueError("reason codes must be unique")
        return self
