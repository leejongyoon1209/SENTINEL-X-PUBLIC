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


class AuthenticationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_correlation_key_version: Literal["v1"]
    account_correlation_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_ip: IPv4Address | IPv6Address
    authentication_result: AuthenticationResult
    failure_category: FailureCategory | None
    http_method: Literal["POST"]
    http_route: Literal["/api/v1/auth/login"]
    role: str | None = None


class AuthenticationEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    event_id: UUID
    event_type: Literal["AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE"]
    schema_name: Literal["nexus.authentication.application-event"]
    schema_version: Literal[2]
    occurred_at: datetime
    request_id: str
    trace_id: str | None
    tenant_id: UUID
    user_id: UUID | None
    session_id: UUID | None
    environment: Literal["local", "test", "lab", "staging", "production"]
    payload: AuthenticationPayload

    @model_validator(mode="after")
    def validate_terminal_semantics(self) -> "AuthenticationEvent":
        if self.event_type == "AUTHENTICATION_SUCCESS":
            if self.payload.authentication_result != AuthenticationResult.SUCCESS:
                raise ValueError("success event must have SUCCESS result")
            if self.payload.failure_category is not None:
                raise ValueError("success event must not have a failure category")
        elif self.payload.authentication_result != AuthenticationResult.FAILURE:
            raise ValueError("failure event must have FAILURE result")
        return self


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
    request_id: str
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
