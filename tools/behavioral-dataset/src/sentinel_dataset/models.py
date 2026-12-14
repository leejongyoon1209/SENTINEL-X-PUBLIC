from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, ip_network
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .config import SizeClass, WorkStyle

DOCUMENTATION_NETWORKS = tuple(
    ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


class SourceKind(StrEnum):
    SHARED_OFFICE_NAT = "SHARED_OFFICE_NAT"
    STABLE_REMOTE = "STABLE_REMOTE"
    EPHEMERAL_REMOTE = "EPHEMERAL_REMOTE"


class EpisodeKind(StrEnum):
    ORDINARY_LOGIN = "ORDINARY_LOGIN"
    PASSWORD_MISTAKE = "PASSWORD_MISTAKE"
    SUCCESS_AFTER_MISTAKE = "SUCCESS_AFTER_MISTAKE"
    SHARED_NAT_ACTIVITY = "SHARED_NAT_ACTIVITY"
    MORNING_LOGIN_BURST = "MORNING_LOGIN_BURST"
    REMOTE_SOURCE_ACTIVITY = "REMOTE_SOURCE_ACTIVITY"
    HIGH_ACTIVITY_PERIOD = "HIGH_ACTIVITY_PERIOD"


class TenantProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    name: str
    size_class: SizeClass
    work_style: WorkStyle
    user_count: int = Field(gt=1)
    timezone: str
    morning_hour: int = Field(ge=5, le=11)


class UserProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: UUID
    tenant_id: UUID
    activity_level: float = Field(gt=0, le=2)
    usual_login_minute: int = Field(ge=0, lt=1440)
    login_time_variance_minutes: int = Field(ge=1, le=240)
    daily_login_probability: float = Field(ge=0, le=1)
    password_mistake_probability: float = Field(ge=0, le=1)


class SourceProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_id: UUID
    tenant_id: UUID
    kind: SourceKind
    address: IPv4Address

    @field_validator("address")
    @classmethod
    def documentation_address(cls, value: IPv4Address) -> IPv4Address:
        if not any(value in network for network in DOCUMENTATION_NETWORKS):
            raise ValueError("source address must use a documentation-only range")
        return value


class DailyTenantState(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    day_index: int = Field(ge=0)
    activity_multiplier: float = Field(ge=0.5, le=1.5)
    mistake_multiplier: float = Field(ge=0.5, le=1.5)
    remote_multiplier: float = Field(ge=0.5, le=1.5)
    time_shift_minutes: int = Field(ge=-90, le=90)


class GeneratedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    episode: EpisodeKind
    event: dict[str, object]
    occurred_at: datetime
