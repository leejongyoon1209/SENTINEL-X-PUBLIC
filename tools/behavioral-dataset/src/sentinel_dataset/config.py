from datetime import datetime
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SizeClass(StrEnum):
    SMALL = "SMALL"
    MEDIUM = "MEDIUM"
    LARGE = "LARGE"


class WorkStyle(StrEnum):
    OFFICE_CENTRIC = "OFFICE_CENTRIC"
    HYBRID = "HYBRID"
    REMOTE_CENTRIC = "REMOTE_CENTRIC"


class TenantPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1)
    size_class: SizeClass
    work_style: WorkStyle
    user_count: int = Field(gt=1)
    timezone: str = "UTC"


class SimulationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset_name: str
    dataset_version: str
    seed: int = Field(gt=0)
    simulation_start: datetime
    days: int = Field(gt=0)
    feature_window_minutes: int = Field(default=5, gt=0)
    daily_login_probability: tuple[float, float]
    password_mistake_probability: tuple[float, float]
    max_remote_sources_per_tenant: int | None = Field(default=None, gt=0)
    tenants: list[TenantPlan] = Field(min_length=1)

    @field_validator("simulation_start")
    @classmethod
    def timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("simulation_start must be timezone-aware")
        return value

    @model_validator(mode="after")
    def valid_ranges(self) -> "SimulationConfig":
        for name, bounds in (
            ("daily_login_probability", self.daily_login_probability),
            ("password_mistake_probability", self.password_mistake_probability),
        ):
            if not 0 <= bounds[0] <= bounds[1] <= 1:
                raise ValueError(f"{name} must be a bounded probability range")
        if len({tenant.name for tenant in self.tenants}) != len(self.tenants):
            raise ValueError("tenant names must be unique")
        return self


def load_config(path: Path) -> SimulationConfig:
    return SimulationConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
