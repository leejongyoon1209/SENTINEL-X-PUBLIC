from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from .models import GeneratedEvent


class BenchmarkClass(StrEnum):
    KNOWN = "KNOWN"
    RULE_EVASION = "RULE_EVASION"


class Topology(StrEnum):
    CONCENTRATED = "CONCENTRATED"
    DISTRIBUTED = "DISTRIBUTED"


class Pacing(StrEnum):
    CONTINUOUS_LOW_RATE = "CONTINUOUS_LOW_RATE"
    BURST_REST = "BURST_REST"


class Timing(StrEnum):
    REGULAR = "REGULAR"
    JITTERED = "JITTERED"


class SourceStrategy(StrEnum):
    STABLE = "STABLE"
    ROTATING = "ROTATING"


class AccountStrategy(StrEnum):
    BROAD_ROTATION = "BROAD_ROTATION"
    PARTIAL_REVISIT = "PARTIAL_REVISIT"


class AttackCondition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    condition_id: str
    attack_family: str
    benchmark_class: BenchmarkClass
    topology: Topology
    pacing: Pacing
    timing: Timing
    source_strategy: SourceStrategy
    account_strategy: AccountStrategy
    expected_rule_id: str | None
    blind_spot: str
    parameter_provenance: Literal["SYSTEM_CONTRACT", "RESEARCH_DESIGN", "SIMULATION_PRIOR"]


class AttackEpisode(BaseModel):
    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    episode_id: UUID
    background_id: str
    tenant_id: UUID
    condition: AttackCondition
    attack_start: datetime
    attack_end: datetime
    parameters: dict[str, int | float | str]
    expected_rule_behavior: str
    generation_seed: int
    episode_index: int = Field(ge=0)
    events: tuple[GeneratedEvent, ...]


class RuleValidation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    episode_id: UUID
    accepted: bool
    actual_rule_detection_count: int = Field(ge=0)
    actual_rule_ids: tuple[str, ...]
    rule_evasion_validated: bool
    rejection_reason: str | None


class HardNegativeEpisode(BaseModel):
    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    episode_id: UUID
    background_id: str
    tenant_id: UUID
    scenario_id: str
    start: datetime
    end: datetime
    generation_seed: int
    events: tuple[GeneratedEvent, ...]
