from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .config import SimulationConfig


class BenchmarkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    simulation: SimulationConfig
    development_tenant_count: int = Field(default=48, gt=0)
    holdout_tenant_count: int = Field(default=12, gt=0)
    valid_episodes_per_condition: int = Field(default=120, gt=0)
    hard_negative_episodes_per_scenario: int = Field(default=48, gt=0)
    attack_seed: int = Field(gt=0)
    hard_negative_seed: int = Field(gt=0)
    pilot_seeds: tuple[int, ...] = (81001,)
    sequence_horizons: tuple[int, ...] = (6, 12, 24)

    @model_validator(mode="after")
    def benchmark_invariants(self) -> "BenchmarkConfig":
        if len(self.simulation.tenants) != self.development_tenant_count + self.holdout_tenant_count:
            raise ValueError("tenant plans must match development + holdout counts")
        all_seeds = {self.simulation.seed, self.attack_seed, self.hard_negative_seed}
        if len(all_seeds) != 3 or all_seeds.intersection(self.pilot_seeds):
            raise ValueError("background, attack, hard-negative, and Pilot seeds must be isolated")
        if self.simulation.days != 35:
            raise ValueError("Dataset v1 timeline must be 35 days")
        if self.sequence_horizons != (6, 12, 24):
            raise ValueError("Dataset v1 must support 6/12/24 window horizons")
        return self


def load_benchmark_config(path: Path) -> BenchmarkConfig:
    return BenchmarkConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
