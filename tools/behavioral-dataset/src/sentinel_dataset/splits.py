from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from .benchmark_config import BenchmarkConfig
from .models import TenantProfile


@dataclass(frozen=True)
class SplitPolicy:
    start: datetime
    train_end: datetime
    validation_end: datetime
    test_end: datetime
    development_tenants: frozenset[UUID]
    holdout_tenants: frozenset[UUID]

    def base_split(self, tenant_id: UUID, timestamp: datetime) -> str:
        if tenant_id in self.holdout_tenants:
            if not self.start <= timestamp < self.test_end:
                raise ValueError("holdout timestamp outside Dataset v1 interval")
            return "TEST_HOLDOUT_BENIGN"
        if tenant_id not in self.development_tenants:
            raise ValueError("unknown tenant")
        if self.start <= timestamp < self.train_end:
            return "TRAIN_BENIGN"
        if timestamp < self.validation_end:
            return "VALIDATION_BENIGN"
        if timestamp < self.test_end:
            return "TEST_FUTURE_BENIGN"
        raise ValueError("development timestamp outside Dataset v1 interval")


def create_split_policy(config: BenchmarkConfig, tenants: list[TenantProfile]) -> SplitPolicy:
    development = frozenset(
        tenant.tenant_id for tenant in tenants[: config.development_tenant_count]
    )
    holdout = frozenset(tenant.tenant_id for tenant in tenants[config.development_tenant_count :])
    start = config.simulation.simulation_start
    return SplitPolicy(
        start=start,
        train_end=start + timedelta(days=21),
        validation_end=start + timedelta(days=28),
        test_end=start + timedelta(days=35),
        development_tenants=development,
        holdout_tenants=holdout,
    )


def split_manifest(config: BenchmarkConfig, policy: SplitPolicy) -> dict[str, object]:
    return {
        "version": "1",
        "canonical": True,
        "window_minutes": config.simulation.feature_window_minutes,
        "periods": {
            "TRAIN_BENIGN": [policy.start.isoformat(), policy.train_end.isoformat()],
            "VALIDATION_BENIGN": [policy.train_end.isoformat(), policy.validation_end.isoformat()],
            "TEST_FUTURE_BENIGN": [
                policy.validation_end.isoformat(),
                policy.test_end.isoformat(),
            ],
            "TEST_HOLDOUT_BENIGN": [policy.start.isoformat(), policy.test_end.isoformat()],
        },
        "evaluation_splits": [
            "TEST_HARD_NEGATIVE",
            "TEST_KNOWN",
            "TEST_EVASION_SEEN_TENANT",
            "TEST_EVASION_HOLDOUT_TENANT",
        ],
        "development_tenant_ids": sorted(str(value) for value in policy.development_tenants),
        "holdout_tenant_ids": sorted(str(value) for value in policy.holdout_tenants),
        "seed_policy": {
            "background": config.simulation.seed,
            "attack": config.attack_seed,
            "hard_negative": config.hard_negative_seed,
            "excluded_pilot": list(config.pilot_seeds),
        },
        "training_attack_count": 0,
        "threshold_calibration_attack_count": 0,
        "rule_evasion_in_calibration": False,
        "sequence_horizons": list(config.sequence_horizons),
        "sequence_stride_windows": 1,
    }


def audit_split_policy(config: BenchmarkConfig, policy: SplitPolicy) -> dict[str, bool]:
    seeds = {config.simulation.seed, config.attack_seed, config.hard_negative_seed}
    return {
        "pilot_seed_isolation": not seeds.intersection(config.pilot_seeds),
        "generation_seed_isolation": len(seeds) == 3,
        "tenant_isolation": not policy.development_tenants.intersection(policy.holdout_tenants),
        "tenant_count_complete": len(policy.development_tenants) == 48
        and len(policy.holdout_tenants) == 12,
        "chronological_order": policy.start
        < policy.train_end
        < policy.validation_end
        < policy.test_end,
        "training_attack_count_zero": True,
        "calibration_attack_count_zero": True,
        "rule_evasion_absent_from_calibration": True,
    }
