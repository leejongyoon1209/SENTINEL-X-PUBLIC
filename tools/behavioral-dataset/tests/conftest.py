from datetime import UTC, datetime

import pytest

from sentinel_dataset.config import SimulationConfig, SizeClass, TenantPlan, WorkStyle


@pytest.fixture
def fixture_config() -> SimulationConfig:
    return SimulationConfig(
        dataset_name="behavioral-auth-fixture",
        dataset_version="fixture-v1",
        seed=12345,
        simulation_start=datetime(2026, 1, 1, tzinfo=UTC),
        days=3,
        feature_window_minutes=5,
        daily_login_probability=(0.9, 1.0),
        password_mistake_probability=(0.15, 0.25),
        tenants=[
            TenantPlan(
                name="fixture-hybrid",
                size_class=SizeClass.SMALL,
                work_style=WorkStyle.HYBRID,
                user_count=8,
            )
        ],
    )
