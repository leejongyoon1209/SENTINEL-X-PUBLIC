from datetime import UTC, datetime

import pytest

from feature_service.processor import AuthenticationFeatureProcessor

from .support import ReferenceStateStore, load_scenario, replay_scenario, settings

START = datetime(2026, 8, 8, 5, 0, tzinfo=UTC)


def run(filename: str) -> list[object]:
    scenario = load_scenario(filename)
    processor = AuthenticationFeatureProcessor(settings(), ReferenceStateStore())
    return replay_scenario(scenario, processor, START)


def test_normal_login_features_remain_success_dominant() -> None:
    snapshots = run("normal-login.yaml")
    final = snapshots[-1]
    assert final is not None
    assert max(
        snapshot.source_features.failed_login_count_5m
        for snapshot in snapshots
        if snapshot is not None
    ) <= 1
    assert max(
        snapshot.source_features.unique_accounts_failed_5m
        for snapshot in snapshots
        if snapshot is not None
    ) <= 1
    assert final.tenant_features.tenant_failed_login_count_5m == 2
    assert final.tenant_features.tenant_failure_rate_5m == pytest.approx(2 / 30)


def test_password_mistake_exact_features_and_transition() -> None:
    snapshots = run("password-mistake.yaml")
    final = snapshots[-1]
    assert final is not None
    source = final.source_features
    assert source.auth_attempt_count_5m == 4
    assert source.failed_login_count_5m == 3
    assert source.successful_login_count_5m == 1
    assert source.unique_accounts_attempted_5m == 1
    assert source.unique_accounts_failed_5m == 1
    assert final.account_transition_features.recent_failure_count_before_success == 3
    assert final.account_transition_features.success_after_failure is True


def test_concentrated_stuffing_exposes_source_account_spread() -> None:
    snapshots = run("concentrated-stuffing.yaml")
    final = snapshots[-1]
    assert final is not None
    assert final.source_features.auth_attempt_count_5m == 36
    assert final.source_features.failed_login_count_5m == 36
    assert final.source_features.unique_accounts_failed_5m == 30
    assert final.source_features.failure_rate_5m == 1.0


def test_distributed_scenario_exposes_tenant_not_individual_source_volume() -> None:
    snapshots = run("distributed-low-rate.yaml")
    final = snapshots[-1]
    assert final is not None
    assert max(
        snapshot.source_features.auth_attempt_count_5m
        for snapshot in snapshots
        if snapshot is not None
    ) <= 6
    tenant = final.tenant_features
    assert tenant.tenant_auth_attempt_count_5m == 60
    assert tenant.tenant_failed_login_count_5m == 56
    assert tenant.tenant_unique_failed_accounts_5m == 40
    assert tenant.tenant_unique_failure_sources_5m == 10
    assert tenant.tenant_failure_rate_5m == pytest.approx(56 / 60)


def test_stuffing_success_retains_spread_and_transition() -> None:
    snapshots = run("stuffing-success.yaml")
    final = snapshots[-1]
    assert final is not None
    assert final.source_features.failed_login_count_5m == 23
    assert final.source_features.unique_accounts_failed_5m == 20
    assert final.account_transition_features.recent_failure_count_before_success > 0
    assert final.account_transition_features.success_after_failure is True
