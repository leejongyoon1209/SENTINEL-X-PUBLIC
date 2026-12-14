from datetime import timedelta

import pytest
from pydantic import ValidationError

from detection_service.detector import CredentialStuffingDetector
from detection_service.models import DetectionVariant, FeatureSnapshot, ReasonCode, RuleId
from detection_service.processor import DetectionProcessor

from .support import NOW, feature_snapshot, matching_source, matching_tenant, settings


def evaluations(raw: dict[str, object]) -> dict[RuleId, bool]:
    detector = CredentialStuffingDetector(settings())
    return {
        evaluation.rule_id: evaluation.matched
        for evaluation in detector.evaluate(FeatureSnapshot.model_validate(raw))
    }


def test_concentrated_and_distributed_exact_thresholds_match() -> None:
    raw = feature_snapshot(source=matching_source(), tenant=matching_tenant())
    result = evaluations(raw)
    assert result[RuleId.CONCENTRATED] is True
    assert result[RuleId.DISTRIBUTED] is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("auth_attempt_count_5m", 11),
        ("unique_accounts_failed_5m", 7),
        ("failure_rate_5m", 0.79),
        ("attempt_velocity_5m", 1.99),
    ],
)
def test_concentrated_below_each_boundary_is_negative(field: str, value: float) -> None:
    source = matching_source()
    source[field] = value
    assert evaluations(feature_snapshot(source=source))[RuleId.CONCENTRATED] is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tenant_auth_attempt_count_5m", 29),
        ("tenant_failed_login_count_5m", 19),
        ("tenant_unique_failed_accounts_5m", 14),
        ("tenant_unique_failure_sources_5m", 4),
        ("tenant_failure_rate_5m", 0.74),
    ],
)
def test_distributed_below_each_boundary_is_negative(field: str, value: float) -> None:
    tenant = matching_tenant()
    tenant[field] = value
    assert evaluations(feature_snapshot(tenant=tenant))[RuleId.DISTRIBUTED] is False


def test_success_transition_matches_source_or_tenant_broad_context() -> None:
    transition = {
        "recent_failure_count_before_success": 1,
        "success_after_failure": True,
    }
    source_context = feature_snapshot(
        result="SUCCESS",
        source={
            "auth_attempt_count_5m": 10,
            "failed_login_count_5m": 7,
            "successful_login_count_5m": 3,
            "unique_accounts_attempted_5m": 8,
            "unique_accounts_failed_5m": 6,
            "failure_rate_5m": 0.70,
            "attempt_velocity_5m": 1.0,
        },
        transition=transition,
    )
    tenant_context = feature_snapshot(
        result="SUCCESS",
        tenant={
            "tenant_auth_attempt_count_5m": 20,
            "tenant_failed_login_count_5m": 14,
            "tenant_successful_login_count_5m": 6,
            "tenant_unique_failed_accounts_5m": 10,
            "tenant_unique_failure_sources_5m": 2,
            "tenant_failure_rate_5m": 0.70,
        },
        transition=transition,
    )
    assert evaluations(source_context)[RuleId.SUCCESS_TRANSITION] is True
    assert evaluations(tenant_context)[RuleId.SUCCESS_TRANSITION] is True


@pytest.mark.parametrize(
    ("source_failed", "source_rate", "tenant_failed", "tenant_rate", "recent", "transition"),
    [
        (5, 0.70, 9, 0.70, 1, True),
        (6, 0.69, 10, 0.69, 1, True),
        (6, 0.70, 10, 0.70, 0, True),
        (6, 0.70, 10, 0.70, 1, False),
    ],
)
def test_success_transition_boundary_failures_are_negative(
    source_failed: int,
    source_rate: float,
    tenant_failed: int,
    tenant_rate: float,
    recent: int,
    transition: bool,
) -> None:
    raw = feature_snapshot(
        result="SUCCESS",
        source={"unique_accounts_failed_5m": source_failed, "failure_rate_5m": source_rate},
        tenant={
            "tenant_unique_failed_accounts_5m": tenant_failed,
            "tenant_failure_rate_5m": tenant_rate,
        },
        transition={
            "recent_failure_count_before_success": recent,
            "success_after_failure": transition,
        },
    )
    assert evaluations(raw)[RuleId.SUCCESS_TRANSITION] is False


def test_password_mistake_and_single_account_attack_are_negative() -> None:
    password_mistake = feature_snapshot(
        result="SUCCESS",
        source={
            "auth_attempt_count_5m": 4,
            "failed_login_count_5m": 3,
            "successful_login_count_5m": 1,
            "unique_accounts_attempted_5m": 1,
            "unique_accounts_failed_5m": 1,
            "failure_rate_5m": 0.75,
            "attempt_velocity_5m": 0.8,
        },
        tenant={
            "tenant_auth_attempt_count_5m": 4,
            "tenant_failed_login_count_5m": 3,
            "tenant_successful_login_count_5m": 1,
            "tenant_unique_failed_accounts_5m": 1,
            "tenant_unique_failure_sources_5m": 1,
            "tenant_failure_rate_5m": 0.75,
        },
        transition={
            "recent_failure_count_before_success": 3,
            "success_after_failure": True,
        },
    )
    one_account_attack = feature_snapshot(
        source={
            "auth_attempt_count_5m": 30,
            "failed_login_count_5m": 30,
            "unique_accounts_attempted_5m": 1,
            "unique_accounts_failed_5m": 1,
            "failure_rate_5m": 1.0,
            "attempt_velocity_5m": 6.0,
        },
        tenant={
            "tenant_auth_attempt_count_5m": 30,
            "tenant_failed_login_count_5m": 30,
            "tenant_unique_failed_accounts_5m": 1,
            "tenant_unique_failure_sources_5m": 1,
            "tenant_failure_rate_5m": 1.0,
        },
    )
    processor = DetectionProcessor(CredentialStuffingDetector(settings()))
    assert processor.process(password_mistake, NOW).status == "NEGATIVE"
    assert processor.process(one_account_attack, NOW).status == "NEGATIVE"


def test_low_failure_ratio_and_missing_tenant_source_spread_are_negative() -> None:
    low_ratio = feature_snapshot(
        source={
            "auth_attempt_count_5m": 20,
            "failed_login_count_5m": 5,
            "successful_login_count_5m": 15,
            "unique_accounts_attempted_5m": 20,
            "unique_accounts_failed_5m": 8,
            "failure_rate_5m": 0.25,
            "attempt_velocity_5m": 4.0,
        }
    )
    no_source_spread = feature_snapshot(
        tenant={
            "tenant_auth_attempt_count_5m": 100,
            "tenant_failed_login_count_5m": 90,
            "tenant_successful_login_count_5m": 10,
            "tenant_unique_failed_accounts_5m": 30,
            "tenant_unique_failure_sources_5m": 1,
            "tenant_failure_rate_5m": 0.90,
        }
    )
    assert evaluations(low_ratio)[RuleId.CONCENTRATED] is False
    assert evaluations(no_source_spread)[RuleId.DISTRIBUTED] is False


def test_multiple_matches_create_one_event_with_precedence_and_ordered_reasons() -> None:
    processor = DetectionProcessor(CredentialStuffingDetector(settings()))
    transition = {
        "recent_failure_count_before_success": 2,
        "success_after_failure": True,
    }
    two_rules = processor.process(
        feature_snapshot(source=matching_source(), tenant=matching_tenant()), NOW
    )
    all_rules = processor.process(
        feature_snapshot(
            sequence=2,
            result="SUCCESS",
            source=matching_source(),
            tenant=matching_tenant(),
            transition=transition,
        ),
        NOW,
    )
    assert two_rules.detection is not None
    assert two_rules.detection.detection_variant == DetectionVariant.DISTRIBUTED
    assert two_rules.detection.matched_rules == [RuleId.CONCENTRATED, RuleId.DISTRIBUTED]
    assert all_rules.detection is not None
    assert all_rules.detection.detection_variant == DetectionVariant.SUCCESS_TRANSITION
    assert all_rules.detection.matched_rules == list(RuleId)
    assert all_rules.detection.reason_codes == list(ReasonCode)


def test_detection_identity_and_timestamp_semantics_are_deterministic() -> None:
    processor = DetectionProcessor(CredentialStuffingDetector(settings()))
    raw = feature_snapshot(source=matching_source())
    first = processor.process(raw, NOW)
    retry = processor.process(raw, NOW + timedelta(seconds=10))
    different = processor.process(feature_snapshot(sequence=2, source=matching_source()), NOW)
    assert first.detection is not None
    assert retry.detection is not None
    assert different.detection is not None
    assert first.detection.event_id == retry.detection.event_id
    assert first.detection.detected_at != retry.detection.detected_at
    assert first.detection.occurred_at == NOW
    assert first.detection.event_id != different.detection.event_id


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ({"schema_name": "future.feature-snapshot"}, "unsupported_schema"),
        ({"schema_version": 2}, "unsupported_schema_version"),
        ({"event_type": "OTHER_EVENT"}, "unsupported_event_type"),
        ({"tenant_id": "invalid"}, "invalid_feature_snapshot"),
    ],
)
def test_unsupported_and_invalid_inputs_are_not_negative(
    mutation: dict[str, object], reason: str
) -> None:
    raw = feature_snapshot()
    raw.update(mutation)
    outcome = DetectionProcessor(CredentialStuffingDetector(settings())).process(raw, NOW)
    assert outcome.status == "SKIPPED"
    assert outcome.reason == reason


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CREDENTIAL_STUFFING_CONCENTRATED_MIN_ATTEMPTS", -1),
        ("CREDENTIAL_STUFFING_CONCENTRATED_MIN_FAILURE_RATE", 1.01),
        ("CREDENTIAL_STUFFING_CONCENTRATED_MIN_VELOCITY", -0.01),
        ("CREDENTIAL_STUFFING_DISTRIBUTED_MIN_FAILURE_RATE", -0.01),
        ("CREDENTIAL_STUFFING_SUCCESS_MIN_TENANT_FAILURE_RATE", 1.01),
    ],
)
def test_invalid_threshold_configuration_fails(name: str, value: float) -> None:
    with pytest.raises(ValidationError):
        settings(**{name: value})
