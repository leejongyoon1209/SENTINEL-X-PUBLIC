from dataclasses import dataclass

from .config import Settings
from .models import (
    DetectionVariant,
    EvidenceItem,
    EvidenceMetric,
    FeatureSnapshot,
    ReasonCode,
    RuleId,
)


@dataclass(frozen=True)
class RuleEvaluation:
    rule_id: RuleId
    matched: bool
    variant: DetectionVariant
    reason_codes: tuple[ReasonCode, ...]
    evidence: tuple[EvidenceItem, ...]


def _evidence(
    rule_id: RuleId,
    metric: EvidenceMetric,
    observed: bool | float,
    threshold: bool | float,
    operator: str = ">=",
) -> EvidenceItem:
    return EvidenceItem(
        rule_id=rule_id,
        metric=metric,
        observed=observed,
        operator=operator,
        threshold=threshold,
    )


class CredentialStuffingDetector:
    name = "credential-stuffing-rule-detector"
    version = "1"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def evaluate(self, snapshot: FeatureSnapshot) -> tuple[RuleEvaluation, ...]:
        return (
            self._concentrated(snapshot),
            self._distributed(snapshot),
            self._success_transition(snapshot),
        )

    def _concentrated(self, snapshot: FeatureSnapshot) -> RuleEvaluation:
        source = snapshot.source_features
        matched = (
            source.auth_attempt_count_5m >= self._settings.concentrated_min_attempts
            and source.unique_accounts_failed_5m
            >= self._settings.concentrated_min_failed_accounts
            and source.failure_rate_5m >= self._settings.concentrated_min_failure_rate
            and source.attempt_velocity_5m >= self._settings.concentrated_min_velocity
        )
        rule_id = RuleId.CONCENTRATED
        return RuleEvaluation(
            rule_id=rule_id,
            matched=matched,
            variant=DetectionVariant.CONCENTRATED,
            reason_codes=(
                ReasonCode.HIGH_ACCOUNT_SPREAD,
                ReasonCode.HIGH_FAILURE_RATIO,
                ReasonCode.HIGH_ATTEMPT_VELOCITY,
                ReasonCode.HIGH_FAILURE_VOLUME,
            )
            if matched
            else (),
            evidence=(
                _evidence(
                    rule_id,
                    EvidenceMetric.AUTH_ATTEMPT_COUNT,
                    source.auth_attempt_count_5m,
                    self._settings.concentrated_min_attempts,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.UNIQUE_ACCOUNTS_FAILED,
                    source.unique_accounts_failed_5m,
                    self._settings.concentrated_min_failed_accounts,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.FAILURE_RATE,
                    source.failure_rate_5m,
                    self._settings.concentrated_min_failure_rate,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.ATTEMPT_VELOCITY,
                    source.attempt_velocity_5m,
                    self._settings.concentrated_min_velocity,
                ),
            )
            if matched
            else (),
        )

    def _distributed(self, snapshot: FeatureSnapshot) -> RuleEvaluation:
        tenant = snapshot.tenant_features
        matched = (
            tenant.tenant_auth_attempt_count_5m
            >= self._settings.distributed_min_attempts
            and tenant.tenant_failed_login_count_5m
            >= self._settings.distributed_min_failures
            and tenant.tenant_unique_failed_accounts_5m
            >= self._settings.distributed_min_failed_accounts
            and tenant.tenant_unique_failure_sources_5m
            >= self._settings.distributed_min_failure_sources
            and tenant.tenant_failure_rate_5m
            >= self._settings.distributed_min_failure_rate
        )
        rule_id = RuleId.DISTRIBUTED
        return RuleEvaluation(
            rule_id=rule_id,
            matched=matched,
            variant=DetectionVariant.DISTRIBUTED,
            reason_codes=(
                ReasonCode.HIGH_ACCOUNT_SPREAD,
                ReasonCode.HIGH_FAILURE_RATIO,
                ReasonCode.HIGH_FAILURE_VOLUME,
                ReasonCode.DISTRIBUTED_FAILURE_SOURCES,
            )
            if matched
            else (),
            evidence=(
                _evidence(
                    rule_id,
                    EvidenceMetric.TENANT_AUTH_ATTEMPT_COUNT,
                    tenant.tenant_auth_attempt_count_5m,
                    self._settings.distributed_min_attempts,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.TENANT_FAILED_LOGIN_COUNT,
                    tenant.tenant_failed_login_count_5m,
                    self._settings.distributed_min_failures,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.TENANT_UNIQUE_FAILED_ACCOUNTS,
                    tenant.tenant_unique_failed_accounts_5m,
                    self._settings.distributed_min_failed_accounts,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.TENANT_UNIQUE_FAILURE_SOURCES,
                    tenant.tenant_unique_failure_sources_5m,
                    self._settings.distributed_min_failure_sources,
                ),
                _evidence(
                    rule_id,
                    EvidenceMetric.TENANT_FAILURE_RATE,
                    tenant.tenant_failure_rate_5m,
                    self._settings.distributed_min_failure_rate,
                ),
            )
            if matched
            else (),
        )

    def _success_transition(self, snapshot: FeatureSnapshot) -> RuleEvaluation:
        source = snapshot.source_features
        tenant = snapshot.tenant_features
        transition = snapshot.account_transition_features
        source_broad = (
            source.unique_accounts_failed_5m
            >= self._settings.success_min_source_failed_accounts
            and source.failure_rate_5m
            >= self._settings.success_min_source_failure_rate
        )
        tenant_broad = (
            tenant.tenant_unique_failed_accounts_5m
            >= self._settings.success_min_tenant_failed_accounts
            and tenant.tenant_failure_rate_5m
            >= self._settings.success_min_tenant_failure_rate
        )
        matched = (
            transition.success_after_failure
            and transition.recent_failure_count_before_success
            >= self._settings.success_min_recent_failures
            and (source_broad or tenant_broad)
        )
        rule_id = RuleId.SUCCESS_TRANSITION
        evidence = [
            _evidence(
                rule_id,
                EvidenceMetric.SUCCESS_AFTER_FAILURE,
                transition.success_after_failure,
                True,
                "==",
            ),
            _evidence(
                rule_id,
                EvidenceMetric.RECENT_FAILURE_COUNT_BEFORE_SUCCESS,
                transition.recent_failure_count_before_success,
                self._settings.success_min_recent_failures,
            ),
        ]
        if source_broad:
            evidence.extend(
                (
                    _evidence(
                        rule_id,
                        EvidenceMetric.UNIQUE_ACCOUNTS_FAILED,
                        source.unique_accounts_failed_5m,
                        self._settings.success_min_source_failed_accounts,
                    ),
                    _evidence(
                        rule_id,
                        EvidenceMetric.FAILURE_RATE,
                        source.failure_rate_5m,
                        self._settings.success_min_source_failure_rate,
                    ),
                )
            )
        if tenant_broad:
            evidence.extend(
                (
                    _evidence(
                        rule_id,
                        EvidenceMetric.TENANT_UNIQUE_FAILED_ACCOUNTS,
                        tenant.tenant_unique_failed_accounts_5m,
                        self._settings.success_min_tenant_failed_accounts,
                    ),
                    _evidence(
                        rule_id,
                        EvidenceMetric.TENANT_FAILURE_RATE,
                        tenant.tenant_failure_rate_5m,
                        self._settings.success_min_tenant_failure_rate,
                    ),
                )
            )
        return RuleEvaluation(
            rule_id=rule_id,
            matched=matched,
            variant=DetectionVariant.SUCCESS_TRANSITION,
            reason_codes=(
                ReasonCode.HIGH_ACCOUNT_SPREAD,
                ReasonCode.HIGH_FAILURE_RATIO,
                ReasonCode.SUCCESS_AFTER_BROAD_FAILURE,
            )
            if matched
            else (),
            evidence=tuple(evidence) if matched else (),
        )
