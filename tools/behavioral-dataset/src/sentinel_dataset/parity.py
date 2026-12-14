from dataclasses import dataclass

from feature_service.models import FeatureSnapshot


@dataclass(frozen=True)
class ParityResult:
    counts: bool
    distinct_counts: bool
    rates: bool
    transitions: bool
    window: bool

    @property
    def passed(self) -> bool:
        return all((self.counts, self.distinct_counts, self.rates, self.transitions, self.window))


def compare(
    left: FeatureSnapshot, right: FeatureSnapshot, tolerance: float = 1e-12
) -> ParityResult:
    ls, rs = left.source_features, right.source_features
    lt, rt = left.tenant_features, right.tenant_features
    return ParityResult(
        counts=(
            ls.auth_attempt_count_5m,
            ls.failed_login_count_5m,
            ls.successful_login_count_5m,
            lt.tenant_auth_attempt_count_5m,
            lt.tenant_failed_login_count_5m,
            lt.tenant_successful_login_count_5m,
        )
        == (
            rs.auth_attempt_count_5m,
            rs.failed_login_count_5m,
            rs.successful_login_count_5m,
            rt.tenant_auth_attempt_count_5m,
            rt.tenant_failed_login_count_5m,
            rt.tenant_successful_login_count_5m,
        ),
        distinct_counts=(
            ls.unique_accounts_attempted_5m,
            ls.unique_accounts_failed_5m,
            lt.tenant_unique_failed_accounts_5m,
            lt.tenant_unique_failure_sources_5m,
        )
        == (
            rs.unique_accounts_attempted_5m,
            rs.unique_accounts_failed_5m,
            rt.tenant_unique_failed_accounts_5m,
            rt.tenant_unique_failure_sources_5m,
        ),
        rates=abs(ls.failure_rate_5m - rs.failure_rate_5m) <= tolerance
        and abs(lt.tenant_failure_rate_5m - rt.tenant_failure_rate_5m) <= tolerance,
        transitions=left.account_transition_features == right.account_transition_features,
        window=left.window_seconds == right.window_seconds
        and left.occurred_at == right.occurred_at,
    )
