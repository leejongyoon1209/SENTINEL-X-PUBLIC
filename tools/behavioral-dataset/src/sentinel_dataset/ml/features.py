from .config import View

SOURCE_FEATURES = (
    "auth_attempt_count_5m",
    "failed_login_count_5m",
    "successful_login_count_5m",
    "unique_accounts_attempted_5m",
    "unique_accounts_failed_5m",
    "failure_rate_5m",
    "attempt_velocity_5m",
)

TENANT_FEATURES = (
    "tenant_auth_attempt_count_5m",
    "tenant_failed_login_count_5m",
    "tenant_successful_login_count_5m",
    "tenant_unique_failed_accounts_5m",
    "tenant_unique_failure_sources_5m",
    "tenant_failure_rate_5m",
)

FORBIDDEN_PREDICTIVE_COLUMNS = frozenset(
    {
        "is_attack",
        "attack_label",
        "scenario_label",
        "attack_family",
        "variant",
        "topology",
        "pacing",
        "timing",
        "jitter_category",
        "source_strategy",
        "rule_match",
        "matched_rule",
        "detection_result",
        "risk",
        "campaign_state",
        "response_action",
        "response_result",
        "tenant_id",
        "source_ip",
        "account_correlation_key",
        "email",
        "password",
        "jwt",
        "token",
        "event_id",
        "sequence_id",
    }
)


def feature_names(view: View) -> tuple[str, ...]:
    return SOURCE_FEATURES if view is View.SOURCE else TENANT_FEATURES


def assert_leakage_safe(columns: tuple[str, ...]) -> None:
    lowered = {column.lower() for column in columns}
    blocked = sorted(lowered.intersection(FORBIDDEN_PREDICTIVE_COLUMNS))
    if blocked:
        raise ValueError(f"forbidden predictive columns: {blocked}")
    if len(lowered) != len(columns):
        raise ValueError("predictive feature names must be unique")
