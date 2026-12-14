# Credential stuffing experiment contract

## Threat definition

For SENTINEL-X, credential stuffing is repeated authentication across many
distinct account identifiers within a bounded interval, with high failure
ratio and account spread, originating from either a concentrated source set or
a distributed source set. A later success for one previously targeted account
is a higher-value transition toward possible account takeover. A failure count
alone is not sufficient.

The first analysis window is five minutes. It is long enough to compare normal
login mistakes with both bursty and distributed low-rate synthetic behavior,
while remaining small enough for the first vertical slice. Events carry UTC
`occurred_at` timestamps; Task 3, not NEXUS-HR, assigns window membership and
orders equal-time records by `event_id`.

## Benign versus attack behavior

| Dimension | Benign mistake | Credential stuffing |
|---|---|---|
| Account spread | One or very few accounts | Many distinct accounts |
| Failure ratio | Can briefly be high | Usually high across the window |
| Velocity | Low or intermittent | Moderate to high in aggregate |
| Source distribution | Usually one source | One/few or many sources |
| Tenant-wide spread | Low | High, especially when distributed |
| Success transition | Normal recovery | Possible compromise after broad failures |

## Scenario contract

| Scenario | Window | Accounts / sources | Attempts | Ground truth | Future result |
|---|---:|---:|---:|---|---|
| CS-NORMAL-001 | 300s | 20 / 5 | 28 success, 2 failure | BENIGN | NEGATIVE |
| CS-MISTAKE-001 | 90s | 1 / 1 | F, F, F, S | BENIGN | NEGATIVE |
| CS-STUFFING-001 | 120s | 30 / 1 | 36 failure | CREDENTIAL_STUFFING | POSITIVE |
| CS-DISTRIBUTED-001 | 300s | 40 / 10 | 56 failure, 4 success; max 6/source | CREDENTIAL_STUFFING | POSITIVE |
| CS-SUCCESS-001 | 300s | 20 / 1 | 23 failure then one targeted success | CREDENTIAL_STUFFING_WITH_SUCCESS | POSITIVE |

Manifests live under `attack-lab/credential-stuffing/scenarios`. Every manifest
has a fixed integer seed and relative millisecond schedule. Accounts use the
`example.test` domain and sources use RFC documentation networks only. Schema
and semantic tests enforce unique IDs, known labels, positive windows, count
consistency, schedule bounds, fixed seeds, source counts, and non-external data.

## Required future Task 3 features

Per source: `auth_attempt_count_5m`, `failed_login_count_5m`,
`successful_login_count_5m`, `unique_accounts_attempted_5m`,
`unique_accounts_failed_5m`, `failure_rate_5m`, and
`attempt_velocity_5m`.

Per tenant: `tenant_auth_attempt_count_5m`,
`tenant_failed_login_count_5m`, `tenant_unique_failed_accounts_5m`,
`tenant_unique_failure_sources_5m`, and `tenant_failure_rate_5m`.
Transition candidates are `recent_failure_count_before_success` and
`success_after_failure`. Source and tenant views are both mandatory so the
distributed scenario is not missed.

## Limitations

Task 2 does not generate traffic, calculate features, classify behavior, emit a
detection, score risk, create campaigns, or respond to activity. The future
detector evaluation will calculate precision, recall, F1, and false-positive
rate over authentication sequence/window samples, not merely five scenario IDs.
