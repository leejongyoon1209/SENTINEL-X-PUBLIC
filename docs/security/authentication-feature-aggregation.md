# Authentication Feature Aggregation

## Scope

Feature Service consumes `nexus.authentication.application-event` version 2
records from `sentinel.app.security`. Only `AUTHENTICATION_SUCCESS` and
`AUTHENTICATION_FAILURE` are canonical observations. Attempt and session/token
lifecycle events are acknowledged without changing Feature state. This stage
produces measurements and makes no attack, severity, or risk decision.

## Event-time window

The default rolling interval for a trigger at event time `T` is `(T - 300s,
T]`. Kafka arrival and service processing times do not determine membership.
Events up to 60 seconds late remain eligible; at processing time `P`, records
older than `P - 360s` are stale and neither mutate state nor produce output.
Records more than 30 seconds ahead of `P` are also skipped. These values are
externalized as `SENTINEL_FEATURE_WINDOW_SECONDS`,
`SENTINEL_FEATURE_ALLOWED_LATENESS_SECONDS`, and
`SENTINEL_FEATURE_FUTURE_SKEW_SECONDS`.

The lower window boundary is open: an observation exactly 300 seconds before
the trigger is excluded, while one 299 seconds before it is included. Queries
also exclude observations later than a delayed trigger.

## Redis state

All canonical rolling state uses sorted sets under
`sentinel:feature:auth:v1:`. Source keys are tenant-scoped and use the lowercase
SHA-256 of canonical `source_ip` as a safe Redis key component. This hash is key
normalization, not IP anonymization. Account state uses the existing Task 2
HMAC correlation key and never reconstructs an identifier.

One Redis Lua invocation prunes bounded retention state, adds the source,
tenant, and account observation, refreshes TTL, and reads the triggering
event-time window. Event-level members use `event_id`, making replay idempotent.
Distinct views store a fixed 64-character account/source identity plus the
event ID so late snapshots can query exact event-time ranges. Default TTL is
900 seconds and must exceed the window plus lateness.

## Features

Source view `(tenant_id, source_ip)` provides terminal attempt,
BAD_CREDENTIALS failure, success, distinct attempted/failed account counts,
`failures / attempts`, and `attempts / 5.0` attempts per minute. Tenant view
provides the corresponding counts, distinct failed accounts, distinct
BAD_CREDENTIALS sources, and tenant failure rate. Other failure categories
count as terminal attempts but not as credential failures.

For a success, the account transition view counts BAD_CREDENTIALS failures for
the same `(tenant_id, account_correlation_key)` in the preceding rolling
window. `success_after_failure` is true when that count is positive. A failure
snapshot reports zero and false.

## Kafka delivery

The explicit consumer group defaults to `sentinel-feature-service-v1`. Auto
commit and auto offset storage are disabled. Processing order is Redis atomic
mutation, snapshot publication to `sentinel.features.entity`, then synchronous
input offset commit. Redis or output publication failure seeks the input offset
for retry and does not commit it.

This is at-least-once capable, not distributed exactly-once processing. A crash
after output publication but before commit can republish a snapshot. The fixed
namespace UUID `138bb72d-3b22-5c8e-9a44-95cf5d06d334` derives the output UUIDv5
from `<source-event-id>:authentication-behavior:v1`, allowing downstream
deduplication.

## Snapshot and privacy

`sentinel.authentication-behavior.feature-snapshot` version 1 contains source,
tenant, and account-transition measurements plus trigger metadata. It contains
canonical source IP and the Task 2 HMAC correlation derivative, but never raw
identifiers, credentials, hashes, tokens, authorization/cookie data, request
bodies, JWT/HMAC secrets, or attack labels. Logs contain safe metadata and
skip/error classifications, never the raw input payload.

## Lifecycle and limitations

FastAPI lifespan starts one consumer thread and closes Kafka and Redis resources
on shutdown. Readiness continues to require Kafka metadata and Redis PING.
Redis state survives Feature Service restart while keys remain within TTL;
Redis container destruction is not persistent. Detection, campaign
correlation, response, and visualization remain out of scope.
