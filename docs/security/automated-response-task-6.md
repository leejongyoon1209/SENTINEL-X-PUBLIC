# Task 6 automated login response

## Source provenance and contracts

Authentication Event v2 and Feature Snapshot v1 already carried a validated
IPv4/IPv6 `source_ip`. Detection Event v1 did not, so Task 6 adds Detection Event
v2 with that single provenance field. Sentinel Core accepts Detection v1 for
compatibility and v2 for enforcement evidence. Campaign identity remains
tenant + attack family + temporal correlation anchored by detection identity;
source IP is evidence, not an identity key. Campaign Event v2 exposes sorted,
deduplicated `response_targets`. Both v1 schemas remain unchanged and valid.

Response Command v1 is one command per source with scope
`AUTHENTICATION_LOGIN`. Its UUIDv5 canonical input is campaign ID, revision,
action, `SOURCE_IP`, canonical target, scope, and `response-command:v1`.
Response Result v1 reports APPLIED, NOOP, or FAILED without credentials.

## Deterministic policy and safety

| Campaign input | Decision |
|---|---|
| risk 30-49 | ALERT_ONLY |
| risk 50-74, credential attack | TEMPORARY_RATE_LIMIT |
| risk 75-95 | STRICT_RATE_LIMIT |
| possible account compromise | minimum STRICT_RATE_LIMIT |
| CLOSED or unsupported family | ALERT_ONLY |

Temporary is 5 login attempts per 60 seconds with a 300-second TTL. Strict is
1 per 60 seconds with a 900-second TTL. Values and the default 50-target cap are
configurable. No valid target or more than the cap produces ALERT_ONLY with
`NO_SAFE_RESPONSE_TARGET` or `TARGET_FANOUT_LIMIT_EXCEEDED`; no subset or tenant
fallback is enforced. Loopback and the fixed Nginx container identity are
protected by default in Sentinel Core. Nginx overwrites forwarding headers, and
NEXUS-HR uses its trusted-proxy resolver for telemetry and enforcement lookup.

## Persistence and delivery

`response_decision` deduplicates `source_campaign_event_id` and records action,
reasons, target count, and campaign revision. `response_command` and
`response_command_outbox` are inserted in the same transaction. The dedicated
outbox publishes to `sentinel.response.commands` at least once without changing
the approved Campaign outbox.

NEXUS-HR does not publish a result directly from the command listener. It first
stores the immutable Response Result v1 payload in `response_execution_result`
and `response_result_outbox` in one PostgreSQL transaction, then acknowledges
the command offset. The independent outbox publisher sends the stored payload
to canonical topic `sentinel.response.results`, waits for the Kafka ACK, and
marks it PUBLISHED. Publication is at-least-once, not exactly-once. A crash after
Kafka acceptance can therefore create byte-for-byte equivalent physical
duplicates. `event_id = command_id` intentionally defines one logical result per
command, and Sentinel Core retains its event-ID deduplication.

## Redis and login behavior

Policy keys are tenant + canonical source scoped. An atomic script applies the
strength order STRICT > TEMPORARY > NONE, never downgrades, and uses the maximum
of existing remaining TTL and requested TTL. In the same Lua execution it checks
and stores command execution evidence containing the original result, effective
action, execution/expiry times, reason, tenant, target, and scope. The default
execution-evidence retention is 24 hours and must exceed the maximum 15-minute
enforcement TTL. Existing evidence is looked up before command freshness. Thus a
replay after policy and command expiry still restores the original result without
recreating or extending enforcement. A never-executed stale command remains
NOOP/EXPIRED_COMMAND. Counters use separate
fixed-window keys. Only login invokes the check before user lookup and password
hashing. Rejection is HTTP 429 with `Retry-After` and code
`RATE_LIMITED_BY_SECURITY_POLICY`.

The rejection emits Authentication telemetry as `REQUEST_REJECTED`, never
`BAD_CREDENTIALS`. Feature Service retains the event on the source topic but
skips it before rolling aggregation and snapshot publication, preventing a
defense-created Credential Stuffing feedback loop.

Redis lookup failure during login logs a warning and fails open. Redis failure
during command execution yields FAILED and is never labeled APPLIED. A stale
command yields NOOP/EXPIRED_COMMAND. Redis TTL removes enforcement automatically;
PostgreSQL result and published outbox rows are retained for audit; cleanup is future scope.

Task 6 originally had a loss window between Redis APPLIED and synchronous Kafka
result publication. A delayed replay could pass the command TTL and incorrectly
reinterpret APPLIED as EXPIRED_COMMAND. Task 6.1 closes that practical gap with
lookup-before-freshness execution evidence plus durable result/outbox persistence.
There is still no atomic transaction spanning Redis and PostgreSQL: a crash in
between is recovered by command replay using the Redis evidence. No distributed
exactly-once claim is made.

## Limits

Only Credential Stuffing, SOURCE_IP, and login are supported. There is no
permanent block, account/session action, explicit unblock, firewall/WAF
integration, global rate limiter, UI, human approval, or exactly-once delivery.
Response outbox cleanup and execution-record archival are deferred. Redis
execution evidence has finite retention, Kafka duplicates remain possible, and
login lookup remains fail-open during Redis outage.
