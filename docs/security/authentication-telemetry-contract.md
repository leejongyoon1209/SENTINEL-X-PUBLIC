# Authentication telemetry contract v2

## Event contract

NEXUS-HR publishes schema `nexus.authentication.application-event`, version 2,
to `sentinel.app.security`. Version 1 schema and examples remain unchanged for
regression consumers. All v2 events retain the common envelope, UTC timestamps,
request correlation, nullable trace/session/user/tenant fields, and the Task 1
best-effort delivery boundary.

Login attempt, success, and failure payloads contain:

- `account_correlation_key_version`: `v1`;
- `account_correlation_key`: lowercase HMAC-SHA-256 hex;
- canonical `source_ip`;
- `authentication_result`: `SUCCESS`, `FAILURE`, or null for the pre-result attempt;
- coarse `failure_category`, null when not applicable;
- `http_method`: `POST`;
- canonical `http_route`: `/api/v1/auth/login`.

Success retains top-level tenant/user/session IDs and role. Failure uses
`BAD_CREDENTIALS`, `ACCOUNT_NOT_ELIGIBLE`, `TENANT_NOT_ELIGIBLE`,
`REQUEST_REJECTED`, or `UNKNOWN`; public HTTP errors remain generic. An unknown
user has null `user_id`, and failure has null `session_id`.

## Privacy-preserving account correlation

The input is the same trimmed, lowercase normalized email used for tenant-bound
login lookup. NEXUS-HR computes `HMAC-SHA-256(correlation_secret,
normalized_identifier)` using JDK cryptography and emits only its 64-character
hex result. The dedicated `SENTINEL_ACCOUNT_CORRELATION_SECRET` is externalized,
must be at least 32 characters, and must never equal the JWT signing secret.
Only a placeholder appears in `.env.example`; the secret is never logged or
published. Version metadata permits a future rotation/migration plan.

Events must never contain plaintext email/username, passwords or hashes, access
or refresh tokens or hashes, JWT/correlation secrets, Authorization headers,
cookies, request bodies, query strings, or raw URLs.

## Source IP trust boundary

The production-like local path is client → Nginx → NEXUS-HR. Only Nginx is
published on loopback. Nginx discards inbound `Forwarded`, overwrites
`X-Forwarded-For` and `X-Real-IP` with its own `$remote_addr`, and connects from
the fixed internal address `172.30.0.250`.

`ClientAddressResolver` accepts forwarding metadata only when the direct peer
matches `SENTINEL_TRUSTED_PROXY_CIDRS` (`172.30.0.250/32` locally). It accepts one
literal address, rejects chains and malformed or empty values, canonicalizes
IPv4/IPv6, and otherwise falls back to the direct peer. Direct test/development
access is explicitly outside the trusted ingress path and cannot spoof its
source with forwarding headers.

IP addresses are necessary security telemetry. Retention must be limited and
console exposure controlled in later tasks; Task 2 adds no retention system.

## Task 3 input and limitations

Task 3 may consume `occurred_at`, `tenant_id`, `source_ip`,
`account_correlation_key`, `authentication_result`, `failure_category`,
`user_id`, `session_id`, `event_type`, and `request_id` to build per-source,
per-tenant, and success-after-failure windows. Task 2 performs no aggregation or
detection. Kafka delivery remains best-effort with possible telemetry loss and
no transactional outbox.
