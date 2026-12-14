# NEXUS-HR authentication foundation (Task 1)

## Security and tenancy model

Every user belongs to exactly one tenant. Tenants and users use random UUID
primary keys; login resolves a normalized tenant key, then performs the user
lookup with `(tenant_id, normalized_email)`. The database enforces this pair as
unique, allowing the same normalized email in separate tenants. Repository
methods for authenticated identity require both tenant and user IDs. The
validated JWT `tenant_id` claim is authoritative; client headers, paths, query
parameters, or bodies cannot replace it. `SYSTEM_ADMIN` remains tenant-bound in
Task 1 and grants no cross-tenant bypass.

Passwords use Spring Security BCrypt with strength 12. Argon2id was considered,
but Spring's implementation requires a separately versioned Bouncy Castle
dependency that is not managed by the locked Spring Boot 4.1 BOM; BCrypt keeps
the baseline dependency-managed and uses trusted salted, timing-safe library
verification. Passwords and hashes are never returned or placed in events.

## Token lifecycle

The API uses one coherent transport: tokens are returned in JSON, access tokens
are subsequently sent as Bearer credentials, and refresh tokens are explicitly
posted in JSON. Cookies are not used. The API is stateless, so CSRF is disabled;
same-origin routing is provided by Nginx and CORS retains Spring's configured
defaults.

Access tokens are HS256 JWTs issued by Nimbus through Spring Security. The
signing secret is supplied by `NEXUS_JWT_SECRET` and must contain at least 32
UTF-8 bytes. Tokens include issuer, audience, `sub`, `tenant_id`, `role`,
`session_id`, `iat`, `exp`, and `jti`. Default access lifetime is 10 minutes.
Signature, issuer, audience, expiration, and required claims are validated.

Refresh tokens contain 256 random bits and are opaque. PostgreSQL stores only
the lowercase SHA-256 digest, which is sufficient for an unguessable random
token and supports indexed lookup. Default refresh lifetime is seven days. A
successful refresh pessimistically locks the session row, replaces the stored
digest, updates `last_used_at`, and returns a new refresh token; the old token
then has no matching row. Concurrent reuse therefore fails safely. Logout
changes the server-side session to `REVOKED` with reason `LOGOUT`.

Logout does not denylist an already issued access JWT. It remains usable until
its short expiration unless the tenant or user is no longer active. This is an
explicit Task 1 limitation, not instant access-token revocation.

## API contract

All authentication failures use safe JSON errors with `code`, `message`, and
`requestId`; no stack trace or account-existence detail is returned.

### `POST /api/v1/auth/login`

Request:

```json
{"tenant":"acme","email":"alice@example.test","password":"synthetic-value"}
```

Success `200` returns `tokenType`, `accessToken`, `accessTokenExpiresAt`,
`refreshToken`, and `refreshTokenExpiresAt`. Invalid input returns `400`.
Unknown tenant/user, wrong password, suspended tenant, and disabled or locked
accounts all return `401 INVALID_CREDENTIALS` / `Invalid credentials`.

### `POST /api/v1/auth/refresh`

Request: `{"refreshToken":"opaque-value"}`. Success `200` returns the same
token response shape with a rotated refresh token. Unknown, expired, revoked,
or already-rotated tokens return `401 INVALID_REFRESH_TOKEN`.

### `POST /api/v1/auth/logout`

Request: `{"refreshToken":"opaque-value"}`. Success returns `204` and revokes
the server session. Unknown, expired, revoked, or rotated tokens return `401`.

### `GET /api/v1/auth/me`

Requires a valid Bearer access token. Success `200` returns only `userId`,
`tenantId`, normalized `email`, and `role`. Missing, malformed, expired, or
invalidly signed tokens return `401`.

## Authentication Application Events

All events use schema `nexus.authentication.application-event`, version 1, the
common SENTINEL-X envelope, and topic `sentinel.app.security`.

- `AUTHENTICATION_ATTEMPT`: every processed login; contains a SHA-256 privacy
  derivative of normalized email and a resolved tenant ID when available.
- `AUTHENTICATION_SUCCESS`: successful password/account/tenant validation;
  contains tenant, user, session, and role.
- `AUTHENTICATION_FAILURE`: failed login; contains a safe internal reason
  category without changing the generic public response.
- `SESSION_CREATED`: persisted refresh session creation.
- `TOKEN_ISSUED`: initial access/refresh issuance metadata and expirations,
  never token values.
- `TOKEN_REFRESHED`: successful digest replacement on the same session row.
- `TOKEN_REVOKED`: logout revocation with reason `LOGOUT`.

`X-Request-ID` is validated and preserved; a UUID is generated if it is absent
or unsafe. The value is carried in events. `trace_id` remains explicit `null`
until end-to-end tracing exists rather than fabricating a second correlation
identifier.

Authentication events are emitted through `SecurityEventPublisher`. Successful
state-change events are submitted after the database transaction commits.
Kafka serialization/send failures are safely logged with event ID and type and
do not turn a committed login into an API failure. Task 1 does not provide a
transactional outbox, so a broker outage can lose telemetry; a later reliability
task must add durable delivery without changing authentication correctness.

## Local synthetic fixture

Docker Compose can seed `acme` / `demo@acme.example` only when
`NEXUS_DEV_SEED_ENABLED=true`. The password comes from `NEXUS_DEV_PASSWORD` and
is hashed before persistence. This fixture is for the local authorized lab only
and is disabled by default outside the Compose environment.
