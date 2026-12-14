# Task 7 Security Console read model

The Security Console uses Campaign as its primary unit and reads through Nginx to
Sentinel Core. React never connects to Kafka and no BFF was added.

## Authorization and querying

Sentinel Core validates the same HMAC JWT contract issued by NEXUS-HR. The
authenticated `tenant_id` claim is converted to the repository scope for every
overview, campaign, and detection query. A client-supplied tenant query parameter
does not exist. Missing and foreign-tenant campaign IDs both return the same 404
contract.

The browser keeps the access token and rotating refresh credential in
`sessionStorage`; neither is written to `localStorage` or the production bundle.
Reload therefore survives within the same browser tab, while closing the tab ends
the browser-held session. One protected-request 401 triggers at most one shared
refresh attempt and one retry. A rejected refresh clears both credentials and all
protected TanStack Query state. Logout first removes protected client state, then
uses the NEXUS-HR logout endpoint to revoke the captured refresh session. Query
state is also cleared before a new identity is activated, preventing a previous
tenant's cached narrative from appearing in a shared tab.

The Task 1 API returns both credentials in JSON and currently provides no
HttpOnly-cookie contract, so the refresh credential remains browser-readable.
`sessionStorage` limits persistence compared with `localStorage`, but does not
remove the XSS trust implication. Moving refresh sessions to a Secure, HttpOnly,
SameSite cookie (or a BFF) is a future authentication-architecture change, not a
Task 7.1 rewrite.

## JWT trust boundary

The current local architecture deliberately uses symmetric HMAC (HS256) JWT
signing. NEXUS-HR and Sentinel Core therefore share the HMAC secret used for both
signing and verification. A resource server holding that secret has cryptographic
signing capability, which creates a wider trust boundary and blast radius than
public-key verification. The issuer, audience, signature, expiry, and `tenant_id`
checks remain mandatory.

A production-oriented hardening path is asymmetric signing: NEXUS-HR alone holds
the private signing key, while Sentinel Core and other resource servers receive
only a public verification key. Task 7 accepts the symmetric local trade-off and
does not expose the secret to the browser.

Campaign pages use open-before-closed, risk descending, last detection event-time
descending, and campaign UUID ascending ordering. Detection pages use detection
`occurred_at` descending and detection UUID ascending ordering. Both are bounded to
100 rows. Purpose-built SQL queries and lateral current-response projections avoid
loading unbounded collections and avoid one query per campaign list row.

## Historical truth

The V6 read-model migration preserves matched rule codes, reason codes, and exact
detection evidence for new detections. V7 adds an explicit availability marker:
rows with preserved V6 details are backfilled as available, legacy rows retain
`false`, and every new write sets `true`. The API returns
`explanationAvailable`; the UI describes legacy detail as unavailable rather than
rendering a fake empty explanation. Existing Detection Event v1/v2 contracts are
unchanged.

Timeline entries come only from persisted campaign detection times, decisions,
commands, and results. The console does not invent risk transition history. Risk
score, severity, and factors are read directly from Sentinel Core. Factor labels
are shown without guessed numeric contributions because contributions are not
persisted independently.

Decision, execution result, and enforcement state are separate DTO fields.
Historical `APPLIED` remains `APPLIED`; current enforcement is derived only when an
applied result has an expiry later than the injected backend clock. Expiry changes
the current state to `NO_LONGER_ACTIVE`, never to `EXPIRED_COMMAND`.

## Engineering lessons

1. A read model may present current state and persisted facts; it must not invent
   historical transitions from an aggregate.
2. A decision, execution result, and current enforcement state are different facts.
3. Historical truth is stable: an applied result does not change meaning after TTL.
4. Empty is not error; backend failure must never render as no threats.
5. Authorization scope belongs to the server and its authenticated tenant context.
6. Runtime service discovery is correctness: a Docker service identity must not be
   treated as a permanent container IP. Nginx re-resolves service names through
   Docker DNS after normal recreation.
7. Server authorization does not prevent a shared browser from showing stale
   protected cache; client authentication and cache lifecycles are a second layer.
8. With symmetric JWTs, the verification secret also grants signing capability.
9. Missing historical data is not the same as data known to be empty.
