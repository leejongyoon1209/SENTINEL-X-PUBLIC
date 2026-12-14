# SENTINEL-X Research v2 — Frozen telemetry and Dataset v2 contract

Status: **FROZEN at V2-2C**. This freezes telemetry meaning, correlation semantics,
privacy boundaries, prohibited leakage, provenance vocabulary and raw-data
principles. It does not choose an implementation technology or create schemas,
collectors, DB settings, directories or data.

Canonical primary sources are exactly:

```text
AUTH
HTTP_REQUEST
HTTP_RESPONSE
APPLICATION
DATABASE
SYSTEM_RESOURCE
```

`CLIENT_CSP` is optional/secondary and reserved for the F4 semantic track. Source
absence has an explicit state; it is never silently converted to zero or benign.

## Frozen source contracts

All source events include a source-specific `event_id`, schema name/version,
`event_time`, actual collector `ingest_time`, `telemetry_source`, capture point,
provenance reference and availability/sampling state. `event_time` is the UTC
time at which the source observed the action. `ingest_time` is UTC receipt time at
the research collector; it must not be copied from an application producer field
that was set at event creation. Source clock/precision/skew and collection delay
are retained for audit. Additional identifiers are conditional as stated below.

| Source | Frozen research role | Minimum required fields beyond common fields | Correlation | Privacy | Missing allowed? |
|---|---|---|---|---|---|
| `AUTH` | Identity outcome, account/source dispersion, role/session context for F1/F6 | `auth_result` where terminal, `failure_category`, `account_key`, `account_key_version`, `source_id`, `request_id`; `tenant_id`, `actor_id`, `session_id`, role only when resolved | Event ID; request ID; tenant; session/actor if trusted | Keyed/versioned account and source pseudonyms; never credential/token/raw login identifier | Yes only for fields unknowable at attempt/failure; source event itself is required for eligible F1/F6 auth opportunities. Reason explicit. |
| `HTTP_REQUEST` | Request opportunity, route sequence, rate/shape and cross-layer anchor | trusted-origin `request_id`, method, normalized `route_template`, `source_id`, request bytes, parameter count and bounded length summary | Request ID; optional trace; tenant/actor/session only after trusted resolution | No raw URL query, body, cookies, Authorization or unrestricted headers; templates strip path values | Source may be unavailable only outside HTTP conditions. It is mandatory for all five frozen conditions. Failed capture is explicit. |
| `HTTP_RESPONSE` | Outcome, error class, latency/size and edge-versus-app visibility | `request_id`, status, latency, response bytes, `capture_point` | Request ID; optional trace | Code/size/duration only; no body | A timed-out/aborted response may be absent with explicit reason; absence is not status 0. Required opportunity coverage is audited. |
| `APPLICATION` | Action, authorization, business/resource semantics and sanitized errors | action, resource category, authorization result, operation outcome; bounded `record_count` for F6; coarse error category when applicable | Request ID when request-bound; optional trace; tenant/actor/session from trusted security context | Controlled enums/pseudonyms; no entity content, approval label or unrestricted exception text | Allowed when no app action was reached (for example edge block), with state. Required for F2/F3/F6 eligible downstream opportunities. |
| `DATABASE` | First-class DB operation/outcome evidence for F3/F6 and source ablation | DB event ID, operation, normalized/versioned query fingerprint, pseudonymous resource category, success/failure, coarse error, latency; row/transaction metrics only where reproducible | Request/trace only through verified context; DB event ID always | No credentials, binds, literals, row contents, personal values, connection secrets or keys | Allowed when no DB operation was expected/reached; required for eligible F3/F6 DB opportunities after their implementation blockers close. |
| `SYSTEM_RESOURCE` | F5 service-impact and capacity context | service/instance scope, sample time/window, active requests/connections, normalized CPU/load, worker/queue saturation; memory/pool metrics where reliable | Service instance plus time window; request aggregation only, not invented per-request values | Aggregate capacity metrics; instance ID excluded from model unless justified and leakage-audited | Required for eligible F5 windows. Other families may mark `NOT_APPLICABLE`. Sampling gaps explicit. |
| `CLIENT_CSP` | Optional F4 client-observation evidence | violation category, blocked resource type, coarse context if later approved | Client observation ID; request/trace only if privacy-safe | No full blocked URI, script, DOM/document text or payload | Entire source may be `NOT_INSTRUMENTED` in primary benchmark. Required only if future F4 claims client execution. |

Current Auth Event v2/Feature/Detection/Campaign contracts are reusable anchors,
but they do not imply generic HTTP, DB, application-business, CSP or system metrics
already exist. Implementation must preserve existing Research v1 rather than
editing frozen event/data artifacts.

## Frozen HTTP request/response privacy contract

- Create or validate request correlation at a trusted edge and record ID origin;
  a syntactically valid client-supplied ID is not a trusted actor identity.
- Normalize the route after routing; strip path parameters and query values.
- Record actual measured request/response byte counts when possible; do not trust
  a client `Content-Length` as the sole measurement.
- Parameter information is restricted to count and bounded aggregate structural
  statistics with versioned normalization and rare-pattern leakage review.
- **Never retain raw URL query strings, request bodies or unrestricted headers.**
  Never retain cookies, Authorization, passwords, tokens or secrets.
- A future semantic side channel must transform approved input before persistence,
  have a strict allowlist, separate schema/retention/privacy review and cannot be
  introduced silently into the behavioral benchmark.

## Frozen identifier and correlation semantics

```text
HTTP_REQUEST
    └─ request_id / optional trace_id
          ↓
APPLICATION
          ↓ verified context only
DATABASE
          ↓
HTTP_RESPONSE (same request_id; may occur without app/DB if edge-generated)

AUTH/session/actor context may attach only when actually resolved.
```

| Identifier | Frozen meaning | Allowed scope/nullability | Forbidden interpretation/use |
|---|---|---|---|
| `event_id` | Unique identity of one source observation; source-scoped replay/dedup key | Mandatory on every event; never null | Not a request, actor, episode or truth label |
| `request_id` | One HTTP request correlation key with trusted-origin metadata | Required for HTTP request; required for response when one exists; conditional for AUTH/APPLICATION/DATABASE. Null for non-request work or unverified DB context | Not authenticated identity; no cross-tenant join on client assertion alone |
| `trace_id` | Multi-operation/async distributed trace key created by approved tracing infrastructure | Nullable on all sources until such infrastructure exists; may span requests only under verified propagation | Never synthesize from request ID; absence is not a class value |
| `session_id` | Authenticated session record identifier, not bearer token | Nullable; attach only after session resolution and tenant scope | Never store raw session/access/refresh token; not ground truth |
| `actor_id` | Tenant-scoped pseudonymous/controlled identity of resolved human/service/system actor | Nullable for anonymous/unknown requests and DB/system events; `actor_type` required when present | Do not equate attempted account HMAC with verified actor or expose raw identity |
| `source_id` | Keyed/versioned pseudonym for observed network/client source at a defined trust boundary | Conditional for AUTH/HTTP; nullable when not safely derivable; NAT/rotation ambiguity retained | Not actor identity; no attack-only ranges or deterministic class encoding |
| `episode_id` | Research-only grouping/join key in restricted truth metadata | Required only in episode/label sidecar; absent from raw production-style telemetry and model view | **Never model input**, logging feature, correlation substitute or production event field |

`tenant_id` is present only when trusted resolution succeeds and remains part of
join scope; it is null rather than fabricated. A DB event with no verified
request/trace remains DB-only. A response can exist without APPLICATION/DATABASE
when an edge rejects it. AUTH can precede session creation. SYSTEM_RESOURCE is
joined by service/time opportunity, never assigned fabricated request IDs.

Canonical correlation must report collisions, duplicate/conflicting IDs,
unmatched events, join coverage, late/out-of-order events and control-induced
censoring by condition/source/split. Timestamp proximity alone cannot establish a
request→DB join. Missingness states are frozen as at least:
`NOT_INSTRUMENTED`, `NOT_APPLICABLE`, `FAILED_COLLECTION`,
`CENSORED_BY_CONTROL`, `LATE_OR_DROPPED`, `UNKNOWN`.

## Frozen DATABASE semantic and privacy boundary

DATABASE is a first-class Dataset v2 source. The semantic contract is frozen;
the implementation technology is not. In particular, V2-2C does not require or
assume pgAudit.

Allowed after schema/privacy review:

- operation type;
- normalized/versioned query template or fingerprint;
- pseudonymous resource/table identity;
- success/failure and coarse error category;
- execution latency;
- rows returned/affected only when reproducibly obtainable with documented scope;
- transaction outcome only when justified and correctly separated from statement
  execution;
- verified request/trace correlation.

Forbidden:

- raw credentials, connection secrets or authentication material;
- bind parameter values or SQL literals;
- confidential row contents or personal/customer values;
- signing, encryption, account-correlation or API keys;
- unrestricted SQL/error text that can contain any forbidden value.

Query normalization occurs before persistence. The normalizer and fingerprint
version are recorded. A query/resource fingerprint cannot be unique to the attack
condition; matched complex legitimate operations, unique-frequency checks and a
single-fingerprint classifier/ablation are required. If rows returned or commit
outcome cannot be measured consistently, record `UNAVAILABLE` and use a separately
defined application `record_count` where valid—never estimate or fabricate.

Candidate implementation choices remain open: privacy-reviewed JDBC/JPA boundary
instrumentation is preferred for request context/timing/outcome; application-level
access events provide business meaning; PostgreSQL logging or pgAudit-like tools
require separate coverage, privilege, volume, request-join and privacy evaluation.
No technology choice is frozen here.

## Frozen leakage prohibitions

Never expose directly as a model feature:

```text
episode_id
scenario_id
attack family or condition ID
ground-truth label or assigned intent/approval
generator seed
TRAIN/VALIDATION/TEST marker
attack-only tenant ID
attack-only source range
execution mode
```

Also prohibit proxy leakage through attack-only routes/resources/status codes,
fixed schedules, deterministic actor/source IDs, unique DB fingerprints,
test-only resource names, collector/generator version, or sensor-presence pattern.
Roles, times, source/actor IDs, missingness and approved-operation context require
explicit feature justification and ablation; they are not automatically safe.

Before Dataset v2 freeze, require:

1. route/status/resource/fingerprint/role/time/source/missingness single-feature
   baselines and frequency/association audits;
2. generator/template/version classifier checks and near-duplicate fingerprinting;
3. tenant/actor/episode/generator group isolation plus event-time split audit;
4. identical eligibility/censoring logic for attack and matched benign groups;
5. feature allowlist proving truth/sidecar fields and derivable metadata cannot
   enter preprocessing or model-ready files;
6. sealed TEST excluded from feature, horizon, model, adaptation and threshold
   choices.

## Frozen Dataset v2 raw principles

- Dataset name candidate: `security-telemetry-v2`.
- Proposed organization (not created here): source-separated immutable `raw/`,
  versioned `canonical/`, `episodes/`, restricted `labels/`, `audit/`, and
  `manifests/`.
- Raw source files become immutable after collection/generation. Corrections create
  a new version with parent lineage; frozen data is never hand-edited.
- Every source and derived table is schema-versioned. Every byte-level file has
  SHA-256, relative path and byte count. The manifest has a separately reported
  SHA-256 and no self-reference.
- Dataset logical fingerprint is separate from file hashes and is computed from a
  versioned declaration of canonical protocol/config/lineage inputs.
- Canonical timestamps are UTC with explicit timezone/precision. Preserve source
  event time, collector ingest time, skew estimate, source arrival order and late/
  out-of-order state. Stable serialization order does not assert causality.
- Duplicate semantics are explicit: retry/replay, same-ID/same-content duplicate,
  same-ID/conflicting-content hard error, cross-source observations of one request,
  and episode near-duplicates are distinct cases. Group duplicates before split.
- Missing telemetry uses explicit state/reason and denominator, never silent
  zero-fill. Source absence cannot identify attack family.
- Ground truth is a restricted sidecar. Label epistemic state distinguishes
  assigned condition, attempt, verified effect, control and unknown. It never
  enters production-style raw telemetry or inference features.
- Execution mode is sidecar provenance (`REAL_TEST_EXECUTION`,
  `ISOLATED_LAB_EXECUTION`, future `CONTROLLED_SIMULATION` or `REPLAY`) and never a
  feature. Simulation/replay cannot be described as observed exploit execution.

## Frozen provenance vocabulary

| Category | Frozen meaning |
|---|---|
| `SYSTEM_CONTRACT` | Verified current code/schema/runtime contract with versioned evidence |
| `RESEARCH_DESIGN` | Pre-specified methodological choice; not measured prevalence |
| `SIMULATION_PRIOR` | Chosen synthetic parameter/distribution; never empirical attack prevalence |
| `EMPIRICALLY_CALIBRATED` | Value calibrated from a named permitted split/source with method, uncertainty and leakage control |
| `EXTERNAL_EVIDENCE` | Outside published/curated evidence with citation, modality and transfer limitations |
| `OBSERVED_SYSTEM_TELEMETRY` | Actual permitted system observation with source, capture point, version, time, coverage and redaction provenance |

Generated benign behavior remains simulation; synthetic attack truth remains
sidecar assignment; manual parameters remain research design or simulation prior;
public datasets retain their original domain and label limitations. None is
described as observed system attack prevalence.

## Frozen matched-benign principle

Each primary condition uses the matched benign family frozen in
`attack-benchmark-v2-frozen.md`. Match tenant scale, role, resource/route
opportunity, duration, time, source topology and traffic/access volume where
relevant, but do not require exact equality when it destroys realism. Matching
variables, tolerances and residual imbalance are predeclared and audited before
TEST; truth/approval fields remain sidecar-only.

## Items deliberately not frozen here

Exact feature vector, temporal window/horizon, aggregation strategy, storage file
format, collector implementation, DB audit technology, sampling rate, acceptable
pilot coverage thresholds, final splits/values, models/revisions, adaptation method,
training hyperparameters, metric thresholds, operating threshold and production
role are future versioned decisions. Their future choice may not change the frozen
source meaning, privacy boundary, attack truth or leakage prohibitions.
