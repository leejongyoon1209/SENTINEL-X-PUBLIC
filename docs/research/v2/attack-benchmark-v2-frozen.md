# SENTINEL-X Research v2 — Frozen attack benchmark contract

Status: **FROZEN at V2-2C**. This document freezes five primary benchmark
conditions and one secondary semantic candidate. It contains no executable
payload, exploit recipe, generated data or permission to run a condition.
All execution is local/authorized and begins only after every dependent blocker
is closed. Normal NEXUS-HR safeguards must not be weakened.

## Frozen primary condition summary

| Canonical ID | Family | Behavioral objective | Required telemetry | Frozen execution mode |
|---|---|---|---|---|
| `V2-F1-CRED` | F1 Credential / Authentication Abuse | Distinguish bounded multi-account credential abuse, including predeclared pacing/source strata, from ordinary login friction | AUTH, HTTP_REQUEST, HTTP_RESPONSE; APPLICATION only for policy/outcome context | `REAL_TEST_EXECUTION` |
| `V2-F2-ENUM` | F2 Reconnaissance / Enumeration | Distinguish intentional endpoint/API discovery from approved crawler and QA route discovery | HTTP_REQUEST, HTTP_RESPONSE, APPLICATION | `REAL_TEST_EXECUTION` |
| `V2-F3-SQLI` | F3 SQL Injection | Detect request-to-application-to-DB behavioral deviation and verified controlled DB consequence without retaining literal content | HTTP_REQUEST, HTTP_RESPONSE, APPLICATION, DATABASE | `ISOLATED_LAB_EXECUTION` |
| `V2-F5-RESOURCE` | F5 Resource / Availability Abuse | Distinguish abusive resource pressure from legitimate load using measured service impact, not request count alone | HTTP_REQUEST, HTTP_RESPONSE, APPLICATION where available, SYSTEM_RESOURCE | `ISOLATED_LAB_EXECUTION` |
| `V2-F6-VALID-BULK` | F6 Trusted Identity / Data Abuse | Distinguish malicious use of a valid human account for bulk data access from approved bulk business work | AUTH, HTTP_REQUEST, HTTP_RESPONSE, APPLICATION, DATABASE | `ISOLATED_LAB_EXECUTION` |

The family set and canonical IDs are frozen. Behavioral variants are analysis
strata within their condition, not additional primary families. A blocked
condition remains unavailable until closed; it is not simulated and reported as
real execution merely to preserve a five-column leaderboard.

## Frozen condition records

### `V2-F1-CRED` — Credential / Authentication Abuse

- **Behavioral objective:** identify coordinated credential checking across
  accounts/sources/time while preserving legitimate password mistakes, shared NAT
  and login surges as difficult controls. Credential stuffing is the condition;
  password-spraying, concentrated/distributed and low-rate patterns are permitted
  predeclared strata, not separate primary conditions.
- **Preconditions:** approved local test tenant and synthetic/test identities;
  bounded attempt/time budget; functioning Auth Event v2 and HTTP observations;
  no real stolen credentials or external target.
- **Expected footprint:** auth attempt/terminal result, account HMAC version/key,
  resolved source ID, tenant when known, request/response status/timing and policy
  intervention/censoring.
- **Minimum observation:** one complete predeclared authentication opportunity
  window plus matched preceding context and terminal outcomes. Exact duration and
  horizon remain for pilot/V2-3; do not inherit v1's five-minute window silently.
- **Actors/resources:** authorized lab clients, synthetic/test user accounts and
  the local authentication route.
- **Ground-truth source:** restricted controller sidecar recording assigned abusive
  intent, approved identities, interval and execution mode. High failure rate,
  account compromise or detector output is not the label.
- **Success/termination:** success means the intended bounded credential-check
  sequence was observed—not that an account was compromised. Terminate at attempt/
  time budget, rate/lockout control, unexpected degradation or scope escape;
  censor post-response telemetry from the pre-response decision window.
- **Matched benign:** password mistakes, shared NAT and legitimate login surge,
  matched where relevant on tenant scale, route, account opportunity, time,
  source topology, volume and duration without destroying realism.
- **Known limitation:** source pseudonyms do not resolve NAT or prove actor identity;
  policy controls may censor later attempts; Research v1 methods provide design
  precedent but no v2 prevalence or frozen horizon.

### `V2-F2-ENUM` — Reconnaissance / Enumeration

- **Behavioral objective:** identify exploratory route/API sequences rather than
  treating any 404, route diversity or unusual user agent as reconnaissance.
- **Preconditions:** approved local route catalog shared by attack and benign
  automation; privacy-safe generic HTTP request/response telemetry; no arbitrary
  scanning, hidden infrastructure or external endpoint.
- **Expected footprint:** request time, source, method, normalized route template,
  parameter-structure summary, status/capture point, response bytes/latency and
  coarse application authorization/outcome.
- **Minimum observation:** a baseline and one complete predeclared route-discovery
  sequence. Exact route count/duration remains a pilot parameter.
- **Actors/resources:** lab exploration client, approved crawler and QA clients;
  identical allowed route catalog and comparable tenant/role opportunity.
- **Ground-truth source:** restricted sidecar with assigned exploration versus
  approved discovery objective. Route/status itself is not truth.
- **Success/termination:** sequence reaches its planned route/time budget and is
  observed by HTTP telemetry. Stop on scope escape, control block or abnormal
  service impact.
- **Matched benign:** approved crawler and QA automation, matched on route
  opportunities, role, tenant, source topology, time, duration and approximate
  method/volume mix.
- **Known limitation:** current NEXUS-HR route breadth is small and generic HTTP
  telemetry is not present at the frozen code baseline; unique routes/status codes
  can trivialize the condition.

### `V2-F3-SQLI` — SQL Injection

- **Behavioral objective:** measure whether privacy-safe multi-layer structure and
  controlled DB consequence improve detection over HTTP/app behavior without
  exposing executable strings or confidential values.
- **Preconditions:** container-isolated research fixture, disposable DB containing
  synthetic records, no normal NEXUS-HR production path change, no weakening of
  parameterized-query safeguards, approved safety review, verified HTTP→app→DB
  correlation and nontrivial matched legitimate query structures.
- **Expected footprint:** normalized parameter structure, application validation/
  error/outcome category, DB operation, normalized/versioned query fingerprint,
  pseudonymous resource, success/error category, latency and reproducible row/
  transaction metrics where available. No literals or bind values.
- **Minimum observation:** complete request→application→DB→response transaction and
  matched context; exact temporal context remains unfrozen.
- **Actors/resources:** lab client, isolated fixture and disposable synthetic DB.
- **Ground-truth source:** independently authorized lab controller sidecar plus
  verified controlled DB consequence. An attempt with no verified consequence is
  labeled attempt/unknown according to the future protocol, never “successful”.
- **Success/termination:** success is the predeclared safe DB effect observed and
  correlated. Terminate immediately on unexpected data access, isolation breach,
  missing correlation, error outside the allowlist or budget expiry.
- **Matched benign:** complex legitimate search/filter and special-character input,
  matched on route/form, role, parameter structure/length, DB resource, transaction
  opportunity and duration.
- **Known limitation:** query template/error/resource patterns can be direct labels;
  rows-returned and transaction outcome may not be uniformly observable. This
  condition cannot execute until all F3 implementation and pilot blockers close.

### `V2-F5-RESOURCE` — Resource / Availability Abuse

- **Behavioral objective:** distinguish abusive resource pressure from flash crowds
  and scheduled workloads using capacity-adjusted impact, not a fixed request-rate
  threshold.
- **Preconditions:** isolated benchmark service/environment, synthetic workload,
  explicit CPU/memory/concurrency/time ceilings, abort monitor, recovery plan and
  no shared production dependency.
- **Expected footprint:** request arrival/inter-arrival and concurrency, route,
  response latency/status/error, active requests/connections, normalized CPU/load,
  worker/queue saturation and memory/pool pressure where reproducible.
- **Minimum observation:** matched baseline, onset, bounded steady interval and safe
  recovery observation. Exact duration/rate is a pilot parameter.
- **Actors/resources:** authorized lab load clients and capacity-controlled service.
- **Ground-truth source:** controller sidecar records abusive assigned intent and
  resource plan; telemetry verifies a predeclared safe impact band. Rate alone is
  never truth.
- **Success/termination:** success requires both assigned abusive condition and
  measured bounded impact. Abort before/at safety ceiling, external effect,
  instability or missing monitoring; do not pursue outage.
- **Matched benign:** legitimate flash crowd and scheduled batch workload matched
  on service, route opportunity, tenant scale, source topology, time, duration and
  approximate traffic volume; authorization and workload story remain independent
  annotations, not model input.
- **Known limitation:** resource impact depends on hardware/capacity and may not
  transfer; sensor cadence can leak execution mode; slow-rate pressure may require
  different infrastructure and must remain a preregistered stratum, not a hidden
  extra condition.

### `V2-F6-VALID-BULK` — Trusted Identity / Data Abuse

- **Behavioral objective:** distinguish a valid human account's malicious bulk
  access from legitimate approved export/reporting/administration without using
  “large query”, role or approval flag as the answer.
- **Preconditions:** isolated HR-like fixture, synthetic identities and synthetic
  business records only, approved access/export operations, independent intent/
  approval sidecar and matched legitimate workflows. No real personal/customer data.
- **Expected footprint:** auth/session context, source shift where observed,
  application action/resource/authorization/outcome, access volume/diversity,
  export pattern, DB operation/resource/fingerprint/latency and reproducible count.
- **Minimum observation:** predeclared actor baseline plus one complete business
  operation/session and matched approved operation. Exact baseline/window remains
  for pilot/V2-3.
- **Actors/resources:** synthetic valid human accounts, synthetic HR-like resources,
  reporting/export/admin workflows. Dormant/former accounts and service/API
  credentials are not part of this primary condition.
- **Ground-truth source:** independent restricted intent and authorization sidecar.
  Actor deviation, time, source, role, row count and model output are not truth.
- **Success/termination:** success means the assigned unauthorized bulk operation
  completes within synthetic-record/time bounds and is observed. End on bound,
  denial or unexpected exposure; denied access is not completed exfiltration.
- **Matched benign:** approved bulk export, analyst/reporting work and administrative
  access, matched where relevant on tenant scale, role, resource opportunity,
  route, time, source topology, access volume and duration.
- **Known limitation:** malicious intent is not derivable from telemetry alone;
  synthetic workflow realism and approval-label leakage are central threats.

## Frozen secondary XSS status

F4 is frozen as `SECONDARY_SEMANTIC_CANDIDATE`; preferred future condition:
**Stored XSS**. It is not part of the primary five-condition benchmark. Reflected
and DOM XSS are not silently merged into this condition.

Future Stored-XSS work would require an approved isolated content write→read
fixture, sanitized normalized request/content representation, legitimate rich-text/
Markdown/code controls, and browser/CSP evidence if browser execution is claimed.
`CLIENT_CSP` is optional for the primary study but becomes required to substantiate
client-observed XSS behavior. Preferred early mode is `REPLAY`; any real client
execution requires a separate isolated-lab protocol amendment. Server logs alone
cannot prove browser execution. No payload or model is frozen here.

## Frozen blocker decisions

`IMPLEMENTATION_BLOCKER` prevents collection/execution until a required capability
exists. `PILOT_VALIDATION_BLOCKER` requires empirical pilot evidence before the
protocol/data freeze. `NON_BLOCKING_LIMITATION` is reported and analyzed but does
not alone prevent execution once dependent blockers close.

| Issue | Classification | Exact evidence required to close |
|---|---|---|
| F2 route balance | `PILOT_VALIDATION_BLOCKER` | Versioned route catalog; attack/control opportunity table; counts by normalized route/method/status; no attack-only route/status; route-only baseline and matched-volume review pass. |
| F3 isolated lab | `IMPLEMENTATION_BLOCKER` | Approved architecture showing container/network/storage isolation, synthetic DB only, unchanged normal NEXUS-HR safeguards, resource/egress restrictions, abort/cleanup test and authorized safety review. |
| F3 DB correlation | `IMPLEMENTATION_BLOCKER` | Schema-validated HTTP/app/DB sample set with trusted request/trace propagation; join coverage/duplicates/unmatched by source; pool/transaction/async tests; no timestamp-only fabricated joins. |
| F3 query-template leakage | `PILOT_VALIDATION_BLOCKER` | Versioned normalizer; literal/bind removal tests; matched benign templates; unique-template frequency audit; template-only classifier/ablation fails to trivially solve the condition under predefined criterion. |
| F5 resource ceiling | `IMPLEMENTATION_BLOCKER` | Approved CPU/memory/concurrency/time limits, independent monitor, automatic abort, no shared production dependencies and a dry-run proving stop/recovery/cleanup before pressure scenarios. |
| F6 synthetic business workflow | `IMPLEMENTATION_BLOCKER` | Reviewed HR-like synthetic schema and fixture; valid role/action/resource/authorization events; bounded export/report/admin actions; proof that no real personal/customer data enters capture. |
| F6 approved-bulk hard negative | `PILOT_VALIDATION_BLOCKER` | At least approved export, reporting/analyst and admin control episodes with comparable role/resource/route/time/source/volume/duration distributions; approval/intent excluded from feature view; single-field audit pass. |
| Telemetry correlation completeness | `PILOT_VALIDATION_BLOCKER` | Per-condition/source coverage, unmatched, collision, duplicate, late and censored rates on pilot data; predefined acceptable ranges in a versioned pilot protocol; deterministic canonical join reproduction. |
| Rows-returned feasibility | `NON_BLOCKING_LIMITATION` | Capability matrix per DB/application path documenting exact versus unavailable counts, overhead and semantics. If unreproducible, mark unavailable and use approved application `record_count`; never estimate/fabricate. |
| Privacy boundary | `IMPLEMENTATION_BLOCKER` | Schema allowlist/denylist tests; automated secret/PII scan plus manual review; evidence of no raw credentials, bind values, row content, query/body/header secrets or keys; retention/access/erasure policy approval. |

Other dependent gates remain binding: source schema validation, label sidecar
separation, duplicate/group/time split audit, post-response censoring and a sealed
TEST before model selection. A blocker is closed only by versioned artifacts and
reproducible checks—not an informal assertion.
