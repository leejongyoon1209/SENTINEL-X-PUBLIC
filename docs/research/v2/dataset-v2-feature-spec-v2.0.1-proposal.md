# DV2-FEATURE-01 — recovered decisions and feature proposal

## DV2-FEATURE-02 — conditional design implementation, 2026-10-27

Owner conditionally approved the exact24-position candidate hash below as a
working implementation candidate, NOT a canonical freeze. Candidate YAML and
metadata bytes remain unchanged. The historical proposal below is retained;
its NOT_APPROVED label means not frozen/canonical, not absence of this later
conditional implementation authorization. No GENERATED output is enabled.

### Current24-position observability audit

R = OBSERVABLE_AND_REDUCIBLE (formula/source semantics determined);
C = OBSERVABLE_WITH_COVERAGE_CONDITION (additional field/quality conditions);
U = UNAVAILABLE_SOURCE_CAPABILITY;
A = UNRESOLVED_ATTRIBUTION_OR_SEMANTICS (integration or catalog binding unresolved).
**Every R and C also needs independently recomputed as-of source/slot/view
coverage. None is immediately admissible from schema existence or local counts.**
Exact field paths, expressions, identity and units are unchanged in the pinned
candidate/table below. All reductions use original deduplicated source identities;
there is no cross-source dedup or alternate scenario-derived population.

| Position | Feature | Status | Source-backed condition / gap |
| --- | --- | --- | --- |
| 0 | AUTH.terminal_count | R | SUCCESS/FAILURE only; ATTEMPT/lifecycle excluded, rejection observations retained |
| 1 | AUTH.bad_credentials_count | R | FAILURE+BAD_CREDENTIALS, not HTTP401 |
| 2 | AUTH.success_ratio | R | SUCCESS/all terminal, empty denominator UNKNOWN |
| 3 | AUTH.distinct_terminal_accounts | C | Original account key+tenant+run-validated epoch; any missing key invalidates, no key emitted |
| 4 | HTTP_REQUEST.request_count | R | Canonical observation count, declared capture-point scope, not an inferred request join |
| 5 | HTTP_REQUEST.consumed_bytes_sum | C | All APP_CONSUMED_BYTES and measurement_complete; partial value invalidates |
| 6 | HTTP_REQUEST.parameter_count_mean | C | All parse OBSERVED, count nonnull, no overflow; absent parsing not zero |
| 7 | HTTP_REQUEST.distinct_routes | A | Calculator implemented; independently approved shared catalog absent; /_unavailable always rejected |
| 8 | HTTP_RESPONSE.response_count | R | Actual response observations, not proof of complete request outcomes |
| 9 | HTTP_RESPONSE.client_error_ratio | C | Nonnull code/class consistency for all denominator events |
| 10 | HTTP_RESPONSE.completed_latency_mean | C | COMPLETED-only estimand, no-completed denominator UNKNOWN; timeout count remains audit/source evidence |
| 11 | HTTP_RESPONSE.written_bytes_sum | C | All APP_WRITTEN_BYTES and complete output measurement |
| 12 | APPLICATION.operation_count | R | Current producer only identity-read; no bulk workflow implied |
| 13 | APPLICATION.denied_ratio | C | All outcomes ALLOWED/DENIED; UNKNOWN/NA does not disappear from denominator |
| 14 | APPLICATION.completed_ratio | R | Known business outcome only, UNKNOWN invalidates |
| 15 | APPLICATION.completed_records_sum | U | Emitter.complete supplies null record_count; fixed NOT_INSTRUMENTED, not fabricated zero |
| 16 | DATABASE.operation_count | R | Actual observed JDBC operations; no timestamp-based DB/request join |
| 17 | DATABASE.failure_ratio | R | FAILURE/TIMEOUT/CANCELLED vs all known outcomes; no SQLi label |
| 18 | DATABASE.latency_mean | R | Observed JDBC-call duration, includes failed calls |
| 19 | DATABASE.affected_rows_sum | C | Only DML with nonnull update/batch driver counts; not returned rows/transaction finality |
| 20 | SYSTEM_RESOURCE.cpu_ratio_mean | A | SERVICE scalar implementation works; actual TENANT integration not permitted; metric+sampler support conditional |
| 21 | SYSTEM_RESOURCE.heap_ratio_mean | A | Mean per-sample used/capacity; positive capacity, one domain, SERVICE-only |
| 22 | SYSTEM_RESOURCE.db_pool_ratio_mean | A | Mean per-sample active/capacity; Hikari availability/scope and SERVICE-only |
| 23 | SYSTEM_RESOURCE.active_requests_mean | U | Current provider NOT_INSTRUMENTED; fixed mask until actual reviewed instrumentation |

R10/C8/A4/U2 describes semantic readiness, NOT22 approved observations. Source
references remain the exact original files listed below. DATABASE.rows_returned
is null and transaction_outcome NOT_OBSERVED; neither is a candidate channel,
nor is affected_rows_sum a substitute. Nullable producer examples are not proof
of measured values. Resource CPU/Hikari support can independently be unavailable.

### Implemented path and coverage boundary

New feature_reducers.py explicitly dispatches22 determined formulas; positions15
and23 remain capability guards. candidate_plan checks the owner-pinned raw YAML
hash, loads the existing DRAFT metadata and preserves all24 positions. It does
not eval expression strings or flip status. The existing assembler calls its
optional scoped slot reducer after the existing causal selection and dedup intake.
FeatureValue carries scalar/null, availability and safe reason; no new dataset
tensor schema. Account cardinality uses an ephemeral internal projection only;
raw keys cannot enter returned values, audit or Parquet tensors.

reduction.py defines the minimal local adapter interface: ReductionSlot and a
ReconciledCoverage result supplied by trusted independent recomputation code.
Bindings include original run/schema/epoch input scope, source, view/tenant,
slot, cutoff, applicability and event identities. Mismatched sets/cutoffs reject.
No runtime authority/coverage adapter is shipped: default is UNKNOWN, no number.
The evidence SHA reference is NOT authentication, and the result class is NOT a
new generic proof format. An arbitrary self-attested result is not acceptable
coverage; the deploying application must establish original evidence and custody.
Tests inject explicitly synthetic witnesses, not a live approval or completeness
claim. Existing global producer totals cannot instantiate this trusted adapter.

Coverage-backed empty applies only to count/sum features; ratios/means retain
UNKNOWN for empty denominators. Field null/invalid data invalidate cells rather
than shrink denominator. Resource metric failure/NA masks retain the actual
availability reason; conflicting causes remain UNKNOWN. Original10s observations
are averaged arithmetically, with independently reconciled sampler support; never
infer support from exactly6records. Overlapping samples, mixed instances/capacity,
wrong service identity or zero capacity invalidate. No resampling or imputation.
Excluded future/late events remain restricted audit, but cannot decide candidate
context values or masks; coverage must be recomputed as-of D, not from future
arrival knowledge. The historical synthetic-counter path is retained separately.

Frozen Dataset sections3/3.1 prohibit merging null-tenant and known-tenant
opportunities or pooling view populations. They do not supply a trusted binding
between the current shared service observations and any tenant. The current TENANT
assembler therefore keeps positions20–23 NOT_APPLICABLE and does not broadcast
shared resources. Resource SERVICE calculations are tested via scoped slots;
an actual SERVICE opportunity assembly/intake path remains unimplemented. Existing
schemas permit separate SERVICE opportunities, not an implicit tenant association.
Intake now verifies all original inventory/registry bytes first, then preserves
null-tenant SYSTEM_RESOURCE in SealedIntake.service_events, separate from the
tenant-selected .events. Other tenant/null business evidence still fails its
tenant guard. The original event tenant/UUID/hash is not rewritten; audit records
the separate service identities. F1 Capture Tenant Guard is unchanged.
Null-tenant data remain TEST-only under the split contract; no TRAIN exception.
Any proposed tenant resource association needs an explicit versioned owner
decision if it changes these units, not merely an operational permission.

Current API: `candidate_plan(coverage=trusted_reconciler, route_catalog=approved_catalog)`
then the existing `assemble_draft`/`write_draft`. Missing arguments keep relevant
features unavailable. There is no production CLI activation or automatic live read.
With current emitted telemetry, payload-supported business features can calculate
only where scope, fields and as-of coverage pass; account keys are conditional,
route cardinality lacks the catalog, and SERVICE resource observations must stay
separate. There is no accepted complete24-channel real F1 tensor here.

### Decisions and next implementation, not another review phase

Recommend retaining24 positions and honest masks while implementing real business
record-volume and active-request instrumentation under separate source-change
scope. Permanent masking is a usable preliminary diagnostic, not a remedy for
missing mandatory F6/F5 observations. Excluding/replacing channels needs a NEW
version/hash and explicit owner research approval; never edit this candidate.
Keep the approved SERVICE-only default. A distinct SERVICE benchmark is supported
by existing view semantics; shared-resource-to-tenant attribution is NOT approved.

Next concrete task: DV2-COVERAGE-01, implement the actual as-of slot reconciler
over existing producer P1 and collector/broker P2 original journals, tied to run,
tenant/view, source identity, eligible event set and cutoff. Persist original
evidence references and failure/missingness reasons, reject missing independent
interval anchors; do not build another assembler. For resource sampling, existing
global counters cannot prove per-slot continuity: add original timestamped
attempt/failure/health observations in the sampler path and test pauses/loss as
UNKNOWN, never fabricate expected samples. No live activation is part of that
offline implementation. Separate SERVICE assembly should reuse OpportunityIdentity
and split rules, not change analysis units or enable null-tenant training.

Remaining final qualification: full-spec schema/admission and actual processor
pins/parity, independently supported applicability/coverage, correct SERVICE
population, unavailable capability remediation where required, formal acquisition
and owner approval of FINAL bytes. Existing DRAFT/INELIGIBLE and GENERATED
rejection remain; conditional implementation approval is not feature freeze,
Dataset acceptance, model-training readiness or runtime qualification.

## Historical DV2-FEATURE-01 proposal (superseded only by explicit decisions above)

2026-10-27. **DRAFT / NOT APPROVED**. No production reducer or final GENERATED
artifact is introduced. The [candidate](../../../tools/research-v2/dataset-v2/config/feature-spec-v2.0.1.yaml)
is JSON syntax within YAML1.2, so exact bytes can be read without adding a YAML
dependency. Its [metadata](../../../tools/research-v2/dataset-v2/config/feature-spec-v2.0.1.metadata.json)
uses the existing FeaturePlan metadata schema and pins original candidate bytes.
Inherited common/profile rules are normative within this proposal; they expand
into every feature below, not optional comments. Tensor and mask positions match.
Candidate exact-byte SHA256:
`bfdef7e0ef2ea2480d3ec1432152b6e920b2d65a7f4fa024cb59433148c05d8a`.

## 1. What was recovered, and what was not approved

Repository source was read, not services queried. Original F1 baseline remains
c6d59418e5e0a54eb52d5c6b5609c8a129cf29ec, research/v2; index empty and worktree
dirty. Historical Task7 feature approval was not recovered. Implemented legacy
features are evidence of feasibility, not Dataset v2 research-owner approval.

| Definition and exact source | Classification | Consequence |
| --- | --- | --- |
| [Dataset contract sections4–7](dataset-v2-contract-frozen.md): six namespaces,60s grid,3600s context,target60s,context ingest<=D,target<=D+180,identity,split/missingness | FROZEN / APPROVED | Unchanged; exact formulas intentionally delegated to section5.1 |
| [Telemetry contract](telemetry-contract-v2-frozen.md), [attack benchmark](attack-benchmark-v2-frozen.md) | FROZEN / APPROVED | Source meanings and required families, not a frozen vector or threshold |
| [Legacy aggregation](../../security/authentication-feature-aggregation.md), [processor.process](../../../apps/feature-service/src/feature_service/processor.py#L47), [OfflineAuthenticationStateStore.aggregate](../../../apps/feature-service/src/feature_service/state.py#L54) | IMPLEMENTED BUT NOT FORMALLY APPROVED for Dataset v2 | Terminal AUTH counts, BAD_CREDENTIALS counts, account/source dispersion, failure ratios and transitions; rolling (T-300s,T], not 60s half-open slots |
| [Legacy snapshot schema](../../../packages/event-schemas/schemas/authentication-behavior-feature-snapshot.schema.json), [v1 model channels](../../../tools/behavioral-dataset/src/sentinel_dataset/ml/features.py#L3) | IMPLEMENTED BUT NOT FORMALLY APPROVED for Dataset v2 | Seven source/six tenant v1 channels; raw source IP cannot enter v2 tensors; no v1 temporal reuse |
| [Detector.evaluate](../../../apps/detection-service/src/detection_service/detector.py#L46), detector/config.py | IMPLEMENTED BUT NOT FORMALLY APPROVED for Dataset v2 | Rule thresholds/decisions are downstream labels/leakage hazards, not candidate inputs or v2 thresholds |
| [Source schemas](../../../packages/event-schemas/schemas/telemetry-source-common-v2.0.0.schema.json), source-specific payload schemas | IMPLEMENTED BUT NOT FORMALLY APPROVED as aggregations | Canonical field/enumeration support does not prove emitted nonnull values or collection coverage |
| [DV2 assembly](../../../tools/research-v2/dataset-v2/src/sentinel_dataset_v2/assembly.py#L133), sealed.py | IMPLEMENTED BUT NOT FORMALLY APPROVED as final dataset | DRAFT/INELIGIBLE, payload-only reducers, no authoritative empty-bucket coverage adapter or SERVICE view |
| Twenty-four features in this document | PROPOSED | New 60s formulas, denominators, gauge estimands, view policy and numeric/missing rules require owner decision |
| Per-slot source/sampler completeness, shared-service attribution, bulk row counts and finality | UNRESOLVED | Not made true by approving this proposal or by a self-rehashed manifest |

Legacy processor also skips REQUEST_REJECTED before aggregation and substitutes
zero for empty ratios. Candidate instead retains policy-rejection observations
and treats an empty denominator as unavailable. These are explicit NEW choices,
not claimed legacy equivalence. No rule thresholds are copied.

### Source-backed emission limits

Paths below are under apps/nexus-hr/src/main/java/io/sentinelx/nexushr/auth/telemetry/v2/:

- publication/AuthTelemetrySourceEventFactory.java:29–65 (`create`): original
  event UUID/time, resolved nullable tenant/account/source contexts, AUTH payload.
  AUTH terminal outcomes are not inferred from HTTP status. ATTEMPT, TOKEN and
  SESSION events must not all be counted as credential checks.
- http/HttpTelemetryEmitter.java:12–16 (`emit`): request/response emitted through
  durability separately, then terminal receipt. HTTP source factories preserve
  APP_CONSUMED_BYTES/APP_WRITTEN_BYTES and completeness. Request bytes measured
  during handling may only become available at completion; actual ingest cutoff
  still applies, even when event_time is ingress time.
  HttpTelemetryLifecycle.java:24–26 maps unmatched/invalid patterns to
  `/_unavailable`; it is not a distinct real route and cannot establish breadth
  over arbitrary missing paths. Catalog-driven F2 validity remains unresolved.
- RequestTelemetryContextFactory.java:22 (`create`) and RequestTelemetryContext:
  trusted origin/scope propagation; nullable correlation is not permission to
  backfill from temporal proximity. Original key epochs remain identity metadata.
- application/ApplicationTelemetryEmitter.java:11,15,26–28: only
  READ_CURRENT_IDENTITY / IDENTITY_PROFILE; completed observation record_count
  is null. Schema example REPORT_EXPORT/25 records is NOT current producer proof.
- database/DatabaseTelemetryObserver.java:16–19: JDBC duration, outcomes and
  conditional update/batch affected-row counts; rows_returned explicitly null.
  database/DatabaseTelemetrySourceEventFactory.java:23: resource_class null and
  transaction_outcome NOT_OBSERVED. SELECT result consumption, resource diversity
  and committed DB effects are not established by those observations.
- resource/SystemResourceSampler.java:41–63: fixedDelay PT10S, snapshots measured
  at end; sample_start is prior end. resource/SystemResourceSourceEventFactory.java:53
  deliberately emits null tenant/actor. SystemResourceSamplerEvidence.java:9–24
  has global counters, not independent per-slot schedule continuity evidence.
  resource/JvmResourceMeasurementProvider.java:18–30 currently marks active
  requests, worker busy/capacity and active connections NOT_INSTRUMENTED; queue
  depth/capacity are NOT_APPLICABLE. CPU is conditional on JVM support and DB
  pool on Hikari availability. Example nonnull gauges do not prove emitted data.
- Collector TelemetryCollectorCore.ingest: actual receipt time; TelemetryCanonicalizer
  and DurableCollectionStore preserve canonical source identity, registry and seal.
  Existing sealed.py verifies local bytes, not independent Kafka committed state.

## 2. Proposed feature table

Every row uses original deduplicated eligible events E in one UTC half-open slot,
with the common context/target cutoff. T is only AUTH SUCCESS/FAILURE terminals.
All formulas, units, source field paths, view profiles, quality requirements,
semantic versions, bounds, positions and implementation status are machine-readable
in the candidate. All rows are PROPOSED, not APPROVED. No preprocessing is fitted.

| Position / feature (namespace abbreviated only here) | Exact statistic | Units / families | Main prerequisite |
| --- | --- | --- | --- |
| 0 AUTH.terminal_count | count(T) | events; F1,F6 | Terminal accounting; exclude lifecycle/ATTEMPT double counting |
| 1 AUTH.bad_credentials_count | FAILURE and BAD_CREDENTIALS count | events; F1 | Original AUTH semantics, not 401 proxy |
| 2 AUTH.success_ratio | SUCCESS/count(T) | ratio; F1,F6 | Empty denominator unavailable; keep policy failures |
| 3 AUTH.distinct_terminal_accounts | distinct scoped account key/version/epoch in T | accounts; F1 | No missing account context; keys never emitted |
| 4 HTTP_REQUEST.request_count | count(E) | events; all primary | One declared capture contract; no fabricated request dedup |
| 5 HTTP_REQUEST.consumed_bytes_sum | sum(request_bytes) | bytes; F3,F5,F6 | All APP_CONSUMED_BYTES and measurement_complete |
| 6 HTTP_REQUEST.parameter_count_mean | sum(parameter count)/count(E) | parameters; F2,F3 | All parse OBSERVED, no count overflow; bound0..64 from schema |
| 7 HTTP_REQUEST.distinct_routes | distinct normalized template count | routes; F2,F6 | Shared predeclared catalog/normalizer pin; no raw route input |
| 8 HTTP_RESPONSE.response_count | count(E) | events; all primary | Not proof of matching request coverage |
| 9 HTTP_RESPONSE.client_error_ratio | CLIENT_ERROR/count(E) | ratio; F1,F2,F3 | All statuses nonnull and code/class consistent |
| 10 HTTP_RESPONSE.completed_latency_mean | mean latency_micros for COMPLETED | microseconds; F3,F5,F6 | Completed-only estimand; never silently claim all-request latency |
| 11 HTTP_RESPONSE.written_bytes_sum | sum(response_bytes) | bytes; F2,F5,F6 | All APP_WRITTEN_BYTES and measurement_complete |
| 12 APPLICATION.operation_count | count(E) | events; F2,F3,F6 | Current scope only identity read |
| 13 APPLICATION.denied_ratio | DENIED/count(E) | ratio; F2,F3,F6 | All authorization outcomes ALLOWED/DENIED; not owner approval |
| 14 APPLICATION.completed_ratio | COMPLETED/count(E) | ratio; F3,F5,F6 | UNKNOWN business outcomes invalidate |
| 15 APPLICATION.completed_records_sum | sum nonnull record_count for COMPLETED | records; F6 | BLOCKED: current producer emits null |
| 16 DATABASE.operation_count | count(E) | events; F3,F5,F6 | Verified DB-only/view scope; no invented request join |
| 17 DATABASE.failure_ratio | (FAILURE+TIMEOUT+CANCELLED)/count(E) | ratio; F3,F5 | UNKNOWN invalidates; no transaction claim |
| 18 DATABASE.latency_mean | sum(latency_micros)/count(E) | microseconds; F3,F5,F6 | JDBC-call duration, not whole operation |
| 19 DATABASE.affected_rows_sum | sum rows_affected for INSERT/UPDATE/DELETE | rows; F3,F6 | Null driver counts unavailable, not committed effect |
| 20 SYSTEM_RESOURCE.cpu_ratio_mean | mean sampled cpu_ratio | ratio; F5 | Complete metric/sampling support; SERVICE scope |
| 21 SYSTEM_RESOURCE.heap_ratio_mean | mean(heap_used/heap_capacity) | ratio; F5 | Positive capacity, one revision; not tenant RSS |
| 22 SYSTEM_RESOURCE.db_pool_ratio_mean | mean(active/capacity) | ratio; F3,F5 | Pool scope/isolation and positive capacity |
| 23 SYSTEM_RESOURCE.active_requests_mean | mean sampled active_requests | requests; F5 | BLOCKED: current provider NOT_INSTRUMENTED; not an integral |

### Common coverage, arithmetic and attribution rules

No numeric feature is primary-usable on an incompletely observed slot. Independent
coverage/accounting must cover source, view, time and required fields as-of D or
D+180. Source applicability and field availability are distinct. NA is a scoped
instrumentation declaration, not an observed empty bucket. Unknown tenant/source/
actor is not a catch-all synthetic identity. A known and null tenant are not merged.

Recommended zero rule: only complete applicable count/sum buckets with no qualifying
events become 0/OBSERVED_EMPTY. Means and ratios with no denominator remain null/
UNKNOWN. Any required null/unknown/overflow invalidates the affected feature cell,
not an opportunistically smaller denominator. Keep reason detail in restricted
audit; incompatible simultaneous missing causes expose UNKNOWN. Never fabricate
coverage from offsets, producer totals or local verifier PASS. Main features stay
unavailable until the coverage adapters exist; present-subset diagnostics are not
substitutes. Existing assembly cannot yet express all these field-level masks.

Float64 is proposed, no clipping, scaling, log transform or imputation. Integer
intermediates remain exact up to 2^53-1 (representation safety, not a detection
threshold); overflow/nonfinite invalidates. Decimal/rational means are computed
order-independently and rounded once. Ratio bounds0..1 and parameter bound64 come
from definitions/schema, not observed attack performance. No arbitrary vocabulary
or anomaly thresholds are proposed. Fitting a future transform would still be
TRAIN_NORMAL-only, with separate predeclared validation-only calibration.

For SYSTEM_RESOURCE recommend arithmetic mean of endpoint gauge observations,
not time weighting by sample_start/end: the source does not measure interval
integrals. Mean of individual capacity ratios, not ratio of sums. Preserve10s
fixedDelay and actual sample times; asynchronous phase/jitter means exactly six
records is NOT a completeness rule. Require independent sampler health/schedule,
attempt/failure and durable delivery reconciliation. Global counters and chained
sample intervals cannot prove no scheduler pause. No interpolation, forward-fill
or partial-sample renormalization. One approved instance/capacity domain initially;
mixed revisions or multiple instances are unavailable pending explicit aggregation.
These are proposed feature-cell estimand/availability rules, not a retrospective
change to C3.4-C's accepted10s cadence or its diagnostic FULL/PARTIAL labels. No
existing cadence pilot is invalidated and no new global coverage threshold is set.

Business features use trusted TENANT/SOURCE/ACTOR/SERVICE keys only where source
observability supports that view. Missing SOURCE keys on HTTP responses need a
verified original request join or an unavailable result, never timestamp matching.
Resource default is SERVICE only. A tenant tensor must retain resource NA/unavailable
until an independently proven exclusive-service association is explicitly approved;
original resource tenant stays null. This can block a combined six-source F5/RQ2
view. Do not pool separate SERVICE and TENANT populations as one comparison.

## 3. Scientific usefulness and its limits

| Condition | Observable signal hypothesis, not metric or label | Actual limitation / matched control |
| --- | --- | --- |
| F1 | Terminal volume, credential failures and account dispersion with HTTP behavior | NAT/friction/login bursts can match; success ratio does not prove intent; source dispersion/ordered transitions deferred |
| F2 | Route breadth, HTTP volume/errors and application outcomes | Shared crawler/QA route catalog/parity not yet accepted; present action coverage narrow; route/UNKNOWN can become a scenario proxy |
| F3 | Parameter structure, latency/error and conditional DML volume | No SQL literal needed; query/consequence/DB correlation and isolated fixture still mandatory. Error class and fixture-only paths may directly leak labels |
| F5 | Sampled CPU/memory/pool/concurrency plus HTTP latency/bytes | Requires capacity/isolation, independent sampling coverage, safe impact/recovery; flash crowd may be indistinguishable by volume; no safe runtime test authorized |
| F6 | Business/response volume and auth/DB operation context | Current business record count and SELECT returned rows unavailable; valid approval/intent cannot be inferred from telemetry. Current identity-read producer is not bulk workflow |
| F4 secondary | Server behavior may show only indirect shape/latency | Cannot substantiate stored-XSS/browser execution; approved fixture, semantic/browser/CSP evidence remains separate amendment work |

Circularity audit: no feature consumes condition/scenario IDs, reviewer/owner
approval, controller targets, assigned intent, detectors or attack-success flags.
Counts/errors/denials/role/route/missing patterns are not ground truth. Source
availability must not be enabled only during attacks; match instrumentation,
catalog, capacity, source/tenant scale and conditions across benign/hard-negative
controls. No TEST/attack/hard-negative truth or v1 GPU loss selected these formulas.
Evidence supports field availability, NOT detection efficacy or accepted metrics.

## 4. Recommended decisions and alternatives

| Owner decision | Recommended default | Alternative and cost |
| --- | --- | --- |
| AUTH denominator/policy rejection | All terminal success/failure, separate BAD_CREDENTIALS | Legacy rejection exclusion only as a separately declared feature; otherwise hides defensive censoring |
| Missing/empty and incomplete fields | Strict per-cell unavailable, independent empty proof | Observed-subset statistics only as explicitly secondary diagnostics, with a new named estimand |
| Gauges and partial10s support | Complete-support endpoint arithmetic mean | Time-weighting requires a declared sample-hold model; no source-backed integral now; do not invent coverage percentage threshold |
| View and resource attribution | SERVICE-only resource, no implicit tenant join | Independently exclusive scoped service association may enable tenant features after explicit approval/implementation; shared resources unresolved |
| Categories and scaling | Fixed predicates, route cardinality only with shared catalog; no fitting initially | Learned vocab/scalers require separately frozen TRAIN_NORMAL fitting pipeline and leakage review |
| Missing source capabilities | Keep channel null/explicitly unavailable; block condition where required | Add actual bulk/row-returned instrumentation under a separately scoped engineering task; never use examples as observations |

This is a complete review candidate of24 proposed channels, not a claim every
condition/view can currently materialize24 valid values. The source limitations
and conditional requirements are part of the proposal, not silently waived gates.

## 5. Minimal post-approval implementation

Reuse assembly.py; no parallel generator. First implement payload-only predicate
count/sum, exact mean and ratio reducers with denominator/required-field checks.
Then add an allowlisted internal projection for account-key cardinality (discard
keys before tensor output), field-specific masks and scoped source/bucket coverage
receipts. Source applicability cannot remain a single blanket state if features
have different field availability. Add actual SERVICE view filtering/identity and
instance/capacity validation; no tenant assignment by time. Add a full versioned
feature definition schema and deterministic candidate-to-FeaturePlan adapter with
exact tensor order/specification/source-code pinning. Expressions here are not
eval-able code and must never be executed as strings.

Tests after implementation: formula goldens/empty denominator/null/overflow,
scoped cardinality/epoch mismatch, real producer examples versus nullable gaps,
as-of context/target cuts, partial sampler support/capacity changes/multi-instance
rejection, coverage-backed empty versus unknown, view isolation, no truth/key in
tensors, deterministic bytes and unchanged final lifecycle guards. Local proposal
tests only check field/schema references, inherited definitions/order, raw pin,
time/cadence and DRAFT rejection; they do NOT prove formulas work or approve them.

Approval requested now: research-owner acceptance of the exact candidate hash,
24positions/formulas, denominator/empty/quality policy, numeric choices,
SERVICE-only resource default and deferred/blocked capabilities. This is design
approval only. Full FROZEN feature-spec requires resolved applicability/coverage
contracts, implemented reviewed processor revision/parity evidence, full schema
validation, and explicit owner freeze of those final bytes. The present candidate
says NOT_IMPLEMENTED and therefore is not itself freeze-ready. Never merely flip
metadata to FROZEN; formal GENERATED guard remains unchanged. Approval of features
does not grant live access, instrumentation activation, collection, key/lease,
attack execution or GPU work. Dataset and runtime readiness are not upgraded.
