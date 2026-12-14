# SENTINEL-X Research v2 — Dataset v2 frozen contract

Status: **FROZEN at V2-3C.1**. This document is the authoritative Dataset v2
contract for generator, splitter, model-input builder, truth sidecars,
attribution, integrity and freeze-state semantics. It closes architecture-level
ambiguities left deliberately open by V2-2C. It does not create data, implement
collectors, authorize attack execution, select a model or close any empirical
pilot/implementation blocker.

The authoritative parent contracts remain:

- `research-contract-v2-frozen.md`;
- `attack-benchmark-v2-frozen.md`;
- `telemetry-contract-v2-frozen.md`;
- `model-selection-protocol-v2.md`;
- `model-runtime-feasibility-results-v2.md`.

If an earlier candidate document conflicts with this document on Dataset v2
identity, source naming, execution vocabulary, time, split, sidecar, attribution,
fingerprint or lifecycle semantics, this document supersedes that candidate
text. A future change requires a versioned protocol amendment before affected
data are generated or inspected.

## 1. Dataset identity and versioning

| Item | Frozen value |
|---|---|
| Dataset name | `security-telemetry-v2` |
| Dataset protocol version | `2.0.0` |
| Schema bundle version | `security-telemetry-schema-v2.0.0` |
| Opportunity contract version | `opportunity-v2.0.0` |
| Primary representation | `behavioral-multivariate-v2.0.0` |
| Opportunity UUID namespace | `4273a987-b89b-54f7-8d63-d8e74a013d54` |
| Model-input UUID namespace | `51fd1945-800a-5762-92fe-39948b5ce1af` |

Schema and representation versions use semantic versioning. A change to field
meaning, eligibility, time alignment, identity material, split semantics,
attribution or model-visible information is a major-version change. An additive
backward-compatible field is minor. A clarification that changes no serialized
value or behavior is patch. Frozen artifacts are never rewritten in place.

The Dataset v1 name, identifiers, five-minute window and h6/h12/h24 sequences are
not aliases or defaults for Dataset v2.

### 1.1 Frozen benchmark scope

The primary telemetry sources are exactly:

```text
AUTH
HTTP_REQUEST
HTTP_RESPONSE
APPLICATION
DATABASE
SYSTEM_RESOURCE
```

`CLIENT_CSP` remains optional/secondary and is not silently promoted into the
primary representation.

The primary attack conditions are exactly:

```text
V2-F1-CRED
V2-F2-ENUM
V2-F3-SQLI
V2-F5-RESOURCE
V2-F6-VALID-BULK
```

F4 remains secondary. This contract changes neither condition membership nor the
execution classes frozen by `attack-benchmark-v2-frozen.md`.

## 2. Canonical serialization and identities

Identity material is serialized using RFC 8785 JSON Canonicalization Scheme
(JCS), encoded as UTF-8 with no byte-order mark or trailing newline. Timestamps
are UTC RFC 3339 strings with exactly six fractional-second digits and suffix
`Z`. Enum strings are uppercase as declared here. Nullable fields are serialized
as JSON `null`; keys are never omitted from identity material.

UUID generation uses UUIDv5 over the exact JCS UTF-8 bytes as the name and the
namespace above. Implementations must test fixed identity vectors before writing
data.

### 2.1 Opportunity identity

The exact JCS object for `opportunity_id` is:

```json
{
  "anchor_key": "string-or-null",
  "anchor_kind": "TIME|REQUEST|AUTH_EVENT|APPLICATION_OPERATION|DB_OPERATION|null",
  "context_start": "UTC timestamp",
  "dataset_protocol_version": "2.0.0",
  "decision_time": "UTC timestamp",
  "opportunity_contract_version": "opportunity-v2.0.0",
  "tenant_scope": "tenant UUID string or null",
  "view_entity_key": "versioned opaque key or null",
  "view_type": "TENANT|SOURCE|ACTOR|SERVICE"
}
```

`opportunity_id` depends only on immutable structure. It must never include or be
derived from split, truth, family, condition, episode, scenario, seed, execution
mode, approval/intent, generator version or model output.

`anchor_key` is permitted only when its origin is trusted and immutable. A
client-asserted request ID without recorded trusted-origin handling is ineligible
as an anchor. Time-window opportunities use `anchor_kind=null` and
`anchor_key=null`.

### 2.2 Model-input identity

The exact JCS object for `model_input_id` is:

```json
{
  "context_specification": "causal-history-60x60s-v1",
  "feature_schema_version": "versioned feature-spec identifier",
  "model_input_contract_version": "model-input-v2.0.0",
  "opportunity_id": "UUID string",
  "representation_version": "behavioral-multivariate-v2.0.0",
  "target_specification": "next-60s-bucket-v1"
}
```

The identifier and opportunity reference may occur as non-predictive index
columns. Tensor construction must drop both. Split and truth are joined only by
restricted evaluation code after scores have been produced.

## 3. Entity and view taxonomy

Only these primary behavioral views are allowed:

| View | Tenant scope | Entity key | Model-visible? | Key/version rule |
|---|---|---|---|---|
| `TENANT` | Required trusted tenant UUID | `null` | Tenant UUID: no | Identity is the trusted tenant scope; unknown tenant is ineligible. |
| `SOURCE` | Trusted tenant UUID or `null` | Pseudonymous `source_id` | No | Keyed/versioned at the capture trust boundary; epoch and version are identity metadata. Never raw IP. |
| `ACTOR` | Required trusted tenant UUID | Tenant-scoped pseudonymous `actor_id` | No | Only resolved human/service/system identity with `actor_type`; key/version retained. Unknown actor is ineligible. |
| `SERVICE` | Tenant UUID or `null` | Versioned logical service/capacity scope | No | Must represent a logical service, not a machine fingerprint or ephemeral container ID. |

`REQUEST` and `RESOURCE` are not model views. Trusted request correlation may be
an opportunity anchor. Resource/route/query categories may contribute only
through the frozen feature-spec allowlist and leakage audit; raw or unique
resource identity is not a tensor entity.

A null tenant remains JSON `null`; no tenant is fabricated. A null-tenant
`SOURCE` or `SERVICE` opportunity remains scoped by environment, capture point,
key epoch and the versioned opaque entity key in the non-model-visible canonical
index. It must not be merged with a known-tenant opportunity. Environment and
capture point are required index metadata but do not enter the UUID or tensor;
one frozen dataset version may contain only one declared environment/capture
contract for a given null-tenant key domain. Violation is a build error.

Identity keys, epochs and versions are metadata for grouping, joins and audits.
They are excluded from tensors unless a future major-version protocol amendment
adds a justified, leakage-audited representation.

### 3.1 Common evaluation populations

Dataset v2 uses separate view-specific benchmarks. There is no cross-view primary
comparison and no pooled score table that treats `TENANT`, `SOURCE`, `ACTOR` and
`SERVICE` opportunities as interchangeable. A scientific comparison is valid
only within one exact tuple:

```text
(representation_version, feature_schema_version, view_type,
 eligibility_contract_version, split, ordered opportunity_id set)
```

The eligible opportunity set is materialized and sealed before any model runs.
Eligibility depends only on the frozen data/source/view contract, never on model
capability, successful scoring or observed performance. Every compared model
receives the same ordered `opportunity_id` and `model_input_id` set. A model may
not filter, replace or realign opportunities.

A primary view-specific result requires a finite score for 100% of that sealed
set. Any missing, non-finite or failed score is retained as `MODEL_SCORE_MISSING`
against the original denominator and disqualifies that model/view arm from a
headline comparison; it is not removed to create an easier intersection. Coverage,
failure count and reason remain reportable diagnostics. A model that cannot
represent a frozen view is `UNSUPPORTED` for that view rather than evaluated on a
different population.

Cross-view findings may be reported side by side only with explicit view labels,
population counts and eligibility definitions. Their raw or calibrated scores,
FPR, recall or aggregate metrics must not be compared as though they came from
the same opportunities. This rule is independent of V2-3B smoke results.

## 4. Time, ordering, lateness and duplicates

### 4.1 Canonical time grid

- Every timestamp is timezone-aware UTC.
- Base aggregation bucket: exactly `60` seconds.
- Bucket boundaries are integer multiples of 60 seconds from Unix epoch.
- Every interval is half-open `[start, end)`.
- Primary opportunity stride: one bucket, `60` seconds.
- `decision_time` is a bucket boundary at which a causal prediction/reference is
  fixed, before any target event is model-visible.
- `context_start = decision_time - 3600s`.
- `context_end = decision_time`.
- Model-visible context: `[context_start, context_end)`, exactly 60 complete
  buckets. These and only these buckets may enter the model.
- `target_start = decision_time`.
- `target_end = decision_time + 60s`.
- Primary target/attribution interval: `[target_start, target_end)`, exactly the
  next bucket. It is not part of the model-visible context.
- Primary forecast horizon: one bucket, `60` seconds.
- Incomplete leading context is ineligible; it is not padded into the primary
  benchmark.

This one-hour/one-minute contract is a V2-3C.1 design decision for heterogeneous
web telemetry. It is not inherited from Dataset v1 and is not derived from V2-3B
smoke tensor dimensions. Additional contexts/horizons are secondary
representations with new versioned specifications; they cannot replace or tune
the primary representation after TEST is observed.

The frozen primary task is **one-bucket-ahead causal residual/anomaly detection**,
not contemporaneous detection. At `decision_time`, a model or its predeclared
normal-reference adapter consumes only the 60 context buckets and fixes its
forecast/reference artifact. After the target bucket closes, restricted scoring
code may compare that already-fixed artifact with the observed target to produce
the family-native residual/anomaly score. The target vector is evaluation input
to that scorer only; it cannot be passed to model forward, adaptation, embedding,
normal-reference construction or conditioning code. A family whose native path
cannot produce a target score without conditioning on the target is ineligible
for the primary benchmark and may appear only in a separately versioned secondary
task.

### 4.2 Event and ingestion time

`event_time` is the UTC time at which the source observed the action. It governs
bucket and episode membership. `ingest_time` is the actual UTC receipt time at
the research collector. It governs availability at the operational decision
cutoff. Producer-created time must not be copied into `ingest_time`.

The primary benchmark is **available-as-of-decision-time**, not
retrospective-complete. Let `D = decision_time`. Context construction is sealed
at `D`; a context event is model-visible only when:

```text
context_start <= event_time < context_end (= D)
and ingest_time <= D
```

The fixed model forecast/reference is timestamped `forecast_fixed_time = D`.
Target aggregation then admits only events satisfying:

```text
target_start (= D) <= event_time < target_end (= D + 60s)
and ingest_time <= score_available_time
score_available_time = target_end + 120s (= D + 180s)
```

Allowed target lateness is therefore exactly `120` seconds. A context event
arriving after `D`, or target event arriving after `score_available_time`, is
retained in immutable raw/canonical evidence and audited as `LATE_OR_DROPPED`, but
is excluded from the primary opportunity. The score cannot be emitted earlier
than `score_available_time` in the canonical evaluation. A retrospective-complete
derivative may exist only as a separately versioned diagnostic representation and
cannot be substituted for the primary benchmark.

The implementation must materialize and audit `context_start`, `context_end`,
`target_start`, `target_end`, `forecast_fixed_time` and `score_available_time`.
The equalities above are schema invariants. No timestamp supplied by a model may
override them.

Offline generation advances a deterministic event-time watermark and never uses
wall-clock TTL or execution speed. Shared processing logic receives explicit
event and processing/watermark times from an offline adapter.

### 4.3 Ordering

Stable serialization order is:

```text
(event_time, telemetry_source ordinal, event_id)
```

The telemetry ordinal is exactly:

```text
AUTH, HTTP_REQUEST, HTTP_RESPONSE, APPLICATION, DATABASE, SYSTEM_RESOURCE
```

This is a deterministic tie-breaker, not a causal assertion. Aggregations within
a bucket must be order-independent. A transition feature requiring causal order
between equal-time observations is ineligible unless an approved source sequence
or verified correlation establishes that order; otherwise its value is
unavailable.

### 4.4 Missingness and duplicate handling

Every source/bucket has one availability state:

```text
OBSERVED
OBSERVED_EMPTY
NOT_INSTRUMENTED
NOT_APPLICABLE
FAILED_COLLECTION
CENSORED_BY_CONTROL
LATE_OR_DROPPED
UNKNOWN
```

Observed numeric zero is valid only with `OBSERVED` or `OBSERVED_EMPTY`. All
other states use a non-value plus an availability mask; they are never silently
zero-filled. `ABLATION_WITHHELD` is permitted only in an experimental ablation
mask derived after dataset freeze and is not a raw/canonical missingness state.

Duplicate rules are exact:

- same source, event ID and canonical payload hash: retain one canonical event,
  count all arrivals in the duplicate audit;
- same source/event ID but different canonical payload hash: hard build failure;
- replay/retry relationship: retain provenance and canonicalize by the rule above;
- observations from different sources for one request: never duplicates;
- near-duplicate episode/opportunity groups: keep one group wholly within one
  split and report the group fingerprint.

## 5. Telemetry and feature/channel contract

The primary representation contains channel namespaces for exactly:

```text
AUTH
HTTP_REQUEST
HTTP_RESPONSE
APPLICATION
DATABASE
SYSTEM_RESOURCE
```

`CLIENT_CSP` is absent from the primary representation. Every primary source has
values plus availability masks in every model input. Presence of a namespace does
not fabricate an observation. Family eligibility requires the sources declared
by `attack-benchmark-v2-frozen.md`; a permitted explicit missing state is retained
only where that benchmark and telemetry contract allow it.

Allowed aggregation categories are:

| Source | Allowed categories |
|---|---|
| AUTH | count, rate/ratio, bounded distinct count, transition/binary state |
| HTTP_REQUEST | count/rate, byte statistic, bounded parameter structural statistic, controlled method/route-category statistic |
| HTTP_RESPONSE | status-class count/ratio, latency statistic, byte statistic, timeout/absence state |
| APPLICATION | action/outcome count/ratio, authorization state/ratio, bounded record-count statistic, controlled resource/action category statistic |
| DATABASE | operation/outcome count/ratio, latency statistic, bounded distinct fingerprint/resource statistic, reproducible row/transaction statistic |
| SYSTEM_RESOURCE | continuous capacity-normalized signal, active-work count, bounded saturation statistic |

No unrestricted raw text, payload, identity, route, resource, query, error or
header value is allowed.

### 5.1 Feature specification closure

Exact formulas are held in a required, versioned
`feature-spec-v2.<minor>.<patch>.yaml`, validated by a schema in the Dataset v2
schema bundle. Before any final `GENERATED` build, its status must be `FROZEN` and
it must declare for every feature:

- stable name, namespace and semantic version;
- required source fields and availability eligibility;
- view applicability;
- exact bucket aggregation and units;
- bounds, clipping and numeric type;
- categorical vocabulary/unknown handling;
- context/target use;
- tensor position and mask position;
- privacy/leakage justification;
- production processor or canonical transform revision;
- source-ablation behavior.

Feature-spec development may use a separate DRAFT pilot containing only permitted
normal development data. It cannot use attack labels, hard-negative truth,
VALIDATION thresholds or any TEST data. A non-frozen feature spec makes the final
generator fail closed. This process leaves formulas pilot-dependent without
making generation ambiguous.

Low-cardinality controlled enums use a fixed schema vocabulary plus `UNKNOWN`.
Any learned vocabulary is fit on `TRAIN_NORMAL` only, includes an explicit
out-of-vocabulary code and is frozen before VALIDATION/TEST transformation.
Target encoding is forbidden. Pseudonymous identities never enter a vocabulary.

All scalers, imputers and learned preprocessing fit only on `TRAIN_NORMAL`.
Unavailable values remain masked; an imputer may operate only under an explicitly
frozen feature-spec rule and cannot erase the availability channel.

Source ablations retain identical opportunity IDs, windows, labels, split
membership and eligibility. They replace only the selected source namespace with
the experimental `ABLATION_WITHHELD` mask. Ablation-specific preprocessing may be
fit on the same `TRAIN_NORMAL` opportunity set using retained channels only;
thresholds are separately calibrated on the same `VALIDATION_NORMAL` set.

## 6. Split contract

The only primary membership values are:

```text
TRAIN_NORMAL
VALIDATION_NORMAL
TEST_BENIGN
TEST_HARD_NEGATIVE
TEST_ATTACK
```

### 6.1 Tenant partition

Before capture/generation, every eligible trusted tenant is assigned by:

```text
u = unsigned_big_endian_uint64(
      first_8_bytes(SHA256(JCS(["tenant-partition-v2", tenant_id])))
    ) mod 100

u < 20     -> HOLDOUT tenant
u >= 20    -> DEVELOPMENT tenant
```

Tenant IDs are identity metadata, never tensor fields. A null-tenant opportunity
cannot enter `TRAIN_NORMAL` or `VALIDATION_NORMAL`; it is TEST-only and must be
reported as a distinct unknown-tenant stratum.

### 6.2 Normal time blocks

The capture/generation plan declares non-overlapping, chronologically ordered
UTC normal blocks before data creation. A block may not cross an opportunity
context or target boundary. For each DEVELOPMENT tenant with `N >= 5` eligible
normal blocks:

```text
train_count = floor(0.60 * N)
validation_end = floor(0.80 * N)

blocks [0, train_count)          -> TRAIN_NORMAL
blocks [train_count, validation_end) -> VALIDATION_NORMAL
blocks [validation_end, N)       -> TEST_BENIGN
```

All eligible normal opportunities for HOLDOUT tenants are `TEST_BENIGN`.
Concrete dates are not required for correctness, but the ordered block list and
hash must be frozen before capture. Every partition must be non-empty; otherwise
the build fails.

### 6.3 Group and seed isolation

Root generation seed is exactly `20260301`. Derived seeds use:

```text
material = JCS(["security-telemetry-v2-seed-v1", 20260301, domain, ...parts])
derived_seed = unsigned_big_endian_uint128(first_16_bytes(SHA256(material)))
PRNG = NumPy PCG64DXSM
```

The exact NumPy version and bit-generator state format are recorded in the
generation manifest and dependency lock. Required disjoint seed domains are:

```text
normal/train
normal/validation
normal/test
hard-negative/test
attack/test/<condition-id>
identity
schedule
split-audit
```

Every concrete generator/template variant has a deterministic
`generator_group_id` from generator name/version, template ID and parameter-bin
identity. One group may belong to only one split. Higher-level benign behavior
families may recur, but identical template/seed/parameter groups and their
near-duplicates cannot cross splits.

An actor, episode, captured session/operation and near-duplicate group belongs to
one split only. Attack episodes are always `TEST_ATTACK`; hard-negative episodes
are always `TEST_HARD_NEGATIVE`. They never occur in training or calibration.

Preprocessing/adaptation uses `TRAIN_NORMAL` only. Score calibration and
predeclared false-positive thresholds use `VALIDATION_NORMAL` only. TEST is
sealed before feature, model, checkpoint, aggregation, stopping or threshold
decisions and is evaluated once under the frozen protocol.

## 7. Physical separation and schemas

The frozen top-level layout is:

```text
datasets/security-telemetry-v2/
  raw/<telemetry-source>/
  canonical/<telemetry-source>/
  opportunities/opportunity-index.parquet
  model-inputs/<representation-version>/<view>/part-*.parquet
  evaluation-targets/<representation-version>/<view>/part-*.parquet
  labels/opportunity-labels.parquet
  episodes/episode-index.parquet
  provenance/scenario-capture-provenance.parquet
  manifests/split-manifest.json
  manifests/dataset-manifest.json
  manifests/SHA256SUMS.txt
  config/
  audit/
```

Minimum schema responsibilities:

### A. Model-facing input

```text
model_input_id, opportunity_id, representation_version,
feature_schema_version, view_type, context_start, context_end,
target_start, target_end, forecast_fixed_time, score_available_time,
values, availability_masks, time_offsets
```

`values`, `availability_masks` and `time_offsets` contain exactly 60 context
buckets from `[context_start, context_end)`. No target value or target-derived
statistic may occur in them. Only those three fields are tensor fields. No split,
truth or provenance column may exist in this schema.

### A2. Evaluator-only target observations

```text
model_input_id, opportunity_id, representation_version,
feature_schema_version, view_type, target_start, target_end,
score_available_time, target_values, target_availability_masks
```

This artifact contains exactly one target bucket and contains no truth label. The
model runner cannot resolve `evaluation-targets/`. It writes an immutable,
content-hashed forecast/reference artifact first, with
`forecast_fixed_time=decision_time`. Only then may a restricted scorer read that
artifact together with the matching evaluator-only target row. The scorer cannot
call the model again or mutate the forecast/reference after opening the target.
The evaluation audit verifies ordering, hashes and one-to-one IDs.

### B. Opportunity index

```text
opportunity_id, tenant_scope, view_type, view_entity_key,
key_epoch, anchor_kind, anchor_key, context_start, decision_time,
context_end, target_start, target_end, forecast_fixed_time,
score_available_time, eligibility, ineligibility_reason,
environment, capture_contract_version
```

### C. Restricted labels

```text
opportunity_id, truth_class, evaluation_cohort, episode_id,
label_epistemic_state, comparison_group, censoring_state,
overlap_start, overlap_end, overlap_duration_seconds, overlap_fraction,
episode_start_offset_seconds, episode_end_offset_seconds,
context_overlap_duration_seconds, reviewer_provenance
```

### D. Restricted episode index

```text
episode_id, condition_id, execution_mode, episode_start, episode_end,
affected_scope_type, affected_scope_key, assigned_intent,
effect_verification_state, censor_time
```

### E. Restricted scenario/capture provenance

```text
scenario_run_id, scenario/template version, generator/controller version,
derived seed, configuration hash, execution authorization, capture source,
capture times, reviewer, parent lineage
```

### F. Split manifest

Contains protocol version, tenant partition, ordered time blocks,
opportunity/group membership, seed-domain declarations, group hashes and seal
state. It is not readable by tensor construction.

### G. Dataset manifest

Contains lifecycle state, Git/source revisions, config/schema/feature/split hashes,
raw-source manifests, file hash map, logical fingerprint, dependency/PRNG versions,
parent lineage and freeze timestamp.

### H. Audits

Contains schema, privacy, correlation, coverage, duplicate, ordering, lateness,
missingness, split, leakage, attribution, hard-negative, parity and integrity
reports. Audits are never model inputs.

Tensor construction and model execution run under an allowlisted reader that can
resolve only `model-inputs/` and the approved non-truth fields of the opportunity
index. They must not have a path/API dependency on `evaluation-targets/`,
`labels/`, `episodes/`, `provenance/`, split membership or audit outcomes.

Forbidden model-facing fields include every truth/provenance field plus:

```text
tenant_id/tenant_scope, actor_id, source_id, resource identity, request_id,
event_id, anchor_key, key epoch, split, truth_class, evaluation_cohort,
condition_id, attack family, episode_id, scenario/template ID, execution mode,
assigned intent/approval, effect verification, generator seed/version,
capture environment/version, reviewer, censor time, model/detector output
```

## 8. Hard-negative contract

Every hard-negative opportunity has exactly:

```text
truth_class = BENIGN
evaluation_cohort = TEST_HARD_NEGATIVE
episode condition/attack-family truth = null
```

Its scenario and generation/capture provenance remain restricted sidecar data.
A restricted `comparison_group` may identify the primary condition whose matched
benign analysis uses it, but this is reporting metadata, not attack truth and not
model-visible. Hard negatives cannot enter adaptation, model selection, normal
calibration or attack training.

## 9. Attack episode attribution

`episode_id` is a deterministic UUIDv5 over the Dataset v2 opportunity namespace
and JCS of episode contract version, condition ID, affected scope, episode start,
episode end and authorized scenario-run ID. It is sidecar-only.

Episode and target intervals are half-open. An opportunity is attack-positive
exactly when:

1. its affected view scope matches the episode's declared affected scope under a
   versioned exact scope-matching rule; and
2. its target interval `[target_start, target_end)` has non-empty temporal
   intersection with `[episode_start, episode_end)`.

Every episode must satisfy `episode_start < episode_end`; zero-duration episodes
are invalid sidecar records and fail schema validation.

Any overlap greater than zero is positive. This rule is frozen without consulting
model or attack results because the five primary conditions include both brief
request/transaction episodes and sustained activity: a universal minimum-duration
threshold would systematically erase short conditions. Its known consequence is
boundary dilution—first/last target buckets may contain only a small attack
fraction. That dilution is retained rather than tuned away and must be exposed in
stratified reporting.

Restricted attribution records compute exactly:

```text
overlap_start = max(target_start, episode_start)
overlap_end = min(target_end, episode_end)
overlap_duration_seconds = max(0, overlap_end - overlap_start)
overlap_fraction = overlap_duration_seconds / 60.0
episode_start_offset_seconds = episode_start - target_start
episode_end_offset_seconds = episode_end - target_start
context_overlap_duration_seconds = duration(
  [context_start, context_end) intersection [episode_start, episode_end)
)
```

Offsets are signed. A positive label requires `overlap_duration_seconds > 0` and
scope match. Context-only overlap is recorded but does not create a positive
label. Primary metrics include all positive opportunities; mandatory secondary
breakdowns use the frozen exposure-fraction bands `(0,0.25]`, `(0.25,0.50]`,
`(0.50,0.75]` and `(0.75,1.00]`. Exposure is never a model feature or a
post-result exclusion criterion.

Primary benchmark generation prohibits simultaneous overlapping primary-family
episodes on the same attributable scope. It also prohibits attack and
hard-negative episode overlap on that scope. Detection of either condition is a
hard build rejection; the generator must not choose a label, merge families or
double-count.

Opportunity-level metrics count every eligible target opportunity once. Episode-
level metrics count each `episode_id` once; an episode is detected when at least
one of its eligible positive opportunities crosses the frozen model operating
point. Multiple positive windows do not create multiple detected episodes.

If a security response/control becomes active at `censor_time`, only opportunities
with `target_end <= censor_time` are eligible for the primary pre-response
benchmark. A target or context extending beyond the censor time is excluded and
reported as `CENSORED_BY_CONTROL`; downstream effects are never fabricated.

## 10. Fingerprinting and reproducibility

All JSON hashes use JCS UTF-8 bytes. Schema/config bundles are hashed from a JCS
array of sorted `{path, sha256, bytes}` records using repository-relative `/`
paths. File ordering is Unicode code-point order over normalized relative paths.

Required hashes are:

- generation/capture configuration hash;
- schema bundle hash;
- source-revision hash over Git SHA and external source revisions;
- raw source-manifest hashes;
- split-manifest hash;
- feature-spec hash;
- representation-spec hash;
- SHA-256 and byte count for every archived data/config/audit file;
- logical dataset fingerprint;
- separately reported dataset-manifest hash;
- separately reported `SHA256SUMS.txt` hash.

The logical fingerprint is SHA-256 of JCS:

```json
{
  "dataset_name": "security-telemetry-v2",
  "dataset_protocol_version": "2.0.0",
  "generation_or_capture_config_hash": "sha256",
  "parent_lineage": [],
  "raw_source_manifest_hashes": {},
  "representation_spec_hash": "sha256",
  "root_seed": 20260301,
  "schema_bundle_hash": "sha256",
  "source_revision_hash": "sha256",
  "split_manifest_hash": "sha256",
  "feature_spec_hash": "sha256"
}
```

`dataset-manifest.json` and `SHA256SUMS.txt` are excluded from the manifest's own
file map and checksum set, preventing self-reference. Their hashes are recorded
outside the archive/freeze artifact and in the freeze report.

Synthetic and canonical derived artifacts must regenerate byte-for-byte under the
pinned code, config, schemas, PRNG and dependency/writer lock. Captured raw
telemetry is not re-executed as an equality test; the immutable captured bytes,
file count, byte count and hashes are preserved and copy-verified. Canonical
derivatives from identical captured bytes must regenerate byte-for-byte.

Every correction creates a new version and records parent dataset fingerprint,
parent file hash and transformation. No frozen file is edited in place.

## 11. Lifecycle and quality gates

The one-way lifecycle is:

```text
DRAFT -> GENERATED -> VALIDATED -> FROZEN
   \         \           \
    +-----------> REJECTED
```

- `DRAFT`: contracts/configs or permitted pilot work; not an evaluation dataset.
- `GENERATED`: immutable candidate files exist; no quality claim.
- `VALIDATED`: every critical gate below passed on the exact candidate bytes.
- `FROZEN`: manifests/checksums/seal completed; TEST access policy active.
- `REJECTED`: failed candidate retained or removed according to approved retention,
  never promoted or silently repaired.

Transition to `FROZEN` requires all of the following to be machine-readable PASS:

1. every source/canonical/model-input/sidecar schema validates;
2. privacy allowlist, automated secret/PII scan and manual rare-pattern review pass;
3. raw/canonical counts, coverage and explicit missingness denominators reconcile;
4. same-ID duplicates resolve and conflicting duplicates are absent;
5. late/out-of-order/watermark behavior matches this contract;
6. trusted correlation coverage, collision and unmatched audits meet the separately
   predeclared source-coverage acceptance thresholds;
7. split membership is disjoint by tenant policy, actor/session/episode,
   generator/template/seed and near-duplicate group;
8. temporal ordering and future-to-past leakage audits pass;
9. tensor/model schema and reader cannot access target observations, truth,
   provenance, split or forbidden fields; forecast/reference hash and fixed time
   precede evaluator-only target access;
10. single-field identifier/route/status/resource/role/time/missingness and
    generator/template leakage audits satisfy predeclared criteria;
11. attack attribution and context/target boundary test vectors pass;
12. no prohibited overlapping primary-family or attack/hard-negative episode exists;
13. every hard negative is `BENIGN` and `TEST_HARD_NEGATIVE`;
14. shared production/offline processor parity passes for every shared processor;
15. preprocessing provenance proves TRAIN_NORMAL-only fitting;
16. calibration provenance proves VALIDATION_NORMAL-only use;
17. sealed TEST access audit shows no use for feature/model/checkpoint/threshold
    selection;
18. deterministic regeneration/copy verification and every file checksum pass;
19. logical fingerprint, manifest hash and checksum-set hash reproduce;
20. all condition-specific implementation and pilot blockers for every included
    benchmark condition have versioned PASS evidence.

One FAIL or missing critical report prevents `FROZEN`.

## 12. Explicit unresolved implementation and empirical blockers

This contract does not claim that any item below exists or passes:

- generic HTTP request/response instrumentation;
- application action/resource/outcome instrumentation;
- DATABASE instrumentation, safe normalization or verified request correlation;
- SYSTEM_RESOURCE sampler and capacity baseline;
- F2 route-parity pilot and route-only leakage criterion;
- F3 isolated SQLi fixture, DB consequence and correlation gates;
- F5 resource ceiling, independent abort monitor, recovery and cleanup dry run;
- F6 synthetic business workflow and approved-bulk matched controls;
- privacy, retention, access and erasure approval;
- per-source/family coverage acceptance thresholds.

These are implementation or pilot blockers, not architecture ambiguities. A
condition without all required PASS evidence remains unavailable and is excluded
transparently; it is never simulated and reported as the frozen execution class.

CATCH licensing and V2-3B interruption/resume evidence remain separate model-
freeze issues. They do not alter this Dataset v2 contract. V2-3B smoke timing,
memory and output quality were not used to select any Dataset v2 feature, context,
horizon, threshold or model.
